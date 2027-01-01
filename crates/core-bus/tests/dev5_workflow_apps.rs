//! Dev5 T15b/D18: workflow-application binding resolution and explicit AppWorkflowApp execution.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use axum::{
    Json as AxumJson, Router,
    http::StatusCode,
    routing::post,
};
use chrono::Utc;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use uuid::Uuid;

use wpmmcc_core_bus::{CallerContext, CommandBus, ProfileConfig};
use wpmmcc_protocol::{
    AppWorkflowSpec, CommandRequest, FadeAppType, PERSONAL_WORKSPACE_ID,
    WORKFLOW_DEFINITION_SCHEMA_VERSION, WorkflowDefinition, WorkflowEdge, WorkflowNode,
    WorkflowNodeKind, WorkflowTriggerSpec,
};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "wpmmcc-dev5-wf-apps-{label}-{}",
            Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn setup_bus(home: &Path, profile_name: &str) -> CommandBus {
    let profile = ProfileConfig::resolve_with_home(home, Some(profile_name));
    let bus = CommandBus::new(profile);
    let set_pw = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::VaultSetMasterPassword {
                current_passphrase: None,
                new_passphrase: format!("Dev5-Vault-{}", Uuid::new_v4().simple()),
                idle_lock_secs: Some(900),
            },
        )
        .await;
    assert!(set_pw.ok, "VaultSetMasterPassword failed: {:?}", set_pw.error);
    bus
}

fn mk_node(id: &str, kind: WorkflowNodeKind, config: Value, retry_count: u32) -> WorkflowNode {
    WorkflowNode {
        node_id: id.into(),
        kind,
        label: id.into(),
        position_x: 0.0,
        position_y: 0.0,
        config,
        timeout_secs: Some(30),
        retry_count,
    }
}

fn mk_edge(id: &str, source: &str, target: &str) -> WorkflowEdge {
    WorkflowEdge {
        edge_id: id.into(),
        source: source.into(),
        target: target.into(),
        source_handle: None,
        condition_expr: None,
    }
}

fn mk_wf(id: &str, nodes: Vec<WorkflowNode>, edges: Vec<WorkflowEdge>) -> WorkflowDefinition {
    let now = Utc::now().to_rfc3339();
    WorkflowDefinition {
        schema_version: WORKFLOW_DEFINITION_SCHEMA_VERSION,
        workflow_id: id.into(),
        workspace_id: PERSONAL_WORKSPACE_ID.into(),
        name: format!("Dev5 {id}"),
        description: "D18 workflow app execution test".into(),
        nodes,
        edges,
        triggers: vec![WorkflowTriggerSpec {
            trigger_id: "trig_manual".into(),
            kind: WorkflowNodeKind::TriggerManual,
            enabled: true,
            cron_expr: None,
            webhook_path: None,
            config: json!({}),
        }],
        target_execution_host: "local".into(),
        created_at: now.clone(),
        updated_at: now,
    }
}

fn webhook_child(id: &str, path: &str) -> WorkflowDefinition {
    mk_wf(
        id,
        vec![
            mk_node("trigger", WorkflowNodeKind::TriggerManual, json!({}), 0),
            mk_node(
                "call",
                WorkflowNodeKind::N8n,
                json!({
                    "webhook_url": format!("http://{ADDR_PLACEHOLDER}/{path}"),
                    "method": "POST",
                    "payload": { "from": id }
                }),
                0,
            ),
        ],
        vec![mk_edge("e1", "trigger", "call")],
    )
}

// Filled per-test through `render_webhook_child`; kept out of shared state on purpose.
const ADDR_PLACEHOLDER: &str = "__ADDR__";

fn render_webhook_child(id: &str, base_url: &str, path: &str) -> WorkflowDefinition {
    let mut wf = webhook_child(id, path);
    if let Some(obj) = wf.nodes[1].config.as_object_mut() {
        obj.insert(
            "webhook_url".to_string(),
            json!(format!("{base_url}/{path}")),
        );
    }
    wf
}

async fn save_workflow(bus: &CommandBus, wf: WorkflowDefinition) -> (String, String) {
    let res = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowSave { definition: wf },
        )
        .await;
    assert!(res.ok, "WorkflowSave failed: {:?}", res.error);
    let data = res.data.unwrap();
    (
        data["revision_id"].as_str().unwrap().to_string(),
        data["definition_sha256"].as_str().unwrap().to_string(),
    )
}

async fn register_workflow_app(
    bus: &CommandBus,
    app_id: &str,
    name: &str,
    workflow_id: &str,
    workflow_version: Option<&str>,
) {
    let res = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeAppRegisterTyped {
                app_id: Some(app_id.to_string()),
                workspace_id: PERSONAL_WORKSPACE_ID.into(),
                app_name: name.to_string(),
                app_type: FadeAppType::WorkflowApp,
                shortcut_spec: None,
                data_connection_spec: None,
                workflow_app_spec: Some(AppWorkflowSpec {
                    workflow_id: workflow_id.to_string(),
                    workflow_version: workflow_version.map(ToString::to_string),
                    trigger_mode: Some("manual".to_string()),
                    target_execution_host: Some("local".to_string()),
                    entrypoint: Some(format!("workflow://{workflow_id}")),
                }),
                target_host_id: Some("local".to_string()),
                host_port: None,
                source_template_id: None,
                source_project_id: None,
                workflow_node_descriptor: None,
            },
        )
        .await;
    assert!(res.ok, "FadeAppRegisterTyped failed: {:?}", res.error);
}

async fn trigger_sync(bus: &CommandBus, workflow_id: &str, inputs: Value) -> Value {
    let res = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowTrigger {
                workflow_id: workflow_id.to_string(),
                workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
                inputs,
                trigger_kind: Some("manual".into()),
            },
        )
        .await;
    assert!(res.ok, "WorkflowTrigger failed: {:?}", res.error);
    res.data.unwrap()
}

async fn run_status(bus: &CommandBus, run_id: &str) -> Value {
    let res = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowRunStatus {
                run_id: run_id.to_string(),
                workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
            },
        )
        .await;
    assert!(res.ok, "WorkflowRunStatus failed: {:?}", res.error);
    res.data.unwrap()
}

async fn wait_for_terminal(bus: &CommandBus, run_id: &str) -> Value {
    for _ in 0..200 {
        let data = run_status(bus, run_id).await;
        if matches!(data["status"].as_str(), Some("succeeded" | "failed" | "cancelled")) {
            return data;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("run {run_id} did not reach a terminal state");
}

#[tokio::test]
async fn workflow_app_nodes_use_bound_version_and_two_apps_stay_isolated() {
    let dir = TempDirGuard::new("bindings");
    let bus = setup_bus(&dir.0, "d18-bindings").await;

    let app = Router::new()
        .route(
            "/child-a-v1",
            post(|| async { AxumJson(json!({ "service": "A-v1" })) }),
        )
        .route(
            "/child-a-v2",
            post(|| async { AxumJson(json!({ "service": "A-v2" })) }),
        )
        .route(
            "/child-b",
            post(|| async { AxumJson(json!({ "service": "B-latest" })) }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let (rev_a_v1, _) = save_workflow(&bus, render_webhook_child("wf_child_a", &base_url, "child-a-v1")).await;
    let (rev_a_v2, _) = save_workflow(&bus, render_webhook_child("wf_child_a", &base_url, "child-a-v2")).await;
    assert_ne!(rev_a_v1, rev_a_v2);
    let (rev_b, _) = save_workflow(&bus, render_webhook_child("wf_child_b", &base_url, "child-b")).await;

    register_workflow_app(&bus, "fapp_wa", "Child A App", "wf_child_a", Some("1")).await;
    register_workflow_app(&bus, "fapp_wb", "Child B App", "wf_child_b", Some("1")).await;

    let parent = mk_wf(
        "wf_parent_isolated",
        vec![
            mk_node("trigger", WorkflowNodeKind::TriggerManual, json!({}), 0),
            mk_node(
                "app_a",
                WorkflowNodeKind::AppWorkflowApp,
                json!({
                    "app_id": "fapp_wa",
                    "workflow_id": "wf_child_a",
                    "workflow_version": "1"
                }),
                0,
            ),
            mk_node(
                "app_b",
                WorkflowNodeKind::AppWorkflowApp,
                json!({ "app_id": "fapp_wb" }),
                0,
            ),
        ],
        vec![
            mk_edge("e1", "trigger", "app_a"),
            mk_edge("e2", "app_a", "app_b"),
        ],
    );
    save_workflow(&bus, parent).await;
    let parent_data = trigger_sync(&bus, "wf_parent_isolated", json!({})).await;
    assert_eq!(parent_data["status"], json!("succeeded"), "{parent_data}");
    let logs = parent_data["node_logs"].as_array().unwrap();
    let log_a = logs.iter().find(|l| l["node_id"] == json!("app_a")).unwrap();
    let log_b = logs.iter().find(|l| l["node_id"] == json!("app_b")).unwrap();
    let out_a = &log_a["output"];
    let out_b = &log_b["output"];
    assert_eq!(out_a["workflow_id"], json!("wf_child_a"));
    assert_eq!(out_a["workflow_version"], json!("1"));
    assert_eq!(out_a["revision_id"], json!(&rev_a_v1));
    assert_eq!(out_a["output"]["body"]["service"], json!("A-v1"));
    assert_eq!(out_b["workflow_id"], json!("wf_child_b"));
    assert_eq!(out_b["revision_id"], json!(&rev_b));
    assert_eq!(out_b["output"]["body"]["service"], json!("B-latest"));
    assert_eq!(parent_data["final_output"]["output"]["body"]["service"], json!("B-latest"));
    let child_a_run_id = out_a["child_run_id"].as_str().unwrap().to_string();
    let child_b_run_id = out_b["child_run_id"].as_str().unwrap().to_string();
    assert_ne!(child_a_run_id, child_b_run_id);

    // Child run records preserve their own workflow + locked revision, and are visible in history.
    let child_a_run = run_status(&bus, &child_a_run_id).await;
    assert_eq!(child_a_run["workflow_id"], json!("wf_child_a"));
    assert_eq!(child_a_run["status"], json!("succeeded"));
    assert_eq!(child_a_run["revision_id"], json!(&rev_a_v1));
    let child_b_get = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowGet {
                workflow_id: "wf_child_b".into(),
                workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
                limit: None,
                offset: None,
            },
        )
        .await
        .data
        .unwrap();
    assert!(child_b_get["revisions"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["revision_id"] == json!(&rev_b)));
    assert!(child_b_get["runs"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["run_id"] == json!(&child_b_run_id)));

    // A missing bound version fails explicitly rather than falling back to latest.
    register_workflow_app(&bus, "fapp_missing_ver", "Missing Version", "wf_child_a", Some("99")).await;
    let bad_parent = mk_wf(
        "wf_parent_missing_version",
        vec![
            mk_node("trigger", WorkflowNodeKind::TriggerManual, json!({}), 0),
            mk_node(
                "bad",
                WorkflowNodeKind::AppWorkflowApp,
                json!({ "app_id": "fapp_missing_ver" }),
                0,
            ),
        ],
        vec![mk_edge("e1", "trigger", "bad")],
    );
    save_workflow(&bus, bad_parent).await;
    let bad_data = trigger_sync(&bus, "wf_parent_missing_version", json!({})).await;
    assert_eq!(bad_data["status"], json!("failed"));
    let bad_log = bad_data["node_logs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|l| l["node_id"] == json!("bad"))
        .unwrap();
    assert_eq!(bad_log["status"], json!("failed"));
    assert!(
        bad_log["error_message"]
            .as_str()
            .unwrap_or("")
            .contains("WORKFLOW_APP_VERSION_NOT_FOUND"),
        "missing version must surface explicit binding error: {bad_log}"
    );

    server.abort();
}

#[tokio::test]
async fn workflow_app_child_failure_and_cancellation_are_explicit() {
    let dir = TempDirGuard::new("failure-cancel");
    let bus = setup_bus(&dir.0, "d18-failure-cancel").await;

    let slow_started = Arc::new(AtomicBool::new(false));
    let slow_started_route = slow_started.clone();
    let slow_route = post(move || {
        let flag = slow_started_route.clone();
        async move {
            flag.store(true, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(1200)).await;
            AxumJson(json!({ "service": "slow-done" }))
        }
    });
    let fail_route = post(|| async {
        (
            StatusCode::BAD_REQUEST,
            AxumJson(json!({ "error": "intentional child failure" })),
        )
    });
    let app = Router::new()
        .route("/slow", slow_route)
        .route("/fail", fail_route);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    save_workflow(&bus, render_webhook_child("wf_child_fail", &base_url, "fail")).await;
    save_workflow(&bus, render_webhook_child("wf_child_slow", &base_url, "slow")).await;
    register_workflow_app(&bus, "fapp_fail", "Fail Child", "wf_child_fail", Some("1")).await;
    register_workflow_app(&bus, "fapp_slow", "Slow Child", "wf_child_slow", Some("1")).await;

    let parent_fail = mk_wf(
        "wf_parent_fail",
        vec![
            mk_node("trigger", WorkflowNodeKind::TriggerManual, json!({}), 0),
            mk_node(
                "fail_child",
                WorkflowNodeKind::AppWorkflowApp,
                json!({ "app_id": "fapp_fail" }),
                0,
            ),
        ],
        vec![mk_edge("e1", "trigger", "fail_child")],
    );
    save_workflow(&bus, parent_fail).await;
    let failed_data = trigger_sync(&bus, "wf_parent_fail", json!({})).await;
    assert_eq!(failed_data["status"], json!("failed"), "{failed_data}");
    let fail_log = failed_data["node_logs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|l| l["node_id"] == json!("fail_child"))
        .unwrap();
    assert_eq!(fail_log["status"], json!("failed"));
    assert!(
        fail_log["error_message"]
            .as_str()
            .unwrap_or("")
            .contains("wf_child_fail"),
        "parent error must name failed child workflow: {fail_log}"
    );
    let fail_child_get = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowGet {
                workflow_id: "wf_child_fail".into(),
                workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
                limit: None,
                offset: None,
            },
        )
        .await
        .data
        .unwrap();
    let failed_child_run = fail_child_get["runs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["status"] == json!("failed"))
        .expect("child failed run persisted");
    assert!(failed_child_run["error_message"].as_str().is_some());

    let parent_slow = mk_wf(
        "wf_parent_slow",
        vec![
            mk_node("trigger", WorkflowNodeKind::TriggerManual, json!({}), 0),
            mk_node(
                "slow_child",
                WorkflowNodeKind::AppWorkflowApp,
                json!({ "app_id": "fapp_slow" }),
                0,
            ),
        ],
        vec![mk_edge("e1", "trigger", "slow_child")],
    );
    save_workflow(&bus, parent_slow).await;
    let trig = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowTrigger {
                workflow_id: "wf_parent_slow".into(),
                workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
                inputs: json!({ "__async": true }),
                trigger_kind: Some("manual".into()),
            },
        )
        .await;
    assert!(trig.ok, "async trigger failed: {:?}", trig.error);
    let parent_run_id = trig.data.unwrap()["run_id"].as_str().unwrap().to_string();

    for _ in 0..100 {
        if slow_started.load(Ordering::SeqCst) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(slow_started.load(Ordering::SeqCst), "child slow node should start");

    let mut child_run_id: Option<String> = None;
    for _ in 0..80 {
        let child_get = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::WorkflowGet {
                    workflow_id: "wf_child_slow".into(),
                    workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
                    limit: None,
                    offset: None,
                },
            )
            .await
            .data
            .unwrap();
        if let Some(run) = child_get["runs"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["status"] == json!("running"))
        {
            child_run_id = run["run_id"].as_str().map(ToString::to_string);
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let child_run_id = child_run_id.expect("active child run should be recorded");
    let cancel_child = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowRunCancel {
                run_id: child_run_id.clone(),
                workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
            },
        )
        .await;
    assert!(cancel_child.ok, "child cancel failed: {:?}", cancel_child.error);
    assert_eq!(cancel_child.data.unwrap()["status"], json!("cancelled"));

    let final_parent = wait_for_terminal(&bus, &parent_run_id).await;
    assert_eq!(final_parent["status"], json!("cancelled"), "{final_parent}");
    let slow_log = final_parent["node_logs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|l| l["node_id"] == json!("slow_child"))
        .unwrap();
    assert_eq!(slow_log["status"], json!("cancelled"));
    assert!(
        slow_log["error_message"]
            .as_str()
            .unwrap_or("")
            .contains("cancelled"),
        "parent cancellation log must explain child cancellation: {slow_log}"
    );
    let final_child = run_status(&bus, &child_run_id).await;
    assert_eq!(final_child["status"], json!("cancelled"));

    server.abort();
}

#[tokio::test]
async fn workflow_app_recursion_self_and_mutual_cycles_are_detected() {
    let dir = TempDirGuard::new("cycles");
    let bus = setup_bus(&dir.0, "d18-cycles").await;

    // Self reference: workflow references a WorkflowApp bound back to itself.
    let self_wf = mk_wf(
        "wf_cycle_self",
        vec![
            mk_node("trigger", WorkflowNodeKind::TriggerManual, json!({}), 0),
            mk_node(
                "self_node",
                WorkflowNodeKind::AppWorkflowApp,
                json!({ "app_id": "fapp_cycle_self" }),
                0,
            ),
        ],
        vec![mk_edge("e1", "trigger", "self_node")],
    );
    save_workflow(&bus, self_wf).await;
    register_workflow_app(&bus, "fapp_cycle_self", "Self Cycle", "wf_cycle_self", None).await;
    let self_res = trigger_sync(&bus, "wf_cycle_self", json!({})).await;
    assert_eq!(self_res["status"], json!("failed"));
    let self_log = self_res["node_logs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|l| l["node_id"] == json!("self_node"))
        .unwrap();
    assert_eq!(self_log["status"], json!("failed"));
    assert!(
        self_log["error_message"]
            .as_str()
            .unwrap_or("")
            .contains("WORKFLOW_APP_RECURSION_DETECTED"),
        "self reference must surface recursion error: {self_log}"
    );

    // Mutual recursion A -> B -> A.
    let wf_a = mk_wf(
        "wf_cycle_a",
        vec![
            mk_node("trigger", WorkflowNodeKind::TriggerManual, json!({}), 0),
            mk_node(
                "to_b",
                WorkflowNodeKind::AppWorkflowApp,
                json!({ "app_id": "fapp_cycle_b" }),
                0,
            ),
        ],
        vec![mk_edge("e1", "trigger", "to_b")],
    );
    let wf_b = mk_wf(
        "wf_cycle_b",
        vec![
            mk_node("trigger", WorkflowNodeKind::TriggerManual, json!({}), 0),
            mk_node(
                "to_a",
                WorkflowNodeKind::AppWorkflowApp,
                json!({ "app_id": "fapp_cycle_a" }),
                0,
            ),
        ],
        vec![mk_edge("e1", "trigger", "to_a")],
    );
    save_workflow(&bus, wf_a).await;
    save_workflow(&bus, wf_b).await;
    register_workflow_app(&bus, "fapp_cycle_a", "Cycle A", "wf_cycle_a", None).await;
    register_workflow_app(&bus, "fapp_cycle_b", "Cycle B", "wf_cycle_b", None).await;

    let mutual_res = trigger_sync(&bus, "wf_cycle_a", json!({})).await;
    assert_eq!(mutual_res["status"], json!("failed"));
    let mutual_log = mutual_res["node_logs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|l| l["node_id"] == json!("to_b"))
        .unwrap();
    assert_eq!(mutual_log["status"], json!("failed"));
    assert!(
        mutual_log["error_message"]
            .as_str()
            .unwrap_or("")
            .contains("WORKFLOW_APP_RECURSION_DETECTED"),
        "mutual cycle must surface recursion error: {mutual_log}"
    );
    let b_get = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowGet {
                workflow_id: "wf_cycle_b".into(),
                workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
                limit: None,
                offset: None,
            },
        )
        .await
        .data
        .unwrap();
    let b_failed = b_get["runs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["status"] == json!("failed"))
        .expect("cycle child run should be persisted as failed");
    assert!(
        b_failed["error_message"]
            .as_str()
            .unwrap_or("")
            .contains("WORKFLOW_APP_RECURSION_DETECTED"),
        "child cycle failure should be explicit: {b_failed}"
    );
}
