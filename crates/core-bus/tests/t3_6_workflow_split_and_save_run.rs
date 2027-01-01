//! T3-6 (REQ-16) backend verification:
//! 1. WorkflowManage vs WorkflowRun strict permission split + capability reporting (`can_manage`, `can_run`, `can_save_and_run`).
//! 2. Atomic Save & Run requires BOTH `WorkflowManage` and `WorkflowRun`.
//! 3. 20 consecutive rapid "Save & Run" iterations ALWAYS execute the exact just-saved revision (`saved_revision_id == executed_revision_id == revision_id`).
//! 4. Publishing a workflow as a WorkflowApp preserves `workflow_id` + `workflow_version` back-link.

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use chrono::{Duration, Utc};
use ring::{
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair},
};
use serde_json::json;
use uuid::Uuid;
use wpmmcc_core_bus::{CallerContext, CommandBus, ProfileConfig};
use wpmmcc_protocol::{
    AppWorkflowSpec, CommandRequest, ErrorCode, FadeAction, FadeAppType, FadeConnectionState,
    FadeDeviceRecord, FadeLicenseState, FadeOrgMemberGrant, FadeWorkspace, FadeWorkspaceType,
    OrgOfflineLeasePayload, SignedOrgOfflineLease, WorkflowDefinition, WorkflowEdge, WorkflowNode,
    WorkflowNodeKind, WorkflowTriggerSpec,
};

struct TempDir(PathBuf);
impl TempDir {
    fn new(label: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "wpmmcc-t3-6-{label}-{}",
            Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn sample_workflow(ws_id: &str, wf_id: &str, iteration: usize) -> WorkflowDefinition {
    WorkflowDefinition {
        schema_version: 1,
        workflow_id: wf_id.into(),
        workspace_id: ws_id.into(),
        name: format!("Rapid Save & Run v{iteration}"),
        description: format!("Iteration {iteration} payload"),
        nodes: vec![
            WorkflowNode {
                node_id: "n_start".into(),
                kind: WorkflowNodeKind::TriggerManual,
                label: format!("Start {iteration}"),
                position_x: 0.0,
                position_y: 0.0,
                config: json!({}),
                timeout_secs: Some(30),
                retry_count: 0,
            },
            WorkflowNode {
                node_id: "n_cond".into(),
                kind: WorkflowNodeKind::Condition,
                label: format!("Condition {iteration}"),
                position_x: 200.0,
                position_y: 0.0,
                config: json!({
                    "expr": "true",
                    "iter": iteration,
                    "tag": format!("rev-marker-{iteration}")
                }),
                timeout_secs: Some(30),
                retry_count: 0,
            },
        ],
        edges: vec![WorkflowEdge {
            edge_id: "e1".into(),
            source: "n_start".into(),
            target: "n_cond".into(),
            source_handle: None,
            condition_expr: None,
        }],
        triggers: vec![WorkflowTriggerSpec {
            trigger_id: "trg_manual".into(),
            kind: WorkflowNodeKind::TriggerManual,
            enabled: true,
            cron_expr: None,
            webhook_path: None,
            config: json!({}),
        }],
        target_execution_host: "local".into(),
        created_at: "2026-12-30T00:00:00Z".into(),
        updated_at: "2026-12-30T00:00:00Z".into(),
    }
}

#[tokio::test]
async fn t3_6_rapid_20x_save_and_run_and_permission_split() {
    let dir = TempDir::new("wf-split");
    let home = dir.0.join("home");
    fs::create_dir_all(&home).unwrap();
    let cfg = ProfileConfig::resolve_with_home(&home, Some("t36"));
    let bus = CommandBus::new(cfg.clone());

    // 1. Rapid 20x atomic Save & Run in Personal workspace:
    // EVERY run MUST execute the EXACT newly saved revision!
    let mut seen_revs = BTreeSet::new();
    let mut last_rev = String::new();
    for iter in 1..=20 {
        let def = sample_workflow("personal", "wf_rapid_20", iter);
        let res = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::WorkflowTrigger {
                    workflow_id: "wf_rapid_20".into(),
                    workspace_id: Some("personal".into()),
                    inputs: json!({
                        "__save_definition": def,
                    }),
                    trigger_kind: Some("manual".into()),
                },
            )
            .await;
        assert!(res.ok, "iteration {iter} Save & Run failed: {:?}", res.error);
        let data = res.data.unwrap();
        let saved_rev = data["saved_revision_id"].as_str().unwrap().to_string();
        let exec_rev = data["executed_revision_id"].as_str().unwrap().to_string();
        let rev_id = data["revision_id"].as_str().unwrap().to_string();
        assert_eq!(saved_rev, exec_rev, "iter {iter}: executed rev must equal saved rev");
        assert_eq!(saved_rev, rev_id, "iter {iter}: revision_id mismatch");
        assert_eq!(data["revision_number"].as_u64(), Some(iter as u64));
        assert!(
            seen_revs.insert(saved_rev.clone()),
            "iter {iter}: revision_id must be unique"
        );
        last_rev = saved_rev;
    }
    assert_eq!(seen_revs.len(), 20);

    // Publish existing workflow as a Workflow App and confirm source workflow & revision back-link!
    let pub_app = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeAppRegisterTyped {
                app_id: None,
                workspace_id: "personal".into(),
                app_name: "Rapid 20 Workflow App".into(),
                app_type: FadeAppType::WorkflowApp,
                shortcut_spec: None,
                data_connection_spec: None,
                workflow_app_spec: Some(AppWorkflowSpec {
                    workflow_id: "wf_rapid_20".into(),
                    workflow_version: Some(last_rev.clone()),
                    trigger_mode: Some("manual".into()),
                    target_execution_host: Some("local".into()),
                    entrypoint: Some("workflow://wf_rapid_20".into()),
                }),
                target_host_id: None,
                host_port: None,
                source_template_id: None,
                source_project_id: None,
                workflow_node_descriptor: None,
            },
        )
        .await;
    assert!(pub_app.ok, "publish workflow app failed: {:?}", pub_app.error);
    let spec = &pub_app.data.unwrap()["application"]["workflow_app_spec"];
    assert_eq!(spec["workflow_id"], "wf_rapid_20");
    assert_eq!(spec["workflow_version"], last_rev);

    // 2. Org workspace permission split:
    // Seed an Org workspace with 1 saved workflow, then test:
    // (a) WorkflowManage ONLY -> can save, CANNOT run, CANNOT Save & Run
    // (b) WorkflowRun ONLY    -> CANNOT save, CAN run published, CANNOT Save & Run
    // (c) BOTH                -> can save, run, and Save & Run
    let org_ws_id = "org_ws_inst36_org36";
    let reg_path = cfg.data_dir.join("fade").join("workspaces_registry.json");
    let mut reg_val: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&reg_path).unwrap()).unwrap();
    let dev_id = reg_val["device_id"].as_str().unwrap().to_string();

    let ws = FadeWorkspace {
        workspace_id: org_ws_id.into(),
        workspace_type: FadeWorkspaceType::Organization,
        display_name: "Workflow Split Org".into(),
        organization_id: Some("org36".into()),
        org_instance_id: Some("inst36".into()),
        org_server_url: Some("http://127.0.0.1:1".into()),
        department_id: None,
        active_member_id: Some("mem_wf".into()),
        active_member_login: Some("wf_user".into()),
        active_role_id: Some("role_custom".into()),
        active_role_name: Some("Custom".into()),
        device_id: dev_id.clone(),
        connection_state: FadeConnectionState::ActiveOnline,
        license_state: FadeLicenseState::Active,
        offline_allowed: true,
        offline_lease_expires_at: Some("2099-01-01T00:00:00Z".into()),
        policy_version: 1,
        updated_at: "2026-12-30T00:00:00Z".into(),
    };
    let dev_rec = FadeDeviceRecord {
        device_id: dev_id.clone(),
        organization_id: "org36".into(),
        member_id: "mem_wf".into(),
        device_label: "Workstation".into(),
        platform_os: "linux".into(),
        status: "active".into(),
        local_exec_authorized: true,
        offline_lease_allowed: true,
        offline_lease_ttl_hours: 24,
        last_seen_at: "2026-12-30T00:00:00Z".into(),
    };
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let org_kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let org_pub_b64 = B64.encode(org_kp.public_key().as_ref());
    reg_val["workspaces"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::to_value(&ws).unwrap());
    reg_val["device_records"] = json!({ org_ws_id: dev_rec });
    reg_val["org_pubkeys"] = json!({ org_ws_id: org_pub_b64 });

    let set_actions = |reg_val: &mut serde_json::Value, actions: Vec<FadeAction>| {
        let mut grant = FadeOrgMemberGrant {
            member_id: "mem_wf".into(),
            organization_id: "org36".into(),
            org_instance_id: "inst36".into(),
            login_handle: "wf_user".into(),
            display_name: "WF User".into(),
            role_id: "role_custom".into(),
            role_name: "Custom".into(),
            department_id: None,
            status: "active".into(),
            extra_actions: actions.clone(),
            denied_actions: vec![],
            effective_actions: vec![],
            granted_project_ids: vec![],
            export_authorized_project_ids: vec![],
            granted_host_ids: vec![],
            granted_app_ids: vec![],
            granted_container_ids: vec![],
            authorized_device_ids: vec![dev_id.clone()],
            policy_version: 1,
            updated_at: "2026-12-30T00:00:00Z".into(),
        };
        grant.recompute_effective_actions(&[]);
        let now = Utc::now();
        let issued_at = (now - Duration::minutes(5)).to_rfc3339();
        let expires_at = (now + Duration::hours(12)).to_rfc3339();
        let lease = SignedOrgOfflineLease::sign_with_keypair(
            OrgOfflineLeasePayload {
                lease_id: "lease_t36".into(),
                org_instance_id: "inst36".into(),
                organization_id: "org36".into(),
                workspace_id: org_ws_id.into(),
                member_id: "mem_wf".into(),
                device_id: dev_id.clone(),
                allowed_actions: actions,
                granted_project_ids: vec![],
                granted_app_ids: vec![],
                policy_version: 1,
                issued_at,
                expires_at: expires_at.clone(),
            },
            &org_kp,
        )
        .unwrap();
        if let Some(ws_obj) = reg_val["workspaces"]
            .as_array_mut()
            .and_then(|arr| arr.iter_mut().find(|w| w["workspace_id"] == org_ws_id))
        {
            ws_obj["offline_lease_expires_at"] = json!(expires_at);
        }
        reg_val["member_grants"] = json!({ org_ws_id: grant });
        reg_val["offline_leases"] = json!({ org_ws_id: lease });
        fs::write(&reg_path, serde_json::to_string_pretty(&reg_val).unwrap()).unwrap();
    };

    // (a) Manage-only: save succeeds, trigger fails, atomic save-and-run fails
    set_actions(&mut reg_val, vec![FadeAction::WorkflowManage]);
    let list_m = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowList {
                workspace_id: Some(org_ws_id.into()),
                limit: None,
                offset: None,
            },
        )
        .await;
    assert!(list_m.ok, "{:?}", list_m.error);
    let caps_m = &list_m.data.unwrap()["capabilities"];
    assert_eq!(caps_m["can_manage"], true);
    assert_eq!(caps_m["can_run"], false);
    assert_eq!(caps_m["can_save_and_run"], false);

    let save_ok = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowSave {
                definition: sample_workflow(org_ws_id, "wf_org_1", 1),
            },
        )
        .await;
    assert!(save_ok.ok, "manage-only should be able to save: {:?}", save_ok.error);

    let run_denied = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowTrigger {
                workflow_id: "wf_org_1".into(),
                workspace_id: Some(org_ws_id.into()),
                inputs: json!({}),
                trigger_kind: Some("manual".into()),
            },
        )
        .await;
    assert!(!run_denied.ok);
    assert_eq!(run_denied.error.unwrap().code, ErrorCode::AuthScopeViolation);

    // (b) Run-only: save fails, atomic save-and-run fails, regular trigger succeeds!
    set_actions(&mut reg_val, vec![FadeAction::WorkflowRun]);
    let list_r = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowList {
                workspace_id: Some(org_ws_id.into()),
                limit: None,
                offset: None,
            },
        )
        .await;
    assert!(list_r.ok);
    let caps_r = &list_r.data.unwrap()["capabilities"];
    assert_eq!(caps_r["can_manage"], false);
    assert_eq!(caps_r["can_run"], true);
    assert_eq!(caps_r["can_save_and_run"], false);

    let save_denied = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowSave {
                definition: sample_workflow(org_ws_id, "wf_org_1", 2),
            },
        )
        .await;
    assert!(!save_denied.ok);
    assert_eq!(save_denied.error.unwrap().code, ErrorCode::AuthScopeViolation);

    let save_and_run_denied = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowTrigger {
                workflow_id: "wf_org_1".into(),
                workspace_id: Some(org_ws_id.into()),
                inputs: json!({ "__save_definition": sample_workflow(org_ws_id, "wf_org_1", 2) }),
                trigger_kind: Some("manual".into()),
            },
        )
        .await;
    assert!(!save_and_run_denied.ok);
    assert_eq!(
        save_and_run_denied.error.unwrap().code,
        ErrorCode::AuthScopeViolation
    );

    let run_ok = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowTrigger {
                workflow_id: "wf_org_1".into(),
                workspace_id: Some(org_ws_id.into()),
                inputs: json!({}),
                trigger_kind: Some("manual".into()),
            },
        )
        .await;
    assert!(run_ok.ok, "run-only must be able to trigger published workflow: {:?}", run_ok.error);

    // (c) Both Manage & Run: atomic Save & Run succeeds!
    set_actions(
        &mut reg_val,
        vec![FadeAction::WorkflowManage, FadeAction::WorkflowRun],
    );
    let both_ok = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowTrigger {
                workflow_id: "wf_org_1".into(),
                workspace_id: Some(org_ws_id.into()),
                inputs: json!({ "__save_definition": sample_workflow(org_ws_id, "wf_org_1", 3) }),
                trigger_kind: Some("manual".into()),
            },
        )
        .await;
    assert!(both_ok.ok, "manage+run must succeed on Save & Run: {:?}", both_ok.error);
    let both_data = both_ok.data.unwrap();
    assert_eq!(both_data["saved_revision_id"], both_data["executed_revision_id"]);
}
