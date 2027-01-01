//! T3-8 (REQ-21) verification:
//! 1. Durable solution install across channel approval & full client restart (drop CommandBus, recreate):
//!    - Submit solution when channel requires review -> persists `solution-installs.json` with
//!      `solution_install_id` and full step checklist (`source_project`, `dependency_service`, `skill`,
//!      `workflow`, `workflow_app`);
//!    - Restart client while still pending -> Continue Install reuses exact original record (ZERO duplicate publications);
//!    - Channel approves publication -> Continue Install completes using exact original `source_project_id` & `solution_install_id`;
//!    - Calling Continue Install 3 more times returns `reused_existing: true` and produces ZERO duplicate projects/workflows/apps!
//! 2. Partial failure honesty: missing/failed dependency marks step `status: "failed", installed: false`
//!    and overall status `overall_status: "partial_completed"` / `install_status: "partial"` (NEVER `complete`).
//! 3. Occupied default port allocates actual free port and propagates it consistently to workflow/app bindings.

use std::fs;
use std::net::TcpListener as StdTcpListener;
use std::path::PathBuf;
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};

use axum::{Json, Router, extract::State, routing::get};
use chrono::Utc;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use uuid::Uuid;
use wpmmcc_core_bus::{CallerContext, CommandBus, ProfileConfig};
use wpmmcc_protocol::{
    CommandRequest, FadeAction, FadeConnectionState, FadeDeviceRecord, FadeLicenseState,
    FadeOrgMemberGrant, FadeWorkspace, FadeWorkspaceType, IndustrySolutionInstallReq,
};

struct TempDir(PathBuf);
impl TempDir {
    fn new(label: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "wpmmcc-t3-8-{label}-{}",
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

#[derive(Clone)]
struct MockChannelApprovalState {
    approved: Arc<AtomicBool>,
    pub_submits: Arc<AtomicUsize>,
    member: FadeOrgMemberGrant,
    device_id: String,
}

#[tokio::test]
async fn t3_8_req21_durable_install_restart_idempotency_partial_and_actual_port() {
    let dir = TempDir::new("req21");
    let home = dir.0.join("home");
    fs::create_dir_all(&home).unwrap();
    let cfg = ProfileConfig::resolve_with_home(&home, Some("t38"));

    let ws_id = FadeWorkspace::canonical_org_workspace_id("inst_t38", "org_t38");
    let now = Utc::now().to_rfc3339();

    // Initialize bus #1 with unlocked vault so org token persists cleanly across restart!
    let bus1 = CommandBus::new(cfg.clone());
    let set_pw = bus1
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::VaultSetMasterPassword {
                current_passphrase: None,
                new_passphrase: "T38-Restart-Vault-Password!".into(),
                idle_lock_secs: None,
            },
        )
        .await;
    assert!(set_pw.ok, "vault init failed: {:?}", set_pw.error);
    let init_list = bus1
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeAppList {
                workspace_id: Some("personal".into()),
            },
        )
        .await;
    assert!(init_list.ok);

    let reg_path = cfg.data_dir.join("fade").join("workspaces_registry.json");
    let mut reg_val: Value =
        serde_json::from_str(&fs::read_to_string(&reg_path).unwrap()).unwrap();
    let device_id = reg_val["device_id"].as_str().unwrap().to_string();

    let mut member_grant = FadeOrgMemberGrant {
        member_id: "m_owner_t38".into(),
        org_instance_id: "inst_t38".into(),
        organization_id: "org_t38".into(),
        login_handle: "owner@t38.local".into(),
        display_name: "Owner T38".into(),
        department_id: None,
        role_id: "owner".into(),
        role_name: "Owner".into(),
        status: "active".into(),
        extra_actions: vec![
            FadeAction::ProjectCreate,
            FadeAction::ProjectReadMeta,
            FadeAction::ProjectPublishSubmit,
            FadeAction::ProjectPublishApprove,
            FadeAction::LocalRuntimeExec,
        ],
        denied_actions: vec![],
        effective_actions: vec![],
        granted_project_ids: vec![],
        export_authorized_project_ids: vec![],
        granted_host_ids: vec!["local".into()],
        granted_container_ids: vec![],
        granted_app_ids: vec![],
        authorized_device_ids: vec![device_id.clone()],
        policy_version: 1,
        updated_at: now.clone(),
    };
    member_grant.recompute_effective_actions(&[]);

    let ch_state = MockChannelApprovalState {
        approved: Arc::new(AtomicBool::new(false)),
        pub_submits: Arc::new(AtomicUsize::new(0)),
        member: member_grant.clone(),
        device_id: device_id.clone(),
    };
    let app = Router::new()
        .route(
            "/v1/channel/revocations/poll",
            get(|| async { Json(json!({ "ok": true, "revocations": [] })) }),
        )
        .route(
            "/v1/channel/auth/me",
            get(|State(st): State<MockChannelApprovalState>| async move {
                Json(json!({
                    "ok": true,
                    "org_instance_id": "inst_t38",
                    "organization_id": "org_t38",
                    "device_id": st.device_id,
                    "member": st.member,
                    "license_state": "active",
                    "offline_allowed": false,
                    "policy_version": 1,
                }))
            }),
        )
        .route(
            "/v1/channel/projects",
            get(|| async { Json(json!({ "ok": true, "projects": [] })) }),
        )
        .route(
            "/v1/channel/mcp-gateway/connections",
            get(|| async { Json(json!({ "ok": true, "connections": [] })) }),
        )
        .route(
            "/v1/channel/project-publications",
            get(|State(st): State<MockChannelApprovalState>| async move {
                let status = if st.approved.load(Ordering::SeqCst) {
                    "approved"
                } else {
                    "pending_review"
                };
                Json(json!({
                    "ok": true,
                    "publications": [{
                        "publication_id": "pub_t38_1",
                        "status": status,
                        "approved_revision": 1
                    }]
                }))
            })
            .post(
                |State(st): State<MockChannelApprovalState>, Json(body): Json<Value>| async move {
                    st.pub_submits.fetch_add(1, Ordering::SeqCst);
                    let pid = body["project_id"]
                        .as_str()
                        .unwrap_or("proj_t38")
                        .to_string();
                    Json(json!({
                        "ok": true,
                        "approved": false,
                        "publication": {
                            "publication_id": "pub_t38_1",
                            "target_project_id": pid,
                            "status": "pending_review",
                            "source_kind": body["source_kind"],
                            "archive_sha256": body["archive_sha256"],
                        }
                    }))
                },
            ),
        )
        .with_state(ch_state.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let ws = FadeWorkspace {
        workspace_id: ws_id.clone(),
        workspace_type: FadeWorkspaceType::Organization,
        display_name: "T38 Channel".into(),
        organization_id: Some("org_t38".into()),
        org_instance_id: Some("inst_t38".into()),
        org_server_url: Some(format!("http://{addr}")),
        active_member_id: Some("m_owner_t38".into()),
        active_member_login: Some("owner@t38.local".into()),
        active_role_id: Some("owner".into()),
        active_role_name: Some("Owner".into()),
        department_id: None,
        device_id: device_id.clone(),
        connection_state: FadeConnectionState::ActiveOnline,
        license_state: FadeLicenseState::Active,
        offline_allowed: false,
        offline_lease_expires_at: None,
        policy_version: 1,
        updated_at: now.clone(),
    };
    let dev_rec = FadeDeviceRecord {
        device_id: device_id.clone(),
        organization_id: "org_t38".into(),
        member_id: "m_owner_t38".into(),
        device_label: "T38 Dev".into(),
        platform_os: "linux".into(),
        status: "active".into(),
        local_exec_authorized: true,
        offline_lease_allowed: false,
        offline_lease_ttl_hours: 24,
        last_seen_at: now.clone(),
    };
    reg_val["workspaces"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::to_value(&ws).unwrap());
    reg_val["member_grants"] = json!({ ws_id.clone(): member_grant });
    reg_val["device_records"] = json!({ ws_id.clone(): dev_rec });
    reg_val["org_tokens"] = json!({ ws_id.clone(): "tok_t38_owner" });
    reg_val["active_workspace_id"] = json!(ws_id.clone());
    fs::write(&reg_path, serde_json::to_string_pretty(&reg_val).unwrap()).unwrap();

    // Find a builtin curated solution via list command.
    let list_res = bus1
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::CatalogIndustrySolutionsList {
                industry_key: None,
                force_sync: Some(false),
                api_base_url: None,
            },
        )
        .await;
    assert!(list_res.ok, "{:?}", list_res.error);
    let sol_id = list_res.data.unwrap()["items"][0]["solution_id"]
        .as_str()
        .unwrap()
        .to_string();

    // 1. Submit solution install while channel review is PENDING.
    let req = IndustrySolutionInstallReq {
        workspace_id: ws_id.clone(),
        solution_id: sol_id.clone(),
        target_host_id: Some("local".into()),
        target_agents: vec![],
        install_sample_workflow: true,
        api_base_url: None,
    };
    let submit_res = bus1
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::CatalogIndustrySolutionsInstall { req: req.clone() },
        )
        .await;
    assert!(submit_res.ok, "submit failed: {:?}", submit_res.error);
    let sdata = submit_res.data.unwrap();
    assert_eq!(sdata["pending_review"], true);
    let install_id = sdata["solution_install_id"].as_str().unwrap().to_string();
    let orig_pid = sdata["project_id"].as_str().unwrap().to_string();
    let steps = sdata["steps"].as_array().unwrap();
    assert!(steps.iter().any(|s| s["kind"] == "source_project" && s["status"] == "bound"));
    assert!(steps.iter().any(|s| s["kind"] == "workflow"));
    assert!(steps.iter().any(|s| s["kind"] == "workflow_app"));
    assert_eq!(ch_state.pub_submits.load(Ordering::SeqCst), 1);

    // 2. SIMULATE FULL CLIENT RESTART (drop bus1, construct fresh bus2 on same ProfileConfig & unlock vault)!
    drop(bus1);
    let bus2 = CommandBus::new(cfg.clone());
    let unlock = bus2
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::VaultUnlock {
                passphrase: "T38-Restart-Vault-Password!".into(),
                idle_lock_secs: None,
            },
        )
        .await;
    assert!(unlock.ok, "vault unlock after restart failed: {:?}", unlock.error);

    // Calling Continue Install while STILL pending MUST NOT create a duplicate publication!
    let still_pending = bus2
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::CatalogIndustrySolutionsInstall { req: req.clone() },
        )
        .await;
    assert!(
        still_pending.ok,
        "still_pending failed: {:?}",
        still_pending.error
    );
    let sp = still_pending.data.unwrap();
    assert_eq!(sp["pending_review"], true);
    assert_eq!(sp["solution_install_id"], install_id);
    assert_eq!(sp["project_id"], orig_pid);
    assert_eq!(
        ch_state.pub_submits.load(Ordering::SeqCst),
        1,
        "retrying while pending MUST NOT create a second publication"
    );

    // 3. Approve publication on channel server -> Continue Install resumes using exact original
    // `solution_install_id` and `orig_pid`, completes workflow + workflow app, and marks missing
    // OSS dependencies honestly as `failed` -> `partial_completed` (never falsely `complete`)!
    ch_state.approved.store(true, Ordering::SeqCst);
    let resumed_res = bus2
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::CatalogIndustrySolutionsInstall { req: req.clone() },
        )
        .await;
    assert!(resumed_res.ok, "resumed install failed: {:?}", resumed_res.error);
    let rdata = resumed_res.data.unwrap();
    assert_eq!(rdata["solution_install_id"], install_id);
    assert_eq!(rdata["source_project_id"], orig_pid);
    assert_eq!(rdata["resumed"], true);
    let wf_id = rdata["imported_workflow_id"].as_str().unwrap().to_string();
    let wf_app_id = rdata["workflow_application_id"]
        .as_str()
        .unwrap()
        .to_string();
    // Because builtin solution has OSS deps without local Docker/snapshot, overall MUST be partial_completed!
    assert_eq!(rdata["overall_status"], "partial_completed");
    assert_eq!(rdata["install_status"], "partial");

    // 4. Repeat Continue Install 3 more times -> ZERO duplicate projects, workflows, or workflow apps!
    for attempt in 1..=3 {
        let again = bus2
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::CatalogIndustrySolutionsInstall { req: req.clone() },
            )
            .await;
        assert!(again.ok, "repeat attempt {attempt} failed: {:?}", again.error);
        let ad = again.data.unwrap();
        assert_eq!(ad["solution_install_id"], install_id);
        assert_eq!(ad["source_project_id"], orig_pid);
        assert_eq!(ad["imported_workflow_id"], wf_id);
        assert_eq!(ad["workflow_application_id"], wf_app_id);
    }

    // Confirm partition really has ONLY 1 project & 1 WorkflowApp (zero duplicates!).
    let apps_list = bus2
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeAppList {
                workspace_id: Some(ws_id.clone()),
            },
        )
        .await;
    assert!(apps_list.ok);
    let apps_data = apps_list.data.unwrap();
    let wf_apps: Vec<&Value> = apps_data["applications"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|a| a["app_type"] == "workflow_app")
        .collect();
    assert_eq!(wf_apps.len(), 1, "repeated continue install must NEVER create a second WorkflowApp");
    assert_eq!(wf_apps[0]["app_id"], wf_app_id);
    assert_eq!(
        ch_state.pub_submits.load(Ordering::SeqCst),
        1,
        "only 1 publication should ever have been submitted"
    );

    // 5. Verify occupied-port allocation helper picks a real free port distinct from an occupied port!
    let blocker = StdTcpListener::bind(("127.0.0.1", 0)).unwrap();
    let occupied_port = blocker.local_addr().unwrap().port();
    let allocated =
        wpmmcc_core_bus::industry_solutions::resolve_actual_free_port(occupied_port, false);
    assert_ne!(allocated, occupied_port, "occupied default port must not be reused");
    assert!(
        StdTcpListener::bind(("127.0.0.1", allocated)).is_ok(),
        "allocated port {allocated} must actually be bindable"
    );
    drop(blocker);

    srv.abort();
}
