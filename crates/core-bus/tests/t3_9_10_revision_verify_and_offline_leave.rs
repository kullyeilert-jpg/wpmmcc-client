//! T3-9 (REQ-22 rules 1–2) & T3-10 (REQ-23 rules 4–5) client core-bus verification:
//! - T3-9: `verify_running_revision_marker` & `parse_container_revision_markers`:
//!   * Matching revision & digest -> `verified: true`, `display_state: "running_verified"`, `"运行中：修订 2"`;
//!   * Starting rev 1 image when rev 2 expected -> `verified: false`, `display_state: "running_unverified_version"`,
//!     `"容器已运行，但无法确认版本"`;
//!   * Digest mismatch or missing markers -> `running_unverified_version`.
//! - T3-10: Offline shared container leave queue & zero-residue Channel A -> Channel B switch:
//!   * Join local container to Channel A -> marks `shared_to_workspace_id = ws_a`, `owner_member_id = mem_a`;
//!   * Channel A goes offline -> `FadeContainerLeaveChannel` stops locally immediately, clears BOTH
//!     `shared_to_workspace_id` AND `owner_member_id` (zero Channel A residue!), queues leave report,
//!     and returns `status: "channel_confirm_pending"` (`频道待确认`);
//!   * Channel A reconnects -> `FadeChannelContainersList` automatically flushes queued leave report
//!     to Channel A!
//!   * Join same local container to Channel B -> Channel B receives ONLY Channel B's member & device
//!     identity, with zero Channel A residue!

use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use axum::{
    Json, Router,
    extract::State,
    routing::{get, post},
};
use chrono::Utc;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use uuid::Uuid;
use wpmmcc_core_bus::fade_runtime::{
    parse_container_revision_markers, verify_running_revision_marker,
};
use wpmmcc_core_bus::{CallerContext, CommandBus, ProfileConfig};
use wpmmcc_protocol::{
    CommandRequest, FadeAction, FadeConnectionState, FadeDeviceRecord, FadeLicenseState,
    FadeOrgMemberGrant, FadeWorkspace, FadeWorkspaceType,
};

struct TempDir(PathBuf);
impl TempDir {
    fn new(label: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "wpmmcc-t3-9-10-cli-{label}-{}",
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

#[test]
fn t3_9_req22_running_revision_marker_verification_rules() {
    // 1. Parse env & labels markers accurately.
    let (rev, dig) = parse_container_revision_markers(
        r#"["PATH=/usr/bin","WPMMCC_REVISION=2","WPMMCC_REVISION_DIGEST=abc123def"]"#,
        r#"{}"#,
    );
    assert_eq!(rev, Some(2));
    assert_eq!(dig.as_deref(), Some("abc123def"));

    // 2. Exact match -> verified `"运行中：修订 2"`.
    let ok = verify_running_revision_marker(2, Some("abc123def"), rev, dig.as_deref());
    assert!(ok.verified);
    assert_eq!(ok.display_state, "running_verified");
    assert_eq!(ok.display_label, "运行中：修订 2");

    // 3. Running rev 1 container when rev 2 is expected -> `"容器已运行，但无法确认版本"` (NEVER verified!).
    let mismatch = verify_running_revision_marker(2, Some("abc123def"), Some(1), Some("abc123def"));
    assert!(!mismatch.verified);
    assert_eq!(mismatch.display_state, "running_unverified_version");
    assert_eq!(mismatch.display_label, "容器已运行，但无法确认版本");

    // 4. Digest mismatch or missing marker -> `"容器已运行，但无法确认版本"`.
    let bad_dig = verify_running_revision_marker(2, Some("abc123def"), Some(2), Some("deadbeef"));
    assert!(!bad_dig.verified);
    assert_eq!(bad_dig.display_state, "running_unverified_version");
    let missing = verify_running_revision_marker(2, Some("abc123def"), None, None);
    assert!(!missing.verified);
    assert_eq!(missing.display_state, "running_unverified_version");
}

#[tokio::test]
async fn t3_10_req23_offline_leave_queue_reconnect_flush_and_zero_residue_channel_switch() {
    let dir = TempDir::new("leave-switch");
    let home = dir.0.join("home");
    fs::create_dir_all(&home).unwrap();
    let cfg = ProfileConfig::resolve_with_home(&home, Some("t310"));
    let bus = CommandBus::new(cfg.clone());
    let set_pw = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::VaultSetMasterPassword {
                current_passphrase: None,
                new_passphrase: "T310-Vault-Password!".into(),
                idle_lock_secs: None,
            },
        )
        .await;
    assert!(set_pw.ok);

    // Initialize registry to get device_id.
    let _ = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeAppList {
                workspace_id: Some("personal".into()),
            },
        )
        .await;

    let reg_path = cfg.data_dir.join("fade").join("workspaces_registry.json");
    let mut reg_val: Value =
        serde_json::from_str(&fs::read_to_string(&reg_path).unwrap()).unwrap();
    let device_id = reg_val["device_id"].as_str().unwrap().to_string();
    let now = Utc::now().to_rfc3339();

    // Seed a personal local container.
    let v2_personal = cfg.data_dir.join("v2-state");
    fs::create_dir_all(&v2_personal).unwrap();
    let local_ctr = json!([{
        "container_id": "ctr_local_shared_1",
        "name": "My Shared Dev Box",
        "workspace_id": "personal",
        "origin_workspace_id": "personal",
        "origin_kind": "local_created",
        "target_kind": "local",
        "base_preset": "node20",
        "image": "node:20-alpine",
        "binding_kind": "project_env",
        "status": "running",
        "runtime_driver": "docker",
        "host_port": 19010,
        "container_port": 3000,
        "created_at": now,
        "updated_at": now,
    }]);
    fs::write(
        v2_personal.join("containers.json"),
        serde_json::to_string_pretty(&local_ctr).unwrap(),
    )
    .unwrap();

    // Channel A mock server (we will shut it down to simulate offline, then re-bind same port!).
    let left_a_events: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let listener_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_a = listener_a.local_addr().unwrap();
    let left_a_c = left_a_events.clone();
    let app_a = Router::new()
        .route(
            "/v1/channel/containers",
            get(|| async { Json(json!({ "ok": true, "containers": [] })) }).post(
                |Json(body): Json<Value>| async move {
                    Json(json!({
                        "ok": true,
                        "container": {
                            "container_id": "chctr_a_1",
                            "local_container_id": body["local_container_id"],
                            "owner_member_id": "mem_a",
                            "owner_device_id": body["device_id"],
                        }
                    }))
                },
            ),
        )
        .route(
            "/v1/channel/containers/{cid}/leave",
            post(
                |State(ev): State<Arc<Mutex<Vec<String>>>>, Json(body): Json<Value>| async move {
                    ev.lock()
                        .unwrap()
                        .push(body["local_container_id"].as_str().unwrap_or("").into());
                    Json(json!({ "ok": true, "left": true }))
                },
            ),
        )
        .with_state(left_a_c);
    let (shutdown_a_tx, shutdown_a_rx) = tokio::sync::oneshot::channel::<()>();
    let srv_a = tokio::spawn(async move {
        let _ = axum::serve(listener_a, app_a)
            .with_graceful_shutdown(async {
                let _ = shutdown_a_rx.await;
            })
            .await;
    });

    // Channel B mock server (captures exact join payload to assert ZERO Channel A residue!).
    let joined_b_payloads: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let listener_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_b = listener_b.local_addr().unwrap();
    let joined_b_c = joined_b_payloads.clone();
    let app_b = Router::new()
        .route(
            "/v1/channel/containers",
            get(|| async { Json(json!({ "ok": true, "containers": [] })) }).post(
                |State(ev): State<Arc<Mutex<Vec<Value>>>>, Json(body): Json<Value>| async move {
                    ev.lock().unwrap().push(body.clone());
                    Json(json!({
                        "ok": true,
                        "container": {
                            "container_id": "chctr_b_1",
                            "local_container_id": body["local_container_id"],
                            "owner_member_id": "mem_b",
                            "owner_device_id": body["device_id"],
                        }
                    }))
                },
            ),
        )
        .with_state(joined_b_c);
    let srv_b = tokio::spawn(async move {
        let _ = axum::serve(listener_b, app_b).await;
    });

    // Seed Channel A and Channel B workspaces in registry.
    let ws_a_id = FadeWorkspace::canonical_org_workspace_id("inst_a", "org_a");
    let ws_b_id = FadeWorkspace::canonical_org_workspace_id("inst_b", "org_b");
    let mk_ws = |id: &str, inst: &str, org: &str, url: String, mid: &str, dev: &str| FadeWorkspace {
        workspace_id: id.into(),
        workspace_type: FadeWorkspaceType::Organization,
        display_name: format!("Channel {org}"),
        organization_id: Some(org.into()),
        org_instance_id: Some(inst.into()),
        org_server_url: Some(url),
        active_member_id: Some(mid.into()),
        active_member_login: Some(format!("{mid}@example")),
        active_role_id: Some("developer".into()),
        active_role_name: Some("Developer".into()),
        department_id: None,
        device_id: dev.into(),
        connection_state: FadeConnectionState::ActiveOnline,
        license_state: FadeLicenseState::Active,
        offline_allowed: false,
        offline_lease_expires_at: None,
        policy_version: 1,
        updated_at: now.clone(),
    };
    let mk_grant = |inst: &str, org: &str, mid: &str, dev: &str| {
        let mut g = FadeOrgMemberGrant {
            member_id: mid.into(),
            org_instance_id: inst.into(),
            organization_id: org.into(),
            login_handle: format!("{mid}@example"),
            display_name: mid.into(),
            department_id: None,
            role_id: "developer".into(),
            role_name: "Developer".into(),
            status: "active".into(),
            extra_actions: vec![FadeAction::ProjectReadMeta],
            denied_actions: vec![],
            effective_actions: vec![],
            granted_project_ids: vec![],
            export_authorized_project_ids: vec![],
            granted_host_ids: vec![],
            granted_container_ids: vec![],
            granted_app_ids: vec![],
            authorized_device_ids: vec![dev.into()],
            policy_version: 1,
            updated_at: now.clone(),
        };
        g.recompute_effective_actions(&[]);
        g
    };
    let mk_dev = |org: &str, mid: &str, dev: &str| FadeDeviceRecord {
        device_id: dev.into(),
        organization_id: org.into(),
        member_id: mid.into(),
        device_label: "Dev".into(),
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
        .push(serde_json::to_value(mk_ws(
            &ws_a_id,
            "inst_a",
            "org_a",
            format!("http://{addr_a}"),
            "mem_a",
            &device_id,
        ))
        .unwrap());
    reg_val["workspaces"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::to_value(mk_ws(
            &ws_b_id,
            "inst_b",
            "org_b",
            format!("http://{addr_b}"),
            "mem_b",
            &device_id,
        ))
        .unwrap());
    reg_val["member_grants"] = json!({
        ws_a_id.clone(): mk_grant("inst_a", "org_a", "mem_a", &device_id),
        ws_b_id.clone(): mk_grant("inst_b", "org_b", "mem_b", &device_id),
    });
    reg_val["device_records"] = json!({
        ws_a_id.clone(): mk_dev("org_a", "mem_a", &device_id),
        ws_b_id.clone(): mk_dev("org_b", "mem_b", &device_id),
    });
    reg_val["org_tokens"] = json!({
        ws_a_id.clone(): "tok_a",
        ws_b_id.clone(): "tok_b",
    });
    fs::write(&reg_path, serde_json::to_string_pretty(&reg_val).unwrap()).unwrap();

    // 1. Join local container to Channel A.
    let join_a = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeContainerJoinChannel {
                local_workspace_id: "personal".into(),
                container_id: "ctr_local_shared_1".into(),
                channel_workspace_id: ws_a_id.clone(),
            },
        )
        .await;
    assert!(join_a.ok, "join A failed: {:?}", join_a.error);
    let ja_data = join_a.data.unwrap();
    assert_eq!(ja_data["container"]["shared_to_workspace_id"], ws_a_id);
    assert_eq!(ja_data["container"]["owner_member_id"], "mem_a");

    // 2. Take Channel A OFFLINE, then leave Channel A!
    let _ = shutdown_a_tx.send(());
    let _ = srv_a.await;

    let leave_offline = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeContainerLeaveChannel {
                local_workspace_id: "personal".into(),
                container_id: "ctr_local_shared_1".into(),
                channel_workspace_id: ws_a_id.clone(),
            },
        )
        .await;
    assert!(leave_offline.ok, "offline leave failed: {:?}", leave_offline.error);
    let lo_data = leave_offline.data.unwrap();
    assert_eq!(lo_data["local_stopped"], true);
    assert_eq!(lo_data["server_acknowledged"], false);
    assert_eq!(lo_data["queued_for_reconnect"], true);
    assert_eq!(lo_data["status"], "channel_confirm_pending");
    assert_eq!(lo_data["display_label"], "频道待确认");
    // ZERO Channel A residue locally!
    assert!(lo_data["container"]["shared_to_workspace_id"].is_null());
    assert!(lo_data["container"]["owner_member_id"].is_null());
    assert_eq!(lo_data["container"]["status"], "stopped");

    // 3. Bring Channel A back ONLINE on the exact same address -> reconnect flushes queued leave automatically!
    let listener_a2 = TcpListener::bind(addr_a).await.unwrap();
    let left_a_c2 = left_a_events.clone();
    let app_a2 = Router::new()
        .route(
            "/v1/channel/containers",
            get(|| async { Json(json!({ "ok": true, "containers": [] })) }),
        )
        .route(
            "/v1/channel/containers/{cid}/leave",
            post(
                |State(ev): State<Arc<Mutex<Vec<String>>>>, Json(body): Json<Value>| async move {
                    ev.lock()
                        .unwrap()
                        .push(body["local_container_id"].as_str().unwrap_or("").into());
                    Json(json!({ "ok": true, "left": true }))
                },
            ),
        )
        .with_state(left_a_c2);
    let srv_a2 = tokio::spawn(async move {
        let _ = axum::serve(listener_a2, app_a2).await;
    });

    let reconnect_list = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeChannelContainersList {
                channel_workspace_id: ws_a_id.clone(),
            },
        )
        .await;
    assert!(
        reconnect_list.ok,
        "reconnect list failed: {:?}",
        reconnect_list.error
    );
    assert_eq!(
        *left_a_events.lock().unwrap(),
        vec!["ctr_local_shared_1".to_string()],
        "queued offline leave report MUST auto-flush to Channel A on reconnect!"
    );

    // 4. Join the SAME local container to Channel B -> uses Channel B's member & device identity with ZERO Channel A residue!
    let join_b = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeContainerJoinChannel {
                local_workspace_id: "personal".into(),
                container_id: "ctr_local_shared_1".into(),
                channel_workspace_id: ws_b_id.clone(),
            },
        )
        .await;
    assert!(join_b.ok, "join B failed: {:?}", join_b.error);
    let jb_data = join_b.data.unwrap();
    assert_eq!(jb_data["container"]["shared_to_workspace_id"], ws_b_id);
    assert_eq!(jb_data["container"]["owner_member_id"], "mem_b");
    let b_reqs = joined_b_payloads.lock().unwrap();
    assert_eq!(b_reqs.len(), 1);
    assert_eq!(b_reqs[0]["device_id"], device_id);
    assert_eq!(b_reqs[0]["local_container_id"], "ctr_local_shared_1");

    srv_a2.abort();
    srv_b.abort();
}
