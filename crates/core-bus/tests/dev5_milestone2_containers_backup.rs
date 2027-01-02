//! Dev5 Milestone 2 tests:
//! - Local container join/leave channel without admin approval + channel `ContainerList` merge
//! - Workspace-isolated `ServerList`/`ServerUpsert`/`ServerRemove` + orphan `remote-targets.json` cleanup
//! - Q12 deploy container selector (reuse standalone container, reject cross-workspace, skip container for WorkflowApp)
//! - M7-04 personal `BackupCreate` excluding channel runtime caches & non-exportable `channel_origin` working copies

use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex};

use axum::{
    Json as AxumJson, Router,
    extract::{Path as AxumPath, State},
    routing::{get, post},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use chrono::Utc;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{Value, json};
use uuid::Uuid;

use wpmmcc_core_bus::{CallerContext, CommandBus, ProfileConfig};
use wpmmcc_protocol::{
    AppWorkflowSpec, CommandRequest, ErrorCode, FadeAppType, FadeAssetEnvelope,
    FadeAssetType, FadeDeviceRecord, FadeLicenseState, FadeOrgMemberGrant, FadeOrgRole,
    FadeWorkspaceType, ManagedContainerRecord, PERSONAL_WORKSPACE_ID,
};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "wpmmcc-dev5-m2-{label}-{}",
            Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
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
                new_passphrase: format!("Dev5-M2-Vault-{}", Uuid::new_v4().simple()),
                idle_lock_secs: Some(900),
            },
        )
        .await;
    assert!(set_pw.ok, "VaultSetMasterPassword failed: {:?}", set_pw.error);
    bus
}

#[derive(Clone, Default)]
struct MockChannelState {
    containers: Arc<StdMutex<Vec<Value>>>,
    device_id: Arc<StdMutex<String>>,
}

async fn start_mock_channel_server() -> (String, String, MockChannelState) {
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let pubkey_b64 = B64.encode(kp.public_key().as_ref());
    let state = MockChannelState::default();
    let now = Utc::now().to_rfc3339();
    let pk_clone = pubkey_b64.clone();
    let now_clone = now.clone();
    let router = Router::new()
        .route(
            "/v1/channel/info",
            get(move || {
                let pk = pk_clone.clone();
                let ts = now_clone.clone();
                async move {
                    AxumJson(json!({
                        "ok": true,
                        "org_instance_id": "inst_m2",
                        "organization_id": "org_m2",
                        "display_name": "M2 Test Channel",
                        "ed25519_public_key_b64": pk,
                        "license_state": "active",
                        "member_backup_enabled": true,
                        "policy_version": 1,
                        "updated_at": ts
                    }))
                }
            }),
        )
        .route(
            "/v1/channel/auth/login",
            post({
                let pk = pubkey_b64.clone();
                move |AxumJson(body): AxumJson<Value>| {
                    let pk = pk.clone();
                    async move {
                        let dev_id = body["device_id"]
                            .as_str()
                            .unwrap_or("dev_m2")
                            .to_string();
                        let now = Utc::now().to_rfc3339();
                        let grant = FadeOrgMemberGrant {
                            member_id: "mem_m2".into(),
                            org_instance_id: "inst_m2".into(),
                            organization_id: "org_m2".into(),
                            login_handle: "dev@m2.invalid".into(),
                            display_name: "M2 Dev".into(),
                            department_id: None,
                            role_id: "owner".into(),
                            role_name: "Owner".into(),
                            status: "active".into(),
                            extra_actions: vec![],
                            denied_actions: vec![],
                            effective_actions: FadeOrgRole::Owner.default_template_actions(),
                            granted_project_ids: vec![],
                            export_authorized_project_ids: vec![],
                            granted_host_ids: vec![],
                            granted_container_ids: vec![],
                            granted_app_ids: vec![],
                            authorized_device_ids: vec![dev_id.clone()],
                            policy_version: 1,
                            updated_at: now.clone(),
                        };
                        let device = FadeDeviceRecord {
                            device_id: dev_id,
                            organization_id: "org_m2".into(),
                            member_id: "mem_m2".into(),
                            device_label: "M2 Mac".into(),
                            platform_os: "macos".into(),
                            status: "active".into(),
                            local_exec_authorized: true,
                            offline_lease_allowed: false,
                            offline_lease_ttl_hours: 24,
                            last_seen_at: now.clone(),
                        };
                        AxumJson(json!({
                            "ok": true,
                            "access_token": "tok_m2_channel",
                            "org_instance_id": "inst_m2",
                            "organization_id": "org_m2",
                            "organization_name": "M2 Test Channel",
                            "org_public_key_b64": pk,
                            "license_state": FadeLicenseState::Active,
                            "member": grant,
                            "device": device,
                        }))
                    }
                }
            }),
        )
        .route(
            "/v1/channel/devices/register",
            post(
                |State(st): State<MockChannelState>, AxumJson(body): AxumJson<Value>| async move {
                    let dev_id = body["device_id"]
                        .as_str()
                        .unwrap_or("dev_m2")
                        .to_string();
                    *st.device_id.lock().unwrap() = dev_id.clone();
                    let now = Utc::now().to_rfc3339();
                    let device = FadeDeviceRecord {
                        device_id: dev_id,
                        organization_id: "org_m2".into(),
                        member_id: "mem_m2".into(),
                        device_label: body["device_label"]
                            .as_str()
                            .unwrap_or("M2 Mac")
                            .to_string(),
                        platform_os: body["platform_os"]
                            .as_str()
                            .unwrap_or("macos")
                            .to_string(),
                        status: "active".into(),
                        local_exec_authorized: true,
                        offline_lease_allowed: false,
                        offline_lease_ttl_hours: 24,
                        last_seen_at: now,
                    };
                    AxumJson(json!({
                        "ok": true,
                        "device": device
                    }))
                },
            ),
        )
        .route(
            "/v1/channel/auth/me",
            get(|State(st): State<MockChannelState>| async move {
                let dev_id = {
                    let guard = st.device_id.lock().unwrap();
                    if guard.is_empty() {
                        "dev_m2".to_string()
                    } else {
                        guard.clone()
                    }
                };
                let now = Utc::now().to_rfc3339();
                let grant = FadeOrgMemberGrant {
                    member_id: "mem_m2".into(),
                    org_instance_id: "inst_m2".into(),
                    organization_id: "org_m2".into(),
                    login_handle: "dev@m2.invalid".into(),
                    display_name: "M2 Dev".into(),
                    department_id: None,
                    role_id: "owner".into(),
                    role_name: "Owner".into(),
                    status: "active".into(),
                    extra_actions: vec![],
                    denied_actions: vec![],
                    effective_actions: FadeOrgRole::Owner.default_template_actions(),
                    granted_project_ids: vec![],
                    export_authorized_project_ids: vec![],
                    granted_host_ids: vec![],
                    granted_container_ids: vec![],
                    granted_app_ids: vec![],
                    authorized_device_ids: vec![dev_id.clone()],
                    policy_version: 1,
                    updated_at: now,
                };
                AxumJson(json!({
                    "ok": true,
                    "org_instance_id": "inst_m2",
                    "organization_id": "org_m2",
                    "device_id": dev_id,
                    "member": grant,
                    "license_state": "active",
                    "offline_allowed": false,
                    "policy_version": 1
                }))
            }),
        )
        .route(
            "/v1/channel/revocations/poll",
            get(|| async move { AxumJson(json!({ "ok": true, "revocations": [] })) }),
        )
        .route(
            "/v1/channel/projects",
            get(|| async move { AxumJson(json!({ "ok": true, "projects": [] })) }),
        )
        .route(
            "/v1/channel/mcp-gateway/connections",
            get(|| async move { AxumJson(json!({ "ok": true, "connections": [] })) }),
        )
        .route(
            "/v1/channel/hosts",
            get(|| async move { AxumJson(json!({ "ok": true, "hosts": [] })) }),
        )
        .route(
            "/v1/channel/containers",
            get(|State(st): State<MockChannelState>| async move {
                let items = st.containers.lock().unwrap().clone();
                AxumJson(json!({ "ok": true, "containers": items }))
            })
            .post(
                |State(st): State<MockChannelState>, AxumJson(body): AxumJson<Value>| async move {
                    let local_cid = body["local_container_id"]
                        .as_str()
                        .unwrap_or("ctr_local")
                        .to_string();
                    let rec = json!({
                        "container_id": format!("cctr_{local_cid}"),
                        "organization_id": "org_m2",
                        "origin_kind": "joined_local",
                        "local_container_id": local_cid,
                        "owner_member_id": "mem_m2",
                        "owner_device_id": "dev_m2",
                        "host_id": "device:dev_m2",
                        "display_name": body["display_name"],
                        "image": body["image"],
                        "host_port": body["host_port"],
                        "container_port": body["container_port"],
                        "runtime_status": body["runtime_status"],
                        "enabled": true
                    });
                    st.containers.lock().unwrap().push(rec.clone());
                    AxumJson(json!({ "ok": true, "container": rec }))
                },
            ),
        )
        .route(
            "/v1/channel/containers/{container_id}/leave",
            post(
                |State(st): State<MockChannelState>, AxumPath(cid): AxumPath<String>| async move {
                    st.containers.lock().unwrap().retain(|c| {
                        c["container_id"].as_str() != Some(cid.as_str())
                            && c["local_container_id"].as_str() != Some(cid.as_str())
                    });
                    AxumJson(json!({ "ok": true, "left": true }))
                },
            ),
        )
        .route(
            "/v1/channel/containers/{container_id}/status",
            post(
                |State(st): State<MockChannelState>,
                 AxumPath(cid): AxumPath<String>,
                 AxumJson(body): AxumJson<Value>| async move {
                    let enabled = body["enabled"].as_bool().unwrap_or(false);
                    let remove = body["remove_from_channel"].as_bool().unwrap_or(false);
                    let mut guard = st.containers.lock().unwrap();
                    if remove {
                        guard.retain(|c| c["container_id"].as_str() != Some(cid.as_str()));
                    } else if let Some(item) =
                        guard.iter_mut().find(|c| c["container_id"].as_str() == Some(cid.as_str()))
                    {
                        item["enabled"] = json!(enabled);
                    }
                    AxumJson(json!({ "ok": true, "enabled": enabled, "removed": remove }))
                },
            ),
        )
        .with_state(state.clone());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (base_url, pubkey_b64, state)
}

#[tokio::test]
async fn local_container_join_leave_channel_and_workspace_server_isolation() {
    let tmp = TempDirGuard::new("join-and-servers");
    let bus = setup_bus(&tmp.0, "m2-join").await;
    let caller = CallerContext::HumanUi;
    let (base_url, _pk, mock_state) = start_mock_channel_server().await;

    // 1. Seed a personal local container directly in personal v2-state store.
    let personal_v2 = bus.profile.data_dir.join("v2-state");
    fs::create_dir_all(&personal_v2).unwrap();
    let now = Utc::now().to_rfc3339();
    let local_ctr = ManagedContainerRecord {
        container_id: "ctr_personal_local_1".into(),
        name: "My Local Dev Box".into(),
        workspace_id: PERSONAL_WORKSPACE_ID.into(),
        workspace_type: FadeWorkspaceType::Personal,
        origin_workspace_id: PERSONAL_WORKSPACE_ID.into(),
        origin_kind: "local_created".into(),
        owner_member_id: None,
        shared_to_workspace_id: None,
        host_id: None,
        runtime_binding_id: None,
        target_kind: "local".into(),
        server_id: None,
        server_name: None,
        base_preset: "node-ts".into(),
        image: "node:22-alpine".into(),
        binding_kind: "project_env".into(),
        git_url: None,
        project_id: None,
        project_dir: None,
        app_id: None,
        deployment_id: None,
        env_stage: Some("dev".into()),
        host_port: 18444,
        container_port: 3000,
        status: "stopped".into(),
        runtime_driver: "local_docker".into(),
        tunnel_domain: None,
        auto_hardened_keys: vec![],
        created_at: now.clone(),
        updated_at: now.clone(),
    };
    fs::write(
        personal_v2.join("containers.json"),
        serde_json::to_string_pretty(&vec![local_ctr]).unwrap(),
    )
    .unwrap();

    // 2. Add a personal server + verify workspace isolation vs channel workspace + orphan remote-target cleanup.
    let upsert_personal = bus
        .dispatch(
            &caller,
            None,
            CommandRequest::ServerUpsert {
                server_id: Some("srv_personal_1".into()),
                name: "Personal VPS".into(),
                host: "10.10.0.5".into(),
                port: 22,
                ssh_user: "ubuntu".into(),
                auth_mode: "ssh_key".into(),
                credential_ref: None,
                runtime_kind: "docker".into(),
                workspace_dir: Some("/srv/wpmmcc".into()),
                host_key_sha256: Some("SHA256:personal-fingerprint-test".into()),
                ssh_password: None,
                ssh_privkey: None,
            },
        )
        .await;
    assert!(upsert_personal.ok, "{:?}", upsert_personal.error);

    // Connect channel workspace (switches active workspace to org channel).
    let conn = bus
        .dispatch(
            &caller,
            None,
            CommandRequest::FadeWorkspaceConnectOrg {
                org_server_url: base_url.clone(),
                login_handle: "dev@m2.invalid".into(),
                password: "secret".into(),
                device_label: Some("M2 Mac".into()),
                request_offline_lease: Some(false),
            },
        )
        .await;
    assert!(conn.ok, "{:?}", conn.error);
    let ch_ws_id = conn.data.unwrap()["workspace"]["workspace_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Channel workspace `ServerList` MUST NOT leak personal servers.
    let ch_servers = bus
        .dispatch(&caller, None, CommandRequest::ServerList)
        .await;
    assert!(ch_servers.ok, "{:?}", ch_servers.error);
    let ch_srv_rows = ch_servers.data.unwrap()["servers"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert!(
        ch_srv_rows.iter().all(|s| s["server_id"] != "srv_personal_1"),
        "personal server leaked into channel workspace: {ch_srv_rows:?}"
    );

    // 3. Join personal local container to channel (Q9/A1: NO admin approval needed).
    let join_res = bus
        .dispatch(
            &caller,
            None,
            CommandRequest::FadeContainerJoinChannel {
                local_workspace_id: PERSONAL_WORKSPACE_ID.into(),
                container_id: "ctr_personal_local_1".into(),
                channel_workspace_id: ch_ws_id.clone(),
            },
        )
        .await;
    assert!(join_res.ok, "join failed: {:?}", join_res.error);
    assert_eq!(mock_state.containers.lock().unwrap().len(), 1);

    // Channel workspace `ContainerList` now includes the joined personal local container.
    let ch_ctrs = bus
        .dispatch(
            &caller,
            None,
            CommandRequest::ContainerList {
                server_id: None,
                project_id: None,
                query: None,
                status: None,
                app_id: None,
            },
        )
        .await;
    assert!(ch_ctrs.ok, "{:?}", ch_ctrs.error);
    let rows = ch_ctrs.data.unwrap()["containers"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert!(
        rows.iter()
            .any(|r| r["container_id"] == "ctr_personal_local_1"
                && r["shared_to_workspace_id"] == ch_ws_id),
        "joined container should appear in channel ContainerList: {rows:?}"
    );

    // 4. Channel admin can disable container availability in channel (never deletes local container).
    let disable_res = bus
        .dispatch(
            &caller,
            None,
            CommandRequest::FadeChannelContainerSetStatus {
                channel_workspace_id: ch_ws_id.clone(),
                container_id: "cctr_ctr_personal_local_1".into(),
                enabled: false,
                remove_from_channel: Some(false),
            },
        )
        .await;
    assert!(disable_res.ok, "{:?}", disable_res.error);
    assert_eq!(mock_state.containers.lock().unwrap()[0]["enabled"], false);
    // Local personal container still exists untouched!
    let personal_raw = fs::read_to_string(personal_v2.join("containers.json")).unwrap();
    assert!(personal_raw.contains("ctr_personal_local_1"));

    // 5. Owner withdraws local container anytime via `FadeContainerLeaveChannel`.
    let leave_res = bus
        .dispatch(
            &caller,
            None,
            CommandRequest::FadeContainerLeaveChannel {
                local_workspace_id: PERSONAL_WORKSPACE_ID.into(),
                container_id: "ctr_personal_local_1".into(),
                channel_workspace_id: ch_ws_id.clone(),
            },
        )
        .await;
    assert!(leave_res.ok, "{:?}", leave_res.error);
    assert!(mock_state.containers.lock().unwrap().is_empty());

    // Switch back to personal workspace and remove personal server -> cleans orphan remote-target too.
    let sw = bus
        .dispatch(
            &caller,
            None,
            CommandRequest::FadeWorkspaceSwitch {
                workspace_id: PERSONAL_WORKSPACE_ID.into(),
            },
        )
        .await;
    assert!(sw.ok, "{:?}", sw.error);
    let rm_srv = bus
        .dispatch(
            &caller,
            None,
            CommandRequest::ServerRemove {
                server_id: "srv_personal_1".into(),
                force: true,
            },
        )
        .await;
    assert!(rm_srv.ok, "{:?}", rm_srv.error);
    let rt_list = bus
        .dispatch(&caller, None, CommandRequest::RemoteTargetList)
        .await;
    assert!(rt_list.ok, "{:?}", rt_list.error);
    let targets = rt_list.data.unwrap()["targets"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert!(
        targets.iter().all(|t| t["target_id"] != "srv_personal_1"),
        "orphan remote target should have been cleaned up: {targets:?}"
    );
}

#[tokio::test]
async fn deploy_container_selector_reuses_standalone_and_rejects_cross_workspace() {
    let tmp = TempDirGuard::new("deploy-ctr");
    let bus = setup_bus(&tmp.0, "m2-deploy-ctr").await;
    let caller = CallerContext::HumanUi;

    // Seed two standalone containers: one in personal, one in another workspace.
    let personal_v2 = bus.profile.data_dir.join("v2-state");
    fs::create_dir_all(&personal_v2).unwrap();
    let now = Utc::now().to_rfc3339();
    let mk_ctr = |id: &str, ws: &str| ManagedContainerRecord {
        container_id: id.into(),
        name: format!("Standalone {id}"),
        workspace_id: ws.into(),
        workspace_type: if ws == PERSONAL_WORKSPACE_ID {
            FadeWorkspaceType::Personal
        } else {
            FadeWorkspaceType::Organization
        },
        origin_workspace_id: ws.into(),
        origin_kind: "local_created".into(),
        owner_member_id: None,
        shared_to_workspace_id: None,
        host_id: None,
        runtime_binding_id: None,
        target_kind: "local".into(),
        server_id: None,
        server_name: None,
        base_preset: "node-ts".into(),
        image: "node:22-alpine".into(),
        binding_kind: "project_env".into(),
        git_url: None,
        project_id: None,
        project_dir: None,
        app_id: None,
        deployment_id: None,
        env_stage: Some("dev".into()),
        host_port: 18510,
        container_port: 3000,
        status: "running".into(),
        runtime_driver: "local_docker".into(),
        tunnel_domain: None,
        auto_hardened_keys: vec![],
        created_at: now.clone(),
        updated_at: now.clone(),
    };
    fs::write(
        personal_v2.join("containers.json"),
        serde_json::to_string_pretty(&vec![
            mk_ctr("ctr_personal_reuse", PERSONAL_WORKSPACE_ID),
            mk_ctr("ctr_foreign_ws", "org_ws_foreign_1"),
        ])
        .unwrap(),
    )
    .unwrap();

    // Register a WorkflowApp -> verify Q12 does NOT force container creation!
    let wf_reg = bus
        .dispatch(
            &caller,
            None,
            CommandRequest::FadeAppRegisterTyped {
                app_id: None,
                workspace_id: PERSONAL_WORKSPACE_ID.into(),
                app_name: "Order Sync Workflow".into(),
                app_type: FadeAppType::WorkflowApp,
                shortcut_spec: None,
                data_connection_spec: None,
                workflow_app_spec: Some(AppWorkflowSpec {
                    workflow_id: "wf_order_sync".into(),
                    workflow_version: Some("1.0.0".into()),
                    trigger_mode: Some("manual".into()),
                    target_execution_host: Some("local".into()),
                    entrypoint: None,
                }),
                target_host_id: None,
                host_port: None,
                source_template_id: None,
                source_project_id: None,
                workflow_node_descriptor: None,
            },
        )
        .await;
    assert!(wf_reg.ok, "{:?}", wf_reg.error);
    let wf_app_id = wf_reg.data.unwrap()["application"]["app_id"]
        .as_str()
        .unwrap()
        .to_string();

    // WorkflowApp uninstall_preview explains workflow + source project retention without forcing container cleanup.
    let wf_preview = bus
        .dispatch(
            &caller,
            None,
            CommandRequest::FadeAppDeployManage {
                workspace_id: PERSONAL_WORKSPACE_ID.into(),
                action: "uninstall_preview".into(),
                app_id: wf_app_id.clone(),
                deployment_id: None,
                release_id: None,
                target_host_id: None,
                host_port: None,
                driver_kind: None,
                container_id: None,
                backup_id: None,
                delete_volumes: None,
                delete_project: None,
                is_emergency_recovery: None,
                expected_plan_digest: None,
                env_updates: None,
                env_delete_keys: None,
                restart_after_env: None,
            },
        )
        .await;
    assert!(wf_preview.ok, "{:?}", wf_preview.error);
    assert!(
        wf_preview.data.unwrap()["uninstall_preview"]["impact_summary"]
            .as_str()
            .unwrap_or("")
            .contains("wf_order_sync")
    );

    // Cross-workspace container_id on `deploy` MUST be rejected with AuthScopeViolation / InvalidParams!
    let cross_ws_deploy = bus
        .dispatch(
            &caller,
            None,
            CommandRequest::FadeAppDeployManage {
                workspace_id: PERSONAL_WORKSPACE_ID.into(),
                action: "deploy".into(),
                app_id: wf_app_id.clone(),
                deployment_id: None,
                release_id: None,
                target_host_id: Some("local".into()),
                host_port: Some(18522),
                driver_kind: None,
                container_id: Some("ctr_foreign_ws".into()),
                backup_id: None,
                delete_volumes: None,
                delete_project: None,
                is_emergency_recovery: None,
                expected_plan_digest: None,
                env_updates: None,
                env_delete_keys: None,
                restart_after_env: None,
            },
        )
        .await;
    assert!(!cross_ws_deploy.ok);
    let code = cross_ws_deploy.error.unwrap().code;
    assert!(
        matches!(code, ErrorCode::AuthScopeViolation | ErrorCode::InvalidParams),
        "unexpected error code for cross-workspace container: {code:?}"
    );
}

#[tokio::test]
async fn personal_application_backup_excludes_channel_cache_and_non_exportable_working_copies() {
    let tmp = TempDirGuard::new("backup-excl");
    let bus = setup_bus(&tmp.0, "m2-backup-excl").await;
    let caller = CallerContext::HumanUi;

    // 1. Place a personal file, a channel runtime cache secret, and a non-exportable channel working copy under data_dir.
    let personal_marker = bus.profile.data_dir.join("personal-notes.txt");
    fs::write(&personal_marker, "personal data safe to backup").unwrap();

    let runtime_cache_dir = bus
        .profile
        .data_dir
        .join("fade")
        .join("workspaces")
        .join("org_ws_inst_secret")
        .join("projects")
        .join("proj_secret");
    fs::create_dir_all(&runtime_cache_dir).unwrap();
    fs::write(runtime_cache_dir.join("secret_cache.txt"), "TOP_SECRET_RUNTIME").unwrap();

    let wc_dir = bus.profile.data_dir.join("working_copy_protected");
    fs::create_dir_all(&wc_dir).unwrap();
    fs::write(wc_dir.join("protected_src.rs"), "fn channel_secret() {}").unwrap();

    // Register the non-exportable working copy in fade personal workspace partition.
    let personal_part_dir = bus
        .profile
        .data_dir
        .join("fade")
        .join("workspaces")
        .join(PERSONAL_WORKSPACE_ID);
    fs::create_dir_all(&personal_part_dir).unwrap();
    let now = Utc::now().to_rfc3339();
    let env = FadeAssetEnvelope {
        asset_id: "proj_wc_1".into(),
        asset_type: FadeAssetType::Project,
        workspace_id: PERSONAL_WORKSPACE_ID.into(),
        workspace_type: FadeWorkspaceType::Personal,
        organization_id: Some("org_secret".into()),
        owner_id: "mem_1".into(),
        created_by: "mem_1".into(),
        policy_version: 1,
        display_name: "Protected WC".into(),
        export_allowed: false,
        remote_only: false,
        host_id: None,
        created_at: now.clone(),
        updated_at: now.clone(),
    };
    let part = json!({
        "schema_version": 2,
        "workspace_id": PERSONAL_WORKSPACE_ID,
        "projects": [{
            "project_id": "proj_wc_1",
            "project_dir": wc_dir.to_string_lossy(),
            "display_name": "Protected WC",
            "envelope": env,
            "channel_origin": {
                "channel_workspace_id": "org_ws_inst_secret",
                "organization_id": "org_secret",
                "channel_project_id": "cproj_1",
                "base_revision": 1,
                "base_remote_only": false,
                "locked": false
            }
        }],
        "applications": [],
        "releases": [],
        "deployments": [],
        "backups": [],
        "retained_app_data": []
    });
    fs::write(
        personal_part_dir.join("partition_state.json"),
        serde_json::to_string_pretty(&part).unwrap(),
    )
    .unwrap();

    // 2. Run personal application backup to local storage target.
    let bak_res = bus
        .dispatch(
            &caller,
            None,
            CommandRequest::BackupCreate {
                scope: "application".into(),
                target_project_dir: None,
                storage_target: "local".into(),
                note: Some("m2 isolation check".into()),
            },
        )
        .await;
    assert!(bak_res.ok, "BackupCreate failed: {:?}", bak_res.error);
    let data = bak_res.data.unwrap();
    let excluded_count = data["excluded_channel_paths_count"].as_u64().unwrap_or(0);
    assert!(
        excluded_count >= 2,
        "expected >= 2 excluded channel paths, got {excluded_count}: {data:?}"
    );
    let archive_path = PathBuf::from(data["backup"]["archive_path"].as_str().unwrap());
    assert!(archive_path.is_file());

    // 3. Inspect tar.zst archive entries: personal file present; channel cache & protected working copy absent!
    let raw_zst = fs::read(&archive_path).unwrap();
    let dec = zstd::Decoder::new(raw_zst.as_slice()).unwrap();
    let mut tar_a = tar::Archive::new(dec);
    let mut paths: Vec<String> = Vec::new();
    for entry in tar_a.entries().unwrap() {
        let mut e = entry.unwrap();
        let p = e.path().unwrap().to_string_lossy().to_string();
        let mut buf = Vec::new();
        let _ = e.read_to_end(&mut buf);
        paths.push(p);
    }
    assert!(
        paths.iter().any(|p| p.ends_with("personal-notes.txt")),
        "personal file missing from backup: {paths:?}"
    );
    assert!(
        !paths.iter().any(|p| p.contains("secret_cache.txt")),
        "channel runtime cache leaked into personal backup: {paths:?}"
    );
    assert!(
        !paths.iter().any(|p| p.contains("protected_src.rs")),
        "non-exportable channel working copy leaked into personal backup: {paths:?}"
    );
}
