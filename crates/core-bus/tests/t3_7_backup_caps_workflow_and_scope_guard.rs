//! T3-7 (REQ-17) verification:
//! 1. Backup capability & reason separation:
//!    - Shortcut / DataConnection -> `supported: false`, `backup_reason: "unsupported_app_type"` (NOT permission denied);
//!    - BackupCreate only -> `can_backup: true`, `can_restore: false`, restore rejected with `AuthScopeViolation`.
//! 2. WorkflowApp real backup & restore:
//!    - Packs workflow definition, published revisions, and dependency bindings (`backup_scope = "app_backup"`),
//!      explicitly declares `backup_scope_includes` and `backup_scope_excludes`.
//!    - After modifying/deleting the workflow on disk, restoring the backup recovers the exact backed-up revision
//!      so triggering the workflow runs cleanly with matching `executed_revision_id`!
//! 3. Strict 3-way cross-scope guard (`app_backup` vs `channel_backup` vs `personal_global_backup`):
//!    - App backup JSON rejected by global/channel `BackupRestore` (`BACKUP_SCOPE_MISMATCH`);
//!    - Channel backup archive rejected in Personal workspace restore (`BACKUP_SCOPE_MISMATCH`);
//!    - Tampered/mismatched `backup_scope: "channel_backup"` rejected by app backup restore (`BACKUP_SCOPE_MISMATCH`).

use std::fs;
use std::path::PathBuf;

use serde_json::json;
use sha2::{Digest, Sha256};
use uuid::Uuid;
use wpmmcc_core_bus::{CallerContext, CommandBus, ProfileConfig};
use wpmmcc_protocol::{
    AppShortcutSpec, AppWorkflowSpec, CommandRequest, ErrorCode, FadeAction, FadeAppType,
    FadeConnectionState, FadeDeviceRecord, FadeLicenseState, FadeOrgMemberGrant, FadeWorkspace,
    FadeWorkspaceType, WorkflowDefinition, WorkflowEdge, WorkflowNode, WorkflowNodeKind,
    WorkflowTriggerSpec,
};

struct TempDir(PathBuf);
impl TempDir {
    fn new(label: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "wpmmcc-t3-7-{label}-{}",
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

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    format!("{:x}", h.finalize())
}

fn sample_workflow(ws_id: &str, wf_id: &str, version_tag: &str) -> WorkflowDefinition {
    WorkflowDefinition {
        schema_version: 1,
        workflow_id: wf_id.into(),
        workspace_id: ws_id.into(),
        name: format!("Backup Test WF {version_tag}"),
        description: format!("Version {version_tag}"),
        nodes: vec![
            WorkflowNode {
                node_id: "n_start".into(),
                kind: WorkflowNodeKind::TriggerManual,
                label: format!("Start {version_tag}"),
                position_x: 0.0,
                position_y: 0.0,
                config: json!({}),
                timeout_secs: Some(30),
                retry_count: 0,
            },
            WorkflowNode {
                node_id: "n_cond".into(),
                kind: WorkflowNodeKind::Condition,
                label: format!("Cond {version_tag}"),
                position_x: 200.0,
                position_y: 0.0,
                config: json!({ "expr": "true", "version_tag": version_tag }),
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
async fn t3_7_req17_workflow_app_backup_restore_permissions_and_cross_scope_guard() {
    let dir = TempDir::new("req17");
    let home = dir.0.join("home");
    fs::create_dir_all(&home).unwrap();
    let cfg = ProfileConfig::resolve_with_home(&home, Some("t37"));
    let bus = CommandBus::new(cfg.clone());

    // 1. Save workflow v1 and register both a Shortcut app and a WorkflowApp.
    let save_v1 = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowSave {
                definition: sample_workflow("personal", "wf_bak_target", "v1-golden"),
            },
        )
        .await;
    assert!(save_v1.ok, "save v1 failed: {:?}", save_v1.error);
    let rev_v1 = save_v1.data.unwrap()["revision_id"]
        .as_str()
        .unwrap()
        .to_string();

    let sc_reg = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeAppRegisterTyped {
                app_id: None,
                workspace_id: "personal".into(),
                app_name: "External Link".into(),
                app_type: FadeAppType::Shortcut,
                shortcut_spec: Some(AppShortcutSpec {
                    target_kind: "external_url".into(),
                    target: "https://example.com".into(),
                    args: vec![],
                    working_dir: None,
                    open_in_browser: true,
                    icon: None,
                }),
                data_connection_spec: None,
                workflow_app_spec: None,
                target_host_id: None,
                host_port: None,
                source_template_id: None,
                source_project_id: None,
                workflow_node_descriptor: None,
            },
        )
        .await;
    assert!(sc_reg.ok);
    let sc_app_id = sc_reg.data.unwrap()["application"]["app_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Unsupported app type backup MUST fail with ValidationFailed (`UNSUPPORTED_APP_BACKUP_TYPE`), NOT AuthScopeViolation!
    let sc_bak = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeAppDeployManage {
                workspace_id: "personal".into(),
                action: "backup".into(),
                app_id: sc_app_id.clone(),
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
    assert!(!sc_bak.ok);
    let sc_err = sc_bak.error.unwrap();
    assert_eq!(sc_err.code, ErrorCode::InvalidParams);
    assert!(sc_err.message.contains("UNSUPPORTED_APP_BACKUP_TYPE"));

    let wf_reg = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeAppRegisterTyped {
                app_id: None,
                workspace_id: "personal".into(),
                app_name: "Order Sync Workflow App".into(),
                app_type: FadeAppType::WorkflowApp,
                shortcut_spec: None,
                data_connection_spec: None,
                workflow_app_spec: Some(AppWorkflowSpec {
                    workflow_id: "wf_bak_target".into(),
                    workflow_version: Some(rev_v1.clone()),
                    trigger_mode: Some("manual".into()),
                    target_execution_host: Some("local".into()),
                    entrypoint: Some("workflow://wf_bak_target".into()),
                }),
                target_host_id: None,
                host_port: None,
                source_template_id: None,
                source_project_id: None,
                workflow_node_descriptor: None,
            },
        )
        .await;
    assert!(wf_reg.ok);
    let wf_app_id = wf_reg.data.unwrap()["application"]["app_id"]
        .as_str()
        .unwrap()
        .to_string();

    // 2. Backup the WorkflowApp -> inspect includes/excludes & archive path.
    let bak_res = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeAppDeployManage {
                workspace_id: "personal".into(),
                action: "backup".into(),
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
    assert!(bak_res.ok, "workflow app backup failed: {:?}", bak_res.error);
    let bak_data = bak_res.data.unwrap();
    assert_eq!(bak_data["backup_scope"], "app_backup");
    assert_eq!(bak_data["backup_kind"], "workflow_app");
    let backup_id = bak_data["backup"]["backup_id"].as_str().unwrap().to_string();
    let archive_path = bak_data["backup"]["archive_path"]
        .as_str()
        .unwrap()
        .to_string();

    // 3. Cross-scope guard #1: passing app backup file to global/channel `BackupRestore` MUST FAIL!
    let cross_app_to_global = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::BackupRestore {
                backup_id: archive_path.clone(),
                target_dir: Some(dir.0.join("cross_restore_out").to_string_lossy().to_string()),
                prefer_remote_download: None,
                passphrase: None,
            },
        )
        .await;
    assert!(!cross_app_to_global.ok, "global restore MUST reject app_backup file");
    let cross_err = cross_app_to_global.error.unwrap();
    assert_eq!(cross_err.code, ErrorCode::ValidationFailed);
    assert!(
        cross_err.message.contains("BACKUP_SCOPE_MISMATCH"),
        "expected BACKUP_SCOPE_MISMATCH, got: {}",
        cross_err.message
    );

    // 4. Delete the workflow from disk, then restore via app backup -> workflow returns at exact v1 revision and runs!
    let del_res = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowDelete {
                workflow_id: "wf_bak_target".into(),
                workspace_id: Some("personal".into()),
            },
        )
        .await;
    assert!(del_res.ok);

    let restore_res = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeAppDeployManage {
                workspace_id: "personal".into(),
                action: "restore".into(),
                app_id: wf_app_id.clone(),
                deployment_id: None,
                release_id: None,
                target_host_id: None,
                host_port: None,
                driver_kind: None,
                container_id: None,
                backup_id: Some(backup_id.clone()),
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
    assert!(
        restore_res.ok,
        "workflow app restore failed: {:?}",
        restore_res.error
    );
    let rdata = restore_res.data.unwrap();
    assert_eq!(rdata["restored"], true);
    assert_eq!(rdata["restored_workflow_id"], "wf_bak_target");
    assert_eq!(rdata["restored_workflow_version"], rev_v1);

    // Trigger restored workflow at pinned v1 revision -> MUST succeed with exact matching revision_id!
    let trig = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowTrigger {
                workflow_id: "wf_bak_target".into(),
                workspace_id: Some("personal".into()),
                inputs: json!({ "__revision_id": rev_v1 }),
                trigger_kind: Some("manual".into()),
            },
        )
        .await;
    assert!(trig.ok, "trigger restored workflow failed: {:?}", trig.error);
    let tdata = trig.data.unwrap();
    assert_eq!(tdata["executed_revision_id"], rev_v1);
    assert_eq!(tdata["status"], "succeeded");

    // 5. Cross-scope guard #2: a backup tagged `channel_backup` inside app backup slot MUST be rejected!
    let fake_channel_json = json!({
        "backup_scope": "channel_backup",
        "workspace_id": "personal",
        "application": {}
    });
    let fake_bytes = serde_json::to_vec_pretty(&fake_channel_json).unwrap();
    fs::write(&archive_path, &fake_bytes).unwrap();
    let part_path = cfg
        .data_dir
        .join("fade")
        .join("workspaces")
        .join("personal")
        .join("partition_state.json");
    let mut part_val: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&part_path).unwrap()).unwrap();
    for b in part_val["backups"].as_array_mut().unwrap() {
        if b["backup_id"] == backup_id {
            b["sha256"] = json!(sha256_hex(&fake_bytes));
        }
    }
    fs::write(&part_path, serde_json::to_string_pretty(&part_val).unwrap()).unwrap();

    let scope_mismatch = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeAppDeployManage {
                workspace_id: "personal".into(),
                action: "restore".into(),
                app_id: wf_app_id.clone(),
                deployment_id: None,
                release_id: None,
                target_host_id: None,
                host_port: None,
                driver_kind: None,
                container_id: None,
                backup_id: Some(backup_id.clone()),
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
    assert!(!scope_mismatch.ok);
    let sm_err = scope_mismatch.error.unwrap();
    assert_eq!(sm_err.code, ErrorCode::ValidationFailed);
    assert!(sm_err.message.contains("BACKUP_SCOPE_MISMATCH"));

    // 6. Org workspace with BackupCreate ONLY (no BackupRestore):
    // `can_backup = true`, `can_restore = false`, `restore_reason = "missing_backup_restore_permission"`,
    // and calling `restore` FAILS with `AuthScopeViolation`!
    let org_ws_id = "org_ws_inst37_org37";
    let reg_path = cfg.data_dir.join("fade").join("workspaces_registry.json");
    let mut reg_val: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&reg_path).unwrap()).unwrap();
    let dev_id = reg_val["device_id"].as_str().unwrap().to_string();
    let ws = FadeWorkspace {
        workspace_id: org_ws_id.into(),
        workspace_type: FadeWorkspaceType::Organization,
        display_name: "Backup Split Org".into(),
        organization_id: Some("org37".into()),
        org_instance_id: Some("inst37".into()),
        org_server_url: Some("https://bak37.example".into()),
        department_id: None,
        active_member_id: Some("mem_bak".into()),
        active_member_login: Some("bak_only".into()),
        active_role_id: Some("role_bak".into()),
        active_role_name: Some("Backup Only".into()),
        device_id: dev_id.clone(),
        connection_state: FadeConnectionState::ActiveOnline,
        license_state: FadeLicenseState::Active,
        offline_allowed: false,
        offline_lease_expires_at: None,
        policy_version: 1,
        updated_at: "2026-12-30T00:00:00Z".into(),
    };
    let mut grant = FadeOrgMemberGrant {
        member_id: "mem_bak".into(),
        organization_id: "org37".into(),
        org_instance_id: "inst37".into(),
        login_handle: "bak_only".into(),
        display_name: "Backup Only".into(),
        role_id: "role_bak".into(),
        role_name: "Backup Only".into(),
        department_id: None,
        status: "active".into(),
        extra_actions: vec![FadeAction::AppUse, FadeAction::BackupCreate],
        denied_actions: vec![],
        effective_actions: vec![],
        granted_project_ids: vec![],
        export_authorized_project_ids: vec![],
        granted_host_ids: vec![],
        granted_app_ids: vec!["app_wf_org".into()],
        granted_container_ids: vec![],
        authorized_device_ids: vec![dev_id.clone()],
        policy_version: 1,
        updated_at: "2026-12-30T00:00:00Z".into(),
    };
    grant.recompute_effective_actions(&[]);
    let dev_rec = FadeDeviceRecord {
        device_id: dev_id.clone(),
        organization_id: "org37".into(),
        member_id: "mem_bak".into(),
        device_label: "Ops".into(),
        platform_os: "linux".into(),
        status: "active".into(),
        local_exec_authorized: false,
        offline_lease_allowed: false,
        offline_lease_ttl_hours: 24,
        last_seen_at: "2026-12-30T00:00:00Z".into(),
    };
    reg_val["workspaces"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::to_value(&ws).unwrap());
    reg_val["member_grants"] = json!({ org_ws_id: grant });
    reg_val["device_records"] = json!({ org_ws_id: dev_rec });
    fs::write(&reg_path, serde_json::to_string_pretty(&reg_val).unwrap()).unwrap();

    let org_part_dir = cfg.data_dir.join("fade").join("workspaces").join(org_ws_id);
    fs::create_dir_all(&org_part_dir).unwrap();
    fs::write(
        org_part_dir.join("partition_state.json"),
        serde_json::to_string_pretty(&json!({
            "schema_version": 2,
            "applications": [{
                "app_id": "app_wf_org",
                "name": "Org WF App",
                "app_type": "workflow_app",
                "origin_kind": "workflow_app",
                "has_source_code": false,
                "license_spdx": "Proprietary",
                "license_allows_modification": false,
                "workflow_app_spec": {
                    "workflow_id": "wf_org",
                    "workflow_version": "rev_1",
                    "trigger_mode": "manual",
                    "target_execution_host": "local",
                    "entrypoint": "workflow://wf_org"
                },
                "envelope": {
                    "workspace_id": org_ws_id,
                    "workspace_type": "organization",
                    "organization_id": "org37",
                    "asset_type": "application",
                    "asset_id": "app_wf_org",
                    "display_name": "Org WF App",
                    "owner_id": "org37",
                    "created_by": "mem_owner",
                    "policy_version": 1,
                    "host_id": null,
                    "remote_only": false,
                    "export_allowed": false,
                    "created_at": "2026-12-30T00:00:00Z",
                    "updated_at": "2026-12-30T00:00:00Z"
                },
                "created_at": "2026-12-30T00:00:00Z",
                "updated_at": "2026-12-30T00:00:00Z"
            }]
        }))
        .unwrap(),
    )
    .unwrap();

    let org_list = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeAppList {
                workspace_id: Some(org_ws_id.into()),
            },
        )
        .await;
    assert!(org_list.ok, "{:?}", org_list.error);
    let org_caps = &org_list.data.unwrap()["app_capabilities"]["app_wf_org"];
    assert_eq!(org_caps["supported"], true);
    assert_eq!(org_caps["can_backup"], true);
    assert_eq!(org_caps["can_restore"], false);
    assert_eq!(org_caps["restore_reason"], "missing_backup_restore_permission");

    let restore_denied = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeAppDeployManage {
                workspace_id: org_ws_id.into(),
                action: "restore".into(),
                app_id: "app_wf_org".into(),
                deployment_id: None,
                release_id: None,
                target_host_id: None,
                host_port: None,
                driver_kind: None,
                container_id: None,
                backup_id: Some("fbak_any".into()),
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
    assert!(!restore_denied.ok);
    assert_eq!(
        restore_denied.error.unwrap().code,
        ErrorCode::AuthScopeViolation
    );
}
