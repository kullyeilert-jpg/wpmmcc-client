use std::fs;
use std::path::PathBuf;

use uuid::Uuid;
use wpmmcc_core_bus::{CallerContext, CommandBus, ProfileConfig};
use wpmmcc_protocol::{
    AppShortcutSpec, AppWorkflowSpec, CommandRequest, ErrorCode, FadeAction, FadeAppType,
    FadeConnectionState, FadeDeviceRecord, FadeLicenseState, FadeOrgMemberGrant, FadeWorkspace,
    FadeWorkspaceType,
};

struct TempDir(PathBuf);
impl TempDir {
    fn new(label: &str) -> Self {
        let p = std::env::temp_dir().join(format!("wpmmcc-t3-bus-{label}-{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[tokio::test]
async fn t3_1_2_and_7_app_action_split_enforced_and_workflow_app_backup_scope_reported() {
    let dir = TempDir::new("app-split");
    let home = dir.0.join("home");
    fs::create_dir_all(&home).unwrap();
    let cfg = ProfileConfig::resolve_with_home(&home, Some("t3app"));
    let bus = CommandBus::new(cfg.clone());

    // 1. Register a Shortcut app and a WorkflowApp in Personal workspace first, then test Org RBAC split!
    let sc = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeAppRegisterTyped {
                app_id: None,
                workspace_id: "personal".into(),
                app_name: "POS Portal".into(),
                app_type: FadeAppType::Shortcut,
                shortcut_spec: Some(AppShortcutSpec {
                    target_kind: "external_url".into(),
                    target: "https://pos.example.com".into(),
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
    assert!(sc.ok, "shortcut register failed: {:?}", sc.error);
    let sc_id = sc.data.unwrap()["application"]["app_id"].as_str().unwrap().to_string();

    let wf = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeAppRegisterTyped {
                app_id: None,
                workspace_id: "personal".into(),
                app_name: "Daily Sync Workflow App".into(),
                app_type: FadeAppType::WorkflowApp,
                shortcut_spec: None,
                data_connection_spec: None,
                workflow_app_spec: Some(AppWorkflowSpec {
                    workflow_id: "wf_daily".into(),
                    workflow_version: Some("v2".into()),
                    trigger_mode: Some("manual".into()),
                    target_execution_host: None,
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
    assert!(wf.ok, "workflow app register failed: {:?}", wf.error);
    let wf_id = wf.data.unwrap()["application"]["app_id"].as_str().unwrap().to_string();

    // Verify FadeAppList returns explicit T3-7 backup capability & workflow scope includes/excludes!
    let list = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeAppList {
                workspace_id: Some("personal".into()),
            },
        )
        .await;
    assert!(list.ok, "list failed: {:?}", list.error);
    let caps = &list.data.unwrap()["app_capabilities"];
    assert_eq!(caps[&sc_id]["supported"], false);
    assert_eq!(caps[&sc_id]["backup_reason"], "unsupported_app_type");
    assert_eq!(caps[&wf_id]["supported"], true);
    assert!(
        caps[&wf_id]["backup_scope_includes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "workflow_definition")
    );
    assert!(
        caps[&wf_id]["backup_scope_excludes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "runtime_secrets")
    );

    // 2. Seed an Org workspace where member has ONLY `AppUse` on `app_pos` (store staff role):
    //    - Shortcut launch (`AppUse`) MUST SUCCEED
    //    - Editing shortcut (`AppConfigure`) MUST FAIL with AuthScopeViolation
    //    - Stop (`AppOperate`) MUST FAIL with AuthScopeViolation
    //    - Uninstall (`AppUninstall`) MUST FAIL with AuthScopeViolation
    let org_ws_id = "org_ws_inst3_org3";
    let reg_path = cfg.data_dir.join("fade").join("workspaces_registry.json");
    let mut reg_val: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&reg_path).unwrap()).unwrap();
    let dev_id = reg_val["device_id"].as_str().unwrap().to_string();
    let ws = FadeWorkspace {
        workspace_id: org_ws_id.into(),
        workspace_type: FadeWorkspaceType::Organization,
        display_name: "Retail Channel".into(),
        organization_id: Some("org3".into()),
        org_instance_id: Some("inst3".into()),
        org_server_url: Some("https://retail.example".into()),
        department_id: None,
        active_member_id: Some("mem_clerk".into()),
        active_member_login: Some("clerk".into()),
        active_role_id: Some("role_staff".into()),
        active_role_name: Some("Store Staff".into()),
        device_id: dev_id.clone(),
        connection_state: FadeConnectionState::ActiveOnline,
        license_state: FadeLicenseState::Active,
        offline_allowed: false,
        offline_lease_expires_at: None,
        policy_version: 1,
        updated_at: "2026-12-30T00:00:00Z".into(),
    };
    let mut grant = FadeOrgMemberGrant {
        member_id: "mem_clerk".into(),
        organization_id: "org3".into(),
        org_instance_id: "inst3".into(),
        login_handle: "clerk".into(),
        display_name: "Clerk".into(),
        role_id: "role_staff".into(),
        role_name: "Store Staff".into(),
        department_id: None,
        status: "active".into(),
        extra_actions: vec![FadeAction::AppUse],
        denied_actions: vec![],
        effective_actions: vec![],
        granted_project_ids: vec![],
        export_authorized_project_ids: vec![],
        granted_host_ids: vec![],
        granted_app_ids: vec!["app_pos".into()],
        granted_container_ids: vec![],
        authorized_device_ids: vec![dev_id.clone()],
        policy_version: 1,
        updated_at: "2026-12-30T00:00:00Z".into(),
    };
    grant.recompute_effective_actions(&[]);
    let dev_rec = FadeDeviceRecord {
        device_id: dev_id.clone(),
        organization_id: "org3".into(),
        member_id: "mem_clerk".into(),
        device_label: "POS".into(),
        platform_os: "linux".into(),
        status: "active".into(),
        local_exec_authorized: false,
        offline_lease_allowed: false,
        offline_lease_ttl_hours: 24,
        last_seen_at: "2026-12-30T00:00:00Z".into(),
    };
    reg_val["workspaces"].as_array_mut().unwrap().push(serde_json::to_value(&ws).unwrap());
    reg_val["member_grants"][org_ws_id] = serde_json::to_value(&grant).unwrap();
    reg_val["device_records"][org_ws_id] = serde_json::to_value(&dev_rec).unwrap();
    fs::write(&reg_path, serde_json::to_string_pretty(&reg_val).unwrap()).unwrap();

    // Seed `app_pos` in org workspace partition
    let part_dir = cfg.data_dir.join("fade").join("workspaces").join(org_ws_id);
    fs::create_dir_all(&part_dir).unwrap();
    let app_pos = serde_json::json!({
        "schema_version": 2,
        "applications": [{
            "app_id": "app_pos",
            "name": "POS App",
            "app_type": "shortcut",
            "origin_kind": "shortcut",
            "has_source_code": false,
            "license_spdx": "Proprietary",
            "license_allows_modification": false,
            "shortcut_spec": {
                "target_kind": "external_url",
                "target": "https://pos.example.com",
                "args": [],
                "open_in_browser": true
            },
            "envelope": {
                "workspace_id": org_ws_id,
                "workspace_type": "organization",
                "organization_id": "org3",
                "asset_type": "application",
                "asset_id": "app_pos",
                "display_name": "POS App",
                "owner_id": "org3",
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
    });
    fs::write(
        part_dir.join("partition_state.json"),
        serde_json::to_string_pretty(&app_pos).unwrap(),
    )
    .unwrap();

    // Clerk CAN see `app_pos` with `can_use=true, can_configure=false, can_operate=false, can_uninstall=false`
    let org_list = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeAppList {
                workspace_id: Some(org_ws_id.into()),
            },
        )
        .await;
    assert!(org_list.ok, "org list failed: {:?}", org_list.error);
    let org_data = org_list.data.unwrap();
    assert_eq!(org_data["applications"].as_array().unwrap().len(), 1);
    assert_eq!(org_data["app_capabilities"]["app_pos"]["can_use"], true);
    assert_eq!(org_data["app_capabilities"]["app_pos"]["can_configure"], false);
    assert_eq!(org_data["app_capabilities"]["app_pos"]["can_operate"], false);
    assert_eq!(org_data["app_capabilities"]["app_pos"]["can_uninstall"], false);

    // Clerk CAN launch shortcut (`AppUse` allowed!)
    let launch = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeAppShortcutLaunch {
                workspace_id: org_ws_id.into(),
                app_id: "app_pos".into(),
            },
        )
        .await;
    assert!(launch.ok, "store staff with AppUse must be able to launch shortcut: {:?}", launch.error);

    // Clerk CANNOT configure/edit shortcut (`AppConfigure` denied!)
    let edit_denied = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeAppRegisterTyped {
                app_id: Some("app_pos".into()),
                workspace_id: org_ws_id.into(),
                app_name: "Hijacked POS".into(),
                app_type: FadeAppType::Shortcut,
                shortcut_spec: Some(AppShortcutSpec {
                    target_kind: "external_url".into(),
                    target: "https://evil.example.com".into(),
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
    assert!(!edit_denied.ok);
    assert_eq!(edit_denied.error.unwrap().code, ErrorCode::AuthScopeViolation);

    // Clerk CANNOT stop (`AppOperate`) or uninstall (`AppUninstall`)!
    for act in ["stop", "uninstall"] {
        let denied = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeAppDeployManage {
                    workspace_id: org_ws_id.into(),
                    action: act.into(),
                    app_id: "app_pos".into(),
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
        assert!(!denied.ok, "store staff MUST NOT be allowed to `{act}`");
        assert_eq!(denied.error.unwrap().code, ErrorCode::AuthScopeViolation);
    }

    // Revoke `AppUse` from clerk -> Shortcut launch MUST fail with AuthScopeViolation (never allowed without AppUse!)
    let mut no_use_grant = grant.clone();
    no_use_grant.extra_actions = vec![];
    no_use_grant.recompute_effective_actions(&[]);
    reg_val["member_grants"][org_ws_id] = serde_json::to_value(&no_use_grant).unwrap();
    fs::write(&reg_path, serde_json::to_string_pretty(&reg_val).unwrap()).unwrap();
    let launch_denied = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeAppShortcutLaunch {
                workspace_id: org_ws_id.into(),
                app_id: "app_pos".into(),
            },
        )
        .await;
    assert!(!launch_denied.ok, "member without AppUse MUST be denied shortcut launch");
    assert_eq!(launch_denied.error.unwrap().code, ErrorCode::AuthScopeViolation);
}
