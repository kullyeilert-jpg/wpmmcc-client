use wpmmcc_protocol::{
    FadeAction, FadeAssetEnvelope, FadeAssetType, FadeAuthorizationCheckInput,
    FadeConnectionState, FadeDeviceRecord, FadeLicenseState, FadeOrgMemberGrant,
    FadeWorkspace, FadeWorkspaceType, builtin_job_role_templates, compute_effective_actions,
    evaluate_fade_authorization, evaluate_member_effective_preview, expand_legacy_fade_actions,
    migrate_member_overrides_v6_to_v7,
};

fn sample_org_ws(member_id: &str) -> FadeWorkspace {
    FadeWorkspace {
        workspace_id: "org_ws_inst1_org1".into(),
        workspace_type: FadeWorkspaceType::Organization,
        display_name: "Acme Channel".into(),
        organization_id: Some("org1".into()),
        org_instance_id: Some("inst1".into()),
        org_server_url: Some("https://channel.example".into()),
        department_id: None,
        active_member_id: Some(member_id.into()),
        active_member_login: Some("li".into()),
        active_role_id: Some("developer".into()),
        active_role_name: Some("Developer".into()),
        device_id: "dev_1".into(),
        connection_state: FadeConnectionState::ActiveOnline,
        license_state: FadeLicenseState::Active,
        offline_allowed: false,
        offline_lease_expires_at: None,
        policy_version: 1,
        updated_at: "2026-12-30T00:00:00Z".into(),
    }
}

fn sample_device(member_id: &str, local_exec: bool) -> FadeDeviceRecord {
    FadeDeviceRecord {
        device_id: "dev_1".into(),
        organization_id: "org1".into(),
        member_id: member_id.into(),
        device_label: "Workstation".into(),
        platform_os: "linux".into(),
        status: "active".into(),
        local_exec_authorized: local_exec,
        offline_lease_allowed: false,
        offline_lease_ttl_hours: 24,
        last_seen_at: "2026-12-30T00:00:00Z".into(),
    }
}

#[test]
fn t3_1_39_actions_expiry_personal_and_app_scope_enforcement() {
    assert_eq!(FadeAction::all().len(), 39);

    // Expiry rules (§9.1)
    assert!(FadeAction::AppUse.allowed_during_license_expiry(false));
    assert!(FadeAction::NodeDiagnosticsExport.allowed_during_license_expiry(false));
    assert!(FadeAction::FeedbackHandle.allowed_during_license_expiry(false));
    assert!(!FadeAction::AppConfigure.allowed_during_license_expiry(false));
    assert!(!FadeAction::AppUninstall.allowed_during_license_expiry(false));

    // Personal workspace rules (§9.1)
    assert!(FadeAction::AppUse.allowed_in_personal_workspace());
    assert!(FadeAction::AppConfigure.allowed_in_personal_workspace());
    assert!(FadeAction::AppUninstall.allowed_in_personal_workspace());
    assert!(!FadeAction::NodeDiagnosticsExport.allowed_in_personal_workspace());
    assert!(!FadeAction::FeedbackHandle.allowed_in_personal_workspace());

    // App scope MUST be enforced on ALL 4 app actions (AppUse, AppConfigure, AppOperate, AppUninstall)
    let ws = sample_org_ws("mem_staff");
    let dev = sample_device("mem_staff", true);
    let mut member = FadeOrgMemberGrant {
        member_id: "mem_staff".into(),
        organization_id: "org1".into(),
        org_instance_id: "inst1".into(),
        login_handle: "staff".into(),
        display_name: "Staff".into(),
        role_id: "role_staff".into(),
        role_name: "Store Staff".into(),
        department_id: None,
        status: "active".into(),
        extra_actions: vec![
            FadeAction::AppUse,
            FadeAction::AppConfigure,
            FadeAction::AppOperate,
            FadeAction::AppUninstall,
        ],
        denied_actions: vec![],
        effective_actions: vec![],
        granted_project_ids: vec![],
        export_authorized_project_ids: vec![],
        granted_host_ids: vec![],
        granted_app_ids: vec!["app_allowed".into()],
        granted_container_ids: vec![],
        authorized_device_ids: vec!["dev_1".into()],
        policy_version: 1,
        updated_at: "2026-12-30T00:00:00Z".into(),
    };
    member.recompute_effective_actions(&[]);

    for action in [
        FadeAction::AppUse,
        FadeAction::AppConfigure,
        FadeAction::AppOperate,
        FadeAction::AppUninstall,
    ] {
        let mk_app = |aid: &str| FadeAssetEnvelope {
            workspace_id: ws.workspace_id.clone(),
            workspace_type: FadeWorkspaceType::Organization,
            organization_id: Some("org1".into()),
            asset_type: FadeAssetType::Application,
            asset_id: aid.into(),
            display_name: aid.into(),
            owner_id: "org1".into(),
            created_by: "mem_owner".into(),
            policy_version: 1,
            host_id: None,
            remote_only: false,
            export_allowed: false,
            created_at: "2026-12-30T00:00:00Z".into(),
            updated_at: "2026-12-30T00:00:00Z".into(),
        };
        assert!(
            evaluate_fade_authorization(&FadeAuthorizationCheckInput {
                workspace: ws.clone(),
                target_asset: Some(mk_app("app_allowed")),
                action,
                member_grant: Some(member.clone()),
                device_record: Some(dev.clone()),
                offline_lease: None,
                expected_org_pubkey_b64: None,
                l3_human_approved: true,
                is_emergency_recovery: false,
                now_rfc3339: "2026-12-30T00:00:00Z".into(),
            })
            .is_ok(),
            "{action:?} should succeed for granted app"
        );
        let denied = evaluate_fade_authorization(&FadeAuthorizationCheckInput {
            workspace: ws.clone(),
            target_asset: Some(mk_app("app_secret")),
            action,
            member_grant: Some(member.clone()),
            device_record: Some(dev.clone()),
            offline_lease: None,
            expected_org_pubkey_b64: None,
            l3_human_approved: true,
            is_emergency_recovery: false,
            now_rfc3339: "2026-12-30T00:00:00Z".into(),
        })
        .unwrap_err();
        assert!(
            denied.contains("ORG_APP_SCOPE_DENIED"),
            "{action:?} MUST enforce app scope, got: {denied}"
        );
    }
}

#[test]
fn t3_1_v6_to_v7_migration_preserves_exact_member_capabilities_with_overrides() {
    let old_role = vec![FadeAction::ProjectReadMeta, FadeAction::AppOperate];
    let old_extra = vec![FadeAction::ProjectDevWrite];
    let old_denied = vec![FadeAction::AppOperate];
    let new_role = vec![
        FadeAction::ProjectReadMeta,
        FadeAction::AppUse,
        FadeAction::AppOperate,
        FadeAction::AppUninstall,
    ];

    let (new_extra, new_denied) = migrate_member_overrides_v6_to_v7(
        &old_role,
        &old_extra,
        &old_denied,
        &new_role,
        false,
        "active",
    );
    let migrated_eff = compute_effective_actions(&new_role, &new_extra, &new_denied, "active");

    let old_eff = compute_effective_actions(&old_role, &old_extra, &old_denied, "active");
    let expected = expand_legacy_fade_actions(&old_eff);
    assert_eq!(migrated_eff, expected);

    // Member explicitly denied AppOperate -> MUST NOT gain AppUninstall!
    assert!(!migrated_eff.contains(&FadeAction::AppOperate));
    assert!(!migrated_eff.contains(&FadeAction::AppUninstall));
    // Member had extra ProjectDevWrite -> MUST gain AppUse + AppConfigure!
    assert!(migrated_eff.contains(&FadeAction::AppUse));
    assert!(migrated_eff.contains(&FadeAction::AppConfigure));
}

#[test]
fn t3_3_five_job_role_templates_and_preview_matches_execution_one_to_one() {
    let templates = builtin_job_role_templates();
    assert_eq!(templates.len(), 5);

    for tpl in templates {
        let mid = format!("mem_{}", tpl.template_id);
        let ws = sample_org_ws(&mid);
        let dev = sample_device(&mid, false); // device not authorized for local exec
        let member = FadeOrgMemberGrant {
            member_id: mid,
            organization_id: "org1".into(),
            org_instance_id: "inst1".into(),
            login_handle: tpl.template_id.clone(),
            display_name: tpl.name_zh.clone(),
            role_id: format!("role_{}", tpl.template_id),
            role_name: tpl.name_zh.clone(),
            department_id: None,
            status: "active".into(),
            extra_actions: vec![],
            denied_actions: vec![],
            effective_actions: vec![],
            granted_project_ids: vec!["proj_a".into()],
            export_authorized_project_ids: vec![],
            granted_host_ids: vec!["host_1".into()],
            granted_app_ids: vec!["app_1".into()],
            granted_container_ids: vec![],
            authorized_device_ids: vec!["dev_1".into()],
            policy_version: 1,
            updated_at: "2026-12-30T00:00:00Z".into(),
        };

        let preview = evaluate_member_effective_preview(
            &ws,
            &member,
            &tpl.default_actions,
            Some("proj_a"),
            Some("app_1"),
            Some("host_1"),
            Some(&dev),
            vec![],
        );
        assert_eq!(preview.decisions.len(), 39);
        assert!(!preview.summary_zh.is_empty());
        assert!(!preview.summary_en.is_empty());

        let can = |a: FadeAction| preview.decisions.iter().find(|d| d.action == a).unwrap().allowed;
        match tpl.template_id.as_str() {
            "job_store_staff" => {
                assert!(can(FadeAction::AppUse));
                assert!(!can(FadeAction::AppOperate));
                assert!(!can(FadeAction::AppUninstall));
                assert!(!can(FadeAction::ProjectSourceRead));
            }
            "job_developer" => {
                assert!(can(FadeAction::ProjectDevWrite));
                assert!(can(FadeAction::AppUse));
                assert!(can(FadeAction::AppConfigure));
                assert!(!can(FadeAction::ProjectExport));
                assert!(!can(FadeAction::RemoteDeployProd));
            }
            "job_tester" => {
                assert!(can(FadeAction::ProjectTestPreview));
                assert!(can(FadeAction::WorkflowRun));
                assert!(!can(FadeAction::ProjectSourceRead));
                assert!(!can(FadeAction::WorkflowManage));
            }
            "job_operator" => {
                assert!(can(FadeAction::HostManage));
                assert!(can(FadeAction::AppOperate));
                assert!(can(FadeAction::RemoteDeployStaging));
                assert!(!can(FadeAction::RemoteDeployProd));
                assert!(!can(FadeAction::ProjectSourceRead));
            }
            "job_reviewer" => {
                assert!(can(FadeAction::ProjectPublishApprove));
                assert!(can(FadeAction::AuditRead));
                assert!(!can(FadeAction::ProjectDevWrite));
                assert!(!can(FadeAction::HostManage));
            }
            other => panic!("unexpected template {other}"),
        }
    }
}
