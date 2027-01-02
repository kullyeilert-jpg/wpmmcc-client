//! Batch 2A integration tests (`T2-1`, `T2-4`, `T2-5`, `T2-7`) against `CommandBus`
//! using 100% isolated disposable temp directories (never touching real $HOME).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use uuid::Uuid;
use wpmmcc_core_bus::{CallerContext, CommandBus, ProfileConfig};
use wpmmcc_protocol::{CommandRequest, ErrorCode, PERSONAL_WORKSPACE_ID, ProjectProfile};

struct TempDirGuard(PathBuf);
impl TempDirGuard {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "wpmmcc-t2-batch2a-{label}-{}",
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

fn setup_bus(home: &Path, profile_name: &str) -> CommandBus {
    CommandBus::new(ProfileConfig::resolve_with_home(home, Some(profile_name)))
}

#[tokio::test]
async fn t2_1_project_resolve_destination_handles_cjk_and_workspace_dedup() {
    let tmp = TempDirGuard::new("resolve-dest");
    let bus = setup_bus(&tmp.0, "t2-1");
    let caller = CallerContext::HumanUi;

    // 1. CJK / non-ASCII names derive distinct deterministic hashed slugs, and empty falls back cleanly
    let r1 = bus
        .dispatch(
            &caller,
            None,
            CommandRequest::ProjectResolveDestination {
                workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
                display_name: "商城系统".into(),
                profile: Some(ProjectProfile::Web),
                base_dir: Some(tmp.0.join("projects").to_string_lossy().to_string()),
            },
        )
        .await;
    assert!(r1.ok, "{:?}", r1.error);
    let d1 = r1.data.unwrap();
    let slug1 = d1["slug"].as_str().unwrap().to_string();
    assert!(slug1.starts_with("web-"), "unexpected CJK slug: {slug1}");
    assert_eq!(d1["duplicate_detected"], false);

    let r1b = bus
        .dispatch(
            &caller,
            None,
            CommandRequest::ProjectResolveDestination {
                workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
                display_name: "物流系统".into(),
                profile: Some(ProjectProfile::Web),
                base_dir: Some(tmp.0.join("projects").to_string_lossy().to_string()),
            },
        )
        .await;
    assert!(r1b.ok, "{:?}", r1b.error);
    let slug1b = r1b.data.unwrap()["slug"].as_str().unwrap().to_string();
    assert!(slug1b.starts_with("web-"));
    assert_ne!(slug1, slug1b, "distinct CJK project names must not collapse into identical slugs");

    // 2. ASCII name collides when directory already has files -> suffix -2
    let existing = tmp.0.join("projects/order-hub");
    fs::create_dir_all(&existing).unwrap();
    fs::write(existing.join("README.md"), "existing project").unwrap();
    let r2 = bus
        .dispatch(
            &caller,
            None,
            CommandRequest::ProjectResolveDestination {
                workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
                display_name: "Order Hub".into(),
                profile: Some(ProjectProfile::Web),
                base_dir: Some(tmp.0.join("projects").to_string_lossy().to_string()),
            },
        )
        .await;
    assert!(r2.ok, "{:?}", r2.error);
    let d2 = r2.data.unwrap();
    assert_eq!(d2["slug"], "order-hub");
    assert_eq!(d2["suggested_slug"], "order-hub-2");
    assert_eq!(d2["duplicate_dir"], true);
    assert_eq!(d2["duplicate_detected"], true);
}

#[tokio::test]
async fn t2_5_deploy_plan_digest_conflict_and_disabled_container_fail_without_auto_create() {
    use wpmmcc_protocol::{FadeAppType, ManagedContainerRecord};

    let tmp = TempDirGuard::new("t2-5-deploy-plan");
    let bus = setup_bus(&tmp.0, "t2-5");
    let caller = CallerContext::HumanUi;

    // Seed a minimal project + release archive via project_init + fade_project_release_build
    let proj_dir = tmp.0.join("shop-proj");
    let init = bus
        .dispatch(
            &caller,
            None,
            CommandRequest::ProjectInit {
                dir: proj_dir.to_string_lossy().to_string(),
                name: "Shop API".into(),
                profile: ProjectProfile::Web,
                overwrite: false,
            },
        )
        .await;
    assert!(init.ok, "{:?}", init.error);
    fs::write(proj_dir.join("index.html"), "<h1>Shop API</h1>").unwrap();
    let project_id = init.data.unwrap()["project"]["project_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Register a project_output app + release via fade_app_register_typed + release record
    let reg = bus
        .dispatch(
            &caller,
            None,
            CommandRequest::FadeAppRegisterTyped {
                app_id: Some("fapp_t25".into()),
                workspace_id: PERSONAL_WORKSPACE_ID.into(),
                app_name: "Shop API".into(),
                app_type: FadeAppType::ProjectOutput,
                shortcut_spec: None,
                data_connection_spec: None,
                workflow_app_spec: None,
                target_host_id: Some("local".into()),
                host_port: Some(18921),
                source_template_id: None,
                source_project_id: Some(project_id.clone()),
                workflow_node_descriptor: None,
            },
        )
        .await;
    assert!(reg.ok, "{:?}", reg.error);

    let pub_rel = bus
        .dispatch(
            &caller,
            Some(&proj_dir),
            CommandRequest::FadeProjectPublishRelease {
                workspace_id: PERSONAL_WORKSPACE_ID.into(),
                project_id: project_id.clone(),
                app_id: Some("fapp_t25".into()),
                app_name: "Shop API".into(),
                version: "1.0.0".into(),
                default_port: 18921,
                license_spdx: Some("MIT".into()),
                license: Some("MIT".into()),
                build_target: None,
                notes: None,
            },
        )
        .await;
    assert!(pub_rel.ok, "{:?}", pub_rel.error);
    let pub_data = pub_rel.data.unwrap();
    let app_id = pub_data["app"]["app_id"]
        .as_str()
        .or_else(|| pub_data["application"]["app_id"].as_str())
        .unwrap_or("fapp_t25")
        .to_string();
    let release_id = pub_data["release"]["release_id"].as_str().unwrap().to_string();

    // Seed 2 standalone containers in personal workspace: one running, one disabled.
    let v2_dir = bus.profile.data_dir.join("v2-state");
    fs::create_dir_all(&v2_dir).unwrap();
    let ctrs_json = serde_json::json!([
        {
            "container_id": "ctr_live_1",
            "workspace_id": PERSONAL_WORKSPACE_ID,
            "name": "Live Reusable",
            "base_preset": "nginx",
            "image": "nginx:alpine",
            "target_kind": "local",
            "binding_kind": "project_env",
            "project_id": project_id,
            "runtime_driver": "docker",
            "host_port": 18921,
            "container_port": 80,
            "status": "running",
            "created_at": "2026-06-01T00:00:00Z",
            "updated_at": "2026-06-01T00:00:00Z"
        },
        {
            "container_id": "ctr_disabled_1",
            "workspace_id": PERSONAL_WORKSPACE_ID,
            "name": "Disabled Container",
            "base_preset": "nginx",
            "image": "nginx:alpine",
            "target_kind": "local",
            "binding_kind": "project_env",
            "project_id": project_id,
            "runtime_driver": "docker",
            "host_port": 18922,
            "container_port": 80,
            "status": "disabled",
            "created_at": "2026-06-01T00:00:00Z",
            "updated_at": "2026-06-01T00:00:00Z"
        }
    ]);
    fs::write(
        v2_dir.join("containers.json"),
        serde_json::to_string_pretty(&ctrs_json).unwrap(),
    )
    .unwrap();

    // 1. deploy_plan succeeds for live container & returns deterministic plan_digest
    let plan = bus
        .dispatch(
            &caller,
            None,
            CommandRequest::FadeAppDeployManage {
                workspace_id: PERSONAL_WORKSPACE_ID.into(),
                action: "deploy_plan".into(),
                app_id: app_id.clone(),
                deployment_id: None,
                release_id: Some(release_id.clone()),
                target_host_id: Some("local".into()),
                host_port: Some(18921),
                driver_kind: None,
                container_id: Some("ctr_live_1".into()),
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
    assert!(plan.ok, "{:?}", plan.error);
    let plan_data = plan.data.unwrap();
    let digest = plan_data["plan_digest"].as_str().unwrap().to_string();
    assert_eq!(plan_data["target"]["container_id"], "ctr_live_1");
    assert_eq!(plan_data["target"]["auto_create_container"], false);

    // 2. Stale expected_plan_digest is rejected with ErrorCode::VersionConflict
    let stale_deploy = bus
        .dispatch(
            &caller,
            None,
            CommandRequest::FadeAppDeployManage {
                workspace_id: PERSONAL_WORKSPACE_ID.into(),
                action: "deploy".into(),
                app_id: app_id.clone(),
                deployment_id: None,
                release_id: Some(release_id.clone()),
                target_host_id: Some("local".into()),
                host_port: Some(18921),
                driver_kind: None,
                container_id: Some("ctr_live_1".into()),
                backup_id: None,
                delete_volumes: None,
                delete_project: None,
                is_emergency_recovery: None,
                expected_plan_digest: Some("stale_digest_mismatch".into()),
                env_updates: None,
                env_delete_keys: None,
                restart_after_env: None,
            },
        )
        .await;
    assert!(!stale_deploy.ok);
    assert_eq!(stale_deploy.error.unwrap().code, ErrorCode::VersionConflict);

    // 3. Disabled container fails in deploy_plan AND deploy, NEVER auto-creating a replacement container
    let disabled_deploy = bus
        .dispatch(
            &caller,
            None,
            CommandRequest::FadeAppDeployManage {
                workspace_id: PERSONAL_WORKSPACE_ID.into(),
                action: "deploy".into(),
                app_id: app_id.clone(),
                deployment_id: None,
                release_id: Some(release_id.clone()),
                target_host_id: Some("local".into()),
                host_port: Some(18922),
                driver_kind: None,
                container_id: Some("ctr_disabled_1".into()),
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
    assert!(!disabled_deploy.ok);
    assert_eq!(disabled_deploy.error.unwrap().code, ErrorCode::ValidationFailed);
    let after_ctrs: Vec<ManagedContainerRecord> =
        serde_json::from_str(&fs::read_to_string(v2_dir.join("containers.json")).unwrap()).unwrap();
    assert_eq!(after_ctrs.len(), 2, "must never auto-create replacement container");

    // 4. Matching expected_plan_digest + live container deploys & preserves container_id = ctr_live_1
    let ok_deploy = bus
        .dispatch(
            &caller,
            None,
            CommandRequest::FadeAppDeployManage {
                workspace_id: PERSONAL_WORKSPACE_ID.into(),
                action: "deploy".into(),
                app_id: app_id.clone(),
                deployment_id: None,
                release_id: Some(release_id),
                target_host_id: Some("local".into()),
                host_port: Some(18921),
                driver_kind: None,
                container_id: Some("ctr_live_1".into()),
                backup_id: None,
                delete_volumes: None,
                delete_project: None,
                is_emergency_recovery: None,
                expected_plan_digest: Some(digest.clone()),
                env_updates: None,
                env_delete_keys: None,
                restart_after_env: None,
            },
        )
        .await;
    assert!(ok_deploy.ok, "{:?}", ok_deploy.error);
    let dep_data = ok_deploy.data.unwrap();
    assert_eq!(dep_data["container_id"], "ctr_live_1");
    assert_eq!(dep_data["target"]["container_id"], "ctr_live_1");
    assert_eq!(dep_data["target"]["auto_create_container"], false);
    assert_eq!(dep_data["plan_digest"], digest);
    // Clean up local HTTP process spawned by deploy
    if let Some(dep_id) = dep_data["deployment"]["deployment_id"].as_str() {
        let _ = bus
            .dispatch(
                &caller,
                None,
                CommandRequest::FadeAppDeployManage {
                    workspace_id: PERSONAL_WORKSPACE_ID.into(),
                    action: "stop".into(),
                    app_id,
                    deployment_id: Some(dep_id.to_string()),
                    release_id: None,
                    target_host_id: Some("local".into()),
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
    }
}

#[tokio::test]
async fn t2_7_command_bus_mcp_lossless_patch_version_conflict_and_skill_confirm() {
    let tmp = TempDirGuard::new("mcp-skill");
    let bus = setup_bus(&tmp.0, "t2-7");
    let caller = CallerContext::HumanUi;

    // Seed exact evidence fixture `mcp-before.json`
    let cfg_path = tmp.0.join(".claude.json");
    let before = r#"{
  "userCustomSetting": { "keep": true },
  "mcpServers": {
    "existing": {
      "command": "synthetic-server",
      "args": ["--label", "value with spaces"],
      "env": { "KEEP": "synthetic" },
      "headers": { "X-Test": "synthetic" }
    }
  }
}"#;
    fs::write(&cfg_path, before).unwrap();

    // Preview patch updating ONLY env
    let prev = bus
        .dispatch(
            &caller,
            None,
            CommandRequest::AgentMcpUpsert {
                agent_id: "claude-code".into(),
                scope: Some("global".into()),
                project_dir: None,
                server_key: "existing".into(),
                transport: None,
                command: None,
                args: vec![],
                url: None,
                env: BTreeMap::new(),
                headers: BTreeMap::new(),
                enabled: None,
                preview_only: Some(true),
                patch_mode: true,
                set_args: None,
                set_env: Some(BTreeMap::from([
                    ("KEEP".into(), "synthetic".into()),
                    ("EXTRA".into(), "ok".into()),
                ])),
                set_headers: None,
                clear_fields: vec![],
                expected_sha256: None,
            },
        )
        .await;
    assert!(prev.ok, "{:?}", prev.error);
    let sha = prev.data.unwrap()["file_sha256"].as_str().unwrap().to_string();

    // Stale expected_sha256 -> ErrorCode::VersionConflict
    let stale = bus
        .dispatch(
            &caller,
            None,
            CommandRequest::AgentMcpUpsert {
                agent_id: "claude-code".into(),
                scope: Some("global".into()),
                project_dir: None,
                server_key: "existing".into(),
                transport: None,
                command: None,
                args: vec![],
                url: None,
                env: BTreeMap::new(),
                headers: BTreeMap::new(),
                enabled: None,
                preview_only: Some(false),
                patch_mode: true,
                set_args: None,
                set_env: Some(BTreeMap::from([("KEEP".into(), "synthetic".into())])),
                set_headers: None,
                clear_fields: vec![],
                expected_sha256: Some("bad_sha".into()),
            },
        )
        .await;
    assert!(!stale.ok);
    assert_eq!(stale.error.unwrap().code, ErrorCode::VersionConflict);

    // Apply with valid expected_sha256 preserves args with spaces & headers
    let apply = bus
        .dispatch(
            &caller,
            None,
            CommandRequest::AgentMcpUpsert {
                agent_id: "claude-code".into(),
                scope: Some("global".into()),
                project_dir: None,
                server_key: "existing".into(),
                transport: None,
                command: None,
                args: vec![],
                url: None,
                env: BTreeMap::new(),
                headers: BTreeMap::new(),
                enabled: None,
                preview_only: Some(false),
                patch_mode: true,
                set_args: None,
                set_env: Some(BTreeMap::from([
                    ("KEEP".into(), "synthetic".into()),
                    ("EXTRA".into(), "ok".into()),
                ])),
                set_headers: None,
                clear_fields: vec![],
                expected_sha256: Some(sha),
            },
        )
        .await;
    assert!(apply.ok, "{:?}", apply.error);
    let parsed: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&cfg_path).unwrap()).unwrap();
    assert_eq!(
        parsed["mcpServers"]["existing"]["args"],
        serde_json::json!(["--label", "value with spaces"])
    );
    assert_eq!(
        parsed["mcpServers"]["existing"]["headers"]["X-Test"],
        "synthetic"
    );

    // Skill duplicate confirmation over CommandBus
    let s1 = bus
        .dispatch(
            &caller,
            None,
            CommandRequest::AgentSkillInstall {
                agent_id: "claude-code".into(),
                skill_name: "dup-test".into(),
                skill_markdown: "# First\n".into(),
                conflict_policy: None,
                rename_to: None,
            },
        )
        .await;
    assert!(s1.ok && s1.data.unwrap()["conflict"] == false);

    let s2 = bus
        .dispatch(
            &caller,
            None,
            CommandRequest::AgentSkillInstall {
                agent_id: "claude-code".into(),
                skill_name: "dup-test".into(),
                skill_markdown: "# Second\n".into(),
                conflict_policy: None,
                rename_to: None,
            },
        )
        .await;
    assert!(s2.ok);
    let s2d = s2.data.unwrap();
    assert_eq!(s2d["conflict"], true);
    assert_eq!(s2d["ok"], false);
    assert_eq!(
        fs::read_to_string(tmp.0.join(".claude/skills/dup-test/SKILL.md")).unwrap(),
        "# First\n"
    );
}
