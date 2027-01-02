//! Batch 10 regression test: verify `launch_shortcut_application` (`FadeAppShortcutLaunch`)
//! and `agent.open_path` (`AgentOpenPath`) NEVER spawn external `xdg-open`/`open`/`cmd` when
//! `WPMMCC_UI_BRIDGE_ACTIVE=1`, `WPMMCC_SHORTCUT_DRY_RUN=1`, or `CommandBus::set_headless_no_spawn(true)`
//! is active — even when `WPMMCC_UI_BRIDGE_SECRET` is completely absent from `std::env`.
//!
//! Because this is an integration test in `tests/`, `wpmmcc_core_bus` is compiled WITHOUT `cfg!(test)`,
//! exercising the exact production code path of `fade_runtime.rs` and `v2_hub.rs`!

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use uuid::Uuid;
use wpmmcc_core_bus::owner::{OwnerClient, OwnerServer};
use wpmmcc_core_bus::{CallerContext, CommandBus, ProfileConfig};
use wpmmcc_protocol::{AppShortcutSpec, CommandRequest, FadeAppType, PERSONAL_WORKSPACE_ID};

struct TempDirGuard(PathBuf);
impl TempDirGuard {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "wpmmcc-b10-headless-{label}-{}",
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

fn shortcut_register_req(name: &str, target: &str) -> CommandRequest {
    CommandRequest::FadeAppRegisterTyped {
        app_id: None,
        workspace_id: PERSONAL_WORKSPACE_ID.into(),
        app_name: name.into(),
        app_type: FadeAppType::Shortcut,
        shortcut_spec: Some(AppShortcutSpec {
            target_kind: "external_url".into(),
            target: target.into(),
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
    }
}

async fn exercise_shortcut_and_open_path(bus: &CommandBus, fake_home: &Path) {
    let caller = CallerContext::HumanUi;

    // 1. Register a real localhost shortcut (`open_in_browser: true`, non-RFC2606 URL!)
    //    so `is_rfc2606_example_url` is false and ONLY headless flags prevent external spawn.
    let reg = bus
        .dispatch(
            &caller,
            None,
            shortcut_register_req("B10 Headless Shortcut", "http://127.0.0.1:18080/health"),
        )
        .await;
    assert!(reg.ok, "register shortcut failed: {:?}", reg.error);
    let app_id = reg.data.unwrap()["application"]["app_id"]
        .as_str()
        .unwrap()
        .to_string();

    let launch = bus
        .dispatch(
            &caller,
            None,
            CommandRequest::FadeAppShortcutLaunch {
                workspace_id: PERSONAL_WORKSPACE_ID.into(),
                app_id,
            },
        )
        .await;
    assert!(launch.ok, "shortcut launch failed: {:?}", launch.error);
    let launch_data = launch.data.unwrap();
    assert_eq!(launch_data["launched"], true);
    assert_eq!(
        launch_data["spawned_external"], false,
        "launch_shortcut_application MUST NOT spawn external browser in headless mode"
    );

    // 2. Ensure `agent.open_path` targets an existing directory inside `fake_home` (which matches
    //    `dirs::home_dir()` in the child subprocess so `is_real_home == true`!).
    let claude_dir = fake_home.join(".claude");
    fs::create_dir_all(&claude_dir).expect("create .claude dir");
    let open_res = bus
        .dispatch(
            &caller,
            None,
            CommandRequest::AgentOpenPath {
                agent_id: "claude-code".into(),
                target_kind: "config".into(),
                project_dir: None,
            },
        )
        .await;
    assert!(open_res.ok, "agent.open_path failed: {:?}", open_res.error);
    let open_data = open_res.data.unwrap();
    assert_eq!(open_data["exists"], true);
    assert_eq!(
        open_data["opened"], false,
        "agent.open_path MUST NOT spawn external file manager in headless mode"
    );
}

#[tokio::test]
async fn b10_headless_env_and_bus_flag_prevent_external_spawn_without_ui_secret_env() {
    // Subprocess worker mode: runs under clean isolated HOME + sentinel PATH where
    // `WPMMCC_UI_BRIDGE_SECRET` is explicitly absent.
    if let Ok(mode) = std::env::var("WPMMCC_B10_CHILD_MODE") {
        assert!(
            std::env::var_os("WPMMCC_UI_BRIDGE_SECRET").is_none(),
            "child must not have WPMMCC_UI_BRIDGE_SECRET"
        );
        let fake_home = PathBuf::from(std::env::var("HOME").expect("child HOME"));
        let profile = ProfileConfig::resolve_with_home(&fake_home, Some("b10-child"));
        let bus = CommandBus::new(profile);
        if mode == "bus_flag" {
            assert!(std::env::var_os("WPMMCC_UI_BRIDGE_ACTIVE").is_none());
            assert!(std::env::var_os("WPMMCC_SHORTCUT_DRY_RUN").is_none());
            bus.set_headless_no_spawn(true);
        }
        exercise_shortcut_and_open_path(&bus, &fake_home).await;
        return;
    }

    let tmp = TempDirGuard::new("parent");
    let fake_bin = tmp.0.join("bin");
    fs::create_dir_all(&fake_bin).unwrap();
    let sentinel_file = tmp.0.join("external_spawned.marker");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for tool in ["xdg-open", "open"] {
            let script = fake_bin.join(tool);
            fs::write(
                &script,
                format!("#!/bin/sh\necho \"$0 $*\" >> \"{}\"\n", sentinel_file.display()),
            )
            .unwrap();
            fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        }
    }

    let orig_path = std::env::var("PATH").unwrap_or_default();
    let child_path = format!("{}:{orig_path}", fake_bin.display());
    let exe = std::env::current_exe().expect("current_exe");

    for (mode, extra_env) in [
        ("ui_bridge_active", Some(("WPMMCC_UI_BRIDGE_ACTIVE", "1"))),
        ("shortcut_dry_run", Some(("WPMMCC_SHORTCUT_DRY_RUN", "1"))),
        ("bus_flag", None),
    ] {
        let child_home = tmp.0.join(format!("home-{mode}"));
        fs::create_dir_all(&child_home).unwrap();
        let mut cmd = Command::new(&exe);
        cmd.arg("--exact")
            .arg("b10_headless_env_and_bus_flag_prevent_external_spawn_without_ui_secret_env")
            .arg("--nocapture")
            .env("WPMMCC_B10_CHILD_MODE", mode)
            .env("HOME", &child_home)
            .env("PATH", &child_path)
            .env_remove("WPMMCC_UI_BRIDGE_SECRET")
            .env_remove("WPMMCC_UI_BRIDGE_ACTIVE")
            .env_remove("WPMMCC_SHORTCUT_DRY_RUN")
            .env_remove("WPMMCC_HEADLESS_OPEN");
        if let Some((k, v)) = extra_env {
            cmd.env(k, v);
        }
        let out = cmd.output().expect("spawn child test");
        assert!(
            out.status.success(),
            "child mode `{mode}` failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !sentinel_file.exists(),
            "mode `{mode}` spawned external xdg-open/open! marker={}",
            fs::read_to_string(&sentinel_file).unwrap_or_default()
        );
    }

    // Also verify OwnerServer::start_with_full_options(..., headless_no_spawn = true) over HTTP
    // suppresses external spawns when dispatched via OwnerClient with `WPMMCC_UI_BRIDGE_SECRET` absent.
    let owner_home = tmp.0.join("owner-home");
    fs::create_dir_all(owner_home.join(".claude")).unwrap();
    let profile = ProfileConfig::resolve_with_home(&owner_home, Some("b10-owner"));
    let ui_secret = "b10-in-memory-ui-secret".to_string();
    let mut owner =
        OwnerServer::start_with_full_options(profile.clone(), Some(ui_secret.clone()), false, true)
            .expect("start headless owner");
    assert!(owner.bus().is_headless_no_spawn());

    let client = OwnerClient::connect_existing(&profile, Some(&ui_secret))
        .await
        .expect("connect owner");
    let reg = client
        .dispatch(
            &CallerContext::HumanUi,
            None,
            shortcut_register_req("Owner Headless Shortcut", "http://127.0.0.1:18081/health"),
        )
        .await
        .expect("register via owner");
    assert!(reg.ok, "{:?}", reg.error);
    let app_id = reg.data.unwrap()["application"]["app_id"]
        .as_str()
        .unwrap()
        .to_string();

    let launch = client
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeAppShortcutLaunch {
                workspace_id: PERSONAL_WORKSPACE_ID.into(),
                app_id,
            },
        )
        .await
        .expect("launch via owner");
    assert!(launch.ok, "{:?}", launch.error);
    assert_eq!(launch.data.unwrap()["spawned_external"], false);

    let open_res = client
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::AgentOpenPath {
                agent_id: "claude-code".into(),
                target_kind: "config".into(),
                project_dir: None,
            },
        )
        .await
        .expect("open_path via owner");
    assert!(open_res.ok, "{:?}", open_res.error);
    assert_eq!(open_res.data.unwrap()["opened"], false);

    owner.shutdown().await;
}

#[tokio::test]
async fn r4_prod_01_adapter_user_scope_install_uninstall_preview_respect_isolated_agent_home() {
    let guard = TempDirGuard::new("r4-prod-01");
    let isolated_home = guard.0.join("isolated-home");
    std::fs::create_dir_all(&isolated_home).unwrap();
    let cfg = ProfileConfig::resolve_with_home(&isolated_home, Some("r4-prod-01"));
    cfg.ensure_dirs().unwrap();
    let bus = CommandBus::new(cfg);

    // 1. agent.adapter.preview (scope="user") must target isolated_home/.claude.json, NOT real $HOME!
    let prev = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::AdapterPreview {
                agent_id: "claude-code".into(),
                scope: "user".into(),
                uninstall: false,
            },
        )
        .await;
    assert!(prev.ok, "AdapterPreview failed: {:?}", prev.error);
    let prev_path = prev.data.unwrap()["target_path"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        prev_path.starts_with(isolated_home.to_string_lossy().as_ref()),
        "AdapterPreview scope=user escaped isolated_home: {prev_path}"
    );

    // 2. adapter.install (scope="user") writes inside isolated_home/.claude.json
    let inst = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::AgentInstall {
                agent_id: "claude-code".into(),
                scope: "user".into(),
            },
        )
        .await;
    assert!(inst.ok, "AgentInstall scope=user failed: {:?}", inst.error);
    let inst_path = inst.data.unwrap()["config_path"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        inst_path.starts_with(isolated_home.to_string_lossy().as_ref()),
        "AgentInstall scope=user escaped isolated_home: {inst_path}"
    );
    assert!(isolated_home.join(".claude.json").is_file());

    // 3. adapter.uninstall (scope="user") removes entry inside isolated_home/.claude.json
    let uninst = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::AgentUninstall {
                agent_id: "claude-code".into(),
                scope: "user".into(),
            },
        )
        .await;
    assert!(uninst.ok, "AgentUninstall scope=user failed: {:?}", uninst.error);
    let uninst_path = uninst.data.unwrap()["config_path"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        uninst_path.starts_with(isolated_home.to_string_lossy().as_ref()),
        "AgentUninstall scope=user escaped isolated_home: {uninst_path}"
    );
}
