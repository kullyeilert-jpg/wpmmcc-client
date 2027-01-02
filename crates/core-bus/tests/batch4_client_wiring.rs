use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::get,
};
use serde_json::json;
use uuid::Uuid;
use wpmmcc_core_bus::owner::{OwnerDispatchRequest, OwnerDispatchResponse, OwnerServer};
use wpmmcc_core_bus::{CallerContext, CommandBus, ProfileConfig};
use wpmmcc_pm_engine::checkpoint::{
    is_workspace_needs_recovery, mark_workspace_needs_recovery, read_restore_in_progress,
    write_restore_in_progress_stage,
};
use wpmmcc_pm_engine::checkpoint_cas::{create_cas_checkpoint, list_checkpoints_merged};
use wpmmcc_protocol::{CommandRequest, ErrorCode, PROTOCOL_VERSION, ProjectProfile};

struct TempDirGuard(PathBuf);
impl TempDirGuard {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "wpmmcc-batch4-{label}-{}",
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

fn write_executable(path: &Path, script: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, script).unwrap();
    let mut perms = fs::metadata(path).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(path, perms).unwrap();
}

#[tokio::test]
async fn req31_owner_startup_reconciles_interrupted_cas_restore() {
    let tmp = TempDirGuard::new("req31");
    let fake_home = tmp.0.join("home");
    let proj_main = tmp.0.join("proj_main");
    let proj_other = tmp.0.join("proj_other");
    fs::create_dir_all(&fake_home).unwrap();
    let profile = ProfileConfig::resolve_with_home(&fake_home, Some("req31-prof"));
    let bus = CommandBus::new(profile.clone());
    let caller = CallerContext::HumanUi;

    // 1. Init two projects (`proj_main` and `proj_other`) on empty dirs so both exist in index.
    fs::create_dir_all(&proj_main).unwrap();
    fs::create_dir_all(&proj_other).unwrap();
    let init_main = bus
        .dispatch(
            &caller,
            None,
            CommandRequest::ProjectInit {
                dir: proj_main.to_string_lossy().to_string(),
                name: "Main".into(),
                profile: ProjectProfile::Script,
                overwrite: false,
            },
        )
        .await;
    assert!(init_main.ok, "init main failed: {:?}", init_main.error);
    let main_pid = init_main.project_id.clone().unwrap();

    let init_other = bus
        .dispatch(
            &caller,
            None,
            CommandRequest::ProjectInit {
                dir: proj_other.to_string_lossy().to_string(),
                name: "Other".into(),
                profile: ProjectProfile::Script,
                overwrite: false,
            },
        )
        .await;
    assert!(init_other.ok, "init other failed: {:?}", init_other.error);
    fs::write(proj_other.join("other.txt"), "personal-untouched").unwrap();

    // 2. Create CAS checkpoint cp_v1, mutate app.txt + ignored protected file, create safety checkpoint.
    fs::create_dir_all(proj_main.join("src")).unwrap();
    fs::write(proj_main.join(".gitignore"), "secrets.local\n").unwrap();
    fs::write(proj_main.join("src/app.txt"), "v1").unwrap();
    let cp_v1 = create_cas_checkpoint(&proj_main, &profile.data_dir, &main_pid, "v1")
        .expect("create v1 cas checkpoint");

    fs::write(proj_main.join("src/app.txt"), "v2-before-crash").unwrap();
    fs::write(proj_main.join("secrets.local"), "keep-me").unwrap();
    let cp_safety = create_cas_checkpoint(&proj_main, &profile.data_dir, &main_pid, "safety")
        .expect("create safety cas checkpoint");

    let listed = list_checkpoints_merged(&proj_main, &profile.data_dir, &main_pid);
    assert!(listed.iter().any(|c| c.checkpoint_id == cp_v1.checkpoint_id));
    assert!(listed.iter().any(|c| c.checkpoint_id == cp_safety.checkpoint_id));

    // 3. Simulate mid-restore crash: partial corrupted workspace + restore-in-progress + needs-recovery lock.
    fs::write(proj_main.join("src/app.txt"), "CORRUPTED_PARTIAL").unwrap();
    write_restore_in_progress_stage(
        &proj_main,
        &cp_v1.checkpoint_id,
        &cp_safety.checkpoint_id,
        "applying",
    )
    .unwrap();
    mark_workspace_needs_recovery(&proj_main, "simulated crash", Some(&cp_safety.checkpoint_id))
        .unwrap();
    assert!(read_restore_in_progress(&proj_main).is_some());
    assert!(is_workspace_needs_recovery(&proj_main).is_some());
    drop(bus);

    // 4. Start real OwnerServer -> must automatically run reconcile_startup_cas_restores via reconcile_startup_orphans.
    let mut owner = OwnerServer::start_with_options(profile.clone(), None, false)
        .expect("owner start succeeds");
    assert!(
        read_restore_in_progress(&proj_main).is_none(),
        "Owner startup must clear restore-in-progress.json"
    );
    assert!(
        is_workspace_needs_recovery(&proj_main).is_none(),
        "Owner startup must clear recovery lock after rolling back"
    );
    assert_eq!(
        fs::read_to_string(proj_main.join("src/app.txt")).unwrap(),
        "v2-before-crash",
        "applying crash must roll back to safety snapshot"
    );
    assert_eq!(
        fs::read_to_string(proj_main.join("secrets.local")).unwrap(),
        "keep-me",
        "ignored user asset must be preserved"
    );
    assert_eq!(
        fs::read_to_string(proj_other.join("other.txt")).unwrap(),
        "personal-untouched",
        "separate project must be untouched"
    );
    owner.shutdown().await;

    // 5. Simulate `stage = "resuming"` crash -> Owner startup resumes to target cp_v1 ("v1").
    fs::write(proj_main.join("src/app.txt"), "CORRUPTED_RESUME").unwrap();
    write_restore_in_progress_stage(
        &proj_main,
        &cp_v1.checkpoint_id,
        &cp_safety.checkpoint_id,
        "resuming",
    )
    .unwrap();
    let mut owner2 = OwnerServer::start_with_options(profile, None, false)
        .expect("owner2 start succeeds");
    assert!(read_restore_in_progress(&proj_main).is_none());
    assert_eq!(
        fs::read_to_string(proj_main.join("src/app.txt")).unwrap(),
        "v1",
        "resuming crash must advance cleanly to target checkpoint"
    );
    owner2.shutdown().await;
}

#[derive(Clone)]
struct MockOciState {
    hits: Arc<AtomicUsize>,
    expected_digest: String,
    required_secret: String,
}

#[tokio::test]
async fn req38_container_image_preflight_pull_cancel_and_digest_guard() {
    let tmp = TempDirGuard::new("req38");
    let fake_home = tmp.0.join("home");
    let profile = ProfileConfig::resolve_with_home(&fake_home, Some("req38-prof"));
    profile.ensure_dirs().unwrap();

    let expected_digest =
        "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string();
    let secret = "SECRET_REGISTRY_TOKEN_4242".to_string();

    let state = MockOciState {
        hits: Arc::new(AtomicUsize::new(0)),
        expected_digest: expected_digest.clone(),
        required_secret: secret.clone(),
    };

    let app = Router::new()
        .route(
            "/v2/",
            get(|State(st): State<MockOciState>, headers: HeaderMap| async move {
                let auth = headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                // Basic base64("ci-bot:SECRET_REGISTRY_TOKEN_4242") == "Y2ktYm90OlNFQ1JFVF9SRUdJU1RSWV9UT0tFTl80MjQy"
                if auth.contains(&st.required_secret)
                    || auth == "Basic Y2ktYm90OlNFQ1JFVF9SRUdJU1RSWV9UT0tFTl80MjQy"
                {
                    (StatusCode::OK, [("Docker-Distribution-Api-Version", "registry/2.0")], "{}").into_response()
                } else {
                    (
                        StatusCode::UNAUTHORIZED,
                        [("WWW-Authenticate", "Basic realm=\"mock\"")],
                        "{}",
                    )
                        .into_response()
                }
            }),
        )
        .route(
            "/v2/demo/app/manifests/1.0",
            get(|State(st): State<MockOciState>, headers: HeaderMap| async move {
                let n = st.hits.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    return (StatusCode::TOO_MANY_REQUESTS, [("Retry-After", "0")], "rate limited")
                        .into_response();
                }
                let auth = headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if !auth.contains(&st.required_secret)
                    && auth != "Basic Y2ktYm90OlNFQ1JFVF9SRUdJU1RSWV9UT0tFTl80MjQy"
                {
                    return (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
                }
                let manifest = json!({
                    "schemaVersion": 2,
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "config": { "mediaType": "application/vnd.oci.image.config.v1+json", "size": 128, "digest": st.expected_digest },
                    "layers": [
                        { "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "size": 2048, "digest": st.expected_digest }
                    ]
                });
                (
                    StatusCode::OK,
                    [("Docker-Content-Digest", st.expected_digest.as_str())],
                    Json(manifest),
                )
                    .into_response()
            }),
        )
        .with_state(state);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let base_url = format!("http://{addr}");
    let docker_cfg_trace = tmp.0.join("docker_cfg_dirs.txt");
    let fake_docker = profile.bin_dir.join("docker");
    write_executable(
        &fake_docker,
        &format!(
            r#"#!/usr/bin/env bash
set -euo pipefail
if [ "${{1:-}}" = "pull" ]; then
  if [ -n "${{DOCKER_CONFIG:-}}" ]; then
    echo "$DOCKER_CONFIG" >> "{trace}"
    if [ ! -f "$DOCKER_CONFIG/config.json" ]; then
      echo "missing ephemeral config.json" >&2
      exit 2
    fi
  fi
  echo "Pulling from demo/app"
  echo "layer1: Downloading 50%"
  if [[ "$*" == *":slow"* ]]; then
    sleep 3
  fi
  echo "Status: Downloaded newer image"
  exit 0
fi
if [ "${{1:-}}" = "image" ] && [ "${{2:-}}" = "inspect" ]; then
  echo "linux/amd64|{addr}/demo/app@{expected_digest},"
  exit 0
fi
exit 1
"#,
            trace = docker_cfg_trace.display(),
            addr = addr,
            expected_digest = expected_digest
        ),
    );

    let bus = Arc::new(CommandBus::new(profile));
    let mut rx = bus.subscribe();
    let caller = CallerContext::HumanUi;
    let image_ref = format!("{addr}/demo/app:1.0");

    // 1. Bad secret fails auth and scrubs secret from error/response.
    let bad_auth = bus
        .dispatch(
            &caller,
            None,
            CommandRequest::ContainerImagePreflight {
                image_ref: image_ref.clone(),
                platform: Some("linux/amd64".into()),
                expected_digest: Some(expected_digest.clone()),
                registry_base_url: Some(base_url.clone()),
                registry_username: Some("ci-bot".into()),
                registry_secret: Some("WRONG_SECRET_999".into()),
            },
        )
        .await;
    assert!(bad_auth.ok, "preflight returns structured report: {:?}", bad_auth.error);
    let bad_auth_str = serde_json::to_string(&bad_auth.data).unwrap();
    assert!(!bad_auth_str.contains("WRONG_SECRET_999"));
    assert_eq!(bad_auth.data.as_ref().unwrap()["ok"], json!(false));

    // 2. Valid preflight handles HTTP 429 retry + digest match + platform match.
    let good_pf = bus
        .dispatch(
            &caller,
            None,
            CommandRequest::ContainerImagePreflight {
                image_ref: image_ref.clone(),
                platform: Some("linux/amd64".into()),
                expected_digest: Some(expected_digest.clone()),
                registry_base_url: Some(base_url.clone()),
                registry_username: Some("ci-bot".into()),
                registry_secret: Some(secret.clone()),
            },
        )
        .await;
    assert!(good_pf.ok);
    let pf_val = good_pf.data.unwrap();
    assert_eq!(pf_val["ok"], json!(true), "good preflight failed: {pf_val}");
    assert_eq!(pf_val["rate_limited"], json!(true));
    assert_eq!(pf_val["digest_matches"], json!(true));

    // 3. Mismatched expected digest rejects pull before touching docker.
    let wrong_digest =
        "sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff".to_string();
    let mismatch_pull = bus
        .dispatch(
            &caller,
            None,
            CommandRequest::ContainerImagePull {
                image_ref: image_ref.clone(),
                platform: Some("linux/amd64".into()),
                expected_digest: Some(wrong_digest),
                registry_base_url: Some(base_url.clone()),
                registry_username: Some("ci-bot".into()),
                registry_secret: Some(secret.clone()),
                skip_preflight: false,
            },
        )
        .await;
    assert!(!mismatch_pull.ok);
    assert_eq!(mismatch_pull.error.unwrap().code, ErrorCode::InvalidParams);

    // 4. Valid pull emits progress events, verifies digest, and cleans up DOCKER_CONFIG temp dir.
    let ok_pull = bus
        .dispatch(
            &caller,
            None,
            CommandRequest::ContainerImagePull {
                image_ref: image_ref.clone(),
                platform: Some("linux/amd64".into()),
                expected_digest: Some(expected_digest.clone()),
                registry_base_url: Some(base_url.clone()),
                registry_username: Some("ci-bot".into()),
                registry_secret: Some(secret.clone()),
                skip_preflight: false,
            },
        )
        .await;
    assert!(ok_pull.ok, "pull failed: {:?}", ok_pull.error);
    let pull_data = ok_pull.data.unwrap();
    assert_eq!(pull_data["verified_digest"], json!(expected_digest));
    assert!(!serde_json::to_string(&pull_data).unwrap().contains(&secret));

    let status_res = bus
        .dispatch(
            &caller,
            None,
            CommandRequest::ContainerImagePullStatus {
                operation_id: None,
                image_ref: Some(image_ref.clone()),
            },
        )
        .await;
    assert!(status_res.ok);
    assert_eq!(status_res.data.unwrap()["pull"]["status"], json!("ready"));

    // Verify progress event emitted on event stream
    let mut saw_progress = false;
    while let Ok(ev) = rx.try_recv() {
        if ev.event == "container.image.pull.progress" {
            saw_progress = true;
            assert!(!serde_json::to_string(&ev).unwrap().contains(&secret));
        }
    }
    assert!(saw_progress, "expected container.image.pull.progress event");

    // 5. Cooperative cancel of slow pull kills process and cleans up DOCKER_CONFIG temp dir.
    let slow_img = format!("{addr}/demo/app:slow");
    let bus_pull = bus.clone();
    let slow_handle = tokio::spawn(async move {
        bus_pull
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ContainerImagePull {
                    image_ref: slow_img,
                    platform: Some("linux/amd64".into()),
                    expected_digest: None,
                    registry_base_url: None,
                    registry_username: Some("ci-bot".into()),
                    registry_secret: Some(secret),
                    skip_preflight: true,
                },
            )
            .await
    });

    let slow_img_for_status = format!("{addr}/demo/app:slow");
    let mut triggered = false;
    for _ in 0..40 {
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        let cancel_res = bus
            .dispatch(
                &caller,
                None,
                CommandRequest::ContainerImagePullCancel {
                    operation_id: slow_img_for_status.clone(),
                },
            )
            .await;
        if cancel_res.data.as_ref().is_some_and(|d| d["cancelled"] == json!(true)) {
            triggered = true;
            break;
        }
    }
    assert!(triggered, "cancel should locate active slow pull");
    let slow_env = slow_handle.await.unwrap();
    assert!(!slow_env.ok);
    let slow_err = slow_env.error.unwrap();
    assert!(
        slow_err.message.contains("取消") || slow_err.message.to_lowercase().contains("cancel"),
        "expected cancellation error, got: {:?}",
        slow_err
    );

    // Every ephemeral DOCKER_CONFIG directory created must already be deleted.
    let traced = fs::read_to_string(&docker_cfg_trace).unwrap();
    for dir_line in traced.lines() {
        let p = Path::new(dir_line.trim());
        assert!(!p.exists(), "ephemeral DOCKER_CONFIG dir leaked: {}", p.display());
    }

    server_task.abort();
}

#[tokio::test]
async fn req43_agent_software_plan_install_upgrade_rollback_and_external_preserve() {
    let tmp = TempDirGuard::new("req43");
    let fake_home = tmp.0.join("home");
    let profile = ProfileConfig::resolve_with_home(&fake_home, Some("req43-prof"));
    profile.ensure_dirs().unwrap();

    // 1. Pre-existing external user-installed binary in ~/.local/bin/claude + MCP config ~/.claude.json
    let ext_bin_dir = fake_home.join(".local/bin");
    let ext_claude = ext_bin_dir.join("claude");
    write_executable(
        &ext_claude,
        "#!/usr/bin/env bash\necho 'claude 1.0.0-external'\n",
    );
    let claude_cfg = fake_home.join(".claude.json");
    fs::write(&claude_cfg, "{\"mcpServers\":{\"demo\":{\"command\":\"echo\"}}}\n").unwrap();

    // Managed bin dir & fake `npm` in profile.bin_dir
    let managed_bin_dir = tmp.0.join("managed_bin");
    fs::create_dir_all(&managed_bin_dir).unwrap();
    let npm_fail_flag = tmp.0.join("npm_fail_upgrade");
    write_executable(
        &profile.bin_dir.join("npm"),
        &format!(
            r#"#!/usr/bin/env bash
set -euo pipefail
sub="${{1:-}}"
if [ "$sub" = "install" ]; then
  cat > "{managed}/claude" << 'EOF'
#!/usr/bin/env bash
echo "claude 2.1.0-managed"
EOF
  chmod +x "{managed}/claude"
  exit 0
fi
if [ "$sub" = "update" ] || [ "$sub" = "upgrade" ]; then
  # Simulate corrupting config before failing so rollback recovery is proven!
  echo "CORRUPTED_BY_FAILED_UPGRADE" > "{cfg}"
  if [ -f "{fail_flag}" ]; then
    echo "mock upgrade failure" >&2
    exit 1
  fi
  exit 0
fi
if [ "$sub" = "uninstall" ]; then
  rm -f "{managed}/claude"
  exit 0
fi
exit 1
"#,
            managed = managed_bin_dir.display(),
            cfg = claude_cfg.display(),
            fail_flag = npm_fail_flag.display(),
        ),
    );

    let bus = CommandBus::new(profile.clone());
    let caller = CallerContext::HumanUi;

    // 2. Plan sees external install with installed_by_wpmmcc = false.
    let plan_res = bus
        .dispatch(
            &caller,
            None,
            CommandRequest::AgentSoftwarePlan {
                agent_id: "claude-code".into(),
                binary_name: Some("claude".into()),
                selected_binary_path: None,
                wsl_distro: None,
            },
        )
        .await;
    assert!(plan_res.ok, "plan failed: {:?}", plan_res.error);
    let plan_val = plan_res.data.unwrap();
    assert!(plan_val["mcp_configured"].is_boolean(), "expected top-level mcp_configured: {plan_val}");
    assert_eq!(plan_val["default_distribution"]["package_manager"], json!("npm"));
    assert_eq!(
        plan_val["default_distribution"]["package_id"],
        json!("@anthropic-ai/claude-code")
    );
    assert_eq!(plan_val["recommended_spec"], plan_val["default_distribution"]);
    let installs = plan_val["discovery"]["installations"].as_array().unwrap();
    assert!(
        installs.iter().any(|i| {
            i["path"].as_str().unwrap_or("").contains(".local/bin/claude")
                && i["installed_by_wpmmcc"] == json!(false)
        }),
        "expected external claude install in plan: {plan_val}"
    );

    // 3. Uninstall external software MUST be refused & binary preserved on disk.
    let ext_uninst = bus
        .dispatch(
            &caller,
            None,
            CommandRequest::AgentSoftwareUninstall {
                agent_id: "claude-code".into(),
                binary_name: Some("claude".into()),
                package_manager: Some("npm".into()),
                package_id: Some("@anthropic-ai/claude-code".into()),
                source_registry: Some("https://registry.npmjs.org".into()),
                uninstall_args: vec![],
                target_bin_dir: Some(ext_bin_dir.to_string_lossy().to_string()),
                wsl_distro: None,
                allow_deregister_only: false,
            },
        )
        .await;
    assert!(!ext_uninst.ok, "external software uninstall must fail closed");
    assert_eq!(ext_uninst.error.unwrap().code, ErrorCode::GuardrailReadOnlyAsset);
    assert!(ext_claude.is_file(), "external binary must NEVER be deleted");

    // 4. Reject unofficial package manager.
    let bad_pm = bus
        .dispatch(
            &caller,
            None,
            CommandRequest::AgentSoftwareInstall {
                agent_id: "claude-code".into(),
                binary_name: Some("claude".into()),
                package_manager: Some("curl_pipe_sh".into()),
                package_id: Some("@anthropic-ai/claude-code".into()),
                source_registry: Some("https://evil.invalid".into()),
                expected_version: None,
                expected_sha256: None,
                install_args: vec![],
                target_bin_dir: Some(managed_bin_dir.to_string_lossy().to_string()),
                wsl_distro: None,
                selected_binary_path: None,
            },
        )
        .await;
    assert!(!bad_pm.ok);

    // 5. Install into managed_bin_dir with official npm + post-install readback verification.
    let inst_res = bus
        .dispatch(
            &caller,
            None,
            CommandRequest::AgentSoftwareInstall {
                agent_id: "claude-code".into(),
                binary_name: Some("claude".into()),
                package_manager: Some("npm".into()),
                package_id: Some("@anthropic-ai/claude-code".into()),
                source_registry: Some("https://registry.npmjs.org".into()),
                expected_version: Some("2.1.0".into()),
                expected_sha256: None,
                install_args: vec!["install".into(), "-g".into(), "@anthropic-ai/claude-code".into()],
                target_bin_dir: Some(managed_bin_dir.to_string_lossy().to_string()),
                wsl_distro: None,
                selected_binary_path: None,
            },
        )
        .await;
    assert!(inst_res.ok, "install failed: {:?}", inst_res.error);
    let inst_val = inst_res.data.unwrap();
    assert_eq!(inst_val["verification"]["verified"], json!(true));
    assert_eq!(inst_val["ownership_record"]["installed_by_wpmmcc"], json!(true));
    assert_eq!(inst_val["mcp_status_untouched"], json!(true));

    // 6. Upgrade failure triggers automatic config backup rollback!
    fs::write(&npm_fail_flag, "1").unwrap();
    let upg_res = bus
        .dispatch(
            &caller,
            None,
            CommandRequest::AgentSoftwareUpgrade {
                agent_id: "claude-code".into(),
                binary_name: Some("claude".into()),
                package_manager: Some("npm".into()),
                package_id: Some("@anthropic-ai/claude-code".into()),
                source_registry: Some("https://registry.npmjs.org".into()),
                expected_version: None,
                expected_sha256: None,
                upgrade_args: vec!["update".into(), "-g".into(), "@anthropic-ai/claude-code".into()],
                target_bin_dir: Some(managed_bin_dir.to_string_lossy().to_string()),
                wsl_distro: None,
                config_paths_to_backup: vec![claude_cfg.to_string_lossy().to_string()],
            },
        )
        .await;
    assert!(!upg_res.ok, "failed upgrade must return error");
    assert_eq!(
        fs::read_to_string(&claude_cfg).unwrap(),
        "{\"mcpServers\":{\"demo\":{\"command\":\"echo\"}}}\n",
        "failed upgrade MUST roll back backed-up config file"
    );

    // 7. Uninstall removes wpmmcc-owned managed binary while preserving external binary!
    let uninst_res = bus
        .dispatch(
            &caller,
            None,
            CommandRequest::AgentSoftwareUninstall {
                agent_id: "claude-code".into(),
                binary_name: Some("claude".into()),
                package_manager: Some("npm".into()),
                package_id: Some("@anthropic-ai/claude-code".into()),
                source_registry: Some("https://registry.npmjs.org".into()),
                uninstall_args: vec!["uninstall".into(), "-g".into(), "@anthropic-ai/claude-code".into()],
                target_bin_dir: Some(managed_bin_dir.to_string_lossy().to_string()),
                wsl_distro: None,
                allow_deregister_only: false,
            },
        )
        .await;
    assert!(uninst_res.ok, "owned uninstall failed: {:?}", uninst_res.error);
    assert!(!managed_bin_dir.join("claude").exists());
    assert!(ext_claude.is_file(), "external user binary must remain untouched");
}

#[tokio::test]
async fn req43_agent_software_empty_args_resolve_official_defaults_end_to_end() {
    let tmp = TempDirGuard::new("req43-empty-args");
    let fake_home = tmp.0.join("home");
    let profile = ProfileConfig::resolve_with_home(&fake_home, Some("req43-defaults-prof"));
    profile.ensure_dirs().unwrap();

    // External user binary that MUST remain untouched
    let ext_claude = fake_home.join(".local/bin/claude");
    write_executable(&ext_claude, "#!/usr/bin/env bash\necho 'claude 1.0.0-external'\n");

    let managed_bin_dir = tmp.0.join("managed_bin");
    fs::create_dir_all(&managed_bin_dir).unwrap();
    let args_log = tmp.0.join("npm_args.log");

    write_executable(
        &profile.bin_dir.join("npm"),
        &format!(
            r#"#!/usr/bin/env bash
set -euo pipefail
echo "$*" >> "{log}"
sub="${{1:-}}"
if [ "$sub" = "install" ]; then
  cat > "{managed}/claude" << 'EOF'
#!/usr/bin/env bash
echo "claude 2.1.0-managed"
EOF
  chmod +x "{managed}/claude"
  exit 0
fi
if [ "$sub" = "update" ]; then
  cat > "{managed}/claude" << 'EOF'
#!/usr/bin/env bash
echo "claude 2.2.0-managed"
EOF
  chmod +x "{managed}/claude"
  exit 0
fi
if [ "$sub" = "uninstall" ]; then
  rm -f "{managed}/claude"
  exit 0
fi
echo "unexpected npm subcommand: $*" >&2
exit 1
"#,
            log = args_log.display(),
            managed = managed_bin_dir.display(),
        ),
    );

    let bus = CommandBus::new(profile);
    let caller = CallerContext::HumanUi;

    // 1. Install with empty args (`vec![]`, matching Desktop UI / CLI defaults)
    let install_res = bus
        .dispatch(
            &caller,
            None,
            CommandRequest::AgentSoftwareInstall {
                agent_id: "claude-code".into(),
                binary_name: None,
                package_manager: None,
                package_id: None,
                source_registry: None,
                expected_version: None,
                expected_sha256: None,
                install_args: vec![],
                target_bin_dir: Some(managed_bin_dir.to_string_lossy().to_string()),
                wsl_distro: None,
                selected_binary_path: None,
            },
        )
        .await;
    assert!(install_res.ok, "empty-args install failed: {:?}", install_res.error);
    assert_eq!(install_res.data.unwrap()["verification"]["verified"], json!(true));

    // 2. Upgrade with empty args (`vec![]`)
    let upg_res = bus
        .dispatch(
            &caller,
            None,
            CommandRequest::AgentSoftwareUpgrade {
                agent_id: "claude-code".into(),
                binary_name: None,
                package_manager: None,
                package_id: None,
                source_registry: None,
                expected_version: None,
                expected_sha256: None,
                upgrade_args: vec![],
                target_bin_dir: Some(managed_bin_dir.to_string_lossy().to_string()),
                wsl_distro: None,
                config_paths_to_backup: vec![],
            },
        )
        .await;
    assert!(upg_res.ok, "empty-args upgrade failed: {:?}", upg_res.error);
    assert_eq!(
        upg_res.data.unwrap()["verification"]["version_output"],
        json!("claude 2.2.0-managed")
    );

    // 3. Uninstall with empty args (`vec![]`)
    let uninst_res = bus
        .dispatch(
            &caller,
            None,
            CommandRequest::AgentSoftwareUninstall {
                agent_id: "claude-code".into(),
                binary_name: None,
                package_manager: None,
                package_id: None,
                source_registry: None,
                uninstall_args: vec![],
                target_bin_dir: Some(managed_bin_dir.to_string_lossy().to_string()),
                wsl_distro: None,
                allow_deregister_only: false,
            },
        )
        .await;
    assert!(uninst_res.ok, "empty-args uninstall failed: {:?}", uninst_res.error);
    assert!(!managed_bin_dir.join("claude").exists());
    assert!(ext_claude.is_file(), "external user binary must remain untouched");

    let recorded = fs::read_to_string(&args_log).unwrap();
    let lines: Vec<&str> = recorded.lines().collect();
    assert_eq!(
        lines,
        vec![
            "install -g @anthropic-ai/claude-code",
            "update -g @anthropic-ai/claude-code",
            "uninstall -g @anthropic-ai/claude-code",
        ]
    );
}

#[test]
fn b7_batch4_dispatch_passes_under_512kib_stack() {
    let handle = std::thread::Builder::new()
        .name("b7-512k-batch4".to_string())
        .stack_size(512 * 1024)
        .spawn(|| {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("build runtime under 512 KiB stack");
            rt.block_on(async {
                let tmp = TempDirGuard::new("b7-512k-stack");
                let profile = ProfileConfig::resolve_with_home(&tmp.0, Some("b7-batch4"));
                let bus = CommandBus::new(profile);
                let caller = CallerContext::HumanUi;

                let plan = bus
                    .dispatch(
                        &caller,
                        None,
                        CommandRequest::AgentSoftwarePlan {
                            agent_id: "claude-code".into(),
                            binary_name: None,
                            wsl_distro: None,
                            selected_binary_path: None,
                        },
                    )
                    .await;
                assert!(plan.ok, "AgentSoftwarePlan failed under 512 KiB stack: {:?}", plan.error);

                let preflight = bus
                    .dispatch(
                        &caller,
                        None,
                        CommandRequest::ContainerImagePreflight {
                            image_ref: "docker.io/library/alpine:3.20".into(),
                            platform: Some("linux/amd64".into()),
                            expected_digest: None,
                            registry_base_url: None,
                            registry_username: None,
                            registry_secret: None,
                        },
                    )
                    .await;
                // Preflight may return network/env error offline, but must never stack-overflow!
                let _ = preflight.ok;
            });
        })
        .expect("spawn 512 KiB thread");
    handle
        .join()
        .expect("batch4 dispatch overflowed or panicked under 512 KiB stack");
}

#[tokio::test]
async fn req38_owner_http_cancel_interrupts_in_flight_pull() {
    let tmp = TempDirGuard::new("req38-owner-cancel");
    let fake_home = tmp.0.join("home");
    let profile = ProfileConfig::resolve_with_home(&fake_home, Some("req38-owner-cancel"));
    profile.ensure_dirs().unwrap();

    let started_marker = tmp.0.join("docker_pull_started");
    let fake_docker = profile.bin_dir.join("docker");
    write_executable(
        &fake_docker,
        &format!(
            r#"#!/usr/bin/env bash
set -euo pipefail
if [ "${{1:-}}" = "pull" ]; then
  echo "started" > "{marker}"
  echo "Pulling from demo/slow"
  sleep 10
  exit 0
fi
exit 1
"#,
            marker = started_marker.display()
        ),
    );

    let mut owner = OwnerServer::start_with_options(profile, None, false).unwrap();
    let addr = owner.info().listen_addr.clone();
    let token = owner.info().token.clone();
    let pull_http = reqwest::Client::builder()
        .no_proxy()
        .timeout(std::time::Duration::from_secs(15))
        .build()
        .unwrap();
    let cancel_http = reqwest::Client::builder()
        .no_proxy()
        .timeout(std::time::Duration::from_secs(2))
        .build()
        .unwrap();

    let image_ref = "registry.local/demo/slow:1.0".to_string();
    let pull_url = format!("http://{addr}/v1/dispatch");
    let cancel_url = format!("http://{addr}/v1/dispatch");
    let pull_token = token.clone();
    let pull_image = image_ref.clone();

    let pull_task = tokio::spawn(async move {
        pull_http
            .post(&pull_url)
            .bearer_auth(&pull_token)
            .json(&OwnerDispatchRequest {
                protocol_version: PROTOCOL_VERSION.to_string(),
                caller: CallerContext::LocalCli {
                    interactive_tty: false,
                    ui_nonce: None,
                },
                project_dir: None,
                request: CommandRequest::ContainerImagePull {
                    image_ref: pull_image,
                    platform: None,
                    expected_digest: None,
                    registry_base_url: None,
                    registry_username: None,
                    registry_secret: None,
                    skip_preflight: true,
                },
                idempotency_key: None,
                wait_ms: None,
                trace_id: None,
            })
            .send()
            .await
    });

    // Wait until fake docker pull has actually started (up to 3s).
    let start_wait = std::time::Instant::now();
    while !started_marker.exists() && start_wait.elapsed() < std::time::Duration::from_secs(3) {
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert!(started_marker.exists(), "slow pull script never started");

    // Send concurrent ContainerImagePullCancel via HTTP /v1/dispatch with a strict < 1s latency check.
    let cancel_started = std::time::Instant::now();
    let cancel_resp = cancel_http
        .post(&cancel_url)
        .bearer_auth(&token)
        .json(&OwnerDispatchRequest {
            protocol_version: PROTOCOL_VERSION.to_string(),
            caller: CallerContext::LocalCli {
                interactive_tty: false,
                ui_nonce: None,
            },
            project_dir: None,
            request: CommandRequest::ContainerImagePullCancel {
                operation_id: image_ref.clone(),
            },
            idempotency_key: None,
            wait_ms: None,
            trace_id: None,
        })
        .send()
        .await
        .expect("OwnerServer HTTP ContainerImagePullCancel deadlocked or timed out");

    let cancel_elapsed = cancel_started.elapsed();
    assert_eq!(cancel_resp.status(), StatusCode::OK);
    let cancel_body: OwnerDispatchResponse = cancel_resp.json().await.unwrap();
    assert!(cancel_body.envelope.ok, "cancel failed: {:?}", cancel_body.envelope.error);
    assert_eq!(
        cancel_body.envelope.data.as_ref().and_then(|d| d.get("cancelled")),
        Some(&json!(true)),
        "expected cancelled=true, got: {:?}",
        cancel_body.envelope.data
    );
    assert!(
        cancel_elapsed < std::time::Duration::from_secs(1),
        "ContainerImagePullCancel blocked behind pull lock ({cancel_elapsed:?})"
    );

    let pull_http_resp = tokio::time::timeout(std::time::Duration::from_secs(2), pull_task)
        .await
        .expect("in-flight pull did not unwind promptly after cancel")
        .unwrap()
        .unwrap();
    let pull_body: OwnerDispatchResponse = pull_http_resp.json().await.unwrap();
    assert!(!pull_body.envelope.ok, "cancelled pull unexpectedly succeeded");
    let err = pull_body.envelope.error.expect("expected cancellation error");
    assert!(
        err.message.contains("取消") || err.message.to_lowercase().contains("cancel"),
        "expected cancellation message, got: {err:?}"
    );

    owner.shutdown().await;
}
