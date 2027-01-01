use std::fs;
use std::path::PathBuf;

use uuid::Uuid;
use wpmmcc_core_bus::owner::{
    append_redacted_owner_log, redact_owner_log_text, rotate_owner_log_if_needed,
};
use wpmmcc_core_bus::v2_mock_and_ade::{
    prepare_isolated_ade_worktree, should_exclude_from_ade_worktree,
};
use wpmmcc_core_bus::workflow_bridge::build_workflow_runner_docker_args;
use wpmmcc_core_bus::{CallerContext, CommandBus, ProfileConfig};
use wpmmcc_protocol::{
    AdeTaskAssignment, CommandRequest, ErrorCode, OwnerHandshakeCompat, ProjectProfile,
    ProtocolHandshake, evaluate_owner_handshake_compat,
};

struct TempDir(PathBuf);
impl TempDir {
    fn new(label: &str) -> Self {
        let p = std::env::temp_dir().join(format!("wpmmcc-t2-11-13-{label}-{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn sample_handshake(
    proto: &str,
    idx_schema: i32,
    ctl_schema: i32,
    active_ops: u32,
    native_svcs: u32,
) -> ProtocolHandshake {
    ProtocolHandshake {
        protocol_version: proto.to_string(),
        min_supported_version: "1.0".to_string(),
        capabilities: vec![],
        owner_instance_id: "own_test".to_string(),
        epoch: "ep_1".to_string(),
        pid: 1234,
        profile: "default".to_string(),
        active_operations: active_ops,
        safe_mode: false,
        app_version: Some("0.1.0".to_string()),
        build_id: Some("test".to_string()),
        index_schema_version: Some(idx_schema),
        control_schema_version: Some(ctl_schema),
        owner_started_at: Some("2026-12-30T00:00:00Z".to_string()),
        native_services_count: Some(native_svcs),
        storage_read_only: false,
    }
}

#[test]
fn t2_11_owner_handshake_compatibility_and_rotating_redacted_log() {
    // 1. Handshake compatibility matrix
    assert_eq!(
        evaluate_owner_handshake_compat(&sample_handshake("2.0", 6, 6, 0, 0), "2.0", 6, 6),
        OwnerHandshakeCompat::Compatible
    );
    assert_eq!(
        evaluate_owner_handshake_compat(&sample_handshake("2.0", 5, 5, 0, 0), "2.0", 6, 6),
        OwnerHandshakeCompat::UpgradeableIdle
    );
    assert_eq!(
        evaluate_owner_handshake_compat(&sample_handshake("2.0", 5, 5, 1, 0), "2.0", 6, 6),
        OwnerHandshakeCompat::IncompatibleBusy
    );
    assert_eq!(
        evaluate_owner_handshake_compat(&sample_handshake("2.0", 5, 5, 0, 1), "2.0", 6, 6),
        OwnerHandshakeCompat::IncompatibleBusy
    );
    assert_eq!(
        evaluate_owner_handshake_compat(&sample_handshake("2.0", 7, 6, 0, 0), "2.0", 6, 6),
        OwnerHandshakeCompat::OwnerNewerRefuseDowngrade
    );
    assert_eq!(
        evaluate_owner_handshake_compat(&sample_handshake("3.0", 6, 6, 0, 0), "2.0", 6, 6),
        OwnerHandshakeCompat::OwnerNewerRefuseDowngrade
    );

    // 2. Redaction strips Bearer, UI Secret, Cookie, DB URL creds, PEM private keys, API keys
    let raw = concat!(
        "Authorization: Bearer tok_super_secret_123\n",
        "X-Wpmmcc-Ui-Secret: ui_secret_abc\n",
        "Cookie: session=my_cookie_val\n",
        "db=postgres://admin:S3cr3tPass!@127.0.0.1:5432/app\n",
        "key=sk-live-1234567890abcdef and ghp_mygithubtoken999\n",
        "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEF\n-----END PRIVATE KEY-----\n"
    );
    let red = redact_owner_log_text(raw);
    for leaked in [
        "tok_super_secret_123",
        "ui_secret_abc",
        "my_cookie_val",
        "S3cr3tPass!",
        "sk-live-1234567890abcdef",
        "ghp_mygithubtoken999",
        "MIIEvQIBADANBgkqhkiG9w0BAQEF",
    ] {
        assert!(!red.contains(leaked), "secret `{leaked}` leaked in redacted owner log: {red}");
    }

    // 3. Rotation and 0600 permissions
    let dir = TempDir::new("owner-log");
    let logs_dir = dir.0.join("logs");
    let log_path = append_redacted_owner_log(&logs_dir, "Bearer top_secret_first").unwrap();
    let content = fs::read_to_string(&log_path).unwrap();
    assert!(!content.contains("top_secret_first"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&log_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "owner.log must be 0600 on Unix");
    }

    // Force rotation with tiny max_bytes=10, max_files=2
    rotate_owner_log_if_needed(&log_path, 10, 2).unwrap();
    assert!(logs_dir.join("owner.log.1").is_file());
    append_redacted_owner_log(&logs_dir, "second entry line").unwrap();
    rotate_owner_log_if_needed(&log_path, 10, 2).unwrap();
    assert!(logs_dir.join("owner.log.1").is_file());
    assert!(logs_dir.join("owner.log.2").is_file());
    append_redacted_owner_log(&logs_dir, "third entry line").unwrap();
    rotate_owner_log_if_needed(&log_path, 10, 2).unwrap();
    assert!(!logs_dir.join("owner.log.3").exists(), "max_files=2 must cap rotated files");
}

#[test]
fn t2_13_ade_worktree_excludes_secrets_and_nested_deps_at_any_depth() {
    assert!(should_exclude_from_ade_worktree(".env"));
    assert!(should_exclude_from_ade_worktree("apps/api/.env.local"));
    assert!(should_exclude_from_ade_worktree("apps/api/.env.production"));
    assert!(should_exclude_from_ade_worktree("apps/web/node_modules/pkg/index.js"));
    assert!(should_exclude_from_ade_worktree("services/rust/target/debug/app"));
    assert!(should_exclude_from_ade_worktree("certs/prod.key"));
    assert!(should_exclude_from_ade_worktree("ssh/id_ed25519"));
    assert!(!should_exclude_from_ade_worktree(".env.example"));
    assert!(!should_exclude_from_ade_worktree("deploy/.env.prod.example"));
    assert!(!should_exclude_from_ade_worktree("src/main.rs"));

    let dir = TempDir::new("wt-filter");
    let proj = dir.0.join("proj");
    fs::create_dir_all(proj.join("src")).unwrap();
    fs::create_dir_all(proj.join("apps/api")).unwrap();
    fs::create_dir_all(proj.join("apps/web/node_modules/left-pad")).unwrap();
    fs::create_dir_all(proj.join("deploy")).unwrap();
    fs::write(proj.join("src/main.rs"), "fn main() {}\n").unwrap();
    fs::write(proj.join(".env"), "DB_PASS=root-secret\n").unwrap();
    fs::write(proj.join(".env.example"), "DB_PASS=changeme\n").unwrap();
    fs::write(proj.join("apps/api/.env.local"), "API_KEY=nested-secret\n").unwrap();
    fs::write(proj.join("deploy/.env.prod.example"), "PORT=8080\n").unwrap();
    fs::write(proj.join("apps/web/node_modules/left-pad/index.js"), "module.exports={}").unwrap();

    let wt = prepare_isolated_ade_worktree(&proj, "ade_sec_1").unwrap();
    assert!(wt.join("src/main.rs").is_file());
    assert!(wt.join(".env.example").is_file());
    assert!(wt.join("deploy/.env.prod.example").is_file());
    assert!(!wt.join(".env").exists(), "root .env MUST NOT be copied into worktree");
    assert!(!wt.join("apps/api/.env.local").exists(), "nested .env.local MUST NOT be copied");
    assert!(
        !wt.join("apps/web/node_modules/left-pad/index.js").exists(),
        "nested node_modules MUST NOT be copied"
    );
}

#[tokio::test]
async fn t2_13_ade_task_claim_atomic_cas_blocks_running_and_cross_project() {
    let dir = TempDir::new("ade-claim");
    let home = dir.0.join("home");
    let proj_a = dir.0.join("proj-a");
    let proj_b = dir.0.join("proj-b");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&proj_a).unwrap();
    fs::create_dir_all(&proj_b).unwrap();

    let cfg = ProfileConfig::resolve_with_home(&home, Some("t213"));
    let store_dir = cfg.data_dir.join("v2-state");
    let bus = CommandBus::new(cfg);
    let _ = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::ProjectInit {
                dir: proj_a.to_string_lossy().to_string(),
                name: "Proj A".into(),
                profile: ProjectProfile::Web,
                overwrite: false,
            },
        )
        .await;

    // Seed an assigned ADE task belonging to proj_a
    fs::create_dir_all(&store_dir).unwrap();
    let aid = "ade_atomic_1".to_string();
    let task_doc = proj_a.join(".wpmmcc-dev/tasks/ade_atomic_1.md");
    fs::create_dir_all(task_doc.parent().unwrap()).unwrap();
    let rec: AdeTaskAssignment = serde_json::from_value(serde_json::json!({
        "assignment_id": aid,
        "project_id": "proj_a",
        "project_dir": proj_a.to_string_lossy().to_string(),
        "item_kind": "task",
        "item_id": "T-1",
        "title": "Atomic Claim Task",
        "assigned_agent_id": "codex",
        "execution_rules": "implement feature",
        "status": "assigned",
        "diff_patch": "",
        "task_doc_path": task_doc.to_string_lossy().to_string(),
        "interactions": [],
        "updated_at": "2026-12-30T00:00:00Z"
    }))
    .unwrap();
    fs::write(
        store_dir.join("ade-assignments.json"),
        serde_json::to_string_pretty(&vec![rec]).unwrap(),
    )
    .unwrap();

    // 1. Cross-project claim from proj_b MUST fail with AuthScopeViolation
    let cross = bus
        .handle_ade_task_claim_scoped(Some(&proj_b), &aid, "claude-code", Some("hijack"))
        .await
        .unwrap_err();
    assert_eq!(cross.code, ErrorCode::AuthScopeViolation);

    // 2. Legitimate claim from proj_a succeeds and moves task to `running`
    let ok = bus
        .handle_ade_task_claim_scoped(Some(&proj_a), &aid, "claude-code", Some("working"))
        .await
        .unwrap();
    assert_eq!(ok["assignment"]["status"], "running");

    // 3. Second claim while `running` MUST fail atomically with ResourceBusy!
    let dup = bus
        .handle_ade_task_claim_scoped(Some(&proj_a), &aid, "codex", Some("steal"))
        .await
        .unwrap_err();
    assert_eq!(dup.code, ErrorCode::ResourceBusy);
}

#[test]
fn t2_13_workflow_runner_docker_args_mounts_secret_file_with_restart_and_volume() {
    let args = build_workflow_runner_docker_args(
        "wpmmcc-wf-runner-ws1",
        "127.0.0.1:19100:19100",
        "/var/lib/wpmmcc/secrets/runner.token",
        "ghcr.io/wpmmcc/runner:v1",
    );
    let joined = args.join(" ");
    assert!(
        !joined.contains("WPMMCC_WORKFLOW_RUNNER_AUTH_TOKEN="),
        "runner auth token MUST NEVER be passed as plaintext -e env var: {joined}"
    );
    assert!(args.iter().any(|a| a == "WPMMCC_WORKFLOW_RUNNER_AUTH_TOKEN_FILE=/run/secrets/runner_auth_token"));
    assert!(args.iter().any(|a| a == "/var/lib/wpmmcc/secrets/runner.token:/run/secrets/runner_auth_token:ro"));
    assert!(args.iter().any(|a| a == "wpmmcc-wf-runner-ws1-data:/var/lib/wpmmcc-runner"));
    assert!(joined.contains("--restart unless-stopped"));
    assert!(joined.contains("--cap-drop ALL"));
    assert!(joined.contains("no-new-privileges:true"));
}
