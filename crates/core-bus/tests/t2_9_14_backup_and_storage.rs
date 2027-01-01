use std::fs;
use std::path::PathBuf;

use uuid::Uuid;
use wpmmcc_core_bus::{CallerContext, CommandBus, ProfileConfig};
use wpmmcc_protocol::{CommandRequest, ErrorCode, ProjectProfile};

struct TempDir(PathBuf);
impl TempDir {
    fn new(label: &str) -> Self {
        let p = std::env::temp_dir().join(format!("wpmmcc-t2-9-14-bus-{label}-{}", Uuid::new_v4().simple()));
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
async fn t2_9_backup_unlimited_depth_exact_exclusions_and_unreadable_file_fails_closed() {
    let dir = TempDir::new("backup-strict");
    let home = dir.0.join("home");
    let proj = dir.0.join("proj");
    fs::create_dir_all(&home).unwrap();

    let bus = CommandBus::new(ProfileConfig::resolve_with_home(&home, Some("t29")));
    let init = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::ProjectInit {
                dir: proj.to_string_lossy().to_string(),
                name: "Deep Backup App".into(),
                profile: ProjectProfile::Web,
                overwrite: false,
            },
        )
        .await;
    assert!(init.ok, "init failed: {:?}", init.error);

    // 8-level nested directory (exceeds old max_depth(6))
    let deep = proj.join("a/b/c/d/e/f/g/h/deep.txt");
    fs::create_dir_all(deep.parent().unwrap()).unwrap();
    fs::write(&deep, b"deep-level-8-payload").unwrap();

    // User directory containing "backups/" in path (must NOT be excluded!)
    let user_bak = proj.join("docs/backups/keep.md");
    fs::create_dir_all(user_bak.parent().unwrap()).unwrap();
    fs::write(&user_bak, b"# user docs backups").unwrap();

    // Sibling prefix `target-app/` (must NOT be excluded!) vs managed `target/` (excluded)
    let target_app = proj.join("target-app/main.rs");
    fs::create_dir_all(target_app.parent().unwrap()).unwrap();
    fs::write(&target_app, b"fn main() {}").unwrap();

    let managed_target = proj.join("target/debug/build.o");
    fs::create_dir_all(managed_target.parent().unwrap()).unwrap();
    fs::write(&managed_target, b"OBJDATA").unwrap();

    let create = bus
        .dispatch(
            &CallerContext::HumanUi,
            Some(&proj),
            CommandRequest::BackupCreate {
                scope: "project".into(),
                target_project_dir: Some(proj.to_string_lossy().to_string()),
                storage_target: "local".into(),
                note: Some("deep + exact exclusion check".into()),
            },
        )
        .await;
    assert!(create.ok, "backup create failed: {:?}", create.error);
    let data = create.data.unwrap();
    assert_eq!(data["scope_coverage"]["files"], true);
    assert_eq!(data["scope_coverage"]["databases"], false);
    assert_eq!(data["scope_coverage"]["docker_volumes"], false);
    let rec_idx_path = PathBuf::from(data["recovery_index_path"].as_str().unwrap());
    assert!(rec_idx_path.is_file(), "recovery index sidecar must exist");

    // Cross-machine standalone restore into a BRAND NEW profile/home with empty backups-ledger!
    let home2 = dir.0.join("home-machine-2");
    let restore_dir = dir.0.join("restored-machine-2");
    fs::create_dir_all(&home2).unwrap();
    let archive_src = PathBuf::from(data["backup"]["archive_path"].as_str().unwrap());

    // Copy ONLY the archive + detached recovery index to a standalone USB-like folder
    let usb = dir.0.join("usb-transfer");
    fs::create_dir_all(&usb).unwrap();
    let usb_archive = usb.join(archive_src.file_name().unwrap());
    let usb_index = usb.join(rec_idx_path.file_name().unwrap());
    fs::copy(&archive_src, &usb_archive).unwrap();
    fs::copy(&rec_idx_path, &usb_index).unwrap();

    let bus2 = CommandBus::new(ProfileConfig::resolve_with_home(&home2, Some("m2")));
    let restore = bus2
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::BackupRestore {
                backup_id: usb_index.to_string_lossy().to_string(),
                target_dir: Some(restore_dir.to_string_lossy().to_string()),
                prefer_remote_download: Some(false),
                passphrase: None,
            },
        )
        .await;
    assert!(restore.ok, "cross-machine restore failed: {:?}", restore.error);

    // Verify depth-8 file, docs/backups/keep.md, and target-app/main.rs ALL restored;
    // managed target/debug/build.o excluded; internal manifest not dumped into workspace!
    assert_eq!(
        fs::read_to_string(restore_dir.join("a/b/c/d/e/f/g/h/deep.txt")).unwrap(),
        "deep-level-8-payload"
    );
    assert_eq!(
        fs::read_to_string(restore_dir.join("docs/backups/keep.md")).unwrap(),
        "# user docs backups"
    );
    assert_eq!(
        fs::read_to_string(restore_dir.join("target-app/main.rs")).unwrap(),
        "fn main() {}"
    );
    assert!(!restore_dir.join("target/debug/build.o").exists());
    assert!(!restore_dir.join("WPMMCC_BACKUP_MANIFEST.json").exists());

    // Tamper 1 byte of the standalone archive -> MUST fail closed without mutating existing target!
    let sentinel = restore_dir.join("sentinel-untouched.txt");
    fs::write(&sentinel, b"must-survive-tampered-restore").unwrap();
    let mut tampered = fs::read(&usb_archive).unwrap();
    let last = tampered.len() - 1;
    tampered[last] ^= 0xFF;
    fs::write(&usb_archive, &tampered).unwrap();

    let bad_restore = bus2
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::BackupRestore {
                backup_id: usb_index.to_string_lossy().to_string(),
                target_dir: Some(restore_dir.to_string_lossy().to_string()),
                prefer_remote_download: Some(false),
                passphrase: None,
            },
        )
        .await;
    assert!(!bad_restore.ok, "tampered standalone archive MUST fail closed");
    assert_eq!(bad_restore.error.unwrap().code, ErrorCode::CorruptTrustStore);
    assert_eq!(fs::read(&sentinel).unwrap(), b"must-survive-tampered-restore");

    // Unreadable file error propagation (Unix non-root only)
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Skip only if running as root (uid == 0 bypasses 0o000 mode)
        let is_root = std::process::Command::new("id")
            .arg("-u")
            .output()
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .is_some_and(|s| s.trim() == "0");
        if !is_root {
            let locked = proj.join("secret-unreadable.dat");
            fs::write(&locked, b"unreadable").unwrap();
            fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();

            let before_list = bus
                .dispatch(&CallerContext::HumanUi, None, CommandRequest::BackupList)
                .await
                .data
                .unwrap()["backups"]
                .as_array()
                .unwrap()
                .len();

            let failed = bus
                .dispatch(
                    &CallerContext::HumanUi,
                    Some(&proj),
                    CommandRequest::BackupCreate {
                        scope: "project".into(),
                        target_project_dir: Some(proj.to_string_lossy().to_string()),
                        storage_target: "local".into(),
                        note: Some("should fail on unreadable file".into()),
                    },
                )
                .await;
            // Restore permissions before asserting so TempDir drop cleans cleanly
            let _ = fs::set_permissions(&locked, fs::Permissions::from_mode(0o644));
            assert!(!failed.ok, "backup MUST fail when a workspace file is unreadable");
            assert!(
                failed.error.as_ref().unwrap().message.contains("secret-unreadable.dat"),
                "error must name unreadable path, got: {:?}",
                failed.error
            );
            let after_list = bus
                .dispatch(&CallerContext::HumanUi, None, CommandRequest::BackupList)
                .await
                .data
                .unwrap()["backups"]
                .as_array()
                .unwrap()
                .len();
            assert_eq!(before_list, after_list, "failed backup must NOT append to ledger");
        }
    }
}

#[tokio::test]
async fn t2_14_storage_init_failure_blocks_project_list_audit_list_and_writes_without_fake_empty() {
    let dir = TempDir::new("storage-ro");
    let home = dir.0.join("home");
    fs::create_dir_all(&home).unwrap();
    let cfg = ProfileConfig::resolve_with_home(&home, Some("corrupt"));
    fs::create_dir_all(&cfg.data_dir).unwrap();
    // Corrupt index.sqlite on disk
    fs::write(cfg.data_dir.join("index.sqlite"), b"CORRUPT_SQLITE_BYTES").unwrap();

    let bus = CommandBus::new(cfg);
    assert!(bus.has_storage_init_error());

    // Diagnostic L0Read command still succeeds
    let doc = bus
        .dispatch(&CallerContext::HumanUi, None, CommandRequest::HwDoctor)
        .await;
    assert!(doc.ok);

    // ProjectList MUST fail explicitly rather than returning fake empty `projects: []`
    let plist = bus
        .dispatch(&CallerContext::HumanUi, None, CommandRequest::ProjectList)
        .await;
    assert!(!plist.ok);
    assert_eq!(plist.error.as_ref().unwrap().code, ErrorCode::InternalError);
    assert!(plist.error.as_ref().unwrap().message.contains("只读保护"));

    // AuditLogList MUST fail explicitly rather than returning fake empty `logs: []`
    let alog = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::AuditLogList { limit: Some(20) },
        )
        .await;
    assert!(!alog.ok);
    assert_eq!(alog.error.as_ref().unwrap().code, ErrorCode::InternalError);
    assert!(alog.error.as_ref().unwrap().message.contains("只读保护"));

    // Mutating write MUST also fail closed
    let write = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::ProjectInit {
                dir: dir.0.join("p").to_string_lossy().to_string(),
                name: "Blocked".into(),
                profile: ProjectProfile::Web,
                overwrite: false,
            },
        )
        .await;
    assert!(!write.ok);
    assert_eq!(write.error.as_ref().unwrap().code, ErrorCode::InternalError);
}

#[tokio::test]
async fn t2_9_isolated_project_backup_restore_preserves_live_project_index() {
    let dir = TempDir::new("iso-restore");
    let home = dir.0.join("home");
    let proj_dir = dir.0.join("live-proj");
    let isolated_dir = dir.0.join("isolated-restore");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&isolated_dir).unwrap();

    let bus = CommandBus::new(ProfileConfig::resolve_with_home(&home, Some("iso")));
    let init = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::ProjectInit {
                dir: proj_dir.to_string_lossy().to_string(),
                name: "Live Canary".into(),
                profile: ProjectProfile::Web,
                overwrite: false,
            },
        )
        .await;
    assert!(init.ok, "{:?}", init.error);
    fs::write(proj_dir.join("canary.txt"), "LIVE_CANARY_PAYLOAD").unwrap();

    let bk = bus
        .dispatch(
            &CallerContext::HumanUi,
            Some(&proj_dir),
            CommandRequest::BackupCreate {
                scope: "project".into(),
                target_project_dir: Some(proj_dir.to_string_lossy().to_string()),
                storage_target: "local".into(),
                note: Some("iso verify".into()),
            },
        )
        .await;
    assert!(bk.ok, "{:?}", bk.error);
    let backup_id = bk.data.unwrap()["backup"]["backup_id"]
        .as_str()
        .unwrap()
        .to_string();

    let rest = bus
        .dispatch(
            &CallerContext::HumanUi,
            Some(&proj_dir),
            CommandRequest::BackupRestore {
                backup_id,
                target_dir: Some(isolated_dir.to_string_lossy().to_string()),
                prefer_remote_download: Some(false),
                passphrase: None,
            },
        )
        .await;
    assert!(rest.ok, "{:?}", rest.error);
    assert_eq!(
        fs::read_to_string(isolated_dir.join("canary.txt")).unwrap(),
        "LIVE_CANARY_PAYLOAD"
    );

    // CRITICAL: Restoring into an isolated target_dir MUST NOT hijack `index.sqlite` root_path
    // or cause the live project to vanish from `ProjectList`!
    let plist = bus
        .dispatch(&CallerContext::HumanUi, None, CommandRequest::ProjectList)
        .await;
    assert!(plist.ok, "{:?}", plist.error);
    let projects = plist.data.unwrap()["projects"].as_array().unwrap().clone();
    let live_row = projects
        .iter()
        .find(|p| p["name"] == "Live Canary")
        .expect("live project must remain visible in ProjectList after isolated backup restore");
    let expected_root = fs::canonicalize(&proj_dir).unwrap();
    let actual_root = fs::canonicalize(live_row["root_path"].as_str().unwrap()).unwrap();
    assert_eq!(actual_root, expected_root);
}
