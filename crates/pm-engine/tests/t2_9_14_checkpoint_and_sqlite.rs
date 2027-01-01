use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

use chrono::Utc;
use rusqlite::Connection;
use uuid::Uuid;
use wpmmcc_pm_engine::checkpoint::{
    is_workspace_needs_recovery, read_restore_in_progress, write_restore_in_progress_stage,
};
use wpmmcc_pm_engine::checkpoint_cas::{
    CasRetentionPolicy, create_cas_checkpoint, list_cas_checkpoints, preview_cas_retention_prune,
    prune_cas_checkpoints, reconcile_interrupted_cas_restore, restore_checkpoint_merged,
};
use wpmmcc_pm_engine::index::{
    CURRENT_CONTROL_SCHEMA_VERSION, CURRENT_INDEX_SCHEMA_VERSION, LocalIndex,
};
use wpmmcc_pm_engine::atomic_write_bytes;
use wpmmcc_protocol::{OperationRecord, OperationState};

struct TempDir(PathBuf);
impl TempDir {
    fn new(label: &str) -> Self {
        let p = std::env::temp_dir().join(format!("wpmmcc-t2-9-14-{label}-{}", Uuid::new_v4().simple()));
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
fn t2_9_cas_restore_preserves_currently_ignored_files_when_restoring_older_gitignore() {
    let dir = TempDir::new("cas-gitignore");
    let root = dir.0.join("ws");
    let data_dir = dir.0.join("profile");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&data_dir).unwrap();

    // v1: .gitignore does NOT ignore `local_secret_cache/`
    atomic_write_bytes(&root.join(".gitignore"), b"*.tmp\n").unwrap();
    atomic_write_bytes(&root.join("src/main.rs"), b"fn main() { println!(\"v1\"); }\n").unwrap();
    let cp_v1 = create_cas_checkpoint(&root, &data_dir, "proj_gi", "CAS v1").unwrap();

    // v2: user updates .gitignore to ignore `local_secret_cache/` and creates untracked local files there
    atomic_write_bytes(&root.join(".gitignore"), b"*.tmp\nlocal_secret_cache/\n").unwrap();
    atomic_write_bytes(&root.join("local_secret_cache/weights.bin"), b"DO_NOT_DELETE_ME").unwrap();
    atomic_write_bytes(&root.join("src/main.rs"), b"fn main() { println!(\"v2\"); }\n").unwrap();
    atomic_write_bytes(&root.join("src/extra.rs"), b"// added in v2\n").unwrap();

    // Restore v1 (whose historical .gitignore does NOT contain `local_secret_cache/`)
    let rep = restore_checkpoint_merged(&root, &data_dir, "proj_gi", &cp_v1.checkpoint_id).unwrap();
    assert_eq!(rep.restored_checkpoint_id, cp_v1.checkpoint_id);
    assert_eq!(
        fs::read_to_string(root.join("src/main.rs")).unwrap(),
        "fn main() { println!(\"v1\"); }\n"
    );
    // Tracked extra file from v2 should be pruned
    assert!(!root.join("src/extra.rs").exists());
    // Currently ignored file MUST be preserved (not wiped because historical .gitignore lacked the rule)!
    assert_eq!(
        fs::read(&root.join("local_secret_cache/weights.bin")).unwrap(),
        b"DO_NOT_DELETE_ME"
    );
}

#[test]
fn t2_9_cas_interrupted_restore_detected_and_reconciled_resume_and_rollback() {
    let dir = TempDir::new("cas-reconcile");
    let root = dir.0.join("ws");
    let data_dir = dir.0.join("profile");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&data_dir).unwrap();

    atomic_write_bytes(&root.join("app.txt"), b"state-v1").unwrap();
    let cp_v1 = create_cas_checkpoint(&root, &data_dir, "proj_rec", "v1").unwrap();

    atomic_write_bytes(&root.join("app.txt"), b"state-v2").unwrap();
    let cp_v2 = create_cas_checkpoint(&root, &data_dir, "proj_rec", "v2 safety").unwrap();

    // Simulate a hard crash mid-restore: `restore-in-progress.json` exists WITHOUT `needs-recovery.json`
    // and workspace file is partially mutated.
    atomic_write_bytes(&root.join("app.txt"), b"half-written-corrupt").unwrap();
    write_restore_in_progress_stage(
        &root,
        &cp_v1.checkpoint_id,
        &cp_v2.checkpoint_id,
        "applying",
    )
    .unwrap();

    // Recovery lock MUST detect unrecovered restore-in-progress.json
    let recovery_reason = is_workspace_needs_recovery(&root);
    assert!(
        recovery_reason.is_some(),
        "expected unrecovered restore-in-progress.json to trigger recovery lock"
    );
    assert!(read_restore_in_progress(&root).is_some());

    // Reconcile via "rollback" restores safety checkpoint (v2) and clears markers
    let rb = reconcile_interrupted_cas_restore(&root, &data_dir, "proj_rec", "rollback").unwrap();
    assert_eq!(rb.restored_checkpoint_id, cp_v2.checkpoint_id);
    assert_eq!(fs::read_to_string(root.join("app.txt")).unwrap(), "state-v2");
    assert!(is_workspace_needs_recovery(&root).is_none());
    assert!(read_restore_in_progress(&root).is_none());

    // Simulate crash again and reconcile via "resume" -> completes restore to v1
    atomic_write_bytes(&root.join("app.txt"), b"half-written-again").unwrap();
    write_restore_in_progress_stage(
        &root,
        &cp_v1.checkpoint_id,
        &cp_v2.checkpoint_id,
        "applying",
    )
    .unwrap();
    let res = reconcile_interrupted_cas_restore(&root, &data_dir, "proj_rec", "resume").unwrap();
    assert_eq!(res.restored_checkpoint_id, cp_v1.checkpoint_id);
    assert_eq!(fs::read_to_string(root.join("app.txt")).unwrap(), "state-v1");
    assert!(is_workspace_needs_recovery(&root).is_none());
}

#[test]
fn t2_9_cas_retention_prune_preserves_newest_pinned_manual_and_recovery_refs() {
    let dir = TempDir::new("cas-retention");
    let root = dir.0.join("ws");
    let data_dir = dir.0.join("profile");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&data_dir).unwrap();

    atomic_write_bytes(&root.join("f.txt"), b"0").unwrap();
    let cp_auto_old = create_cas_checkpoint(&root, &data_dir, "proj_ret", "Auto backup 1").unwrap();
    std::thread::sleep(std::time::Duration::from_millis(8));

    atomic_write_bytes(&root.join("f.txt"), b"1").unwrap();
    let cp_auto_recovery = create_cas_checkpoint(&root, &data_dir, "proj_ret", "Auto backup 2").unwrap();
    std::thread::sleep(std::time::Duration::from_millis(8));

    atomic_write_bytes(&root.join("f.txt"), b"2").unwrap();
    let cp_auto_pinned =
        create_cas_checkpoint(&root, &data_dir, "proj_ret", "Auto backup 3 [pinned]").unwrap();
    std::thread::sleep(std::time::Duration::from_millis(8));

    atomic_write_bytes(&root.join("f.txt"), b"3").unwrap();
    let cp_manual = create_cas_checkpoint(&root, &data_dir, "proj_ret", "Release tag v1").unwrap();
    std::thread::sleep(std::time::Duration::from_millis(8));

    atomic_write_bytes(&root.join("f.txt"), b"4").unwrap();
    let cp_newest = create_cas_checkpoint(&root, &data_dir, "proj_ret", "Auto backup newest").unwrap();

    // Mark cp_auto_recovery as referenced by an active restore marker
    write_restore_in_progress_stage(
        &root,
        &cp_auto_recovery.checkpoint_id,
        &cp_newest.checkpoint_id,
        "staging",
    )
    .unwrap();

    // Strict retention: keep at most 1 checkpoint
    let policy = CasRetentionPolicy {
        max_count: 1,
        max_age_days: 30,
        max_total_bytes: u64::MAX,
    };
    let pinned = BTreeSet::new();
    let preview = preview_cas_retention_prune(&root, &data_dir, "proj_ret", &policy, &pinned).unwrap();
    assert_eq!(preview.candidate_delete_ids, vec![cp_auto_old.checkpoint_id.clone()]);
    assert!(preview.protected_ids.contains(&cp_newest.checkpoint_id));
    assert!(preview.protected_ids.contains(&cp_manual.checkpoint_id));
    assert!(preview.protected_ids.contains(&cp_auto_pinned.checkpoint_id));
    assert!(preview.protected_ids.contains(&cp_auto_recovery.checkpoint_id));

    let executed = prune_cas_checkpoints(&root, &data_dir, "proj_ret", &policy, &pinned).unwrap();
    assert_eq!(executed.candidate_delete_ids, vec![cp_auto_old.checkpoint_id.clone()]);
    let remaining: BTreeSet<String> = list_cas_checkpoints(&data_dir, "proj_ret")
        .into_iter()
        .map(|r| r.checkpoint_id)
        .collect();
    assert!(!remaining.contains(&cp_auto_old.checkpoint_id));
    assert!(remaining.contains(&cp_newest.checkpoint_id));
    assert!(remaining.contains(&cp_manual.checkpoint_id));
    assert!(remaining.contains(&cp_auto_pinned.checkpoint_id));
    assert!(remaining.contains(&cp_auto_recovery.checkpoint_id));
}

#[test]
fn t2_14_sqlite_migration_pre_backup_quick_check_and_corrupt_or_future_fail_closed() {
    let dir = TempDir::new("sqlite-mig");
    let idx_path = dir.0.join("index.sqlite");
    let ctl_path = dir.0.join("control.sqlite");

    // 1. Seed a genuine v6 pair, then downgrade both user_version pragmas to 5 so open_split triggers
    //    real v5 -> v6 pre-migration quick_check + paired VACUUM INTO backup + verification!
    {
        let idx = LocalIndex::open_split(&idx_path, &ctl_path).unwrap();
        assert_eq!(idx.schema_version().unwrap(), CURRENT_INDEX_SCHEMA_VERSION);
        assert_eq!(idx.control_schema_version().unwrap(), CURRENT_CONTROL_SCHEMA_VERSION);
    }
    {
        let c_idx = Connection::open(&idx_path).unwrap();
        c_idx.execute_batch("PRAGMA user_version = 5;").unwrap();
        let c_ctl = Connection::open(&ctl_path).unwrap();
        c_ctl.execute_batch("PRAGMA user_version = 5;").unwrap();
    }

    let migrated = LocalIndex::open_split(&idx_path, &ctl_path).unwrap();
    assert_eq!(migrated.schema_version().unwrap(), CURRENT_INDEX_SCHEMA_VERSION);
    assert_eq!(migrated.control_schema_version().unwrap(), CURRENT_CONTROL_SCHEMA_VERSION);

    // Paired pre-migration backups + metadata manifests must exist and pass quick_check!
    let idx_bak = dir.0.join(format!("index.sqlite.pre-v{CURRENT_INDEX_SCHEMA_VERSION}.bak"));
    let idx_meta = dir.0.join(format!("index.sqlite.pre-v{CURRENT_INDEX_SCHEMA_VERSION}.bak.meta.json"));
    let ctl_bak = dir.0.join(format!("control.sqlite.pre-v{CURRENT_CONTROL_SCHEMA_VERSION}.bak"));
    let ctl_meta = dir.0.join(format!("control.sqlite.pre-v{CURRENT_CONTROL_SCHEMA_VERSION}.bak.meta.json"));
    assert!(idx_bak.is_file(), "missing pre-migration index backup");
    assert!(idx_meta.is_file(), "missing pre-migration index backup metadata");
    assert!(ctl_bak.is_file(), "missing pre-migration control backup");
    assert!(ctl_meta.is_file(), "missing pre-migration control backup metadata");

    let chk: String = Connection::open(&idx_bak)
        .unwrap()
        .query_row("PRAGMA quick_check", [], |r| r.get(0))
        .unwrap();
    assert_eq!(chk.to_ascii_lowercase(), "ok");
    drop(migrated);

    // 2. Future schema version (> current) MUST fail closed without downgrading or mutating DB!
    let future_dir = TempDir::new("sqlite-future");
    let f_idx = future_dir.0.join("index.sqlite");
    let f_ctl = future_dir.0.join("control.sqlite");
    {
        let c1 = Connection::open(&f_idx).unwrap();
        c1.execute_batch("PRAGMA user_version = 99;").unwrap();
        let c2 = Connection::open(&f_ctl).unwrap();
        c2.execute_batch("PRAGMA user_version = 99;").unwrap();
    }
    assert!(LocalIndex::open_split(&f_idx, &f_ctl).is_err());
    let ver_after: i32 = Connection::open(&f_idx)
        .unwrap()
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(ver_after, 99);

    // 3. Corrupt SQLite file MUST fail closed!
    let corrupt_dir = TempDir::new("sqlite-corrupt");
    let b_idx = corrupt_dir.0.join("index.sqlite");
    let b_ctl = corrupt_dir.0.join("control.sqlite");
    fs::write(&b_idx, b"this is definitely not a valid sqlite database header!").unwrap();
    assert!(LocalIndex::open_split(&b_idx, &b_ctl).is_err());
}

#[test]
fn t2_14_operations_prune_only_deletes_terminal_rows_and_preserves_active_and_audit() {
    let dir = TempDir::new("ops-prune");
    let idx = LocalIndex::open_split(&dir.0.join("index.sqlite"), &dir.0.join("control.sqlite")).unwrap();
    let now_ms = Utc::now().timestamp_millis();

    let mk_op = |id: &str, state: OperationState, updated_at_ms: i64| OperationRecord {
        operation_id: id.to_string(),
        idempotency_key: None,
        owner_instance_id: "owner-1".to_string(),
        caller_kind: "human_ui".to_string(),
        caller_id: "ui".to_string(),
        command_id: "env.up".to_string(),
        project_id: Some("proj_1".to_string()),
        env_project_id: None,
        resource_scope: "global".to_string(),
        state,
        result_json: None,
        error: None,
        created_at_ms: updated_at_ms,
        updated_at_ms,
        project_scope: Some("global".to_string()),
        request_fingerprint: None,
    };

    // Insert 3 active/in-flight ops with very old timestamps (40 days ago) — MUST NEVER be pruned!
    let old_ms = now_ms - 40 * 86_400_000;
    for (id, st) in [
        ("op_queued", OperationState::Queued),
        ("op_running", OperationState::Running),
        ("op_unknown", OperationState::Unknown),
    ] {
        idx.insert_operation(&mk_op(id, st, old_ms)).unwrap();
    }

    // Insert 5 terminal ops: 2 very old (40d ago) + 3 recent
    idx.insert_operation(&mk_op("op_done_old_1", OperationState::Succeeded, old_ms)).unwrap();
    idx.insert_operation(&mk_op("op_fail_old_2", OperationState::Failed, old_ms + 1000)).unwrap();
    idx.insert_operation(&mk_op("op_cancel_new_1", OperationState::Cancelled, now_ms - 3000)).unwrap();
    idx.insert_operation(&mk_op("op_done_new_2", OperationState::Succeeded, now_ms - 2000)).unwrap();
    idx.insert_operation(&mk_op("op_done_new_3", OperationState::Succeeded, now_ms - 1000)).unwrap();

    // Policy: keep max 2 recent terminal ops & max age 30 days -> should prune 2 old + 1 oldest recent = 3
    let rep = idx.prune_completed_operations_with_policy(2, 30).unwrap();
    assert_eq!(rep.deleted_count, 3);
    assert_eq!(rep.preserved_active_count, 3);
    assert_eq!(rep.remaining_total, 5);

    // Every active row must still exist!
    for id in ["op_queued", "op_running", "op_unknown"] {
        assert!(idx.get_operation(id).unwrap().is_some(), "active op {id} must be preserved");
    }
    // Newest 2 terminal rows preserved, oldest 3 pruned
    assert!(idx.get_operation("op_done_new_3").unwrap().is_some());
    assert!(idx.get_operation("op_done_new_2").unwrap().is_some());
    assert!(idx.get_operation("op_cancel_new_1").unwrap().is_none());
    assert!(idx.get_operation("op_done_old_1").unwrap().is_none());
    assert!(idx.get_operation("op_fail_old_2").unwrap().is_none());

    // Audit log must record the prune event
    let logs = idx.list_audit_logs(None, 20).unwrap();
    assert!(logs.iter().any(|l| l.command_id == "operations.prune"));
}
