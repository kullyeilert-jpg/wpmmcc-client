use std::fs;
use std::path::PathBuf;

use wpmmcc_agent_adapters::v11_manager::list_agent_inventory;

struct TempDir(PathBuf);
impl TempDir {
    fn new(label: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!("wpmmcc-t2-13-agent-{label}-{nanos}"));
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
fn t2_13_not_detected_status_never_coerces_to_detected_true() {
    let dir = TempDir::new("inventory");
    let home = dir.0.join("empty-home");
    fs::create_dir_all(&home).unwrap();
    let fake_mcp = dir.0.join("wpmmcc-mcp");

    let inventory = list_agent_inventory(&home, None, &fake_mcp, None);
    assert!(!inventory.is_empty());

    for item in inventory {
        // Any agent that has neither a resolved binary nor desktop app path MUST NOT be flagged `detected: true`
        // purely because scan_agents_scoped returned `"not_detected"`!
        if item.binary_path.is_none() && item.desktop_app_path.is_none() {
            assert!(
                !item.detected,
                "agent `{}` with no binary/desktop app and status `{}` MUST NOT have detected=true",
                item.id,
                item.status
            );
            assert_ne!(
                item.status, "not_detected",
                "agent `{}` should normalize not_detected -> not_installed",
                item.id
            );
        }
    }
}
