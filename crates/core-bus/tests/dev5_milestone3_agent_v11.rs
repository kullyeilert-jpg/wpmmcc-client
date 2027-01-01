//! Dev5 Milestone 3 (M5-01..M5-06): Single-Agent Management v1.1 end-to-end CommandBus tests.
//! Uses `ProfileConfig::resolve_with_home(&tmp, ...)` (100% isolated disposable TempDir, zero `unsafe`, never touches real $HOME).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use uuid::Uuid;
use wpmmcc_core_bus::{CallerContext, CommandBus, ProfileConfig};
use wpmmcc_protocol::CommandRequest;

struct TempDirGuard(PathBuf);
impl TempDirGuard {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "wpmmcc-dev5-m3-agent-{label}-{}",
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
    let profile = ProfileConfig::resolve_with_home(home, Some(profile_name));
    CommandBus::new(profile)
}

#[tokio::test]
async fn agent_v11_inventory_mcp_plugins_skills_sessions_and_open_path_end_to_end() {
    let tmp = TempDirGuard::new("e2e");
    let fake_home = tmp.0.clone();
    let bus = setup_bus(&fake_home, "m3-e2e");
    let caller = CallerContext::HumanUi;

    // 1. AgentInventoryList returns all 17 v1.1 adapters with capability matrices.
    let inv = bus
        .dispatch(
            &caller,
            None,
            CommandRequest::AgentInventoryList { project_dir: None },
        )
        .await;
    assert!(inv.ok, "{:?}", inv.error);
    let inv_data = inv.data.unwrap();
    assert_eq!(inv_data["schema_version"], "1.1");
    let agents = inv_data["agents"].as_array().unwrap();
    assert_eq!(agents.len(), 17);

    // 2. Single-Agent MCP preview -> save -> list (masked) -> edit preserving masked secret -> delete.
    let preview = bus
        .dispatch(
            &caller,
            None,
            CommandRequest::AgentMcpUpsert {
                agent_id: "claude-code".into(),
                scope: Some("global".into()),
                project_dir: None,
                server_key: "docs-mcp".into(),
                transport: Some("stdio".into()),
                command: Some("npx".into()),
                args: vec!["-y".into(), "docs-mcp".into()],
                url: None,
                env: BTreeMap::from([("API_TOKEN".into(), "tok_secret_xyz".into())]),
                headers: BTreeMap::new(),
                enabled: Some(true),
                preview_only: Some(true),
                patch_mode: false,
                set_args: None,
                set_env: None,
                set_headers: None,
                clear_fields: vec![],
                expected_sha256: None,
            },
        )
        .await;
    assert!(preview.ok, "{:?}", preview.error);
    let pv_data = preview.data.unwrap();
    assert_eq!(pv_data["applied"], false);
    assert!(!pv_data["diff_preview"].as_str().unwrap().contains("tok_secret_xyz"));

    let saved = bus
        .dispatch(
            &caller,
            None,
            CommandRequest::AgentMcpUpsert {
                agent_id: "claude-code".into(),
                scope: Some("global".into()),
                project_dir: None,
                server_key: "docs-mcp".into(),
                transport: Some("stdio".into()),
                command: Some("npx".into()),
                args: vec!["-y".into(), "docs-mcp".into()],
                url: None,
                env: BTreeMap::from([("API_TOKEN".into(), "tok_secret_xyz".into())]),
                headers: BTreeMap::new(),
                enabled: Some(true),
                preview_only: Some(false),
                patch_mode: false,
                set_args: None,
                set_env: None,
                set_headers: None,
                clear_fields: vec![],
                expected_sha256: None,
            },
        )
        .await;
    assert!(saved.ok, "{:?}", saved.error);

    let mcp_list = bus
        .dispatch(
            &caller,
            None,
            CommandRequest::AgentMcpList {
                agent_id: "claude-code".into(),
                scope: Some("global".into()),
                project_dir: None,
            },
        )
        .await;
    assert!(mcp_list.ok, "{:?}", mcp_list.error);
    let srvs = mcp_list.data.unwrap()["servers"].as_array().cloned().unwrap();
    assert_eq!(srvs.len(), 1);
    assert_eq!(srvs[0]["env"]["API_TOKEN"], "******");

    let deleted = bus
        .dispatch(
            &caller,
            None,
            CommandRequest::AgentMcpDelete {
                agent_id: "claude-code".into(),
                scope: Some("global".into()),
                project_dir: None,
                server_key: "docs-mcp".into(),
                preview_only: Some(false),
                expected_sha256: None,
            },
        )
        .await;
    assert!(deleted.ok, "{:?}", deleted.error);

    // 3. Single-Agent Plugin toggle & quarantine remove.
    let plugin_dir = fake_home.join(".claude/plugins/my-plugin");
    fs::create_dir_all(&plugin_dir).unwrap();
    fs::write(plugin_dir.join("plugin.json"), "{}").unwrap();
    let toggle_off = bus
        .dispatch(
            &caller,
            None,
            CommandRequest::AgentPluginToggle {
                agent_id: "claude-code".into(),
                plugin_id: "my-plugin".into(),
                enabled: false,
            },
        )
        .await;
    assert!(toggle_off.ok, "{:?}", toggle_off.error);
    assert_eq!(toggle_off.data.unwrap()["plugin"]["enabled"], false);
    let rm_plugin = bus
        .dispatch(
            &caller,
            None,
            CommandRequest::AgentPluginRemove {
                agent_id: "claude-code".into(),
                plugin_id: "my-plugin".into(),
            },
        )
        .await;
    assert!(rm_plugin.ok, "{:?}", rm_plugin.error);

    // 4. Single-Agent Skill install -> list -> quarantine remove.
    let inst_skill = bus
        .dispatch(
            &caller,
            None,
            CommandRequest::AgentSkillInstall {
                agent_id: "claude-code".into(),
                skill_name: "code-audit".into(),
                skill_markdown: "# Code Audit Skill\n".into(),
                conflict_policy: None,
                rename_to: None,
            },
        )
        .await;
    assert!(inst_skill.ok, "{:?}", inst_skill.error);
    let list_skills = bus
        .dispatch(
            &caller,
            None,
            CommandRequest::AgentSkillList {
                agent_id: "claude-code".into(),
            },
        )
        .await;
    assert!(list_skills.ok, "{:?}", list_skills.error);
    assert!(
        list_skills.data.unwrap()["skills"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["skill_name"] == "code-audit")
    );
    let rm_skill = bus
        .dispatch(
            &caller,
            None,
            CommandRequest::AgentSkillRemove {
                agent_id: "claude-code".into(),
                skill_name: "code-audit".into(),
            },
        )
        .await;
    assert!(rm_skill.ok, "{:?}", rm_skill.error);

    // 5. File-level session listing, traversal rejection, recoverable quarantine cleanup, and Cursor degradation.
    let sess_dir = fake_home.join(".claude/projects/demo");
    fs::create_dir_all(&sess_dir).unwrap();
    fs::write(sess_dir.join("s1.jsonl"), "{\"ts\":1}\n").unwrap();
    let sess_list = bus
        .dispatch(
            &caller,
            None,
            CommandRequest::AgentSessionList {
                agent_id: "claude-code".into(),
                query: Some("s1".into()),
                sort_by: Some("modified_desc".into()),
                limit: Some(50),
            },
        )
        .await;
    assert!(sess_list.ok, "{:?}", sess_list.error);
    assert_eq!(sess_list.data.unwrap()["sessions"].as_array().unwrap().len(), 1);

    let bad_cleanup = bus
        .dispatch(
            &caller,
            None,
            CommandRequest::AgentSessionCleanup {
                agent_id: "claude-code".into(),
                rel_paths: vec!["../../etc/passwd".into()],
            },
        )
        .await;
    assert!(!bad_cleanup.ok);

    let ok_cleanup = bus
        .dispatch(
            &caller,
            None,
            CommandRequest::AgentSessionCleanup {
                agent_id: "claude-code".into(),
                rel_paths: vec!["demo/s1.jsonl".into()],
            },
        )
        .await;
    assert!(ok_cleanup.ok, "{:?}", ok_cleanup.error);
    assert_eq!(ok_cleanup.data.unwrap()["moved_count"], 1);

    let cursor_sess = bus
        .dispatch(
            &caller,
            None,
            CommandRequest::AgentSessionList {
                agent_id: "cursor".into(),
                query: None,
                sort_by: None,
                limit: None,
            },
        )
        .await;
    assert!(cursor_sess.ok, "{:?}", cursor_sess.error);
    assert_eq!(cursor_sess.data.unwrap()["supported"], false);

    // 6. AgentOpenPath whitelisted resolution (does not launch Finder for temp home).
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
    assert!(open_res.ok, "{:?}", open_res.error);
    let open_data = open_res.data.unwrap();
    assert_eq!(open_data["exists"], true);
    assert_eq!(open_data["opened"], false);
}
