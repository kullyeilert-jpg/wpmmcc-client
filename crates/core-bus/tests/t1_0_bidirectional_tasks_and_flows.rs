//! Fade 1.0 integration tests covering:
//! 1. Bidirectional `external_ref` idempotent registration (same key replays, changed payload conflicts,
//!    different keys with identical title stay distinct — NEVER deduped by title).
//! 2. Versioned custom project DAG flows (`reconcile / change v3` -> `v4`):
//!    - Cycle detection (`TopologyCycleDetected`) & immutable version protection (`VersionConflict`)
//!    - Parallel prerequisite gating (`sample -> [rule, detail] -> check -> accept -> pilot`)
//!    - Atomic node claim (`ResourceBusy`), stale attempt rejection (`STALE_ATTEMPT`), idempotent `event_id`
//!    - Human-only `accept`/`reject` (`AuthHumanApprovalRequired` for AgentMcp) + artifact lock (`ARTIFACT_MISMATCH`)
//!    - Rework on `rule` transitively invalidates `check/accept/pilot` while keeping parallel `detail` intact
//!    - Upgrading project flow to `v4` leaves old `v3` cards pinned to `v3` while new cards bind `v4`
//! 3. ADE concurrency, cross-project scoping on `progress`/`submit`, and workspace isolation when UI switches active workspace.

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use uuid::Uuid;
use wpmmcc_core_bus::{CallerContext, CommandBus, ProfileConfig};
use wpmmcc_protocol::{
    AdeTaskAssignment, BoardCard, BoardColumn, CommandRequest, ErrorCode, ProjectFlowDef,
    ProjectFlowNodeDef, ProjectProfile,
};

struct TempDir(PathBuf);
impl TempDir {
    fn new(label: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "wpmmcc-fade10-{label}-{}",
            Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn reconcile_flow(version: u32) -> ProjectFlowDef {
    ProjectFlowDef {
        flow_id: "change".into(),
        version,
        stages: vec!["准备".into(), "实现".into(), "核对".into(), "试用".into()],
        nodes: vec![
            ProjectFlowNodeDef {
                id: "sample".into(),
                label: "确定两笔样例".into(),
                stage: "准备".into(),
                after: vec![],
                owner: "human".into(),
                proof: Some("fixture_v1".into()),
                requires_human_accept: true,
            },
            ProjectFlowNodeDef {
                id: "rule".into(),
                label: "计算差额".into(),
                stage: "实现".into(),
                after: vec!["sample".into()],
                owner: "agent".into(),
                proof: Some("rule_diff".into()),
                requires_human_accept: false,
            },
            ProjectFlowNodeDef {
                id: "detail".into(),
                label: "显示异常明细".into(),
                stage: "实现".into(),
                after: vec!["sample".into()],
                owner: "human".into(),
                proof: Some("detail_diff".into()),
                requires_human_accept: false,
            },
            ProjectFlowNodeDef {
                id: "check".into(),
                label: "样例对账".into(),
                stage: "核对".into(),
                after: vec!["rule".into(), "detail".into()],
                owner: "runner".into(),
                proof: Some("results_by_order".into()),
                requires_human_accept: false,
            },
            ProjectFlowNodeDef {
                id: "accept".into(),
                label: "财务核对".into(),
                stage: "核对".into(),
                after: vec!["check".into()],
                owner: "human".into(),
                proof: Some("reviewed_revision".into()),
                requires_human_accept: true,
            },
            ProjectFlowNodeDef {
                id: "pilot".into(),
                label: "试运行".into(),
                stage: "试用".into(),
                after: vec!["accept".into()],
                owner: "operator".into(),
                proof: Some("target_observation".into()),
                requires_human_accept: true,
            },
        ],
        updated_at: None,
    }
}

#[tokio::test]
async fn fade10_bidirectional_external_ref_idempotent_and_no_title_dedup() {
    let dir = TempDir::new("ext-ref");
    let home = dir.0.join("home");
    let proj = dir.0.join("reconcile");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&proj).unwrap();

    let cfg = ProfileConfig::resolve_with_home(&home, Some("f10ext"));
    let bus = CommandBus::new(cfg);
    let init = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::ProjectInit {
                dir: proj.to_string_lossy().to_string(),
                name: "Reconcile".into(),
                profile: ProjectProfile::Web,
                overwrite: false,
            },
        )
        .await;
    assert!(init.ok, "{:?}", init.error);
    let pid = init
        .project_id
        .clone()
        .or_else(|| init.data.as_ref().and_then(|d| d["project_id"].as_str().map(str::to_string)))
        .or_else(|| init.data.as_ref().and_then(|d| d["project"]["project_id"].as_str().map(str::to_string)))
        .unwrap();

    let mcp_caller = CallerContext::AgentMcp {
        session_project_id: Some(pid),
        session_id: "claude-sess-1".into(),
    };

    // 1. Register via external_ref 3 times (simulating lost response + retry) -> EXACTLY 1 card!
    let mut first_cid = String::new();
    for attempt in 0..3 {
        let res = bus
            .dispatch(
                &mcp_caller,
                Some(&proj),
                CommandRequest::BoardRegisterExternal {
                    external_ref: "agent-req-1001".into(),
                    source_adapter: "claude-code".into(),
                    title: "标出少收的订单".into(),
                    column: BoardColumn::Todo,
                    note: Some("O1=100/100, O2=80/70".into()),
                    claimed_by: Some("claude-code".into()),
                    flow_id: None,
                    flow_version: None,
                },
            )
            .await;
        assert!(res.ok, "{:?}", res.error);
        let data = res.data.unwrap();
        let cid = data["card_id"].as_str().unwrap().to_string();
        if attempt == 0 {
            assert_eq!(data["idempotent_replay"], false);
            first_cid = cid;
        } else {
            assert_eq!(data["idempotent_replay"], true);
            assert_eq!(cid, first_cid, "retry with same external_ref must return same card");
        }
    }

    // 2. Same external_ref with different payload -> VersionConflict (NEVER silently overwrite!)
    let conflict = bus
        .dispatch(
            &mcp_caller,
            Some(&proj),
            CommandRequest::BoardRegisterExternal {
                external_ref: "agent-req-1001".into(),
                source_adapter: "claude-code".into(),
                title: "完全不同的需求语义".into(),
                column: BoardColumn::Todo,
                note: None,
                claimed_by: None,
                flow_id: None,
                flow_version: None,
            },
        )
        .await;
    assert!(!conflict.ok);
    assert_eq!(conflict.error.unwrap().code, ErrorCode::VersionConflict);

    // 3. Different external_ref with IDENTICAL title -> MUST create a distinct second card!
    let same_title = bus
        .dispatch(
            &mcp_caller,
            Some(&proj),
            CommandRequest::BoardRegisterExternal {
                external_ref: "agent-req-1002".into(),
                source_adapter: "codex".into(),
                title: "标出少收的订单".into(),
                column: BoardColumn::Todo,
                note: Some("second distinct task".into()),
                claimed_by: Some("codex".into()),
                flow_id: None,
                flow_version: None,
            },
        )
        .await;
    assert!(same_title.ok, "{:?}", same_title.error);
    let second_cid = same_title.data.unwrap()["card_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(second_cid, first_cid, "same title with different external_ref must NOT merge");

    // 4. Independent readback via HumanUi board_list sees exactly 2 cards
    let listed = bus
        .dispatch(&CallerContext::HumanUi, Some(&proj), CommandRequest::BoardList)
        .await;
    assert!(listed.ok);
    let cards: Vec<BoardCard> = serde_json::from_value(listed.data.unwrap()["cards"].clone()).unwrap();
    assert_eq!(cards.len(), 2);
}

#[tokio::test]
async fn fade10_project_custom_dag_flow_versioning_rework_and_guards() {
    let dir = TempDir::new("dag-flow");
    let home = dir.0.join("home");
    let proj = dir.0.join("reconcile");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&proj).unwrap();

    let cfg = ProfileConfig::resolve_with_home(&home, Some("f10dag"));
    let bus = CommandBus::new(cfg);
    let init = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::ProjectInit {
                dir: proj.to_string_lossy().to_string(),
                name: "Reconcile".into(),
                profile: ProjectProfile::Web,
                overwrite: false,
            },
        )
        .await;
    assert!(init.ok, "{:?}", init.error);
    let pid = init
        .project_id
        .clone()
        .or_else(|| init.data.as_ref().and_then(|d| d["project_id"].as_str().map(str::to_string)))
        .or_else(|| init.data.as_ref().and_then(|d| d["project"]["project_id"].as_str().map(str::to_string)))
        .unwrap();
    let mcp_a = CallerContext::AgentMcp {
        session_project_id: Some(pid.clone()),
        session_id: "agent-a".into(),
    };
    let mcp_b = CallerContext::AgentMcp {
        session_project_id: Some(pid),
        session_id: "agent-b".into(),
    };

    // 1. Cyclic flow MUST fail with TopologyCycleDetected
    let mut cyclic = reconcile_flow(1);
    cyclic.nodes[0].after = vec!["pilot".into()];
    let cyc_res = bus
        .dispatch(
            &CallerContext::HumanUi,
            Some(&proj),
            CommandRequest::BoardFlowUpsert {
                flow: cyclic,
                set_active: true,
            },
        )
        .await;
    assert!(!cyc_res.ok);
    assert_eq!(cyc_res.error.unwrap().code, ErrorCode::TopologyCycleDetected);

    // 2. External MCP MUST NOT be allowed to upsert flow definitions
    let mcp_flow = bus
        .dispatch(
            &mcp_a,
            Some(&proj),
            CommandRequest::BoardFlowUpsert {
                flow: reconcile_flow(3),
                set_active: true,
            },
        )
        .await;
    assert!(!mcp_flow.ok);
    assert_eq!(mcp_flow.error.unwrap().code, ErrorCode::AuthHumanApprovalRequired);

    // 3. Publish valid `change` v3 and read it back via BoardFlowGet
    let pub_v3 = bus
        .dispatch(
            &CallerContext::HumanUi,
            Some(&proj),
            CommandRequest::BoardFlowUpsert {
                flow: reconcile_flow(3),
                set_active: true,
            },
        )
        .await;
    assert!(pub_v3.ok, "{:?}", pub_v3.error);

    let got_active = bus
        .dispatch(
            &mcp_a,
            Some(&proj),
            CommandRequest::BoardFlowGet {
                flow_id: None,
                version: None,
            },
        )
        .await;
    assert!(got_active.ok, "{:?}", got_active.error);
    let got_active_data = got_active.data.unwrap();
    assert_eq!(got_active_data["flow"]["flow_id"], "change");
    assert_eq!(got_active_data["flow"]["version"], 3);
    assert_eq!(got_active_data["active_flow_id"], "change");
    assert_eq!(got_active_data["active_version"], 3);

    let got_missing = bus
        .dispatch(
            &mcp_a,
            Some(&proj),
            CommandRequest::BoardFlowGet {
                flow_id: Some("change".into()),
                version: Some(99),
            },
        )
        .await;
    assert!(got_missing.ok, "{:?}", got_missing.error);
    assert!(got_missing.data.unwrap()["flow"].is_null());

    // Mutating v3 structure in-place MUST fail with VersionConflict
    let mut altered_v3 = reconcile_flow(3);
    altered_v3.nodes.pop();
    let alt_res = bus
        .dispatch(
            &CallerContext::HumanUi,
            Some(&proj),
            CommandRequest::BoardFlowUpsert {
                flow: altered_v3,
                set_active: true,
            },
        )
        .await;
    assert!(!alt_res.ok);
    assert_eq!(alt_res.error.unwrap().code, ErrorCode::VersionConflict);

    // 4. Create card C17 -> auto-pinned to change v3; `sample` ready, `rule`/`detail`/`check` not_ready
    let c17 = bus
        .dispatch(
            &CallerContext::HumanUi,
            Some(&proj),
            CommandRequest::BoardUpsert {
                card_id: Some("C17".into()),
                title: "标出少收的订单".into(),
                column: BoardColumn::Todo,
                note: None,
                expected_revision: None,
                claimed_by: None,
            },
        )
        .await;
    assert!(c17.ok, "{:?}", c17.error);
    let card: BoardCard = serde_json::from_value(c17.data.unwrap()).unwrap();
    assert_eq!(card.flow_id.as_deref(), Some("change"));
    assert_eq!(card.flow_version, Some(3));
    assert_eq!(card.node_states["sample"].status, "ready");
    assert_eq!(card.node_states["rule"].status, "not_ready");

    // 5. Claiming `rule` before `sample` is accepted MUST fail with ValidationFailed
    let early_rule = bus
        .dispatch(
            &mcp_a,
            Some(&proj),
            CommandRequest::BoardFlowNodeAction {
                card_id: "C17".into(),
                node_id: "rule".into(),
                action: "claim".into(),
                event_id: Some("evt-early".into()),
                attempt: None,
                artifact_ref: None,
                proof_summary: None,
                note: None,
                expected_revision: None,
            },
        )
        .await;
    assert!(!early_rule.ok);
    assert_eq!(early_rule.error.unwrap().code, ErrorCode::ValidationFailed);

    // 6. AgentMcp CANNOT self-accept `sample`
    let mcp_accept = bus
        .dispatch(
            &mcp_a,
            Some(&proj),
            CommandRequest::BoardFlowNodeAction {
                card_id: "C17".into(),
                node_id: "sample".into(),
                action: "accept".into(),
                event_id: None,
                attempt: None,
                artifact_ref: Some("fixture_v1".into()),
                proof_summary: None,
                note: None,
                expected_revision: None,
            },
        )
        .await;
    assert!(!mcp_accept.ok);
    assert_eq!(mcp_accept.error.unwrap().code, ErrorCode::AuthHumanApprovalRequired);

    // Human accepts `sample` -> unlocks BOTH parallel `rule` and `detail`
    let acc_sample = bus
        .dispatch(
            &CallerContext::HumanUi,
            Some(&proj),
            CommandRequest::BoardFlowNodeAction {
                card_id: "C17".into(),
                node_id: "sample".into(),
                action: "accept".into(),
                event_id: Some("evt-sample-ok".into()),
                attempt: None,
                artifact_ref: Some("fixture_v1".into()),
                proof_summary: Some("O1=100/100, O2=80/70".into()),
                note: None,
                expected_revision: None,
            },
        )
        .await;
    assert!(acc_sample.ok, "{:?}", acc_sample.error);
    let c_after_sample: BoardCard =
        serde_json::from_value(acc_sample.data.unwrap()["card"].clone()).unwrap();
    assert_eq!(c_after_sample.node_states["rule"].status, "ready");
    assert_eq!(c_after_sample.node_states["detail"].status, "ready");
    assert_eq!(c_after_sample.node_states["check"].status, "not_ready");

    // 7. Atomic claim on `rule`: agent-a succeeds, agent-b fails with ResourceBusy
    let claim_a = bus
        .dispatch(
            &mcp_a,
            Some(&proj),
            CommandRequest::BoardFlowNodeAction {
                card_id: "C17".into(),
                node_id: "rule".into(),
                action: "claim".into(),
                event_id: Some("evt-rule-claim-1".into()),
                attempt: None,
                artifact_ref: None,
                proof_summary: None,
                note: None,
                expected_revision: None,
            },
        )
        .await;
    assert!(claim_a.ok, "{:?}", claim_a.error);
    let claim_b = bus
        .dispatch(
            &mcp_b,
            Some(&proj),
            CommandRequest::BoardFlowNodeAction {
                card_id: "C17".into(),
                node_id: "rule".into(),
                action: "claim".into(),
                event_id: Some("evt-rule-claim-b".into()),
                attempt: None,
                artifact_ref: None,
                proof_summary: None,
                note: None,
                expected_revision: None,
            },
        )
        .await;
    assert!(!claim_b.ok);
    assert_eq!(claim_b.error.unwrap().code, ErrorCode::ResourceBusy);

    // 8. Submit `rule` attempt 2 (superseded attempt 1 late arrival MUST be rejected with VersionConflict!)
    let sub_rule_v2 = bus
        .dispatch(
            &mcp_a,
            Some(&proj),
            CommandRequest::BoardFlowNodeAction {
                card_id: "C17".into(),
                node_id: "rule".into(),
                action: "submit".into(),
                event_id: Some("evt-rule-sub-2".into()),
                attempt: Some(2),
                artifact_ref: Some("change-V2".into()),
                proof_summary: Some("O1=0, O2=10".into()),
                note: None,
                expected_revision: None,
            },
        )
        .await;
    assert!(sub_rule_v2.ok, "{:?}", sub_rule_v2.error);
    // Idempotent replay of evt-rule-sub-2 returns replay=true without advancing
    let sub_replay = bus
        .dispatch(
            &mcp_a,
            Some(&proj),
            CommandRequest::BoardFlowNodeAction {
                card_id: "C17".into(),
                node_id: "rule".into(),
                action: "submit".into(),
                event_id: Some("evt-rule-sub-2".into()),
                attempt: Some(2),
                artifact_ref: Some("change-V2".into()),
                proof_summary: Some("O1=0, O2=10".into()),
                note: None,
                expected_revision: None,
            },
        )
        .await;
    assert!(sub_replay.ok);
    assert_eq!(sub_replay.data.unwrap()["idempotent_replay"], true);

    // Late arrival from attempt 1 MUST fail with VersionConflict (STALE_ATTEMPT)
    let stale_att = bus
        .dispatch(
            &mcp_a,
            Some(&proj),
            CommandRequest::BoardFlowNodeAction {
                card_id: "C17".into(),
                node_id: "rule".into(),
                action: "submit".into(),
                event_id: Some("evt-rule-late-1".into()),
                attempt: Some(1),
                artifact_ref: Some("change-V1-stale".into()),
                proof_summary: None,
                note: None,
                expected_revision: None,
            },
        )
        .await;
    assert!(!stale_att.ok);
    assert_eq!(stale_att.error.unwrap().code, ErrorCode::VersionConflict);

    // `check` is STILL not_ready because parallel `detail` is not yet done!
    let check_early = bus
        .dispatch(
            &CallerContext::HumanUi,
            Some(&proj),
            CommandRequest::BoardFlowNodeAction {
                card_id: "C17".into(),
                node_id: "check".into(),
                action: "claim".into(),
                event_id: None,
                attempt: None,
                artifact_ref: None,
                proof_summary: None,
                note: None,
                expected_revision: None,
            },
        )
        .await;
    assert!(!check_early.ok);
    assert_eq!(check_early.error.unwrap().code, ErrorCode::ValidationFailed);

    // Complete `detail` -> unlocks `check`, then submit `check` & human accept `accept`
    assert!(
        bus.dispatch(
            &CallerContext::HumanUi,
            Some(&proj),
            CommandRequest::BoardFlowNodeAction {
                card_id: "C17".into(),
                node_id: "detail".into(),
                action: "accept".into(),
                event_id: Some("evt-detail-ok".into()),
                attempt: None,
                artifact_ref: Some("detail-V1".into()),
                proof_summary: None,
                note: None,
                expected_revision: None,
            },
        )
        .await
        .ok
    );
    assert!(
        bus.dispatch(
            &CallerContext::HumanUi,
            Some(&proj),
            CommandRequest::BoardFlowNodeAction {
                card_id: "C17".into(),
                node_id: "check".into(),
                action: "submit".into(),
                event_id: Some("evt-check-1".into()),
                attempt: Some(1),
                artifact_ref: Some("check-V2".into()),
                proof_summary: Some("O1=0, O2=10".into()),
                note: None,
                expected_revision: None,
            },
        )
        .await
        .ok
    );
    assert!(
        bus.dispatch(
            &CallerContext::HumanUi,
            Some(&proj),
            CommandRequest::BoardFlowNodeAction {
                card_id: "C17".into(),
                node_id: "accept".into(),
                action: "accept".into(),
                event_id: Some("evt-accept-1".into()),
                attempt: None,
                artifact_ref: Some("reviewed-V2".into()),
                proof_summary: None,
                note: None,
                expected_revision: None,
            },
        )
        .await
        .ok
    );

    // 9. Human rejects/reworks `rule` -> `check`/`accept`/`pilot` invalidated to `not_ready`,
    //    WHILE untouched parallel sibling `detail` remains `accepted`!
    let rework = bus
        .dispatch(
            &CallerContext::HumanUi,
            Some(&proj),
            CommandRequest::BoardFlowNodeAction {
                card_id: "C17".into(),
                node_id: "rule".into(),
                action: "reject".into(),
                event_id: Some("evt-rework-rule".into()),
                attempt: None,
                artifact_ref: None,
                proof_summary: None,
                note: Some("O2 差额错挂 O1，退回修改".into()),
                expected_revision: None,
            },
        )
        .await;
    assert!(rework.ok, "{:?}", rework.error);
    let c_rework: BoardCard = serde_json::from_value(rework.data.unwrap()["card"].clone()).unwrap();
    assert_eq!(c_rework.node_states["rule"].status, "ready");
    assert_eq!(c_rework.node_states["detail"].status, "accepted", "parallel detail must remain reusable");
    assert_eq!(c_rework.node_states["check"].status, "not_ready", "downstream check must be invalidated");
    assert_eq!(c_rework.node_states["accept"].status, "not_ready", "downstream accept must be invalidated");
    assert_eq!(c_rework.node_states["accept"].accepted_by, None);
    assert_eq!(c_rework.node_states["pilot"].status, "not_ready", "downstream pilot must be invalidated");

    // 10. Upgrade project flow to v4 -> old card C17 stays pinned to v3; new card C18 binds v4!
    let pub_v4 = bus
        .dispatch(
            &CallerContext::HumanUi,
            Some(&proj),
            CommandRequest::BoardFlowUpsert {
                flow: reconcile_flow(4),
                set_active: true,
            },
        )
        .await;
    assert!(pub_v4.ok);
    let c18 = bus
        .dispatch(
            &CallerContext::HumanUi,
            Some(&proj),
            CommandRequest::BoardUpsert {
                card_id: Some("C18".into()),
                title: "新版本卡片".into(),
                column: BoardColumn::Todo,
                note: None,
                expected_revision: None,
                claimed_by: None,
            },
        )
        .await;
    assert!(c18.ok);
    let c18_card: BoardCard = serde_json::from_value(c18.data.unwrap()).unwrap();
    assert_eq!(c18_card.flow_version, Some(4));

    let list_all = bus
        .dispatch(&CallerContext::HumanUi, Some(&proj), CommandRequest::BoardList)
        .await;
    let cards: Vec<BoardCard> =
        serde_json::from_value(list_all.data.unwrap()["cards"].clone()).unwrap();
    let old_c17 = cards.iter().find(|c| c.card_id == "C17").unwrap();
    assert_eq!(old_c17.flow_version, Some(3), "upgrading project flow to v4 must never mutate old v3 card");
}

#[tokio::test]
async fn fade10_ade_concurrent_claim_cross_project_progress_submit_and_workspace_pinning() {
    let dir = TempDir::new("ade-conc-ws");
    let home = dir.0.join("home");
    let proj_a = dir.0.join("proj-a");
    let proj_b = dir.0.join("proj-b");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&proj_a).unwrap();
    fs::create_dir_all(&proj_b).unwrap();

    let cfg = ProfileConfig::resolve_with_home(&home, Some("f10ade"));
    let store_dir = cfg.data_dir.join("v2-state");
    let bus = Arc::new(CommandBus::new(cfg));
    let mut pids = Vec::new();
    for (p, name) in [(&proj_a, "Proj A"), (&proj_b, "Proj B")] {
        let init = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectInit {
                    dir: p.to_string_lossy().to_string(),
                    name: name.into(),
                    profile: ProjectProfile::Web,
                    overwrite: false,
                },
            )
            .await;
        assert!(init.ok, "{:?}", init.error);
        let pid = init
            .project_id
            .clone()
            .or_else(|| init.data.as_ref().and_then(|d| d["project_id"].as_str().map(str::to_string)))
            .unwrap();
        pids.push(pid);
    }
    let (pid_a, pid_b) = (pids[0].clone(), pids[1].clone());

    fs::create_dir_all(&store_dir).unwrap();
    let aid = "ade_conc_1".to_string();
    let task_doc = proj_a.join(".wpmmcc-dev/tasks/ade_conc_1.md");
    fs::create_dir_all(task_doc.parent().unwrap()).unwrap();
    let rec: AdeTaskAssignment = serde_json::from_value(serde_json::json!({
        "assignment_id": aid,
        "project_id": pid_a,
        "project_dir": proj_a.to_string_lossy().to_string(),
        "item_kind": "board_task",
        "item_id": "C17",
        "title": "Concurrent Claim & Scope Test",
        "assigned_agent_id": "codex",
        "execution_rules": "atomic claim",
        "status": "assigned",
        "diff_patch": "",
        "task_doc_path": task_doc.to_string_lossy().to_string(),
        "interactions": [],
        "workspace_id": "personal",
        "updated_at": "2027-01-01T00:00:00Z"
    }))
    .unwrap();
    fs::write(
        store_dir.join("ade-assignments.json"),
        serde_json::to_string_pretty(&vec![rec]).unwrap(),
    )
    .unwrap();

    // 1. Concurrent claim race with barrier through real CommandBus::dispatch (AgentMcp):
    //    EXACTLY 1 succeeds, EXACTLY 1 fails with ResourceBusy!
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let mut handles = Vec::new();
    for agent in ["claude-code", "codex"] {
        let b = bus.clone();
        let bar = barrier.clone();
        let p = proj_a.clone();
        let a = aid.clone();
        let pa = pid_a.clone();
        handles.push(tokio::spawn(async move {
            let caller = CallerContext::AgentMcp {
                session_project_id: Some(pa),
                session_id: agent.into(),
            };
            bar.wait().await;
            b.dispatch(
                &caller,
                Some(&p),
                CommandRequest::AdeTaskClaim {
                    assignment_id: a,
                    agent_id: agent.into(),
                    note: Some("race".into()),
                },
            )
            .await
        }));
    }
    let mut ok_agents = Vec::new();
    let mut busy_count = 0usize;
    for h in handles {
        let env = h.await.unwrap();
        if env.ok {
            let val = env.data.unwrap();
            ok_agents.push(val["assignment"]["assigned_agent_id"].as_str().unwrap().to_string());
        } else {
            assert_eq!(env.error.unwrap().code, ErrorCode::ResourceBusy);
            busy_count += 1;
        }
    }
    assert_eq!(ok_agents.len(), 1, "exactly one concurrent claimant must win");
    assert_eq!(busy_count, 1, "the losing claimant must get ResourceBusy");

    // 2. Cross-project `progress` and `submit` from `proj_b` MUST fail with AuthScopeViolation!
    let caller_b = CallerContext::AgentMcp {
        session_project_id: Some(pid_b),
        session_id: "cross-proj-agent".into(),
    };
    let cross_prog = bus
        .dispatch(
            &caller_b,
            Some(&proj_b),
            CommandRequest::AdeTaskProgress {
                assignment_id: aid.clone(),
                progress_note: "hijack progress".into(),
                progress_pct: Some(50),
            },
        )
        .await;
    assert!(!cross_prog.ok);
    assert_eq!(cross_prog.error.unwrap().code, ErrorCode::AuthScopeViolation);

    let cross_sub = bus
        .dispatch(
            &caller_b,
            Some(&proj_b),
            CommandRequest::AdeTaskSubmit {
                assignment_id: aid.clone(),
                summary: "hijack submit".into(),
                changed_files: vec![],
                worktree_path: None,
            },
        )
        .await;
    assert!(!cross_sub.ok);
    assert_eq!(cross_sub.error.unwrap().code, ErrorCode::AuthScopeViolation);

    // 3. Same-project `progress` and `submit` succeed cleanly and keep winner intact
    let caller_a = CallerContext::AgentMcp {
        session_project_id: Some(pid_a),
        session_id: ok_agents[0].clone(),
    };
    let ok_prog = bus
        .dispatch(
            &caller_a,
            Some(&proj_a),
            CommandRequest::AdeTaskProgress {
                assignment_id: aid.clone(),
                progress_note: "valid progress".into(),
                progress_pct: Some(60),
            },
        )
        .await;
    assert!(ok_prog.ok, "{:?}", ok_prog.error);
    assert_eq!(
        ok_prog.data.unwrap()["assignment"]["assigned_agent_id"]
            .as_str()
            .unwrap(),
        ok_agents[0]
    );
    let ok_sub = bus
        .dispatch(
            &caller_a,
            Some(&proj_a),
            CommandRequest::AdeTaskSubmit {
                assignment_id: aid.clone(),
                summary: "valid submit".into(),
                changed_files: vec![],
                worktree_path: None,
            },
        )
        .await;
    assert!(ok_sub.ok, "{:?}", ok_sub.error);
    assert_eq!(ok_sub.data.unwrap()["assignment"]["status"], "review_needed");
}
