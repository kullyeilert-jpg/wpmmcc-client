//! Fade 1.0 Project Custom Stages/Nodes (Versioned DAG Flows) & Bidirectional `external_ref` Task Registration.
//!
//! Implements the contracts in `docs/1.0/03-project-tasks.md`, `04-integration-design.md`, and `10-test-coverage.md`:
//! - Strict DAG validation (unique node IDs, valid stages, valid `after` refs, cycle rejection via Kahn's algorithm)
//! - Immutable versioned flow definitions (`flows/{flow_id}.v{version}.json` + `flows/active.json`)
//! - Bidirectional idempotent external task registration keyed by `(source_adapter, external_ref)` — NEVER by title
//! - Card-pinned flow versions: upgrading a project flow to `v(N+1)` never rewrites old cards pinned to `vN`
//! - Atomic node claim (`ResourceBusy` on double-claim), stale-attempt rejection (`STALE_ATTEMPT`),
//!   idempotent `event_id` deduplication, artifact-locked human acceptance (`AuthHumanApprovalRequired` for MCP),
//!   and transitive downstream invalidation on rework/reject while keeping untouched parallel sibling nodes intact.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use wpmmcc_pm_engine::lock::ProjectWriteLock;
use wpmmcc_protocol::{
    AdvisoryWarning, BoardCard, BoardColumn, CommandError, ErrorCode, ProjectFlowDef,
    ProjectFlowNodeAttempt, ProjectFlowNodeDef, ProjectFlowNodeRuntimeState, WpmmccProject,
};

use crate::{
    CallerContext, CommandBus, internal_err, invalid_params, pm_err_to_cmd_err, read_dir_json,
    read_json_optional, sandbox, version_conflict_err,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ActiveFlowPointer {
    flow_id: String,
    version: u32,
    updated_at: String,
}

fn sha256_hex_str(raw: &str) -> String {
    let mut h = Sha256::new();
    h.update(raw.as_bytes());
    format!("{:x}", h.finalize())
}

fn sanitize_flow_id(raw: &str) -> Result<String, CommandError> {
    let clean = raw.trim();
    if clean.is_empty()
        || clean.len() > 64
        || !clean
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
    {
        return Err(invalid_params(
            "flow_id 不能为空，且仅允许 ASCII 字母、数字、`-` 与 `_`（最多 64 字符）",
        ));
    }
    Ok(clean.to_string())
}

fn flow_version_path(root: &Path, flow_id: &str, version: u32) -> Result<PathBuf, CommandError> {
    let clean = sanitize_flow_id(flow_id)?;
    sandbox::safe_join_in_sandbox(root, &format!("flows/{clean}.v{version}.json"))
}

fn active_flow_path(root: &Path) -> Result<PathBuf, CommandError> {
    sandbox::safe_join_in_sandbox(root, "flows/active.json")
}

/// Validate a `ProjectFlowDef` before persistence or execution:
/// - non-empty `flow_id`, `version >= 1`, non-empty `stages`, non-empty `nodes`
/// - unique non-empty node IDs
/// - every node `stage` exists in `stages`
/// - every `after` target exists in `nodes` and has no self-loop
/// - strictly acyclic (Kahn's topological sort; rejects cycles with `TopologyCycleDetected`)
pub fn validate_project_flow(flow: &ProjectFlowDef) -> Result<(), CommandError> {
    let _ = sanitize_flow_id(&flow.flow_id)?;
    if flow.version == 0 {
        return Err(invalid_params("flow.version 必须 >= 1"));
    }
    let stage_set: BTreeSet<String> = flow
        .stages
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if stage_set.is_empty() {
        return Err(invalid_params("flow.stages 不能为空"));
    }
    if flow.nodes.is_empty() {
        return Err(invalid_params("flow.nodes 不能为空"));
    }

    let mut node_ids: BTreeSet<String> = BTreeSet::new();
    for node in &flow.nodes {
        let nid = node.id.trim();
        if nid.is_empty() || nid.len() > 64 {
            return Err(invalid_params("每个节点必须具有非空且 <= 64 字符的稳定 id"));
        }
        if !node_ids.insert(nid.to_string()) {
            return Err(invalid_params(&format!("流程中存在重复节点 id: `{nid}`")));
        }
        if node.label.trim().is_empty() {
            return Err(invalid_params(&format!("节点 `{nid}` 的显示名称 label 不能为空")));
        }
        if !stage_set.contains(node.stage.trim()) {
            return Err(invalid_params(&format!(
                "节点 `{nid}` 引用了未定义的阶段 `{}`",
                node.stage
            )));
        }
        if node.owner.trim().is_empty() {
            return Err(invalid_params(&format!("节点 `{nid}` 必须指定责任要求 owner")));
        }
    }

    let mut in_degree: BTreeMap<String, usize> = node_ids.iter().map(|id| (id.clone(), 0)).collect();
    let mut adj: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for node in &flow.nodes {
        let nid = node.id.trim().to_string();
        let mut seen_after = BTreeSet::new();
        for dep_raw in &node.after {
            let dep = dep_raw.trim().to_string();
            if dep == nid {
                return Err(CommandError {
                    code: ErrorCode::TopologyCycleDetected,
                    message: format!("流程节点 `{nid}` 存在自循环依赖"),
                    hint: "退回重做属于新的执行尝试，不能在流程前置图 `after` 中引入环。".into(),
                    retryable: false,
                    trace_id: None,
                });
            }
            if !node_ids.contains(&dep) {
                return Err(invalid_params(&format!(
                    "节点 `{nid}` 的前置节点 `{dep}` 不存在"
                )));
            }
            if seen_after.insert(dep.clone()) {
                adj.entry(dep).or_default().push(nid.clone());
                *in_degree.entry(nid.clone()).or_insert(0) += 1;
            }
        }
    }

    let mut q: VecDeque<String> = in_degree
        .iter()
        .filter(|&(_, &deg)| deg == 0)
        .map(|(id, _)| id.clone())
        .collect();
    let mut visited = 0usize;
    while let Some(cur) = q.pop_front() {
        visited += 1;
        if let Some(children) = adj.get(&cur) {
            for ch in children {
                if let Some(deg) = in_degree.get_mut(ch) {
                    *deg -= 1;
                    if *deg == 0 {
                        q.push_back(ch.clone());
                    }
                }
            }
        }
    }
    if visited != node_ids.len() {
        return Err(CommandError {
            code: ErrorCode::TopologyCycleDetected,
            message: format!(
                "项目流程 `{}` v{} 存在循环依赖，无法发布",
                flow.flow_id, flow.version
            ),
            hint: "请移除前置关系中的循环依赖；退回返工请使用节点 reject/rework 动作开启新尝试。".into(),
            retryable: false,
            trace_id: None,
        });
    }
    Ok(())
}

/// Compare structural compatibility of two flow definitions of the same `(flow_id, version)`.
/// Label tweaks are allowed only on new versions when structural edges/nodes change;
/// changing node IDs, stages, `after` edges, or `requires_human_accept` in-place is forbidden.
fn structural_signature(flow: &ProjectFlowDef) -> String {
    let nodes: Vec<serde_json::Value> = flow
        .nodes
        .iter()
        .map(|n| {
            let mut after: Vec<String> = n.after.iter().map(|s| s.trim().to_string()).collect();
            after.sort();
            serde_json::json!({
                "id": n.id.trim(),
                "stage": n.stage.trim(),
                "after": after,
                "owner": n.owner.trim(),
                "proof": n.proof.as_deref().map(str::trim),
                "requires_human_accept": n.requires_human_accept,
            })
        })
        .collect();
    serde_json::json!({
        "flow_id": flow.flow_id.trim(),
        "version": flow.version,
        "stages": flow.stages.iter().map(|s| s.trim()).collect::<Vec<_>>(),
        "nodes": nodes,
    })
    .to_string()
}

fn node_satisfies_downstream(def: &ProjectFlowNodeDef, state: Option<&ProjectFlowNodeRuntimeState>) -> bool {
    let Some(st) = state else {
        return false;
    };
    if st.status == "accepted" {
        return true;
    }
    !def.requires_human_accept && def.owner.trim() != "human" && st.status == "submitted"
}

fn all_prereqs_satisfied(
    flow: &ProjectFlowDef,
    node_def: &ProjectFlowNodeDef,
    states: &BTreeMap<String, ProjectFlowNodeRuntimeState>,
) -> bool {
    let by_id: BTreeMap<&str, &ProjectFlowNodeDef> =
        flow.nodes.iter().map(|n| (n.id.trim(), n)).collect();
    node_def.after.iter().all(|dep_id| {
        by_id
            .get(dep_id.trim())
            .is_some_and(|dep_def| node_satisfies_downstream(dep_def, states.get(dep_id.trim())))
    })
}

pub fn initialize_card_node_states(
    flow: &ProjectFlowDef,
    now_str: &str,
) -> BTreeMap<String, ProjectFlowNodeRuntimeState> {
    let mut map = BTreeMap::new();
    for node in &flow.nodes {
        let nid = node.id.trim().to_string();
        let initial_status = if node.after.is_empty() {
            "ready"
        } else {
            "not_ready"
        };
        map.insert(
            nid.clone(),
            ProjectFlowNodeRuntimeState {
                node_id: nid,
                status: initial_status.to_string(),
                current_attempt: 0,
                active_actor: None,
                artifact_ref: None,
                proof_summary: None,
                accepted_by: None,
                accepted_artifact_ref: None,
                upstream_artifacts: BTreeMap::new(),
                attempts: Vec::new(),
                updated_at: Some(now_str.to_string()),
            },
        );
    }
    map
}

fn recompute_readiness(
    flow: &ProjectFlowDef,
    states: &mut BTreeMap<String, ProjectFlowNodeRuntimeState>,
    now_str: &str,
) {
    let snapshot = states.clone();
    for node in &flow.nodes {
        let nid = node.id.trim();
        let prereqs_ok = all_prereqs_satisfied(flow, node, &snapshot);
        if let Some(st) = states.get_mut(nid) {
            if st.status == "not_ready" && prereqs_ok {
                st.status = "ready".to_string();
                st.updated_at = Some(now_str.to_string());
            } else if st.status == "ready" && !prereqs_ok {
                st.status = "not_ready".to_string();
                st.updated_at = Some(now_str.to_string());
            }
        }
    }
}

fn collect_downstream_nodes(flow: &ProjectFlowDef, start_id: &str) -> BTreeSet<String> {
    let mut adj: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for n in &flow.nodes {
        for dep in &n.after {
            adj.entry(dep.trim().to_string())
                .or_default()
                .push(n.id.trim().to_string());
        }
    }
    let mut visited = BTreeSet::new();
    let mut q = VecDeque::new();
    if let Some(kids) = adj.get(start_id) {
        for k in kids {
            if visited.insert(k.clone()) {
                q.push_back(k.clone());
            }
        }
    }
    while let Some(cur) = q.pop_front() {
        if let Some(kids) = adj.get(&cur) {
            for k in kids {
                if visited.insert(k.clone()) {
                    q.push_back(k.clone());
                }
            }
        }
    }
    visited
}

pub(crate) fn load_project_flow_version(
    root: &Path,
    flow_id: &str,
    version: u32,
) -> Result<Option<ProjectFlowDef>, CommandError> {
    let path = flow_version_path(root, flow_id, version)?;
    Ok(read_json_optional(&path))
}

pub(crate) fn resolve_active_project_flow(root: &Path) -> Option<ProjectFlowDef> {
    let ptr: ActiveFlowPointer = active_flow_path(root)
        .ok()
        .and_then(|p| read_json_optional(&p))?;
    load_project_flow_version(root, &ptr.flow_id, ptr.version)
        .ok()
        .flatten()
}

fn list_all_project_flows(root: &Path) -> Vec<ProjectFlowDef> {
    let flows_dir = root.join("flows");
    if !flows_dir.is_dir() {
        return Vec::new();
    }
    let mut out: Vec<ProjectFlowDef> = Vec::new();
    if let Ok(rd) = std::fs::read_dir(&flows_dir) {
        for entry in rd.flatten() {
            let p = entry.path();
            if p.extension().and_then(|s| s.to_str()) == Some("json")
                && p.file_name().and_then(|s| s.to_str()) != Some("active.json")
                && let Some(def) = read_json_optional::<ProjectFlowDef>(&p)
            {
                out.push(def);
            }
        }
    }
    out.sort_by(|a, b| a.flow_id.cmp(&b.flow_id).then(a.version.cmp(&b.version)));
    out
}

fn caller_actor_label(caller: &CallerContext) -> String {
    match caller {
        CallerContext::AgentMcp { session_id, .. } => {
            let s = session_id.trim();
            if s.is_empty() {
                "agent-mcp".to_string()
            } else {
                format!("mcp:{s}")
            }
        }
        CallerContext::HumanUi => "human-ui".to_string(),
        CallerContext::LocalCli { .. } => "human-cli".to_string(),
    }
}

impl CommandBus {
    pub(crate) fn handle_board_flow_get(
        &self,
        root: &Path,
        flow_id: Option<String>,
        version: Option<u32>,
    ) -> Result<(serde_json::Value, Vec<AdvisoryWarning>), CommandError> {
        let all = list_all_project_flows(root);
        let active_ptr: Option<ActiveFlowPointer> = active_flow_path(root)
            .ok()
            .and_then(|p| read_json_optional(&p));

        let selected: Option<ProjectFlowDef> = if let Some(fid) =
            flow_id.as_deref().map(str::trim).filter(|s| !s.is_empty())
        {
            if let Some(ver) = version {
                load_project_flow_version(root, fid, ver)?
            } else {
                all.iter()
                    .filter(|f| f.flow_id == fid)
                    .max_by_key(|f| f.version)
                    .cloned()
            }
        } else if let Some(ref ptr) = active_ptr {
            load_project_flow_version(root, &ptr.flow_id, ptr.version)?
        } else {
            all.last().cloned()
        };

        Ok((
            serde_json::json!({
                "flow": selected,
                "active_flow_id": active_ptr.as_ref().map(|p| &p.flow_id),
                "active_version": active_ptr.as_ref().map(|p| p.version),
                "flows": all,
            }),
            vec![],
        ))
    }

    pub(crate) fn handle_board_flow_upsert(
        &self,
        root: &Path,
        project: &WpmmccProject,
        caller: &CallerContext,
        mut flow: ProjectFlowDef,
        set_active: bool,
    ) -> Result<(serde_json::Value, Vec<AdvisoryWarning>), CommandError> {
        if matches!(caller, CallerContext::AgentMcp { .. }) {
            return Err(CommandError {
                code: ErrorCode::AuthHumanApprovalRequired,
                message: "外部 Agent/MCP 无权修改项目流程定义，请由项目负责人或人类操作".into(),
                hint: "流程发布仅限桌面端或本机 CLI 授权人员执行。".into(),
                retryable: false,
                trace_id: None,
            });
        }
        validate_project_flow(&flow)?;
        flow.flow_id = flow.flow_id.trim().to_string();
        let now_str = Utc::now().to_rfc3339();
        flow.updated_at = Some(now_str.clone());

        let _lock = ProjectWriteLock::acquire(root).map_err(pm_err_to_cmd_err)?;
        let path = flow_version_path(root, &flow.flow_id, flow.version)?;
        if let Some(existing) = read_json_optional::<ProjectFlowDef>(&path)
            && structural_signature(&existing) != structural_signature(&flow)
        {
            return Err(version_conflict_err(&format!(
                "项目流程 `{}` v{} 已发布，禁止原地修改节点结构或依赖关系；请递增 version 至 v{} 发布新版本",
                flow.flow_id,
                flow.version,
                flow.version.saturating_add(1)
            )));
        }

        sandbox::atomic_write_json(&path, &flow)
            .map_err(|e| internal_err(&format!("保存项目流程定义失败: {e}")))?;

        let ptr_path = active_flow_path(root)?;
        if set_active || !ptr_path.is_file() {
            let ptr = ActiveFlowPointer {
                flow_id: flow.flow_id.clone(),
                version: flow.version,
                updated_at: now_str,
            };
            sandbox::atomic_write_json(&ptr_path, &ptr)
                .map_err(|e| internal_err(&format!("更新项目默认流程指针失败: {e}")))?;
        }

        let mut warnings = Vec::new();
        if let Some(w) = self.record_project_write(
            root,
            &project.project_id,
            "board.flow.upserted",
            &format!("{}@v{}", flow.flow_id, flow.version),
        ) {
            warnings.push(w);
        }

        Ok((
            serde_json::json!({
                "flow": flow,
                "active": set_active || ptr_path.is_file(),
            }),
            warnings,
        ))
    }

    /// Bidirectional idempotent task registration keyed strictly by `(source_adapter, external_ref)`.
    /// NEVER merges two different keys that share the same title!
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn handle_board_register_external(
        &self,
        root: &Path,
        project: &WpmmccProject,
        caller: &CallerContext,
        external_ref: String,
        source_adapter: String,
        title: String,
        column: BoardColumn,
        note: Option<String>,
        claimed_by: Option<String>,
        flow_id: Option<String>,
        flow_version: Option<u32>,
    ) -> Result<(serde_json::Value, Vec<AdvisoryWarning>), CommandError> {
        let clean_ref = external_ref.trim().to_string();
        let clean_adapter = source_adapter.trim().to_string();
        let clean_title = title.trim().to_string();
        if clean_ref.is_empty() || clean_adapter.is_empty() || clean_title.is_empty() {
            return Err(invalid_params(
                "external_ref、source_adapter 与 title 均不能为空",
            ));
        }
        if column == BoardColumn::Done && matches!(caller, CallerContext::AgentMcp { .. }) {
            return Err(CommandError {
                code: ErrorCode::AuthHumanApprovalRequired,
                message: "外部工具不能直接登记为已完成 (done) 卡片".into(),
                hint: "请登记为 todo 或 doing，并由人类验收通过后再完成。".into(),
                retryable: false,
                trace_id: None,
            });
        }

        let payload_sha = sha256_hex_str(
            &serde_json::json!({
                "title": clean_title,
                "note": note.as_deref().map(str::trim),
                "flow_id": flow_id.as_deref().map(str::trim),
                "flow_version": flow_version,
            })
            .to_string(),
        );

        let _lock = ProjectWriteLock::acquire(root).map_err(pm_err_to_cmd_err)?;
        let existing_cards: Vec<BoardCard> = read_dir_json(&root.join("board"));
        if let Some(found) = existing_cards.into_iter().find(|c| {
            c.external_ref.as_deref() == Some(clean_ref.as_str())
                && c.source_adapter.as_deref() == Some(clean_adapter.as_str())
        }) {
            if found.external_payload_sha256.as_deref() == Some(payload_sha.as_str()) {
                return Ok((
                    serde_json::json!({
                        "card": found,
                        "card_id": found.card_id,
                        "idempotent_replay": true,
                    }),
                    vec![],
                ));
            }
            return Err(version_conflict_err(&format!(
                "EXTERNAL_REF_CONFLICT: 来源键 `{clean_adapter}:{clean_ref}` 已绑定卡片 `{}` 且内容语义不同，拒绝静默覆盖或合并",
                found.card_id
            )));
        }

        // Resolve flow binding (explicit flow_id/version or active project flow)
        let bound_flow: Option<ProjectFlowDef> = if let Some(fid) =
            flow_id.as_deref().map(str::trim).filter(|s| !s.is_empty())
        {
            if let Some(ver) = flow_version {
                let loaded = load_project_flow_version(root, fid, ver)?.ok_or_else(|| {
                    invalid_params(&format!("未找到项目流程 `{fid}` v{ver}"))
                })?;
                Some(loaded)
            } else {
                let all = list_all_project_flows(root);
                let latest = all
                    .into_iter()
                    .filter(|f| f.flow_id == fid)
                    .max_by_key(|f| f.version)
                    .ok_or_else(|| invalid_params(&format!("未找到项目流程 `{fid}`")))?;
                Some(latest)
            }
        } else {
            resolve_active_project_flow(root)
        };

        let now_str = Utc::now().to_rfc3339();
        let cid = format!("TASK-{}", &Uuid::new_v4().simple().to_string()[..6]);
        let path = sandbox::safe_join_in_sandbox(root, &format!("board/{cid}.json"))?;
        let node_states = bound_flow
            .as_ref()
            .map(|f| initialize_card_node_states(f, &now_str))
            .unwrap_or_default();

        let card = BoardCard {
            card_id: cid.clone(),
            title: clean_title,
            column,
            note,
            updated_by: caller_actor_label(caller),
            updated_at: now_str.clone(),
            checklist: vec![],
            claimed_by: claimed_by
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            revision: 1,
            created_at: Some(now_str),
            owner_session_id: match caller {
                CallerContext::AgentMcp { session_id, .. } if !session_id.trim().is_empty() => {
                    Some(session_id.trim().to_string())
                }
                _ => None,
            },
            lease_expires_at: None,
            baseline_commit: None,
            changed_files: vec![],
            unattributed_dirty_count: 0,
            attributed_files: vec![],
            heuristic_mtime_files: vec![],
            unattributed_dirty_files: vec![],
            external_ref: Some(clean_ref),
            source_adapter: Some(clean_adapter),
            external_payload_sha256: Some(payload_sha),
            flow_id: bound_flow.as_ref().map(|f| f.flow_id.clone()),
            flow_version: bound_flow.as_ref().map(|f| f.version),
            node_states,
            processed_event_ids: BTreeMap::new(),
        };

        sandbox::atomic_write_json(&path, &card)
            .map_err(|e| internal_err(&format!("保存外部登记任务卡片失败: {e}")))?;

        let mut warnings = Vec::new();
        if let Some(w) =
            self.record_project_write(root, &project.project_id, "board.external_registered", &cid)
        {
            warnings.push(w);
        }

        Ok((
            serde_json::json!({
                "card": card,
                "card_id": card.card_id,
                "idempotent_replay": false,
            }),
            warnings,
        ))
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn handle_board_flow_node_action(
        &self,
        root: &Path,
        project: &WpmmccProject,
        caller: &CallerContext,
        card_id: &str,
        node_id: &str,
        action: &str,
        event_id: Option<String>,
        attempt: Option<u32>,
        artifact_ref: Option<String>,
        proof_summary: Option<String>,
        note: Option<String>,
        expected_revision: Option<u32>,
    ) -> Result<(serde_json::Value, Vec<AdvisoryWarning>), CommandError> {
        let clean_cid = card_id.trim();
        let clean_nid = node_id.trim();
        let clean_action = action.trim().to_ascii_lowercase();
        if clean_cid.is_empty() || clean_nid.is_empty() {
            return Err(invalid_params("card_id 与 node_id 不能为空"));
        }
        if !matches!(
            clean_action.as_str(),
            "claim" | "submit" | "block" | "accept" | "reject" | "rework"
        ) {
            return Err(invalid_params(&format!(
                "不支持的节点动作 `{action}`；允许值: claim, submit, block, accept, reject, rework"
            )));
        }
        if matches!(clean_action.as_str(), "accept" | "reject" | "rework")
            && matches!(caller, CallerContext::AgentMcp { .. })
        {
            return Err(CommandError {
                code: ErrorCode::AuthHumanApprovalRequired,
                message: format!(
                    "外部 Agent/MCP 禁止执行节点人工裁决动作 `{clean_action}`（节点 `{clean_nid}`）"
                ),
                hint: "节点验收通过或退回返工必须由具备权限的人类在桌面端或 CLI 确认。".into(),
                retryable: false,
                trace_id: None,
            });
        }

        let _lock = ProjectWriteLock::acquire(root).map_err(pm_err_to_cmd_err)?;
        let path = sandbox::safe_join_in_sandbox(root, &format!("board/{clean_cid}.json"))?;
        let mut card: BoardCard = read_json_optional(&path)
            .ok_or_else(|| invalid_params(&format!("未找到任务卡片 `{clean_cid}`")))?;

        let event_payload_sha = sha256_hex_str(
            &serde_json::json!({
                "card_id": clean_cid,
                "node_id": clean_nid,
                "action": clean_action,
                "attempt": attempt,
                "artifact_ref": artifact_ref.as_deref().map(str::trim),
                "proof_summary": proof_summary.as_deref().map(str::trim),
                "note": note.as_deref().map(str::trim),
            })
            .to_string(),
        );

        // Step 1 (04-integration-design.md): Deduplicate event_id BEFORE revision check so
        // retried committed events return the original receipt instead of false VersionConflict!
        if let Some(eid) = event_id.as_deref().map(str::trim).filter(|s| !s.is_empty())
            && let Some(prev_sha) = card.processed_event_ids.get(eid)
        {
            if prev_sha == &event_payload_sha {
                return Ok((
                    serde_json::json!({
                        "card": card,
                        "node_id": clean_nid,
                        "idempotent_replay": true,
                    }),
                    vec![],
                ));
            }
            return Err(version_conflict_err(&format!(
                "EVENT_ID_CONFLICT: 事件 `{eid}` 已处理但负载内容不同，拒绝重复消费"
            )));
        }

        if let Some(exp) = expected_revision
            && card.revision != exp
        {
            return Err(version_conflict_err(&format!(
                "卡片 `{clean_cid}` 版本冲突：期望 revision={exp}，当前 revision={}",
                card.revision
            )));
        }

        let (fid, fver) = match (&card.flow_id, card.flow_version) {
            (Some(fid), Some(ver)) if !fid.trim().is_empty() && ver >= 1 => (fid.clone(), ver),
            _ => {
                return Err(invalid_params(&format!(
                    "卡片 `{clean_cid}` 未绑定自定义项目流程版本"
                )));
            }
        };
        let flow = load_project_flow_version(root, &fid, fver)?.ok_or_else(|| {
            internal_err(&format!(
                "卡片 `{clean_cid}` 绑定的流程定义 `{fid}` v{fver} 缺失"
            ))
        })?;

        let now_str = Utc::now().to_rfc3339();
        if card.node_states.is_empty() {
            card.node_states = initialize_card_node_states(&flow, &now_str);
        }
        let node_def = flow
            .nodes
            .iter()
            .find(|n| n.id.trim() == clean_nid)
            .ok_or_else(|| {
                invalid_params(&format!(
                    "流程 `{fid}` v{fver} 中不存在节点 `{clean_nid}`"
                ))
            })?;

        let actor = caller_actor_label(caller);
        let prereqs_ok = all_prereqs_satisfied(&flow, node_def, &card.node_states);

        let clean_artifact = artifact_ref
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let clean_proof = proof_summary
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let clean_note = note
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let clean_eid = event_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        match clean_action.as_str() {
            "claim" => {
                if !prereqs_ok {
                    return Err(CommandError {
                        code: ErrorCode::ValidationFailed,
                        message: format!(
                            "PREREQ_NOT_MET: 节点 `{clean_nid}` 的前置节点尚未满足，不可认领"
                        ),
                        hint: "请先完成并确认所有前置依赖节点。".into(),
                        retryable: false,
                        trace_id: None,
                    });
                }
                let st = card
                    .node_states
                    .entry(clean_nid.to_string())
                    .or_insert_with(|| ProjectFlowNodeRuntimeState {
                        node_id: clean_nid.to_string(),
                        status: "ready".to_string(),
                        current_attempt: 0,
                        active_actor: None,
                        artifact_ref: None,
                        proof_summary: None,
                        accepted_by: None,
                        accepted_artifact_ref: None,
                        upstream_artifacts: BTreeMap::new(),
                        attempts: Vec::new(),
                        updated_at: Some(now_str.clone()),
                    });
                if st.status == "in_progress" {
                    return Err(CommandError {
                        code: ErrorCode::ResourceBusy,
                        message: format!(
                            "节点 `{clean_nid}` 已由 `{}` 认领且正在处理中，拒绝并发重复认领",
                            st.active_actor.as_deref().unwrap_or("unknown")
                        ),
                        hint: "同一节点同一次指派仅允许一个有效认领者。".into(),
                        retryable: true,
                        trace_id: None,
                    });
                }
                if st.status == "accepted" {
                    return Err(invalid_params(&format!(
                        "节点 `{clean_nid}` 已验收通过，如需返工请由人类执行 reject/rework"
                    )));
                }
                st.current_attempt = st.current_attempt.saturating_add(1);
                let att_no = st.current_attempt;
                st.status = "in_progress".to_string();
                st.active_actor = Some(actor.clone());
                st.updated_at = Some(now_str.clone());
                st.attempts.push(ProjectFlowNodeAttempt {
                    attempt: att_no,
                    actor: actor.clone(),
                    status: "in_progress".to_string(),
                    artifact_ref: None,
                    proof_summary: None,
                    event_id: clean_eid.clone(),
                    note: clean_note.clone(),
                    updated_at: now_str.clone(),
                });
            }
            "submit" => {
                if !prereqs_ok {
                    return Err(CommandError {
                        code: ErrorCode::ValidationFailed,
                        message: format!(
                            "PREREQ_NOT_MET: 节点 `{clean_nid}` 的前置节点未满足，拒绝提交产物"
                        ),
                        hint: "请先满足所有前置节点。".into(),
                        retryable: false,
                        trace_id: None,
                    });
                }
                let st = card
                    .node_states
                    .get_mut(clean_nid)
                    .ok_or_else(|| invalid_params(&format!("缺少节点状态 `{clean_nid}`")))?;
                if st.status == "accepted" {
                    return Err(CommandError {
                        code: ErrorCode::ValidationFailed,
                        message: format!(
                            "NODE_ALREADY_ACCEPTED: 节点 `{clean_nid}` 已人工验收通过，禁止覆盖提交；如需返工请由人类执行 reject/rework"
                        ),
                        hint: "已通过人类验收的节点仅可由有权限的人类退回重做。".into(),
                        retryable: false,
                        trace_id: None,
                    });
                }
                if st.status == "in_progress"
                    && let Some(owner) = st.active_actor.as_deref()
                    && owner != actor
                {
                    return Err(CommandError {
                        code: ErrorCode::ResourceBusy,
                        message: format!(
                            "NODE_OWNED_BY_OTHER_ACTOR: 节点 `{clean_nid}` 已由 `{owner}` 认领且处理中，拒绝 `{actor}` 越权提交"
                        ),
                        hint: "仅当前认领执行者可提交该次尝试的产物。".into(),
                        retryable: false,
                        trace_id: None,
                    });
                }
                if let Some(att_req) = attempt {
                    if st.current_attempt > 0 && att_req < st.current_attempt {
                        return Err(version_conflict_err(&format!(
                            "STALE_ATTEMPT: 节点 `{clean_nid}` 已进入第 {} 次尝试，拒绝晚到的第 {att_req} 次旧尝试推进状态",
                            st.current_attempt
                        )));
                    }
                    let max_allowed = st.current_attempt.saturating_add(1).max(1);
                    if att_req > max_allowed {
                        return Err(version_conflict_err(&format!(
                            "INVALID_ATTEMPT: 节点 `{clean_nid}` 当前尝试为 {}，拒绝跳跃提交第 {att_req} 次尝试",
                            st.current_attempt
                        )));
                    }
                }
                if st.current_attempt == 0 {
                    st.current_attempt = attempt.unwrap_or(1).max(1);
                } else if let Some(att_req) = attempt
                    && att_req > st.current_attempt
                {
                    st.current_attempt = att_req;
                }
                let att_no = st.current_attempt;
                let next_status = if node_def.requires_human_accept || node_def.owner.trim() == "human" {
                    "pending_accept"
                } else {
                    "submitted"
                };
                st.status = next_status.to_string();
                st.active_actor = Some(actor.clone());
                st.artifact_ref = clean_artifact.clone().or_else(|| st.artifact_ref.clone());
                st.proof_summary = clean_proof.clone().or_else(|| st.proof_summary.clone());
                st.updated_at = Some(now_str.clone());
                st.attempts.push(ProjectFlowNodeAttempt {
                    attempt: att_no,
                    actor: actor.clone(),
                    status: "submitted".to_string(),
                    artifact_ref: clean_artifact.clone(),
                    proof_summary: clean_proof.clone(),
                    event_id: clean_eid.clone(),
                    note: clean_note.clone(),
                    updated_at: now_str.clone(),
                });
            }
            "block" => {
                let st = card
                    .node_states
                    .get_mut(clean_nid)
                    .ok_or_else(|| invalid_params(&format!("缺少节点状态 `{clean_nid}`")))?;
                if st.status == "accepted" {
                    return Err(CommandError {
                        code: ErrorCode::ValidationFailed,
                        message: format!(
                            "NODE_ALREADY_ACCEPTED: 节点 `{clean_nid}` 已人工验收通过，禁止标记为受阻"
                        ),
                        hint: "已验收节点仅可由人类退回返工。".into(),
                        retryable: false,
                        trace_id: None,
                    });
                }
                if st.status == "not_ready" {
                    return Err(CommandError {
                        code: ErrorCode::ValidationFailed,
                        message: format!(
                            "PREREQ_NOT_MET: 节点 `{clean_nid}` 处于 not_ready 状态，前置未满足时禁止标记为受阻"
                        ),
                        hint: "请等待前置节点满足后再上报节点状态。".into(),
                        retryable: false,
                        trace_id: None,
                    });
                }
                if st.status == "in_progress"
                    && let Some(owner) = st.active_actor.as_deref()
                    && owner != actor
                    && matches!(caller, CallerContext::AgentMcp { .. })
                {
                    return Err(CommandError {
                        code: ErrorCode::ResourceBusy,
                        message: format!(
                            "NODE_OWNED_BY_OTHER_ACTOR: 节点 `{clean_nid}` 正由 `{owner}` 处理中，拒绝 `{actor}` 越权标记受阻"
                        ),
                        hint: "仅当前认领者或人类项目负责人可标记该节点受阻。".into(),
                        retryable: false,
                        trace_id: None,
                    });
                }
                let att_no = st.current_attempt.max(1);
                st.status = "blocked".to_string();
                st.updated_at = Some(now_str.clone());
                st.attempts.push(ProjectFlowNodeAttempt {
                    attempt: att_no,
                    actor: actor.clone(),
                    status: "blocked".to_string(),
                    artifact_ref: clean_artifact.clone(),
                    proof_summary: clean_proof.clone(),
                    event_id: clean_eid.clone(),
                    note: clean_note.clone(),
                    updated_at: now_str.clone(),
                });
            }
            "accept" => {
                if !prereqs_ok {
                    return Err(CommandError {
                        code: ErrorCode::ValidationFailed,
                        message: format!(
                            "PREREQ_NOT_MET: 节点 `{clean_nid}` 前置节点未满足，不能验收通过"
                        ),
                        hint: "必须所有前置节点均已满足后方可验收。".into(),
                        retryable: false,
                        trace_id: None,
                    });
                }
                let mut upstream_arts = BTreeMap::new();
                for dep_id in &node_def.after {
                    if let Some(dep_st) = card.node_states.get(dep_id.trim())
                        && let Some(ref art) = dep_st.artifact_ref
                    {
                        upstream_arts.insert(dep_id.trim().to_string(), art.clone());
                    }
                }
                let st = card
                    .node_states
                    .get_mut(clean_nid)
                    .ok_or_else(|| invalid_params(&format!("缺少节点状态 `{clean_nid}`")))?;
                if st.status == "accepted" {
                    return Err(CommandError {
                        code: ErrorCode::ValidationFailed,
                        message: format!("NODE_ALREADY_ACCEPTED: 节点 `{clean_nid}` 已完成验收"),
                        hint: "如需重新验收，请先执行 reject/rework 退回重做。".into(),
                        retryable: false,
                        trace_id: None,
                    });
                }
                let is_human_direct_accept = node_def.owner.trim() == "human"
                    && matches!(st.status.as_str(), "ready" | "in_progress")
                    && clean_artifact.is_some();
                if !matches!(st.status.as_str(), "pending_accept" | "submitted")
                    && !is_human_direct_accept
                {
                    return Err(CommandError {
                        code: ErrorCode::ValidationFailed,
                        message: format!(
                            "NODE_NOT_SUBMITTED: 节点 `{clean_nid}` 当前状态为 `{}`，尚未提交有效产物，拒绝直接验收",
                            st.status
                        ),
                        hint: "请先提交新的节点产物（或由人类负责人提供明确产物），再执行验收。".into(),
                        retryable: false,
                        trace_id: None,
                    });
                }
                if let (Some(req_art), Some(cur_art)) = (&clean_artifact, &st.artifact_ref)
                    && req_art != cur_art
                {
                    return Err(version_conflict_err(&format!(
                        "ARTIFACT_MISMATCH: 验收产物 `{req_art}` 与当前待审产物 `{cur_art}` 不一致，请先重新核对新产物"
                    )));
                }
                let att_no = st.current_attempt.max(1);
                st.current_attempt = att_no;
                let final_art = clean_artifact.clone().or_else(|| st.artifact_ref.clone());
                st.status = "accepted".to_string();
                st.artifact_ref = final_art.clone();
                st.proof_summary = clean_proof.clone().or_else(|| st.proof_summary.clone());
                st.accepted_by = Some(actor.clone());
                st.accepted_artifact_ref = final_art.clone();
                st.upstream_artifacts = upstream_arts;
                st.updated_at = Some(now_str.clone());
                st.attempts.push(ProjectFlowNodeAttempt {
                    attempt: att_no,
                    actor: actor.clone(),
                    status: "accepted".to_string(),
                    artifact_ref: final_art,
                    proof_summary: clean_proof.clone(),
                    event_id: clean_eid.clone(),
                    note: clean_note.clone(),
                    updated_at: now_str.clone(),
                });
            }
            "reject" | "rework" => {
                let st = card
                    .node_states
                    .get_mut(clean_nid)
                    .ok_or_else(|| invalid_params(&format!("缺少节点状态 `{clean_nid}`")))?;
                let att_no = st.current_attempt.max(1);
                st.attempts.push(ProjectFlowNodeAttempt {
                    attempt: att_no,
                    actor: actor.clone(),
                    status: "rejected".to_string(),
                    artifact_ref: st.artifact_ref.clone(),
                    proof_summary: clean_proof.clone(),
                    event_id: clean_eid.clone(),
                    note: clean_note.clone(),
                    updated_at: now_str.clone(),
                });
                st.status = "ready".to_string();
                st.active_actor = None;
                st.artifact_ref = None;
                st.proof_summary = None;
                st.accepted_by = None;
                st.accepted_artifact_ref = None;
                st.updated_at = Some(now_str.clone());

                // Transitively invalidate all downstream dependent nodes (e.g., check/accept/pilot)
                // while leaving independent parallel sibling nodes (e.g., detail) intact!
                let downstream = collect_downstream_nodes(&flow, clean_nid);
                for dn in downstream {
                    if let Some(dst) = card.node_states.get_mut(&dn) {
                        dst.status = "not_ready".to_string();
                        dst.active_actor = None;
                        dst.artifact_ref = None;
                        dst.proof_summary = None;
                        dst.accepted_by = None;
                        dst.accepted_artifact_ref = None;
                        dst.updated_at = Some(now_str.clone());
                    }
                }
            }
            _ => unreachable!(),
        }

        recompute_readiness(&flow, &mut card.node_states, &now_str);
        if let Some(eid) = clean_eid {
            card.processed_event_ids.insert(eid, event_payload_sha);
        }
        card.revision = card.revision.saturating_add(1).max(1);
        card.updated_by = actor;
        card.updated_at = now_str;

        sandbox::atomic_write_json(&path, &card)
            .map_err(|e| internal_err(&format!("保存节点状态更新失败: {e}")))?;

        let mut warnings = Vec::new();
        if let Some(w) = self.record_project_write(
            root,
            &project.project_id,
            "board.flow.node_updated",
            &format!("{clean_cid}:{clean_nid}:{clean_action}"),
        ) {
            warnings.push(w);
        }

        Ok((
            serde_json::json!({
                "card": card,
                "node_id": clean_nid,
                "idempotent_replay": false,
            }),
            warnings,
        ))
    }
}
