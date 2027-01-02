//! Phase 2C `CommandBus` bridge for workspace-isolated Workflows, BYO Model Vault config,
//! local DAG orchestration (`AgentDecision` via `agent-adapters`, `ByoModelDecision`, `DataConnection`,
//! `n8n`, `node_red`, `Condition`), FADE RBAC/B04 checks, and remote `workflow-runner` deployment.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use chrono::Utc;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::watch;
use uuid::Uuid;
use wpmmcc_agent_adapters::{canonical_agent_id, probe_agent_execution_preflight};
use wpmmcc_env_providers::process_mgr::sanitize_child_env;
use wpmmcc_pm_engine::fs_atomic::{
    AtomicWriteOptions, SymlinkPolicy, atomic_write_json_with_options,
};
use wpmmcc_pm_engine::index::WorkflowRunRevisionMeta;
use russh::keys::{HashAlg, PrivateKeyWithHashAlg, PublicKeyOrCertificate, decode_secret_key};
use russh::{Disconnect, client};
use wpmmcc_protocol::{
    ByoModelConfigUpsertReq, ByoModelProviderConfig, CommandError, CommandRequest, ErrorCode,
    FadeAction, FadeAppType, FadeAssetEnvelope, FadeAssetType, FadeWorkspace, FadeWorkspaceType,
    PERSONAL_WORKSPACE_ID, RemoteServerRecord, WORKFLOW_DEFINITION_SCHEMA_VERSION,
    WorkflowDefinition, WorkflowNode, WorkflowNodeKind, WorkflowRunRecord,
    WorkflowRunnerDeployReq, WorkflowRunnerDeployResult,
};
use wpmmcc_remote_deploy::broker::{ResolvedTargetAuth, load_target_auth};
use wpmmcc_remote_deploy::config::{StoredRemoteTarget, load_targets_store};
use wpmmcc_remote_deploy::ssh::{SshClientSession, shell_single_quote};
use wpmmcc_workflow_engine::ssrf::build_ssrf_safe_http_client;
use wpmmcc_workflow_engine::{
    ByoModelRuntimeSpec, HttpIdempotencyContext, NodeExecutionContext, NodeExecutionLog,
    RuntimeDataConnectionSpec, UrlPolicy, WorkflowEngineError, WorkflowNodeExecutor,
    compatible_hosts_for_workflow, execute_builtin_node, execute_byo_model_prompt,
    execute_http_webhook_node, execute_workflow_with_resume, parse_and_validate_ai_json,
    redact_workflow_secrets, render_skill_instructions, validate_host_placement,
    validate_outbound_url, validate_workflow_dag, validate_workflow_urls,
};

use crate::fade_runtime::PersistedFadeRegistry;
use crate::{CallerContext, CommandBus};

const BYO_MODELS_SECRET_NS: &str = "__byo_models__";
pub(crate) const WORKFLOW_RUNNERS_SECRET_NS: &str = "__workflow_runners__";
const DEFAULT_RUNNER_IMAGE: &str = "wpmmcc/workflow-runner:0.1.0";

#[derive(Clone)]
struct ActiveLocalWorkflowRun {
    cancel_tx: watch::Sender<bool>,
    done_rx: watch::Receiver<bool>,
}

enum RemoteCancelOutcome {
    ConfirmedCancelled(WorkflowRunRecord),
    AlreadyTerminal(WorkflowRunRecord),
    Cancelling(WorkflowRunRecord),
    UnreachablePendingReconcile(String),
}

fn active_workflow_runs() -> &'static Mutex<HashMap<String, ActiveLocalWorkflowRun>> {
    static MAP: OnceLock<Mutex<HashMap<String, ActiveLocalWorkflowRun>>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct WorkflowRevisionSnapshot {
    pub revision_number: u64,
    pub revision_id: String,
    pub definition_sha256: String,
    pub created_at: String,
    pub definition: WorkflowDefinition,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct WorkflowRevisionsFile {
    pub workflow_id: String,
    pub workspace_id: String,
    pub latest_revision_number: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published_revision_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published_definition_sha256: Option<String>,
    #[serde(default)]
    pub revisions: Vec<WorkflowRevisionSnapshot>,
}

fn is_terminal_workflow_status(status: &str) -> bool {
    matches!(status, "succeeded" | "failed" | "cancelled")
}

fn canonicalize_json_value(val: &Value) -> Value {
    match val {
        Value::Object(map) => {
            let sorted: BTreeMap<String, Value> = map
                .iter()
                .map(|(k, v)| (k.clone(), canonicalize_json_value(v)))
                .collect();
            let mut out = serde_json::Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k, v);
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(canonicalize_json_value).collect()),
        other => other.clone(),
    }
}

fn compute_workflow_definition_sha256(wf: &WorkflowDefinition) -> Result<String, CommandError> {
    let canonical_payload = json!({
        "schema_version": wf.schema_version,
        "workflow_id": wf.workflow_id,
        "name": wf.name,
        "description": wf.description,
        "nodes": wf.nodes,
        "edges": wf.edges,
        "triggers": wf.triggers,
        "target_execution_host": wf.target_execution_host,
    });
    let canonical = canonicalize_json_value(&canonical_payload);
    let bytes = serde_json::to_vec(&canonical).map_err(|e| {
        wf_err(
            ErrorCode::InternalError,
            format!("序列化规范工作流定义摘要失败: {e}"),
            "",
        )
    })?;
    let digest = Sha256::digest(&bytes);
    let mut hex = String::with_capacity(64);
    for b in digest {
        hex.push_str(&format!("{b:02x}"));
    }
    Ok(hex)
}

fn enrich_run_json(rec: &WorkflowRunRecord, meta: &WorkflowRunRevisionMeta) -> Value {
    let mut val = serde_json::to_value(rec).unwrap_or_else(|_| json!({}));
    if let Some(obj) = val.as_object_mut() {
        if let Some(ref sha) = meta.definition_sha256 {
            obj.insert("definition_sha256".to_string(), json!(sha));
        }
        if let Some(ref rev) = meta.revision_id {
            obj.insert("revision_id".to_string(), json!(rev));
            obj.insert("published_revision_id".to_string(), json!(rev));
            obj.insert("executed_revision_id".to_string(), json!(rev));
        }
    }
    val
}

fn workflow_run_response_json(
    rec: &WorkflowRunRecord,
    meta: &WorkflowRunRevisionMeta,
    extra: Option<serde_json::Map<String, Value>>,
) -> Value {
    let run_val = enrich_run_json(rec, meta);
    let mut top = run_val.clone();
    if let Some(obj) = top.as_object_mut() {
        obj.insert("run".to_string(), run_val);
        if let Some(extra_map) = extra {
            for (k, v) in extra_map {
                obj.insert(k, v);
            }
        }
    }
    top
}

fn revisions_summary_json(rev_file: Option<&WorkflowRevisionsFile>) -> Value {
    let items: Vec<Value> = rev_file
        .map(|f| {
            f.revisions
                .iter()
                .map(|snap| {
                    json!({
                        "revision_number": snap.revision_number,
                        "revision_id": snap.revision_id,
                        "definition_sha256": snap.definition_sha256,
                        "created_at": snap.created_at,
                        "target_execution_host": snap.definition.target_execution_host,
                        "node_count": snap.definition.nodes.len(),
                        "edge_count": snap.definition.edges.len(),
                        "definition": snap.definition,
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    Value::Array(items)
}

fn strip_internal_trigger_flags(inputs: &Value) -> Value {
    match inputs {
        Value::Object(map) => {
            let mut clean = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                if k == "__async"
                    || k == "__revision_id"
                    || k == "__retry_run_id"
                    || k == "__save_definition"
                {
                    continue;
                }
                clean.insert(k.clone(), v.clone());
            }
            Value::Object(clean)
        }
        other => other.clone(),
    }
}

struct ActiveSshRunnerTunnel {
    local_endpoint: String,
    local_addr: std::net::SocketAddr,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for ActiveSshRunnerTunnel {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn active_runner_tunnels() -> &'static Mutex<HashMap<String, ActiveSshRunnerTunnel>> {
    static MAP: OnceLock<Mutex<HashMap<String, ActiveSshRunnerTunnel>>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct WorkflowRunnerEndpointEntry {
    pub target_host: String,
    pub container_id: String,
    pub endpoint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_target_host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_port: Option<u16>,
    pub auth_configured: bool,
    pub updated_at: String,
}

fn wf_err(code: ErrorCode, msg: impl Into<String>, hint: impl Into<String>) -> CommandError {
    CommandError {
        code,
        message: msg.into(),
        hint: hint.into(),
        retryable: false,
        trace_id: None,
    }
}

fn engine_err_to_cmd(err: WorkflowEngineError) -> CommandError {
    CommandError {
        code: err.error_code(),
        message: err.to_string(),
        hint: "请检查工作流拓扑、节点配置、主机兼容性或外呼 URL 后重试。".to_string(),
        retryable: err.is_retryable(),
        trace_id: None,
    }
}

fn validate_safe_id(raw: &str, label: &str) -> Result<String, CommandError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
        || trimmed.contains("..")
    {
        return Err(wf_err(
            ErrorCode::InvalidParams,
            format!("{label} 标识符 `{raw}` 非法（仅允许字母/数字/_/-/. 且禁止 ..）"),
            "请使用合法的安全标识符。",
        ));
    }
    Ok(trimmed.to_string())
}

fn atomic_opts_0600() -> AtomicWriteOptions {
    AtomicWriteOptions {
        mode: Some(0o600),
        inherit_existing_mode: false,
        symlink_policy: SymlinkPolicy::RejectSymlink,
        sync_all: true,
    }
}

fn generate_random_hex_token() -> Result<String, CommandError> {
    let mut bytes = [0u8; 24];
    let rng = SystemRandom::new();
    rng.fill(&mut bytes).map_err(|_| {
        wf_err(
            ErrorCode::InternalError,
            "系统安全随机数生成器不可用，无法生成 runner 鉴权令牌",
            "",
        )
    })?;
    let mut out = String::with_capacity(48);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    Ok(out)
}

struct ChildRunCancelOnDrop {
    tx: Option<watch::Sender<bool>>,
}

impl Drop for ChildRunCancelOnDrop {
    fn drop(&mut self) {
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(true);
        }
    }
}

fn workflow_error_code_from_label(raw: Option<&str>) -> ErrorCode {
    match raw.unwrap_or("") {
        "ValidationFailed" => ErrorCode::ValidationFailed,
        "TopologyCycleDetected" => ErrorCode::TopologyCycleDetected,
        "AuthScopeViolation" => ErrorCode::AuthScopeViolation,
        "EnvUnavailable" => ErrorCode::EnvUnavailable,
        "InvalidParams" => ErrorCode::InvalidParams,
        "GuardrailPathOutOfSandbox" => ErrorCode::GuardrailPathOutOfSandbox,
        _ => ErrorCode::InternalError,
    }
}

struct BusWorkflowNodeExecutor<'a> {
    bus: &'a CommandBus,
    caller: &'a CallerContext,
    ws_id: &'a str,
    call_stack: Arc<Mutex<Vec<String>>>,
}

#[async_trait]
impl<'a> WorkflowNodeExecutor for BusWorkflowNodeExecutor<'a> {
    async fn execute_node(
        &self,
        node: &WorkflowNode,
        interpolated_config: &Value,
        ctx: &NodeExecutionContext<'_>,
    ) -> Result<Value, WorkflowEngineError> {
        if let Some(res) = execute_builtin_node(node, interpolated_config, ctx).await? {
            return Ok(res);
        }

        let timeout_secs = u64::from(node.timeout_secs.unwrap_or(60).clamp(1, 600));
        match node.kind {
            WorkflowNodeKind::AgentDecision => {
                self.execute_agent_decision_node(node, interpolated_config, timeout_secs)
                    .await
            }
            WorkflowNodeKind::Agent => {
                self.execute_local_agent_node(node, interpolated_config, timeout_secs)
                    .await
            }
            WorkflowNodeKind::AppDataConnection => {
                self.execute_data_connection_node(node, interpolated_config, ctx)
                    .await
            }
            WorkflowNodeKind::AppContainer | WorkflowNodeKind::ContainerAction => {
                self.execute_container_node(node, interpolated_config).await
            }
            WorkflowNodeKind::AppShortcut => {
                self.execute_shortcut_node(node, interpolated_config, timeout_secs)
                    .await
            }
            WorkflowNodeKind::Skill => {
                self.execute_skill_node(node, interpolated_config, ctx, timeout_secs)
                    .await
            }
            WorkflowNodeKind::AppProjectOutput => {
                self.execute_project_output_node(node, interpolated_config, ctx, timeout_secs)
                    .await
            }
            WorkflowNodeKind::AppWorkflowApp => {
                self.execute_app_workflow_app_node(node, interpolated_config, ctx)
                    .await
            }
            _ => Err(WorkflowEngineError::NodeExecutionFailed {
                code: ErrorCode::InternalError,
                message: format!("unhandled workflow node kind {:?}", node.kind),
            }),
        }
    }
}

impl BusWorkflowNodeExecutor<'_> {
    async fn execute_app_workflow_app_node(
        &self,
        node: &WorkflowNode,
        cfg: &Value,
        ctx: &NodeExecutionContext<'_>,
    ) -> Result<Value, WorkflowEngineError> {
        let cfg_app_id = cfg
            .get("app_id")
            .or_else(|| cfg.get("workflow_app_id"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let cfg_workflow_id = cfg
            .get("workflow_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let cfg_workflow_version = cfg
            .get("workflow_version")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);

        let (resolved_app_id, bound_workflow_id, bound_version) = if let Some(ref app_id) =
            cfg_app_id
        {
            let part = self
                .bus
                .load_workspace_partition(self.ws_id)
                .map_err(|e| WorkflowEngineError::NodeExecutionFailed {
                    code: e.code,
                    message: format!("读取工作空间应用失败: {}", e.message),
                })?;
            let app = part
                .applications
                .iter()
                .find(|a| a.app_id == *app_id)
                .ok_or_else(|| {
                    WorkflowEngineError::ValidationFailed(format!(
                        "app_workflow_app node '{}' references missing workflow app '{}'",
                        node.node_id, app_id
                    ))
                })?;
            if app.app_type != FadeAppType::WorkflowApp {
                return Err(WorkflowEngineError::ValidationFailed(format!(
                    "app_workflow_app node '{}' app '{}' is {:?}, not WorkflowApp",
                    node.node_id, app_id, app.app_type
                )));
            }
            let spec = app.workflow_app_spec.as_ref().ok_or_else(|| {
                WorkflowEngineError::ValidationFailed(format!(
                    "WORKFLOW_APP_BINDING_MISSING: workflow app '{}' has no workflow_app_spec",
                    app_id
                ))
            })?;
            if let Some(ref cfg_wf_id) = cfg_workflow_id
                && *cfg_wf_id != spec.workflow_id
            {
                return Err(WorkflowEngineError::ValidationFailed(format!(
                    "WORKFLOW_APP_BINDING_MISMATCH: node '{}' maps app '{}' to workflow '{}' but the app is bound to '{}'",
                    node.node_id, app_id, cfg_wf_id, spec.workflow_id
                )));
            }
            let spec_version = spec
                .workflow_version
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);
            if let (Some(cfg_ver), Some(spec_ver)) =
                (cfg_workflow_version.as_deref(), spec_version.as_deref())
                && cfg_ver != spec_ver
            {
                return Err(WorkflowEngineError::ValidationFailed(format!(
                    "WORKFLOW_APP_BINDING_MISMATCH: node '{}' maps app '{}' to version '{}' but the app is bound to '{}'",
                    node.node_id, app_id, cfg_ver, spec_ver
                )));
            }
            let version = spec_version.or(cfg_workflow_version.clone());
            (
                Some(app_id.clone()),
                spec.workflow_id.clone(),
                version,
            )
        } else if let Some(wf_id) = cfg_workflow_id.clone() {
            (None, wf_id, cfg_workflow_version.clone())
        } else {
            return Err(WorkflowEngineError::ValidationFailed(format!(
                "app_workflow_app node '{}' missing config.app_id (or explicit config.workflow_id)",
                node.node_id
            )));
        };

        if bound_workflow_id.trim().is_empty() {
            return Err(WorkflowEngineError::ValidationFailed(format!(
                "app_workflow_app node '{}' resolved an empty workflow_id",
                node.node_id
            )));
        }

        let (child_wf, child_revision_id, child_definition_sha256) = self
            .bus
            .resolve_bound_workflow_snapshot(
                self.ws_id,
                &bound_workflow_id,
                bound_version.as_deref(),
            )
            .map_err(|e| WorkflowEngineError::ValidationFailed(e.message))?;
        validate_workflow_dag(&child_wf).map_err(|e| {
            WorkflowEngineError::ValidationFailed(format!(
                "bound workflow '{}' DAG invalid: {e}",
                child_wf.workflow_id
            ))
        })?;
        validate_workflow_urls(&child_wf).map_err(|e| {
            WorkflowEngineError::ValidationFailed(format!(
                "bound workflow '{}' URL policy invalid: {e}",
                child_wf.workflow_id
            ))
        })?;
        validate_host_placement(&child_wf).map_err(|e| {
            WorkflowEngineError::ValidationFailed(format!(
                "bound workflow '{}' host placement invalid: {e}",
                child_wf.workflow_id
            ))
        })?;
        let child_host = child_wf.target_execution_host.trim();
        if !child_host.is_empty() && child_host != "local" {
            return Err(WorkflowEngineError::ValidationFailed(format!(
                "bound workflow '{}' targets non-local host '{}'; nested AppWorkflowApp execution supports local workspaces",
                child_wf.workflow_id, child_host
            )));
        }

        let chain_snapshot = self
            .call_stack
            .lock()
            .map_err(|_| WorkflowEngineError::ValidationFailed("workflow app call stack lock poisoned".to_string()))?
            .clone();
        if chain_snapshot.iter().any(|id| id == &child_wf.workflow_id) {
            let chain = format!("{} -> {}", chain_snapshot.join(" -> "), child_wf.workflow_id);
            return Err(WorkflowEngineError::ValidationFailed(format!(
                "WORKFLOW_APP_RECURSION_DETECTED: workflow '{}' references itself/cycle [{chain}]",
                child_wf.workflow_id
            )));
        }
        let mut next_stack = chain_snapshot;
        next_stack.push(child_wf.workflow_id.clone());

        let child_inputs = cfg
            .get("inputs")
            .cloned()
            .unwrap_or_else(|| ctx.inputs.clone());
        let child_byo_specs = self
            .bus
            .collect_byo_specs_for_workflow(self.ws_id, &child_wf)
            .map_err(|e| WorkflowEngineError::NodeExecutionFailed {
                code: e.code,
                message: format!("解析子工作流 BYO 模型失败: {}", e.message),
            })?;

        let child_run_id = format!("wfrun_{}", Uuid::new_v4().simple());
        let started_at = Utc::now().to_rfc3339();
        let child_initial = WorkflowRunRecord {
            run_id: child_run_id.clone(),
            workflow_id: child_wf.workflow_id.clone(),
            workspace_id: self.ws_id.to_string(),
            trigger_kind: "app_workflow".to_string(),
            target_execution_host: child_wf.target_execution_host.clone(),
            status: "running".to_string(),
            node_logs: Vec::new(),
            final_output: None,
            error_code: None,
            error_message: None,
            started_at,
            finished_at: None,
        };
        self.bus
            .index
            .insert_workflow_run_with_revision(
                &child_initial,
                Some(&child_definition_sha256),
                Some(&child_revision_id),
            )
            .map_err(|e| WorkflowEngineError::NodeExecutionFailed {
                code: ErrorCode::InternalError,
                message: format!("记录子工作流运行失败: {e}"),
            })?;

        let (child_cancel_tx, child_cancel_rx) = watch::channel(false);
        let (child_done_tx, child_done_rx) = watch::channel(false);
        if let Ok(mut map) = active_workflow_runs().lock() {
            map.insert(
                child_run_id.clone(),
                ActiveLocalWorkflowRun {
                    cancel_tx: child_cancel_tx.clone(),
                    done_rx: child_done_rx,
                },
            );
        }

        let bus_bg = self.bus.clone();
        let caller_bg = self.caller.clone();
        let ws_bg = self.ws_id.to_string();
        let child_wf_bg = child_wf.clone();
        let child_run_id_bg = child_run_id.clone();
        let child_initial_bg = child_initial.clone();
        let child_initial_cleanup = child_initial.clone();
        let join = tokio::spawn(async move {
            let executor = BusWorkflowNodeExecutor {
                bus: &bus_bg,
                caller: &caller_bg,
                ws_id: &ws_bg,
                call_stack: Arc::new(Mutex::new(next_stack)),
            };
            let execute_cancel_rx = child_cancel_rx.clone();
            let res = execute_workflow_with_resume(
                &child_wf_bg,
                Some(child_run_id_bg.clone()),
                child_inputs,
                "app_workflow",
                &executor,
                &child_byo_specs,
                Some(execute_cancel_rx.clone()),
                None,
            )
            .await;
            let cancelled_flag = *execute_cancel_rx.borrow();
            let final_rec = match res {
                Ok(mut rec) => {
                    rec.workspace_id = ws_bg.clone();
                    rec
                }
                Err(err) => {
                    let now = Utc::now().to_rfc3339();
                    if cancelled_flag {
                        WorkflowRunRecord {
                            status: "cancelled".to_string(),
                            error_code: Some("InternalError".to_string()),
                            error_message: Some(err.to_string()),
                            finished_at: Some(now),
                            ..child_initial_bg
                        }
                    } else {
                        WorkflowRunRecord {
                            status: "failed".to_string(),
                            error_code: Some(format!("{:?}", err.error_code())),
                            error_message: Some(err.to_string()),
                            finished_at: Some(now),
                            ..child_initial_bg
                        }
                    }
                }
            };
            let _ = bus_bg
                .index
                .update_workflow_run_if_not_terminal(&final_rec);
            if let Ok(mut map) = active_workflow_runs().lock() {
                map.remove(&child_run_id_bg);
            }
            let _ = child_done_tx.send(true);
            final_rec
        });

        let mut cancel_guard = ChildRunCancelOnDrop {
            tx: Some(child_cancel_tx),
        };
        let join_res = join.await;
        cancel_guard.tx.take();
        let child_rec = match join_res {
            Ok(rec) => rec,
            Err(e) => {
                if let Ok(mut map) = active_workflow_runs().lock() {
                    map.remove(&child_run_id);
                }
                let failed = WorkflowRunRecord {
                    status: "failed".to_string(),
                    error_code: Some("InternalError".to_string()),
                    error_message: Some(format!("child workflow task failed: {e}")),
                    finished_at: Some(Utc::now().to_rfc3339()),
                    ..child_initial_cleanup
                };
                let _ = self
                    .bus
                    .index
                    .update_workflow_run_if_not_terminal(&failed);
                return Err(WorkflowEngineError::NodeExecutionFailed {
                    code: ErrorCode::InternalError,
                    message: format!(
                        "app_workflow_app node '{}' child task failed: {e}",
                        node.node_id
                    ),
                });
            }
        };

        match child_rec.status.as_str() {
            "succeeded" => Ok(json!({
                "app_id": resolved_app_id,
                "workflow_id": child_wf.workflow_id,
                "workflow_version": bound_version,
                "revision_id": child_revision_id,
                "definition_sha256": child_definition_sha256,
                "child_run_id": child_rec.run_id,
                "status": child_rec.status,
                "output": child_rec.final_output,
                "node_logs": child_rec.node_logs,
                "error_code": child_rec.error_code,
                "error_message": child_rec.error_message,
            })),
            "cancelled" => Err(WorkflowEngineError::Cancelled(format!(
                "child workflow '{}' run '{}' cancelled{}",
                child_wf.workflow_id,
                child_rec.run_id,
                child_rec
                    .error_message
                    .as_deref()
                    .map(|m| format!(": {m}"))
                    .unwrap_or_default()
            ))),
            _ => {
                let code = workflow_error_code_from_label(child_rec.error_code.as_deref());
                Err(WorkflowEngineError::NodeExecutionFailed {
                    code,
                    message: format!(
                        "child workflow '{}' run '{}' failed ({:?}): {}",
                        child_wf.workflow_id,
                        child_rec.run_id,
                        child_rec.error_code,
                        child_rec
                            .error_message
                            .unwrap_or_else(|| "child workflow failed without error message".to_string())
                    ),
                })
            }
        }
    }

    async fn execute_agent_decision_node(
        &self,
        node: &WorkflowNode,
        cfg: &Value,
        timeout_secs: u64,
    ) -> Result<Value, WorkflowEngineError> {
        let raw_agent_id = cfg
            .get("agent_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                WorkflowEngineError::ValidationFailed(format!(
                    "agent_decision node '{}' missing config.agent_id",
                    node.node_id
                ))
            })?;
        let prompt = cfg
            .get("prompt")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                WorkflowEngineError::ValidationFailed(format!(
                    "agent_decision node '{}' missing config.prompt",
                    node.node_id
                ))
            })?;
        let output_schema = cfg.get("output_schema").cloned().unwrap_or_else(|| json!({}));
        let route_keys: Option<Vec<String>> = cfg
            .get("route_keys")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(ToString::to_string)
                    .collect()
            });

        let stdout = self
            .run_headless_agent_cli(
                raw_agent_id,
                prompt,
                cfg.get("working_dir").and_then(Value::as_str),
                true,
                timeout_secs,
            )
            .await?;
        parse_and_validate_ai_json(&stdout, &output_schema, route_keys.as_deref())
    }

    async fn execute_local_agent_node(
        &self,
        node: &WorkflowNode,
        cfg: &Value,
        timeout_secs: u64,
    ) -> Result<Value, WorkflowEngineError> {
        let raw_agent_id = cfg
            .get("agent_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                WorkflowEngineError::ValidationFailed(format!(
                    "agent node '{}' missing config.agent_id",
                    node.node_id
                ))
            })?;
        let prompt = cfg
            .get("prompt")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                WorkflowEngineError::ValidationFailed(format!(
                    "agent node '{}' missing config.prompt",
                    node.node_id
                ))
            })?;

        let stdout = self
            .run_headless_agent_cli(
                raw_agent_id,
                prompt,
                cfg.get("working_dir").and_then(Value::as_str),
                false,
                timeout_secs,
            )
            .await?;
        if cfg.get("output_format").and_then(Value::as_str) == Some("json") {
            let parsed: Value = serde_json::from_str(stdout.trim()).map_err(|e| {
                WorkflowEngineError::ValidationFailed(format!(
                    "agent node '{}' output_format=json failed parse: {e}",
                    node.node_id
                ))
            })?;
            return Ok(parsed);
        }
        Ok(json!({ "agent_id": raw_agent_id, "output": stdout }))
    }

    async fn run_headless_agent_cli(
        &self,
        raw_agent_id: &str,
        prompt: &str,
        working_dir: Option<&str>,
        json_decision_mode: bool,
        timeout_secs: u64,
    ) -> Result<String, WorkflowEngineError> {
        let canonical = canonical_agent_id(raw_agent_id);
        let home_dir = if cfg!(test) {
            self.bus.profile.data_dir.clone()
        } else {
            dirs::home_dir().unwrap_or_else(|| self.bus.profile.data_dir.clone())
        };
        let adapters_override = self.bus.profile.resolve_registry_asset("agent-adapters.json");
        let override_opt = adapters_override.is_file().then_some(adapters_override.as_path());
        let preflight = probe_agent_execution_preflight(canonical, &home_dir, override_opt);
        if !preflight.task_execution_supported {
            let reason = preflight
                .blocked_reason
                .unwrap_or_else(|| format!("agent '{raw_agent_id}' does not support headless execution"));
            return Err(WorkflowEngineError::NodeExecutionFailed {
                code: ErrorCode::EnvUnavailable,
                message: reason,
            });
        }
        let bin_path = preflight
            .cli_path
            .as_deref()
            .map(PathBuf::from)
            .ok_or_else(|| WorkflowEngineError::NodeExecutionFailed {
                code: ErrorCode::EnvUnavailable,
                message: format!("agent '{raw_agent_id}' executable not resolved"),
            })?;

        let mut cmd = build_tokio_agent_command(&bin_path);
        sanitize_child_env(&mut cmd, &BTreeMap::new());
        cmd.env("HOME", &home_dir)
            .env("NO_COLOR", "1")
            .kill_on_drop(true)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        if let Some(dir) = working_dir.map(str::trim).filter(|s| !s.is_empty()) {
            let path = Path::new(dir);
            if path.is_dir() {
                cmd.current_dir(path);
            }
        }

        let effective_prompt = if json_decision_mode {
            format!("{prompt}\nRespond ONLY with valid JSON.")
        } else {
            prompt.to_string()
        };

        match canonical {
            "claude-code" | "claude" => {
                cmd.arg("-p").arg(&effective_prompt).arg("--output-format").arg("text");
            }
            "codex" => {
                cmd.arg("exec").arg(&effective_prompt);
            }
            "gemini-cli" | "gemini" => {
                cmd.arg("-p").arg(&effective_prompt);
            }
            "antigravity" => {
                cmd.arg("--no-server")
                    .arg("--disable-slash-commands")
                    .arg("--mode")
                    .arg("plan")
                    .arg("-p")
                    .arg(&effective_prompt)
                    .arg("--output-format")
                    .arg("text");
            }
            _ => {
                cmd.arg("-p").arg(&effective_prompt);
            }
        }

        let output = tokio::time::timeout(Duration::from_secs(timeout_secs), cmd.output())
            .await
            .map_err(|_| WorkflowEngineError::NodeExecutionFailed {
                code: ErrorCode::InternalError,
                message: format!("agent '{raw_agent_id}' timed out after {timeout_secs}s"),
            })?
            .map_err(|e| WorkflowEngineError::NodeExecutionFailed {
                code: ErrorCode::EnvUnavailable,
                message: format!("failed to launch agent '{raw_agent_id}': {e}"),
            })?;

        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        if !output.status.success() {
            return Err(WorkflowEngineError::NodeExecutionFailed {
                code: ErrorCode::InternalError,
                message: format!(
                    "agent '{raw_agent_id}' exited with {}: {}",
                    output.status.code().unwrap_or(-1),
                    if stderr.trim().is_empty() { stdout.trim() } else { stderr.trim() }
                ),
            });
        }
        Ok(stdout)
    }

    async fn execute_data_connection_node(
        &self,
        node: &WorkflowNode,
        cfg: &Value,
        ctx: &NodeExecutionContext<'_>,
    ) -> Result<Value, WorkflowEngineError> {
        let app_id = cfg
            .get("connection_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                WorkflowEngineError::ValidationFailed(format!(
                    "app_data_connection node '{}' missing config.connection_id",
                    node.node_id
                ))
            })?
            .to_string();
        let tool_name = cfg
            .get("tool_name")
            .or_else(|| cfg.get("operation"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("list")
            .to_string();
        let arguments = cfg
            .get("params")
            .cloned()
            .unwrap_or_else(|| json!({}));

        // Enforce explicit workflow DataConnection grants if configured in data-connection-grants.json
        if let Ok(ws_dir) = self.bus.v2_store_dir_for_ws(self.ws_id) {
            let grants_path = ws_dir.join("data-connection-grants.json");
            if grants_path.is_file()
                && let Ok(raw) = fs::read_to_string(&grants_path)
                && let Ok(grants) = serde_json::from_str::<Vec<wpmmcc_protocol::DataConnectionGrantRecord>>(&raw)
            {
                let wf_grants: Vec<_> = grants
                    .into_iter()
                    .filter(|g| g.app_id == app_id && g.subject_type.eq_ignore_ascii_case("workflow"))
                    .collect();
                if !wf_grants.is_empty() {
                    let allowed = wf_grants.iter().any(|g| {
                        (g.subject_id == ctx.workflow.workflow_id || g.subject_id == "*")
                            && (g.allowed_tools.is_empty()
                                || g.allowed_tools.iter().any(|t| t == &tool_name || t == "*"))
                    });
                    if !allowed {
                        return Err(WorkflowEngineError::NodeExecutionFailed {
                            code: ErrorCode::AuthScopeViolation,
                            message: format!(
                                "workflow '{}' lacks DataConnection grant for app '{app_id}' tool '{tool_name}'",
                                ctx.workflow.workflow_id
                            ),
                        });
                    }
                }
            }
        }

        let res = if matches!(tool_name.trim(), "__test__" | "test_connection") {
            let req = CommandRequest::DataConnectionInvoke {
                workspace_id: Some(self.ws_id.to_string()),
                app_id,
                tool_name,
                arguments,
            };
            self.bus
                .handle_data_connection_command(self.caller, &req)
                .await
        } else {
            self.bus
                .handle_data_connection_invoke_with_idempotency(
                    self.caller,
                    Some(self.ws_id),
                    &app_id,
                    &tool_name,
                    &arguments,
                    None,
                    None,
                    Some(HttpIdempotencyContext {
                        run_id: ctx.run_id,
                        node_id: &node.node_id,
                    }),
                )
                .await
        };
        res.map_err(|e| {
            if !e.retryable
                && matches!(e.code, ErrorCode::EnvUnavailable | ErrorCode::InternalError)
            {
                WorkflowEngineError::ValidationFailed(e.message)
            } else {
                WorkflowEngineError::NodeExecutionFailed {
                    code: e.code,
                    message: e.message,
                }
            }
        })
    }

    async fn execute_container_node(
        &self,
        node: &WorkflowNode,
        cfg: &Value,
    ) -> Result<Value, WorkflowEngineError> {
        let container_id = cfg
            .get("container_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                WorkflowEngineError::ValidationFailed(format!(
                    "container node '{}' missing config.container_id",
                    node.node_id
                ))
            })?
            .to_string();
        let action = cfg
            .get("action")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("status")
            .to_string();

        if !matches!(
            action.as_str(),
            "start" | "stop" | "restart" | "status" | "inspect"
        ) {
            return Err(WorkflowEngineError::ValidationFailed(format!(
                "container node '{}' unsupported action '{action}'",
                node.node_id
            )));
        }

        if action == "status" || action == "inspect" {
            let list_req = CommandRequest::ContainerList {
                server_id: None,
                project_id: None,
                query: None,
                status: None,
                app_id: None,
            };
            let listed = self
                .bus
                .handle_v2_hub_command(self.caller, None, &list_req)
                .await
                .map_err(|e| WorkflowEngineError::NodeExecutionFailed {
                    code: e.code,
                    message: e.message,
                })?;
            return Ok(json!({ "container_id": container_id, "action": action, "data": listed }));
        }

        let req = CommandRequest::ContainerAction {
            container_id: container_id.clone(),
            action: action.clone(),
            project_id: None,
            env_stage: None,
            tunnel_domain: None,
        };
        self.bus
            .handle_v2_hub_command(self.caller, None, &req)
            .await
            .map_err(|e| WorkflowEngineError::NodeExecutionFailed {
                code: e.code,
                message: e.message,
            })
    }

    async fn execute_shortcut_node(
        &self,
        node: &WorkflowNode,
        cfg: &Value,
        timeout_secs: u64,
    ) -> Result<Value, WorkflowEngineError> {
        let shortcut_id = cfg
            .get("shortcut_id")
            .or_else(|| cfg.get("app_id"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                WorkflowEngineError::ValidationFailed(format!(
                    "app_shortcut node '{}' missing config.shortcut_id",
                    node.node_id
                ))
            })?;
        let part = self
            .bus
            .load_workspace_partition(self.ws_id)
            .map_err(|e| WorkflowEngineError::NodeExecutionFailed {
                code: e.code,
                message: e.message,
            })?;
        let app = part
            .applications
            .iter()
            .find(|a| a.app_id == shortcut_id || a.name == shortcut_id)
            .ok_or_else(|| WorkflowEngineError::NodeExecutionFailed {
                code: ErrorCode::ValidationFailed,
                message: format!("shortcut app '{shortcut_id}' not found in workspace"),
            })?;

        let extra_args: Vec<String> = cfg
            .get("args")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(ToString::to_string))
                    .collect()
            })
            .unwrap_or_default();

        if let Some(ref spec) = app.shortcut_spec {
            let tk = spec.target_kind.trim().to_ascii_lowercase();
            let target_trimmed = spec.target.trim();
            if tk == "external_url"
                || tk == "http_url"
                || target_trimmed.starts_with("http://")
                || target_trimmed.starts_with("https://")
            {
                let invoke_http = cfg
                    .get("invoke_http")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                if invoke_http {
                    let method = cfg.get("method").and_then(Value::as_str).or(Some("GET"));
                    let headers = cfg.get("headers").and_then(Value::as_object);
                    let payload = cfg.get("payload").or_else(|| cfg.get("inputs"));
                    let http_res = execute_http_webhook_node(
                        target_trimmed,
                        method,
                        headers,
                        payload,
                        None,
                        timeout_secs,
                    )
                    .await?;
                    return Ok(json!({
                        "shortcut_id": shortcut_id,
                        "app_id": app.app_id,
                        "resolved": true,
                        "target_kind": spec.target_kind,
                        "target": target_trimmed,
                        "invoked": "http",
                        "status": http_res["status"],
                        "output": http_res["body"],
                        "args": cfg.get("args").cloned().unwrap_or_else(|| json!([])),
                    }));
                } else {
                    validate_outbound_url(target_trimmed, UrlPolicy::ExplicitLocalOrLanAllowed)?;
                    return Ok(json!({
                        "shortcut_id": shortcut_id,
                        "app_id": app.app_id,
                        "resolved": true,
                        "target_kind": spec.target_kind,
                        "target": target_trimmed,
                        "invoked": "skipped",
                        "args": cfg.get("args").cloned().unwrap_or_else(|| json!([])),
                    }));
                }
            }

            if matches!(tk.as_str(), "local_binary" | "system_app")
                && cfg.get("execute").and_then(Value::as_bool) == Some(true)
            {
                let mut cmd = build_tokio_agent_command(Path::new(target_trimmed));
                sanitize_child_env(&mut cmd, &BTreeMap::new());
                cmd.kill_on_drop(true)
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped());
                for a in &spec.args {
                    cmd.arg(a);
                }
                for a in &extra_args {
                    cmd.arg(a);
                }
                if let Some(wdir) = cfg
                    .get("working_dir")
                    .and_then(Value::as_str)
                    .or(spec.working_dir.as_deref())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let p = Path::new(wdir);
                    if p.is_dir() {
                        cmd.current_dir(p);
                    }
                }
                let out = tokio::time::timeout(Duration::from_secs(timeout_secs), cmd.output())
                    .await
                    .map_err(|_| WorkflowEngineError::NodeExecutionFailed {
                        code: ErrorCode::InternalError,
                        message: format!(
                            "shortcut '{}' execution timed out after {timeout_secs}s",
                            app.name
                        ),
                    })?
                    .map_err(|e| WorkflowEngineError::NodeExecutionFailed {
                        code: ErrorCode::EnvUnavailable,
                        message: format!("failed to spawn shortcut '{}': {e}", app.name),
                    })?;
                let stdout = redact_workflow_secrets(
                    &String::from_utf8_lossy(&out.stdout),
                    &[],
                );
                let stderr = redact_workflow_secrets(
                    &String::from_utf8_lossy(&out.stderr),
                    &[],
                );
                let code = out.status.code().unwrap_or(-1);
                if !out.status.success()
                    && cfg.get("allow_nonzero_exit").and_then(Value::as_bool) != Some(true)
                {
                    return Err(WorkflowEngineError::NodeExecutionFailed {
                        code: ErrorCode::InternalError,
                        message: format!(
                            "shortcut '{}' exited with {code}: {}",
                            app.name,
                            if stderr.trim().is_empty() {
                                stdout.trim()
                            } else {
                                stderr.trim()
                            }
                        ),
                    });
                }
                return Ok(json!({
                    "shortcut_id": shortcut_id,
                    "app_id": app.app_id,
                    "resolved": true,
                    "executed": true,
                    "target_kind": spec.target_kind,
                    "exit_code": code,
                    "stdout": stdout,
                    "stderr": stderr,
                    "args": cfg.get("args").cloned().unwrap_or_else(|| json!([])),
                }));
            }
        }

        Ok(json!({
            "shortcut_id": shortcut_id,
            "app_id": app.app_id,
            "resolved": true,
            "executed": false,
            "args": cfg.get("args").cloned().unwrap_or_else(|| json!([])),
        }))
    }

    async fn execute_skill_node(
        &self,
        node: &WorkflowNode,
        cfg: &Value,
        ctx: &NodeExecutionContext<'_>,
        timeout_secs: u64,
    ) -> Result<Value, WorkflowEngineError> {
        let skill_id = cfg
            .get("skill_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                WorkflowEngineError::ValidationFailed(format!(
                    "skill node '{}' missing config.skill_id",
                    node.node_id
                ))
            })?;
        let inputs_val = cfg
            .get("inputs")
            .cloned()
            .unwrap_or_else(|| ctx.inputs.clone());

        let inline_md = node
            .config
            .get("skill_markdown")
            .or_else(|| node.config.get("skill_instructions"))
            .or_else(|| cfg.get("skill_markdown"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|md| (skill_id.to_string(), md.to_string()));
        let resolved_skill = inline_md
            .or_else(|| self.bus.lookup_installed_skill_markdown(self.ws_id, skill_id));
        let skill_loaded = resolved_skill.is_some();
        let (skill_name, raw_md) = resolved_skill
            .unwrap_or_else(|| (skill_id.to_string(), format!("Skill: {skill_id}")));
        let rendered = render_skill_instructions(&raw_md, &inputs_val);

        let byo_id_opt = cfg
            .get("byo_model_id")
            .or_else(|| cfg.get("byo_model_config_id"))
            .or_else(|| cfg.get("model_id"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let output = if let Some(mid) = byo_id_opt {
            let spec = ctx
                .byo_models
                .iter()
                .find(|m| m.config_id == mid || m.model == mid)
                .ok_or_else(|| {
                    WorkflowEngineError::ValidationFailed(format!(
                        "skill node '{}' references BYO model '{}' which is not configured",
                        node.node_id, mid
                    ))
                })?;
            let user_prompt = cfg
                .get("prompt")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| {
                    serde_json::to_string(&inputs_val).unwrap_or_else(|_| "{}".to_string())
                });
            let txt = execute_byo_model_prompt(
                spec,
                &rendered,
                &user_prompt,
                cfg.get("temperature").and_then(Value::as_f64),
                cfg.get("max_tokens")
                    .and_then(Value::as_u64)
                    .and_then(|v| u32::try_from(v).ok()),
                timeout_secs,
            )
            .await?;
            Value::String(txt)
        } else if let Some(agent_id) = cfg
            .get("agent_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let canonical = canonical_agent_id(agent_id);
            let home_dir = if cfg!(test) {
                self.bus.profile.data_dir.clone()
            } else {
                dirs::home_dir().unwrap_or_else(|| self.bus.profile.data_dir.clone())
            };
            let adapters_override = self.bus.profile.resolve_registry_asset("agent-adapters.json");
            let override_opt = adapters_override.is_file().then_some(adapters_override.as_path());
            let preflight = probe_agent_execution_preflight(canonical, &home_dir, override_opt);
            if cfg.get("invoke_agent").and_then(Value::as_bool) != Some(false)
                && preflight.task_execution_supported
                && preflight.cli_path.is_some()
            {
                let out = self
                    .run_headless_agent_cli(
                        agent_id,
                        &rendered,
                        cfg.get("working_dir").and_then(Value::as_str),
                        false,
                        timeout_secs,
                    )
                    .await?;
                Value::String(out)
            } else {
                json!({
                    "mode": "prepared_agent_prompt",
                    "agent_id": agent_id,
                    "prompt": rendered,
                })
            }
        } else {
            json!({
                "rendered": rendered,
                "inputs": inputs_val,
            })
        };

        Ok(json!({
            "skill_id": skill_id,
            "applied": true,
            "skill_loaded": skill_loaded,
            "skill_name": skill_name,
            "rendered_instructions": rendered,
            "inputs": cfg.get("inputs").cloned().unwrap_or_else(|| json!({})),
            "output": output,
        }))
    }

    async fn execute_project_output_node(
        &self,
        _node: &WorkflowNode,
        cfg: &Value,
        ctx: &NodeExecutionContext<'_>,
        timeout_secs: u64,
    ) -> Result<Value, WorkflowEngineError> {
        let app_id_opt = cfg
            .get("app_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let project_id_opt = cfg
            .get("project_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let output_path_raw = cfg
            .get("output_path")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        let inputs_val = cfg
            .get("inputs")
            .or_else(|| cfg.get("payload"))
            .cloned()
            .unwrap_or_else(|| ctx.inputs.clone());

        let part = self
            .bus
            .load_workspace_partition(self.ws_id)
            .ok();

        let matched_app = part.as_ref().and_then(|p| {
            p.applications.iter().find(|a| {
                (app_id_opt.is_some() && Some(a.app_id.as_str()) == app_id_opt)
                    || (project_id_opt.is_some()
                        && a.source_project_id.as_deref() == project_id_opt)
            })
        });

        let running_dep = matched_app.and_then(|app| {
            part.as_ref().and_then(|p| {
                p.deployments.iter().find(|d| {
                    d.app_id == app.app_id
                        && d.host_port > 0
                        && d.runtime_state == "runtime_running"
                })
            })
        });

        // 1) Running HTTP deployment invocation (SSRF-safe call to `http://127.0.0.1:{host_port}/{path}`)
        let explicit_url = cfg
            .get("endpoint_url")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let port_for_http = cfg
            .get("host_port")
            .and_then(Value::as_u64)
            .and_then(|p| u16::try_from(p).ok())
            .filter(|&p| p > 0)
            .or_else(|| running_dep.map(|d| d.host_port));

        let wants_http = explicit_url.is_some()
            || cfg.get("endpoint_path").is_some()
            || cfg.get("invoke_http").and_then(Value::as_bool) == Some(true)
            || port_for_http.is_some_and(|port| {
                std::net::TcpStream::connect_timeout(
                    &std::net::SocketAddr::from(([127, 0, 0, 1], port)),
                    Duration::from_millis(200),
                )
                .is_ok()
            });

        if wants_http
            && let Some(target_url) = explicit_url.or_else(|| {
                let port = port_for_http?;
                let ep_path = cfg
                    .get("endpoint_path")
                    .and_then(Value::as_str)
                    .unwrap_or("/");
                let clean = ep_path.trim().trim_start_matches('/');
                Some(if clean.is_empty() {
                    format!("http://127.0.0.1:{port}/")
                } else {
                    format!("http://127.0.0.1:{port}/{clean}")
                })
            })
        {
            let default_method = if inputs_val.is_null() || inputs_val == json!({}) {
                "GET"
            } else {
                "POST"
            };
            let method = cfg
                .get("method")
                .and_then(Value::as_str)
                .or(Some(default_method));
            let headers = cfg.get("headers").and_then(Value::as_object);
            let http_res = execute_http_webhook_node(
                &target_url,
                method,
                headers,
                Some(&inputs_val),
                None,
                timeout_secs,
            )
            .await?;
            return Ok(json!({
                "app_id": matched_app.map(|a| json!(a.app_id)).unwrap_or_else(|| cfg.get("app_id").cloned().unwrap_or(Value::Null)),
                "project_id": matched_app.and_then(|a| a.source_project_id.clone()).map(|s| json!(s)).unwrap_or_else(|| cfg.get("project_id").cloned().unwrap_or(Value::Null)),
                "output_path": output_path_raw,
                "endpoint_url": target_url,
                "invoked": "http",
                "status": http_res["status"],
                "format": cfg.get("format").cloned().unwrap_or_else(|| json!("json")),
                "content": http_res["body"],
            }));
        }

        // 2) Disk output file or packaged `.tar.gz` release archive inspection
        let proj_root_opt: Option<PathBuf> = matched_app
            .and_then(|a| a.source_project_root_path.as_deref())
            .map(PathBuf::from)
            .or_else(|| {
                let pid = project_id_opt
                    .or_else(|| matched_app.and_then(|a| a.source_project_id.as_deref()))?;
                part.as_ref()?
                    .projects
                    .iter()
                    .find(|p| p.envelope.asset_id == pid)
                    .map(|p| PathBuf::from(&p.project_dir))
            });

        if !output_path_raw.is_empty() && !output_path_raw.contains("..") {
            let direct = PathBuf::from(output_path_raw);
            let candidate = if direct.is_file() {
                Some(direct)
            } else {
                proj_root_opt
                    .as_ref()
                    .map(|r| r.join(output_path_raw))
                    .filter(|p| p.is_file())
            };
            if let Some(file_path) = candidate
                && let Ok(meta) = fs::symlink_metadata(&file_path)
                && meta.is_file()
            {
                let bytes = fs::read(&file_path).unwrap_or_default();
                let mut hasher = Sha256::new();
                hasher.update(&bytes);
                let sha = format!("{:x}", hasher.finalize());
                let content_val = if bytes.len() <= 256 * 1024
                    && let Ok(txt) = String::from_utf8(bytes.clone())
                {
                    serde_json::from_str::<Value>(&txt).unwrap_or(Value::String(txt))
                } else {
                    cfg.get("content").cloned().unwrap_or(Value::Null)
                };
                return Ok(json!({
                    "app_id": matched_app.map(|a| json!(a.app_id)).unwrap_or_else(|| cfg.get("app_id").cloned().unwrap_or(Value::Null)),
                    "project_id": matched_app.and_then(|a| a.source_project_id.clone()).map(|s| json!(s)).unwrap_or_else(|| cfg.get("project_id").cloned().unwrap_or(Value::Null)),
                    "output_path": file_path.to_string_lossy(),
                    "format": cfg.get("format").cloned().unwrap_or_else(|| json!("json")),
                    "content": content_val,
                    "metadata": {
                        "source": "disk_file",
                        "size_bytes": meta.len(),
                        "sha256": sha,
                    }
                }));
            }
        }

        if let Some(app) = matched_app
            && let Some(archive_str) = app.source_archive_path.as_deref()
        {
            let archive_path = Path::new(archive_str);
            if archive_path.is_file()
                && let Ok(archive_bytes) = fs::read(archive_path)
            {
                let mut hasher = Sha256::new();
                hasher.update(&archive_bytes);
                let archive_sha = format!("{:x}", hasher.finalize());
                let gz = flate2::read::GzDecoder::new(archive_bytes.as_slice());
                let mut tar_a = tar::Archive::new(gz);
                let mut files = Vec::new();
                let mut extracted_content: Option<Value> = None;
                let wanted = output_path_raw.trim_start_matches("./");
                if let Ok(entries) = tar_a.entries() {
                    for entry in entries.flatten() {
                        let mut entry = entry;
                        if let Ok(p) = entry.path() {
                            let rel = p.to_string_lossy().to_string();
                            files.push(rel.clone());
                            if !wanted.is_empty() && rel == wanted {
                                use std::io::Read as _;
                                let mut buf = Vec::new();
                                if entry.read_to_end(&mut buf).is_ok()
                                    && buf.len() <= 256 * 1024
                                    && let Ok(txt) = String::from_utf8(buf)
                                {
                                    extracted_content = Some(
                                        serde_json::from_str::<Value>(&txt)
                                            .unwrap_or(Value::String(txt)),
                                    );
                                }
                            }
                        }
                    }
                }
                let active_rel = app.active_release_id.as_deref().and_then(|rid| {
                    part.as_ref().and_then(|p| {
                        p.releases
                            .iter()
                            .find(|r| r.release_id == rid)
                            .map(|r| r.version.clone())
                    })
                });
                return Ok(json!({
                    "app_id": app.app_id,
                    "project_id": app.source_project_id,
                    "output_path": output_path_raw,
                    "format": cfg.get("format").cloned().unwrap_or_else(|| json!("json")),
                    "content": extracted_content.unwrap_or_else(|| json!({ "files": files })),
                    "metadata": {
                        "source": "release_archive",
                        "archive_path": archive_str,
                        "archive_size_bytes": archive_bytes.len(),
                        "archive_sha256": archive_sha,
                        "active_version": active_rel,
                        "files_count": files.len(),
                    }
                }));
            }
        }

        Ok(json!({
            "app_id": cfg.get("app_id").cloned().unwrap_or(Value::Null),
            "project_id": cfg.get("project_id").cloned().unwrap_or(Value::Null),
            "output_path": output_path_raw,
            "format": cfg.get("format").cloned().unwrap_or_else(|| json!("json")),
            "content": cfg.get("content").cloned().unwrap_or(Value::Null),
        }))
    }
}

fn build_tokio_agent_command(bin_path: &Path) -> tokio::process::Command {
    #[cfg(windows)]
    {
        let ext = bin_path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase());
        if matches!(ext.as_deref(), Some("cmd") | Some("bat")) {
            let mut c = tokio::process::Command::new("cmd.exe");
            c.arg("/C").arg(bin_path);
            return c;
        }
    }
    tokio::process::Command::new(bin_path)
}

struct ExtractedCronSpec {
    schedule_id: String,
    cron_expr: String,
    timezone: String,
    misfire_policy: wpmmcc_workflow_engine::scheduler::MisfirePolicy,
    concurrency_policy: wpmmcc_workflow_engine::scheduler::ConcurrencyPolicy,
    enabled: bool,
}

fn sanitize_sched_id_part(raw: &str) -> String {
    let clean: String = raw
        .trim()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '-' { c } else { '_' })
        .collect();
    if clean.is_empty() {
        "cron".to_string()
    } else {
        clean
    }
}

fn parse_misfire_policy(cfg: &Value) -> wpmmcc_workflow_engine::scheduler::MisfirePolicy {
    match cfg
        .get("misfire_policy")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .as_deref()
    {
        Some("skip") => wpmmcc_workflow_engine::scheduler::MisfirePolicy::Skip,
        _ => wpmmcc_workflow_engine::scheduler::MisfirePolicy::CatchupOnce,
    }
}

fn parse_concurrency_policy(cfg: &Value) -> wpmmcc_workflow_engine::scheduler::ConcurrencyPolicy {
    match cfg
        .get("concurrency_policy")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .as_deref()
    {
        Some("skip") => wpmmcc_workflow_engine::scheduler::ConcurrencyPolicy::Skip,
        Some("reject") => wpmmcc_workflow_engine::scheduler::ConcurrencyPolicy::Reject,
        _ => wpmmcc_workflow_engine::scheduler::ConcurrencyPolicy::Queue,
    }
}

fn extract_and_validate_cron_schedules(
    wf: &WorkflowDefinition,
) -> Result<Vec<ExtractedCronSpec>, CommandError> {
    use wpmmcc_workflow_engine::scheduler::{CronSchedule, ScheduleTimezone};

    let mut specs = Vec::new();
    let trigger_crons: Vec<&wpmmcc_protocol::WorkflowTriggerSpec> = wf
        .triggers
        .iter()
        .filter(|t| t.kind == WorkflowNodeKind::TriggerCron)
        .collect();

    if !trigger_crons.is_empty() {
        for t in trigger_crons {
            let expr = t
                .cron_expr
                .as_deref()
                .or_else(|| t.config.get("cron_expr").and_then(Value::as_str))
                .or_else(|| t.config.get("cron").and_then(Value::as_str))
                .unwrap_or("")
                .trim()
                .to_string();
            let tz = t
                .config
                .get("timezone")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("UTC")
                .to_string();
            if t.enabled {
                CronSchedule::parse(&expr).map_err(|e| {
                    wf_err(
                        ErrorCode::ValidationFailed,
                        format!("Cron 表达式无效 (`{expr}`): {e}"),
                        "请填写标准的 5 段 Cron 表达式（例如 `*/5 * * * *`）。",
                    )
                })?;
                ScheduleTimezone::parse(&tz).map_err(|e| {
                    wf_err(
                        ErrorCode::ValidationFailed,
                        format!("调度时区无效 (`{tz}`): {e}"),
                        "请使用 `UTC`、`Local` 或有效的 `IANA`/偏移时区。",
                    )
                })?;
            }
            specs.push(ExtractedCronSpec {
                schedule_id: format!(
                    "sched_{}_{}_{}",
                    sanitize_sched_id_part(&wf.workspace_id),
                    sanitize_sched_id_part(&wf.workflow_id),
                    sanitize_sched_id_part(&t.trigger_id),
                ),
                cron_expr: expr,
                timezone: tz,
                misfire_policy: parse_misfire_policy(&t.config),
                concurrency_policy: parse_concurrency_policy(&t.config),
                enabled: t.enabled,
            });
        }
    } else {
        for n in wf
            .nodes
            .iter()
            .filter(|n| n.kind == WorkflowNodeKind::TriggerCron)
        {
            let enabled = n
                .config
                .get("enabled")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let expr = n
                .config
                .get("cron_expr")
                .or_else(|| n.config.get("cron"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            let tz = n
                .config
                .get("timezone")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("UTC")
                .to_string();
            if enabled {
                CronSchedule::parse(&expr).map_err(|e| {
                    wf_err(
                        ErrorCode::ValidationFailed,
                        format!("Cron 表达式无效 (`{expr}`): {e}"),
                        "请填写标准的 5 段 Cron 表达式（例如 `*/5 * * * *`）。",
                    )
                })?;
                ScheduleTimezone::parse(&tz).map_err(|e| {
                    wf_err(
                        ErrorCode::ValidationFailed,
                        format!("调度时区无效 (`{tz}`): {e}"),
                        "请使用 `UTC`、`Local` 或有效的 `IANA`/偏移时区。",
                    )
                })?;
            }
            specs.push(ExtractedCronSpec {
                schedule_id: format!(
                    "sched_{}_{}_{}",
                    sanitize_sched_id_part(&wf.workspace_id),
                    sanitize_sched_id_part(&wf.workflow_id),
                    sanitize_sched_id_part(&n.node_id),
                ),
                cron_expr: expr,
                timezone: tz,
                misfire_policy: parse_misfire_policy(&n.config),
                concurrency_policy: parse_concurrency_policy(&n.config),
                enabled,
            });
        }
    }
    Ok(specs)
}

impl CommandBus {
    /// Resolve installed or built-in skill `(skill_name, skill_markdown)` for workflow `Skill` nodes (`C-02.3`).
    pub(crate) fn lookup_installed_skill_markdown(
        &self,
        ws_id: &str,
        skill_id: &str,
    ) -> Option<(String, String)> {
        let needle = skill_id.trim();
        if needle.is_empty() || needle.contains("..") {
            return None;
        }
        let slug_tail = needle.rsplit('/').next().unwrap_or(needle);

        // 1) Workspace-scoped and membership-scoped `mounted-skills` directories
        let mut search_roots = Vec::new();
        if let Ok(ws_store) = self.v2_store_dir_for_ws(ws_id) {
            search_roots.push(ws_store.join("mounted-skills"));
        }
        search_roots.push(self.membership_plugins_dir().join("mounted-skills"));
        search_roots.push(self.profile.data_dir.join(".agents").join("skills"));

        for root in search_roots {
            for cand_name in [needle, slug_tail] {
                let p1 = root.join(cand_name).join("SKILL.md");
                if p1.is_file()
                    && let Ok(md) = fs::read_to_string(&p1)
                    && !md.trim().is_empty()
                {
                    return Some((cand_name.to_string(), md));
                }
                let p2 = root.join(format!("{cand_name}.md"));
                if p2.is_file()
                    && let Ok(md) = fs::read_to_string(&p2)
                    && !md.trim().is_empty()
                {
                    return Some((cand_name.to_string(), md));
                }
            }
            let ledger_path = root.join("ledger.json");
            if ledger_path.is_file()
                && let Ok(raw) = fs::read_to_string(&ledger_path)
                && let Ok(val) = serde_json::from_str::<Value>(&raw)
                && let Some(exts) = val.get("extensions").and_then(Value::as_array)
            {
                for ext in exts {
                    let ext_id = ext.get("extension_id").and_then(Value::as_str).unwrap_or("");
                    let slug = ext.get("slug").and_then(Value::as_str).unwrap_or("");
                    if (ext_id == needle || slug == needle || slug == slug_tail)
                        && let Some(paths) = ext.get("mounted_paths").and_then(Value::as_array)
                    {
                        for mp in paths.iter().filter_map(Value::as_str) {
                            let p = Path::new(mp);
                            let md_file = if p.is_dir() {
                                p.join("SKILL.md")
                            } else {
                                p.to_path_buf()
                            };
                            if md_file.is_file()
                                && let Ok(md) = fs::read_to_string(&md_file)
                                && !md.trim().is_empty()
                            {
                                let name = if slug.is_empty() { needle } else { slug };
                                return Some((name.to_string(), md));
                            }
                        }
                    }
                }
            }
        }

        // 2) Built-in official skills catalog (`official_skills.rs`)
        if let Ok(official) = crate::official_skills::load_catalog()
            && let Some(item) = official
                .skills
                .iter()
                .find(|s| s.id == needle || s.id == slug_tail)
        {
            return Some((item.name.clone(), crate::official_skills::skill_markdown(item)));
        }

        // 3) Cached cloud-api skill catalog snapshot
        if let Some(snap) = self.load_cached_official_catalog()
            && let Some(sk) = snap
                .skill_items
                .iter()
                .find(|s| s.id == needle || s.slug == needle || s.slug == slug_tail)
            && !sk.skill_markdown.trim().is_empty()
        {
            return Some((sk.name.clone(), sk.skill_markdown.clone()));
        }

        None
    }

    fn workflow_store_dir(&self, ws_id: &str) -> Result<PathBuf, CommandError> {
        let dir = self.v2_store_dir_for_ws(ws_id)?.join("workflows");
        fs::create_dir_all(&dir).map_err(|e| {
            wf_err(
                ErrorCode::InternalError,
                format!("创建 workflows 目录失败: {e}"),
                "",
            )
        })?;
        Ok(dir)
    }

    fn workflow_file_path(&self, ws_id: &str, workflow_id: &str) -> Result<PathBuf, CommandError> {
        let safe_id = validate_safe_id(workflow_id, "workflow_id")?;
        Ok(self.workflow_store_dir(ws_id)?.join(format!("{safe_id}.json")))
    }

    fn workflow_revisions_file_path(
        &self,
        ws_id: &str,
        workflow_id: &str,
    ) -> Result<PathBuf, CommandError> {
        let safe_id = validate_safe_id(workflow_id, "workflow_id")?;
        Ok(self
            .workflow_store_dir(ws_id)?
            .join(format!("{safe_id}.revisions.json")))
    }

    fn load_workflow_revisions_file(
        &self,
        ws_id: &str,
        workflow_id: &str,
    ) -> Result<Option<WorkflowRevisionsFile>, CommandError> {
        let path = self.workflow_revisions_file_path(ws_id, workflow_id)?;
        if !path.is_file() {
            return Ok(None);
        }
        let raw = fs::read_to_string(&path).map_err(|e| {
            wf_err(
                ErrorCode::InternalError,
                format!("读取工作流修订历史文件失败: {e}"),
                "",
            )
        })?;
        let parsed: WorkflowRevisionsFile = serde_json::from_str(&raw).map_err(|e| {
            wf_err(
                ErrorCode::ValidationFailed,
                format!("工作流修订历史 JSON 解析失败: {e}"),
                "",
            )
        })?;
        Ok(Some(parsed))
    }

    pub(crate) fn record_workflow_revision_on_save(
        &self,
        ws_id: &str,
        wf: &WorkflowDefinition,
    ) -> Result<(WorkflowRevisionSnapshot, WorkflowRevisionsFile), CommandError> {
        let sha256 = compute_workflow_definition_sha256(wf)?;
        let rev_path = self.workflow_revisions_file_path(ws_id, &wf.workflow_id)?;
        let mut rev_file = self
            .load_workflow_revisions_file(ws_id, &wf.workflow_id)?
            .unwrap_or_else(|| WorkflowRevisionsFile {
                workflow_id: wf.workflow_id.clone(),
                workspace_id: ws_id.to_string(),
                latest_revision_number: 0,
                published_revision_id: None,
                published_definition_sha256: None,
                revisions: Vec::new(),
            });

        let active_snap = if let Some(last) = rev_file.revisions.last()
            && last.definition_sha256 == sha256
        {
            let reused = last.clone();
            rev_file.published_revision_id = Some(reused.revision_id.clone());
            rev_file.published_definition_sha256 = Some(sha256);
            reused
        } else {
            let next_num = rev_file.latest_revision_number.saturating_add(1);
            let rev_id = format!("rev_{next_num}_{}", &sha256[..8]);
            let snap = WorkflowRevisionSnapshot {
                revision_number: next_num,
                revision_id: rev_id.clone(),
                definition_sha256: sha256.clone(),
                created_at: wf.updated_at.clone(),
                definition: wf.clone(),
            };
            rev_file.latest_revision_number = next_num;
            rev_file.published_revision_id = Some(rev_id);
            rev_file.published_definition_sha256 = Some(sha256);
            rev_file.revisions.push(snap.clone());
            snap
        };

        atomic_write_json_with_options(&rev_path, &rev_file, &atomic_opts_0600()).map_err(|e| {
            wf_err(
                ErrorCode::InternalError,
                format!("写入工作流修订历史文件失败: {e}"),
                "",
            )
        })?;
        Ok((active_snap, rev_file))
    }

    fn resolve_workflow_revision_meta(
        &self,
        ws_id: &str,
        wf: &WorkflowDefinition,
    ) -> Result<(String, String, Option<WorkflowRevisionsFile>), CommandError> {
        let sha256 = compute_workflow_definition_sha256(wf)?;
        let rev_file = self.load_workflow_revisions_file(ws_id, &wf.workflow_id)?;
        if let Some(ref rf) = rev_file {
            if let Some(ref pub_id) = rf.published_revision_id
                && let Some(snap) = rf
                    .revisions
                    .iter()
                    .find(|s| &s.revision_id == pub_id && s.definition_sha256 == sha256)
            {
                return Ok((snap.revision_id.clone(), sha256, rev_file));
            }
            if let Some(snap) = rf
                .revisions
                .iter()
                .rev()
                .find(|s| s.definition_sha256 == sha256)
            {
                return Ok((snap.revision_id.clone(), sha256, rev_file));
            }
        }
        let fallback_rev_id = format!("rev_1_{}", &sha256[..8]);
        Ok((fallback_rev_id, sha256, rev_file))
    }

    fn lookup_workflow_revision_snapshot(
        &self,
        ws_id: &str,
        workflow_id: &str,
        revision_id: &str,
    ) -> Option<WorkflowRevisionSnapshot> {
        let rf = self
            .load_workflow_revisions_file(ws_id, workflow_id)
            .ok()
            .flatten()?;
        rf.revisions
            .into_iter()
            .find(|s| s.revision_id == revision_id)
    }

    fn byo_models_file_path(&self, ws_id: &str) -> Result<PathBuf, CommandError> {
        Ok(self.workflow_store_dir(ws_id)?.join("byo-models.json"))
    }

    fn runners_file_path(&self, ws_id: &str) -> Result<PathBuf, CommandError> {
        Ok(self.workflow_store_dir(ws_id)?.join("runners.json"))
    }

    fn load_workflow_definition(
        &self,
        ws_id: &str,
        workflow_id: &str,
    ) -> Result<WorkflowDefinition, CommandError> {
        let path = self.workflow_file_path(ws_id, workflow_id)?;
        if !path.is_file() {
            return Err(wf_err(
                ErrorCode::InvalidParams,
                format!("工作流 `{workflow_id}` 在工作空间 `{ws_id}` 中不存在"),
                "请先调用 workflow.save 创建或检查 workspace_id。",
            ));
        }
        let raw = fs::read_to_string(&path).map_err(|e| {
            wf_err(ErrorCode::InternalError, format!("读取工作流定义失败: {e}"), "")
        })?;
        let def = serde_json::from_str::<WorkflowDefinition>(&raw).map_err(|e| {
            wf_err(
                ErrorCode::ValidationFailed,
                format!("工作流 JSON 解析失败: {e}"),
                "",
            )
        })?;
        if def.schema_version == 0 || def.schema_version > WORKFLOW_DEFINITION_SCHEMA_VERSION {
            return Err(wf_err(
                ErrorCode::ValidationFailed,
                format!(
                    "工作流 `{workflow_id}` 的 schema_version={} 高于当前客户端支持的版本 {WORKFLOW_DEFINITION_SCHEMA_VERSION}（未来版本只拒不写）",
                    def.schema_version
                ),
                "请升级客户端后再打开或修改该工作流。",
            ));
        }
        Ok(def)
    }

    fn list_workflow_definitions(&self, ws_id: &str) -> Result<Vec<WorkflowDefinition>, CommandError> {
        let dir = self.workflow_store_dir(ws_id)?;
        let mut items = Vec::new();
        for entry in fs::read_dir(&dir).map_err(|e| {
            wf_err(ErrorCode::InternalError, format!("读取 workflows 目录失败: {e}"), "")
        })? {
            let entry = match entry {
                Ok(e) => e,
                Err(_) => continue,
            };
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if matches!(file_name, "byo-models.json" | "runners.json")
                || file_name.ends_with(".revisions.json")
            {
                continue;
            }
            if let Ok(raw) = fs::read_to_string(&path)
                && let Ok(def) = serde_json::from_str::<WorkflowDefinition>(&raw)
                && def.schema_version >= 1
                && def.schema_version <= WORKFLOW_DEFINITION_SCHEMA_VERSION
            {
                items.push(def);
            }
        }
        items.sort_by(|a, b| b.updated_at.cmp(&a.updated_at));
        Ok(items)
    }

    fn load_byo_model_configs(&self, ws_id: &str) -> Result<Vec<ByoModelProviderConfig>, CommandError> {
        let path = self.byo_models_file_path(ws_id)?;
        if !path.is_file() {
            return Ok(Vec::new());
        }
        let raw = fs::read_to_string(&path).map_err(|e| {
            wf_err(ErrorCode::InternalError, format!("读取 BYO Model 配置失败: {e}"), "")
        })?;
        let mut items: Vec<ByoModelProviderConfig> = serde_json::from_str(&raw).map_err(|e| {
            wf_err(ErrorCode::ValidationFailed, format!("BYO Model JSON 解析失败: {e}"), "")
        })?;
        let secrets = self.effective_secrets();
        for item in &mut items {
            let has_key = secrets
                .get(BYO_MODELS_SECRET_NS, ws_id, &item.config_id)
                .ok()
                .flatten()
                .is_some_and(|v| !v.trim().is_empty());
            item.api_key_configured = has_key;
        }
        Ok(items)
    }

    fn load_runner_entries(&self, ws_id: &str) -> Result<Vec<WorkflowRunnerEndpointEntry>, CommandError> {
        let path = self.runners_file_path(ws_id)?;
        if !path.is_file() {
            return Ok(Vec::new());
        }
        let raw = fs::read_to_string(&path).map_err(|e| {
            wf_err(ErrorCode::InternalError, format!("读取 runner 配置失败: {e}"), "")
        })?;
        serde_json::from_str(&raw).map_err(|e| {
            wf_err(ErrorCode::ValidationFailed, format!("runner JSON 解析失败: {e}"), "")
        })
    }

    fn resolve_active_ws_id(
        &self,
        reg: &PersistedFadeRegistry,
        requested: Option<&str>,
    ) -> String {
        requested
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(|| {
                if reg.active_workspace_id.trim().is_empty() {
                    PERSONAL_WORKSPACE_ID.to_string()
                } else {
                    reg.active_workspace_id.clone()
                }
            })
    }

    fn compute_workflow_capabilities(
        &self,
        reg: &PersistedFadeRegistry,
        ws_id: &str,
        caller: &CallerContext,
    ) -> Value {
        let can_manage = self
            .check_workspace_auth(reg, ws_id, None, FadeAction::WorkflowManage, caller, false)
            .is_ok();
        let can_run = self
            .check_workspace_auth(reg, ws_id, None, FadeAction::WorkflowRun, caller, false)
            .is_ok();
        json!({
            "can_manage": can_manage,
            "can_run": can_run,
            "can_save_and_run": can_manage && can_run,
        })
    }

    async fn authorize_workflow_ws(
        &self,
        caller: &CallerContext,
        requested_ws: Option<&str>,
        action: FadeAction,
    ) -> Result<(PersistedFadeRegistry, String), CommandError> {
        self.authorize_workflow_ws_any(caller, requested_ws, &[action], None)
            .await
    }

    async fn authorize_workflow_ws_any(
        &self,
        caller: &CallerContext,
        requested_ws: Option<&str>,
        actions: &[FadeAction],
        target_host_id: Option<&str>,
    ) -> Result<(PersistedFadeRegistry, String), CommandError> {
        let mut reg = self.load_fade_registry()?;
        let ws_id = self.resolve_active_ws_id(&reg, requested_ws);
        let is_org = reg
            .workspaces
            .iter()
            .find(|w| w.workspace_id == ws_id)
            .is_some_and(|w| w.workspace_type == FadeWorkspaceType::Organization);
        if is_org {
            let sync = self.sync_org_workspace_pub(&mut reg, &ws_id).await?;
            if sync["revoked"] == true {
                return Err(wf_err(
                    ErrorCode::AuthScopeViolation,
                    "频道工作空间已撤权，拒绝工作流访问",
                    "请重新连接或切换至个人工作空间。",
                ));
            }
        }

        let ws_meta = reg
            .workspaces
            .iter()
            .find(|w| w.workspace_id == ws_id)
            .cloned()
            .ok_or_else(|| {
                wf_err(
                    ErrorCode::AuthScopeViolation,
                    format!("工作空间 `{ws_id}` 不存在或未连接"),
                    "请先连接对应频道或切换至有效工作空间。",
                )
            })?;

        let host_clean = target_host_id
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "local");
        let host_envelope = host_clean.map(|hid| build_host_asset_envelope(&ws_meta, hid));

        let mut last_err: Option<CommandError> = None;
        let mut authorized = false;
        for &act in actions {
            match self.check_workspace_auth(
                &reg,
                &ws_id,
                host_envelope.clone(),
                act,
                caller,
                false,
            ) {
                Ok(_) => {
                    authorized = true;
                    break;
                }
                Err(e) => last_err = Some(e),
            }
        }
        if !authorized {
            return Err(last_err.unwrap_or_else(|| {
                wf_err(ErrorCode::AuthScopeViolation, "FADE 工作流权限校验未通过", "")
            }));
        }

        // Enforce Organization `granted_host_ids` whenever executing/saving/deploying against a non-local host.
        if let Some(hid) = host_clean
            && ws_meta.workspace_type == FadeWorkspaceType::Organization
        {
            let member = reg.member_grants.get(&ws_id).ok_or_else(|| {
                wf_err(
                    ErrorCode::AuthScopeViolation,
                    format!("ORG_HOST_SCOPE_DENIED: 缺少频道成员主机 `{hid}` 授权记录"),
                    "请联系频道管理员授予目标主机权限。",
                )
            })?;
            if !member
                .granted_host_ids
                .iter()
                .any(|granted| granted == hid || granted == "*")
            {
                return Err(wf_err(
                    ErrorCode::AuthScopeViolation,
                    format!(
                        "ORG_HOST_SCOPE_DENIED: member `{}` is not granted target host `{hid}`",
                        member.login_handle
                    ),
                    "请联系频道管理员在 granted_host_ids 中授予目标主机权限。",
                ));
            }
        }

        Ok((reg, ws_id))
    }

    fn collect_byo_specs_for_workflow(
        &self,
        ws_id: &str,
        def: &WorkflowDefinition,
    ) -> Result<Vec<ByoModelRuntimeSpec>, CommandError> {
        let needed_ids: Vec<String> = def
            .nodes
            .iter()
            .filter_map(|n| match n.kind {
                WorkflowNodeKind::ByoModelDecision => n
                    .config
                    .get("byo_model_config_id")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string),
                WorkflowNodeKind::Skill => n
                    .config
                    .get("byo_model_id")
                    .or_else(|| n.config.get("byo_model_config_id"))
                    .or_else(|| n.config.get("model_id"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string),
                _ => None,
            })
            .collect();
        if needed_ids.is_empty() {
            return Ok(Vec::new());
        }
        let configs = self.load_byo_model_configs(ws_id)?;
        let secrets = self.effective_secrets();
        let mut specs = Vec::new();
        for cid in needed_ids {
            if specs
                .iter()
                .any(|s: &ByoModelRuntimeSpec| s.config_id == cid || s.model == cid)
            {
                continue;
            }
            let cfg = configs
                .iter()
                .find(|c| c.config_id == cid || c.model == cid)
                .ok_or_else(|| {
                wf_err(
                    ErrorCode::ValidationFailed,
                    format!("BYO model config `{cid}` 不存在，请先配置自定义模型端点"),
                    "通过 workflow.byo_model.upsert 添加 OpenAI/Anthropic 兼容端点。",
                )
            })?;
            let api_key = secrets
                .get(BYO_MODELS_SECRET_NS, ws_id, &cfg.config_id)
                .map_err(|e| wf_err(ErrorCode::VaultLocked, e.to_string(), "请先解锁 Vault。"))?
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    wf_err(
                        ErrorCode::ValidationFailed,
                        format!("BYO model `{cid}` 尚未在凭据库中配置 api_key"),
                        "请重新保存 BYO model 配置并填入有效 api_key。",
                    )
                })?;
            specs.push(ByoModelRuntimeSpec {
                config_id: cfg.config_id.clone(),
                provider_kind: cfg.provider_kind.clone(),
                base_url: cfg.base_url.clone(),
                model: cfg.model.clone(),
                api_key,
            });
        }
        Ok(specs)
    }

    /// Resolve a workflow definition by bound version/revision identifier:
    /// accepts a full revision id (`rev_N_...`), a numeric revision number (`"1"`/`"v1"`),
    /// or a definition sha256. No version means the current published revision.
    pub(crate) fn resolve_bound_workflow_snapshot(
        &self,
        workspace_id: &str,
        workflow_id: &str,
        workflow_version: Option<&str>,
    ) -> Result<(WorkflowDefinition, String, String), CommandError> {
        let saved = self.load_workflow_definition(workspace_id, workflow_id)?;
        let Some(requested) = workflow_version
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            let (rev_id, sha, _rf) = self.resolve_workflow_revision_meta(workspace_id, &saved)?;
            return Ok((saved, rev_id, sha));
        };
        let rf = self
            .load_workflow_revisions_file(workspace_id, workflow_id)?
            .ok_or_else(|| {
                wf_err(
                    ErrorCode::InvalidParams,
                    format!(
                        "WORKFLOW_APP_VERSION_NOT_FOUND: 工作流 `{workflow_id}` 缺少修订历史，无法解析绑定版本 `{requested}`"
                    ),
                    "请为该工作流保存一次修订或重新绑定当前版本。",
                )
            })?;
        let snap = rf
            .revisions
            .iter()
            .find(|s| {
                s.revision_id == requested
                    || s.revision_number.to_string() == requested
                    || format!("v{}", s.revision_number) == requested
                    || s.definition_sha256 == requested
            })
            .ok_or_else(|| {
                wf_err(
                    ErrorCode::InvalidParams,
                    format!(
                        "WORKFLOW_APP_VERSION_NOT_FOUND: 工作流 `{workflow_id}` 不存在绑定版本 `{requested}`"
                    ),
                    "请通过 workflow.get 查看可用 revision_id / revision_number 后更新绑定。",
                )
            })?;
        Ok((
            snap.definition.clone(),
            snap.revision_id.clone(),
            snap.definition_sha256.clone(),
        ))
    }

    pub(crate) async fn handle_workflow_command(
        &self,
        caller: &CallerContext,
        _project_dir: Option<&Path>,
        req: &CommandRequest,
    ) -> Result<Value, CommandError> {
        match req {
            CommandRequest::WorkflowList { .. }
            | CommandRequest::WorkflowGet { .. }
            | CommandRequest::WorkflowInspect { .. }
            | CommandRequest::WorkflowSave { .. }
            | CommandRequest::WorkflowDelete { .. } => self.handle_workflow_crud(caller, req).await,
            CommandRequest::WorkflowTrigger { .. } => {
                self.handle_workflow_trigger(caller, req).await
            }
            CommandRequest::WorkflowRunStatus { .. }
            | CommandRequest::WorkflowRunCancel { .. } => {
                self.handle_workflow_run_control(caller, req).await
            }
            CommandRequest::WorkflowRunnerDeploy { .. }
            | CommandRequest::ByoModelConfigList { .. }
            | CommandRequest::ByoModelConfigUpsert { .. }
            | CommandRequest::ByoModelConfigDelete { .. }
            | CommandRequest::ByoModelConfigTest { .. } => {
                self.handle_workflow_runner_and_byo(caller, req).await
            }
            _ => Err(wf_err(
                ErrorCode::InvalidParams,
                "unsupported workflow command",
                "",
            )),
        }
    }

    #[inline(never)]
    fn handle_workflow_crud<'a>(
        &'a self,
        caller: &'a CallerContext,
        req: &'a CommandRequest,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Value, CommandError>> + Send + 'a>>
    {
        Box::pin(async move {
        match req {
            CommandRequest::WorkflowList {
                workspace_id,
                limit,
                offset,
            } => {
                let (reg, ws_id) = self
                    .authorize_workflow_ws_any(
                        caller,
                        workspace_id.as_deref(),
                        &[FadeAction::WorkflowManage, FadeAction::WorkflowRun],
                        None,
                    )
                    .await?;
                let capabilities = self.compute_workflow_capabilities(&reg, &ws_id, caller);
                let workflows = self.list_workflow_definitions(&ws_id)?;
                let mut enriched_workflows = Vec::with_capacity(workflows.len());
                for wf in &workflows {
                    let (rev_id, sha256, _rf) = self.resolve_workflow_revision_meta(&ws_id, wf)?;
                    let mut wf_val = serde_json::to_value(wf).map_err(|e| {
                        wf_err(ErrorCode::InternalError, format!("序列化工作流失败: {e}"), "")
                    })?;
                    if let Some(obj) = wf_val.as_object_mut() {
                        obj.insert("definition_sha256".to_string(), json!(sha256));
                        obj.insert("revision_id".to_string(), json!(rev_id));
                        obj.insert("published_revision_id".to_string(), json!(rev_id));
                    }
                    enriched_workflows.push(wf_val);
                }
                let page_limit = limit.unwrap_or(20).clamp(1, 200);
                let page_offset = offset.unwrap_or(0);
                let runs_page = self
                    .index
                    .list_workflow_runs_paged_with_revision(&ws_id, None, page_limit, page_offset)
                    .map_err(|e| wf_err(ErrorCode::InternalError, e.to_string(), ""))?;
                let runs_json: Vec<Value> = runs_page
                    .runs
                    .iter()
                    .map(|(rec, meta)| enrich_run_json(rec, meta))
                    .collect();
                Ok(json!({
                    "workflows": enriched_workflows,
                    "runs": runs_json,
                    "capabilities": capabilities,
                    "has_more": runs_page.has_more,
                    "next_offset": runs_page.next_offset,
                    "next_cursor": runs_page.next_offset.map(|n| n.to_string()),
                }))
            }

            CommandRequest::WorkflowGet {
                workflow_id,
                workspace_id,
                limit,
                offset,
            } => {
                let (reg, ws_id) = self
                    .authorize_workflow_ws_any(
                        caller,
                        workspace_id.as_deref(),
                        &[FadeAction::WorkflowManage, FadeAction::WorkflowRun],
                        None,
                    )
                    .await?;
                let capabilities = self.compute_workflow_capabilities(&reg, &ws_id, caller);
                let wf = self.load_workflow_definition(&ws_id, workflow_id)?;
                let (revision_id, definition_sha256, rev_file) =
                    self.resolve_workflow_revision_meta(&ws_id, &wf)?;
                let page_limit = limit.unwrap_or(20).clamp(1, 200);
                let page_offset = offset.unwrap_or(0);
                let runs_page = self
                    .index
                    .list_workflow_runs_paged_with_revision(
                        &ws_id,
                        Some(&wf.workflow_id),
                        page_limit,
                        page_offset,
                    )
                    .map_err(|e| wf_err(ErrorCode::InternalError, e.to_string(), ""))?;
                let runs_json: Vec<Value> = runs_page
                    .runs
                    .iter()
                    .map(|(rec, meta)| enrich_run_json(rec, meta))
                    .collect();
                Ok(json!({
                    "workflow": wf,
                    "definition_sha256": definition_sha256,
                    "revision_id": revision_id,
                    "published_revision_id": revision_id,
                    "revisions": revisions_summary_json(rev_file.as_ref()),
                    "runs": runs_json,
                    "capabilities": capabilities,
                    "has_more": runs_page.has_more,
                    "next_offset": runs_page.next_offset,
                    "next_cursor": runs_page.next_offset.map(|n| n.to_string()),
                }))
            }

            CommandRequest::WorkflowInspect {
                workflow_id,
                workspace_id,
            } => {
                let (reg, ws_id) = self
                    .authorize_workflow_ws_any(
                        caller,
                        workspace_id.as_deref(),
                        &[FadeAction::WorkflowManage, FadeAction::WorkflowRun],
                        None,
                    )
                    .await?;
                let capabilities = self.compute_workflow_capabilities(&reg, &ws_id, caller);
                let wf = self.load_workflow_definition(&ws_id, workflow_id)?;
                let (revision_id, definition_sha256, rev_file) =
                    self.resolve_workflow_revision_meta(&ws_id, &wf)?;
                let runs_page = self
                    .index
                    .list_workflow_runs_paged_with_revision(&ws_id, Some(&wf.workflow_id), 20, 0)
                    .map_err(|e| wf_err(ErrorCode::InternalError, e.to_string(), ""))?;
                let runs_json: Vec<Value> = runs_page
                    .runs
                    .iter()
                    .map(|(rec, meta)| enrich_run_json(rec, meta))
                    .collect();
                let compatible_hosts = compatible_hosts_for_workflow(&wf);
                Ok(json!({
                    "workflow": wf,
                    "definition_sha256": definition_sha256,
                    "revision_id": revision_id,
                    "published_revision_id": revision_id,
                    "revisions": revisions_summary_json(rev_file.as_ref()),
                    "recent_runs": runs_json,
                    "runs": runs_json,
                    "capabilities": capabilities,
                    "has_more": runs_page.has_more,
                    "next_offset": runs_page.next_offset,
                    "next_cursor": runs_page.next_offset.map(|n| n.to_string()),
                    "node_count": wf.nodes.len(),
                    "edge_count": wf.edges.len(),
                    "compatible_hosts": compatible_hosts,
                }))
            }

            CommandRequest::WorkflowSave { definition } => {
                // Fail closed on unsupported future/zero schema_version BEFORE mutating or writing.
                if definition.schema_version == 0
                    || definition.schema_version > WORKFLOW_DEFINITION_SCHEMA_VERSION
                {
                    return Err(wf_err(
                        ErrorCode::ValidationFailed,
                        format!(
                            "不支持的工作流 schema_version={}（当前支持 1..={WORKFLOW_DEFINITION_SCHEMA_VERSION}）",
                            definition.schema_version
                        ),
                        "请升级客户端或使用受支持的 schema_version。",
                    ));
                }
                let (_reg, ws_id) = self
                    .authorize_workflow_ws_any(
                        caller,
                        Some(&definition.workspace_id),
                        &[FadeAction::WorkflowManage],
                        Some(definition.target_execution_host.as_str()),
                    )
                    .await?;
                let mut wf = definition.clone();
                if wf.workflow_id.trim().is_empty() {
                    wf.workflow_id = format!("wf_{}", &Uuid::new_v4().simple().to_string()[..12]);
                }
                validate_safe_id(&wf.workflow_id, "workflow_id")?;
                wf.workspace_id = ws_id.clone();
                if wf.target_execution_host.trim().is_empty() {
                    wf.target_execution_host = "local".to_string();
                }
                let now = Utc::now().to_rfc3339();
                if wf.created_at.trim().is_empty() {
                    wf.created_at = now.clone();
                }
                wf.updated_at = now;

                // Refuse overwriting an existing on-disk workflow from a newer schema version.
                let path = self.workflow_file_path(&ws_id, &wf.workflow_id)?;
                if path.is_file() {
                    let _ = self.load_workflow_definition(&ws_id, &wf.workflow_id)?;
                }

                // Validate DAG acyclicity, SSRF safety, and cron schedules BEFORE writing to disk.
                validate_workflow_dag(&wf).map_err(engine_err_to_cmd)?;
                validate_workflow_urls(&wf).map_err(engine_err_to_cmd)?;
                let cron_specs = extract_and_validate_cron_schedules(&wf)?;

                // F05: Persist immutable revision snapshot BEFORE updating live definition file.
                let (snap, rev_file) = self.record_workflow_revision_on_save(&ws_id, &wf)?;

                atomic_write_json_with_options(&path, &wf, &atomic_opts_0600()).map_err(|e| {
                    wf_err(ErrorCode::InternalError, format!("写入工作流文件失败: {e}"), "")
                })?;
                self.sync_workflow_cron_schedules_on_save(
                    &ws_id,
                    &wf.workflow_id,
                    &snap.revision_id,
                    &cron_specs,
                )?;
                Ok(json!({
                    "workflow": wf,
                    "definition_sha256": snap.definition_sha256,
                    "revision_id": snap.revision_id,
                    "published_revision_id": snap.revision_id,
                    "revision_number": snap.revision_number,
                    "revisions_count": rev_file.revisions.len(),
                }))
            }

            CommandRequest::WorkflowDelete {
                workflow_id,
                workspace_id,
            } => {
                let (_reg, ws_id) = self
                    .authorize_workflow_ws(caller, workspace_id.as_deref(), FadeAction::WorkflowManage)
                    .await?;
                let path = self.workflow_file_path(&ws_id, workflow_id)?;
                if !path.is_file() {
                    return Err(wf_err(
                        ErrorCode::InvalidParams,
                        format!("工作流 `{workflow_id}` 不存在"),
                        "",
                    ));
                }
                let recent_runs = self
                    .index
                    .list_workflow_runs(&ws_id, Some(workflow_id), 200)
                    .map_err(|e| wf_err(ErrorCode::InternalError, e.to_string(), ""))?;
                if let Some(active) = recent_runs
                    .into_iter()
                    .find(|r| matches!(r.status.as_str(), "running" | "queued" | "cancelling"))
                {
                    return Err(wf_err(
                        ErrorCode::ResourceBusy,
                        format!(
                            "工作流 `{workflow_id}` 存在活动运行 `{}`（状态={}），请先等待完成或取消后再删除",
                            active.run_id, active.status
                        ),
                        "请先调用 workflow.run.cancel 取消正在运行的实例，或等待其结束。",
                    ));
                }
                fs::remove_file(&path).map_err(|e| {
                    wf_err(ErrorCode::InternalError, format!("删除工作流失败: {e}"), "")
                })?;
                let rev_path = self.workflow_revisions_file_path(&ws_id, workflow_id)?;
                if rev_path.is_file() {
                    fs::remove_file(&rev_path).map_err(|e| {
                        wf_err(
                            ErrorCode::InternalError,
                            format!("删除工作流修订历史文件失败: {e}"),
                            "",
                        )
                    })?;
                }
                self.remove_workflow_cron_schedules_on_delete(&ws_id, workflow_id)?;
                Ok(json!({
                    "deleted": true,
                    "workflow_id": workflow_id,
                    "workspace_id": ws_id,
                }))
            }
            _ => unreachable!(),
        }
        })
    }

    #[inline(never)]
    fn handle_workflow_trigger<'a>(
        &'a self,
        caller: &'a CallerContext,
        req: &'a CommandRequest,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Value, CommandError>> + Send + 'a>>
    {
        Box::pin(async move {
        match req {
            CommandRequest::WorkflowTrigger {
                workflow_id,
                workspace_id,
                inputs,
                trigger_kind,
            } => {
                // T3-6 (REQ-16): Support atomic Save & Run when `inputs.__save_definition` is supplied.
                // Atomic Save & Run requires BOTH `WorkflowManage` AND `WorkflowRun`, persists the new
                // immutable revision snapshot, and locks execution strictly to that exact revision.
                // Regular trigger requires ONLY `WorkflowRun` and runs the saved/published definition.
                let (ws_id, wf, revision_id, definition_sha256, atomic_saved_meta) =
                    if let Some(save_def_val) = inputs.get("__save_definition").filter(|v| !v.is_null())
                    {
                        let mut candidate: WorkflowDefinition =
                            serde_json::from_value(save_def_val.clone()).map_err(|e| {
                                wf_err(
                                    ErrorCode::ValidationFailed,
                                    format!("保存并运行的工作流定义格式无效: {e}"),
                                    "请提供合法的 WorkflowDefinition JSON。",
                                )
                            })?;
                        if candidate.schema_version == 0
                            || candidate.schema_version > WORKFLOW_DEFINITION_SCHEMA_VERSION
                        {
                            return Err(wf_err(
                                ErrorCode::ValidationFailed,
                                format!(
                                    "不支持的工作流 schema_version={}（当前支持 1..={WORKFLOW_DEFINITION_SCHEMA_VERSION}）",
                                    candidate.schema_version
                                ),
                                "请升级客户端或使用受支持的 schema_version。",
                            ));
                        }
                        let req_ws = workspace_id
                            .as_deref()
                            .filter(|s| !s.trim().is_empty())
                            .or_else(|| {
                                let w = candidate.workspace_id.trim();
                                (!w.is_empty()).then_some(w)
                            });
                        let target_host_opt = (!candidate.target_execution_host.trim().is_empty())
                            .then_some(candidate.target_execution_host.as_str());
                        // Require BOTH WorkflowManage AND WorkflowRun before saving or executing!
                        let (_reg_m, ws_id) = self
                            .authorize_workflow_ws_any(
                                caller,
                                req_ws,
                                &[FadeAction::WorkflowManage],
                                target_host_opt,
                            )
                            .await?;
                        let (_reg_r, _) = self
                            .authorize_workflow_ws_any(
                                caller,
                                Some(&ws_id),
                                &[FadeAction::WorkflowRun],
                                target_host_opt,
                            )
                            .await?;
                        if candidate.workflow_id.trim().is_empty() {
                            if !workflow_id.trim().is_empty() {
                                candidate.workflow_id = workflow_id.trim().to_string();
                            } else {
                                candidate.workflow_id =
                                    format!("wf_{}", &Uuid::new_v4().simple().to_string()[..12]);
                            }
                        }
                        validate_safe_id(&candidate.workflow_id, "workflow_id")?;
                        candidate.workspace_id = ws_id.clone();
                        if candidate.target_execution_host.trim().is_empty() {
                            candidate.target_execution_host = "local".to_string();
                        }
                        let now = Utc::now().to_rfc3339();
                        if candidate.created_at.trim().is_empty() {
                            candidate.created_at = now.clone();
                        }
                        candidate.updated_at = now;
                        let path = self.workflow_file_path(&ws_id, &candidate.workflow_id)?;
                        if path.is_file() {
                            let _ =
                                self.load_workflow_definition(&ws_id, &candidate.workflow_id)?;
                        }
                        validate_workflow_dag(&candidate).map_err(engine_err_to_cmd)?;
                        validate_workflow_urls(&candidate).map_err(engine_err_to_cmd)?;
                        validate_host_placement(&candidate).map_err(engine_err_to_cmd)?;
                        let cron_specs = extract_and_validate_cron_schedules(&candidate)?;
                        let (snap, _rev_file) =
                            self.record_workflow_revision_on_save(&ws_id, &candidate)?;
                        atomic_write_json_with_options(&path, &candidate, &atomic_opts_0600())
                            .map_err(|e| {
                                wf_err(
                                    ErrorCode::InternalError,
                                    format!("写入工作流文件失败: {e}"),
                                    "",
                                )
                            })?;
                        self.sync_workflow_cron_schedules_on_save(
                            &ws_id,
                            &candidate.workflow_id,
                            &snap.revision_id,
                            &cron_specs,
                        )?;
                        let saved_rev_id = snap.revision_id.clone();
                        let saved_sha = snap.definition_sha256.clone();
                        let saved_num = snap.revision_number;
                        (
                            ws_id,
                            candidate.clone(),
                            saved_rev_id.clone(),
                            saved_sha,
                            Some((candidate, saved_rev_id, saved_num)),
                        )
                    } else {
                        // F05: Require ONLY `FadeAction::WorkflowRun` (NOT `WorkflowManage`), load
                        // saved/published definition directly from disk without requiring any save step.
                        let (_reg, ws_id) = self
                            .authorize_workflow_ws(
                                caller,
                                workspace_id.as_deref(),
                                FadeAction::WorkflowRun,
                            )
                            .await?;
                        let saved_wf = self.load_workflow_definition(&ws_id, workflow_id)?;
                        let (wf, revision_id, definition_sha256) = if let Some(requested_rev) =
                            inputs
                                .get("__revision_id")
                                .and_then(Value::as_str)
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                        {
                            let snap = self
                                .lookup_workflow_revision_snapshot(
                                    &ws_id,
                                    &saved_wf.workflow_id,
                                    requested_rev,
                                )
                                .ok_or_else(|| {
                                    wf_err(
                                        ErrorCode::InvalidParams,
                                        format!(
                                            "工作流 `{}` 的修订 `{requested_rev}` 不存在",
                                            saved_wf.workflow_id
                                        ),
                                        "请通过 workflow.get 查询可用历史修订。",
                                    )
                                })?;
                            (snap.definition, snap.revision_id, snap.definition_sha256)
                        } else {
                            let (rev_id, sha, _rf) =
                                self.resolve_workflow_revision_meta(&ws_id, &saved_wf)?;
                            (saved_wf, rev_id, sha)
                        };
                        (ws_id, wf, revision_id, definition_sha256, None)
                    };

                // Enforce target_execution_host `granted_host_ids` for non-local execution in Org workspaces.
                let (_reg2, _) = self
                    .authorize_workflow_ws_any(
                        caller,
                        Some(&ws_id),
                        &[FadeAction::WorkflowRun],
                        Some(wf.target_execution_host.as_str()),
                    )
                    .await?;

                validate_workflow_dag(&wf).map_err(engine_err_to_cmd)?;
                validate_workflow_urls(&wf).map_err(engine_err_to_cmd)?;
                validate_host_placement(&wf).map_err(engine_err_to_cmd)?;

                let retry_run_id = inputs
                    .get("__retry_run_id")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string);
                let host = wf.target_execution_host.trim().to_string();
                let is_local_host = host.is_empty() || host == "local";

                let prior_succeeded_logs: Option<Vec<NodeExecutionLog>> = if let Some(ref prior_id) =
                    retry_run_id
                {
                    if !is_local_host {
                        return Err(wf_err(
                            ErrorCode::ValidationFailed,
                            format!(
                                "远端执行主机 `{host}` 暂不支持基于历史运行 `{prior_id}` 的节点级续跑"
                            ),
                            "请在本地执行或对远端工作流发起全新运行。",
                        ));
                    }
                    let (prior_rec, prior_meta) = self
                        .index
                        .get_workflow_run_with_revision(prior_id)
                        .map_err(|e| wf_err(ErrorCode::InternalError, e.to_string(), ""))?
                        .ok_or_else(|| {
                            wf_err(
                                ErrorCode::InvalidParams,
                                format!("待续跑的历史运行记录 `{prior_id}` 不存在"),
                                "请确认 __retry_run_id 指向有效的失败或已取消运行。",
                            )
                        })?;
                    if prior_rec.workspace_id != ws_id || prior_rec.workflow_id != wf.workflow_id {
                        return Err(wf_err(
                            ErrorCode::ValidationFailed,
                            format!(
                                "历史运行 `{prior_id}` 属于工作空间 `{}` / 工作流 `{}`，与目标 `{ws_id}` / `{}` 不匹配",
                                prior_rec.workspace_id, prior_rec.workflow_id, wf.workflow_id
                            ),
                            "仅允许对同一工作空间和同一工作流的历史运行续跑。",
                        ));
                    }
                    if !matches!(prior_rec.status.as_str(), "failed" | "cancelled") {
                        return Err(wf_err(
                            ErrorCode::ValidationFailed,
                            format!(
                                "历史运行 `{prior_id}` 状态为 `{}`，仅允许对 failed 或 cancelled 的运行续跑",
                                prior_rec.status
                            ),
                            "已完成或正在运行的实例不可作为续跑基线。",
                        ));
                    }
                    if prior_meta.definition_sha256.as_deref() != Some(definition_sha256.as_str())
                    {
                        return Err(wf_err(
                            ErrorCode::ValidationFailed,
                            format!(
                                "历史运行 `{prior_id}` 的定义摘要与目标修订不一致（prior={:?}, target={definition_sha256}），已拒绝跨版本续跑",
                                prior_meta.definition_sha256
                            ),
                            "若工作流已更新，请显式指定原 __revision_id 续跑或发起全新运行。",
                        ));
                    }
                    Some(
                        prior_rec
                            .node_logs
                            .into_iter()
                            .filter(|l| l.status == "succeeded")
                            .collect(),
                    )
                } else {
                    None
                };

                let effective_trigger = trigger_kind
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("manual")
                    .to_string();

                let run_id = format!("wfrun_{}", Uuid::new_v4().simple());
                let now = Utc::now();
                let now_rfc = now.to_rfc3339();

                // F07: Multi-workspace + trigger scoped cron lease dedup.
                if effective_trigger == "cron" {
                    let slot = inputs
                        .get("scheduled_slot_rfc3339")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToString::to_string)
                        .unwrap_or_else(|| now.format("%Y-%m-%dT%H:%M:00Z").to_string());
                    let trigger_id = inputs
                        .get("trigger_id")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToString::to_string)
                        .or_else(|| {
                            wf.triggers
                                .iter()
                                .find(|t| t.kind == WorkflowNodeKind::TriggerCron && t.enabled)
                                .or_else(|| {
                                    wf.triggers
                                        .iter()
                                        .find(|t| t.kind == WorkflowNodeKind::TriggerCron)
                                })
                                .map(|t| t.trigger_id.clone())
                                .filter(|s| !s.trim().is_empty())
                        })
                        .unwrap_or_else(|| "default_cron".to_string());
                    let claimed = self
                        .index
                        .claim_workflow_cron_lease_scoped(
                            &ws_id,
                            &wf.workflow_id,
                            &trigger_id,
                            &slot,
                            &run_id,
                            &now_rfc,
                        )
                        .map_err(|e| wf_err(ErrorCode::InternalError, e.to_string(), ""))?;
                    if !claimed {
                        return Err(wf_err(
                            ErrorCode::LeaseConflict,
                            format!(
                                "cron 时间槽 `{slot}`（workspace=`{ws_id}`, trigger=`{trigger_id}`）已被其他调度实例认领"
                            ),
                            "避免同一工作空间和触发器在同一 cron 槽位重复触发。",
                        ));
                    }
                }

                let byo_specs = self.collect_byo_specs_for_workflow(&ws_id, &wf)?;
                let async_requested = inputs
                    .get("__async")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let exec_inputs = strip_internal_trigger_flags(inputs);
                let rev_meta = WorkflowRunRevisionMeta {
                    definition_sha256: Some(definition_sha256.clone()),
                    revision_id: Some(revision_id.clone()),
                };

                // F06: Persist accepted initial run record with locked definition_sha256 & revision_id
                // BEFORE starting any node execution.
                let initial_rec = WorkflowRunRecord {
                    run_id: run_id.clone(),
                    workflow_id: wf.workflow_id.clone(),
                    workspace_id: ws_id.clone(),
                    trigger_kind: effective_trigger.clone(),
                    target_execution_host: wf.target_execution_host.clone(),
                    status: if async_requested {
                        "queued".to_string()
                    } else {
                        "running".to_string()
                    },
                    node_logs: Vec::new(),
                    final_output: None,
                    error_code: None,
                    error_message: None,
                    started_at: now_rfc,
                    finished_at: None,
                };
                self.index
                    .insert_workflow_run_with_revision(
                        &initial_rec,
                        Some(&definition_sha256),
                        Some(&revision_id),
                    )
                    .map_err(|e| wf_err(ErrorCode::InternalError, e.to_string(), ""))?;

                if is_local_host {
                    let (cancel_tx, cancel_rx) = watch::channel(false);
                    let (done_tx, done_rx) = watch::channel(false);
                    if let Ok(mut map) = active_workflow_runs().lock() {
                        map.insert(
                            run_id.clone(),
                            ActiveLocalWorkflowRun { cancel_tx, done_rx },
                        );
                    }

                    if async_requested {
                        let bus_bg = self.clone();
                        let caller_bg = caller.clone();
                        let ws_bg = ws_id.clone();
                        let wf_bg = wf.clone();
                        let run_id_bg = run_id.clone();
                        let trigger_bg = effective_trigger.clone();
                        let initial_bg = initial_rec.clone();
                        let prior_bg = prior_succeeded_logs;
                        tokio::spawn(async move {
                            let mut running_rec = initial_bg.clone();
                            running_rec.status = "running".to_string();
                            let _ = bus_bg
                                .index
                                .update_workflow_run_if_not_terminal(&running_rec);

                            let executor = BusWorkflowNodeExecutor {
                                bus: &bus_bg,
                                caller: &caller_bg,
                                ws_id: &ws_bg,
                                call_stack: Arc::new(Mutex::new(vec![wf_bg.workflow_id.clone()])),
                            };
                            let res = execute_workflow_with_resume(
                                &wf_bg,
                                Some(run_id_bg.clone()),
                                exec_inputs,
                                &trigger_bg,
                                &executor,
                                &byo_specs,
                                Some(cancel_rx),
                                prior_bg.as_deref(),
                            )
                            .await;
                            let final_rec = match res {
                                Ok(mut rec) => {
                                    rec.workspace_id = ws_bg.clone();
                                    rec
                                }
                                Err(err) => WorkflowRunRecord {
                                    status: "failed".to_string(),
                                    error_code: Some(format!("{:?}", err.error_code())),
                                    error_message: Some(err.to_string()),
                                    finished_at: Some(Utc::now().to_rfc3339()),
                                    ..running_rec
                                },
                            };
                            let _ = bus_bg.index.update_workflow_run_if_not_terminal(&final_rec);
                            if let Ok(mut map) = active_workflow_runs().lock() {
                                map.remove(&run_id_bg);
                            }
                            let _ = done_tx.send(true);
                        });

                        let mut extra = serde_json::Map::new();
                        extra.insert("accepted".to_string(), json!(true));
                        extra.insert("async".to_string(), json!(true));
                        if let Some(ref prior_id) = retry_run_id {
                            extra.insert("resumed_from_run_id".to_string(), json!(prior_id));
                        }
                        if let Some((ref saved_wf, ref saved_rev_id, saved_rev_num)) =
                            atomic_saved_meta
                        {
                            extra.insert("saved_revision_id".to_string(), json!(saved_rev_id));
                            extra.insert("revision_number".to_string(), json!(saved_rev_num));
                            extra.insert("workflow".to_string(), json!(saved_wf));
                        }
                        return Ok(workflow_run_response_json(&initial_rec, &rev_meta, Some(extra)));
                    }

                    let executor = BusWorkflowNodeExecutor {
                        bus: self,
                        caller,
                        ws_id: &ws_id,
                        call_stack: Arc::new(Mutex::new(vec![wf.workflow_id.clone()])),
                    };
                    let res = execute_workflow_with_resume(
                        &wf,
                        Some(run_id.clone()),
                        exec_inputs,
                        &effective_trigger,
                        &executor,
                        &byo_specs,
                        Some(cancel_rx),
                        prior_succeeded_logs.as_deref(),
                    )
                    .await;
                    let final_rec = match res {
                        Ok(mut rec) => {
                            rec.workspace_id = ws_id.clone();
                            rec
                        }
                        Err(err) => WorkflowRunRecord {
                            status: "failed".to_string(),
                            error_code: Some(format!("{:?}", err.error_code())),
                            error_message: Some(err.to_string()),
                            finished_at: Some(Utc::now().to_rfc3339()),
                            ..initial_rec.clone()
                        },
                    };
                    let update_res = self.index.update_workflow_run_if_not_terminal(&final_rec);
                    if let Ok(mut map) = active_workflow_runs().lock() {
                        map.remove(&run_id);
                    }
                    let _ = done_tx.send(true);
                    let updated = update_res
                        .map_err(|e| wf_err(ErrorCode::InternalError, e.to_string(), ""))?;
                    let persisted_rec = if updated {
                        final_rec
                    } else {
                        self.index
                            .get_workflow_run(&run_id)
                            .ok()
                            .flatten()
                            .unwrap_or(final_rec)
                    };
                    let mut extra = serde_json::Map::new();
                    if let Some(prior_id) = retry_run_id {
                        extra.insert("resumed_from_run_id".to_string(), json!(prior_id));
                    }
                    if let Some((saved_wf, saved_rev_id, saved_rev_num)) = atomic_saved_meta {
                        extra.insert("saved_revision_id".to_string(), json!(saved_rev_id));
                        extra.insert("revision_number".to_string(), json!(saved_rev_num));
                        extra.insert("workflow".to_string(), json!(saved_wf));
                    }
                    return Ok(workflow_run_response_json(
                        &persisted_rec,
                        &rev_meta,
                        (!extra.is_empty()).then_some(extra),
                    ));
                }

                // Remote runner dispatch (supports both `?async_mode=true` async acceptance & default sync).
                match self
                    .dispatch_run_to_remote_runner(
                        &ws_id,
                        &host,
                        &wf,
                        &exec_inputs,
                        &effective_trigger,
                        &byo_specs,
                        &run_id,
                        Some(&definition_sha256),
                        Some(&revision_id),
                        async_requested,
                    )
                    .await
                {
                    Ok((mut remote_rec, persistence_warning)) => {
                        remote_rec.workspace_id = ws_id.clone();
                        remote_rec.target_execution_host = host.clone();
                        if async_requested {
                            let _ = self.index.update_workflow_run_if_not_terminal(&remote_rec);
                            if !is_terminal_workflow_status(&remote_rec.status) {
                                let bus_bg = self.clone();
                                let ws_bg = ws_id.clone();
                                let host_bg = host.clone();
                                let run_id_bg = run_id.clone();
                                tokio::spawn(async move {
                                    bus_bg
                                        .poll_remote_workflow_run_until_terminal(
                                            &ws_bg,
                                            &host_bg,
                                            &run_id_bg,
                                        )
                                        .await;
                                });
                            }
                            let mut extra = serde_json::Map::new();
                            extra.insert("accepted".to_string(), json!(true));
                            extra.insert("async".to_string(), json!(true));
                            if let Some(w) = persistence_warning {
                                extra.insert("persistence_warning".to_string(), json!(w));
                            }
                            Ok(workflow_run_response_json(&remote_rec, &rev_meta, Some(extra)))
                        } else {
                            let updated = self
                                .index
                                .update_workflow_run_if_not_terminal(&remote_rec)
                                .map_err(|e| wf_err(ErrorCode::InternalError, e.to_string(), ""))?;
                            let persisted_rec = if updated {
                                remote_rec
                            } else {
                                self.index
                                    .get_workflow_run(&run_id)
                                    .ok()
                                    .flatten()
                                    .unwrap_or(remote_rec)
                            };
                            let extra = persistence_warning.map(|w| {
                                let mut m = serde_json::Map::new();
                                m.insert("persistence_warning".to_string(), json!(w));
                                m
                            });
                            Ok(workflow_run_response_json(&persisted_rec, &rev_meta, extra))
                        }
                    }
                    Err(cmd_err) => {
                        let failed = WorkflowRunRecord {
                            status: "failed".to_string(),
                            error_code: Some(format!("{:?}", cmd_err.code)),
                            error_message: Some(cmd_err.message.clone()),
                            finished_at: Some(Utc::now().to_rfc3339()),
                            ..initial_rec
                        };
                        let _ = self.index.update_workflow_run_if_not_terminal(&failed);
                        Err(cmd_err)
                    }
                }
            }
            _ => unreachable!(),
        }
        })
    }

    #[inline(never)]
    fn handle_workflow_run_control<'a>(
        &'a self,
        caller: &'a CallerContext,
        req: &'a CommandRequest,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Value, CommandError>> + Send + 'a>>
    {
        Box::pin(async move {
        match req {
            CommandRequest::WorkflowRunStatus {
                run_id,
                workspace_id,
            } => {
                let (_reg, ws_id) = self
                    .authorize_workflow_ws_any(
                        caller,
                        workspace_id.as_deref(),
                        &[FadeAction::WorkflowManage, FadeAction::WorkflowRun],
                        None,
                    )
                    .await?;
                let (mut rec, rev_meta) = self
                    .index
                    .get_workflow_run_with_revision(run_id)
                    .map_err(|e| wf_err(ErrorCode::InternalError, e.to_string(), ""))?
                    .filter(|(r, _)| r.workspace_id == ws_id)
                    .ok_or_else(|| {
                        wf_err(
                            ErrorCode::InvalidParams,
                            format!("运行记录 `{run_id}` 在当前工作空间中不存在"),
                            "",
                        )
                    })?;

                let mut extra = serde_json::Map::new();
                // F06: Best-effort reconcile non-terminal remote run status against the remote runner.
                let host = rec.target_execution_host.trim().to_string();
                if !is_terminal_workflow_status(&rec.status) && !host.is_empty() && host != "local"
                    && let Ok((mut remote_rec, warning)) =
                        self.fetch_remote_run_status(&ws_id, &host, run_id).await
                {
                    remote_rec.workspace_id = ws_id.clone();
                    remote_rec.target_execution_host = host;
                    if let Some(w) = warning {
                        extra.insert("persistence_warning".to_string(), json!(w));
                    }
                    let should_reconcile = is_terminal_workflow_status(&remote_rec.status)
                        || rec.status != "cancel_pending_reconcile";
                    if should_reconcile {
                        let _ = self.index.update_workflow_run_if_not_terminal(&remote_rec);
                        if let Ok(Some((latest, _))) =
                            self.index.get_workflow_run_with_revision(run_id)
                        {
                            rec = latest;
                        }
                    }
                }

                if let Some(ref rev_id) = rev_meta.revision_id
                    && let Some(snap) =
                        self.lookup_workflow_revision_snapshot(&ws_id, &rec.workflow_id, rev_id)
                {
                    extra.insert(
                        "locked_revision".to_string(),
                        json!({
                            "revision_number": snap.revision_number,
                            "revision_id": snap.revision_id,
                            "definition_sha256": snap.definition_sha256,
                            "created_at": snap.created_at,
                            "definition": snap.definition,
                        }),
                    );
                }

                Ok(workflow_run_response_json(
                    &rec,
                    &rev_meta,
                    if extra.is_empty() { None } else { Some(extra) },
                ))
            }

            CommandRequest::WorkflowRunCancel {
                run_id,
                workspace_id,
            } => {
                let (_reg, ws_id) = self
                    .authorize_workflow_ws(caller, workspace_id.as_deref(), FadeAction::WorkflowRun)
                    .await?;
                let (mut rec, rev_meta) = self
                    .index
                    .get_workflow_run_with_revision(run_id)
                    .map_err(|e| wf_err(ErrorCode::InternalError, e.to_string(), ""))?
                    .filter(|(r, _)| r.workspace_id == ws_id)
                    .ok_or_else(|| {
                        wf_err(
                            ErrorCode::InvalidParams,
                            format!("运行记录 `{run_id}` 在当前工作空间中不存在"),
                            "",
                        )
                    })?;

                // F06: Already-terminal runs (`succeeded` / `failed` / `cancelled`) MUST NEVER be overwritten!
                if is_terminal_workflow_status(&rec.status) {
                    let mut extra = serde_json::Map::new();
                    extra.insert("ok".to_string(), json!(true));
                    extra.insert("cancelled".to_string(), json!(rec.status == "cancelled"));
                    extra.insert("already_terminal".to_string(), json!(true));
                    extra.insert("cancel_state".to_string(), json!(rec.status));
                    return Ok(workflow_run_response_json(&rec, &rev_meta, Some(extra)));
                }

                let host = rec.target_execution_host.trim().to_string();
                if host.is_empty() || host == "local" {
                    let active_opt = active_workflow_runs()
                        .lock()
                        .ok()
                        .and_then(|map| map.get(run_id).cloned());
                    if let Some(mut handle) = active_opt {
                        let _ = handle.cancel_tx.send(true);
                        if rec.status != "cancelling" {
                            let mut cancelling_rec = rec.clone();
                            cancelling_rec.status = "cancelling".to_string();
                            let _ = self
                                .index
                                .update_workflow_run_if_not_terminal(&cancelling_rec);
                        }
                        let _ = tokio::time::timeout(
                            Duration::from_secs(2),
                            handle.done_rx.wait_for(|done| *done),
                        )
                        .await;
                        let latest = self
                            .index
                            .get_workflow_run(run_id)
                            .map_err(|e| wf_err(ErrorCode::InternalError, e.to_string(), ""))?
                            .unwrap_or(rec);
                        let mut extra = serde_json::Map::new();
                        extra.insert("ok".to_string(), json!(true));
                        if latest.status == "cancelled" {
                            extra.insert("cancelled".to_string(), json!(true));
                            extra.insert("already_terminal".to_string(), json!(false));
                            extra.insert("cancel_state".to_string(), json!("cancelled"));
                        } else if is_terminal_workflow_status(&latest.status) {
                            extra.insert("cancelled".to_string(), json!(false));
                            extra.insert("already_terminal".to_string(), json!(true));
                            extra.insert("cancel_state".to_string(), json!(latest.status));
                        } else {
                            let mut winding = latest.clone();
                            if winding.status != "cancelling" {
                                winding.status = "cancelling".to_string();
                                let _ = self.index.update_workflow_run_if_not_terminal(&winding);
                            }
                            let final_latest = self
                                .index
                                .get_workflow_run(run_id)
                                .ok()
                                .flatten()
                                .unwrap_or(winding);
                            if is_terminal_workflow_status(&final_latest.status) {
                                extra.insert(
                                    "cancelled".to_string(),
                                    json!(final_latest.status == "cancelled"),
                                );
                                extra.insert(
                                    "already_terminal".to_string(),
                                    json!(final_latest.status != "cancelled"),
                                );
                                extra.insert(
                                    "cancel_state".to_string(),
                                    json!(final_latest.status),
                                );
                                return Ok(workflow_run_response_json(
                                    &final_latest,
                                    &rev_meta,
                                    Some(extra),
                                ));
                            }
                            extra.insert("cancelled".to_string(), json!(false));
                            extra.insert("already_terminal".to_string(), json!(false));
                            extra.insert("cancel_state".to_string(), json!("cancelling"));
                            extra.insert(
                                "message".to_string(),
                                json!("本地执行仍在收尾，取消待确认"),
                            );
                            return Ok(workflow_run_response_json(
                                &final_latest,
                                &rev_meta,
                                Some(extra),
                            ));
                        }
                        return Ok(workflow_run_response_json(&latest, &rev_meta, Some(extra)));
                    }

                    // Local non-terminal run without an active in-process handle.
                    let latest_now = self
                        .index
                        .get_workflow_run(run_id)
                        .map_err(|e| wf_err(ErrorCode::InternalError, e.to_string(), ""))?
                        .unwrap_or(rec);
                    if is_terminal_workflow_status(&latest_now.status) {
                        let mut extra = serde_json::Map::new();
                        extra.insert("ok".to_string(), json!(true));
                        extra.insert(
                            "cancelled".to_string(),
                            json!(latest_now.status == "cancelled"),
                        );
                        extra.insert("already_terminal".to_string(), json!(true));
                        extra.insert("cancel_state".to_string(), json!(latest_now.status));
                        return Ok(workflow_run_response_json(&latest_now, &rev_meta, Some(extra)));
                    }
                    let mut updated = latest_now;
                    let mut extra = serde_json::Map::new();
                    extra.insert("ok".to_string(), json!(true));
                    if updated.status == "queued" {
                        updated.status = "cancelled".to_string();
                        updated.error_code = Some("ExecutionFailed".to_string());
                        updated.error_message = Some("cancelled before execution started".to_string());
                        updated.finished_at = Some(Utc::now().to_rfc3339());
                        let _ = self.index.update_workflow_run_if_not_terminal(&updated);
                        let persisted = self
                            .index
                            .get_workflow_run(run_id)
                            .ok()
                            .flatten()
                            .unwrap_or(updated);
                        extra.insert(
                            "cancelled".to_string(),
                            json!(persisted.status == "cancelled"),
                        );
                        extra.insert(
                            "already_terminal".to_string(),
                            json!(persisted.status != "cancelled"),
                        );
                        extra.insert("cancel_state".to_string(), json!(persisted.status));
                        return Ok(workflow_run_response_json(&persisted, &rev_meta, Some(extra)));
                    }

                    updated.status = "cancel_pending_reconcile".to_string();
                    let _ = self.index.update_workflow_run_if_not_terminal(&updated);
                    let persisted = self
                        .index
                        .get_workflow_run(run_id)
                        .ok()
                        .flatten()
                        .unwrap_or(updated);
                    extra.insert("cancelled".to_string(), json!(false));
                    extra.insert(
                        "already_terminal".to_string(),
                        json!(is_terminal_workflow_status(&persisted.status)),
                    );
                    extra.insert("cancel_state".to_string(), json!(persisted.status));
                    extra.insert(
                        "message".to_string(),
                        json!("未找到活跃本地执行句柄，取消待对账"),
                    );
                    return Ok(workflow_run_response_json(&persisted, &rev_meta, Some(extra)));
                }

                // F06 Remote runner cancel: send authenticated POST /v1/runs/{run_id}/cancel and inspect response!
                let remote_cancel_outcome = self
                    .send_remote_cancel_request(&ws_id, &host, run_id)
                    .await;
                match remote_cancel_outcome {
                    RemoteCancelOutcome::ConfirmedCancelled(mut remote_rec) => {
                        remote_rec.workspace_id = ws_id.clone();
                        remote_rec.target_execution_host = host;
                        let _ = self.index.update_workflow_run_if_not_terminal(&remote_rec);
                        let persisted = self
                            .index
                            .get_workflow_run(run_id)
                            .ok()
                            .flatten()
                            .unwrap_or(remote_rec);
                        let mut extra = serde_json::Map::new();
                        extra.insert("ok".to_string(), json!(true));
                        extra.insert(
                            "cancelled".to_string(),
                            json!(persisted.status == "cancelled"),
                        );
                        extra.insert(
                            "already_terminal".to_string(),
                            json!(persisted.status != "cancelled"),
                        );
                        extra.insert("cancel_state".to_string(), json!(persisted.status));
                        Ok(workflow_run_response_json(&persisted, &rev_meta, Some(extra)))
                    }
                    RemoteCancelOutcome::AlreadyTerminal(mut remote_rec) => {
                        remote_rec.workspace_id = ws_id.clone();
                        remote_rec.target_execution_host = host;
                        let _ = self.index.update_workflow_run_if_not_terminal(&remote_rec);
                        let persisted = self
                            .index
                            .get_workflow_run(run_id)
                            .ok()
                            .flatten()
                            .unwrap_or(remote_rec);
                        let mut extra = serde_json::Map::new();
                        extra.insert("ok".to_string(), json!(true));
                        extra.insert(
                            "cancelled".to_string(),
                            json!(persisted.status == "cancelled"),
                        );
                        extra.insert("already_terminal".to_string(), json!(true));
                        extra.insert("cancel_state".to_string(), json!(persisted.status));
                        Ok(workflow_run_response_json(&persisted, &rev_meta, Some(extra)))
                    }
                    RemoteCancelOutcome::Cancelling(mut remote_rec) => {
                        remote_rec.workspace_id = ws_id.clone();
                        remote_rec.target_execution_host = host;
                        remote_rec.status = "cancelling".to_string();
                        let _ = self.index.update_workflow_run_if_not_terminal(&remote_rec);
                        let persisted = self
                            .index
                            .get_workflow_run(run_id)
                            .ok()
                            .flatten()
                            .unwrap_or(remote_rec);
                        let mut extra = serde_json::Map::new();
                        extra.insert("ok".to_string(), json!(true));
                        extra.insert("cancelled".to_string(), json!(false));
                        extra.insert(
                            "already_terminal".to_string(),
                            json!(is_terminal_workflow_status(&persisted.status)),
                        );
                        extra.insert("cancel_state".to_string(), json!(persisted.status));
                        extra.insert(
                            "message".to_string(),
                            json!("远端执行器正在停止中，取消待确认"),
                        );
                        Ok(workflow_run_response_json(&persisted, &rev_meta, Some(extra)))
                    }
                    RemoteCancelOutcome::UnreachablePendingReconcile(detail) => {
                        rec.status = "cancel_pending_reconcile".to_string();
                        rec.error_message = Some(detail);
                        let _ = self.index.update_workflow_run_if_not_terminal(&rec);
                        let persisted = self
                            .index
                            .get_workflow_run(run_id)
                            .ok()
                            .flatten()
                            .unwrap_or(rec);
                        let mut extra = serde_json::Map::new();
                        extra.insert("ok".to_string(), json!(true));
                        extra.insert(
                            "cancelled".to_string(),
                            json!(persisted.status == "cancelled"),
                        );
                        extra.insert(
                            "already_terminal".to_string(),
                            json!(is_terminal_workflow_status(&persisted.status)),
                        );
                        extra.insert("cancel_state".to_string(), json!(persisted.status));
                        extra.insert(
                            "message".to_string(),
                            json!("远端执行器暂不可达，取消待对账"),
                        );
                        Ok(workflow_run_response_json(&persisted, &rev_meta, Some(extra)))
                    }
                }
            }
            _ => unreachable!(),
        }
        })
    }

    #[inline(never)]
    fn handle_workflow_runner_and_byo<'a>(
        &'a self,
        caller: &'a CallerContext,
        req: &'a CommandRequest,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Value, CommandError>> + Send + 'a>>
    {
        Box::pin(async move {
        match req {
            CommandRequest::WorkflowRunnerDeploy { req } => {
                let (_reg, ws_id) = self
                    .authorize_workflow_ws_any(
                        caller,
                        Some(&req.workspace_id),
                        &[FadeAction::WorkflowManage],
                        Some(req.target_host_id.as_str()),
                    )
                    .await?;
                let res = Box::pin(self.deploy_workflow_runner(&ws_id, req)).await?;
                serde_json::to_value(res).map_err(|e| wf_err(ErrorCode::InternalError, e.to_string(), ""))
            }

            CommandRequest::ByoModelConfigList { workspace_id } => {
                let (_reg, ws_id) = self
                    .authorize_workflow_ws(caller, workspace_id.as_deref(), FadeAction::WorkflowManage)
                    .await?;
                let configs = self.load_byo_model_configs(&ws_id)?;
                Ok(json!({ "configs": configs }))
            }

            CommandRequest::ByoModelConfigUpsert { req } => {
                self.upsert_byo_model_config(caller, req).await
            }

            CommandRequest::ByoModelConfigDelete {
                workspace_id,
                config_id,
            } => {
                self.delete_byo_model_config(caller, workspace_id, config_id)
                    .await
            }

            CommandRequest::ByoModelConfigTest {
                workspace_id,
                config_id,
            } => {
                self.test_byo_model_config(caller, workspace_id, config_id)
                    .await
            }

            _ => unreachable!(),
        }
        })
    }

    async fn upsert_byo_model_config(
        &self,
        caller: &CallerContext,
        req: &ByoModelConfigUpsertReq,
    ) -> Result<Value, CommandError> {
        let (_reg, ws_id) = self
            .authorize_workflow_ws(caller, req.workspace_id.as_deref(), FadeAction::WorkflowManage)
            .await?;
        let name = req.name.trim();
        if name.is_empty() {
            return Err(wf_err(ErrorCode::ValidationFailed, "BYO model name 不能为空", ""));
        }
        let provider_kind = req.provider_kind.trim().to_ascii_lowercase();
        if !matches!(provider_kind.as_str(), "openai" | "anthropic") {
            return Err(wf_err(
                ErrorCode::ValidationFailed,
                format!("不支持的 BYO provider_kind `{provider_kind}`（仅支持 openai 或 anthropic）"),
                "",
            ));
        }
        let model = req.model.trim();
        if model.is_empty() {
            return Err(wf_err(ErrorCode::ValidationFailed, "BYO model 名称不能为空", ""));
        }
        // SSRF check on user-configured endpoint (allows explicit local/LAN CPA endpoints, blocks 169.254/metadata)
        validate_outbound_url(&req.base_url, UrlPolicy::ExplicitLocalOrLanAllowed)
            .map_err(engine_err_to_cmd)?;

        let config_id = match req
            .config_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(id) => validate_safe_id(id, "config_id")?,
            None => format!("byo_{}", &Uuid::new_v4().simple().to_string()[..12]),
        };

        let secrets = self.effective_secrets();
        if let Some(api_key) = req
            .api_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            secrets
                .set(BYO_MODELS_SECRET_NS, &ws_id, &config_id, api_key)
                .map_err(|e| wf_err(ErrorCode::VaultLocked, e.to_string(), "请先解锁凭据库。"))?;
        }
        let api_key_configured = secrets
            .get(BYO_MODELS_SECRET_NS, &ws_id, &config_id)
            .ok()
            .flatten()
            .is_some_and(|v| !v.trim().is_empty());

        let cfg = ByoModelProviderConfig {
            config_id: config_id.clone(),
            name: name.to_string(),
            provider_kind,
            base_url: req.base_url.trim().trim_end_matches('/').to_string(),
            model: model.to_string(),
            api_key_configured,
            credential_ref: Some(format!("vault://{BYO_MODELS_SECRET_NS}/{ws_id}/{config_id}")),
        };

        let mut list = self.load_byo_model_configs(&ws_id)?;
        list.retain(|item| item.config_id != config_id);
        list.push(cfg.clone());

        let path = self.byo_models_file_path(&ws_id)?;
        atomic_write_json_with_options(&path, &list, &atomic_opts_0600()).map_err(|e| {
            wf_err(ErrorCode::InternalError, format!("写入 BYO Model 配置失败: {e}"), "")
        })?;
        Ok(json!({ "config": cfg }))
    }

    /// Wave 2: `workflow.byo_model.delete` — removes BYO model provider config from store and purges its Vault secret.
    async fn delete_byo_model_config(
        &self,
        caller: &CallerContext,
        workspace_id: &str,
        config_id: &str,
    ) -> Result<Value, CommandError> {
        let (_reg, ws_id) = self
            .authorize_workflow_ws(
                caller,
                Some(workspace_id).filter(|s| !s.trim().is_empty()),
                FadeAction::WorkflowManage,
            )
            .await?;
        let clean_id = validate_safe_id(config_id, "config_id")?;
        let mut list = self.load_byo_model_configs(&ws_id)?;
        let before = list.len();
        list.retain(|item| item.config_id != clean_id);
        if list.len() == before {
            return Err(wf_err(
                ErrorCode::InvalidParams,
                format!("未找到 BYO 模型配置 `{clean_id}`"),
                "请先通过 workflow.byo_model.list 确认配置 ID。",
            ));
        }
        let path = self.byo_models_file_path(&ws_id)?;
        atomic_write_json_with_options(&path, &list, &atomic_opts_0600()).map_err(|e| {
            wf_err(ErrorCode::InternalError, format!("更新 BYO Model 列表失败: {e}"), "")
        })?;
        let _ = self
            .effective_secrets()
            .delete(BYO_MODELS_SECRET_NS, &ws_id, &clean_id);
        Ok(json!({
            "ok": true,
            "workspace_id": ws_id,
            "config_id": clean_id,
            "deleted": true,
        }))
    }

    /// Wave 2: `workflow.byo_model.test` — probes configured OpenAI/Anthropic `base_url` (`GET /models`)
    /// with SSRF protection and returns `{ ok, latency_ms, status_code, model }`.
    async fn test_byo_model_config(
        &self,
        caller: &CallerContext,
        workspace_id: &str,
        config_id: &str,
    ) -> Result<Value, CommandError> {
        let (_reg, ws_id) = self
            .authorize_workflow_ws(
                caller,
                Some(workspace_id).filter(|s| !s.trim().is_empty()),
                FadeAction::WorkflowManage,
            )
            .await?;
        let clean_id = validate_safe_id(config_id, "config_id")?;
        let list = self.load_byo_model_configs(&ws_id)?;
        let cfg = list
            .into_iter()
            .find(|item| item.config_id == clean_id)
            .ok_or_else(|| {
                wf_err(
                    ErrorCode::InvalidParams,
                    format!("未找到 BYO 模型配置 `{clean_id}`"),
                    "请先保存模型配置后再执行连通性测试。",
                )
            })?;

        // SSRF guard (blocks metadata 169.254.169.254, allows explicit local/LAN CPA endpoints)
        validate_outbound_url(&cfg.base_url, UrlPolicy::ExplicitLocalOrLanAllowed)
            .map_err(engine_err_to_cmd)?;

        let api_key = self
            .effective_secrets()
            .get(BYO_MODELS_SECRET_NS, &ws_id, &clean_id)
            .map_err(|e| wf_err(ErrorCode::VaultLocked, e.to_string(), "请先解锁凭据保险箱。"))?
            .unwrap_or_default();

        let base_trimmed = cfg.base_url.trim().trim_end_matches('/');
        let probe_url = if base_trimmed.ends_with("/models") {
            base_trimmed.to_string()
        } else {
            format!("{base_trimmed}/models")
        };
        let client = build_ssrf_safe_http_client(10).map_err(engine_err_to_cmd)?;
        let mut req_builder = client.get(&probe_url).header("User-Agent", "wpmmcc-dev/2.0");
        if cfg.provider_kind.eq_ignore_ascii_case("anthropic") {
            if !api_key.trim().is_empty() {
                req_builder = req_builder.header("x-api-key", api_key.trim());
            }
            req_builder = req_builder.header("anthropic-version", "2023-06-01");
        } else if !api_key.trim().is_empty() {
            req_builder = req_builder.bearer_auth(api_key.trim());
        }

        let started = Instant::now();
        let resp = req_builder.send().await.map_err(|e| {
            wf_err(
                ErrorCode::EnvUnavailable,
                format!("探测 BYO 模型端点 `{probe_url}` 失败: {e}"),
                "请检查模型服务 base_url、API Key 与网络连通性。",
            )
        })?;
        let latency_ms = started.elapsed().as_millis() as u64;
        let status_code = resp.status().as_u16();
        let ok = resp.status().is_success();
        let body_text = resp.text().await.unwrap_or_default();
        let error = if ok {
            Value::Null
        } else {
            let mut snippet = body_text.chars().take(240).collect::<String>();
            if !api_key.is_empty() {
                snippet = snippet.replace(&api_key, "[REDACTED]");
            }
            Value::String(redact_workflow_secrets(&snippet, &[]))
        };

        Ok(json!({
            "ok": ok,
            "workspace_id": ws_id,
            "config_id": clean_id,
            "provider_kind": cfg.provider_kind,
            "base_url": cfg.base_url,
            "model": cfg.model,
            "status_code": status_code,
            "latency_ms": latency_ms,
            "error": error,
        }))
    }

    async fn ensure_ssh_runner_tunnel(
        &self,
        ws_id: &str,
        target_host: &str,
        remote_port: u16,
    ) -> Result<String, CommandError> {
        let key = format!("{ws_id}::{target_host}");
        if let Ok(map) = active_runner_tunnels().lock()
            && let Some(existing) = map.get(&key)
            && !existing.task.is_finished()
            && std::net::TcpStream::connect_timeout(
                &existing.local_addr,
                Duration::from_millis(200),
            )
            .is_ok()
        {
            return Ok(existing.local_endpoint.clone());
        }

        let servers_file = self.v2_store_dir_for_ws(ws_id)?.join("servers.json");
        let (target, auth) = self.resolve_workflow_remote_target(&servers_file, target_host)?;
        let (local_endpoint, local_addr, task) =
            open_ssh_local_forward(&target, &auth, remote_port).await?;
        if let Ok(mut map) = active_runner_tunnels().lock() {
            map.insert(
                key,
                ActiveSshRunnerTunnel {
                    local_endpoint: local_endpoint.clone(),
                    local_addr,
                    task,
                },
            );
        }
        Ok(local_endpoint)
    }

    async fn resolve_runner_connection(
        &self,
        ws_id: &str,
        target_host: &str,
    ) -> Result<(String, Option<String>), CommandError> {
        if target_host.starts_with("http://") || target_host.starts_with("https://") {
            validate_outbound_url(target_host, UrlPolicy::ExplicitLocalOrLanAllowed)
                .map_err(engine_err_to_cmd)?;
            let tok = self
                .effective_secrets()
                .get(WORKFLOW_RUNNERS_SECRET_NS, ws_id, target_host)
                .ok()
                .flatten();
            return Ok((target_host.to_string(), tok));
        }
        let entries = self.load_runner_entries(ws_id)?;
        let entry = entries
            .into_iter()
            .find(|e| e.target_host == target_host || e.container_id == target_host)
            .ok_or_else(|| {
                wf_err(
                    ErrorCode::EnvUnavailable,
                    format!("未找到远程 workflow-runner `{target_host}` 部署记录"),
                    "请先执行 workflow.runner.deploy 部署远程执行器容器。",
                )
            })?;
        let endpoint = if let (Some(ssh_host), Some(remote_port)) =
            (entry.ssh_target_host.as_deref(), entry.remote_port)
        {
            self.ensure_ssh_runner_tunnel(ws_id, ssh_host, remote_port)
                .await?
        } else {
            validate_outbound_url(&entry.endpoint, UrlPolicy::ExplicitLocalOrLanAllowed)
                .map_err(engine_err_to_cmd)?;
            entry.endpoint
        };
        let tok = self
            .effective_secrets()
            .get(WORKFLOW_RUNNERS_SECRET_NS, ws_id, &entry.target_host)
            .ok()
            .flatten();
        Ok((endpoint, tok))
    }

    #[allow(clippy::too_many_arguments)]
    async fn dispatch_run_to_remote_runner(
        &self,
        ws_id: &str,
        target_host: &str,
        wf: &WorkflowDefinition,
        inputs: &Value,
        trigger_kind: &str,
        byo_specs: &[ByoModelRuntimeSpec],
        run_id: &str,
        definition_sha256: Option<&str>,
        revision_id: Option<&str>,
        async_mode: bool,
    ) -> Result<(WorkflowRunRecord, Option<String>), CommandError> {
        let (endpoint, token_opt) = self.resolve_runner_connection(ws_id, target_host).await?;
        let tok = token_opt.filter(|s| !s.trim().is_empty()).ok_or_else(|| {
            wf_err(
                ErrorCode::AuthScopeViolation,
                format!("远程 workflow-runner `{target_host}` 缺少鉴权令牌"),
                "请重新部署并配置 auth_token。",
            )
        })?;
        let url_raw = if async_mode {
            format!("{}/v1/runs/execute?async_mode=true", endpoint.trim_end_matches('/'))
        } else {
            format!("{}/v1/runs/execute", endpoint.trim_end_matches('/'))
        };
        let url = validate_outbound_url(&url_raw, UrlPolicy::ExplicitLocalOrLanAllowed)
            .map_err(engine_err_to_cmd)?;
        let client = build_ssrf_safe_http_client(300).map_err(engine_err_to_cmd)?;

        // C-04.3: Resolve active workspace org bearer token + enrich AppDataConnection / Skill nodes
        // for remote runner execution without persisting secrets!
        let reg_opt = self.load_fade_registry().ok();
        let ws_opt = reg_opt
            .as_ref()
            .and_then(|r| r.workspaces.iter().find(|w| w.workspace_id == ws_id).cloned());
        let org_auth_bearer: Option<String> = if ws_opt
            .as_ref()
            .is_some_and(|w| w.workspace_type == FadeWorkspaceType::Organization)
        {
            reg_opt
                .as_ref()
                .and_then(|r| r.org_tokens.get(ws_id).cloned())
                .or_else(|| {
                    self.effective_secrets()
                        .get_membership_secret(ws_id, "org_bearer_token")
                        .ok()
                        .flatten()
                })
                .filter(|s| !s.trim().is_empty())
        } else {
            None
        };

        let part_opt = self.load_workspace_partition(ws_id).ok();
        let mut enriched_wf = wf.clone();
        let mut runtime_data_connections: Vec<RuntimeDataConnectionSpec> = Vec::new();

        for node in &mut enriched_wf.nodes {
            match node.kind {
                WorkflowNodeKind::AppDataConnection => {
                    let conn_id_opt = node
                        .config
                        .get("connection_id")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string);
                    if let (Some(conn_id), Some(part)) = (conn_id_opt, part_opt.as_ref())
                        && let Some(app) = part.applications.iter().find(|a| {
                            a.app_id == conn_id
                                || a.data_connection_spec
                                    .as_ref()
                                    .and_then(|s| s.org_connection_id.as_deref())
                                    == Some(conn_id.as_str())
                        })
                        && let Some(ref spec) = app.data_connection_spec
                    {
                        if spec.source_scope == "org_gateway" || spec.org_connection_id.is_some() {
                            if let Some(obj) = node.config.as_object_mut() {
                                if let Some(ref org_cid) = spec.org_connection_id
                                    && !org_cid.trim().is_empty()
                                {
                                    obj.insert("org_connection_id".to_string(), json!(org_cid));
                                }
                                if !obj.contains_key("org_server_url")
                                    && let Some(org_url) = ws_opt
                                        .as_ref()
                                        .and_then(|w| w.org_server_url.as_deref())
                                        .filter(|s| !s.trim().is_empty())
                                {
                                    obj.insert("org_server_url".to_string(), json!(org_url));
                                }
                            }
                        } else if spec.transport_kind == "official_remote_http"
                            && let Some(ref ep) = spec.endpoint_url
                            && !ep.trim().is_empty()
                        {
                            let secret_tok = spec
                                .credential_ref
                                .as_deref()
                                .and_then(|cref| {
                                    self.effective_secrets()
                                        .get("__data_connections__", ws_id, cref)
                                        .ok()
                                        .flatten()
                                })
                                .unwrap_or_default();
                            if !runtime_data_connections
                                .iter()
                                .any(|d| d.connection_id == conn_id)
                            {
                                runtime_data_connections.push(RuntimeDataConnectionSpec {
                                    connection_id: conn_id,
                                    platform_id: spec.platform_id.clone(),
                                    endpoint_url: ep.trim().to_string(),
                                    auth_mode: spec.auth_mode.clone(),
                                    secret_token: secret_tok,
                                    granted_scopes: spec.granted_scopes.clone(),
                                });
                            }
                        }
                    }
                }
                WorkflowNodeKind::Skill => {
                    if node.config.get("skill_markdown").is_none()
                        && let Some(sid) = node
                            .config
                            .get("skill_id")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_string)
                        && let Some((sk_name, sk_md)) =
                            self.lookup_installed_skill_markdown(ws_id, &sid)
                        && let Some(obj) = node.config.as_object_mut()
                    {
                        obj.insert("skill_name".to_string(), json!(sk_name));
                        obj.insert("skill_markdown".to_string(), json!(sk_md));
                    }
                }
                _ => {}
            }
        }

        let body = json!({
            "workflow": enriched_wf,
            "inputs": inputs,
            "trigger_kind": trigger_kind,
            "byo_models": byo_specs,
            "runtime_data_connections": runtime_data_connections,
            "org_auth_bearer": org_auth_bearer,
            "run_id": run_id,
            "definition_sha256": definition_sha256,
            "revision_id": revision_id,
        });
        let resp = client
            .post(url)
            .bearer_auth(&tok)
            .json(&body)
            .send()
            .await
            .map_err(|e| wf_err(ErrorCode::EnvUnavailable, format!("连接远程 runner 失败: {e}"), ""))?;
        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let err_txt = resp.text().await.unwrap_or_default();
            let code = if status == 503 {
                ErrorCode::EnvUnavailable
            } else {
                ErrorCode::InternalError
            };
            return Err(wf_err(
                code,
                format!("远程 workflow-runner 返回 HTTP {status}: {err_txt}"),
                "",
            ));
        }
        let body_val: Value = resp.json().await.map_err(|e| {
            wf_err(
                ErrorCode::ValidationFailed,
                format!("解析远程 runner 执行结果失败: {e}"),
                "",
            )
        })?;
        let warning = body_val
            .get("persistence_warning")
            .and_then(Value::as_str)
            .map(ToString::to_string);
        let rec: WorkflowRunRecord = serde_json::from_value(body_val).map_err(|e| {
            wf_err(
                ErrorCode::ValidationFailed,
                format!("解析远程 runner WorkflowRunRecord 失败: {e}"),
                "",
            )
        })?;
        Ok((rec, warning))
    }

    async fn fetch_remote_run_status(
        &self,
        ws_id: &str,
        target_host: &str,
        run_id: &str,
    ) -> Result<(WorkflowRunRecord, Option<String>), CommandError> {
        let (endpoint, token_opt) = self.resolve_runner_connection(ws_id, target_host).await?;
        let url_raw = format!("{}/v1/runs/{run_id}", endpoint.trim_end_matches('/'));
        let url = validate_outbound_url(&url_raw, UrlPolicy::ExplicitLocalOrLanAllowed)
            .map_err(engine_err_to_cmd)?;
        let client = build_ssrf_safe_http_client(5).map_err(engine_err_to_cmd)?;
        let mut req = client.get(url);
        if let Some(tok) = token_opt.filter(|s| !s.trim().is_empty()) {
            req = req.bearer_auth(tok);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| wf_err(ErrorCode::EnvUnavailable, format!("查询远端 runner 状态失败: {e}"), ""))?;
        if !resp.status().is_success() {
            return Err(wf_err(
                ErrorCode::EnvUnavailable,
                format!("远端 runner 返回 HTTP {}", resp.status().as_u16()),
                "",
            ));
        }
        let val: Value = resp.json().await.map_err(|e| {
            wf_err(ErrorCode::ValidationFailed, format!("解析远端状态失败: {e}"), "")
        })?;
        let warning = val
            .get("persistence_warning")
            .and_then(Value::as_str)
            .map(ToString::to_string);
        let rec: WorkflowRunRecord = serde_json::from_value(val).map_err(|e| {
            wf_err(ErrorCode::ValidationFailed, format!("解析远端记录失败: {e}"), "")
        })?;
        Ok((rec, warning))
    }

    async fn poll_remote_workflow_run_until_terminal(
        &self,
        ws_id: &str,
        target_host: &str,
        run_id: &str,
    ) {
        let mut delay_ms = 150u64;
        for _ in 0..1200 {
            if let Ok(Some(local_rec)) = self.index.get_workflow_run(run_id)
                && is_terminal_workflow_status(&local_rec.status)
            {
                return;
            }
            match self.fetch_remote_run_status(ws_id, target_host, run_id).await {
                Ok((mut remote_rec, _warning)) => {
                    remote_rec.workspace_id = ws_id.to_string();
                    remote_rec.target_execution_host = target_host.to_string();
                    let local_status = self
                        .index
                        .get_workflow_run(run_id)
                        .ok()
                        .flatten()
                        .map(|r| r.status)
                        .unwrap_or_default();
                    if is_terminal_workflow_status(&remote_rec.status) {
                        let _ = self.index.update_workflow_run_if_not_terminal(&remote_rec);
                        return;
                    }
                    if local_status != "cancel_pending_reconcile" {
                        let _ = self.index.update_workflow_run_if_not_terminal(&remote_rec);
                    }
                    delay_ms = 150;
                }
                Err(_) => {
                    delay_ms = (delay_ms * 2).min(1500);
                }
            }
            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
        }
    }

    async fn send_remote_cancel_request(
        &self,
        ws_id: &str,
        target_host: &str,
        run_id: &str,
    ) -> RemoteCancelOutcome {
        let (endpoint, token_opt) = match self.resolve_runner_connection(ws_id, target_host).await {
            Ok(conn) => conn,
            Err(e) => return RemoteCancelOutcome::UnreachablePendingReconcile(e.message),
        };
        let url_raw = format!("{}/v1/runs/{run_id}/cancel", endpoint.trim_end_matches('/'));
        let url = match validate_outbound_url(&url_raw, UrlPolicy::ExplicitLocalOrLanAllowed) {
            Ok(u) => u,
            Err(e) => return RemoteCancelOutcome::UnreachablePendingReconcile(e.to_string()),
        };
        let client = match build_ssrf_safe_http_client(5) {
            Ok(c) => c,
            Err(e) => return RemoteCancelOutcome::UnreachablePendingReconcile(e.to_string()),
        };
        let mut req = client.post(url);
        if let Some(tok) = token_opt.filter(|s| !s.trim().is_empty()) {
            req = req.bearer_auth(tok);
        }
        let resp = match req.send().await {
            Ok(r) => r,
            Err(e) => {
                return RemoteCancelOutcome::UnreachablePendingReconcile(format!(
                    "remote runner cancel request failed: {e}"
                ));
            }
        };
        let status = resp.status();
        if status.is_server_error() || !status.is_success() {
            let txt = resp.text().await.unwrap_or_default();
            return RemoteCancelOutcome::UnreachablePendingReconcile(format!(
                "remote runner cancel returned HTTP {}: {}",
                status.as_u16(),
                txt
            ));
        }
        let body_val: Value = match resp.json().await {
            Ok(v) => v,
            Err(e) => {
                return RemoteCancelOutcome::UnreachablePendingReconcile(format!(
                    "remote runner cancel returned unreadable JSON: {e}"
                ));
            }
        };
        let remote_status = body_val
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let rec_opt: Option<WorkflowRunRecord> = serde_json::from_value(body_val).ok();
        let Some(rec) = rec_opt else {
            return RemoteCancelOutcome::UnreachablePendingReconcile(format!(
                "remote runner cancel response missing valid WorkflowRunRecord (status='{remote_status}')"
            ));
        };
        match remote_status.as_str() {
            "cancelled" => RemoteCancelOutcome::ConfirmedCancelled(rec),
            "succeeded" | "failed" => RemoteCancelOutcome::AlreadyTerminal(rec),
            "cancelling" => RemoteCancelOutcome::Cancelling(rec),
            _ => RemoteCancelOutcome::UnreachablePendingReconcile(format!(
                "remote runner cancel returned non-confirmed status '{remote_status}'"
            )),
        }
    }

    fn resolve_workflow_remote_target(
        &self,
        servers_file: &Path,
        server_id: &str,
    ) -> Result<(StoredRemoteTarget, ResolvedTargetAuth), CommandError> {
        let clean_sid = server_id.trim();
        let targets_store = load_targets_store(&self.profile.data_dir)
            .map_err(crate::remote_err_to_cmd_err)?;
        let is_pinned_ssh = |t: &StoredRemoteTarget| {
            t.connection_kind == "ssh"
                && t.ssh_config.as_ref().is_some_and(|s| {
                    s.enabled
                        && s.host_key_sha256
                            .as_deref()
                            .is_some_and(|fp| !fp.trim().is_empty())
                })
                && !t.host.trim().is_empty()
        };
        let target = if let Some(direct) = targets_store
            .targets
            .iter()
            .find(|t| t.target_id == clean_sid && is_pinned_ssh(t))
        {
            direct.clone()
        } else {
            let servers: Vec<RemoteServerRecord> = if servers_file.is_file() {
                fs::read_to_string(servers_file)
                    .ok()
                    .and_then(|s| serde_json::from_str(&s).ok())
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            let srv = servers
                .iter()
                .find(|s| s.server_id == clean_sid)
                .ok_or_else(|| {
                    wf_err(
                        ErrorCode::InvalidParams,
                        format!("指定的远程服务器 `{clean_sid}` 不存在或未完成 SSH 指纹钉扎"),
                        "请先在服务器/远程目标管理中登记并完成 SSH host key 钉扎。",
                    )
                })?;
            let linked_id = srv
                .credential_ref
                .as_deref()
                .and_then(|r| r.strip_prefix("keyring:"))
                .map(str::trim)
                .filter(|s| !s.is_empty());
            targets_store
                .targets
                .iter()
                .find(|t| {
                    is_pinned_ssh(t)
                        && (linked_id == Some(t.target_id.as_str())
                            || (t.host.trim() == srv.host.trim()
                                && t.ssh_config
                                    .as_ref()
                                    .map(|s| if s.port > 0 { s.port } else { t.port })
                                    .unwrap_or(t.port)
                                    == srv.port))
                })
                .cloned()
                .ok_or_else(|| {
                    wf_err(
                        ErrorCode::RemoteHostKeyMismatch,
                        format!("服务器 `{clean_sid}` 未完成 SSH 指纹钉扎或钥匙串凭据登记"),
                        "请先完成 SSH host key 指纹确认。",
                    )
                })?
        };
        let auth = load_target_auth(&self.effective_secrets(), &target.target_id)
            .map_err(crate::remote_err_to_cmd_err)?;
        Ok((target, auth))
    }

    async fn deploy_workflow_runner(
        &self,
        ws_id: &str,
        req: &WorkflowRunnerDeployReq,
    ) -> Result<WorkflowRunnerDeployResult, CommandError> {
        let target_host = req.target_host_id.trim();
        if target_host.is_empty() {
            return Err(wf_err(ErrorCode::InvalidParams, "target_host_id 不能为空", ""));
        }
        let port = req.host_port.unwrap_or(19100);
        let image = DEFAULT_RUNNER_IMAGE;

        let token = generate_random_hex_token()?;
        self.effective_secrets()
            .set(WORKFLOW_RUNNERS_SECRET_NS, ws_id, target_host, &token)
            .map_err(|e| wf_err(ErrorCode::VaultLocked, e.to_string(), ""))?;

        let raw_name = req
            .runner_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(|| {
                format!(
                    "wpmmcc-wf-runner-{}",
                    ws_id
                        .chars()
                        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
                        .take(20)
                        .collect::<String>()
                )
            });
        let container_name = validate_safe_id(&raw_name, "runner_name")?;

        let (container_id, endpoint, ssh_target_host, remote_port) =
            if target_host == "local" || target_host == "localhost" {
                let docker_bin =
                    wpmmcc_env_providers::process_mgr::detect_binary_in_path("docker", &BTreeMap::new())
                        .or_else(|| {
                            wpmmcc_env_providers::process_mgr::detect_binary_in_path(
                                "podman",
                                &BTreeMap::new(),
                            )
                        })
                        .ok_or_else(|| {
                            wf_err(
                                ErrorCode::RemoteDockerMissing,
                                "未检测到本机 docker 或 podman CLI",
                                "请安装并启动 Docker / OrbStack / Podman 后重试。",
                            )
                        })?;

                let runner_ctx = self.build_v2_env_context(
                    &self.profile.data_dir.join("workflow-runner"),
                    "workflow_runner",
                );
                wpmmcc_env_providers::ensure_local_docker_image_smart(
                    &docker_bin,
                    &runner_ctx,
                    image,
                    None,
                    Duration::from_secs(180),
                )
                .await
                .map_err(|e| wf_err(ErrorCode::EnvUnavailable, format!("本机智能拉取 runner 镜像失败: {e}"), ""))?;

                let port_map = format!("127.0.0.1:{port}:19100");
                let secret_dir = self.profile.data_dir.join("workflow-runner").join("secrets");
                fs::create_dir_all(&secret_dir).map_err(|e| {
                    wf_err(ErrorCode::InternalError, format!("创建 runner 凭据目录失败: {e}"), "")
                })?;
                let host_token_file = secret_dir.join(format!("{container_name}.token"));
                wpmmcc_pm_engine::fs_atomic::atomic_write_bytes_with_options(
                    &host_token_file,
                    token.as_bytes(),
                    &atomic_opts_0600(),
                )
                .map_err(|e| {
                    wf_err(ErrorCode::InternalError, format!("写入 0600 runner 凭据文件失败: {e}"), "")
                })?;

                let mut cmd = tokio::process::Command::new(&docker_bin);
                wpmmcc_env_providers::process_mgr::sanitize_local_docker_child_env(
                    &mut cmd,
                    &BTreeMap::new(),
                );
                cmd.args(["rm", "-f", &container_name]);
                let _ = cmd.output().await;

                let run_args = build_workflow_runner_docker_args(
                    &container_name,
                    &port_map,
                    &host_token_file.to_string_lossy(),
                    image,
                );
                let mut run_cmd = tokio::process::Command::new(&docker_bin);
                wpmmcc_env_providers::process_mgr::sanitize_local_docker_child_env(
                    &mut run_cmd,
                    &BTreeMap::new(),
                );
                run_cmd.args(&run_args);
                let out = run_cmd.output().await.map_err(|e| {
                    wf_err(ErrorCode::EnvUnavailable, format!("启动本机 runner 容器失败: {e}"), "")
                })?;
                if !out.status.success() {
                    return Err(wf_err(
                        ErrorCode::EnvUnavailable,
                        format!(
                            "本机 runner 容器部署失败: {}",
                            String::from_utf8_lossy(&out.stderr).trim()
                        ),
                        "",
                    ));
                }
                let cid = String::from_utf8_lossy(&out.stdout).trim().to_string();
                (cid, format!("http://127.0.0.1:{port}"), None, None)
            } else {
                let servers_file = self.v2_store_dir_for_ws(ws_id)?.join("servers.json");
                let (target, auth) = self.resolve_workflow_remote_target(&servers_file, target_host)?;
                let mut sess = SshClientSession::connect(&target, &auth).await.map_err(|e| {
                    wf_err(ErrorCode::RemoteAuthFailed, format!("SSH 连接失败: {e}"), "")
                })?;
                let mirror_preset = self.profile.effective_mirror_preset();
                let mirrors_override = self.profile.mirrors_override_path();
                let intranet_mirror = std::env::var("WPMMCC_INTRANET_DOCKER_MIRROR").ok();
                wpmmcc_remote_deploy::image_pull::ensure_remote_images_smart(
                    &mut sess,
                    &target,
                    &auth,
                    &[image.to_string()],
                    &mirror_preset,
                    Some(&mirrors_override),
                    intranet_mirror.as_deref(),
                    true,
                )
                .await
                .map_err(|e| {
                    wf_err(ErrorCode::EnvUnavailable, format!("远程智能拉取 runner 镜像失败: {e}"), "")
                })?;
                let remote_secret_dir = format!("/opt/wpmmcc/runners/{container_name}");
                let remote_token_file = format!("{remote_secret_dir}/runner_auth_token");
                sess.ensure_remote_dir(&remote_secret_dir, Some(&auth))
                    .await
                    .map_err(|e| wf_err(ErrorCode::EnvUnavailable, format!("创建远端 runner 凭据目录失败: {e}"), ""))?;
                sess.sftp_write_file(&remote_token_file, token.as_bytes())
                    .await
                    .map_err(|e| wf_err(ErrorCode::EnvUnavailable, format!("写入远端 runner 凭据文件失败: {e}"), ""))?;
                let port_map = format!("127.0.0.1:{port}:19100");
                let run_args = build_workflow_runner_docker_args(
                    &container_name,
                    &port_map,
                    &remote_token_file,
                    image,
                );
                let quoted_args: Vec<String> =
                    run_args.iter().map(|a| shell_single_quote(a)).collect();
                let remote_cmd = format!(
                    "chmod 600 {tok_file} && (docker rm -f {name} >/dev/null 2>&1 || true) && docker {args}",
                    tok_file = shell_single_quote(&remote_token_file),
                    name = shell_single_quote(&container_name),
                    args = quoted_args.join(" "),
                );
                let out = sess.exec_redacted(&remote_cmd, Some(&auth)).await.map_err(|e| {
                    wf_err(ErrorCode::EnvUnavailable, format!("远程部署 runner 失败: {e}"), "")
                })?;
                if out.exit_code != 0 {
                    return Err(wf_err(
                        ErrorCode::EnvUnavailable,
                        format!("远程 docker run 失败: {}", out.stderr.trim()),
                        "",
                    ));
                }
                let cid = out.stdout.trim().to_string();
                sess.close().await;
                // Establish pinned-host-key SSH local forward (`127.0.0.1:<ephemeral> -> 127.0.0.1:<port>`).
                let tunnel_ep = self.ensure_ssh_runner_tunnel(ws_id, target_host, port).await?;
                (cid, tunnel_ep, Some(target_host.to_string()), Some(port))
            };

        let healthy = if let Ok(url) =
            validate_outbound_url(&format!("{endpoint}/healthz"), UrlPolicy::ExplicitLocalOrLanAllowed)
            && let Ok(client) = build_ssrf_safe_http_client(5)
            && let Ok(resp) = client.get(url).send().await
        {
            resp.status().is_success()
        } else {
            false
        };

        let mut entries = self.load_runner_entries(ws_id)?;
        entries.retain(|e| e.target_host != target_host);
        entries.push(WorkflowRunnerEndpointEntry {
            target_host: target_host.to_string(),
            container_id: container_id.clone(),
            endpoint: endpoint.clone(),
            ssh_target_host,
            remote_port,
            auth_configured: true,
            updated_at: Utc::now().to_rfc3339(),
        });
        let path = self.runners_file_path(ws_id)?;
        atomic_write_json_with_options(&path, &entries, &atomic_opts_0600()).map_err(|e| {
            wf_err(ErrorCode::InternalError, format!("写入 runner 元数据失败: {e}"), "")
        })?;

        Ok(WorkflowRunnerDeployResult {
            ok: true,
            runner_id: container_name,
            target_host_id: target_host.to_string(),
            endpoint_url: endpoint,
            container_id: if container_id.is_empty() {
                None
            } else {
                Some(container_id)
            },
            status: if healthy {
                "healthy".to_string()
            } else {
                "deployed".to_string()
            },
        })
    }
}

/// Build hardened `docker run` arguments for the workflow runner (`T2-13` / REQ-42):
/// - Mounts `0600` auth token file read-only at `/run/secrets/runner_auth_token` (NEVER plaintext `-e ...AUTH_TOKEN=...`)
/// - Configures `--restart unless-stopped` and a persistent named data volume
/// - Drops all Linux capabilities and sets `no-new-privileges:true`
pub fn build_workflow_runner_docker_args(
    container_name: &str,
    port_map: &str,
    host_token_file: &str,
    image: &str,
) -> Vec<String> {
    vec![
        "run".to_string(),
        "-d".to_string(),
        "--name".to_string(),
        container_name.to_string(),
        "--restart".to_string(),
        "unless-stopped".to_string(),
        "--security-opt".to_string(),
        "no-new-privileges:true".to_string(),
        "--cap-drop".to_string(),
        "ALL".to_string(),
        "-p".to_string(),
        port_map.to_string(),
        "-v".to_string(),
        format!("{host_token_file}:/run/secrets/runner_auth_token:ro"),
        "-v".to_string(),
        format!("{container_name}-data:/var/lib/wpmmcc-runner"),
        "-e".to_string(),
        "WPMMCC_WORKFLOW_RUNNER_AUTH_TOKEN_FILE=/run/secrets/runner_auth_token".to_string(),
        image.to_string(),
    ]
}

fn build_host_asset_envelope(ws: &FadeWorkspace, host_id: &str) -> FadeAssetEnvelope {
    FadeAssetEnvelope {
        workspace_id: ws.workspace_id.clone(),
        workspace_type: ws.workspace_type,
        organization_id: ws.organization_id.clone(),
        asset_type: FadeAssetType::HostServer,
        asset_id: host_id.to_string(),
        display_name: host_id.to_string(),
        owner_id: ws
            .organization_id
            .clone()
            .unwrap_or_else(|| "local_owner".to_string()),
        created_by: ws
            .active_member_id
            .clone()
            .unwrap_or_else(|| "local_user".to_string()),
        policy_version: ws.policy_version,
        host_id: Some(host_id.to_string()),
        remote_only: false,
        export_allowed: false,
        created_at: ws.updated_at.clone(),
        updated_at: ws.updated_at.clone(),
    }
}

struct TunnelHostKeyHandler {
    expected_sha256: String,
    mismatched: std::sync::Arc<std::sync::Mutex<Option<(String, String)>>>,
}

impl client::Handler for TunnelHostKeyHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let fp = match server_public_key {
            PublicKeyOrCertificate::PublicKey { key, .. } => {
                key.fingerprint(HashAlg::Sha256).to_string()
            }
            PublicKeyOrCertificate::Certificate(cert) => {
                cert.public_key().fingerprint(HashAlg::Sha256).to_string()
            }
        };
        if self.expected_sha256.trim() != fp {
            if let Ok(mut g) = self.mismatched.lock() {
                *g = Some((self.expected_sha256.clone(), fp));
            }
            return Ok(false);
        }
        Ok(true)
    }
}

async fn open_ssh_local_forward(
    target: &StoredRemoteTarget,
    auth: &ResolvedTargetAuth,
    remote_port: u16,
) -> Result<(String, std::net::SocketAddr, tokio::task::JoinHandle<()>), CommandError> {
    let ssh_cfg = target.ssh_config.as_ref().ok_or_else(|| {
        wf_err(
            ErrorCode::InvalidParams,
            format!("远程目标 `{}` 缺少 SSH 配置", target.target_id),
            "",
        )
    })?;
    let expected_pin = ssh_cfg
        .host_key_sha256
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            wf_err(
                ErrorCode::RemoteHostKeyMismatch,
                format!("远程目标 `{}` 未钉扎 SSH HostKey 指纹，拒绝建立隧道", target.target_id),
                "",
            )
        })?
        .to_string();
    let ssh_port = if ssh_cfg.port > 0 {
        ssh_cfg.port
    } else {
        target.port
    };
    let mismatched = std::sync::Arc::new(std::sync::Mutex::new(None));
    let handler = TunnelHostKeyHandler {
        expected_sha256: expected_pin,
        mismatched: std::sync::Arc::clone(&mismatched),
    };
    let cfg = std::sync::Arc::new(client::Config {
        inactivity_timeout: Some(Duration::from_secs(300)),
        keepalive_interval: Some(Duration::from_secs(15)),
        keepalive_max: 6,
        ..Default::default()
    });
    let mut handle = tokio::time::timeout(
        Duration::from_secs(12),
        client::connect(cfg, (target.host.as_str(), ssh_port), handler),
    )
    .await
    .map_err(|_| wf_err(ErrorCode::EnvUnavailable, "SSH 隧道连接超时", ""))?
    .map_err(|e| {
        if let Ok(g) = mismatched.lock()
            && let Some((exp, got)) = g.as_ref()
        {
            return wf_err(
                ErrorCode::RemoteHostKeyMismatch,
                format!("SSH 指纹不匹配: 预期 {exp}，实际 {got}"),
                "",
            );
        }
        wf_err(ErrorCode::RemoteAuthFailed, format!("SSH 隧道连接失败: {e}"), "")
    })?;

    let mut authed = false;
    if let Some(ref pem) = auth.ssh_privkey {
        let kp = decode_secret_key(pem, auth.ssh_passphrase.as_deref()).map_err(|e| {
            wf_err(ErrorCode::RemoteAuthFailed, format!("解析 SSH 私钥失败: {e}"), "")
        })?;
        let rsa_hash = handle
            .best_supported_rsa_hash()
            .await
            .ok()
            .flatten()
            .flatten();
        authed = handle
            .authenticate_publickey(
                &ssh_cfg.username,
                PrivateKeyWithHashAlg::new(std::sync::Arc::new(kp), rsa_hash),
            )
            .await
            .map_err(|e| wf_err(ErrorCode::RemoteAuthFailed, e.to_string(), ""))?
            .success();
    }
    if !authed && let Some(ref pw) = auth.ssh_password {
        authed = handle
            .authenticate_password(&ssh_cfg.username, pw)
            .await
            .map_err(|e| wf_err(ErrorCode::RemoteAuthFailed, e.to_string(), ""))?
            .success();
    }
    if !authed {
        let _ = handle.disconnect(Disconnect::ByApplication, "", "en").await;
        return Err(wf_err(ErrorCode::RemoteAuthFailed, "SSH 隧道认证失败", ""));
    }

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.map_err(|e| {
        wf_err(ErrorCode::EnvUnavailable, format!("绑定本地隧道端口失败: {e}"), "")
    })?;
    let local_addr = listener.local_addr().map_err(|e| {
        wf_err(ErrorCode::EnvUnavailable, format!("获取本地隧道端口失败: {e}"), "")
    })?;
    let local_endpoint = format!("http://127.0.0.1:{}", local_addr.port());

    let shared_handle = std::sync::Arc::new(handle);
    let task = tokio::spawn(async move {
        while let Ok((mut tcp_stream, peer_addr)) = listener.accept().await {
            let h = std::sync::Arc::clone(&shared_handle);
            tokio::spawn(async move {
                if let Ok(ch) = h
                    .channel_open_direct_tcpip(
                        "127.0.0.1",
                        u32::from(remote_port),
                        "127.0.0.1",
                        u32::from(peer_addr.port()),
                    )
                    .await
                {
                    let mut ssh_stream = ch.into_stream();
                    let _ = tokio::io::copy_bidirectional(&mut tcp_stream, &mut ssh_stream).await;
                }
            });
        }
    });

    Ok((local_endpoint, local_addr, task))
}

pub(crate) fn workflow_schedules_store_lock(store_path: &Path) -> Arc<Mutex<()>> {
    static LOCKS: OnceLock<Mutex<HashMap<PathBuf, Arc<Mutex<()>>>>> = OnceLock::new();
    let map = LOCKS.get_or_init(|| Mutex::new(HashMap::new()));
    let key = if let Some(parent) = store_path.parent()
        && let Some(file_name) = store_path.file_name()
    {
        let _ = fs::create_dir_all(parent);
        let canon_parent = fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
        canon_parent.join(file_name)
    } else {
        fs::canonicalize(store_path).unwrap_or_else(|_| store_path.to_path_buf())
    };
    let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
    guard
        .entry(key)
        .or_insert_with(|| Arc::new(Mutex::new(())))
        .clone()
}

impl CommandBus {
    /// Path to persistent cron schedule store (`REQ-44`).
    pub fn workflow_schedules_path(&self) -> PathBuf {
        self.profile.data_dir.join("workflow-schedules.json")
    }

    fn sync_workflow_cron_schedules_on_save(
        &self,
        ws_id: &str,
        workflow_id: &str,
        revision_id: &str,
        specs: &[ExtractedCronSpec],
    ) -> Result<(), CommandError> {
        let store_path = self.workflow_schedules_path();
        if specs.is_empty() && !store_path.is_file() {
            return Ok(());
        }
        let store_lock = workflow_schedules_store_lock(&store_path);
        let _guard = store_lock.lock().unwrap_or_else(|e| e.into_inner());
        let now = Utc::now();
        let mut sched =
            wpmmcc_workflow_engine::scheduler::PersistentWorkflowScheduler::load(store_path)
                .map_err(|e| wf_err(ErrorCode::InternalError, e, ""))?;
        let mut active_ids = Vec::new();
        for spec in specs {
            if spec.enabled {
                sched
                    .upsert_schedule(
                        spec.schedule_id.clone(),
                        ws_id.to_string(),
                        String::new(),
                        workflow_id.to_string(),
                        revision_id.to_string(),
                        &spec.cron_expr,
                        &spec.timezone,
                        spec.misfire_policy,
                        spec.concurrency_policy,
                        true,
                        now,
                    )
                    .map_err(|e| wf_err(ErrorCode::ValidationFailed, e, ""))?;
                active_ids.push(spec.schedule_id.clone());
            }
        }
        sched
            .retain_workflow_schedules(ws_id, workflow_id, &active_ids)
            .map_err(|e| wf_err(ErrorCode::InternalError, e, ""))?;
        Ok(())
    }

    fn remove_workflow_cron_schedules_on_delete(
        &self,
        ws_id: &str,
        workflow_id: &str,
    ) -> Result<(), CommandError> {
        let store_path = self.workflow_schedules_path();
        if !store_path.is_file() {
            return Ok(());
        }
        let store_lock = workflow_schedules_store_lock(&store_path);
        let _guard = store_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut sched =
            wpmmcc_workflow_engine::scheduler::PersistentWorkflowScheduler::load(store_path)
                .map_err(|e| wf_err(ErrorCode::InternalError, e, ""))?;
        sched
            .remove_workflow_schedules(ws_id, workflow_id)
            .map_err(|e| wf_err(ErrorCode::InternalError, e, ""))?;
        Ok(())
    }

    /// Purge all persistent cron schedules belonging to `ws_id` from the global
    /// `workflow-schedules.json` store (used during 5-step org revocation / leave_org, `R2-FIX-04`).
    pub(crate) fn remove_workspace_cron_schedules(&self, ws_id: &str) -> Result<usize, CommandError> {
        let store_path = self.workflow_schedules_path();
        if !store_path.is_file() {
            return Ok(0);
        }
        let store_lock = workflow_schedules_store_lock(&store_path);
        let _guard = store_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut sched =
            wpmmcc_workflow_engine::scheduler::PersistentWorkflowScheduler::load(store_path)
                .map_err(|e| wf_err(ErrorCode::InternalError, e, ""))?;
        sched
            .remove_workspace_schedules(ws_id)
            .map_err(|e| wf_err(ErrorCode::InternalError, e, ""))
    }

    /// Evaluate and execute all due persistent workflow schedules (`REQ-44`).
    /// On Owner startup (`is_startup_recovery = true`), interrupted runs are reconciled honestly
    /// without fabricating fake success, and downtime misfires follow each schedule's policy.
    pub async fn run_due_scheduled_workflows(
        &self,
        now_utc: chrono::DateTime<Utc>,
        is_startup_recovery: bool,
    ) -> Result<usize, CommandError> {
        let store_path = self.workflow_schedules_path();
        if !store_path.is_file() {
            return Ok(0);
        }
        // D19 / DEFECT-R2-04: Pause any Organization schedules whose workspace is currently
        // expired/revoked/disconnected BEFORE evaluating due slots.
        if let Ok(reg) = self.load_fade_registry() {
            self.pause_expired_or_revoked_org_schedules(&reg);
        }
        let store_lock = workflow_schedules_store_lock(&store_path);
        let mut pending: Vec<(
            wpmmcc_workflow_engine::scheduler::ScheduleDispatchDecision,
            Option<String>,
        )> = {
            let _guard = store_lock.lock().unwrap_or_else(|e| e.into_inner());
            let mut scheduler =
                wpmmcc_workflow_engine::scheduler::PersistentWorkflowScheduler::load(
                    store_path.clone(),
                )
                .map_err(|e| wf_err(ErrorCode::InternalError, e, ""))?;
            let decisions = if is_startup_recovery {
                scheduler
                    .recover_after_restart(now_utc)
                    .map_err(|e| wf_err(ErrorCode::InternalError, e, ""))?
            } else {
                scheduler
                    .tick(now_utc)
                    .map_err(|e| wf_err(ErrorCode::InternalError, e, ""))?
            };
            decisions
                .into_iter()
                .map(|dec| {
                    let ws_id = match &dec {
                        wpmmcc_workflow_engine::scheduler::ScheduleDispatchDecision::ExecuteNow {
                            schedule_id,
                            ..
                        } => scheduler
                            .get_schedule(schedule_id)
                            .map(|s| s.workspace_id.clone()),
                        _ => None,
                    };
                    (dec, ws_id)
                })
                .collect()
        };
        let mut executed = 0usize;
        let caller = CallerContext::HumanUi;

        while !pending.is_empty() {
            let batch = std::mem::take(&mut pending);
            for (dec, cached_ws_id) in batch {
                if let wpmmcc_workflow_engine::scheduler::ScheduleDispatchDecision::ExecuteNow {
                    schedule_id,
                    workflow_id,
                    run_id,
                    trigger_source,
                    scheduled_slot_rfc3339,
                    ..
                } = dec
                {
                    // Re-verify fresh schedule & workflow existence before dispatching so a
                    // concurrently deleted or disabled workflow is neither triggered nor resurrected.
                    let resolved_ws_id: Option<String> = {
                        let _guard = store_lock.lock().unwrap_or_else(|e| e.into_inner());
                        let mut scheduler =
                            wpmmcc_workflow_engine::scheduler::PersistentWorkflowScheduler::load(
                                store_path.clone(),
                            )
                            .map_err(|e| wf_err(ErrorCode::InternalError, e, ""))?;
                        let current = scheduler.get_schedule(&schedule_id).cloned();
                        let still_active = current.as_ref().is_some_and(|s| {
                            s.enabled
                                && s.workflow_id == workflow_id
                                && self
                                    .workflow_file_path(&s.workspace_id, &s.workflow_id)
                                    .is_ok_and(|p| p.is_file())
                        });
                        if !still_active {
                            if let Some(ref s) = current
                                && !self
                                    .workflow_file_path(&s.workspace_id, &s.workflow_id)
                                    .is_ok_and(|p| p.is_file())
                            {
                                let _ = scheduler
                                    .remove_workflow_schedules(&s.workspace_id, &s.workflow_id);
                            }
                            let _ = scheduler.complete_run(
                                &schedule_id,
                                &run_id,
                                "cancelled",
                                Some("调度或工作流已被并发删除或禁用".to_string()),
                                Utc::now(),
                            );
                            None
                        } else {
                            Some(
                                current
                                    .map(|s| s.workspace_id)
                                    .or(cached_ws_id)
                                    .unwrap_or_else(|| PERSONAL_WORKSPACE_ID.to_string()),
                            )
                        }
                    };
                    let Some(workspace_id) = resolved_ws_id else {
                        continue;
                    };

                    let payload = json!({
                        "schedule_id": schedule_id,
                        "scheduled_run_id": run_id,
                        "scheduled_slot_rfc3339": scheduled_slot_rfc3339,
                    });
                    let is_org_schedule =
                        !workspace_id.trim().is_empty() && workspace_id != PERSONAL_WORKSPACE_ID;
                    let env = self
                        .dispatch(
                            &caller,
                            None,
                            CommandRequest::WorkflowTrigger {
                                workflow_id: workflow_id.clone(),
                                workspace_id: Some(workspace_id.clone()),
                                inputs: payload,
                                trigger_kind: Some(if trigger_source == "manual" {
                                    "manual".to_string()
                                } else {
                                    "cron".to_string()
                                }),
                            },
                        )
                        .await;
                    executed += 1;
                    let (final_status, detail) = if env.ok {
                        ("succeeded", None)
                    } else {
                        (
                            "failed",
                            env.error.as_ref().map(|e| e.message.clone()),
                        )
                    };

                    // Reload fresh schedule store after `.await` so concurrent WorkflowSave /
                    // WorkflowDelete changes are never overwritten by a stale pre-await snapshot.
                    let _guard = store_lock.lock().unwrap_or_else(|e| e.into_inner());
                    let mut scheduler =
                        wpmmcc_workflow_engine::scheduler::PersistentWorkflowScheduler::load(
                            store_path.clone(),
                        )
                        .map_err(|e| wf_err(ErrorCode::InternalError, e, ""))?;
                    let fresh_sched = scheduler.get_schedule(&schedule_id).cloned();
                    let wf_still_exists = fresh_sched.as_ref().is_some_and(|s| {
                        s.workflow_id == workflow_id
                            && self
                                .workflow_file_path(&s.workspace_id, &s.workflow_id)
                                .is_ok_and(|p| p.is_file())
                    });
                    if !wf_still_exists {
                        if let Some(ref s) = fresh_sched
                            && !self
                                .workflow_file_path(&s.workspace_id, &s.workflow_id)
                                .is_ok_and(|p| p.is_file())
                        {
                            let _ = scheduler
                                .remove_workflow_schedules(&s.workspace_id, &s.workflow_id);
                        }
                        let _ = scheduler.complete_run(
                            &schedule_id,
                            &run_id,
                            final_status,
                            detail,
                            Utc::now(),
                        );
                        continue;
                    }
                    if is_org_schedule
                        && env
                            .error
                            .as_ref()
                            .is_some_and(|e| e.code == ErrorCode::AuthScopeViolation)
                    {
                        let _ = scheduler.disable_schedule(&schedule_id, Utc::now());
                    }
                    if let Ok(Some(next_dec)) = scheduler.complete_run(
                        &schedule_id,
                        &run_id,
                        final_status,
                        detail,
                        Utc::now(),
                    ) {
                        let next_enabled = scheduler
                            .get_schedule(&schedule_id)
                            .is_some_and(|s| s.enabled);
                        if next_enabled {
                            let next_ws = fresh_sched.map(|s| s.workspace_id);
                            pending.push((next_dec, next_ws));
                        }
                    }
                }
            }
        }
        Ok(executed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::StatusCode;
    use axum::routing::post;
    use axum::{Json, Router};
    use tokio::net::TcpListener;
    use wpmmcc_protocol::{
        FadeOrgMemberGrant, FadeOrgRole, FadeWorkspace, FadeWorkspaceType, WorkflowEdge,
        WorkflowTriggerSpec,
    };

    fn test_bus(label: &str) -> (CommandBus, PathBuf) {
        let dir = std::env::temp_dir().join(format!("wf-bus-{label}-{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&dir).unwrap();
        let bus = CommandBus::new_test_unlocked(crate::ProfileConfig::resolve_with_home(
            &dir,
            Some(label),
        ));
        (bus, dir)
    }

    fn human_caller() -> CallerContext {
        CallerContext::HumanUi
    }

    fn simple_def(id: &str, nodes: Vec<WorkflowNode>, edges: Vec<WorkflowEdge>) -> WorkflowDefinition {
        WorkflowDefinition {
            schema_version: WORKFLOW_DEFINITION_SCHEMA_VERSION,
            workflow_id: id.into(),
            workspace_id: PERSONAL_WORKSPACE_ID.into(),
            name: "Workflow".into(),
            description: String::new(),
            nodes,
            edges,
            triggers: vec![WorkflowTriggerSpec {
                trigger_id: "t1".into(),
                kind: WorkflowNodeKind::TriggerManual,
                enabled: true,
                cron_expr: None,
                webhook_path: None,
                config: json!({}),
            }],
            target_execution_host: "local".into(),
            created_at: String::new(),
            updated_at: String::new(),
        }
    }

    #[tokio::test]
    async fn workflow_crud_rejects_cycles_ssrf_and_enforces_workspace_isolation_and_fade_b04() {
        let (bus, dir) = test_bus("crud-fade");
        let caller = human_caller();

        // 1) Cycle rejected with TopologyCycleDetected
        let cyclic = simple_def(
            "wf_cycle",
            vec![
                WorkflowNode {
                    node_id: "a".into(),
                    kind: WorkflowNodeKind::TriggerManual,
                    label: "a".into(),
                    position_x: 0.0,
                    position_y: 0.0,
                    config: json!({}),
                    timeout_secs: None,
                    retry_count: 0,
                },
                WorkflowNode {
                    node_id: "b".into(),
                    kind: WorkflowNodeKind::Condition,
                    label: "b".into(),
                    position_x: 100.0,
                    position_y: 0.0,
                    config: json!({"expression": "true"}),
                    timeout_secs: None,
                    retry_count: 0,
                },
            ],
            vec![
                WorkflowEdge {
                    edge_id: "e1".into(),
                    source: "a".into(),
                    target: "b".into(),
                    source_handle: None,
                    condition_expr: None,
                },
                WorkflowEdge {
                    edge_id: "e2".into(),
                    source: "b".into(),
                    target: "a".into(),
                    source_handle: None,
                    condition_expr: None,
                },
            ],
        );
        let env = bus
            .dispatch(&caller, None, CommandRequest::WorkflowSave { definition: cyclic })
            .await;
        assert!(!env.ok);
        assert_eq!(env.error.unwrap().code, ErrorCode::TopologyCycleDetected);

        // 2) SSRF in BYO model rejected with ValidationFailed
        let ssrf_byo = bus
            .dispatch(
                &caller,
                None,
                CommandRequest::ByoModelConfigUpsert {
                    req: ByoModelConfigUpsertReq {
                        config_id: Some("bad_byo".into()),
                        name: "Bad".into(),
                        provider_kind: "openai".into(),
                        base_url: "http://169.254.169.254/latest/meta-data".into(),
                        model: "x".into(),
                        api_key: Some("sk-test-secret-123456".into()),
                        workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
                    },
                },
            )
            .await;
        assert!(!ssrf_byo.ok);
        assert_eq!(ssrf_byo.error.unwrap().code, ErrorCode::ValidationFailed);

        // 3) Valid workflow saves cleanly & enforces FADE B04 / Role checks
        let valid = simple_def(
            "wf_valid",
            vec![WorkflowNode {
                node_id: "start".into(),
                kind: WorkflowNodeKind::TriggerManual,
                label: "start".into(),
                position_x: 0.0,
                position_y: 0.0,
                config: json!({}),
                timeout_secs: None,
                retry_count: 0,
            }],
            vec![],
        );
        let saved = bus
            .dispatch(&caller, None, CommandRequest::WorkflowSave { definition: valid })
            .await;
        assert!(saved.ok, "unexpected err: {:?}", saved.error);

        // Inspect & List
        let inspected = bus
            .dispatch(
                &caller,
                None,
                CommandRequest::WorkflowInspect {
                    workflow_id: "wf_valid".into(),
                    workspace_id: None,
                },
            )
            .await;
        assert!(inspected.ok);
        assert_eq!(inspected.data.unwrap()["node_count"], json!(1));

        // Org workspace with Viewer role CANNOT manage workflows (FadeAction::WorkflowManage)
        let mut reg = bus.load_fade_registry().unwrap();
        let org_ws_id = "org_ws_ro";
        reg.workspaces.push(FadeWorkspace {
            workspace_id: org_ws_id.into(),
            workspace_type: FadeWorkspaceType::Organization,
            display_name: "Org RO".into(),
            organization_id: Some("org_1".into()),
            org_instance_id: Some("inst_1".into()),
            org_server_url: None,
            department_id: None,
            active_member_id: Some("m_viewer".into()),
            active_member_login: Some("viewer".into()),
            active_role_id: Some((FadeOrgRole::Viewer).as_str().to_string()),
            active_role_name: Some((FadeOrgRole::Viewer).display_name().to_string()),
            device_id: reg.device_id.clone(),
            connection_state: wpmmcc_protocol::FadeConnectionState::OfflineLeaseValid,
            license_state: wpmmcc_protocol::FadeLicenseState::Active,
            offline_allowed: true,
            offline_lease_expires_at: Some((Utc::now() + chrono::Duration::hours(24)).to_rfc3339()),
            policy_version: 1,
            updated_at: Utc::now().to_rfc3339(),
        });
        reg.member_grants.insert(
            org_ws_id.into(),
            FadeOrgMemberGrant {
                member_id: "m_viewer".into(),
                org_instance_id: "inst_1".into(),
                organization_id: "org_1".into(),
                login_handle: "viewer".into(),
                display_name: "Viewer".into(),
                department_id: None,
role_id: (FadeOrgRole::Viewer).as_str().to_string(),
                role_name: (FadeOrgRole::Viewer).display_name().to_string(),
                effective_actions: {
                    let __extra: Vec<wpmmcc_protocol::FadeAction> = vec![];
                    let __denied: Vec<wpmmcc_protocol::FadeAction> = vec![];
                    let mut __actions: Vec<wpmmcc_protocol::FadeAction> = (FadeOrgRole::Viewer).default_template_actions();
                    __actions.extend(__extra);
                    __actions.retain(|__a| !__denied.contains(__a));
                    __actions
                },
                status: "active".into(),
                extra_actions: vec![],
                denied_actions: vec![],
                granted_project_ids: vec![],
                export_authorized_project_ids: vec![],
                granted_host_ids: vec![],
                granted_container_ids: vec![],
                granted_app_ids: vec![],
                authorized_device_ids: vec![reg.device_id.clone()],
                policy_version: 1,
                updated_at: Utc::now().to_rfc3339(),
            },
        );
        bus.save_fade_registry(&reg).unwrap();

        let denied = bus
            .dispatch(
                &caller,
                None,
                CommandRequest::WorkflowList {
                    workspace_id: Some(org_ws_id.into()),
                    limit: None,
                    offset: None,
                },
            )
            .await;
        assert!(!denied.ok);
        assert_eq!(denied.error.unwrap().code, ErrorCode::AuthScopeViolation);

        // 4) Future schema_version (> 1) MUST fail closed on save, get, and never overwrite existing v99 file
        let mut future_wf = simple_def(
            "wf_future_v99",
            vec![WorkflowNode {
                node_id: "start".into(),
                kind: WorkflowNodeKind::TriggerManual,
                label: "start".into(),
                position_x: 0.0,
                position_y: 0.0,
                config: json!({}),
                timeout_secs: None,
                retry_count: 0,
            }],
            vec![],
        );
        future_wf.schema_version = 99;
        let future_save = bus
            .dispatch(
                &caller,
                None,
                CommandRequest::WorkflowSave {
                    definition: future_wf.clone(),
                },
            )
            .await;
        assert!(!future_save.ok);
        assert_eq!(future_save.error.unwrap().code, ErrorCode::ValidationFailed);

        // Write a pre-existing v99 workflow on disk -> WorkflowGet and v1 WorkflowSave overwrite MUST fail closed!
        let future_path = bus
            .workflow_file_path(PERSONAL_WORKSPACE_ID, "wf_future_disk")
            .unwrap();
        future_wf.workflow_id = "wf_future_disk".into();
        atomic_write_json_with_options(&future_path, &future_wf, &atomic_opts_0600()).unwrap();
        let future_get = bus
            .dispatch(
                &caller,
                None,
                CommandRequest::WorkflowGet {
                    workflow_id: "wf_future_disk".into(),
                    workspace_id: None,
                    limit: None,
                    offset: None,
                },
            )
            .await;
        assert!(!future_get.ok);
        assert_eq!(future_get.error.unwrap().code, ErrorCode::ValidationFailed);

        let overwrite_v1 = simple_def(
            "wf_future_disk",
            vec![WorkflowNode {
                node_id: "start".into(),
                kind: WorkflowNodeKind::TriggerManual,
                label: "start".into(),
                position_x: 0.0,
                position_y: 0.0,
                config: json!({}),
                timeout_secs: None,
                retry_count: 0,
            }],
            vec![],
        );
        let overwrite_res = bus
            .dispatch(
                &caller,
                None,
                CommandRequest::WorkflowSave {
                    definition: overwrite_v1,
                },
            )
            .await;
        assert!(!overwrite_res.ok);
        assert_eq!(overwrite_res.error.unwrap().code, ErrorCode::ValidationFailed);
        let disk_raw = fs::read_to_string(&future_path).unwrap();
        assert!(disk_raw.contains("\"schema_version\": 99"));

        // 5) Org granted_host_ids + Operator inspection checks (with valid signed offline lease & device)
        use base64::Engine as _;
        use ring::signature::{Ed25519KeyPair, KeyPair};
        let org_op_ws = "org_ws_op";
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let pubkey_b64 = base64::engine::general_purpose::STANDARD.encode(kp.public_key().as_ref());
        let now_rfc = Utc::now().to_rfc3339();
        let exp_rfc = (Utc::now() + chrono::Duration::hours(24)).to_rfc3339();
        let lease_payload = wpmmcc_protocol::OrgOfflineLeasePayload {
            lease_id: "lease_op_1".into(),
            org_instance_id: "inst_op".into(),
            organization_id: "org_op".into(),
            workspace_id: org_op_ws.into(),
            member_id: "m_op".into(),
            device_id: reg.device_id.clone(),
            allowed_actions: vec![FadeAction::WorkflowManage, FadeAction::WorkflowRun],
            granted_project_ids: vec![],
            granted_app_ids: vec![],
            policy_version: 1,
            issued_at: now_rfc.clone(),
            expires_at: exp_rfc.clone(),
        };
        let signed_lease =
            wpmmcc_protocol::SignedOrgOfflineLease::sign_with_keypair(lease_payload, &kp).unwrap();

        reg.workspaces.push(FadeWorkspace {
            workspace_id: org_op_ws.into(),
            workspace_type: FadeWorkspaceType::Organization,
            display_name: "Org Op".into(),
            organization_id: Some("org_op".into()),
            org_instance_id: Some("inst_op".into()),
            org_server_url: Some("offline://org-op.invalid".into()),
            department_id: None,
            active_member_id: Some("m_op".into()),
            active_member_login: Some("operator".into()),
            active_role_id: Some((FadeOrgRole::Operator).as_str().to_string()),
            active_role_name: Some((FadeOrgRole::Operator).display_name().to_string()),
            device_id: reg.device_id.clone(),
            connection_state: wpmmcc_protocol::FadeConnectionState::OfflineLeaseValid,
            license_state: wpmmcc_protocol::FadeLicenseState::Active,
            offline_allowed: true,
            offline_lease_expires_at: Some(exp_rfc),
            policy_version: 1,
            updated_at: now_rfc.clone(),
        });
        reg.org_tokens.insert(org_op_ws.into(), "tok_op".into());
        reg.org_pubkeys.insert(org_op_ws.into(), pubkey_b64);
        reg.offline_leases.insert(org_op_ws.into(), signed_lease);
        reg.device_records.insert(
            org_op_ws.into(),
            wpmmcc_protocol::FadeDeviceRecord {
                device_id: reg.device_id.clone(),
                organization_id: "org_op".into(),
                member_id: "m_op".into(),
                device_label: "test-dev".into(),
                platform_os: "macos-arm64".into(),
                status: "active".into(),
                local_exec_authorized: true,
                offline_lease_allowed: true,
                offline_lease_ttl_hours: 24,
                last_seen_at: now_rfc.clone(),
            },
        );
        reg.member_grants.insert(
            org_op_ws.into(),
            FadeOrgMemberGrant {
                member_id: "m_op".into(),
                org_instance_id: "inst_op".into(),
                organization_id: "org_op".into(),
                login_handle: "operator".into(),
                display_name: "Operator".into(),
                department_id: None,
role_id: (FadeOrgRole::Operator).as_str().to_string(),
                role_name: (FadeOrgRole::Operator).display_name().to_string(),
                effective_actions: {
                    let __extra: Vec<wpmmcc_protocol::FadeAction> = vec![FadeAction::WorkflowManage];
                    let __denied: Vec<wpmmcc_protocol::FadeAction> = vec![];
                    let mut __actions: Vec<wpmmcc_protocol::FadeAction> = (FadeOrgRole::Operator).default_template_actions();
                    __actions.extend(__extra);
                    __actions.retain(|__a| !__denied.contains(__a));
                    __actions
                },
                status: "active".into(),
                extra_actions: vec![FadeAction::WorkflowManage],
                denied_actions: vec![],
                granted_project_ids: vec![],
                export_authorized_project_ids: vec![],
                granted_host_ids: vec!["srv_allowed".into()],
                granted_container_ids: vec![],
                granted_app_ids: vec![],
                authorized_device_ids: vec![reg.device_id.clone()],
                policy_version: 1,
                updated_at: now_rfc,
            },
        );
        bus.save_fade_registry(&reg).unwrap();

        let mut forbidden_host_wf = simple_def(
            "wf_host_denied",
            vec![WorkflowNode {
                node_id: "s".into(),
                kind: WorkflowNodeKind::TriggerManual,
                label: "s".into(),
                position_x: 0.0,
                position_y: 0.0,
                config: json!({}),
                timeout_secs: None,
                retry_count: 0,
            }],
            vec![],
        );
        forbidden_host_wf.workspace_id = org_op_ws.into();
        forbidden_host_wf.target_execution_host = "srv_forbidden".into();
        let host_denied = bus
            .dispatch(
                &caller,
                None,
                CommandRequest::WorkflowSave {
                    definition: forbidden_host_wf,
                },
            )
            .await;
        assert!(!host_denied.ok);
        let denied_err = host_denied.error.unwrap();
        assert_eq!(denied_err.code, ErrorCode::AuthScopeViolation);
        assert!(
            denied_err.message.contains("ORG_HOST_SCOPE_DENIED"),
            "expected ORG_HOST_SCOPE_DENIED, got: {}",
            denied_err.message
        );

        // With allowed host + Operator role, WorkflowSave + WorkflowInspect (WorkflowRun/Manage) succeed
        let mut allowed_host_wf = simple_def(
            "wf_host_ok",
            vec![WorkflowNode {
                node_id: "s".into(),
                kind: WorkflowNodeKind::TriggerManual,
                label: "s".into(),
                position_x: 0.0,
                position_y: 0.0,
                config: json!({}),
                timeout_secs: None,
                retry_count: 0,
            }],
            vec![],
        );
        allowed_host_wf.workspace_id = org_op_ws.into();
        allowed_host_wf.target_execution_host = "srv_allowed".into();
        let host_ok = bus
            .dispatch(
                &caller,
                None,
                CommandRequest::WorkflowSave {
                    definition: allowed_host_wf,
                },
            )
            .await;
        assert!(host_ok.ok, "expected allowed host save to pass: {:?}", host_ok.error);

        // Remove extra WorkflowManage from Operator and confirm Operator can STILL inspect via WorkflowRun!
        reg.member_grants.get_mut(org_op_ws).unwrap().extra_actions.clear();
        bus.save_fade_registry(&reg).unwrap();
        let op_inspect = bus
            .dispatch(
                &caller,
                None,
                CommandRequest::WorkflowInspect {
                    workflow_id: "wf_host_ok".into(),
                    workspace_id: Some(org_op_ws.into()),
                },
            )
            .await;
        assert!(op_inspect.ok, "Operator must be able to inspect workflows: {:?}", op_inspect.error);

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn byo_model_vault_storage_end_to_end_run_and_agent_decision_fail_closed() {
        let (bus, dir) = test_bus("e2e-ai");
        let caller = human_caller();

        // Mock OpenAI-compatible + n8n HTTP server on loopback
        async fn mock_openai() -> (StatusCode, Json<Value>) {
            (
                StatusCode::OK,
                Json(json!({
                    "choices": [{"message": {"content": "{\"route_key\":\"notify\",\"summary\":\"ok\"}"}}]
                })),
            )
        }
        async fn mock_n8n(Json(body): Json<Value>) -> Json<Value> {
            Json(json!({"dispatched": body}))
        }
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let app = Router::new()
                .route("/v1/chat/completions", post(mock_openai))
                .route("/webhook/notify", post(mock_n8n));
            axum::serve(listener, app).await.unwrap();
        });

        // 1) Upsert BYO model config and verify API key is NOT written in plaintext JSON!
        let upserted = bus
            .dispatch(
                &caller,
                None,
                CommandRequest::ByoModelConfigUpsert {
                    req: ByoModelConfigUpsertReq {
                        config_id: Some("my_cpa".into()),
                        name: "My Custom Endpoint".into(),
                        provider_kind: "openai".into(),
                        base_url: format!("http://127.0.0.1:{}/v1", addr.port()),
                        model: "gpt-custom".into(),
                        api_key: Some("sk-vault-only-secret-xyz987".into()),
                        workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
                    },
                },
            )
            .await;
        assert!(upserted.ok, "upsert err: {:?}", upserted.error);
        let byo_json_path = bus.byo_models_file_path(PERSONAL_WORKSPACE_ID).unwrap();
        let raw_disk = fs::read_to_string(&byo_json_path).unwrap();
        assert!(!raw_disk.contains("sk-vault-only-secret-xyz987"));
        assert!(raw_disk.contains("vault://__byo_models__"));

        // 2) Save & run workflow using ByoModelDecision -> n8n
        let wf = simple_def(
            "wf_byo_flow",
            vec![
                WorkflowNode {
                    node_id: "start".into(),
                    kind: WorkflowNodeKind::TriggerManual,
                    label: "Start".into(),
                    position_x: 0.0,
                    position_y: 0.0,
                    config: json!({}),
                    timeout_secs: None,
                    retry_count: 0,
                },
                WorkflowNode {
                    node_id: "decide".into(),
                    kind: WorkflowNodeKind::ByoModelDecision,
                    label: "Decide".into(),
                    position_x: 100.0,
                    position_y: 0.0,
                    config: json!({
                        "byo_model_config_id": "my_cpa",
                        "prompt": "Route {{inputs.topic}}",
                        "output_schema": {
                            "type": "object",
                            "required": ["route_key", "summary"],
                            "properties": {
                                "route_key": {"type": "string"},
                                "summary": {"type": "string"}
                            }
                        },
                        "route_keys": ["notify", "ignore"]
                    }),
                    timeout_secs: Some(15),
                    retry_count: 0,
                },
                WorkflowNode {
                    node_id: "send_n8n".into(),
                    kind: WorkflowNodeKind::N8n,
                    label: "n8n".into(),
                    position_x: 200.0,
                    position_y: 0.0,
                    config: json!({
                        "webhook_url": format!("http://127.0.0.1:{}/webhook/notify", addr.port()),
                        "payload": {"summary": "{{nodes.decide.output.summary}}"}
                    }),
                    timeout_secs: Some(15),
                    retry_count: 0,
                },
            ],
            vec![
                WorkflowEdge {
                    edge_id: "e1".into(),
                    source: "start".into(),
                    target: "decide".into(),
                    source_handle: None,
                    condition_expr: None,
                },
                WorkflowEdge {
                    edge_id: "e2".into(),
                    source: "decide".into(),
                    target: "send_n8n".into(),
                    source_handle: Some("notify".into()),
                    condition_expr: None,
                },
            ],
        );
        assert!(
            bus.dispatch(&caller, None, CommandRequest::WorkflowSave { definition: wf })
                .await
                .ok
        );

        let triggered = bus
            .dispatch(
                &caller,
                None,
                CommandRequest::WorkflowTrigger {
                    workflow_id: "wf_byo_flow".into(),
                    workspace_id: None,
                    inputs: json!({"topic": "release"}),
                    trigger_kind: Some("manual".into()),
                },
            )
            .await;
        assert!(triggered.ok, "trigger err: {:?}", triggered.error);
        let run_data = triggered.data.unwrap();
        assert_eq!(run_data["status"], json!("succeeded"));
        assert_eq!(
            run_data["final_output"]["body"]["dispatched"]["summary"],
            json!("ok")
        );

        // Status lookup via control.sqlite
        let run_id = run_data["run_id"].as_str().unwrap().to_string();
        let status_env = bus
            .dispatch(
                &caller,
                None,
                CommandRequest::WorkflowRunStatus {
                    run_id,
                    workspace_id: None,
                },
            )
            .await;
        assert!(status_env.ok);
        assert_eq!(status_env.data.unwrap()["status"], json!("succeeded"));

        // 3) AgentDecision with mock CLI registered in agent-adapters.json: invalid JSON fails closed!
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let bin_dir = dir.join("mock-bin");
            fs::create_dir_all(&bin_dir).unwrap();
            let mock_cli = bin_dir.join("codex");
            fs::write(
                &mock_cli,
                "#!/bin/sh\necho 'NOT_JSON_OUTPUT'\n",
            )
            .unwrap();
            fs::set_permissions(&mock_cli, fs::Permissions::from_mode(0o755)).unwrap();

            let codex_auth = bus.profile.data_dir.join(".codex/auth.json");
            fs::create_dir_all(codex_auth.parent().unwrap()).unwrap();
            fs::write(&codex_auth, r#"{"OPENAI_API_KEY":"mock-key"}"#).unwrap();

            let adapters_path = bus.profile.resolve_registry_asset("agent-adapters.json");
            fs::create_dir_all(adapters_path.parent().unwrap()).unwrap();
            fs::write(
                &adapters_path,
                json!({
                    "adapters": [{
                        "id": "codex",
                        "name": "Codex",
                        "region": "global",
                        "cli_names": [mock_cli.to_string_lossy()],
                        "config_dirs": [],
                        "mcp": {
                            "format": "toml",
                            "root_key": "mcp_servers",
                            "install_mode": "stdio"
                        }
                    }]
                })
                .to_string(),
            )
            .unwrap();

            let agent_wf = simple_def(
                "wf_agent_bad",
                vec![WorkflowNode {
                    node_id: "adec".into(),
                    kind: WorkflowNodeKind::AgentDecision,
                    label: "Agent Decide".into(),
                    position_x: 0.0,
                    position_y: 0.0,
                    config: json!({
                        "agent_id": "codex",
                        "prompt": "classify",
                        "output_schema": {
                            "type": "object",
                            "required": ["route_key"],
                            "properties": { "route_key": { "type": "string" } }
                        },
                        "route_keys": ["ok", "fail"]
                    }),
                    timeout_secs: Some(15),
                    retry_count: 0,
                }],
                vec![],
            );
            assert!(
                bus.dispatch(&caller, None, CommandRequest::WorkflowSave { definition: agent_wf })
                    .await
                    .ok
            );
            let run_env = bus
                .dispatch(
                    &caller,
                    None,
                    CommandRequest::WorkflowTrigger {
                        workflow_id: "wf_agent_bad".into(),
                        workspace_id: None,
                        inputs: json!({}),
                        trigger_kind: None,
                    },
                )
                .await;
            assert!(run_env.ok);
            let run_rec = run_env.data.unwrap();
            assert_eq!(run_rec["status"], json!("failed"));
            assert_eq!(run_rec["error_code"], json!("ValidationFailed"));
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn wave2_byo_model_config_test_and_delete_work_end_to_end() {
        use axum::{Router, http::HeaderMap, http::StatusCode, routing::get};
        use tokio::net::TcpListener;

        let app = Router::new().route(
            "/v1/models",
            get(|headers: HeaderMap| async move {
                let auth = headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if auth == "Bearer sk-wave2-test-key" {
                    (
                        StatusCode::OK,
                        axum::Json(json!({ "data": [{ "id": "gpt-4o-mini" }] })),
                    )
                } else {
                    (
                        StatusCode::UNAUTHORIZED,
                        axum::Json(json!({ "error": "unauthorized" })),
                    )
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let dir = std::env::temp_dir().join(format!("byo_w2_{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&dir).unwrap();
        let bus = CommandBus::new_test_unlocked(crate::ProfileConfig::resolve_with_home(
            &dir,
            Some("byow2"),
        ));
        let caller = CallerContext::HumanUi;

        let up = bus
            .dispatch(
                &caller,
                None,
                CommandRequest::ByoModelConfigUpsert {
                    req: ByoModelConfigUpsertReq {
                        workspace_id: Some("personal".into()),
                        config_id: Some("byo_probe_1".into()),
                        name: "Local OpenAI Compat".into(),
                        provider_kind: "openai".into(),
                        base_url: format!("http://127.0.0.1:{}/v1", addr.port()),
                        model: "gpt-4o-mini".into(),
                        api_key: Some("sk-wave2-test-key".into()),
                    },
                },
            )
            .await;
        assert!(up.ok, "{:?}", up.error);

        // Test succeeds with valid Vault Bearer token
        let tested = bus
            .dispatch(
                &caller,
                None,
                CommandRequest::ByoModelConfigTest {
                    workspace_id: "personal".into(),
                    config_id: "byo_probe_1".into(),
                },
            )
            .await;
        assert!(tested.ok, "{:?}", tested.error);
        let tdata = tested.data.unwrap();
        assert_eq!(tdata["ok"], true);
        assert_eq!(tdata["status_code"], 200);
        assert_eq!(tdata["model"], "gpt-4o-mini");
        assert!(tdata["latency_ms"].as_u64().is_some());

        // Delete removes config from store AND deletes Vault secret
        let deleted = bus
            .dispatch(
                &caller,
                None,
                CommandRequest::ByoModelConfigDelete {
                    workspace_id: "personal".into(),
                    config_id: "byo_probe_1".into(),
                },
            )
            .await;
        assert!(deleted.ok, "{:?}", deleted.error);
        assert_eq!(deleted.data.unwrap()["deleted"], true);
        assert!(
            bus.effective_secrets()
                .get(BYO_MODELS_SECRET_NS, "personal", "byo_probe_1")
                .unwrap()
                .is_none(),
            "Vault secret must be purged on delete"
        );
        let listed = bus
            .dispatch(
                &caller,
                None,
                CommandRequest::ByoModelConfigList {
                    workspace_id: Some("personal".into()),
                },
            )
            .await;
        assert!(listed.data.unwrap()["configs"].as_array().unwrap().is_empty());

        srv.abort();
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn t6_5_owner_cron_scheduler_executes_real_workflow_and_recovers_after_restart() {
        use chrono::TimeZone;
        use wpmmcc_workflow_engine::scheduler::{
            ConcurrencyPolicy, MisfirePolicy, PersistentWorkflowScheduler,
        };

        let (bus, dir) = test_bus("t65-owner-cron");
        let caller = human_caller();

        // 1. Save a real runnable workflow (TriggerCron -> Condition)
        let def = simple_def(
            "wf_t65_cron",
            vec![
                WorkflowNode {
                    node_id: "trig".into(),
                    kind: WorkflowNodeKind::TriggerCron,
                    label: "cron".into(),
                    position_x: 0.0,
                    position_y: 0.0,
                    config: json!({ "cron_expr": "*/5 * * * *" }),
                    timeout_secs: None,
                    retry_count: 0,
                },
                WorkflowNode {
                    node_id: "cond".into(),
                    kind: WorkflowNodeKind::Condition,
                    label: "ok".into(),
                    position_x: 120.0,
                    position_y: 0.0,
                    config: json!({ "expression": "true" }),
                    timeout_secs: None,
                    retry_count: 0,
                },
            ],
            vec![WorkflowEdge {
                edge_id: "e1".into(),
                source: "trig".into(),
                target: "cond".into(),
                source_handle: None,
                condition_expr: None,
            }],
        );
        let save_env = bus
            .dispatch(&caller, None, CommandRequest::WorkflowSave { definition: def })
            .await;
        assert!(save_env.ok, "save failed: {:?}", save_env.error);

        // 2. Persist a cron schedule due at 10:05 UTC
        let base_t = Utc.with_ymd_and_hms(2026, 6, 1, 10, 0, 0).unwrap();
        let mut sched = PersistentWorkflowScheduler::load(bus.workflow_schedules_path()).unwrap();
        sched
            .upsert_schedule(
                "sch_real_1".into(),
                PERSONAL_WORKSPACE_ID.into(),
                "proj_t65".into(),
                "wf_t65_cron".into(),
                "rev_1".into(),
                "*/5 * * * *",
                "UTC",
                MisfirePolicy::CatchupOnce,
                ConcurrencyPolicy::Queue,
                true,
                base_t,
            )
            .unwrap();
        drop(sched);

        // 3. Before 10:05 -> 0 executions
        let n0 = bus
            .run_due_scheduled_workflows(Utc.with_ymd_and_hms(2026, 6, 1, 10, 4, 0).unwrap(), false)
            .await
            .unwrap();
        assert_eq!(n0, 0);

        // 4. At 10:05 -> REAL workflow executes & persists both scheduler run record & workflow run record!
        let n1 = bus
            .run_due_scheduled_workflows(Utc.with_ymd_and_hms(2026, 6, 1, 10, 5, 0).unwrap(), false)
            .await
            .unwrap();
        assert_eq!(n1, 1);

        let reloaded = PersistentWorkflowScheduler::load(bus.workflow_schedules_path()).unwrap();
        let sruns = reloaded.list_runs(Some("sch_real_1"));
        assert_eq!(sruns.len(), 1);
        assert_eq!(sruns[0].status, "succeeded");
        let wf_runs = bus
            .index()
            .list_workflow_runs(PERSONAL_WORKSPACE_ID, Some("wf_t65_cron"), 10)
            .unwrap();
        assert_eq!(wf_runs.len(), 1);

        // 5. Simulate Owner restart 30 min later -> CatchupOnce executes real workflow ONCE!
        let n_rec = bus
            .run_due_scheduled_workflows(Utc.with_ymd_and_hms(2026, 6, 1, 10, 35, 0).unwrap(), true)
            .await
            .unwrap();
        assert_eq!(n_rec, 1);
        let reloaded2 = PersistentWorkflowScheduler::load(bus.workflow_schedules_path()).unwrap();
        assert_eq!(reloaded2.list_runs(Some("sch_real_1")).len(), 2);

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn r2_04_pause_expired_org_schedules_preserves_personal() {
        use chrono::TimeZone;
        use crate::sandbox::atomic_write_json;
        use crate::v2_hub::read_json_vec;
        use wpmmcc_protocol::{BackupPlanRecord, BackupProviderKind, FadeLicenseState};
        use wpmmcc_workflow_engine::scheduler::{
            ConcurrencyPolicy, MisfirePolicy, PersistentWorkflowScheduler,
        };

        let dir = std::env::temp_dir().join(format!("wf_r204_{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&dir).unwrap();
        let bus = CommandBus::new_test_unlocked(crate::ProfileConfig::resolve_with_home(
            &dir,
            Some("r204unit"),
        ));

        // Seed expired Organization workspace `org_exp` alongside Personal workspace
        let mut reg = bus.load_fade_registry().unwrap();
        let ws_exp: wpmmcc_protocol::FadeWorkspace = serde_json::from_value(serde_json::json!({
            "workspace_id": "org_exp",
            "workspace_type": "organization",
            "display_name": "Expired Org",
            "organization_id": "org_1",
            "org_instance_id": "oinst_1",
            "org_server_url": "http://127.0.0.1:9999",
            "active_member_id": "mem_1",
            "active_member_login": "owner",
            "active_role_id": "owner",
            "active_role_name": "Owner",
            "device_id": "dev_1",
            "connection_state": "active_online",
            "license_state": "expired_restricted",
            "offline_allowed": false,
            "policy_version": 1,
            "updated_at": Utc::now().to_rfc3339(),
        }))
        .unwrap();
        reg.workspaces.push(ws_exp);
        bus.save_fade_registry(&reg).unwrap();

        let base_t = Utc.with_ymd_and_hms(2026, 6, 1, 10, 0, 0).unwrap();
        let mut sched = PersistentWorkflowScheduler::load(bus.workflow_schedules_path()).unwrap();
        sched
            .upsert_schedule(
                "sch_org_exp".into(),
                "org_exp".into(),
                "".into(),
                "wf_org".into(),
                "rev1".into(),
                "* * * * *",
                "UTC",
                MisfirePolicy::CatchupOnce,
                ConcurrencyPolicy::Skip,
                true,
                base_t,
            )
            .unwrap();
        sched
            .upsert_schedule(
                "sch_pers_ok".into(),
                PERSONAL_WORKSPACE_ID.into(),
                "".into(),
                "wf_pers".into(),
                "rev1".into(),
                "* * * * *",
                "UTC",
                MisfirePolicy::CatchupOnce,
                ConcurrencyPolicy::Skip,
                true,
                base_t,
            )
            .unwrap();
        drop(sched);

        // Also seed an enabled backup plan in `org_exp`
        let store_dir = bus.v2_store_dir_for_ws("org_exp").unwrap();
        let plans_file = store_dir.join("backup-plans.json");
        let plan: BackupPlanRecord = serde_json::from_value(serde_json::json!({
            "plan_id": "bplan_exp",
            "workspace_id": "org_exp",
            "name": "Org Plan",
            "scope": "workspace",
            "target_provider": BackupProviderKind::Oss,
            "endpoint": "http://127.0.0.1:9",
            "bucket_or_root": "b",
            "schedule_cron": "* * * * *",
            "retention_count": 3,
            "encrypt": false,
            "enabled": true,
            "ownership_scope": "org_escrowed",
            "created_at": Utc::now().to_rfc3339(),
            "updated_at": Utc::now().to_rfc3339(),
        }))
        .unwrap();
        atomic_write_json(&plans_file, &vec![plan]).unwrap();

        // Pausing restricted org schedules disables BOTH org workflow schedule & org backup plan,
        // while keeping Personal schedule enabled!
        bus.pause_expired_or_revoked_org_schedules(&reg);
        let reloaded = PersistentWorkflowScheduler::load(bus.workflow_schedules_path()).unwrap();
        assert!(
            !reloaded.get_schedule("sch_org_exp").unwrap().enabled,
            "D19: expired org workflow schedule must be paused (enabled=false)"
        );
        assert!(
            reloaded.get_schedule("sch_pers_ok").unwrap().enabled,
            "Personal workflow schedule must remain enabled"
        );
        let plans_after: Vec<BackupPlanRecord> = read_json_vec(&plans_file).unwrap();
        assert!(
            !plans_after[0].enabled,
            "D19: expired org backup plan must be paused (enabled=false)"
        );

        // Renewing license does NOT auto-re-enable the paused schedule!
        reg.workspaces
            .iter_mut()
            .find(|w| w.workspace_id == "org_exp")
            .unwrap()
            .license_state = FadeLicenseState::Active;
        bus.save_fade_registry(&reg).unwrap();
        bus.pause_expired_or_revoked_org_schedules(&reg);
        let reloaded_after_renew =
            PersistentWorkflowScheduler::load(bus.workflow_schedules_path()).unwrap();
        assert!(
            !reloaded_after_renew.get_schedule("sch_org_exp").unwrap().enabled,
            "D19: license renewal must NOT auto-restart previously paused org schedule"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn req44_workflow_save_syncs_cron_schedule_idempotent_restart_and_delete() {
        use wpmmcc_workflow_engine::scheduler::{
            CronSchedule, PersistentWorkflowScheduler, ScheduleTimezone, next_fire_after_utc,
        };

        let (bus, dir) = test_bus("req44-save-sync");
        let caller = human_caller();

        // 1. Invalid cron expression in enabled TriggerCron fails closed BEFORE writing anything!
        let mut bad_def = simple_def(
            "wf_bad_cron",
            vec![WorkflowNode {
                node_id: "trig".into(),
                kind: WorkflowNodeKind::TriggerCron,
                label: "bad cron".into(),
                position_x: 0.0,
                position_y: 0.0,
                config: json!({ "cron_expr": "not a valid cron" }),
                timeout_secs: None,
                retry_count: 0,
            }],
            vec![],
        );
        bad_def.triggers = vec![WorkflowTriggerSpec {
            trigger_id: "trg_bad".into(),
            kind: WorkflowNodeKind::TriggerCron,
            enabled: true,
            cron_expr: Some("not a valid cron".into()),
            webhook_path: None,
            config: json!({}),
        }];
        let bad_res = bus
            .dispatch(&caller, None, CommandRequest::WorkflowSave { definition: bad_def })
            .await;
        assert!(!bad_res.ok);
        assert_eq!(bad_res.error.unwrap().code, ErrorCode::ValidationFailed);
        assert!(!bus.workflow_schedules_path().exists());

        // 2. Save valid `TriggerCron` workflow -> automatically creates schedule in workflow-schedules.json!
        let mut wf = simple_def(
            "wf_req44_auto",
            vec![
                WorkflowNode {
                    node_id: "trig".into(),
                    kind: WorkflowNodeKind::TriggerCron,
                    label: "every minute".into(),
                    position_x: 0.0,
                    position_y: 0.0,
                    config: json!({ "cron_expr": "* * * * *", "timezone": "UTC" }),
                    timeout_secs: None,
                    retry_count: 0,
                },
                WorkflowNode {
                    node_id: "cond".into(),
                    kind: WorkflowNodeKind::Condition,
                    label: "ok".into(),
                    position_x: 120.0,
                    position_y: 0.0,
                    config: json!({ "expression": "true" }),
                    timeout_secs: None,
                    retry_count: 0,
                },
            ],
            vec![WorkflowEdge {
                edge_id: "e1".into(),
                source: "trig".into(),
                target: "cond".into(),
                source_handle: None,
                condition_expr: None,
            }],
        );
        wf.triggers = vec![WorkflowTriggerSpec {
            trigger_id: "trg_1".into(),
            kind: WorkflowNodeKind::TriggerCron,
            enabled: true,
            cron_expr: Some("* * * * *".into()),
            webhook_path: None,
            config: json!({ "timezone": "UTC" }),
        }];
        let save1 = bus
            .dispatch(&caller, None, CommandRequest::WorkflowSave { definition: wf.clone() })
            .await;
        assert!(save1.ok, "save failed: {:?}", save1.error);

        let sched1 = PersistentWorkflowScheduler::load(bus.workflow_schedules_path()).unwrap();
        let all1 = sched1.list_schedules();
        assert_eq!(all1.len(), 1, "expected 1 persisted schedule, got {all1:?}");
        assert_eq!(all1[0].workflow_id, "wf_req44_auto");
        assert_eq!(all1[0].cron_expr, "* * * * *");
        let due_slot = chrono::DateTime::parse_from_rfc3339(&all1[0].next_run_at)
            .unwrap()
            .with_timezone(&Utc);
        let sched_id = all1[0].schedule_id.clone();
        drop(sched1);

        // 3. Execute at due_slot -> runs once and persists last_fired_slot.
        let ran1 = bus.run_due_scheduled_workflows(due_slot, false).await.unwrap();
        assert_eq!(ran1, 1);

        // 4. Re-save unchanged workflow & simulate DOUBLE Owner restart within same minute -> NO double-fire!
        let save2 = bus
            .dispatch(&caller, None, CommandRequest::WorkflowSave { definition: wf.clone() })
            .await;
        assert!(save2.ok);
        let sched_after_resave =
            PersistentWorkflowScheduler::load(bus.workflow_schedules_path()).unwrap();
        let rec_after_resave = sched_after_resave.get_schedule(&sched_id).unwrap();
        assert_eq!(
            rec_after_resave.last_fired_slot.as_deref(),
            Some(due_slot.to_rfc3339().as_str())
        );
        drop(sched_after_resave);

        let same_minute_restart = due_slot + chrono::Duration::seconds(15);
        assert_eq!(
            bus.run_due_scheduled_workflows(same_minute_restart, true)
                .await
                .unwrap(),
            0,
            "first restart within same slot must not double-fire"
        );
        assert_eq!(
            bus.run_due_scheduled_workflows(due_slot + chrono::Duration::seconds(30), true)
                .await
                .unwrap(),
            0,
            "second restart within same slot must not double-fire"
        );

        // Next minute slot fires cleanly!
        let next_due = next_fire_after_utc(
            &CronSchedule::parse("* * * * *").unwrap(),
            &ScheduleTimezone::parse("UTC").unwrap(),
            due_slot,
        )
        .unwrap();
        assert_eq!(bus.run_due_scheduled_workflows(next_due, false).await.unwrap(), 1);
        assert_eq!(
            bus.index()
                .list_workflow_runs(PERSONAL_WORKSPACE_ID, Some("wf_req44_auto"), 10)
                .unwrap()
                .len(),
            2
        );

        // 5. Disable TriggerCron and save -> schedule pruned from workflow-schedules.json!
        wf.triggers[0].enabled = false;
        assert!(
            bus.dispatch(&caller, None, CommandRequest::WorkflowSave { definition: wf.clone() })
                .await
                .ok
        );
        let sched_disabled =
            PersistentWorkflowScheduler::load(bus.workflow_schedules_path()).unwrap();
        assert!(
            sched_disabled.list_schedules().is_empty(),
            "disabling trigger_cron must prune schedule"
        );
        drop(sched_disabled);

        // 6. Re-enable TriggerCron, then WorkflowDelete -> schedule created then removed cleanly!
        wf.triggers[0].enabled = true;
        assert!(
            bus.dispatch(&caller, None, CommandRequest::WorkflowSave { definition: wf })
                .await
                .ok
        );
        assert_eq!(
            PersistentWorkflowScheduler::load(bus.workflow_schedules_path())
                .unwrap()
                .list_schedules()
                .len(),
            1
        );
        let del = bus
            .dispatch(
                &caller,
                None,
                CommandRequest::WorkflowDelete {
                    workflow_id: "wf_req44_auto".into(),
                    workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
                },
            )
            .await;
        assert!(del.ok, "delete failed: {:?}", del.error);
        assert!(
            PersistentWorkflowScheduler::load(bus.workflow_schedules_path())
                .unwrap()
                .list_schedules()
                .is_empty(),
            "WorkflowDelete must delete workflow schedule"
        );

        // 7. Revoked Org workflow save fails closed with AuthScopeViolation and pauses org schedules.
        let mut reg = bus.load_fade_registry().unwrap();
        let ws_rev: wpmmcc_protocol::FadeWorkspace = serde_json::from_value(serde_json::json!({
            "workspace_id": "org_rev_cron",
            "workspace_type": "organization",
            "display_name": "Revoked Org",
            "organization_id": "org_rev",
            "org_instance_id": "oinst_rev",
            "org_server_url": "http://127.0.0.1:9999",
            "active_member_id": "mem_1",
            "active_member_login": "owner",
            "active_role_id": "owner",
            "active_role_name": "Owner",
            "device_id": "dev_1",
            "connection_state": "revoked_locked",
            "license_state": "active",
            "offline_allowed": false,
            "policy_version": 1,
            "updated_at": Utc::now().to_rfc3339(),
        }))
        .unwrap();
        reg.workspaces.push(ws_rev);
        bus.save_fade_registry(&reg).unwrap();
        let mut org_wf = simple_def("wf_org_rev", vec![], vec![]);
        org_wf.workspace_id = "org_rev_cron".into();
        let org_save = bus
            .dispatch(&caller, None, CommandRequest::WorkflowSave { definition: org_wf })
            .await;
        assert!(!org_save.ok);
        assert_eq!(org_save.error.unwrap().code, ErrorCode::AuthScopeViolation);

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn req44_workflow_save_and_run_validates_and_syncs_cron_schedules() {
        use wpmmcc_workflow_engine::scheduler::PersistentWorkflowScheduler;

        let (bus, dir) = test_bus("req44-save-and-run");
        let caller = human_caller();

        // 1. Invalid cron in `__save_definition` fails closed with ValidationFailed BEFORE writing anything!
        let mut bad_def = simple_def(
            "wf_save_run_bad_cron",
            vec![WorkflowNode {
                node_id: "trig".into(),
                kind: WorkflowNodeKind::TriggerCron,
                label: "bad cron".into(),
                position_x: 0.0,
                position_y: 0.0,
                config: json!({ "cron_expr": "invalid-cron" }),
                timeout_secs: None,
                retry_count: 0,
            }],
            vec![],
        );
        bad_def.triggers = vec![WorkflowTriggerSpec {
            trigger_id: "trg_bad".into(),
            kind: WorkflowNodeKind::TriggerCron,
            enabled: true,
            cron_expr: Some("invalid-cron".into()),
            webhook_path: None,
            config: json!({}),
        }];
        let bad_env = bus
            .dispatch(
                &caller,
                None,
                CommandRequest::WorkflowTrigger {
                    workflow_id: "wf_save_run_bad_cron".into(),
                    workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
                    inputs: json!({ "__save_definition": bad_def }),
                    trigger_kind: Some("manual".into()),
                },
            )
            .await;
        assert!(!bad_env.ok, "invalid cron Save&Run must fail closed");
        assert_eq!(bad_env.error.unwrap().code, ErrorCode::ValidationFailed);
        assert!(
            !bus.workflow_file_path(PERSONAL_WORKSPACE_ID, "wf_save_run_bad_cron")
                .unwrap()
                .exists(),
            "invalid cron Save&Run must not persist workflow file"
        );
        assert!(
            !bus.workflow_revisions_file_path(PERSONAL_WORKSPACE_ID, "wf_save_run_bad_cron")
                .unwrap()
                .exists(),
            "invalid cron Save&Run must not persist revisions file"
        );
        assert!(
            !bus.workflow_schedules_path().exists(),
            "invalid cron Save&Run must not create workflow-schedules.json"
        );

        // 2. Valid cron in `__save_definition` saves, executes, and syncs workflow-schedules.json!
        let mut good_def = simple_def(
            "wf_save_run_good_cron",
            vec![
                WorkflowNode {
                    node_id: "trig".into(),
                    kind: WorkflowNodeKind::TriggerCron,
                    label: "every 5 min".into(),
                    position_x: 0.0,
                    position_y: 0.0,
                    config: json!({ "cron_expr": "*/5 * * * *", "timezone": "UTC" }),
                    timeout_secs: None,
                    retry_count: 0,
                },
                WorkflowNode {
                    node_id: "cond".into(),
                    kind: WorkflowNodeKind::Condition,
                    label: "ok".into(),
                    position_x: 120.0,
                    position_y: 0.0,
                    config: json!({ "expression": "true" }),
                    timeout_secs: None,
                    retry_count: 0,
                },
            ],
            vec![WorkflowEdge {
                edge_id: "e1".into(),
                source: "trig".into(),
                target: "cond".into(),
                source_handle: None,
                condition_expr: None,
            }],
        );
        good_def.triggers = vec![WorkflowTriggerSpec {
            trigger_id: "trg_good".into(),
            kind: WorkflowNodeKind::TriggerCron,
            enabled: true,
            cron_expr: Some("*/5 * * * *".into()),
            webhook_path: None,
            config: json!({ "timezone": "UTC" }),
        }];
        let good_env = bus
            .dispatch(
                &caller,
                None,
                CommandRequest::WorkflowTrigger {
                    workflow_id: "wf_save_run_good_cron".into(),
                    workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
                    inputs: json!({ "__save_definition": good_def }),
                    trigger_kind: Some("manual".into()),
                },
            )
            .await;
        assert!(good_env.ok, "valid cron Save&Run failed: {:?}", good_env.error);
        let data = good_env.data.unwrap();
        assert_eq!(data["status"], json!("succeeded"));
        let saved_rev_id = data["saved_revision_id"].as_str().unwrap().to_string();

        let sched = PersistentWorkflowScheduler::load(bus.workflow_schedules_path()).unwrap();
        let all = sched.list_schedules();
        assert_eq!(all.len(), 1, "Save&Run must sync workflow-schedules.json");
        assert_eq!(all[0].workflow_id, "wf_save_run_good_cron");
        assert_eq!(all[0].workflow_revision, saved_rev_id);
        assert_eq!(all[0].cron_expr, "*/5 * * * *");
        assert!(all[0].enabled);

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn req44_run_due_scheduled_workflows_concurrent_delete_and_save_no_stale_overwrite() {
        use tokio::sync::{Mutex as TokioMutex, Notify};
        use wpmmcc_workflow_engine::scheduler::PersistentWorkflowScheduler;

        let (bus, dir) = test_bus("req44-concurrent-race");
        let caller = human_caller();

        let entered = Arc::new(Notify::new());
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let rx_holder = Arc::new(TokioMutex::new(Some(rx)));

        let entered_srv = Arc::clone(&entered);
        let rx_srv = Arc::clone(&rx_holder);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let app = Router::new().route(
                "/hook",
                post(move || {
                    let entered_srv = Arc::clone(&entered_srv);
                    let rx_srv = Arc::clone(&rx_srv);
                    async move {
                        entered_srv.notify_one();
                        if let Some(rx) = rx_srv.lock().await.take() {
                            let _ = rx.await;
                        }
                        Json(json!({ "ok": true }))
                    }
                }),
            );
            axum::serve(listener, app).await.unwrap();
        });

        // Workflow A pauses at the mock webhook while running; Workflow B is also due in the same tick.
        let mut wf_a = simple_def(
            "wf_race_a",
            vec![
                WorkflowNode {
                    node_id: "trig".into(),
                    kind: WorkflowNodeKind::TriggerCron,
                    label: "cron a".into(),
                    position_x: 0.0,
                    position_y: 0.0,
                    config: json!({ "cron_expr": "*/5 * * * *", "timezone": "UTC" }),
                    timeout_secs: None,
                    retry_count: 0,
                },
                WorkflowNode {
                    node_id: "hook".into(),
                    kind: WorkflowNodeKind::N8n,
                    label: "hook".into(),
                    position_x: 120.0,
                    position_y: 0.0,
                    config: json!({
                        "webhook_url": format!("http://127.0.0.1:{}/hook", addr.port()),
                        "payload": { "wf": "a" }
                    }),
                    timeout_secs: Some(15),
                    retry_count: 0,
                },
            ],
            vec![WorkflowEdge {
                edge_id: "e1".into(),
                source: "trig".into(),
                target: "hook".into(),
                source_handle: None,
                condition_expr: None,
            }],
        );
        wf_a.triggers = vec![WorkflowTriggerSpec {
            trigger_id: "trg_a".into(),
            kind: WorkflowNodeKind::TriggerCron,
            enabled: true,
            cron_expr: Some("*/5 * * * *".into()),
            webhook_path: None,
            config: json!({ "timezone": "UTC" }),
        }];

        let mut wf_b = simple_def(
            "wf_race_b",
            vec![WorkflowNode {
                node_id: "trig".into(),
                kind: WorkflowNodeKind::TriggerCron,
                label: "cron b".into(),
                position_x: 0.0,
                position_y: 0.0,
                config: json!({ "cron_expr": "*/5 * * * *", "timezone": "UTC" }),
                timeout_secs: None,
                retry_count: 0,
            }],
            vec![],
        );
        wf_b.triggers = vec![WorkflowTriggerSpec {
            trigger_id: "trg_b".into(),
            kind: WorkflowNodeKind::TriggerCron,
            enabled: true,
            cron_expr: Some("*/5 * * * *".into()),
            webhook_path: None,
            config: json!({ "timezone": "UTC" }),
        }];

        assert!(
            bus.dispatch(&caller, None, CommandRequest::WorkflowSave { definition: wf_a.clone() })
                .await
                .ok
        );
        assert!(
            bus.dispatch(&caller, None, CommandRequest::WorkflowSave { definition: wf_b.clone() })
                .await
                .ok
        );

        // Both schedules were created automatically by WorkflowSave; pick a `due_t` at/after both `next_run_at`.
        let sched_id_a = "sched_personal_wf_race_a_trg_a".to_string();
        let sched_id_b = "sched_personal_wf_race_b_trg_b".to_string();
        let due_t = {
            let sched = PersistentWorkflowScheduler::load(bus.workflow_schedules_path()).unwrap();
            let next_a = chrono::DateTime::parse_from_rfc3339(
                &sched.get_schedule(&sched_id_a).unwrap().next_run_at,
            )
            .unwrap()
            .with_timezone(&Utc);
            let next_b = chrono::DateTime::parse_from_rfc3339(
                &sched.get_schedule(&sched_id_b).unwrap().next_run_at,
            )
            .unwrap()
            .with_timezone(&Utc);
            next_a.max(next_b)
        };
        let bus_run = bus.clone();
        let run_handle =
            tokio::spawn(async move { bus_run.run_due_scheduled_workflows(due_t, false).await });

        // Wait until wf_a is actively mid-flight inside dispatch().
        tokio::time::timeout(Duration::from_secs(15), entered.notified())
            .await
            .expect("wf_a should reach webhook inside run_due_scheduled_workflows");

        // 1. Concurrently update wf_a's cron schedule via WorkflowSave while wf_a is running.
        wf_a.triggers[0].cron_expr = Some("*/15 * * * *".into());
        let save_upd = bus
            .dispatch(&caller, None, CommandRequest::WorkflowSave { definition: wf_a })
            .await;
        assert!(save_upd.ok, "concurrent WorkflowSave failed: {:?}", save_upd.error);

        // 2. Concurrently delete wf_b via WorkflowDelete while wf_a is running.
        let del_b = bus
            .dispatch(
                &caller,
                None,
                CommandRequest::WorkflowDelete {
                    workflow_id: "wf_race_b".into(),
                    workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
                },
            )
            .await;
        assert!(del_b.ok, "concurrent WorkflowDelete on wf_b failed: {:?}", del_b.error);

        // Unblock wf_a and await scheduler completion.
        let _ = tx.send(());
        let ran = run_handle.await.unwrap().unwrap();
        assert_eq!(ran, 1, "only wf_a should dispatch; deleted wf_b must be skipped");

        let reloaded = PersistentWorkflowScheduler::load(bus.workflow_schedules_path()).unwrap();
        assert!(
            reloaded.get_schedule(&sched_id_b).is_none(),
            "deleted wf_b schedule must NOT be resurrected by stale snapshot"
        );
        let rec_a = reloaded
            .get_schedule(&sched_id_a)
            .expect("wf_a schedule should still exist");
        assert_eq!(
            rec_a.cron_expr, "*/15 * * * *",
            "concurrent WorkflowSave cron update must NOT be overwritten by stale snapshot"
        );
        assert!(rec_a.active_run_ids.is_empty());
        let runs_b = reloaded.list_runs(Some(&sched_id_b));
        assert_eq!(runs_b.len(), 1);
        assert_eq!(runs_b[0].status, "cancelled");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn r2_fix05_workflow_schedules_store_lock_same_key_before_and_after_create() {
        let dir = std::env::temp_dir().join(format!("wpmmcc-r2-fix05-{}", Uuid::new_v4().simple()));
        let nested = dir.join("nested/../data");
        let store_path = nested.join("workflow-schedules.json");
        assert!(!store_path.exists());

        let lock_before = workflow_schedules_store_lock(&store_path);
        fs::write(&store_path, "{}").unwrap();
        let lock_after = workflow_schedules_store_lock(&store_path);
        assert!(
            Arc::ptr_eq(&lock_before, &lock_after),
            "lock must be identical before and after workflow-schedules.json creation even with non-canonical parent"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
