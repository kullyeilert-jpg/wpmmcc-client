//! Client-side local runtime bindings for running channel projects in personal containers
//! (`docs/02` §5, `docs/05` D19). Revocation/expiry triggers fail-closed container stop + release.

use super::*;
use crate::v2_hub::{self, CONTAINER_RUNTIME_SIDECAR_FILE};
use std::collections::{BTreeMap, BTreeSet};
use wpmmcc_pm_engine::fs_atomic::SymlinkPolicy;
use wpmmcc_protocol::{
    FadeAssetEnvelope, LocalRuntimeBinding, LocalRuntimeBindingState, ManagedContainerRecord,
    OrgRuntimeBindingRecord, SignedOrgRuntimeGrant,
};

use super::channel_projects::{
    channel_post_json, fetch_channel_project, normalize_channel_conn, record_audit, urlencoding,
};

const LOCAL_BINDINGS_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PendingContainerLeaveReport {
    channel_workspace_id: String,
    local_container_id: String,
    queued_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LocalRuntimeBindingsStore {
    #[serde(default = "default_schema_version")]
    schema_version: u32,
    #[serde(default)]
    bindings: Vec<LocalRuntimeBinding>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pending_stops: BTreeMap<String, PendingStop>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pending_reports: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pending_leave_reports: Vec<PendingContainerLeaveReport>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PendingStop {
    terminal_state: LocalRuntimeBindingState,
    reason: String,
}

struct RuntimeSelectorContext {
    conn: super::channel_projects::ChannelConn,
    env: FadeAssetEnvelope,
    channel_ws_id: String,
    channel_pid: String,
    current_revision: u32,
    member_id: String,
}

/// Honest running-revision verification result (`T3-9` / REQ-22 rules 1–2).
/// Displays `"running_verified"` (`运行中：修订 N`) ONLY when the running container target
/// returns both the expected revision and (when known) expected digest; otherwise returns
/// `"running_unverified_version"` (`容器已运行，但无法确认版本`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevisionVerificationOutcome {
    pub verified: bool,
    pub display_state: String,
    pub display_label: String,
    pub expected_revision: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_revision: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mismatch_reason: Option<String>,
}

pub fn verify_running_revision_marker(
    expected_revision: u32,
    expected_digest: Option<&str>,
    observed_revision: Option<u32>,
    observed_digest: Option<&str>,
) -> RevisionVerificationOutcome {
    let exp_dig = expected_digest
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let obs_dig = observed_digest
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let rev_ok = expected_revision > 0 && observed_revision == Some(expected_revision);
    let dig_ok = match (&exp_dig, &obs_dig) {
        (Some(e), Some(o)) => e.eq_ignore_ascii_case(o),
        (Some(_), None) => false,
        (None, _) => true,
    };

    if rev_ok && dig_ok {
        RevisionVerificationOutcome {
            verified: true,
            display_state: "running_verified".into(),
            display_label: format!("运行中：修订 {expected_revision}"),
            expected_revision,
            expected_digest: exp_dig,
            observed_revision,
            observed_digest: obs_dig,
            mismatch_reason: None,
        }
    } else {
        let reason = if observed_revision.is_none() {
            "missing_running_revision_marker".to_string()
        } else if !rev_ok {
            format!(
                "revision_mismatch: expected={}, observed={}",
                expected_revision,
                observed_revision.unwrap_or(0)
            )
        } else if obs_dig.is_none() {
            "missing_running_revision_digest".to_string()
        } else {
            format!(
                "digest_mismatch: expected={}, observed={}",
                exp_dig.as_deref().unwrap_or(""),
                obs_dig.as_deref().unwrap_or("")
            )
        };
        RevisionVerificationOutcome {
            verified: false,
            display_state: "running_unverified_version".into(),
            display_label: "容器已运行，但无法确认版本".into(),
            expected_revision,
            expected_digest: exp_dig,
            observed_revision,
            observed_digest: obs_dig,
            mismatch_reason: Some(reason),
        }
    }
}

/// Extract `WPMMCC_REVISION` / `WPMMCC_REVISION_DIGEST` from `docker inspect` Env + Labels JSON.
pub fn parse_container_revision_markers(
    env_json: &str,
    labels_json: &str,
) -> (Option<u32>, Option<String>) {
    let mut rev: Option<u32> = None;
    let mut digest: Option<String> = None;

    if let Ok(Value::Object(labels)) = serde_json::from_str::<Value>(labels_json.trim()) {
        if let Some(r) = labels
            .get("wpmmcc.revision")
            .or_else(|| labels.get("com.wpmmcc.revision"))
            .and_then(Value::as_str)
            .and_then(|s| s.trim().trim_start_matches('v').parse::<u32>().ok())
        {
            rev = Some(r);
        }
        if let Some(d) = labels
            .get("wpmmcc.revision_digest")
            .or_else(|| labels.get("com.wpmmcc.revision_digest"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            digest = Some(d.to_string());
        }
    }

    if let Ok(Value::Array(env_arr)) = serde_json::from_str::<Value>(env_json.trim()) {
        for item in env_arr {
            let Some(kv) = item.as_str() else { continue };
            if let Some(v) = kv.strip_prefix("WPMMCC_REVISION=")
                && rev.is_none()
                && let Ok(parsed) = v.trim().trim_start_matches('v').parse::<u32>()
            {
                rev = Some(parsed);
            } else if let Some(v) = kv.strip_prefix("WPMMCC_REVISION_DIGEST=")
                && digest.is_none()
                && !v.trim().is_empty()
            {
                digest = Some(v.trim().to_string());
            }
        }
    }
    (rev, digest)
}

#[derive(Debug, Clone)]
struct RuntimeObservation {
    engine_registered: bool,
    status: String,
    engine_running: Option<bool>,
    engine_container_id: Option<String>,
    observed_revision: Option<u32>,
    observed_revision_digest: Option<String>,
    observed_at: String,
}

impl RuntimeObservation {
    fn to_json(&self, container_id: &str, engine_started: bool, already_running: bool) -> Value {
        json!({
            "container_id": container_id,
            "engine_registered": self.engine_registered,
            "status": self.status,
            "engine_running": self.engine_running,
            "engine_container_id": self.engine_container_id,
            "observed_revision": self.observed_revision,
            "observed_revision_digest": self.observed_revision_digest,
            "observed_at": self.observed_at,
            "engine_started": engine_started,
            "already_running": already_running,
        })
    }
}

fn runtime_member_identities(
    reg: &PersistedFadeRegistry,
    channel_member_id: &str,
) -> BTreeSet<String> {
    let mut ids = BTreeSet::new();
    let channel_id = channel_member_id.trim();
    if !channel_id.is_empty() {
        ids.insert(channel_id.to_string());
    }
    if let Some(personal_member) = reg
        .workspaces
        .iter()
        .find(|w| w.workspace_id == PERSONAL_WORKSPACE_ID)
        .and_then(|w| w.active_member_id.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        ids.insert(personal_member.to_string());
    }
    ids
}

fn personal_local_container_owned_by(
    c: &ManagedContainerRecord,
    member_ids: &BTreeSet<String>,
) -> bool {
    if c.target_kind != "local" {
        return false;
    }
    if c.workspace_id != PERSONAL_WORKSPACE_ID && c.origin_workspace_id != PERSONAL_WORKSPACE_ID {
        return false;
    }
    match c
        .owner_member_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        None => true,
        Some(owner) => member_ids.contains(owner),
    }
}

fn default_schema_version() -> u32 {
    LOCAL_BINDINGS_SCHEMA_VERSION
}

fn binding_holds_runtime_cache(binding: &LocalRuntimeBinding, workspace_id: &str) -> bool {
    binding.channel_workspace_id == workspace_id
        && matches!(
            binding.state,
            LocalRuntimeBindingState::Active | LocalRuntimeBindingState::Releasing
        )
}

fn engine_reports_no_running_containers(stdout: &[u8]) -> bool {
    std::str::from_utf8(stdout).is_ok_and(|rows| {
        rows.lines()
            .all(|state| matches!(state.trim(), "created" | "exited" | "dead"))
    })
}

impl Default for LocalRuntimeBindingsStore {
    fn default() -> Self {
        Self {
            schema_version: LOCAL_BINDINGS_SCHEMA_VERSION,
            bindings: Vec::new(),
            pending_stops: BTreeMap::new(),
            pending_reports: BTreeMap::new(),
            pending_leave_reports: Vec::new(),
        }
    }
}

impl CommandBus {
    /// T3-10 (REQ-23 rule 4): Flush queued offline shared-container leave reports upon reconnect.
    pub(super) async fn flush_pending_container_leave_reports(
        &self,
        reg: &PersistedFadeRegistry,
        filter_ws: Option<&str>,
    ) -> Result<usize, CommandError> {
        let mut store = self.load_local_runtime_bindings()?;
        if store.pending_leave_reports.is_empty() {
            return Ok(0);
        }
        let mut remaining = Vec::with_capacity(store.pending_leave_reports.len());
        let mut flushed = 0usize;
        for rep in store.pending_leave_reports {
            if let Some(ws_filter) = filter_ws
                && rep.channel_workspace_id != ws_filter
            {
                remaining.push(rep);
                continue;
            }
            let acked = if let Ok(conn) =
                super::channel_projects::normalize_channel_conn(reg, &rep.channel_workspace_id)
                && let Ok(client) = CommandBus::build_org_http_client(&conn.org_url, 8)
                && let Ok(resp) = client
                    .post(format!(
                        "{}/v1/channel/containers/{}/leave",
                        conn.org_url.trim_end_matches('/'),
                        super::channel_projects::urlencoding(&rep.local_container_id)
                    ))
                    .bearer_auth(&conn.token)
                    .json(&json!({ "local_container_id": rep.local_container_id }))
                    .send()
                    .await
            {
                resp.status().is_success() || resp.status().as_u16() == 404
            } else {
                false
            };
            if acked {
                flushed += 1;
            } else {
                remaining.push(rep);
            }
        }
        if flushed > 0 {
            store.pending_leave_reports = remaining;
            self.save_local_runtime_bindings(&store)?;
        }
        Ok(flushed)
    }

    pub(super) fn runtime_binding_projects(
        &self,
        workspace_id: &str,
    ) -> Result<BTreeSet<String>, CommandError> {
        Ok(self
            .load_local_runtime_bindings()?
            .bindings
            .into_iter()
            .filter(|binding| binding_holds_runtime_cache(binding, workspace_id))
            .map(|binding| binding.channel_project_id)
            .collect())
    }

    pub(super) fn reconcile_denied_runtime_caches(
        &self,
        workspace_id: &str,
        denied: &BTreeSet<String>,
    ) -> Result<(), CommandError> {
        let in_use = self.runtime_binding_projects(workspace_id)?;
        for project_id in denied.difference(&in_use) {
            if let Err(err) = self.cleanup_runtime_cache(workspace_id, project_id) {
                tracing::warn!(code = ?err.code, "managed runtime cache cleanup deferred");
            }
        }
        Ok(())
    }

    /// D23: Reconcile zero-binding managed runtime caches when a channel workspace's
    /// signed offline lease naturally expires, license expires, workspace is revoked/disconnected,
    /// or member source-read permissions/project scope are revoked.
    /// Caches held by active/releasing bindings are skipped until engine stop confirmation.
    pub(super) fn reconcile_expired_or_revoked_runtime_caches(
        &self,
        reg: &PersistedFadeRegistry,
    ) -> Result<(), CommandError> {
        let now = Utc::now().to_rfc3339();
        for ws in &reg.workspaces {
            if ws.workspace_type != FadeWorkspaceType::Organization {
                continue;
            }
            let cached_ids = self.managed_runtime_cache_projects(&ws.workspace_id)?;
            if cached_ids.is_empty() {
                continue;
            }
            let workspace_denies_all = matches!(
                ws.connection_state,
                FadeConnectionState::RevokedLocked
                    | FadeConnectionState::DisconnectedLocked
                    | FadeConnectionState::OfflineLeaseExpired
            ) || ws.license_state == FadeLicenseState::ExpiredRestricted
                || (ws.connection_state == FadeConnectionState::OfflineLeaseValid
                    && (ws
                        .offline_lease_expires_at
                        .as_deref()
                        .is_some_and(|exp| is_time_expired(exp, &now))
                        || reg.offline_leases.get(&ws.workspace_id).is_none_or(|lease| {
                            is_time_expired(&lease.payload.expires_at, &now)
                                || !lease
                                    .payload
                                    .allowed_actions
                                    .contains(&FadeAction::ProjectSourceRead)
                        })))
                || (ws.connection_state == FadeConnectionState::ActiveOnline
                    && reg.member_grants.get(&ws.workspace_id).is_none_or(|m| {
                        m.status != "active" || !m.has_action(FadeAction::ProjectSourceRead)
                    }));
            if workspace_denies_all {
                self.reconcile_denied_runtime_caches(&ws.workspace_id, &cached_ids)?;
                continue;
            }
            if ws.connection_state == FadeConnectionState::ActiveOnline
                && let Some(member) = reg.member_grants.get(&ws.workspace_id)
            {
                let mut denied = BTreeSet::new();
                if let Ok(part) = self.load_workspace_partition(&ws.workspace_id) {
                    for pid in &cached_ids {
                        if part.denied_runtime_cache_projects.contains(pid)
                            || (!member.is_owner() && !member.granted_project_ids.contains(pid))
                        {
                            denied.insert(pid.clone());
                        }
                    }
                }
                if !denied.is_empty() {
                    self.reconcile_denied_runtime_caches(&ws.workspace_id, &denied)?;
                }
            }
        }
        Ok(())
    }

    /// Read-only view of the latest local runtime binding attached to a personal container.
    pub(crate) fn local_runtime_binding_for_container(
        &self,
        container_id: &str,
    ) -> Option<(String, String, Option<String>, String, String, u32)> {
        let store = self.load_local_runtime_bindings().ok()?;
        let binding = store
            .bindings
            .iter()
            .filter(|b| b.container_id == container_id)
            .max_by(|a, b| a.updated_at.cmp(&b.updated_at))?;
        Some(self.runtime_binding_view(binding))
    }

    /// Read-only view of the latest local runtime binding for a channel project revision.
    pub(crate) fn local_runtime_binding_for_channel_project(
        &self,
        channel_workspace_id: &str,
        channel_project_id: &str,
    ) -> Option<(String, String, Option<String>, String, String, u32)> {
        let store = self.load_local_runtime_bindings().ok()?;
        let binding = store
            .bindings
            .iter()
            .filter(|b| {
                b.channel_workspace_id == channel_workspace_id
                    && b.channel_project_id == channel_project_id
            })
            .max_by(|a, b| a.updated_at.cmp(&b.updated_at))?;
        Some(self.runtime_binding_view(binding))
    }

    fn runtime_binding_view(
        &self,
        binding: &LocalRuntimeBinding,
    ) -> (String, String, Option<String>, String, String, u32) {
        let now = Utc::now().to_rfc3339();
        let expired =
            binding.state == LocalRuntimeBindingState::Active && binding.is_expired_at(&now);
        let status = if expired {
            "releasing".to_string()
        } else {
            binding.state.as_str().to_string()
        };
        let reason = binding
            .release_reason
            .clone()
            .or_else(|| expired.then(|| "runtime_grant_expired".to_string()));
        (
            binding.binding_id.clone(),
            status,
            reason,
            binding.expires_at.clone(),
            binding.channel_project_id.clone(),
            binding.project_revision,
        )
    }

    fn local_runtime_bindings_path(&self) -> PathBuf {
        self.fade_root_dir().join("local-runtime-bindings.json")
    }

    fn load_local_runtime_bindings(&self) -> Result<LocalRuntimeBindingsStore, CommandError> {
        let path = self.local_runtime_bindings_path();
        match fs::symlink_metadata(&path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(fade_err(
                        ErrorCode::CorruptTrustStore,
                        "本地运行绑定文件异常（拒绝符号链接）",
                        "请检查 fade/local-runtime-bindings.json 的权限与完整性。",
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(LocalRuntimeBindingsStore::default());
            }
            Err(e) => {
                return Err(fade_err(
                    ErrorCode::InternalError,
                    format!("读取本地运行绑定文件失败: {e}"),
                    "",
                ));
            }
        }
        let raw = fs::read_to_string(&path).map_err(|e| {
            fade_err(
                ErrorCode::InternalError,
                format!("读取本地运行绑定文件失败: {e}"),
                "",
            )
        })?;
        if raw.trim().is_empty() {
            return Err(fade_err(
                ErrorCode::CorruptTrustStore,
                "本地运行绑定文件为空，已拒绝静默覆盖",
                "请恢复或清理 local-runtime-bindings.json。",
            ));
        }
        let parsed: LocalRuntimeBindingsStore = serde_json::from_str(&raw).map_err(|e| {
            fade_err(
                ErrorCode::CorruptTrustStore,
                format!("本地运行绑定文件 JSON 损坏: {e}"),
                "请恢复或清理 local-runtime-bindings.json。",
            )
        })?;
        if parsed.schema_version == 0 || parsed.schema_version > LOCAL_BINDINGS_SCHEMA_VERSION {
            return Err(fade_err(
                ErrorCode::CorruptTrustStore,
                format!("不支持的本地运行绑定 schema_version={}", parsed.schema_version),
                "请升级客户端或恢复兼容文件。",
            ));
        }
        Ok(parsed)
    }

    fn save_local_runtime_bindings(
        &self,
        store: &LocalRuntimeBindingsStore,
    ) -> Result<(), CommandError> {
        let path = self.local_runtime_bindings_path();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| {
                fade_err(
                    ErrorCode::InternalError,
                    format!("创建运行绑定目录失败: {e}"),
                    "",
                )
            })?;
        }
        let bytes = serde_json::to_vec_pretty(store).map_err(|e| {
            fade_err(
                ErrorCode::InternalError,
                format!("序列化运行绑定失败: {e}"),
                "",
            )
        })?;
        atomic_write_bytes_with_options(
            &path,
            &bytes,
            &AtomicWriteOptions {
                mode: Some(0o600),
                symlink_policy: SymlinkPolicy::RejectSymlink,
                ..Default::default()
            },
        )
        .map_err(|e| {
            fade_err(
                ErrorCode::InternalError,
                format!("保存运行绑定失败: {e}"),
                "",
            )
        })
    }

    fn update_personal_container_for_binding(
        &self,
        container_id: &str,
        binding_id: Option<&str>,
        clear_runtime_fields: bool,
        force_stopped: bool,
        now: &str,
    ) -> Result<Option<wpmmcc_protocol::ManagedContainerRecord>, CommandError> {
        let store = self.v2_store_dir_for_ws(PERSONAL_WORKSPACE_ID)?;
        let containers_file = store.join("containers.json");
        let mut containers: Vec<wpmmcc_protocol::ManagedContainerRecord> =
            v2_hub::read_json_vec(&containers_file)?;
        let mut updated = None;
        for c in &mut containers {
            if c.container_id == container_id {
                if clear_runtime_fields {
                    if c.runtime_binding_id.as_deref() != binding_id {
                        break;
                    }
                    c.runtime_binding_id = None;
                    c.tunnel_domain = None;
                    if force_stopped {
                        c.status = "stopped".into();
                    }
                } else {
                    c.runtime_binding_id = binding_id.map(str::to_string);
                }
                c.updated_at = now.to_string();
                updated = Some(c.clone());
                break;
            }
        }
        if updated.is_some() {
            atomic_write_json(&containers_file, &containers).map_err(|e| {
                fade_err(
                    ErrorCode::InternalError,
                    format!("保存容器运行绑定字段失败: {e}"),
                    "",
                )
            })?;
        }
        Ok(updated)
    }

    async fn authorize_runtime_project_context(
        &self,
        reg: &PersistedFadeRegistry,
        caller: &CallerContext,
        local_workspace_id: &str,
        channel_workspace_id: &str,
        channel_project_id: &str,
    ) -> Result<RuntimeSelectorContext, CommandError> {
        let local_ws = local_workspace_id.trim();
        if !local_ws.is_empty() && local_ws != PERSONAL_WORKSPACE_ID {
            return Err(fade_err(
                ErrorCode::AuthScopeViolation,
                "本地容器运行绑定只能建立在个人空间",
                "",
            ));
        }
        let conn = normalize_channel_conn(reg, channel_workspace_id)?;
        let channel_ws_id = channel_workspace_id.trim().to_string();
        let channel_pid = channel_project_id.trim().to_string();
        if channel_pid.is_empty() {
            return Err(fade_err(
                ErrorCode::ValidationFailed,
                "缺少频道项目 ID",
                "",
            ));
        }
        let (env, current_revision, _) = fetch_channel_project(&conn, &channel_pid).await?;
        if env.remote_only {
            return Err(fade_err(
                ErrorCode::AuthScopeViolation,
                "该频道项目为 remote_only，只能在频道环境运行，禁止本地容器运行绑定",
                "",
            ));
        }
        self.check_workspace_auth(
            reg,
            &channel_ws_id,
            Some(env.clone()),
            FadeAction::ProjectSourceRead,
            caller,
            false,
        )?;
        self.check_workspace_auth(
            reg,
            &channel_ws_id,
            Some(env.clone()),
            FadeAction::LocalRuntimeExec,
            caller,
            false,
        )?;
        if current_revision == 0 {
            return Err(fade_err(
                ErrorCode::ProjectNotFound,
                "频道项目尚无已批准修订",
                "",
            ));
        }
        let member_id = reg
            .member_grants
            .get(&channel_ws_id)
            .map(|m| m.member_id.clone())
            .or_else(|| conn.ws.active_member_id.clone())
            .ok_or_else(|| fade_err(ErrorCode::AuthScopeViolation, "缺少频道成员身份", ""))?;
        Ok(RuntimeSelectorContext {
            conn,
            env,
            channel_ws_id,
            channel_pid,
            current_revision,
            member_id,
        })
    }

    async fn observe_local_container_engine(
        &self,
        container_id: &str,
        sidecar: &v2_hub::ContainerRuntimeSidecarStore,
    ) -> RuntimeObservation {
        let observed_at = Utc::now().to_rfc3339();
        let Some(entry) = sidecar.entries.get(container_id) else {
            return RuntimeObservation {
                engine_registered: false,
                status: "unregistered".into(),
                engine_running: None,
                engine_container_id: None,
                observed_revision: None,
                observed_revision_digest: None,
                observed_at,
            };
        };
        if entry.target_kind != "local" || entry.engine_container_id.trim().is_empty() {
            return RuntimeObservation {
                engine_registered: false,
                status: "unregistered".into(),
                engine_running: None,
                engine_container_id: (!entry.engine_container_id.trim().is_empty())
                    .then(|| entry.engine_container_id.clone()),
                observed_revision: None,
                observed_revision_digest: None,
                observed_at,
            };
        }
        let Some(bin) = v2_hub::local_engine_bin_for_driver(&entry.engine_driver) else {
            return RuntimeObservation {
                engine_registered: true,
                status: "engine_unavailable".into(),
                engine_running: None,
                engine_container_id: Some(entry.engine_container_id.clone()),
                observed_revision: None,
                observed_revision_digest: None,
                observed_at,
            };
        };
        let (status, engine_running) = if let (Some(cdir), Some(cproj)) = (
            entry.compose_project_dir.as_deref(),
            entry.compose_project_name.as_deref(),
        ) {
            let cf = Path::new(cdir).join("docker-compose.yml");
            if !cf.is_file() {
                ("degraded".to_string(), None)
            } else {
                let filter = format!("label=com.docker.compose.project={cproj}");
                match v2_hub::run_local_engine_cmd(
                    &bin,
                    &["ps", "--all", "--filter", &filter, "--format", "{{.State}}"],
                    Duration::from_secs(10),
                )
                .await
                {
                    Ok(out) if out.status.success() => {
                        let states: Vec<&str> = std::str::from_utf8(&out.stdout)
                            .unwrap_or("")
                            .lines()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .collect();
                        if states.contains(&"running") {
                            ("running".to_string(), Some(true))
                        } else if states.is_empty()
                            || states
                                .iter()
                                .all(|s| matches!(*s, "created" | "exited" | "dead"))
                        {
                            ("stopped".to_string(), Some(false))
                        } else {
                            ("degraded".to_string(), None)
                        }
                    }
                    Ok(out) => {
                        let stderr = String::from_utf8_lossy(&out.stderr).to_ascii_lowercase();
                        if stderr.contains("cannot connect") || stderr.contains("daemon") {
                            ("engine_unavailable".to_string(), None)
                        } else {
                            ("degraded".to_string(), None)
                        }
                    }
                    Err(_) => ("engine_unavailable".to_string(), None),
                }
            }
        } else {
            match v2_hub::run_local_engine_cmd(
                &bin,
                &[
                    "inspect",
                    "--format",
                    "{{.State.Running}}",
                    &entry.engine_container_id,
                ],
                Duration::from_secs(8),
            )
            .await
            {
                Ok(out) if out.status.success() => {
                    if String::from_utf8_lossy(&out.stdout).trim() == "true" {
                        ("running".to_string(), Some(true))
                    } else {
                        ("stopped".to_string(), Some(false))
                    }
                }
                Ok(out) => {
                    let stderr = String::from_utf8_lossy(&out.stderr).to_ascii_lowercase();
                    if stderr.contains("cannot connect") || stderr.contains("daemon") {
                        ("engine_unavailable".to_string(), None)
                    } else {
                        ("degraded".to_string(), None)
                    }
                }
                Err(_) => ("engine_unavailable".to_string(), None),
            }
        };
        // T3-9 (REQ-22): When the container is observed running, read back its actual
        // `WPMMCC_REVISION` / `WPMMCC_REVISION_DIGEST` env & labels from the container engine.
        let (observed_revision, observed_revision_digest) = if engine_running == Some(true) {
            let inspect_target = if let Some(cproj) = entry.compose_project_name.as_deref() {
                let filter = format!("label=com.docker.compose.project={cproj}");
                v2_hub::run_local_engine_cmd(
                    &bin,
                    &["ps", "-q", "--filter", &filter],
                    Duration::from_secs(6),
                )
                .await
                .ok()
                .filter(|o| o.status.success())
                .and_then(|o| {
                    String::from_utf8_lossy(&o.stdout)
                        .lines()
                        .map(str::trim)
                        .find(|l| !l.is_empty())
                        .map(str::to_string)
                })
                .unwrap_or_else(|| entry.engine_container_id.clone())
            } else {
                entry.engine_container_id.clone()
            };
            match v2_hub::run_local_engine_cmd(
                &bin,
                &[
                    "inspect",
                    "--format",
                    "{{json .Config.Env}}\n{{json .Config.Labels}}",
                    &inspect_target,
                ],
                Duration::from_secs(6),
            )
            .await
            {
                Ok(out) if out.status.success() => {
                    let stdout = String::from_utf8_lossy(&out.stdout);
                    let mut lines = stdout.lines();
                    let env_json = lines.next().unwrap_or("[]");
                    let labels_json = lines.next().unwrap_or("{}");
                    parse_container_revision_markers(env_json, labels_json)
                }
                _ => (None, None),
            }
        } else {
            (None, None)
        };
        RuntimeObservation {
            engine_registered: true,
            status,
            engine_running,
            engine_container_id: Some(entry.engine_container_id.clone()),
            observed_revision,
            observed_revision_digest,
            observed_at,
        }
    }

    async fn start_local_container_engine_for_binding(
        &self,
        container_id: &str,
    ) -> Result<(RuntimeObservation, bool), CommandError> {
        let store = self.v2_store_dir_for_ws(PERSONAL_WORKSPACE_ID)?;
        let sidecar_path = store.join(CONTAINER_RUNTIME_SIDECAR_FILE);
        let sidecar = v2_hub::load_container_runtime_sidecar(&sidecar_path)?;
        let entry = sidecar.entries.get(container_id).cloned().ok_or_else(|| {
            fade_err(
                ErrorCode::ValidationFailed,
                "缺少已登记的运行引擎实例，不能实际启动容器",
                "请在个人空间容器菜单重新创建或登记该容器。",
            )
        })?;
        if entry.target_kind != "local" || entry.engine_container_id.trim().is_empty() {
            return Err(fade_err(
                ErrorCode::ValidationFailed,
                "缺少已登记的本地运行引擎实例，不能实际启动容器",
                "请在个人空间容器菜单重新创建或登记该容器。",
            ));
        }
        let bin = v2_hub::local_engine_bin_for_driver(&entry.engine_driver).ok_or_else(|| {
            CommandError {
                code: ErrorCode::EnvUnavailable,
                message: "本机容器引擎不可达，无法实际启动容器".into(),
                hint: "请启动 Docker/Podman 后重试。".into(),
                retryable: true,
                trace_id: None,
            }
        })?;
        let pre = self
            .observe_local_container_engine(container_id, &sidecar)
            .await;
        if pre.status == "running" && pre.engine_running == Some(true) {
            return Ok((pre, true));
        }
        if pre.status == "engine_unavailable" {
            return Err(CommandError {
                code: ErrorCode::EnvUnavailable,
                message: "本机容器引擎不可达，无法实际启动容器".into(),
                hint: "请启动 Docker/Podman 后重试。".into(),
                retryable: true,
                trace_id: None,
            });
        }
        let output = if let (Some(cdir), Some(cproj)) = (
            entry.compose_project_dir.as_deref(),
            entry.compose_project_name.as_deref(),
        ) {
            let cf = Path::new(cdir).join("docker-compose.yml");
            if !cf.is_file() {
                return Err(fade_err(
                    ErrorCode::ValidationFailed,
                    "缺少 Compose 项目文件，无法启动容器",
                    "",
                ));
            }
            let cf_str = cf.to_string_lossy().into_owned();
            v2_hub::run_local_engine_cmd(
                &bin,
                &["compose", "-p", cproj, "-f", &cf_str, "start"],
                Duration::from_secs(60),
            )
            .await?
        } else {
            v2_hub::run_local_engine_cmd(
                &bin,
                &["start", &entry.engine_container_id],
                Duration::from_secs(60),
            )
            .await?
        };
        if !output.status.success() {
            return Err(CommandError {
                code: ErrorCode::EnvUnavailable,
                message: format!(
                    "本机容器启动操作失败: {}",
                    String::from_utf8_lossy(&output.stderr).trim()
                ),
                hint: "运行绑定保持有效，但容器未确认运行；请检查本机容器引擎后重试。".into(),
                retryable: true,
                trace_id: None,
            });
        }
        let post = self
            .observe_local_container_engine(container_id, &sidecar)
            .await;
        if post.status != "running" || post.engine_running != Some(true) {
            return Err(CommandError {
                code: ErrorCode::EnvUnavailable,
                message: format!("本机容器启动后未确认运行 (status={})", post.status),
                hint: "运行绑定保持有效，但容器未确认运行；请检查容器日志后重试。".into(),
                retryable: true,
                trace_id: None,
            });
        }
        Ok((post, false))
    }

    fn mark_personal_container_running_after_start(
        &self,
        container_id: &str,
        binding_id: &str,
    ) -> Result<(), CommandError> {
        let store = self.v2_store_dir_for_ws(PERSONAL_WORKSPACE_ID)?;
        let now = Utc::now().to_rfc3339();
        let containers_file = store.join("containers.json");
        let mut containers: Vec<ManagedContainerRecord> =
            v2_hub::read_json_vec(&containers_file)?;
        if let Some(c) = containers.iter_mut().find(|c| c.container_id == container_id) {
            c.status = "running".into();
            c.runtime_binding_id = Some(binding_id.to_string());
            c.updated_at = now.clone();
        }
        atomic_write_json(&containers_file, &containers).map_err(|e| {
            fade_err(
                ErrorCode::InternalError,
                format!("保存容器运行状态失败: {e}"),
                "",
            )
        })?;
        let sidecar_path = store.join(CONTAINER_RUNTIME_SIDECAR_FILE);
        let mut sidecar = v2_hub::load_container_runtime_sidecar(&sidecar_path)?;
        if let Some(entry) = sidecar.entries.get_mut(container_id) {
            entry.last_observed_state = "running".into();
            entry.updated_at = now;
        }
        v2_hub::save_container_runtime_sidecar(&sidecar_path, &sidecar)?;
        Ok(())
    }

    /// Stop the local engine container (compose or standalone) with timeout + best-effort force kill.
    /// Returns `(stop_attempted, engine_confirmed_stopped, notes)`.
    async fn stop_local_container_engine_for_binding(
        &self,
        container_id: &str,
    ) -> (bool, bool, Vec<String>) {
        let mut notes = Vec::new();
        let Ok(store) = self.v2_store_dir_for_ws(PERSONAL_WORKSPACE_ID) else {
            notes.push("personal_store_unavailable".into());
            return (false, false, notes);
        };
        let sidecar_path = store.join(CONTAINER_RUNTIME_SIDECAR_FILE);
        let mut sidecar = match v2_hub::load_container_runtime_sidecar(&sidecar_path) {
            Ok(s) => s,
            Err(_) => {
                notes.push("sidecar_unreadable".into());
                return (false, false, notes);
            }
        };
        let Some(entry) = sidecar.entries.get(container_id).cloned() else {
            notes.push("no_engine_instance_registered".into());
            return (false, false, notes);
        };
        if entry.target_kind != "local" {
            notes.push("non_local_target".into());
            return (false, false, notes);
        }
        let Some(bin) = v2_hub::local_engine_bin_for_driver(&entry.engine_driver) else {
            notes.push("engine_binary_unavailable".into());
            return (false, false, notes);
        };
        let mut stop_ok = false;
        if let (Some(cdir), Some(cproj)) = (
            entry.compose_project_dir.as_deref(),
            entry.compose_project_name.as_deref(),
        ) {
            let cf = Path::new(cdir).join("docker-compose.yml");
            if cf.is_file() {
                let cf_str = cf.to_string_lossy().into_owned();
                match v2_hub::run_local_engine_cmd(
                    &bin,
                    &["compose", "-p", cproj, "-f", &cf_str, "stop"],
                    Duration::from_secs(30),
                )
                .await
                {
                    Ok(out) if out.status.success() => stop_ok = true,
                    Ok(out) => notes.push(format!(
                        "compose_stop_failed:{}",
                        String::from_utf8_lossy(&out.stderr).trim()
                    )),
                    Err(e) => notes.push(format!("compose_stop_error:{}", e.message)),
                }
                if !stop_ok {
                    match v2_hub::run_local_engine_cmd(
                        &bin,
                        &["compose", "-p", cproj, "-f", &cf_str, "kill"],
                        Duration::from_secs(20),
                    )
                    .await
                    {
                        Ok(out) if out.status.success() => {
                            notes.push("compose_kill_fallback".into())
                        }
                        Ok(_) => notes.push("compose_kill_failed".into()),
                        Err(e) => notes.push(format!("compose_kill_error:{}", e.message)),
                    }
                }
            } else {
                notes.push("compose_file_missing".into());
            }
        } else if !entry.engine_container_id.trim().is_empty() {
            match v2_hub::run_local_engine_cmd(
                &bin,
                &["stop", &entry.engine_container_id],
                Duration::from_secs(30),
            )
            .await
            {
                Ok(out) if out.status.success() => stop_ok = true,
                Ok(out) => notes.push(format!(
                    "engine_stop_failed:{}",
                    String::from_utf8_lossy(&out.stderr).trim()
                )),
                Err(e) => notes.push(format!("engine_stop_error:{}", e.message)),
            }
            if !stop_ok {
                match v2_hub::run_local_engine_cmd(
                    &bin,
                    &["kill", &entry.engine_container_id],
                    Duration::from_secs(20),
                )
                .await
                {
                    Ok(out) if out.status.success() => notes.push("engine_kill_fallback".into()),
                    Ok(_) => notes.push("engine_kill_failed".into()),
                    Err(e) => notes.push(format!("engine_kill_error:{}", e.message)),
                }
            }
        } else {
            notes.push("engine_container_id_missing".into());
        }
        let filter = match entry.compose_project_name.as_deref() {
            Some(project) if !project.is_empty() => {
                Some(format!("label=com.docker.compose.project={project}"))
            }
            None if !entry.engine_container_id.trim().is_empty() => {
                Some(format!("id={}", entry.engine_container_id))
            }
            _ => None,
        };
        let confirmed = if let Some(filter) = filter {
            match v2_hub::run_local_engine_cmd(
                &bin,
                &["ps", "--all", "--filter", &filter, "--format", "{{.State}}"],
                Duration::from_secs(10),
            )
            .await
            {
                Ok(out) if out.status.success() => {
                    engine_reports_no_running_containers(&out.stdout)
                }
                _ => false,
            }
        } else {
            false
        };
        if !confirmed {
            notes.push("engine_stop_not_confirmed".into());
        }
        if let Some(e) = sidecar.entries.get_mut(container_id) {
            e.last_observed_state = if confirmed {
                "stopped"
            } else {
                "stop_requested"
            }
            .into();
            e.updated_at = Utc::now().to_rfc3339();
            let _ = v2_hub::save_container_runtime_sidecar(&sidecar_path, &sidecar);
        }
        (true, confirmed, notes)
    }

    async fn report_runtime_binding_release_online(
        &self,
        reg: &PersistedFadeRegistry,
        binding: &LocalRuntimeBinding,
        reason: &str,
    ) -> bool {
        let Ok(conn) = normalize_channel_conn(reg, &binding.channel_workspace_id) else {
            return false;
        };
        let path = format!(
            "/v1/channel/runtime-bindings/{}/release",
            urlencoding(&binding.binding_id)
        );
        match channel_post_json(&conn, &path, &json!({ "reason": reason })).await {
            Ok(result) => {
                result["ok"] == true && result["binding"]["binding_id"] == binding.binding_id
            }
            Err(err) => {
                tracing::debug!(code = ?err.code, "runtime binding release report deferred");
                false
            }
        }
    }

    async fn flush_runtime_release_report(
        &self,
        reg: &PersistedFadeRegistry,
        binding: &LocalRuntimeBinding,
        reason: &str,
    ) -> Result<(), CommandError> {
        if self
            .report_runtime_binding_release_online(reg, binding, reason)
            .await
        {
            let mut store = self.load_local_runtime_bindings()?;
            store.pending_reports.remove(&binding.binding_id);
            self.save_local_runtime_bindings(&store)?;
        }
        Ok(())
    }

    pub(super) async fn stop_and_release_local_binding(
        &self,
        reg: &PersistedFadeRegistry,
        binding_id: &str,
        terminal_state: LocalRuntimeBindingState,
        reason: &str,
    ) -> Result<LocalRuntimeBinding, CommandError> {
        let mut store = self.load_local_runtime_bindings()?;
        let Some(b) = store
            .bindings
            .iter()
            .find(|b| b.binding_id == binding_id)
            .cloned()
        else {
            return Err(fade_err(
                ErrorCode::ProjectNotFound,
                format!("本地运行绑定 `{binding_id}` 不存在"),
                "",
            ));
        };
        if b.state != LocalRuntimeBindingState::Active
            && b.state != LocalRuntimeBindingState::Releasing
        {
            return Ok(b);
        }
        let intent = store
            .pending_stops
            .entry(binding_id.to_string())
            .or_insert_with(|| PendingStop {
                terminal_state,
                reason: reason.to_string(),
            })
            .clone();
        let mut releasing = b;
        releasing.state = LocalRuntimeBindingState::Releasing;
        releasing.release_reason = Some(intent.reason.clone());
        releasing.updated_at = Utc::now().to_rfc3339();
        if let Some(slot) = store
            .bindings
            .iter_mut()
            .find(|x| x.binding_id == binding_id)
        {
            *slot = releasing.clone();
        }
        self.save_local_runtime_bindings(&store)?;

        let (engine_attempted, engine_confirmed, notes) = self
            .stop_local_container_engine_for_binding(&releasing.container_id)
            .await;
        if !engine_confirmed {
            tracing::warn!(
                binding = binding_id,
                attempted = engine_attempted,
                "runtime stop not yet confirmed"
            );
            return Ok(releasing);
        }
        self.finish_confirmed_runtime_stop(reg, releasing, intent, &notes)
            .await
    }

    async fn finish_confirmed_runtime_stop(
        &self,
        reg: &PersistedFadeRegistry,
        b: LocalRuntimeBinding,
        intent: PendingStop,
        notes: &[String],
    ) -> Result<LocalRuntimeBinding, CommandError> {
        let binding_id = &b.binding_id;
        let reason = &intent.reason;
        let now = Utc::now().to_rfc3339();
        let mut store = self.load_local_runtime_bindings()?;
        let Some(current) = store.bindings.iter().find(|x| &x.binding_id == binding_id) else {
            return Err(fade_err(
                ErrorCode::InternalError,
                "找不到待释放的本地运行绑定",
                "",
            ));
        };
        if current.state != LocalRuntimeBindingState::Releasing {
            return Ok(current.clone());
        }
        self.update_personal_container_for_binding(
            &b.container_id,
            Some(binding_id),
            true,
            true,
            &now,
        )?;
        if !store.bindings.iter().any(|other| {
            &other.binding_id != binding_id
                && other.channel_project_id == b.channel_project_id
                && binding_holds_runtime_cache(other, &b.channel_workspace_id)
        }) && let Err(err) =
            self.cleanup_runtime_cache(&b.channel_workspace_id, &b.channel_project_id)
        {
            tracing::warn!(code = ?err.code, "managed runtime cache cleanup deferred");
        }
        let slot = store
            .bindings
            .iter_mut()
            .find(|x| &x.binding_id == binding_id)
            .expect("binding checked");
        slot.state = intent.terminal_state;
        slot.released_at = Some(now.clone());
        slot.last_verified_at = now.clone();
        slot.updated_at = now.clone();
        let saved = slot.clone();
        store.pending_stops.remove(binding_id);
        store
            .pending_reports
            .insert(binding_id.clone(), reason.clone());
        self.save_local_runtime_bindings(&store)?;
        record_audit(
            &self.index,
            "fade.channel.runtime_binding.stop_release",
            &b.channel_project_id,
            format!(
                "binding={} container={} state={} reason={} engine_confirmed_stopped=true notes={:?} (container definition/images/volumes/personal files preserved)",
                binding_id,
                b.container_id,
                intent.terminal_state.as_str(),
                reason,
                notes
            ),
        );
        let _ = self.record_fade_operational_task(
            "runtime_binding",
            "deploy",
            &format!("频道项目本地运行已自动停止释放 ({})", b.channel_project_id),
            binding_id,
            "done",
            0,
            None,
            Some(reason),
            None,
        );
        self.flush_runtime_release_report(reg, &saved, reason)
            .await?;
        Ok(saved)
    }

    fn binding_local_denial(
        &self,
        reg: &PersistedFadeRegistry,
        binding: &LocalRuntimeBinding,
        now: &str,
    ) -> Option<(LocalRuntimeBindingState, String)> {
        if binding.is_expired_at(now) {
            return Some((
                LocalRuntimeBindingState::Expired,
                "runtime_grant_expired".into(),
            ));
        }
        let ws = reg
            .workspaces
            .iter()
            .find(|w| w.workspace_id == binding.channel_workspace_id);
        let Some(ws) = ws else {
            return Some((
                LocalRuntimeBindingState::Revoked,
                "channel_workspace_missing".into(),
            ));
        };
        match ws.connection_state {
            FadeConnectionState::DisconnectedLocked => {
                return Some((
                    LocalRuntimeBindingState::Revoked,
                    "channel_disconnected_locked".into(),
                ));
            }
            FadeConnectionState::RevokedLocked => {
                return Some((
                    LocalRuntimeBindingState::Revoked,
                    "channel_workspace_revoked".into(),
                ));
            }
            FadeConnectionState::OfflineLeaseExpired => {
                return Some((
                    LocalRuntimeBindingState::Expired,
                    "offline_lease_expired".into(),
                ));
            }
            FadeConnectionState::OfflineLeaseValid => {
                if ws
                    .offline_lease_expires_at
                    .as_deref()
                    .is_some_and(|exp| is_time_expired(exp, now))
                {
                    return Some((
                        LocalRuntimeBindingState::Expired,
                        "offline_lease_expired".into(),
                    ));
                }
                if let Some(lease) = reg.offline_leases.get(&binding.channel_workspace_id) {
                    if is_time_expired(&lease.payload.expires_at, now) {
                        return Some((
                            LocalRuntimeBindingState::Expired,
                            "offline_lease_expired".into(),
                        ));
                    }
                    if !lease.payload.allowed_actions.contains(&FadeAction::LocalRuntimeExec)
                        || !lease
                            .payload
                            .allowed_actions
                            .contains(&FadeAction::ProjectSourceRead)
                    {
                        return Some((
                            LocalRuntimeBindingState::Revoked,
                            "offline_lease_action_revoked".into(),
                        ));
                    }
                } else {
                    return Some((
                        LocalRuntimeBindingState::Expired,
                        "offline_lease_missing".into(),
                    ));
                }
            }
            _ => {}
        }
        if ws.license_state == FadeLicenseState::ExpiredRestricted {
            return Some((
                LocalRuntimeBindingState::Expired,
                "license_expired".into(),
            ));
        }
        let Some(member) = reg.member_grants.get(&binding.channel_workspace_id) else {
            return Some((
                LocalRuntimeBindingState::Revoked,
                "member_grant_missing".into(),
            ));
        };
        if member.status != "active" {
            return Some((
                LocalRuntimeBindingState::Revoked,
                "member_inactive".into(),
            ));
        }
        if !member.has_action(FadeAction::LocalRuntimeExec)
            || !member.has_action(FadeAction::ProjectSourceRead)
        {
            return Some((
                LocalRuntimeBindingState::Revoked,
                "role_runtime_permission_revoked".into(),
            ));
        }
        if !member.is_owner()
            && !member.granted_project_ids.contains(&binding.channel_project_id)
        {
            return Some((
                LocalRuntimeBindingState::Revoked,
                "project_scope_revoked".into(),
            ));
        }
        if self
            .load_workspace_partition(&binding.channel_workspace_id)
            .is_ok_and(|part| {
                part.denied_runtime_cache_projects
                    .contains(&binding.channel_project_id)
            })
        {
            return Some((
                LocalRuntimeBindingState::Revoked,
                "channel_project_local_source_unavailable".into(),
            ));
        }
        let Some(device) = reg.device_records.get(&binding.channel_workspace_id) else {
            return Some((
                LocalRuntimeBindingState::Revoked,
                "device_record_missing".into(),
            ));
        };
        if device.status != "active" {
            return Some((
                LocalRuntimeBindingState::Revoked,
                "device_revoked".into(),
            ));
        }
        if !device.local_exec_authorized {
            return Some((
                LocalRuntimeBindingState::Revoked,
                "device_local_exec_disabled".into(),
            ));
        }
        if member.member_id != binding.created_by_member_id
            || ws.device_id != binding.created_by_device_id
        {
            return Some((
                LocalRuntimeBindingState::Revoked,
                "binding_identity_mismatch".into(),
            ));
        }
        None
    }

    async fn verify_and_maybe_renew_binding(
        &self,
        reg: &PersistedFadeRegistry,
        binding_id: &str,
        allow_online_renew: bool,
    ) -> Result<LocalRuntimeBinding, CommandError> {
        let store = self.load_local_runtime_bindings()?;
        let binding = store
            .bindings
            .iter()
            .find(|b| b.binding_id == binding_id)
            .cloned()
            .ok_or_else(|| {
                fade_err(
                    ErrorCode::ProjectNotFound,
                    format!("本地运行绑定 `{binding_id}` 不存在"),
                    "",
                )
            })?;
        if binding.state != LocalRuntimeBindingState::Active {
            return Ok(binding);
        }
        let now = Utc::now().to_rfc3339();
        if let Some((terminal, reason)) = self.binding_local_denial(reg, &binding, &now) {
            return self
                .stop_and_release_local_binding(reg, binding_id, terminal, &reason)
                .await;
        }
        let ws = reg
            .workspaces
            .iter()
            .find(|w| w.workspace_id == binding.channel_workspace_id)
            .cloned()
            .ok_or_else(|| {
                fade_err(ErrorCode::AuthScopeViolation, "频道工作空间不存在", "")
            })?;
        if ws.connection_state == FadeConnectionState::ActiveOnline && allow_online_renew {
            let Ok(conn) = normalize_channel_conn(reg, &binding.channel_workspace_id) else {
                return self
                    .stop_and_release_local_binding(
                        reg,
                        binding_id,
                        LocalRuntimeBindingState::Revoked,
                        "channel_credentials_missing",
                    )
                    .await;
            };
            let path = format!(
                "/v1/channel/projects/{}/runtime-grants",
                urlencoding(&binding.channel_project_id)
            );
            let body = json!({
                "binding_id": binding.binding_id,
                "device_id": binding.created_by_device_id,
                "project_revision": binding.project_revision,
                "container_id": binding.container_id,
            });
            match channel_post_json(&conn, &path, &body).await {
                Ok(res) => {
                    let grant_val = res.get("grant").cloned().unwrap_or(Value::Null);
                    let grant: SignedOrgRuntimeGrant = match serde_json::from_value(grant_val) {
                        Ok(g) => g,
                        Err(_) => {
                            return self
                                .stop_and_release_local_binding(
                                    reg,
                                    binding_id,
                                    LocalRuntimeBindingState::Revoked,
                                    "runtime_grant_response_invalid",
                                )
                                .await;
                        }
                    };
                    // The server stamps issued_at while handling the request; verify against a
                    // timestamp captured after the response so clock skew within the round trip
                    // does not reject a freshly issued grant.
                    let verified_at = Utc::now().to_rfc3339();
                    let verify = match conn.pubkey.as_deref() {
                        Some(pk) => grant.verify_active_at(
                            pk,
                            &binding.channel_workspace_id,
                            &binding.created_by_member_id,
                            &binding.created_by_device_id,
                            &verified_at,
                        ),
                        None => Err("ORG_PUBKEY_MISSING".to_string()),
                    };
                    if let Err(reason) = verify {
                        return self
                            .stop_and_release_local_binding(
                                reg,
                                binding_id,
                                LocalRuntimeBindingState::Revoked,
                                &format!("runtime_grant_verify_failed:{reason}"),
                            )
                            .await;
                    }
                    if grant.payload.project_id != binding.channel_project_id
                        || grant.payload.binding_id != binding.binding_id
                    {
                        return self
                            .stop_and_release_local_binding(
                                reg,
                                binding_id,
                                LocalRuntimeBindingState::Revoked,
                                "runtime_grant_scope_mismatch",
                            )
                            .await;
                    }
                    let mut store = self.load_local_runtime_bindings()?;
                    let mut out = None;
                    if let Some(slot) = store.bindings.iter_mut().find(|b| b.binding_id == binding_id) {
                        slot.state = LocalRuntimeBindingState::Active;
                        slot.runtime_grant_id = grant.payload.grant_id.clone();
                        slot.policy_version = grant.payload.policy_version;
                        slot.granted_at = grant.payload.issued_at.clone();
                        slot.expires_at = grant.payload.expires_at.clone();
                        slot.last_verified_at = verified_at.clone();
                        slot.updated_at = verified_at.clone();
                        slot.runtime_grant = Some(grant);
                        out = Some(slot.clone());
                    }
                    self.save_local_runtime_bindings(&store)?;
                    if let Some(b) = out {
                        let _ = self.update_personal_container_for_binding(
                            &b.container_id,
                            Some(&b.binding_id),
                            false,
                            false,
                            &verified_at,
                        );
                        return Ok(b);
                    }
                    return Err(fade_err(ErrorCode::InternalError, "更新运行绑定失败", ""));
                }
                Err(err) => {
                    let msg = err.message.to_ascii_lowercase();
                    let terminal = if msg.contains("runtime_binding_revoked")
                        || msg.contains("project_remote_only")
                        || msg.contains("scope_denied")
                        || msg.contains("permission")
                        || msg.contains("device")
                        || msg.contains("license")
                        || msg.contains("project_not_found")
                        || msg.contains("revision_not_available")
                    {
                        if msg.contains("license") || msg.contains("revision") {
                            LocalRuntimeBindingState::Expired
                        } else {
                            LocalRuntimeBindingState::Revoked
                        }
                    } else if err.code == ErrorCode::EnvUnavailable {
                        // Network unavailable: only keep running when offline lease/grant still valid.
                        if ws.connection_state == FadeConnectionState::OfflineLeaseValid
                            || !binding.is_expired_at(&now)
                        {
                            let mut store = self.load_local_runtime_bindings()?;
                            let mut renewed = None;
                            if let Some(slot) = store.bindings.iter_mut().find(|b| b.binding_id == binding_id) {
                                slot.last_verified_at = now.clone();
                                slot.updated_at = now.clone();
                                renewed = Some(slot.clone());
                            }
                            if let Some(b) = renewed {
                                self.save_local_runtime_bindings(&store)?;
                                return Ok(b);
                            }
                        }
                        LocalRuntimeBindingState::Expired
                    } else {
                        LocalRuntimeBindingState::Revoked
                    };
                    let reason = format!("runtime_renew_rejected:{:?}", err.code);
                    return self
                        .stop_and_release_local_binding(reg, binding_id, terminal, &reason)
                        .await;
                }
            }
        }
        let mut store = self.load_local_runtime_bindings()?;
        let mut out = None;
        if let Some(slot) = store.bindings.iter_mut().find(|b| b.binding_id == binding_id) {
            slot.last_verified_at = now.clone();
            slot.updated_at = now.clone();
            out = Some(slot.clone());
        }
        self.save_local_runtime_bindings(&store)?;
        out.ok_or_else(|| fade_err(ErrorCode::InternalError, "更新运行绑定失败", ""))
    }

    /// `D19` / `REQ-03` rule 4 / `DEFECT-R2-04`: When an Organization workspace enters
    /// `ExpiredRestricted`, `RevokedLocked`, `DisconnectedLocked`, or `OfflineLeaseExpired`,
    /// atomically pause (`enabled = false`) its scheduled workflows (`workflow-schedules.json`)
    /// and scheduled backup plans (`backup-plans.json`) so subsequent license renewal restores
    /// capability WITHOUT silently auto-restarting previously stopped channel jobs!
    /// Never touches `"personal"` or unrelated active organization workspaces.
    pub(crate) fn pause_expired_or_revoked_org_schedules(&self, reg: &PersistedFadeRegistry) {
        let now = Utc::now();
        let now_s = now.to_rfc3339();
        let mut restricted_ws_ids: Vec<String> = Vec::new();
        for ws in &reg.workspaces {
            if ws.workspace_type != FadeWorkspaceType::Organization {
                continue;
            }
            let workspace_restricted = matches!(
                ws.connection_state,
                FadeConnectionState::RevokedLocked
                    | FadeConnectionState::DisconnectedLocked
                    | FadeConnectionState::OfflineLeaseExpired
            ) || ws.license_state == FadeLicenseState::ExpiredRestricted
                || (ws.connection_state == FadeConnectionState::OfflineLeaseValid
                    && (ws
                        .offline_lease_expires_at
                        .as_deref()
                        .is_some_and(|exp| is_time_expired(exp, &now_s))
                        || reg.offline_leases.get(&ws.workspace_id).is_none_or(|lease| {
                            is_time_expired(&lease.payload.expires_at, &now_s)
                        })));
            if workspace_restricted {
                restricted_ws_ids.push(ws.workspace_id.clone());
            }
        }
        if restricted_ws_ids.is_empty() {
            return;
        }
        // 1. Pause persistent workflow schedules for restricted organization workspaces.
        let sched_path = self.workflow_schedules_path();
        if sched_path.is_file() {
            let store_lock = crate::workflow_bridge::workflow_schedules_store_lock(&sched_path);
            let _guard = store_lock.lock().unwrap_or_else(|e| e.into_inner());
            if let Ok(mut scheduler) =
                wpmmcc_workflow_engine::scheduler::PersistentWorkflowScheduler::load(sched_path)
            {
                for ws_id in &restricted_ws_ids {
                    if let Ok(paused) = scheduler.disable_workspace_schedules(ws_id, now)
                        && paused > 0
                    {
                        tracing::info!(
                            workspace_id = %ws_id,
                            paused_schedules = paused,
                            "paused organization workflow schedules on restriction (D19)"
                        );
                    }
                }
            }
        }
        // 2. Pause scheduled backup plans for restricted organization workspaces.
        for ws_id in &restricted_ws_ids {
            let Ok(store_dir) = self.v2_store_dir_for_ws(ws_id) else {
                continue;
            };
            let plans_file = store_dir.join("backup-plans.json");
            let Ok(mut plans) =
                crate::v2_hub::read_json_vec::<wpmmcc_protocol::BackupPlanRecord>(&plans_file)
            else {
                continue;
            };
            let mut changed = false;
            for plan in &mut plans {
                if plan.enabled {
                    plan.enabled = false;
                    plan.updated_at = now_s.clone();
                    changed = true;
                }
            }
            if changed {
                let _ = atomic_write_json(&plans_file, &plans);
                tracing::info!(
                    workspace_id = %ws_id,
                    "paused organization backup plans on restriction (D19)"
                );
            }
        }
    }

    /// Sweep all local runtime bindings; called from policy sync and timer-driven commands.
    pub(crate) async fn sweep_local_runtime_bindings(
        &self,
        allow_online_renew: bool,
    ) -> Result<Vec<LocalRuntimeBinding>, CommandError> {
        let reg = self.load_fade_registry()?;
        let _ = self.refresh_working_copy_locks(&reg);
        let _ = self.reconcile_expired_or_revoked_runtime_caches(&reg);
        self.pause_expired_or_revoked_org_schedules(&reg);
        let store = self.load_local_runtime_bindings()?;
        if allow_online_renew {
            for binding in &store.bindings {
                if let Some(reason) = store.pending_reports.get(&binding.binding_id) {
                    self.flush_runtime_release_report(&reg, binding, reason)
                        .await?;
                }
            }
        }
        let active_ids: Vec<String> = store
            .bindings
            .iter()
            .filter(|b| {
                b.state == LocalRuntimeBindingState::Active
                    || b.state == LocalRuntimeBindingState::Releasing
            })
            .map(|b| b.binding_id.clone())
            .collect();
        let mut results = Vec::new();
        for id in active_ids {
            let current = self.load_local_runtime_bindings()?;
            let Some(b) = current.bindings.iter().find(|b| b.binding_id == id).cloned() else {
                continue;
            };
            if b.state == LocalRuntimeBindingState::Releasing {
                match self
                    .stop_and_release_local_binding(
                        &reg,
                        &id,
                        LocalRuntimeBindingState::StoppedReleased,
                        "interrupted_release_recovered",
                    )
                    .await
                {
                    Ok(b) => results.push(b),
                    Err(err) => {
                        tracing::warn!(code = ?err.code, binding = %id, "runtime release retry deferred")
                    }
                }
                continue;
            }
            match self
                .verify_and_maybe_renew_binding(&reg, &id, allow_online_renew)
                .await
            {
                Ok(b) => results.push(b),
                Err(err) => {
                    tracing::warn!(code = ?err.code, binding = %id, "runtime binding sweep deferred");
                }
            }
        }
        Ok(results)
    }

}

fn is_time_expired(expires_at: &str, now_rfc3339: &str) -> bool {
    match (
        chrono::DateTime::parse_from_rfc3339(expires_at),
        chrono::DateTime::parse_from_rfc3339(now_rfc3339),
    ) {
        (Ok(exp), Ok(now)) => now >= exp,
        _ => true,
    }
}

pub(super) async fn handle_runtime_command(
    bus: &CommandBus,
    reg: &mut PersistedFadeRegistry,
    caller: &CallerContext,
    request: CommandRequest,
) -> Result<Value, CommandError> {
    match request {
        CommandRequest::FadeChannelRuntimeContainerCandidates {
            local_workspace_id,
            channel_workspace_id,
            channel_project_id,
        } => {
            let ctx = bus
                .authorize_runtime_project_context(
                    reg,
                    caller,
                    &local_workspace_id,
                    &channel_workspace_id,
                    &channel_project_id,
                )
                .await?;
            let personal_store = bus.v2_store_dir_for_ws(PERSONAL_WORKSPACE_ID)?;
            let containers_file = personal_store.join("containers.json");
            let containers: Vec<ManagedContainerRecord> =
                v2_hub::read_json_vec(&containers_file)?;
            let sidecar = v2_hub::load_container_runtime_sidecar(
                &personal_store.join(CONTAINER_RUNTIME_SIDECAR_FILE),
            )
            .unwrap_or_default();
            let binding_store = bus.load_local_runtime_bindings()?;
            let member_ids = runtime_member_identities(reg, &ctx.member_id);
            let mut rows: Vec<Value> = Vec::new();
            for c in containers
                .iter()
                .filter(|c| personal_local_container_owned_by(c, &member_ids))
            {
                let observation = bus
                    .observe_local_container_engine(&c.container_id, &sidecar)
                    .await;
                let latest = binding_store
                    .bindings
                    .iter()
                    .filter(|b| b.container_id == c.container_id)
                    .max_by(|a, b| a.updated_at.cmp(&b.updated_at));
                let view = latest.map(|b| bus.runtime_binding_view(b));
                let active = binding_store.bindings.iter().find(|b| {
                    b.container_id == c.container_id
                        && matches!(
                            b.state,
                            LocalRuntimeBindingState::Active | LocalRuntimeBindingState::Releasing
                        )
                });
                let bound_to_current = active.is_some_and(|b| {
                    b.channel_workspace_id == ctx.channel_ws_id
                        && b.channel_project_id == ctx.channel_pid
                });
                let bind_block_reason = active.map(|_| "runtime_binding_active".to_string());
                let mut val = serde_json::to_value(c).unwrap_or_else(|_| json!({}));
                if let Some(obj) = val.as_object_mut() {
                    obj.insert("recorded_status".into(), json!(c.status));
                    obj.insert("status".into(), json!(observation.status));
                    obj.insert(
                        "engine_registered".into(),
                        json!(observation.engine_registered),
                    );
                    obj.insert("engine_running".into(), json!(observation.engine_running));
                    obj.insert(
                        "engine_container_id".into(),
                        json!(observation.engine_container_id),
                    );
                    obj.insert(
                        "runtime_observed_at".into(),
                        json!(observation.observed_at),
                    );
                    obj.insert(
                        "runtime_binding_id".into(),
                        json!(view
                            .as_ref()
                            .map(|b| b.0.clone())
                            .or_else(|| c.runtime_binding_id.clone())),
                    );
                    obj.insert(
                        "runtime_binding_status".into(),
                        json!(view.as_ref().map(|b| b.1.clone())),
                    );
                    obj.insert(
                        "runtime_binding_reason".into(),
                        json!(view.as_ref().and_then(|b| b.2.clone())),
                    );
                    obj.insert(
                        "runtime_binding_expires_at".into(),
                        json!(view.as_ref().map(|b| b.3.clone())),
                    );
                    obj.insert(
                        "runtime_binding_project_id".into(),
                        json!(view.as_ref().map(|b| b.4.clone())),
                    );
                    obj.insert(
                        "runtime_binding_revision".into(),
                        json!(view.as_ref().map(|b| b.5)),
                    );
                    obj.insert("bindable".into(), json!(bind_block_reason.is_none()));
                    obj.insert("bind_block_reason".into(), json!(bind_block_reason));
                    obj.insert(
                        "bound_to_current_project".into(),
                        json!(bound_to_current),
                    );
                }
                rows.push(val);
            }
            Ok(json!({
                "ok": true,
                "context": {
                    "local_workspace_id": PERSONAL_WORKSPACE_ID,
                    "channel_workspace_id": ctx.channel_ws_id,
                    "channel_project_id": ctx.channel_pid,
                    "project_revision": ctx.current_revision,
                    "project_name": ctx.env.display_name,
                    "remote_only": ctx.env.remote_only,
                },
                "containers": rows,
            }))
        }
        CommandRequest::FadeChannelRuntimeBindingCreate {
            local_workspace_id,
            container_id,
            channel_workspace_id,
            channel_project_id,
            project_revision,
        } => {
            let ctx = bus
                .authorize_runtime_project_context(
                    reg,
                    caller,
                    &local_workspace_id,
                    &channel_workspace_id,
                    &channel_project_id,
                )
                .await?;
            let RuntimeSelectorContext {
                conn,
                env: _,
                channel_ws_id,
                channel_pid,
                current_revision,
                member_id,
            } = ctx;
            let container_id = container_id.trim().to_string();
            let target_rev = project_revision.unwrap_or(current_revision);
            if target_rev == 0 {
                return Err(fade_err(
                    ErrorCode::ProjectNotFound,
                    "频道项目尚无已批准修订",
                    "",
                ));
            }
            if target_rev != current_revision {
                // Only current approved revision is runnable by default.
                return Err(fade_err(
                    ErrorCode::VersionConflict,
                    format!(
                        "只能运行当前已批准修订 v{current_revision}（请求 v{target_rev}）"
                    ),
                    "请先同步最新修订后再启动。",
                ));
            }
            let personal_store = bus.v2_store_dir_for_ws(PERSONAL_WORKSPACE_ID)?;
            let containers_file = personal_store.join("containers.json");
            let containers: Vec<ManagedContainerRecord> =
                v2_hub::read_json_vec(&containers_file)?;
            let ctr = containers
                .iter()
                .find(|c| c.container_id == container_id)
                .cloned()
                .ok_or_else(|| {
                    fade_err(
                        ErrorCode::ProjectNotFound,
                        format!("本地容器 `{container_id}` 不存在于个人空间"),
                        "请先在个人空间创建本地容器。",
                    )
                })?;
            if ctr.target_kind != "local" {
                return Err(fade_err(
                    ErrorCode::ValidationFailed,
                    "运行绑定仅支持本地容器",
                    "",
                ));
            }
            if ctr.workspace_id != PERSONAL_WORKSPACE_ID
                && ctr.origin_workspace_id != PERSONAL_WORKSPACE_ID
            {
                return Err(fade_err(
                    ErrorCode::AuthScopeViolation,
                    "该容器不属于个人空间，不能作为本地运行绑定目标",
                    "",
                ));
            }
            let member_ids = runtime_member_identities(reg, &member_id);
            if !personal_local_container_owned_by(&ctr, &member_ids) {
                return Err(fade_err(
                    ErrorCode::AuthScopeViolation,
                    "该容器属于其他成员，不能作为当前成员的本地运行绑定目标",
                    "",
                ));
            }
            let existing_store = bus.load_local_runtime_bindings()?;
            if let Some(active) = existing_store.bindings.iter().find(|b| {
                b.container_id == container_id
                    && (b.state == LocalRuntimeBindingState::Active
                        || b.state == LocalRuntimeBindingState::Releasing)
            }) {
                return Err(fade_err(
                    ErrorCode::ResourceBusy,
                    format!(
                        "容器 `{container_id}` 已绑定运行中的频道项目 {}",
                        active.channel_project_id
                    ),
                    "请先停止并释放现有运行绑定。",
                ));
            }
            let device_id = conn.ws.device_id.clone();
            let path = format!(
                "/v1/channel/projects/{}/runtime-grants",
                urlencoding(&channel_pid)
            );
            let body = json!({
                "device_id": device_id,
                "project_revision": target_rev,
                "container_id": container_id,
            });
            let res = channel_post_json(&conn, &path, &body).await?;
            let binding_rec: OrgRuntimeBindingRecord = res
                .get("binding")
                .cloned()
                .and_then(|v| serde_json::from_value(v).ok())
                .ok_or_else(|| {
                    fade_err(
                        ErrorCode::EnvUnavailable,
                        "频道返回的运行绑定记录不完整",
                        "",
                    )
                })?;
            let grant: SignedOrgRuntimeGrant = res
                .get("grant")
                .cloned()
                .and_then(|v| serde_json::from_value(v).ok())
                .ok_or_else(|| {
                    fade_err(ErrorCode::EnvUnavailable, "频道返回的运行授权不完整", "")
                })?;
            let pk = conn.pubkey.as_deref().ok_or_else(|| {
                fade_err(
                    ErrorCode::AuthScopeViolation,
                    "本地缺少频道签名公钥，无法校验运行授权",
                    "请重新同步频道策略后再试。",
                )
            })?;
            let now = Utc::now().to_rfc3339();
            grant
                .verify_active_at(pk, &channel_ws_id, &member_id, &device_id, &now)
                .map_err(|reason| {
                    fade_err(
                        ErrorCode::AuthScopeViolation,
                        format!("运行授权签名校验失败: {reason}"),
                        "拒绝在未通过校验的授权下运行频道项目。",
                    )
                })?;
            if grant.payload.project_id != channel_pid
                || grant.payload.binding_id != binding_rec.binding_id
                || grant.payload.project_revision != target_rev
            {
                return Err(fade_err(
                    ErrorCode::AuthScopeViolation,
                    "运行授权作用域与请求项目/修订不一致",
                    "",
                ));
            }
            let local_binding = LocalRuntimeBinding {
                binding_id: binding_rec.binding_id.clone(),
                container_id: container_id.clone(),
                local_workspace_id: PERSONAL_WORKSPACE_ID.to_string(),
                channel_workspace_id: channel_ws_id.clone(),
                channel_instance_id: conn.ws.org_instance_id.clone().unwrap_or_default(),
                channel_id: conn.ws.organization_id.clone().unwrap_or_default(),
                channel_project_id: channel_pid.clone(),
                project_revision: target_rev,
                created_by_member_id: member_id.clone(),
                created_by_device_id: device_id.clone(),
                created_at: binding_rec.created_at.clone(),
                updated_at: now.clone(),
                state: LocalRuntimeBindingState::Active,
                runtime_grant_id: grant.payload.grant_id.clone(),
                policy_version: grant.payload.policy_version,
                granted_at: grant.payload.issued_at.clone(),
                expires_at: grant.payload.expires_at.clone(),
                last_verified_at: now.clone(),
                release_reason: None,
                released_at: None,
                runtime_grant: Some(grant),
            };
            let mut store = bus.load_local_runtime_bindings()?;
            store
                .bindings
                .retain(|b| b.binding_id != local_binding.binding_id);
            store.bindings.push(local_binding.clone());
            bus.save_local_runtime_bindings(&store)?;
            let _ = bus.update_personal_container_for_binding(
                &container_id,
                Some(&local_binding.binding_id),
                false,
                false,
                &now,
            );
            record_audit(
                &bus.index,
                "fade.channel.runtime_binding.create",
                &channel_pid,
                format!(
                    "binding={} container={} revision=v{} expires_at={} policy_version=v{}",
                    local_binding.binding_id,
                    container_id,
                    target_rev,
                    local_binding.expires_at,
                    local_binding.policy_version
                ),
            );
            let _ = bus.record_fade_operational_task(
                "runtime_binding",
                "deploy",
                &format!("频道项目运行绑定已建立 ({channel_pid} v{target_rev})"),
                &local_binding.binding_id,
                "done",
                0,
                None,
                Some(&format!("expires_at={}", local_binding.expires_at)),
                None,
            );
            let sidecar = v2_hub::load_container_runtime_sidecar(
                &personal_store.join(CONTAINER_RUNTIME_SIDECAR_FILE),
            )
            .unwrap_or_default();
            let runtime = bus
                .observe_local_container_engine(&container_id, &sidecar)
                .await;
            let already_running = runtime.engine_running == Some(true);
            Ok(json!({
                "ok": true,
                "binding": local_binding,
                "server_binding": binding_rec,
                "runtime": runtime.to_json(&container_id, false, already_running),
            }))
        }
        CommandRequest::FadeChannelRuntimeBindingStart {
            local_workspace_id,
            binding_id,
        } => {
            let local_ws = local_workspace_id.trim();
            if !local_ws.is_empty() && local_ws != PERSONAL_WORKSPACE_ID {
                return Err(fade_err(
                    ErrorCode::AuthScopeViolation,
                    "仅个人空间存在本地运行绑定",
                    "",
                ));
            }
            let id = binding_id.trim();
            if id.is_empty() {
                return Err(fade_err(
                    ErrorCode::ValidationFailed,
                    "缺少运行绑定 ID",
                    "",
                ));
            }
            let current = bus.verify_and_maybe_renew_binding(reg, id, true).await?;
            if current.state != LocalRuntimeBindingState::Active {
                return Err(fade_err(
                    ErrorCode::AuthScopeViolation,
                    format!(
                        "运行绑定当前状态为 {}，不能启动容器",
                        current.state.as_str()
                    ),
                    "请重新创建运行绑定并确认授权有效。",
                ));
            }
            let now = Utc::now().to_rfc3339();
            let pubkey = reg
                .org_pubkeys
                .get(&current.channel_workspace_id)
                .cloned()
                .ok_or_else(|| {
                    fade_err(
                        ErrorCode::AuthScopeViolation,
                        "本地缺少频道签名公钥，无法校验运行授权",
                        "请重新同步频道策略后再试。",
                    )
                })?;
            let Some(grant) = current.runtime_grant.as_ref() else {
                let _ = bus
                    .stop_and_release_local_binding(
                        reg,
                        id,
                        LocalRuntimeBindingState::Revoked,
                        "runtime_grant_missing",
                    )
                    .await;
                return Err(fade_err(
                    ErrorCode::AuthScopeViolation,
                    "本地运行绑定缺少签名运行授权",
                    "拒绝启动容器，已请求停止并释放该运行绑定。",
                ));
            };
            if let Err(reason) = grant.verify_active_at(
                &pubkey,
                &current.channel_workspace_id,
                &current.created_by_member_id,
                &current.created_by_device_id,
                &now,
            ) {
                let _ = bus
                    .stop_and_release_local_binding(
                        reg,
                        id,
                        LocalRuntimeBindingState::Revoked,
                        &format!("runtime_grant_verify_failed:{reason}"),
                    )
                    .await;
                return Err(fade_err(
                    ErrorCode::AuthScopeViolation,
                    format!("运行授权校验失败: {reason}"),
                    "拒绝启动容器，已请求停止并释放该运行绑定。",
                ));
            }
            if grant.payload.binding_id != current.binding_id
                || grant.payload.project_id != current.channel_project_id
                || grant.payload.project_revision != current.project_revision
            {
                let _ = bus
                    .stop_and_release_local_binding(
                        reg,
                        id,
                        LocalRuntimeBindingState::Revoked,
                        "runtime_grant_scope_mismatch",
                    )
                    .await;
                return Err(fade_err(
                    ErrorCode::AuthScopeViolation,
                    "运行授权作用域与运行绑定不一致",
                    "拒绝启动容器，已请求停止并释放该运行绑定。",
                ));
            }
            let member_ids = runtime_member_identities(reg, &current.created_by_member_id);
            let personal_store = bus.v2_store_dir_for_ws(PERSONAL_WORKSPACE_ID)?;
            let containers_file = personal_store.join("containers.json");
            let containers: Vec<ManagedContainerRecord> =
                v2_hub::read_json_vec(&containers_file)?;
            let ctr = containers
                .iter()
                .find(|c| c.container_id == current.container_id)
                .cloned()
                .ok_or_else(|| {
                    fade_err(
                        ErrorCode::ProjectNotFound,
                        format!("本地容器 `{}` 不存在于个人空间", current.container_id),
                        "请先在个人空间创建本地容器。",
                    )
                })?;
            if !personal_local_container_owned_by(&ctr, &member_ids) {
                return Err(fade_err(
                    ErrorCode::AuthScopeViolation,
                    "该容器不属于当前用户的个人空间，不能启动",
                    "",
                ));
            }
            // T3-9 (REQ-22 rules 1–2): Pre-start check of local runtime cache revision/digest before
            // starting, then post-start readback of running container's revision marker!
            let cache_root = bus
                .fade_workspace_dir(&current.channel_workspace_id)
                .join("projects")
                .join(&current.channel_project_id);
            let cached_rev = super::channel_projects::runtime_cache_revision(
                &cache_root,
                &current.channel_project_id,
            );
            if let Some(local_rev) = cached_rev
                && local_rev != current.project_revision
            {
                return Err(fade_err(
                    ErrorCode::VersionConflict,
                    format!(
                        "PROJECT_REVISION_MISMATCH: 本机缓存修订 (v{local_rev}) 与运行绑定目标修订 (v{}) 不一致，已拒绝启动",
                        current.project_revision
                    ),
                    "请先重新同步频道项目至目标修订后再启动。",
                ));
            }
            let expected_digest = fs::read_to_string(
                cache_root.join(".wpmmcc-runtime-cache.json"),
            )
            .ok()
            .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
            .and_then(|v| {
                v.get("archive_sha256")
                    .or_else(|| v.get("revision_digest"))
                    .and_then(Value::as_str)
                    .map(str::to_string)
            });
            let (runtime, already_running) = bus
                .start_local_container_engine_for_binding(&current.container_id)
                .await?;
            let rev_verification = verify_running_revision_marker(
                current.project_revision,
                expected_digest.as_deref(),
                runtime.observed_revision,
                runtime.observed_revision_digest.as_deref(),
            );
            bus.mark_personal_container_running_after_start(
                &current.container_id,
                &current.binding_id,
            )?;
            record_audit(
                &bus.index,
                "fade.channel.runtime_binding.start",
                &current.channel_project_id,
                format!(
                    "binding={} container={} status={} already_running={} engine_started={} rev_verified={} display_state={} (binding state active; engine observation separate)",
                    current.binding_id,
                    current.container_id,
                    runtime.status,
                    already_running,
                    !already_running,
                    rev_verification.verified,
                    rev_verification.display_state
                ),
            );
            let _ = bus.record_fade_operational_task(
                "runtime_binding",
                "deploy",
                &format!(
                    "{} ({})",
                    rev_verification.display_label, current.channel_project_id
                ),
                &current.binding_id,
                "done",
                0,
                None,
                Some(&format!(
                    "status={} display_state={} observed_at={}",
                    runtime.status, rev_verification.display_state, runtime.observed_at
                )),
                None,
            );
            let mut runtime_json =
                runtime.to_json(&current.container_id, !already_running, already_running);
            if let Some(obj) = runtime_json.as_object_mut() {
                obj.insert(
                    "display_state".into(),
                    json!(rev_verification.display_state),
                );
                obj.insert(
                    "display_label".into(),
                    json!(rev_verification.display_label),
                );
                obj.insert("revision_verified".into(), json!(rev_verification.verified));
            }
            Ok(json!({
                "ok": true,
                "binding": current,
                "runtime": runtime_json,
                "revision_verification": rev_verification,
            }))
        }
        CommandRequest::FadeChannelRuntimeBindingVerify {
            local_workspace_id,
            binding_id,
        } => {
            let local_ws = local_workspace_id.trim();
            if !local_ws.is_empty() && local_ws != PERSONAL_WORKSPACE_ID {
                return Err(fade_err(
                    ErrorCode::AuthScopeViolation,
                    "仅个人空间存在本地运行绑定",
                    "",
                ));
            }
            if let Some(id) = binding_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                let b = bus.verify_and_maybe_renew_binding(reg, id, true).await?;
                Ok(json!({ "ok": true, "bindings": [b] }))
            } else {
                let bindings = bus.sweep_local_runtime_bindings(true).await?;
                Ok(json!({ "ok": true, "bindings": bindings }))
            }
        }
        CommandRequest::FadeChannelRuntimeBindingStop {
            local_workspace_id,
            binding_id,
            reason,
        } => {
            let local_ws = local_workspace_id.trim();
            if !local_ws.is_empty() && local_ws != PERSONAL_WORKSPACE_ID {
                return Err(fade_err(
                    ErrorCode::AuthScopeViolation,
                    "仅个人空间存在本地运行绑定",
                    "",
                ));
            }
            let id = binding_id.trim();
            let store = bus.load_local_runtime_bindings()?;
            let existing = store.bindings.iter().find(|b| b.binding_id == id).cloned();
            let Some(existing) = existing else {
                return Err(fade_err(
                    ErrorCode::ProjectNotFound,
                    format!("本地运行绑定 `{id}` 不存在"),
                    "",
                ));
            };
            if existing.state != LocalRuntimeBindingState::Active
                && existing.state != LocalRuntimeBindingState::Releasing
            {
                return Ok(json!({ "ok": true, "binding": existing, "already_released": true }));
            }
            let why = reason
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("manual_stop");
            let b = bus
                .stop_and_release_local_binding(
                    reg,
                    id,
                    LocalRuntimeBindingState::StoppedReleased,
                    why,
                )
                .await?;
            if b.state == LocalRuntimeBindingState::Releasing {
                return Err(CommandError {
                    code: ErrorCode::EnvUnavailable,
                    message: "运行绑定仍在释放中，容器引擎尚未确认停止".into(),
                    hint: "请检查本机容器引擎；客户端会自动重试。".into(),
                    retryable: true,
                    trace_id: None,
                });
            }
            Ok(json!({ "ok": true, "binding": b, "already_released": false }))
        }
        CommandRequest::FadeChannelRuntimeBindingsList {
            local_workspace_id,
            channel_workspace_id,
            status,
        } => {
            let local_ws = local_workspace_id.trim();
            if !local_ws.is_empty() && local_ws != PERSONAL_WORKSPACE_ID {
                return Err(fade_err(
                    ErrorCode::AuthScopeViolation,
                    "仅个人空间存在本地运行绑定",
                    "",
                ));
            }
            let store = bus.load_local_runtime_bindings()?;
            let status_filter = status.as_deref().map(|s| s.trim().to_ascii_lowercase());
            let bindings: Vec<LocalRuntimeBinding> = store
                .bindings
                .into_iter()
                .filter(|b| {
                    channel_workspace_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .is_none_or(|ws| b.channel_workspace_id == ws)
                })
                .filter(|b| {
                    status_filter
                        .as_deref()
                        .filter(|s| !s.is_empty())
                        .is_none_or(|st| b.state.as_str() == st)
                })
                .collect();
            Ok(json!({ "ok": true, "bindings": bindings }))
        }
        CommandRequest::FadeChannelRuntimeBindingsSweep { local_workspace_id } => {
            let local_ws = local_workspace_id.trim();
            if !local_ws.is_empty() && local_ws != PERSONAL_WORKSPACE_ID {
                return Err(fade_err(
                    ErrorCode::AuthScopeViolation,
                    "仅个人空间存在本地运行绑定",
                    "",
                ));
            }
            // T2-14 (REQ-45): Short-circuit the 15s background sweep cleanly when there are no
            // active/releasing local bindings and no pending reports, avoiding unnecessary churn.
            let pre_store = bus.load_local_runtime_bindings()?;
            let has_active_or_pending = pre_store.bindings.iter().any(|b| {
                matches!(
                    b.state,
                    LocalRuntimeBindingState::Active | LocalRuntimeBindingState::Releasing
                )
            }) || !pre_store.pending_reports.is_empty();
            if !has_active_or_pending {
                // Still keep local working-copy lock state synchronized (local-only, zero network/audit churn).
                let _ = bus.refresh_working_copy_locks(reg);
                return Ok(json!({
                    "ok": true,
                    "swept": 0,
                    "noop": true,
                    "bindings": pre_store.bindings,
                }));
            }
            let bindings = bus.sweep_local_runtime_bindings(true).await?;
            // Return the complete store so callers can update UI state.
            let all = bus.load_local_runtime_bindings()?.bindings;
            Ok(json!({
                "ok": true,
                "swept": bindings.len(),
                "bindings": all,
            }))
        }
        CommandRequest::FadeContainerJoinChannel {
            local_workspace_id,
            container_id,
            channel_workspace_id,
        } => {
            let local_ws = local_workspace_id.trim();
            if !local_ws.is_empty() && local_ws != PERSONAL_WORKSPACE_ID {
                return Err(fade_err(
                    ErrorCode::AuthScopeViolation,
                    "仅允许将个人空间的本地容器加入频道",
                    "",
                ));
            }
            let cid = container_id.trim();
            let ch_ws_id = channel_workspace_id.trim();
            if cid.is_empty() || ch_ws_id.is_empty() {
                return Err(fade_err(
                    ErrorCode::InvalidParams,
                    "container_id 与 channel_workspace_id 不能为空",
                    "",
                ));
            }
            let personal_store = bus.v2_store_dir_for_ws(PERSONAL_WORKSPACE_ID)?;
            let containers_file = personal_store.join("containers.json");
            let mut containers = load_container_records(&containers_file)?;
            let Some(ctr_idx) = containers.iter().position(|c| {
                c.container_id == cid && c.workspace_id == PERSONAL_WORKSPACE_ID
            }) else {
                return Err(fade_err(
                    ErrorCode::ProjectNotFound,
                    format!("未在个人空间找到本地容器 `{cid}`"),
                    "请先在个人空间创建本地容器。",
                ));
            };
            if containers[ctr_idx].target_kind != "local" {
                return Err(fade_err(
                    ErrorCode::InvalidParams,
                    "仅本机容器支持直接加入频道（服务器容器请在频道服务器资产中管理）",
                    "",
                ));
            }
            // Verify channel connection & active member/device (Q9/A1: NO admin approval required).
            let ws = bus.check_workspace_auth(
                reg,
                ch_ws_id,
                None,
                FadeAction::ProjectReadMeta,
                caller,
                false,
            )?;
            if ws.connection_state != FadeConnectionState::ActiveOnline {
                return Err(fade_err(
                    ErrorCode::AuthScopeViolation,
                    "加入频道需要频道处于在线连接状态",
                    "请先连接频道后重试。",
                ));
            }
            if ws.license_state == FadeLicenseState::ExpiredRestricted {
                return Err(fade_err(
                    ErrorCode::AuthScopeViolation,
                    "频道实例授权已到期，禁止新加入容器",
                    "请先续费频道实例授权。",
                ));
            }
            let conn = super::channel_projects::normalize_channel_conn(reg, ch_ws_id)?;
            let client = CommandBus::build_org_http_client(&conn.org_url, 10)?;
            let ctr_snap = containers[ctr_idx].clone();
            let resp = client
                .post(format!(
                    "{}/v1/channel/containers",
                    conn.org_url.trim_end_matches('/')
                ))
                .bearer_auth(&conn.token)
                .json(&json!({
                    "origin_kind": "joined_local",
                    "local_container_id": ctr_snap.container_id,
                    "display_name": ctr_snap.name,
                    "image": ctr_snap.image,
                    "host_port": ctr_snap.host_port,
                    "container_port": ctr_snap.container_port,
                    "runtime_status": ctr_snap.status,
                    "device_id": ws.device_id,
                }))
                .send()
                .await
                .map_err(|e| {
                    fade_err(
                        ErrorCode::EnvUnavailable,
                        format!("无法连接频道服务登记加入容器: {e}"),
                        "请检查频道服务状态后重试。",
                    )
                })?;
            let st = resp.status();
            let body = resp.json::<Value>().await.unwrap_or_else(|_| json!({}));
            if !st.is_success() || body["ok"] != true {
                let msg = body["error"]
                    .as_str()
                    .unwrap_or("频道服务拒绝登记加入容器");
                return Err(fade_err(
                    if st.as_u16() == 403 {
                        ErrorCode::AuthScopeViolation
                    } else {
                        ErrorCode::ValidationFailed
                    },
                    msg.to_string(),
                    "",
                ));
            }
            let now = Utc::now().to_rfc3339();
            containers[ctr_idx].shared_to_workspace_id = Some(ch_ws_id.to_string());
            containers[ctr_idx].owner_member_id = ws.active_member_id.clone();
            containers[ctr_idx].updated_at = now;
            let updated_local = containers[ctr_idx].clone();
            atomic_write_json(&containers_file, &containers).map_err(|e| {
                fade_err(
                    ErrorCode::InternalError,
                    format!("更新本地容器频道共享标记失败: {e}"),
                    "",
                )
            })?;
            Ok(json!({
                "ok": true,
                "container": updated_local,
                "channel_container": body.get("container").cloned().unwrap_or(Value::Null),
            }))
        }
        CommandRequest::FadeContainerLeaveChannel {
            local_workspace_id,
            container_id,
            channel_workspace_id,
        } => {
            let local_ws = local_workspace_id.trim();
            if !local_ws.is_empty() && local_ws != PERSONAL_WORKSPACE_ID {
                return Err(fade_err(
                    ErrorCode::AuthScopeViolation,
                    "仅允许撤回个人空间的已加入容器",
                    "",
                ));
            }
            let cid = container_id.trim();
            let ch_ws_id = channel_workspace_id.trim();
            if cid.is_empty() || ch_ws_id.is_empty() {
                return Err(fade_err(
                    ErrorCode::InvalidParams,
                    "container_id 与 channel_workspace_id 不能为空",
                    "",
                ));
            }
            // T3-10 (REQ-23 rules 4–5):
            // 1. Immediately stop the local container engine & release local bindings for `ch_ws_id`;
            // 2. Clear BOTH `shared_to_workspace_id` AND `owner_member_id` (zero Channel A residue!);
            // 3. Notify channel server; if offline/unreachable, queue into `pending_leave_reports`
            //    and return `status: "channel_confirm_pending"` ("频道待确认") so reconnect auto-flushes!
            let (_stop_attempted, _engine_stopped, _stop_notes) =
                bus.stop_local_container_engine_for_binding(cid).await;
            let personal_store = bus.v2_store_dir_for_ws(PERSONAL_WORKSPACE_ID)?;
            let containers_file = personal_store.join("containers.json");
            let mut containers = load_container_records(&containers_file)?;
            let mut updated_local = Value::Null;
            if let Some(ctr) = containers.iter_mut().find(|c| {
                c.container_id == cid
                    && c.shared_to_workspace_id.as_deref() == Some(ch_ws_id)
            }) {
                ctr.shared_to_workspace_id = None;
                ctr.owner_member_id = None;
                ctr.status = "stopped".into();
                ctr.updated_at = Utc::now().to_rfc3339();
                updated_local = serde_json::to_value(ctr.clone()).unwrap_or(Value::Null);
                atomic_write_json(&containers_file, &containers).map_err(|e| {
                    fade_err(
                        ErrorCode::InternalError,
                        format!("清除本地容器频道共享标记失败: {e}"),
                        "",
                    )
                })?;
            }
            let mut server_left = false;
            if let Ok(conn) = super::channel_projects::normalize_channel_conn(reg, ch_ws_id)
                && let Ok(client) = CommandBus::build_org_http_client(&conn.org_url, 10)
                && let Ok(resp) = client
                    .post(format!(
                        "{}/v1/channel/containers/{}/leave",
                        conn.org_url.trim_end_matches('/'),
                        super::channel_projects::urlencoding(cid)
                    ))
                    .bearer_auth(&conn.token)
                    .json(&json!({ "local_container_id": cid }))
                    .send()
                    .await
                && (resp.status().is_success() || resp.status().as_u16() == 404)
            {
                server_left = true;
            }
            let mut bstore = bus.load_local_runtime_bindings()?;
            bstore.pending_leave_reports.retain(|r| {
                !(r.channel_workspace_id == ch_ws_id && r.local_container_id == cid)
            });
            if !server_left {
                bstore.pending_leave_reports.push(PendingContainerLeaveReport {
                    channel_workspace_id: ch_ws_id.to_string(),
                    local_container_id: cid.to_string(),
                    queued_at: Utc::now().to_rfc3339(),
                });
            }
            bus.save_local_runtime_bindings(&bstore)?;
            Ok(json!({
                "ok": true,
                "left": true,
                "local_stopped": true,
                "server_acknowledged": server_left,
                "queued_for_reconnect": !server_left,
                "status": if server_left { "left_confirmed" } else { "channel_confirm_pending" },
                "display_label": if server_left { "已退出共享" } else { "频道待确认" },
                "container_id": cid,
                "container": updated_local,
            }))
        }
        CommandRequest::FadeChannelContainersList {
            channel_workspace_id,
        } => {
            let ch_ws_id = channel_workspace_id.trim();
            let _ = bus.check_workspace_auth(
                reg,
                ch_ws_id,
                None,
                FadeAction::ProjectReadMeta,
                caller,
                false,
            )?;
            let _ = bus.flush_pending_container_leave_reports(reg, Some(ch_ws_id)).await;
            let conn = super::channel_projects::normalize_channel_conn(reg, ch_ws_id)?;
            let client = CommandBus::build_org_http_client(&conn.org_url, 10)?;
            let resp = client
                .get(format!(
                    "{}/v1/channel/containers",
                    conn.org_url.trim_end_matches('/')
                ))
                .bearer_auth(&conn.token)
                .send()
                .await
                .map_err(|e| {
                    fade_err(
                        ErrorCode::EnvUnavailable,
                        format!("查询频道容器列表失败: {e}"),
                        "",
                    )
                })?;
            let st = resp.status();
            let body = resp.json::<Value>().await.unwrap_or_else(|_| json!({}));
            if !st.is_success() || body["ok"] != true {
                let msg = body["error"].as_str().unwrap_or("无法读取频道容器列表");
                return Err(fade_err(ErrorCode::AuthScopeViolation, msg.to_string(), ""));
            }
            Ok(body)
        }
        CommandRequest::FadeChannelContainerSetStatus {
            channel_workspace_id,
            container_id,
            enabled,
            remove_from_channel,
        } => {
            let ch_ws_id = channel_workspace_id.trim();
            let cid = container_id.trim();
            let conn = super::channel_projects::normalize_channel_conn(reg, ch_ws_id)?;
            let client = CommandBus::build_org_http_client(&conn.org_url, 10)?;
            let resp = client
                .post(format!(
                    "{}/v1/channel/containers/{}/status",
                    conn.org_url.trim_end_matches('/'),
                    super::channel_projects::urlencoding(cid)
                ))
                .bearer_auth(&conn.token)
                .json(&json!({
                    "enabled": enabled,
                    "remove_from_channel": remove_from_channel.unwrap_or(false),
                }))
                .send()
                .await
                .map_err(|e| {
                    fade_err(
                        ErrorCode::EnvUnavailable,
                        format!("更新频道容器状态失败: {e}"),
                        "",
                    )
                })?;
            let st = resp.status();
            let body = resp.json::<Value>().await.unwrap_or_else(|_| json!({}));
            if !st.is_success() || body["ok"] != true {
                let msg = body["error"].as_str().unwrap_or("频道服务拒绝更新容器状态");
                return Err(fade_err(
                    if st.as_u16() == 403 {
                        ErrorCode::AuthScopeViolation
                    } else {
                        ErrorCode::ValidationFailed
                    },
                    msg.to_string(),
                    "",
                ));
            }
            Ok(body)
        }
        _ => Err(fade_err(ErrorCode::InternalError, "非运行绑定命令被误路由", "")),
    }
}


#[cfg(test)]
mod tests {
    use super::*;
    use wpmmcc_protocol::{ManagedContainerRecord, OrgRuntimeGrantPayload};

    #[tokio::test]
    async fn expired_binding_waits_across_restart_and_only_releases_after_confirmation() {
        let (base, _guard) =
            create_project_staging_dir(&std::env::temp_dir(), "rtbind-test").unwrap();
        let bus = CommandBus::new_test_unlocked(crate::ProfileConfig::resolve_with_home(
            &base,
            Some("rtbind"),
        ));
        let store = bus.v2_store_dir_for_ws(PERSONAL_WORKSPACE_ID).unwrap();
        let now = Utc::now().to_rfc3339();
        let container = ManagedContainerRecord {
            container_id: "ctr_rt_test".into(),
            name: "rt-test".into(),
            workspace_id: PERSONAL_WORKSPACE_ID.into(),
            workspace_type: FadeWorkspaceType::Personal,
            origin_workspace_id: PERSONAL_WORKSPACE_ID.into(),
            origin_kind: "local_created".into(),
            owner_member_id: None,
            shared_to_workspace_id: None,
            host_id: None,
            runtime_binding_id: Some("rb_expired".into()),
            target_kind: "local".into(),
            server_id: None,
            server_name: None,
            base_preset: "node".into(),
            image: "node:22".into(),
            binding_kind: "project_env".into(),
            git_url: None,
            project_id: Some("proj_ch".into()),
            project_dir: None,
            app_id: None,
            deployment_id: None,
            env_stage: Some("dev".into()),
            host_port: 18100,
            container_port: 3000,
            status: "running".into(),
            runtime_driver: "local_docker".into(),
            tunnel_domain: Some("demo.example".into()),
            auto_hardened_keys: vec![],
            created_at: now.clone(),
            updated_at: now.clone(),
        };
        atomic_write_json(&store.join("containers.json"), &vec![container]).unwrap();
        let binding = LocalRuntimeBinding {
            binding_id: "rb_expired".into(),
            container_id: "ctr_rt_test".into(),
            local_workspace_id: PERSONAL_WORKSPACE_ID.into(),
            channel_workspace_id: "ws_ch_1".into(),
            channel_instance_id: "inst_ch".into(),
            channel_id: "org_ch".into(),
            channel_project_id: "proj_ch".into(),
            project_revision: 1,
            created_by_member_id: "m_1".into(),
            created_by_device_id: "dev_1".into(),
            created_at: now.clone(),
            updated_at: now.clone(),
            state: LocalRuntimeBindingState::Active,
            runtime_grant_id: "grant_1".into(),
            policy_version: 1,
            granted_at: "2000-01-01T00:00:00Z".into(),
            expires_at: "2000-01-01T00:00:00Z".into(),
            last_verified_at: now.clone(),
            release_reason: None,
            released_at: None,
            runtime_grant: None,
        };
        bus.save_local_runtime_bindings(&LocalRuntimeBindingsStore {
            bindings: vec![binding],
            ..Default::default()
        })
        .unwrap();
        let keep_dir = bus
            .fade_workspace_dir(PERSONAL_WORKSPACE_ID)
            .join("projects")
            .join("wc_keep");
        fs::create_dir_all(&keep_dir).unwrap();
        fs::write(keep_dir.join("notes.txt"), b"personal-working-copy").unwrap();
        let cache_dir = bus
            .fade_workspace_dir("ws_ch_1")
            .join("projects")
            .join("proj_ch");
        fs::create_dir_all(&cache_dir).unwrap();
        fs::write(
            cache_dir.join(".wpmmcc-runtime-cache.json"),
            br#"{"project_id":"proj_ch","revision":1,"read_only":true}"#,
        )
        .unwrap();
        fs::write(cache_dir.join("app.js"), b"x").unwrap();

        let env = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeChannelRuntimeBindingsSweep {
                    local_workspace_id: PERSONAL_WORKSPACE_ID.into(),
                },
            )
            .await;
        assert!(env.ok, "{:?}", env.error);
        let data = env.data.expect("data");
        let b = data["bindings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["binding_id"] == "rb_expired")
            .cloned()
            .unwrap();
        assert_eq!(b["state"], "releasing");
        assert_eq!(b["release_reason"], "runtime_grant_expired");
        assert!(b["released_at"].is_null());
        let persisted = bus.load_local_runtime_bindings().unwrap();
        assert!(persisted.pending_reports.is_empty());
        let containers: Vec<ManagedContainerRecord> =
            v2_hub::read_json_vec(&store.join("containers.json")).unwrap();
        assert_eq!(containers[0].status, "running");
        assert_eq!(
            containers[0].runtime_binding_id.as_deref(),
            Some("rb_expired")
        );
        assert!(containers[0].tunnel_domain.is_some());
        assert!(cache_dir.join("app.js").is_file());

        drop(bus);
        let bus = CommandBus::new_test_unlocked(crate::ProfileConfig::resolve_with_home(
            &base,
            Some("rtbind"),
        ));
        let results = bus.sweep_local_runtime_bindings(true).await.unwrap();
        assert_eq!(results[0].state, LocalRuntimeBindingState::Releasing);
        let persisted = bus.load_local_runtime_bindings().unwrap();
        let intent = persisted.pending_stops["rb_expired"].clone();
        assert_eq!(intent.terminal_state, LocalRuntimeBindingState::Expired);
        assert_eq!(intent.reason, "runtime_grant_expired");
        let reg = bus.load_fade_registry().unwrap();
        let mut second = persisted.bindings[0].clone();
        second.binding_id = "rb_shared".into();
        second.container_id = "ctr_shared".into();
        let mut shared = persisted.clone();
        shared.bindings.push(second.clone());
        shared
            .pending_stops
            .insert(second.binding_id.clone(), intent.clone());
        bus.save_local_runtime_bindings(&shared).unwrap();
        bus.reconcile_denied_runtime_caches("ws_ch_1", &BTreeSet::from(["proj_ch".into()]))
            .unwrap();
        assert!(cache_dir.join("app.js").is_file());
        let finished = if std::env::var_os("WPMMCC_TEST_LOCAL_DOCKER").is_some() {
            struct TestContainer(String);
            impl Drop for TestContainer {
                fn drop(&mut self) {
                    let _ = std::process::Command::new("docker")
                        .args(["rm", "-f", &self.0])
                        .output();
                }
            }
            let name = format!("wpmmcc-release-test-{}", Uuid::new_v4().simple());
            let created = v2_hub::run_local_engine_cmd(
                "docker",
                &[
                    "run",
                    "--pull",
                    "never",
                    "--network",
                    "none",
                    "--detach",
                    "--name",
                    &name,
                    "alpine:3.20",
                    "sleep",
                    "300",
                ],
                Duration::from_secs(15),
            )
            .await
            .unwrap();
            assert!(
                created.status.success(),
                "{}",
                String::from_utf8_lossy(&created.stderr)
            );
            let container = TestContainer(
                String::from_utf8(created.stdout)
                    .unwrap()
                    .trim()
                    .to_string(),
            );
            let mut sidecar = v2_hub::ContainerRuntimeSidecarStore::default();
            sidecar.entries.insert(
                "ctr_rt_test".into(),
                v2_hub::ContainerRuntimeSidecarEntry {
                    container_id: "ctr_rt_test".into(),
                    engine_container_id: container.0.clone(),
                    engine_driver: "local_docker".into(),
                    compose_project_dir: None,
                    compose_project_name: None,
                    target_kind: "local".into(),
                    server_id: None,
                    last_observed_state: "running".into(),
                    updated_at: now,
                },
            );
            let path = store.join(CONTAINER_RUNTIME_SIDECAR_FILE);
            v2_hub::save_container_runtime_sidecar(&path, &sidecar).unwrap();
            let result = bus
                .sweep_local_runtime_bindings(true)
                .await
                .unwrap()
                .remove(0);
            let inspected = v2_hub::run_local_engine_cmd(
                "docker",
                &["inspect", "--format", "{{.State.Status}}", &container.0],
                Duration::from_secs(10),
            )
            .await
            .unwrap();
            assert!(inspected.status.success());
            assert_eq!(String::from_utf8_lossy(&inspected.stdout).trim(), "exited");
            result
        } else {
            bus.finish_confirmed_runtime_stop(&reg, persisted.bindings[0].clone(), intent, &[])
                .await
                .unwrap()
        };
        assert_eq!(finished.state, LocalRuntimeBindingState::Expired);
        assert!(finished.released_at.is_some());
        assert!(cache_dir.join("app.js").is_file());
        bus.finish_confirmed_runtime_stop(
            &reg,
            second.clone(),
            bus.load_local_runtime_bindings().unwrap().pending_stops[&second.binding_id].clone(),
            &[],
        )
        .await
        .unwrap();
        let persisted = bus.load_local_runtime_bindings().unwrap();
        assert!(persisted.pending_stops.is_empty());
        assert_eq!(
            persisted.pending_reports["rb_expired"],
            "runtime_grant_expired"
        );
        assert!(
            bus.sweep_local_runtime_bindings(true)
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            bus.load_local_runtime_bindings()
                .unwrap()
                .pending_reports
                .len(),
            2
        );

        let containers: Vec<ManagedContainerRecord> =
            v2_hub::read_json_vec(&store.join("containers.json")).unwrap();
        assert_eq!(containers.len(), 1);
        assert_eq!(containers[0].status, "stopped");
        assert!(containers[0].runtime_binding_id.is_none());
        assert!(containers[0].tunnel_domain.is_none());
        // Container definition and personal working-copy files are preserved.
        assert_eq!(
            fs::read(keep_dir.join("notes.txt")).unwrap(),
            b"personal-working-copy"
        );
        // Runtime cache was cleaned up.
        assert!(!cache_dir.exists());
    }


    #[cfg(unix)]
    #[tokio::test]
    async fn runtime_candidates_bind_and_start_unshared_personal_container_separately() {
        use axum::{
            Router,
            extract::{Json, Path as RoutePath},
            routing::{get, post},
        };
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        use ring::rand::SystemRandom;
        use ring::signature::{Ed25519KeyPair, KeyPair};
        use std::os::unix::fs::PermissionsExt;
        use std::sync::{
            Arc,
            atomic::{AtomicBool, AtomicU32, Ordering},
        };
        use tokio::net::TcpListener;

        let (base, _guard) =
            create_project_staging_dir(&std::env::temp_dir(), "rtcand-test").unwrap();
        let now = Utc::now().to_rfc3339();
        let ws_id = FadeWorkspace::canonical_org_workspace_id("inst_rt", "org_rt");
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let keypair = Arc::new(Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap());
        let pubkey_b64 = STANDARD.encode(keypair.public_key().as_ref());
        let remote_only = Arc::new(AtomicBool::new(false));
        let binding_counter = Arc::new(AtomicU32::new(0));
        let ws_grant = ws_id.clone();

        let app = {
            let kp = Arc::clone(&keypair);
            let ws_projects = ws_id.clone();
            let now_projects = now.clone();
            let remote_projects = Arc::clone(&remote_only);
            let counter = Arc::clone(&binding_counter);
            Router::new()
                .route(
                    "/v1/channel/projects",
                    get(move || {
                        let ws_id = ws_projects.clone();
                        let now = now_projects.clone();
                        let remote = remote_projects.load(Ordering::SeqCst);
                        async move {
                            Json(json!({
                                "ok": true,
                                "projects": [{
                                    "envelope": FadeAssetEnvelope {
                                        workspace_id: ws_id,
                                        workspace_type: FadeWorkspaceType::Organization,
                                        organization_id: Some("org_rt".into()),
                                        asset_type: FadeAssetType::Project,
                                        asset_id: "proj_rt".into(),
                                        display_name: "Runtime Candidate Project".into(),
                                        owner_id: "org_rt".into(),
                                        created_by: "m_owner".into(),
                                        policy_version: 1,
                                        host_id: None,
                                        remote_only: remote,
                                        export_allowed: false,
                                        created_at: now.clone(),
                                        updated_at: now.clone(),
                                    },
                                    "current_revision": 1,
                                    "creation_source": "channel_blank",
                                    "updated_at": now,
                                }]
                            }))
                        }
                    }),
                )
                .route(
                    "/v1/channel/projects/proj_rt/runtime-grants",
                    post(move |Json(body): Json<Value>| {
                        let kp = Arc::clone(&kp);
                        let ws_id = ws_grant.clone();
                        let counter = Arc::clone(&counter);
                        async move {
                            let binding_id = body
                                .get("binding_id")
                                .and_then(Value::as_str)
                                .map(str::to_string)
                                .unwrap_or_else(|| {
                                    let n = counter.fetch_add(1, Ordering::SeqCst) + 1;
                                    format!("rb_cand_{n}")
                                });
                            let device_id = body
                                .get("device_id")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_string();
                            let now = Utc::now();
                            let issued_at = now.to_rfc3339();
                            let expires_at = (now + chrono::Duration::hours(1)).to_rfc3339();
                            let record = OrgRuntimeBindingRecord {
                                binding_id: binding_id.clone(),
                                organization_id: "org_rt".into(),
                                member_id: "m_owner".into(),
                                device_id: device_id.clone(),
                                project_id: "proj_rt".into(),
                                project_revision: 1,
                                policy_version: 1,
                                status: "active".into(),
                                grant_expires_at: expires_at.clone(),
                                lease_expires_at: expires_at.clone(),
                                created_at: issued_at.clone(),
                                last_verified_at: issued_at.clone(),
                                released_at: None,
                                release_reason: None,
                                audit_ref: None,
                            };
                            let payload = OrgRuntimeGrantPayload {
                                grant_id: format!("rg_{binding_id}"),
                                binding_id: binding_id.clone(),
                                org_instance_id: "inst_rt".into(),
                                organization_id: "org_rt".into(),
                                workspace_id: ws_id,
                                member_id: "m_owner".into(),
                                device_id,
                                project_id: "proj_rt".into(),
                                project_revision: 1,
                                policy_version: 1,
                                issued_at,
                                expires_at,
                            };
                            let grant =
                                SignedOrgRuntimeGrant::sign_with_keypair(payload, &kp).unwrap();
                            Json(json!({
                                "ok": true,
                                "binding": serde_json::to_value(record).unwrap(),
                                "grant": grant,
                            }))
                        }
                    }),
                )
                .route(
                    "/v1/channel/runtime-bindings/{binding_id}/release",
                    post(|RoutePath(binding_id): RoutePath<String>| async move {
                        Json(json!({
                            "ok": true,
                            "binding": { "binding_id": binding_id },
                        }))
                    }),
                )
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let bus = CommandBus::new_test_unlocked(crate::ProfileConfig::resolve_with_home(
            &base,
            Some("rtcand"),
        ));
        let mut reg = bus.load_fade_registry().unwrap();
        let mut ws = reg.workspaces[0].clone();
        ws.workspace_id = ws_id.clone();
        ws.workspace_type = FadeWorkspaceType::Organization;
        ws.display_name = "RT Org".into();
        ws.organization_id = Some("org_rt".into());
        ws.org_instance_id = Some("inst_rt".into());
        ws.org_server_url = Some(format!("http://{addr}"));
        ws.active_member_id = Some("m_owner".into());
        ws.active_member_login = Some("owner".into());
        ws.active_role_id = Some("owner".into());
        ws.active_role_name = Some("Owner".into());
        ws.device_id = reg.device_id.clone();
        ws.connection_state = FadeConnectionState::ActiveOnline;
        ws.license_state = FadeLicenseState::Active;
        ws.policy_version = 1;
        ws.updated_at = now.clone();
        reg.workspaces.push(ws);
        reg.active_workspace_id = ws_id.clone();
        reg.org_tokens.insert(ws_id.clone(), "tok_rt".into());
        reg.org_pubkeys.insert(ws_id.clone(), pubkey_b64);
        reg.member_grants.insert(
            ws_id.clone(),
            FadeOrgMemberGrant {
                member_id: "m_owner".into(),
                org_instance_id: "inst_rt".into(),
                organization_id: "org_rt".into(),
                login_handle: "owner".into(),
                display_name: "Owner".into(),
                department_id: None,
                role_id: "owner".into(),
                role_name: "Owner".into(),
                status: "active".into(),
                extra_actions: vec![
                    FadeAction::ProjectSourceRead,
                    FadeAction::LocalRuntimeExec,
                ],
                denied_actions: vec![],
                effective_actions: {
                    let mut a = FadeOrgRole::Owner.default_template_actions();
                    a.extend([FadeAction::ProjectSourceRead, FadeAction::LocalRuntimeExec]);
                    a
                },
                granted_project_ids: vec!["proj_rt".into()],
                export_authorized_project_ids: vec![],
                granted_host_ids: vec![],
                granted_container_ids: vec![],
                granted_app_ids: vec![],
                authorized_device_ids: vec![reg.device_id.clone()],
                policy_version: 1,
                updated_at: now.clone(),
            },
        );
        reg.device_records.insert(
            ws_id.clone(),
            FadeDeviceRecord {
                device_id: reg.device_id.clone(),
                organization_id: "org_rt".into(),
                member_id: "m_owner".into(),
                device_label: "dev".into(),
                platform_os: "macos".into(),
                status: "active".into(),
                local_exec_authorized: true,
                offline_lease_allowed: false,
                offline_lease_ttl_hours: 24,
                last_seen_at: now.clone(),
            },
        );
        bus.save_fade_registry(&reg).unwrap();

        let store = bus.v2_store_dir_for_ws(PERSONAL_WORKSPACE_ID).unwrap();
        let mk = |id: &str,
                  workspace_id: &str,
                  origin_workspace_id: &str,
                  owner: Option<&str>,
                  target_kind: &str| ManagedContainerRecord {
            container_id: id.into(),
            name: format!("name-{id}"),
            workspace_id: workspace_id.into(),
            workspace_type: FadeWorkspaceType::Personal,
            origin_workspace_id: origin_workspace_id.into(),
            origin_kind: "local_created".into(),
            owner_member_id: owner.map(str::to_string),
            shared_to_workspace_id: None,
            host_id: None,
            runtime_binding_id: None,
            target_kind: target_kind.into(),
            server_id: None,
            server_name: None,
            base_preset: "node".into(),
            image: "node:22".into(),
            binding_kind: "project_env".into(),
            git_url: None,
            project_id: None,
            project_dir: None,
            app_id: None,
            deployment_id: None,
            env_stage: Some("dev".into()),
            host_port: 18201,
            container_port: 3000,
            status: "stopped".into(),
            runtime_driver: "local_docker".into(),
            tunnel_domain: None,
            auto_hardened_keys: vec![],
            created_at: now.clone(),
            updated_at: now.clone(),
        };
        let containers = vec![
            mk("ctr_unshared", PERSONAL_WORKSPACE_ID, PERSONAL_WORKSPACE_ID, None, "local"),
            mk(
                "ctr_other_member",
                PERSONAL_WORKSPACE_ID,
                PERSONAL_WORKSPACE_ID,
                Some("m_other"),
                "local",
            ),
            mk(
                "ctr_other_ws",
                "org_ws_other_inst_org",
                "org_ws_other_inst_org",
                None,
                "local",
            ),
            mk("ctr_remote", PERSONAL_WORKSPACE_ID, PERSONAL_WORKSPACE_ID, None, "remote"),
        ];
        atomic_write_json(&store.join("containers.json"), &containers).unwrap();

        let engine_dir = base.join("engine");
        fs::create_dir_all(&engine_dir).unwrap();
        let state_file = engine_dir.join("running");
        let fail_file = engine_dir.join("fail_start");
        let calls_file = engine_dir.join("calls.log");
        fs::write(&state_file, "false").unwrap();
        let script = engine_dir.join("fake-docker.sh");
        let quote = |p: &Path| format!("'{}'", p.to_string_lossy().replace('\'', "'\\''"));
        let script_body = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> {calls}\ncase \"$1\" in\n  start) if [ -f {fail} ]; then echo simulated-start-failure >&2; exit 1; fi; printf true > {state}; exit 0;;\n  stop) printf false > {state}; exit 0;;\n  inspect) cat {state} 2>/dev/null || printf false; exit 0;;\n  ps) if [ -f {state} ] && [ \"$(cat {state})\" = \"true\" ]; then printf 'running\\n'; else printf 'exited\\n'; fi; exit 0;;\n  *) echo unknown-engine-command >&2; exit 2;;\nesac\n",
            calls = quote(&calls_file),
            fail = quote(&fail_file),
            state = quote(&state_file),
        );
        fs::write(&script, script_body).unwrap();
        let mut perms = fs::metadata(&script).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&script, perms).unwrap();
        let mut sidecar = v2_hub::ContainerRuntimeSidecarStore::default();
        sidecar.entries.insert(
            "ctr_unshared".into(),
            v2_hub::ContainerRuntimeSidecarEntry {
                container_id: "ctr_unshared".into(),
                engine_container_id: "eng_rt_candidate".into(),
                engine_driver: script.to_string_lossy().into_owned(),
                compose_project_dir: None,
                compose_project_name: None,
                target_kind: "local".into(),
                server_id: None,
                last_observed_state: "stopped".into(),
                updated_at: now.clone(),
            },
        );
        v2_hub::save_container_runtime_sidecar(
            &store.join(CONTAINER_RUNTIME_SIDECAR_FILE),
            &sidecar,
        )
        .unwrap();

        let caller = CallerContext::HumanUi;
        let candidates_req = || CommandRequest::FadeChannelRuntimeContainerCandidates {
            local_workspace_id: PERSONAL_WORKSPACE_ID.into(),
            channel_workspace_id: ws_id.clone(),
            channel_project_id: "proj_rt".into(),
        };
        let candidates = bus.dispatch(&caller, None, candidates_req()).await;
        assert!(candidates.ok, "{:?}", candidates.error);
        let data = candidates.data.unwrap();
        assert_eq!(data["context"]["project_revision"], 1);
        assert_eq!(data["context"]["remote_only"], false);
        let rows = data["containers"].as_array().unwrap();
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert_eq!(rows[0]["container_id"], "ctr_unshared");
        assert_eq!(rows[0]["status"], "stopped");
        assert_eq!(rows[0]["engine_registered"], true);
        assert_eq!(rows[0]["engine_running"], false);
        assert_eq!(rows[0]["bindable"], true);
        assert_eq!(rows[0]["bound_to_current_project"], false);
        for excluded in ["ctr_other_member", "ctr_other_ws", "ctr_remote"] {
            assert!(
                rows.iter().all(|r| r["container_id"] != excluded),
                "excluded container leaked: {excluded}"
            );
        }
        remote_only.store(true, Ordering::SeqCst);
        let denied = bus.dispatch(&caller, None, candidates_req()).await;
        assert!(!denied.ok);
        assert_eq!(denied.error.unwrap().code, ErrorCode::AuthScopeViolation);
        remote_only.store(false, Ordering::SeqCst);

        let list = bus
            .dispatch(
                &caller,
                None,
                CommandRequest::ContainerList {
                    server_id: None,
                    project_id: None,
                    query: None,
                    status: None,
                    app_id: None,
                },
            )
            .await;
        assert!(list.ok, "{:?}", list.error);
        assert!(
            !serde_json::to_string(&list.data.unwrap())
                .unwrap()
                .contains("ctr_unshared"),
            "ordinary container list must not expose unshared personal container in channel workspace"
        );

        let create_req = |container: &str| CommandRequest::FadeChannelRuntimeBindingCreate {
            local_workspace_id: PERSONAL_WORKSPACE_ID.into(),
            container_id: container.into(),
            channel_workspace_id: ws_id.clone(),
            channel_project_id: "proj_rt".into(),
            project_revision: Some(1),
        };
        for denied_container in ["ctr_other_member", "ctr_other_ws", "ctr_remote"] {
            let denied = bus.dispatch(&caller, None, create_req(denied_container)).await;
            assert!(!denied.ok, "{denied_container} should not bind");
            let code = denied.error.unwrap().code;
            assert!(
                matches!(
                    code,
                    ErrorCode::AuthScopeViolation | ErrorCode::ValidationFailed
                ),
                "unexpected code for {denied_container}: {code:?}"
            );
        }
        let create = bus.dispatch(&caller, None, create_req("ctr_unshared")).await;
        assert!(create.ok, "{:?}", create.error);
        let created = create.data.unwrap();
        assert_eq!(created["binding"]["state"], "active");
        assert_eq!(created["binding"]["container_id"], "ctr_unshared");
        assert_eq!(created["runtime"]["status"], "stopped");
        assert_eq!(created["runtime"]["engine_started"], false);
        assert_eq!(created["runtime"]["engine_running"], false);
        let binding_id = created["binding"]["binding_id"]
            .as_str()
            .unwrap()
            .to_string();
        assert_eq!(fs::read_to_string(&state_file).unwrap(), "false");
        let stored: Vec<ManagedContainerRecord> =
            v2_hub::read_json_vec(&store.join("containers.json")).unwrap();
        assert_eq!(stored[0].status, "stopped");
        assert_eq!(stored[0].runtime_binding_id.as_deref(), Some(binding_id.as_str()));

        let start_req = |id: &str| CommandRequest::FadeChannelRuntimeBindingStart {
            local_workspace_id: PERSONAL_WORKSPACE_ID.into(),
            binding_id: id.into(),
        };
        let start = bus.dispatch(&caller, None, start_req(&binding_id)).await;
        assert!(
            start.ok,
            "{:?} store={:?}",
            start.error,
            bus.load_local_runtime_bindings().unwrap()
        );
        let started = start.data.unwrap();
        assert_eq!(started["binding"]["state"], "active");
        assert_eq!(started["runtime"]["status"], "running");
        assert_eq!(started["runtime"]["engine_running"], true);
        assert_eq!(started["runtime"]["engine_started"], true);
        assert_eq!(started["runtime"]["already_running"], false);
        assert_eq!(fs::read_to_string(&state_file).unwrap(), "true");
        let calls = fs::read_to_string(&calls_file).unwrap();
        assert!(calls.contains("start eng_rt_candidate"), "{calls}");
        let stored: Vec<ManagedContainerRecord> =
            v2_hub::read_json_vec(&store.join("containers.json")).unwrap();
        assert_eq!(stored[0].status, "running");
        assert_eq!(stored[0].runtime_binding_id.as_deref(), Some(binding_id.as_str()));

        let after_start = bus.dispatch(&caller, None, candidates_req()).await;
        assert!(after_start.ok, "{:?}", after_start.error);
        let after_rows = after_start.data.unwrap();
        let row = after_rows["containers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["container_id"] == "ctr_unshared")
            .cloned()
            .unwrap();
        assert_eq!(row["status"], "running");
        assert_eq!(row["engine_running"], true);
        assert_eq!(row["runtime_binding_status"], "active");
        assert_eq!(row["bound_to_current_project"], true);
        assert_eq!(row["bindable"], false);
        assert_eq!(row["bind_block_reason"], "runtime_binding_active");

        let stop = bus
            .dispatch(
                &caller,
                None,
                CommandRequest::FadeChannelRuntimeBindingStop {
                    local_workspace_id: PERSONAL_WORKSPACE_ID.into(),
                    binding_id: binding_id.clone(),
                    reason: Some("manual_stop".into()),
                },
            )
            .await;
        assert!(stop.ok, "{:?}", stop.error);
        assert_eq!(stop.data.unwrap()["binding"]["state"], "stopped_released");
        assert_eq!(fs::read_to_string(&state_file).unwrap(), "false");
        let stored: Vec<ManagedContainerRecord> =
            v2_hub::read_json_vec(&store.join("containers.json")).unwrap();
        assert_eq!(stored[0].status, "stopped");
        assert!(stored[0].runtime_binding_id.is_none());

        let terminal_start = bus.dispatch(&caller, None, start_req(&binding_id)).await;
        assert!(!terminal_start.ok);
        assert_eq!(
            terminal_start.error.unwrap().code,
            ErrorCode::AuthScopeViolation
        );

        let second = bus.dispatch(&caller, None, create_req("ctr_unshared")).await;
        assert!(second.ok, "{:?}", second.error);
        let second_id = second.data.unwrap()["binding"]["binding_id"]
            .as_str()
            .unwrap()
            .to_string();
        fs::write(&fail_file, "true").unwrap();
        let failed_start = bus.dispatch(&caller, None, start_req(&second_id)).await;
        assert!(!failed_start.ok);
        let failed_err = failed_start.error.unwrap();
        assert_eq!(failed_err.code, ErrorCode::EnvUnavailable);
        assert!(failed_err.retryable);
        assert_eq!(fs::read_to_string(&state_file).unwrap(), "false");
        let binding_store = bus.load_local_runtime_bindings().unwrap();
        let still_active = binding_store
            .bindings
            .iter()
            .find(|b| b.binding_id == second_id)
            .unwrap();
        assert_eq!(still_active.state, LocalRuntimeBindingState::Active);
        let stored: Vec<ManagedContainerRecord> =
            v2_hub::read_json_vec(&store.join("containers.json")).unwrap();
        assert_eq!(stored[0].status, "stopped");
        assert_eq!(stored[0].runtime_binding_id.as_deref(), Some(second_id.as_str()));

        fs::remove_file(&fail_file).unwrap();
        let recovered = bus.dispatch(&caller, None, start_req(&second_id)).await;
        assert!(recovered.ok, "{:?}", recovered.error);
        assert_eq!(recovered.data.unwrap()["runtime"]["status"], "running");
        let stop_second = bus
            .dispatch(
                &caller,
                None,
                CommandRequest::FadeChannelRuntimeBindingStop {
                    local_workspace_id: PERSONAL_WORKSPACE_ID.into(),
                    binding_id: second_id,
                    reason: Some("manual_stop".into()),
                },
            )
            .await;
        assert!(stop_second.ok, "{:?}", stop_second.error);
    }
    #[test]
    fn release_confirmation_requires_no_active_engine_instances() {
        assert!(engine_reports_no_running_containers(b""));
        assert!(engine_reports_no_running_containers(
            b"exited\ncreated\ndead\n"
        ));
        for state in ["running", "paused", "restarting", "removing", "unknown"] {
            assert!(!engine_reports_no_running_containers(
                format!("exited\n{state}\n").as_bytes()
            ));
        }
        assert!(!engine_reports_no_running_containers(&[0xff]));
    }

    #[tokio::test]
    async fn zero_binding_runtime_cache_cleaned_on_offline_lease_expiry_and_preserved_while_lease_valid()
    {
        use wpmmcc_protocol::{OrgOfflineLeasePayload, SignedOrgOfflineLease};

        let (base, _guard) =
            create_project_staging_dir(&std::env::temp_dir(), "d23-lease-cache").unwrap();
        let bus = CommandBus::new_test_unlocked(crate::ProfileConfig::resolve_with_home(
            &base,
            Some("d23lease"),
        ));
        let now = Utc::now().to_rfc3339();
        let future_exp = (Utc::now() + chrono::Duration::hours(24)).to_rfc3339();
        let past_exp = "2000-01-01T00:00:00Z".to_string();
        let ws_id = FadeWorkspace::canonical_org_workspace_id("inst_d23", "org_d23");

        let mut reg = bus.load_fade_registry().unwrap();
        let mut ws = reg.workspaces[0].clone();
        ws.workspace_id = ws_id.clone();
        ws.workspace_type = FadeWorkspaceType::Organization;
        ws.display_name = "D23 Lease Org".into();
        ws.org_instance_id = Some("inst_d23".into());
        ws.organization_id = Some("org_d23".into());
        ws.org_server_url = Some("http://127.0.0.1:9".into());
        ws.connection_state = FadeConnectionState::OfflineLeaseValid;
        ws.license_state = FadeLicenseState::Active;
        ws.offline_allowed = true;
        ws.offline_lease_expires_at = Some(future_exp.clone());
        ws.active_role_id = Some("developer".into());
        ws.active_role_name = Some("Developer".into());
        ws.policy_version = 1;
        ws.updated_at = now.clone();
        reg.workspaces.push(ws);
        reg.offline_leases.insert(
            ws_id.clone(),
            SignedOrgOfflineLease {
                payload: OrgOfflineLeasePayload {
                    lease_id: "lease_d23_1".into(),
                    org_instance_id: "inst_d23".into(),
                    organization_id: "org_d23".into(),
                    workspace_id: ws_id.clone(),
                    member_id: "mem_1".into(),
                    device_id: "dev_1".into(),
                    allowed_actions: vec![
                        FadeAction::ProjectReadMeta,
                        FadeAction::ProjectSourceRead,
                    ],
                    granted_project_ids: vec!["proj_zero_bind".into(), "proj_held_bind".into()],
                    granted_app_ids: vec![],
                    policy_version: 1,
                    issued_at: now.clone(),
                    expires_at: future_exp.clone(),
                },
                signature_b64: "sig".into(),
                org_public_key_b64: "pk".into(),
            },
        );
        bus.save_fade_registry(&reg).unwrap();

        let keep_dir = bus
            .fade_workspace_dir(PERSONAL_WORKSPACE_ID)
            .join("projects")
            .join("personal_keep");
        fs::create_dir_all(&keep_dir).unwrap();
        fs::write(keep_dir.join("main.rs"), b"fn main() {}").unwrap();

        // Zero-binding managed runtime cache + one cache still held by an active binding.
        let cache_zero = bus
            .fade_workspace_dir(&ws_id)
            .join("projects")
            .join("proj_zero_bind");
        fs::create_dir_all(&cache_zero).unwrap();
        fs::write(
            cache_zero.join(".wpmmcc-runtime-cache.json"),
            format!(
                r#"{{"workspace_id":"{ws_id}","project_id":"proj_zero_bind","revision":1,"read_only":true}}"#
            ),
        )
        .unwrap();
        fs::write(cache_zero.join("secret.txt"), b"channel-source").unwrap();

        let cache_held = bus
            .fade_workspace_dir(&ws_id)
            .join("projects")
            .join("proj_held_bind");
        fs::create_dir_all(&cache_held).unwrap();
        fs::write(
            cache_held.join(".wpmmcc-runtime-cache.json"),
            format!(
                r#"{{"workspace_id":"{ws_id}","project_id":"proj_held_bind","revision":1,"read_only":true}}"#
            ),
        )
        .unwrap();
        fs::write(cache_held.join("app.txt"), b"bound-source").unwrap();

        bus.save_local_runtime_bindings(&LocalRuntimeBindingsStore {
            bindings: vec![LocalRuntimeBinding {
                binding_id: "rb_held".into(),
                container_id: "ctr_held".into(),
                local_workspace_id: PERSONAL_WORKSPACE_ID.into(),
                channel_workspace_id: ws_id.clone(),
                channel_instance_id: "inst_d23".into(),
                channel_id: "org_d23".into(),
                channel_project_id: "proj_held_bind".into(),
                project_revision: 1,
                created_by_member_id: "mem_1".into(),
                created_by_device_id: "dev_1".into(),
                created_at: now.clone(),
                updated_at: now.clone(),
                state: LocalRuntimeBindingState::Active,
                runtime_grant_id: "g_held".into(),
                policy_version: 1,
                granted_at: now.clone(),
                expires_at: future_exp,
                last_verified_at: now.clone(),
                release_reason: None,
                released_at: None,
                runtime_grant: None,
            }],
            ..Default::default()
        })
        .unwrap();

        // 1. Valid offline lease -> zero-binding cache MUST be preserved (transient offline outage).
        bus.reconcile_expired_or_revoked_runtime_caches(&reg)
            .unwrap();
        assert!(cache_zero.join("secret.txt").is_file());
        assert!(cache_held.join("app.txt").is_file());

        // 2. Offline lease expires naturally -> zero-binding cache is cleaned immediately by sweep,
        //    held-binding cache waits for confirmed stop, and personal files are untouched.
        reg.workspaces[1].offline_lease_expires_at = Some(past_exp.clone());
        reg.offline_leases
            .get_mut(&ws_id)
            .unwrap()
            .payload
            .expires_at = past_exp;
        bus.save_fade_registry(&reg).unwrap();

        let _ = bus.sweep_local_runtime_bindings(false).await.unwrap();
        assert!(
            !cache_zero.exists(),
            "zero-binding managed runtime cache must be cleaned when offline lease naturally expires"
        );
        assert!(
            cache_held.join("app.txt").is_file(),
            "cache held by an active/releasing binding must wait for confirmed engine stop"
        );
        assert_eq!(fs::read(keep_dir.join("main.rs")).unwrap(), b"fn main() {}");
    }

    #[tokio::test]
    async fn offline_release_report_queues_while_offline_and_flushes_idempotently_on_reconnect() {
        use axum::{Router, extract::Json, routing::post};
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        use tokio::net::TcpListener;

        let (base, _guard) =
            create_project_staging_dir(&std::env::temp_dir(), "d14-offline-report").unwrap();
        let bus = CommandBus::new_test_unlocked(crate::ProfileConfig::resolve_with_home(
            &base,
            Some("d14report"),
        ));
        let now = Utc::now().to_rfc3339();
        let ws_id = FadeWorkspace::canonical_org_workspace_id("inst_d14", "org_d14");

        let mut reg = bus.load_fade_registry().unwrap();
        let mut ws = reg.workspaces[0].clone();
        ws.workspace_id = ws_id.clone();
        ws.workspace_type = FadeWorkspaceType::Organization;
        ws.display_name = "D14 Offline Report Org".into();
        ws.org_instance_id = Some("inst_d14".into());
        ws.organization_id = Some("org_d14".into());
        ws.org_server_url = Some("http://127.0.0.1:9".into());
        ws.connection_state = FadeConnectionState::OfflineLeaseValid;
        ws.license_state = FadeLicenseState::Active;
        ws.offline_allowed = true;
        ws.offline_lease_expires_at = None;
        ws.active_role_id = Some("developer".into());
        ws.active_role_name = Some("Developer".into());
        ws.policy_version = 1;
        ws.updated_at = now.clone();
        reg.workspaces.push(ws);
        reg.org_tokens.insert(ws_id.clone(), "tok_d14".into());
        bus.save_fade_registry(&reg).unwrap();

        let mut store = LocalRuntimeBindingsStore::default();
        store.bindings.push(LocalRuntimeBinding {
            binding_id: "rb_offline_flush".into(),
            container_id: "ctr_d14".into(),
            local_workspace_id: PERSONAL_WORKSPACE_ID.into(),
            channel_workspace_id: ws_id.clone(),
            channel_instance_id: "inst_d14".into(),
            channel_id: "org_d14".into(),
            channel_project_id: "proj_d14".into(),
            project_revision: 1,
            created_by_member_id: "mem_1".into(),
            created_by_device_id: "dev_1".into(),
            created_at: now.clone(),
            updated_at: now.clone(),
            state: LocalRuntimeBindingState::Expired,
            runtime_grant_id: "g_d14".into(),
            policy_version: 1,
            granted_at: "2000-01-01T00:00:00Z".into(),
            expires_at: "2000-01-01T00:00:00Z".into(),
            last_verified_at: now.clone(),
            release_reason: Some("offline_lease_expired".into()),
            released_at: Some(now.clone()),
            runtime_grant: None,
        });
        store
            .pending_reports
            .insert("rb_offline_flush".into(), "offline_lease_expired".into());
        bus.save_local_runtime_bindings(&store).unwrap();

        // 1. While unreachable, sweep preserves pending_reports without losing the receipt.
        let _ = bus.sweep_local_runtime_bindings(true).await.unwrap();
        assert_eq!(
            bus.load_local_runtime_bindings().unwrap().pending_reports["rb_offline_flush"],
            "offline_lease_expired"
        );

        // 2. Channel comes back online -> sweep flushes receipt exactly once and clears queue.
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&hits);
        let app = Router::new().route(
            "/v1/channel/runtime-bindings/rb_offline_flush/release",
            post(move |Json(_body): Json<Value>| {
                let c = Arc::clone(&hits_clone);
                async move {
                    c.fetch_add(1, Ordering::SeqCst);
                    Json(json!({
                        "ok": true,
                        "binding": {
                            "binding_id": "rb_offline_flush",
                            "status": "released"
                        }
                    }))
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        reg.workspaces[1].org_server_url = Some(url);
        reg.workspaces[1].connection_state = FadeConnectionState::ActiveOnline;
        bus.save_fade_registry(&reg).unwrap();

        let _ = bus.sweep_local_runtime_bindings(true).await.unwrap();
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        assert!(
            bus.load_local_runtime_bindings()
                .unwrap()
                .pending_reports
                .is_empty()
        );

        // 3. Second sweep is idempotent -> zero duplicate network receipts.
        let _ = bus.sweep_local_runtime_bindings(true).await.unwrap();
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }
}
