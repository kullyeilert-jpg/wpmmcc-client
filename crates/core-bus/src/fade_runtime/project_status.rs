//! Project lifecycle status derivation and manual override (`docs/02` §3.2, D9, Q5 initial rule).
//!
//! Effective status = manual override (if any) else derived status:
//! - `developing`: active board/task work or development activity within 14 days;
//! - `maintaining`: no active work, and the project has at least one deployment;
//! - `pending`: otherwise (new/empty/spec-only projects).

use super::ownership::root_key;
use super::*;
use wpmmcc_protocol::{
    BoardCard, BoardColumn, IndexedProject, ProjectStatus, ProjectStatusSnapshot,
    member_can_view_org_project, PROJECT_STATUS_ACTIVE_WINDOW_DAYS,
};

const PROJECT_STATUS_ACTIVE_WINDOW_MS: i64 = PROJECT_STATUS_ACTIVE_WINDOW_DAYS * 24 * 60 * 60 * 1000;

/// Pure derivation rule shared by list enrichment, override responses and tests.
pub(super) fn is_valid_deployment_state(runtime_state: &str) -> bool {
    matches!(
        runtime_state.trim(),
        "runtime_running" | "starting" | "planned"
    )
}

pub(super) fn derive_project_status(
    has_active_tasks: bool,
    recent_activity: bool,
    deployment_count: usize,
) -> (ProjectStatus, &'static str) {
    if has_active_tasks {
        (ProjectStatus::Developing, "active_tasks")
    } else if recent_activity {
        (ProjectStatus::Developing, "recent_activity")
    } else if deployment_count > 0 {
        (ProjectStatus::Maintaining, "deployed")
    } else {
        (ProjectStatus::Pending, "no_activity")
    }
}

fn parse_rfc3339_ms(raw: &str) -> Option<i64> {
    chrono::DateTime::parse_from_rfc3339(raw.trim())
        .ok()
        .map(|dt| dt.timestamp_millis())
}

fn within_active_window(raw: &str, now_ms: i64) -> bool {
    parse_rfc3339_ms(raw).is_some_and(|ts| now_ms.saturating_sub(ts) <= PROJECT_STATUS_ACTIVE_WINDOW_MS)
}

/// Local project activity evidence: board card state/timestamps and checkpoints.
fn project_local_activity(
    data_dir: &Path,
    project_id: &str,
    root: &Path,
    now_ms: i64,
) -> (bool, bool) {
    let mut active = false;
    let mut recent = false;
    let board_dir = root.join("board");
    if let Ok(entries) = fs::read_dir(&board_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            let Ok(raw) = fs::read_to_string(&path) else {
                continue;
            };
            let Ok(card) = serde_json::from_str::<BoardCard>(&raw) else {
                continue;
            };
            if matches!(card.column, BoardColumn::Doing | BoardColumn::Testing) {
                active = true;
            }
            if within_active_window(&card.updated_at, now_ms)
                || card
                    .created_at
                    .as_deref()
                    .is_some_and(|ts| within_active_window(ts, now_ms))
            {
                recent = true;
            }
        }
    }
    for cp in wpmmcc_pm_engine::checkpoint_cas::list_checkpoints_merged(
        root,
        data_dir,
        project_id,
    ) {
        if within_active_window(&cp.created_at, now_ms) {
            recent = true;
            break;
        }
    }
    (active, recent)
}

fn project_deployment_stats(
    part: &WorkspacePartitionStore,
    project_id: &str,
    root: &Path,
    now_ms: i64,
) -> (usize, bool) {
    let root_key = root.canonicalize().ok();
    let app_ids: BTreeSet<String> = part
        .applications
        .iter()
        .filter(|app| {
            app.source_project_id.as_deref() == Some(project_id)
                || app
                    .source_project_root_path
                    .as_deref()
                    .map(|p| {
                        let path = Path::new(p);
                        root_key.as_ref().is_some_and(|rk| path.canonicalize().ok().as_ref() == Some(rk))
                            || p == root.to_string_lossy()
                    })
                    .unwrap_or(false)
        })
        .map(|app| app.app_id.clone())
        .collect();
    let deployment_count = part
        .deployments
        .iter()
        .filter(|dep| {
            app_ids.contains(&dep.app_id) && is_valid_deployment_state(&dep.runtime_state)
        })
        .count();
    let recent_task = part.tasks.iter().any(|task| {
        if task.status != "queued" && task.status != "running" {
            return false;
        }
        let targets_project = task.pinned_target_asset_id == project_id
            || app_ids.contains(&task.pinned_target_asset_id);
        targets_project && within_active_window(&task.updated_at, now_ms)
    });
    (deployment_count, recent_task)
}

fn build_status_snapshot(
    record: &FadeProjectRecord,
    has_active_tasks: bool,
    recent_activity: bool,
    deployment_count: usize,
    now_rfc3339: &str,
) -> (ProjectStatusSnapshot, bool) {
    let (derived, _reason) =
        derive_project_status(has_active_tasks, recent_activity, deployment_count);
    let effective = record.status_override.unwrap_or(derived);
    (
        ProjectStatusSnapshot {
            effective,
            derived,
            override_status: record.status_override,
            override_by: record.status_override_by.clone(),
            override_at: record.status_override_at.clone(),
            derived_at: now_rfc3339.to_string(),
        },
        has_active_tasks || recent_activity,
    )
}

impl CommandBus {
    fn record_project_status_audit(&self, command_id: &str, project_scope: &str, detail: String) {
        let _ = self.index.record_audit_log(
            "human",
            "local_user",
            command_id,
            "L1LocalSoftWrite",
            project_scope,
            true,
            None,
            &detail,
            0,
        );
    }

    fn find_visible_project_record(
        &self,
        reg: &PersistedFadeRegistry,
        caller: &CallerContext,
        project_dir: &str,
    ) -> Result<(String, FadeProjectRecord, PathBuf), CommandError> {
        let target = root_key(project_dir.trim()).ok_or_else(|| {
            fade_err(
                ErrorCode::InvalidParams,
                format!("项目目录 `{project_dir}` 无效"),
                "请传入项目绝对路径或其项目根目录。",
            )
        })?;
        let visible = self.visible_projects(caller)?;
        if let Some(project) = visible
            .iter()
            .find(|p| root_key(&p.root_path).as_ref() == Some(&target))
        {
            for ws in &reg.workspaces {
                let Ok(part) = self.load_workspace_partition(&ws.workspace_id) else {
                    continue;
                };
                if let Some(rec) = part
                    .projects
                    .iter()
                    .find(|p| p.envelope.asset_id == project.project_id)
                    .cloned()
                {
                    return Ok((
                        ws.workspace_id.clone(),
                        rec,
                        PathBuf::from(&project.root_path),
                    ));
                }
            }
            return Err(fade_err(
                ErrorCode::ProjectNotFound,
                format!("项目 `{}` 缺少工作空间归属记录", project.project_id),
                "请重新索引项目或检查本地数据完整性。",
            ));
        }

        // Metadata-only or remote-only channel projects may exist in the active org partition
        // without a local SQLite index row.
        let trimmed = project_dir.trim();
        let act_ws_id = reg.active_workspace_id.clone();
        if let Some(ws) = reg
            .workspaces
            .iter()
            .find(|w| w.workspace_id == act_ws_id && w.workspace_type == FadeWorkspaceType::Organization)
            && let Ok(part) = self.load_workspace_partition(&ws.workspace_id)
            && let Some(rec) = part.projects.iter().find(|p| {
                p.envelope.asset_id == trimmed
                    || p.project_dir == trimmed
                    || root_key(&p.project_dir).as_ref() == Some(&target)
            })
        {
            return Ok((
                ws.workspace_id.clone(),
                rec.clone(),
                PathBuf::from(&rec.project_dir),
            ));
        }

        Err(fade_err(
            ErrorCode::ProjectNotFound,
            format!("未找到可访问的项目 `{project_dir}`"),
            "请刷新项目列表后重试。",
        ))
    }

    async fn sync_channel_project_status_override(
        &self,
        reg: &PersistedFadeRegistry,
        ws_id: &str,
        project_id: &str,
        status_override: Option<ProjectStatus>,
        reason: Option<&str>,
    ) -> Result<(Option<ProjectStatus>, Option<String>, Option<String>, Option<String>), CommandError>
    {
        let ws = reg
            .workspaces
            .iter()
            .find(|w| w.workspace_id == ws_id)
            .ok_or_else(|| fade_err(ErrorCode::ProjectNotFound, "频道工作空间不存在", ""))?;
        let Some(org_url) = ws.org_server_url.as_deref() else {
            return Err(fade_err(
                ErrorCode::ValidationFailed,
                "频道工作空间缺少服务地址，无法同步权威状态覆盖",
                "请重新连接频道后重试。",
            ));
        };
        let Some(tok) = reg.org_tokens.get(ws_id) else {
            return Err(fade_err(
                ErrorCode::AuthScopeViolation,
                "当前频道会话未登录，无法修改频道项目权威状态",
                "请先连接并登录频道后重试。",
            ));
        };
        let client = Self::build_org_http_client(org_url, 10)?;
        let url = format!(
            "{}/v1/channel/projects/{}/status",
            org_url.trim_end_matches('/'),
            project_id
        );
        let resp = client
            .post(&url)
            .bearer_auth(tok)
            .json(&json!({
                "status_override": status_override.map(|s| s.as_str()),
                "reason": reason,
            }))
            .send()
            .await
            .map_err(|e| {
                fade_err(
                    ErrorCode::EnvUnavailable,
                    format!("无法连接频道服务更新项目权威状态: {e}"),
                    "请检查频道连接状态后重试。",
                )
            })?;
        let status_code = resp.status();
        let body = resp.json::<Value>().await.unwrap_or_else(|_| json!({}));
        if !status_code.is_success() || body["ok"] != true {
            let msg = body["error"]
                .as_str()
                .or_else(|| body["message"].as_str())
                .unwrap_or("频道服务拒绝更新项目状态覆盖");
            let code = if status_code.as_u16() == 403 {
                ErrorCode::AuthScopeViolation
            } else {
                ErrorCode::ValidationFailed
            };
            return Err(fade_err(code, msg.to_string(), "请确认当前角色具备项目状态权限且实例授权未到期。"));
        }
        let eff_override = body
            .get("status_override")
            .and_then(Value::as_str)
            .and_then(ProjectStatus::from_status_str);
        let eff_by = body
            .get("status_override_by")
            .and_then(Value::as_str)
            .map(str::to_string);
        let eff_at = body
            .get("status_override_at")
            .and_then(Value::as_str)
            .map(str::to_string);
        let eff_reason = body
            .get("status_override_reason")
            .and_then(Value::as_str)
            .map(str::to_string);
        Ok((eff_override, eff_by, eff_at, eff_reason))
    }

    fn status_snapshot_for_record(
        &self,
        part: &WorkspacePartitionStore,
        record: &FadeProjectRecord,
        root: &Path,
        now_rfc3339: &str,
        now_ms: i64,
    ) -> (ProjectStatusSnapshot, bool, bool, usize) {
        let (local_active, mut recent_activity) = project_local_activity(
            &self.profile.data_dir,
            &record.envelope.asset_id,
            root,
            now_ms,
        );
        let (deployment_count, recent_task) =
            project_deployment_stats(part, &record.envelope.asset_id, root, now_ms);
        let active_tasks = local_active
            || part.tasks.iter().any(|task| {
                (task.status == "queued" || task.status == "running")
                    && task.pinned_target_asset_id == record.envelope.asset_id
            });
        recent_activity = recent_activity || recent_task;
        let (snapshot, _) = build_status_snapshot(
            record,
            active_tasks,
            recent_activity,
            deployment_count,
            now_rfc3339,
        );
        (snapshot, active_tasks, recent_activity, deployment_count)
    }

    pub(crate) fn enrich_project_list(
        &self,
        projects: Vec<IndexedProject>,
    ) -> Result<Vec<Value>, CommandError> {
        if projects.is_empty() {
            return Ok(Vec::new());
        }
        let reg = self.load_fade_registry()?;
        let mut claims = BTreeMap::new();
        for p in self.project_claims(&reg)? {
            claims.insert(p.envelope.asset_id.clone(), p);
        }
        let mut partitions: BTreeMap<String, WorkspacePartitionStore> = BTreeMap::new();
        let now = Utc::now();
        let now_ms = now.timestamp_millis();
        let now_rfc3339 = now.to_rfc3339();
        let mut out = Vec::with_capacity(projects.len());
        for project in projects {
            let mut value = serde_json::to_value(&project).map_err(|e| {
                fade_err(
                    ErrorCode::InternalError,
                    format!("项目列表序列化失败: {e}"),
                    "请重试或查看日志。",
                )
            })?;
            let Some(record) = claims.get(&project.project_id) else {
                out.push(value);
                continue;
            };
            let ws_id = record.envelope.workspace_id.clone();
            if !partitions.contains_key(&ws_id) {
                let part = self
                    .load_workspace_partition(&ws_id)
                    .unwrap_or_else(|_| WorkspacePartitionStore::default());
                partitions.insert(ws_id.clone(), part);
            }
            let part = partitions.get(&ws_id);
            let root = PathBuf::from(&project.root_path);
            let (snapshot, active_tasks, recent_activity, deployment_count) =
                if let Some(part) = part {
                    self.status_snapshot_for_record(part, record, &root, &now_rfc3339, now_ms)
                } else {
                    let (mut active, recent) = project_local_activity(
                        &self.profile.data_dir,
                        &project.project_id,
                        &root,
                        now_ms,
                    );
                    active = active || recent;
                    let (snapshot, _) =
                        build_status_snapshot(record, active, recent, 0, &now_rfc3339);
                    (snapshot, active, recent, 0)
                };
            let (_, reason) =
                derive_project_status(active_tasks, recent_activity, deployment_count);
            if let Some(obj) = value.as_object_mut() {
                obj.insert("status".into(), json!(snapshot.effective.as_str()));
                obj.insert("status_derived".into(), json!(snapshot.derived.as_str()));
                obj.insert("status_override".into(), json!(snapshot.override_status.map(|s| s.as_str())));
                obj.insert("status_override_by".into(), json!(snapshot.override_by));
                obj.insert("status_override_at".into(), json!(snapshot.override_at));
                obj.insert(
                    "status_override_reason".into(),
                    json!(record.status_override_reason),
                );
                obj.insert("status_updated_at".into(), json!(snapshot.derived_at));
                obj.insert("derived_reason".into(), json!(reason));
                obj.insert("has_active_tasks".into(), json!(active_tasks || recent_activity));
                obj.insert("deployment_count".into(), json!(deployment_count));
                obj.insert(
                    "current_revision".into(),
                    json!(record.channel_current_revision),
                );
                obj.insert(
                    "base_revision".into(),
                    json!(record.channel_origin.as_ref().map(|o| o.base_revision)),
                );
                obj.insert("remote_only".into(), json!(record.envelope.remote_only));
                obj.insert(
                    "export_allowed".into(),
                    json!(record.envelope.export_allowed),
                );
                if let Some(origin) = record.channel_origin.as_ref() {
                    let ws_name = reg
                        .workspaces
                        .iter()
                        .find(|w| w.workspace_id == origin.channel_workspace_id)
                        .map(|w| w.display_name.clone())
                        .unwrap_or_else(|| origin.channel_workspace_id.clone());
                    obj.insert(
                        "channel_origin".into(),
                        json!({
                            "workspace_id": origin.channel_workspace_id,
                            "workspace_name": ws_name,
                            "project_id": origin.channel_project_id,
                            "base_revision": origin.base_revision,
                            "current_revision": record.channel_current_revision.unwrap_or(origin.base_revision),
                            "locked": origin.locked,
                            "lock_reason": origin.locked_reason,
                            "sha256": origin.archive_sha256,
                            "working_copy": true,
                        }),
                    );
                }
                let runtime_scope = record
                    .channel_origin
                    .as_ref()
                    .map(|o| (o.channel_workspace_id.as_str(), o.channel_project_id.as_str()))
                    .or_else(|| {
                        (record.envelope.workspace_type == FadeWorkspaceType::Organization)
                            .then_some((ws_id.as_str(), record.envelope.asset_id.as_str()))
                    });
                let binding = runtime_scope.and_then(|(ws, pid)| {
                    self.local_runtime_binding_for_channel_project(ws, pid)
                });
                obj.insert(
                    "runtime_binding_id".into(),
                    json!(binding.as_ref().map(|b| b.0.clone())),
                );
                obj.insert(
                    "runtime_binding_status".into(),
                    json!(binding.as_ref().map(|b| b.1.clone())),
                );
                obj.insert(
                    "runtime_binding_reason".into(),
                    json!(binding.as_ref().and_then(|b| b.2.clone())),
                );
                obj.insert(
                    "runtime_binding_expires_at".into(),
                    json!(binding.as_ref().map(|b| b.3.clone())),
                );
            }
            out.push(value);
        }
        Ok(out)
    }

    pub(super) async fn handle_project_status_command(
        &self,
        reg: &mut PersistedFadeRegistry,
        caller: &CallerContext,
        request: CommandRequest,
    ) -> Result<Value, CommandError> {
        match request {
            CommandRequest::ProjectStatusSet {
                project_dir,
                status_override,
                reason,
            } => {
                let (ws_id, mut record, root) =
                    self.find_visible_project_record(reg, caller, &project_dir)?;
                let grant = reg.member_grants.get(&ws_id);
                if record.envelope.workspace_type == FadeWorkspaceType::Organization
                    && !grant.is_some_and(|g| member_can_view_org_project(g, &record.envelope.asset_id))
                {
                    return Err(fade_err(
                        ErrorCode::AuthScopeViolation,
                        "当前成员未获该项目授权",
                        "请向频道管理员申请项目访问权限。",
                    ));
                }
                // Owner/Admin default role templates do not include ProjectDevWrite; they may
                // still override project status because they hold ProjectReadMeta and manage
                // the workspace.
                let member_grant = reg.member_grants.get(&ws_id);
                let action = if member_grant.is_some_and(|g| g.has_action(FadeAction::ProjectDevWrite))
                    || !matches!(
                        member_grant.map(|g| g.role_id.as_str()),
                        Some("owner") | Some("admin")
                    )
                {
                    FadeAction::ProjectDevWrite
                } else {
                    FadeAction::ProjectReadMeta
                };
                self.check_workspace_auth(
                    reg,
                    &ws_id,
                    Some(record.envelope.clone()),
                    action,
                    caller,
                    false,
                )?;
                let now = Utc::now().to_rfc3339();
                let cleaned_reason = reason
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                if record.envelope.workspace_type == FadeWorkspaceType::Organization {
                    let (srv_override, srv_by, srv_at, srv_reason) = self
                        .sync_channel_project_status_override(
                            reg,
                            &ws_id,
                            &record.envelope.asset_id,
                            Some(status_override),
                            cleaned_reason.as_deref(),
                        )
                        .await?;
                    record.status_override = srv_override.or(Some(status_override));
                    record.status_override_by = srv_by.or_else(|| {
                        reg.workspaces
                            .iter()
                            .find(|w| w.workspace_id == ws_id)
                            .and_then(|w| w.active_member_id.clone())
                    });
                    record.status_override_at = srv_at.or_else(|| Some(now.clone()));
                    record.status_override_reason = srv_reason.or(cleaned_reason);
                } else {
                    record.status_override = Some(status_override);
                    record.status_override_by = Some(match caller {
                        CallerContext::HumanUi => "human:local_user".to_string(),
                        CallerContext::LocalCli { .. } => "cli:local_user".to_string(),
                        CallerContext::AgentMcp { .. } => "mcp:agent".to_string(),
                    });
                    record.status_override_at = Some(now.clone());
                    record.status_override_reason = cleaned_reason;
                }
                let mut part = self.load_workspace_partition(&ws_id)?;
                let Some(slot) = part
                    .projects
                    .iter_mut()
                    .find(|p| p.envelope.asset_id == record.envelope.asset_id)
                else {
                    return Err(fade_err(
                        ErrorCode::ProjectNotFound,
                        "项目记录不存在",
                        "请重新索引项目后重试。",
                    ));
                };
                *slot = record.clone();
                self.save_workspace_partition(&ws_id, &part)?;
                self.record_project_status_audit(
                    "project.status.set",
                    &record.envelope.asset_id,
                    format!(
                        "workspace={ws_id} status_override={} reason={:?}",
                        status_override.as_str(),
                        record.status_override_reason
                    ),
                );
                let now_ms = Utc::now().timestamp_millis();
                let (snapshot, active_tasks, recent_activity, deployment_count) =
                    self.status_snapshot_for_record(&part, &record, &root, &now, now_ms);
                Ok(json!({
                    "ok": true,
                    "project_id": record.envelope.asset_id,
                    "status": snapshot.effective.as_str(),
                    "status_override": snapshot.override_status.map(|s| s.as_str()),
                    "status_derived": snapshot.derived.as_str(),
                    "status_override_reason": record.status_override_reason,
                    "status_override_at": record.status_override_at,
                    "has_active_tasks": active_tasks || recent_activity,
                    "deployment_count": deployment_count,
                }))
            }
            CommandRequest::ProjectStatusClear { project_dir } => {
                let (ws_id, mut record, root) =
                    self.find_visible_project_record(reg, caller, &project_dir)?;
                if record.envelope.workspace_type == FadeWorkspaceType::Organization
                    && !reg
                        .member_grants
                        .get(&ws_id)
                        .is_some_and(|g| member_can_view_org_project(g, &record.envelope.asset_id))
                {
                    return Err(fade_err(
                        ErrorCode::AuthScopeViolation,
                        "当前成员未获该项目授权",
                        "请向频道管理员申请项目访问权限。",
                    ));
                }
                let member_grant = reg.member_grants.get(&ws_id);
                let action = if member_grant.is_some_and(|g| g.has_action(FadeAction::ProjectDevWrite))
                    || !matches!(
                        member_grant.map(|g| g.role_id.as_str()),
                        Some("owner") | Some("admin")
                    )
                {
                    FadeAction::ProjectDevWrite
                } else {
                    FadeAction::ProjectReadMeta
                };
                self.check_workspace_auth(
                    reg,
                    &ws_id,
                    Some(record.envelope.clone()),
                    action,
                    caller,
                    false,
                )?;
                if record.envelope.workspace_type == FadeWorkspaceType::Organization {
                    let _ = self
                        .sync_channel_project_status_override(
                            reg,
                            &ws_id,
                            &record.envelope.asset_id,
                            None,
                            None,
                        )
                        .await?;
                }
                record.status_override = None;
                record.status_override_by = None;
                record.status_override_at = None;
                record.status_override_reason = None;
                let mut part = self.load_workspace_partition(&ws_id)?;
                let Some(slot) = part
                    .projects
                    .iter_mut()
                    .find(|p| p.envelope.asset_id == record.envelope.asset_id)
                else {
                    return Err(fade_err(
                        ErrorCode::ProjectNotFound,
                        "项目记录不存在",
                        "请重新索引项目后重试。",
                    ));
                };
                *slot = record.clone();
                self.save_workspace_partition(&ws_id, &part)?;
                self.record_project_status_audit(
                    "project.status.clear",
                    &record.envelope.asset_id,
                    format!("workspace={ws_id} status_override cleared"),
                );
                let now = Utc::now().to_rfc3339();
                let now_ms = Utc::now().timestamp_millis();
                let (snapshot, active_tasks, recent_activity, deployment_count) =
                    self.status_snapshot_for_record(&part, &record, &root, &now, now_ms);
                Ok(json!({
                    "ok": true,
                    "project_id": record.envelope.asset_id,
                    "status": snapshot.effective.as_str(),
                    "status_derived": snapshot.derived.as_str(),
                    "status_override": null,
                    "has_active_tasks": active_tasks || recent_activity,
                    "deployment_count": deployment_count,
                }))
            }
            _ => Err(fade_err(
                ErrorCode::InternalError,
                "非项目状态命令被误路由",
                "",
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use wpmmcc_protocol::{
        FadeAssetEnvelope, FadeAssetType, FadeWorkspaceType, PERSONAL_WORKSPACE_ID,
    };

    fn sample_record(status_override: Option<ProjectStatus>) -> FadeProjectRecord {
        let now = Utc::now().to_rfc3339();
        FadeProjectRecord {
            envelope: FadeAssetEnvelope {
                workspace_id: PERSONAL_WORKSPACE_ID.into(),
                workspace_type: FadeWorkspaceType::Personal,
                organization_id: None,
                asset_type: FadeAssetType::Project,
                asset_id: "proj_status".into(),
                display_name: "Status".into(),
                owner_id: "local_personal".into(),
                created_by: "local_personal".into(),
                policy_version: 1,
                host_id: None,
                remote_only: false,
                export_allowed: false,
                created_at: now.clone(),
                updated_at: now,
            },
            project_dir: "/tmp/proj_status".into(),
            source_app_id: None,
            source_version: None,
            channel_origin: None,
            channel_links: Vec::new(),
            channel_current_revision: None,
            channel_creation_source: None,
            channel_sync_error: None,
            status_override,
            status_override_by: status_override.map(|_| "human:local_user".to_string()),
            status_override_at: status_override.map(|_| Utc::now().to_rfc3339()),
            status_override_reason: status_override.map(|_| "manual".to_string()),
        }
    }

    #[test]
    fn derive_status_covers_new_active_deployed_projects() {
        assert_eq!(
            derive_project_status(false, false, 0),
            (ProjectStatus::Pending, "no_activity")
        );
        assert_eq!(
            derive_project_status(true, false, 0),
            (ProjectStatus::Developing, "active_tasks")
        );
        assert_eq!(
            derive_project_status(false, true, 0),
            (ProjectStatus::Developing, "recent_activity")
        );
        assert_eq!(
            derive_project_status(false, false, 2),
            (ProjectStatus::Maintaining, "deployed")
        );
        // Active work outranks deployments.
        assert_eq!(
            derive_project_status(true, true, 3),
            (ProjectStatus::Developing, "active_tasks")
        );
        // Q5: failed/stopped/uninstalled deployments are NOT valid deployments for Maintaining.
        assert!(is_valid_deployment_state("runtime_running"));
        assert!(is_valid_deployment_state("starting"));
        assert!(is_valid_deployment_state("planned"));
        assert!(!is_valid_deployment_state("failed"));
        assert!(!is_valid_deployment_state("stopped"));
        assert!(!is_valid_deployment_state("engine_unavailable"));
        assert!(!is_valid_deployment_state("uninstalled"));
    }

    #[test]
    fn manual_override_takes_priority_over_derived_status() {
        let now = Utc::now().to_rfc3339();
        let (derived_snapshot, _) =
            build_status_snapshot(&sample_record(None), true, false, 0, &now);
        assert_eq!(derived_snapshot.effective, ProjectStatus::Developing);
        assert_eq!(derived_snapshot.derived, ProjectStatus::Developing);
        assert!(derived_snapshot.override_status.is_none());

        let mut override_record = sample_record(Some(ProjectStatus::Maintaining));
        override_record.status_override_at = Some(now.clone());
        let (override_snapshot, _) =
            build_status_snapshot(&override_record, true, false, 0, &now);
        assert_eq!(override_snapshot.effective, ProjectStatus::Maintaining);
        assert_eq!(override_snapshot.derived, ProjectStatus::Developing);
        assert_eq!(
            override_snapshot.override_status,
            Some(ProjectStatus::Maintaining)
        );
        assert_eq!(
            override_snapshot.override_by.as_deref(),
            Some("human:local_user")
        );
        assert_eq!(override_snapshot.override_at.as_deref(), Some(now.as_str()));
        assert_eq!(override_snapshot.derived_at, now);
    }
}
