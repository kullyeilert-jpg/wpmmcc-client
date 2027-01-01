//! T5-10 (REQ-36 / `docs/11-client/02-install-update-uninstall.md` §7):
//! Previewable, idempotent, resumable client uninstall.
//!
//! Strict invariants:
//! 1. `uninstall.preview` is read-only (zero mutations); cancelling leaves zero changes.
//! 2. `uninstall.execute` MUST stop / verify Owner is NOT running BEFORE deleting any file.
//!    If `owner.lock` is held or active operations exist and Owner cannot stop cleanly, abort
//!    with `ErrorCode::ResourceBusy` and zero deletions.
//! 3. Default preserves: user project directories (`~/wpmmcc-projects` + indexed projects),
//!    backups & profile data (`~/.wpmmcc-dev[-profile]`), OS keychain entries, Docker/Podman
//!    containers/images/volumes, and all external tools (Docker/Podman/Git/Agents/Editors).
//! 4. Only wpmmcc-owned staged CLI/MCP shims, client-private WebView cache/temp/logs, and
//!    wpmmcc-managed `"wpmmcc-dev"` MCP server keys (after backup!) are removed by default.
//!    Corrupt or unrecognized MCP config files are NEVER overwritten — preserved & reported.
//! 5. Idempotent progress ledger is written outside the deleted profile (in system temp dir)
//!    so interrupted uninstalls resume cleanly without re-failing or touching shared assets.
//! 6. Output always reports three explicit columns: `deleted`, `preserved`, `failed`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use wpmmcc_protocol::{CommandError, ErrorCode};

use crate::{CommandBus, owner, trace_ctx};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UninstallTargetItem {
    pub step_id: String,
    pub category: String,
    pub label: String,
    pub path_or_id: String,
    pub size_bytes: u64,
    pub ownership_verified: bool,
    pub reversible: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UninstallPreservedItem {
    pub category: String,
    pub label: String,
    pub path_or_id: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UninstallFailedItem {
    pub step_id: String,
    pub category: String,
    pub path_or_id: String,
    pub reason: String,
    pub manual_action: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct UninstallProgressLedger {
    schema_version: u32,
    plan_sha256: String,
    started_at: String,
    updated_at: String,
    completed_steps: BTreeSet<String>,
    deleted: Vec<UninstallTargetItem>,
    failed: Vec<UninstallFailedItem>,
}

fn uninstall_err(
    code: ErrorCode,
    message: impl Into<String>,
    hint: impl Into<String>,
    retryable: bool,
) -> CommandError {
    CommandError {
        code,
        message: message.into(),
        hint: hint.into(),
        retryable,
        trace_id: trace_ctx::current_trace_id(),
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    let d = h.finalize();
    let mut out = String::with_capacity(64);
    for b in d {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn dir_size_bytes_bounded(path: &Path, depth: usize) -> u64 {
    if depth > 8 {
        return 0;
    }
    let Ok(meta) = fs::symlink_metadata(path) else {
        return 0;
    };
    if meta.file_type().is_symlink() {
        return 0;
    }
    if meta.is_file() {
        return meta.len();
    }
    if !meta.is_dir() {
        return 0;
    }
    let Ok(rd) = fs::read_dir(path) else {
        return 0;
    };
    let mut total = 0u64;
    for entry in rd.flatten() {
        total = total.saturating_add(dir_size_bytes_bounded(&entry.path(), depth + 1));
    }
    total
}

fn resolve_home_for_profile(data_dir: &Path) -> PathBuf {
    data_dir
        .parent()
        .map(Path::to_path_buf)
        .or_else(dirs::home_dir)
        .unwrap_or_else(|| PathBuf::from("."))
}

fn candidate_mcp_config_paths(home_dir: &Path) -> Vec<(&'static str, PathBuf)> {
    vec![
        ("claude-code", home_dir.join(".claude.json")),
        ("cursor", home_dir.join(".cursor").join("mcp.json")),
        ("windsurf", home_dir.join(".codeium").join("windsurf").join("mcp_config.json")),
        ("vscode", home_dir.join(".vscode").join("mcp.json")),
        ("gemini-cli", home_dir.join(".gemini").join("settings.json")),
    ]
}

fn inspect_mcp_json_for_wpmmcc(path: &Path) -> Result<Option<String>, String> {
    if !path.is_file() {
        return Ok(None);
    }
    let raw = fs::read_to_string(path).map_err(|e| format!("读取失败: {e}"))?;
    let val: Value = serde_json::from_str(&raw).map_err(|e| format!("JSON 格式损坏，拒绝自动改写: {e}"))?;
    for root_key in ["mcpServers", "servers"] {
        if val
            .get(root_key)
            .and_then(Value::as_object)
            .is_some_and(|m| m.contains_key("wpmmcc-dev"))
        {
            return Ok(Some(root_key.to_string()));
        }
    }
    Ok(None)
}

fn remove_wpmmcc_from_mcp_json(
    path: &Path,
    backup_dir: &Path,
) -> Result<bool, String> {
    if !path.is_file() {
        return Ok(false);
    }
    let raw = fs::read_to_string(path).map_err(|e| format!("读取配置失败: {e}"))?;
    let mut val: Value = serde_json::from_str(&raw)
        .map_err(|e| format!("配置文件 JSON 损坏，已原样保留供手工处理: {e}"))?;
    let mut removed = false;
    for root_key in ["mcpServers", "servers"] {
        if let Some(map) = val.get_mut(root_key).and_then(Value::as_object_mut)
            && map.remove("wpmmcc-dev").is_some()
        {
            removed = true;
        }
    }
    if !removed {
        return Ok(false);
    }
    // Backup original file BEFORE modifying!
    fs::create_dir_all(backup_dir).map_err(|e| format!("创建 MCP 配置备份目录失败: {e}"))?;
    let backup_name = format!(
        "{}-{}.bak",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("mcp.json"),
        Utc::now().timestamp()
    );
    fs::write(backup_dir.join(backup_name), raw.as_bytes())
        .map_err(|e| format!("写入 MCP 备份失败: {e}"))?;

    let updated = serde_json::to_string_pretty(&val)
        .map_err(|e| format!("序列化更新后的 MCP 配置失败: {e}"))?;
    let tmp = path.with_extension("wpmmcc-uninstall.tmp");
    fs::write(&tmp, format!("{updated}\n"))
        .and_then(|_| fs::rename(&tmp, path))
        .map_err(|e| {
            let _ = fs::remove_file(&tmp);
            format!("写入更新后的 MCP 配置失败: {e}")
        })?;
    Ok(true)
}

fn default_resume_state_path(profile_name: &str) -> PathBuf {
    let safe: String = profile_name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .collect();
    let slug = if safe.is_empty() { "default" } else { &safe };
    std::env::temp_dir().join(format!("wpmmcc-uninstall-state-{slug}.json"))
}

fn is_safe_wpmmcc_owned_profile_dir(data_dir: &Path, home_dir: &Path, project_dirs: &[PathBuf]) -> bool {
    let Ok(canon_data) = fs::canonicalize(data_dir) else {
        return false;
    };
    if let Ok(canon_home) = fs::canonicalize(home_dir)
        && (canon_data == canon_home || canon_home.starts_with(&canon_data))
    {
        return false;
    }
    if canon_data.parent().is_none() {
        return false;
    }
    for proj in project_dirs {
        if let Ok(canon_proj) = fs::canonicalize(proj)
            && (canon_data == canon_proj || canon_proj.starts_with(&canon_data))
        {
            return false;
        }
    }
    let name = canon_data
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");
    name.starts_with(".wpmmcc-dev")
}

impl CommandBus {
    /// Release local SQLite handles (`index.sqlite`, `control.sqlite`) before deleting `profile.data_dir`.
    pub fn close_index_handles_for_uninstall(&self) {
        self.index.close_file_handles_for_uninstall();
    }

    fn collect_uninstall_plan(
        &self,
        include_profile_data: bool,
        include_keychain_entries: bool,
        include_agent_mcp_cleanup: bool,
        include_webview_cache: bool,
    ) -> (
        bool,
        usize,
        Vec<UninstallTargetItem>,
        Vec<UninstallPreservedItem>,
        Vec<UninstallFailedItem>,
        String,
    ) {
        let data_dir = &self.profile.data_dir;
        let home_dir = resolve_home_for_profile(data_dir);
        let owner_running = owner::is_owner_lock_held(&self.profile.owner_lock_file);
        let active_ops = self.count_active_operations_for_uninstall();

        let mut to_delete: Vec<UninstallTargetItem> = Vec::new();
        let mut preserved: Vec<UninstallPreservedItem> = Vec::new();
        let mut precheck_warnings: Vec<UninstallFailedItem> = Vec::new();

        // 1. Staged CLI / MCP sidecars inside profile `bin_dir` ONLY
        for bin_name in ["wpmmcc-dev", "wpmmcc-dev.exe", "wpmmcc-dev-mcp", "wpmmcc-dev-mcp.exe"] {
            let p = self.profile.bin_dir.join(bin_name);
            if p.exists() {
                to_delete.push(UninstallTargetItem {
                    step_id: format!("cli:{bin_name}"),
                    category: "staged_cli_mcp".to_string(),
                    label: format!("Staged CLI/MCP ({bin_name})"),
                    path_or_id: p.to_string_lossy().to_string(),
                    size_bytes: dir_size_bytes_bounded(&p, 0),
                    ownership_verified: true,
                    reversible: true,
                    detail: "仅删除本客户端托管目录内的 CLI/MCP 副本，不影响用户另装工具。".to_string(),
                });
            }
        }

        // 2. Client-private WebView cache, temp downloads & rotated logs
        if include_webview_cache {
            for (sub, label) in [
                ("webview-cache", "客户端私有 WebView 缓存"),
                ("tmp", "临时下载与缓存"),
                ("logs", "客户端轮转运行日志"),
            ] {
                let p = data_dir.join(sub);
                if p.exists() {
                    to_delete.push(UninstallTargetItem {
                        step_id: format!("cache:{sub}"),
                        category: "webview_and_cache".to_string(),
                        label: label.to_string(),
                        path_or_id: p.to_string_lossy().to_string(),
                        size_bytes: dir_size_bytes_bounded(&p, 0),
                        ownership_verified: true,
                        reversible: true,
                        detail: "仅清理客户端私有缓存，不卸载系统共享 WebView2 Runtime。".to_string(),
                    });
                }
            }
        } else {
            preserved.push(UninstallPreservedItem {
                category: "webview_and_cache".to_string(),
                label: "客户端缓存与日志".to_string(),
                path_or_id: self.profile.logs_dir.to_string_lossy().to_string(),
                reason: "用户未勾选清理客户端缓存。".to_string(),
            });
        }

        // 3. Agent MCP configs (remove ONLY `"wpmmcc-dev"` entry after backup; never overwrite corrupt files!)
        if include_agent_mcp_cleanup {
            for (agent_id, cfg_path) in candidate_mcp_config_paths(&home_dir) {
                match inspect_mcp_json_for_wpmmcc(&cfg_path) {
                    Ok(Some(root_key)) => {
                        to_delete.push(UninstallTargetItem {
                            step_id: format!("mcp:{agent_id}"),
                            category: "agent_mcp_entry".to_string(),
                            label: format!("移除 {agent_id} 中 wpmmcc-dev MCP 条目"),
                            path_or_id: cfg_path.to_string_lossy().to_string(),
                            size_bytes: dir_size_bytes_bounded(&cfg_path, 0),
                            ownership_verified: true,
                            reversible: true,
                            detail: format!("修改前自动备份原文件，仅移除 {root_key}.wpmmcc-dev，保留其他 MCP 服务。"),
                        });
                    }
                    Ok(None) => {}
                    Err(err_msg) => {
                        preserved.push(UninstallPreservedItem {
                            category: "agent_mcp_entry".to_string(),
                            label: format!("{agent_id} MCP 配置（格式异常已保留）"),
                            path_or_id: cfg_path.to_string_lossy().to_string(),
                            reason: err_msg.clone(),
                        });
                        precheck_warnings.push(UninstallFailedItem {
                            step_id: format!("mcp:{agent_id}"),
                            category: "agent_mcp_entry".to_string(),
                            path_or_id: cfg_path.to_string_lossy().to_string(),
                            reason: err_msg,
                            manual_action: "请手工检查并修复该配置文件后再移除 wpmmcc-dev 条目。".to_string(),
                        });
                    }
                }
            }
        }

        // 4. Profile private data (`~/.wpmmcc-dev[-profile]`, backups, index, vault) — PRESERVED BY DEFAULT!
        if include_profile_data {
            if data_dir.exists() {
                to_delete.push(UninstallTargetItem {
                    step_id: "profile:data_dir".to_string(),
                    category: "profile_data".to_string(),
                    label: format!("客户端 Profile 私有数据 ({})", self.profile.profile_name),
                    path_or_id: data_dir.to_string_lossy().to_string(),
                    size_bytes: dir_size_bytes_bounded(data_dir, 0),
                    ownership_verified: true,
                    reversible: false,
                    detail: "用户已显式勾选清理 Profile 配置、索引、备份和文件保险箱；删除后不可直接恢复。".to_string(),
                });
            }
        } else {
            preserved.push(UninstallPreservedItem {
                category: "profile_data".to_string(),
                label: format!("客户端配置、索引与本地备份 ({})", self.profile.profile_name),
                path_or_id: data_dir.to_string_lossy().to_string(),
                reason: "默认保留（重新安装后可直接沿用配置与本地备份）。".to_string(),
            });
        }

        // 5. OS Keychain entries owned by wpmmcc — PRESERVED BY DEFAULT!
        if include_keychain_entries {
            to_delete.push(UninstallTargetItem {
                step_id: "keychain:wpmmcc_entries".to_string(),
                category: "os_keychain".to_string(),
                label: "系统钥匙串中的 wpmmcc 自有条目".to_string(),
                path_or_id: format!("keyring:{}", self.profile.instance_id),
                size_bytes: 0,
                ownership_verified: true,
                reversible: false,
                detail: "仅逐项删除 wpmmcc 自有命名空间条目，绝不清空整个系统钥匙串。".to_string(),
            });
        } else {
            preserved.push(UninstallPreservedItem {
                category: "os_keychain".to_string(),
                label: "系统钥匙串解密条目（wpmmcc 自有）".to_string(),
                path_or_id: format!("keyring:{}", self.profile.instance_id),
                reason: "随 Profile 默认保留，避免影响保留备份的解密。".to_string(),
            });
        }

        // 6. ALWAYS PRESERVED: User projects, containers/images/volumes, and external tools!
        let default_projects_dir = self.profile.effective_projects_dir();
        preserved.push(UninstallPreservedItem {
            category: "user_projects".to_string(),
            label: "用户项目目录（默认永久保留）".to_string(),
            path_or_id: default_projects_dir.to_string_lossy().to_string(),
            reason: "卸载客户端绝不删除用户项目源码，请按需在文件管理器自行管理。".to_string(),
        });
        preserved.push(UninstallPreservedItem {
            category: "containers_and_volumes".to_string(),
            label: "Docker / Podman 容器、网络、镜像与数据卷".to_string(),
            path_or_id: "container-engine:all".to_string(),
            reason: "默认完整保留所有业务容器与持久化数据卷，不被卸载选项隐式删除。".to_string(),
        });
        preserved.push(UninstallPreservedItem {
            category: "external_tools".to_string(),
            label: "外部开发工具（Docker/Podman、Git、外部 Agent、编辑器）".to_string(),
            path_or_id: "system:external-tools".to_string(),
            reason: "保留独立运行状态，不卸载外部工具也不撤销其登录与订阅。".to_string(),
        });

        let digest_input = json!({
            "profile": self.profile.profile_name,
            "data_dir": data_dir.to_string_lossy(),
            "include_profile_data": include_profile_data,
            "include_keychain_entries": include_keychain_entries,
            "include_agent_mcp_cleanup": include_agent_mcp_cleanup,
            "include_webview_cache": include_webview_cache,
            "steps": to_delete.iter().map(|i| (&i.step_id, &i.path_or_id)).collect::<Vec<_>>(),
        });
        let plan_sha256 = sha256_hex(digest_input.to_string().as_bytes());
        (
            owner_running,
            active_ops,
            to_delete,
            preserved,
            precheck_warnings,
            plan_sha256,
        )
    }

    fn count_active_operations_for_uninstall(&self) -> usize {
        self.index()
            .list_active_operations()
            .map(|ops| ops.len())
            .unwrap_or(0)
    }

    /// `uninstall.preview` — Pure read-only preview of everything to delete vs preserve.
    pub(crate) fn handle_uninstall_preview(
        &self,
        include_profile_data: bool,
        include_keychain_entries: bool,
        include_agent_mcp_cleanup: bool,
        include_webview_cache: bool,
    ) -> Result<Value, CommandError> {
        let (owner_running, active_ops, to_delete, preserved, warnings, plan_sha256) = self
            .collect_uninstall_plan(
                include_profile_data,
                include_keychain_entries,
                include_agent_mcp_cleanup,
                include_webview_cache,
            );
        let total_delete_bytes: u64 = to_delete.iter().map(|i| i.size_bytes).sum();
        let blocked_by_active_owner = owner_running || active_ops > 0;
        let blocked_reason = if active_ops > 0 {
            Some(format!("当前仍有 {active_ops} 个活动操作正在执行，请先等待完成或取消后再卸载。"))
        } else if owner_running {
            Some("检测到后台 Owner 正在运行，卸载执行前将先安全停止 Owner；若无法停止将中止且不删除任何文件。".to_string())
        } else {
            None
        };

        Ok(json!({
            "ok": true,
            "preview_only": true,
            "profile_name": self.profile.profile_name,
            "plan_sha256": plan_sha256,
            "owner_running": owner_running,
            "active_operations_count": active_ops,
            "blocked_by_active_owner": blocked_by_active_owner,
            "blocked_reason": blocked_reason,
            "options": {
                "include_profile_data": include_profile_data,
                "include_keychain_entries": include_keychain_entries,
                "include_agent_mcp_cleanup": include_agent_mcp_cleanup,
                "include_webview_cache": include_webview_cache,
            },
            "total_delete_bytes": total_delete_bytes,
            "items_to_delete": to_delete,
            "items_preserved_by_default": preserved,
            "precheck_warnings": warnings,
        }))
    }

    /// `uninstall.execute` — Stops/checks Owner FIRST, persists idempotent resume progress outside
    /// profile dir, deletes ONLY verified wpmmcc-owned targets, and reports Deleted / Preserved / Failed.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn handle_uninstall_execute(
        &self,
        expected_plan_sha256: &str,
        include_profile_data: bool,
        include_keychain_entries: bool,
        include_agent_mcp_cleanup: bool,
        include_webview_cache: bool,
        confirm_stop_owner: bool,
        resume_state_path: Option<&str>,
    ) -> Result<Value, CommandError> {
        let (owner_running, active_ops, to_delete, preserved, precheck_warnings, current_sha256) =
            self.collect_uninstall_plan(
                include_profile_data,
                include_keychain_entries,
                include_agent_mcp_cleanup,
                include_webview_cache,
            );

        let expected = expected_plan_sha256.trim();
        let ledger_path = resume_state_path
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| default_resume_state_path(&self.profile.profile_name));

        // Load existing resume ledger if present and matching expected plan_sha256!
        let existing_ledger: Option<UninstallProgressLedger> = fs::read_to_string(&ledger_path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .filter(|l: &UninstallProgressLedger| !expected.is_empty() && l.plan_sha256 == expected);

        if expected.is_empty() || (expected != current_sha256 && existing_ledger.is_none()) {
            return Err(uninstall_err(
                ErrorCode::InvalidParams,
                "卸载预览摘要（plan_sha256）缺失或已过期，请重新预览确认后再执行",
                "请先调用 uninstall.preview 获取最新影响清单与摘要。",
                false,
            ));
        }

        // Gate 1: NEVER delete anything if active operations exist or Owner cannot stop cleanly!
        if active_ops > 0 {
            return Err(uninstall_err(
                ErrorCode::ResourceBusy,
                format!("当前仍有 {active_ops} 个活动操作未结束，已中止卸载且未删除任何文件"),
                "请先等待任务完成或手动取消活动任务，然后重试卸载。",
                true,
            ));
        }
        if owner_running {
            if !confirm_stop_owner {
                return Err(uninstall_err(
                    ErrorCode::ResourceBusy,
                    "检测到后台 Owner 正在运行，需先确认安全停止 Owner 后才能执行卸载（未删除任何文件）",
                    "请勾选确认停止 Owner 或先在设置中手动停止 Owner 后重试。",
                    true,
                ));
            }
            // Attempt graceful shutdown if daemon.json is reachable; verify lock actually releases!
            if let Ok(client) = owner::OwnerClient::connect_existing(&self.profile, None).await {
                let _ = client.shutdown_if_idle().await;
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            }
            if owner::is_owner_lock_held(&self.profile.owner_lock_file) {
                return Err(uninstall_err(
                    ErrorCode::ResourceBusy,
                    "无法安全停止后台 Owner（owner.lock 仍被占用），已中止卸载且未删除任何文件",
                    "请先结束正在运行的服务或关闭另一个桌面实例，再重试卸载。",
                    true,
                ));
            }
        }

        let now = Utc::now().to_rfc3339();
        let mut ledger = existing_ledger.unwrap_or_else(|| UninstallProgressLedger {
            schema_version: 1,
            plan_sha256: expected.to_string(),
            started_at: now.clone(),
            updated_at: now.clone(),
            completed_steps: BTreeSet::new(),
            deleted: Vec::new(),
            failed: Vec::new(),
        });
        let mut seen_failed_steps: BTreeSet<String> =
            ledger.failed.iter().map(|f| f.step_id.clone()).collect();
        for w in precheck_warnings {
            if seen_failed_steps.insert(w.step_id.clone()) {
                ledger.failed.push(w);
            }
        }

        let backup_root = std::env::temp_dir().join(format!(
            "wpmmcc-uninstall-mcp-backups-{}",
            self.profile.profile_name
        ));
        let home_dir = resolve_home_for_profile(&self.profile.data_dir);
        let project_dirs = vec![self.profile.effective_projects_dir()];

        // Persist initial progress ledger outside profile BEFORE deleting anything
        let save_ledger = |l: &UninstallProgressLedger| {
            if let Some(parent) = ledger_path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            if let Ok(bytes) = serde_json::to_vec_pretty(l) {
                let _ = fs::write(&ledger_path, bytes);
            }
        };
        save_ledger(&ledger);

        // Execute steps in safe order: CLI/MCP shims -> WebView/cache -> Agent MCP -> Keychain -> Optional Profile
        let mut step_map: BTreeMap<String, UninstallTargetItem> = BTreeMap::new();
        for item in to_delete {
            step_map.insert(item.step_id.clone(), item);
        }

        // Order steps so `profile:data_dir` ALWAYS runs LAST
        let mut ordered_keys: Vec<String> = step_map
            .keys()
            .filter(|k| k.as_str() != "profile:data_dir")
            .cloned()
            .collect();
        if step_map.contains_key("profile:data_dir") {
            ordered_keys.push("profile:data_dir".to_string());
        }

        for step_id in ordered_keys {
            if ledger.completed_steps.contains(&step_id) {
                continue;
            }
            let Some(item) = step_map.get(&step_id).cloned() else {
                continue;
            };
            let step_res: Result<(), (String, String)> = match item.category.as_str() {
                "staged_cli_mcp" => {
                    let p = Path::new(&item.path_or_id);
                    if !p.exists() {
                        Ok(())
                    } else {
                        fs::remove_file(p).map_err(|e| {
                            (
                                format!("删除托管 CLI/MCP 失败: {e}"),
                                format!("请关闭占用进程后手工删除 {}", p.display()),
                            )
                        })
                    }
                }
                "webview_and_cache" => {
                    let p = Path::new(&item.path_or_id);
                    if !p.exists() {
                        Ok(())
                    } else if p.is_dir() {
                        fs::remove_dir_all(p).map_err(|e| {
                            (
                                format!("清理客户端缓存目录失败: {e}"),
                                format!("请检查文件占用后手工删除 {}", p.display()),
                            )
                        })
                    } else {
                        fs::remove_file(p).map_err(|e| {
                            (
                                format!("清理客户端缓存文件失败: {e}"),
                                format!("请手工删除 {}", p.display()),
                            )
                        })
                    }
                }
                "agent_mcp_entry" => {
                    let p = Path::new(&item.path_or_id);
                    remove_wpmmcc_from_mcp_json(p, &backup_root)
                        .map(|_| ())
                        .map_err(|e| {
                            (
                                e,
                                format!("原文件未改动，请手工编辑 {} 移除 wpmmcc-dev 条目。", p.display()),
                            )
                        })
                }
                "os_keychain" => {
                    // Best-effort removal of wpmmcc-owned keyring/vault entries only (NEVER clears whole keychain!)
                    let secrets = self.effective_secrets();
                    match secrets.purge_owned_entries_for_uninstall() {
                        Ok(_) => Ok(()),
                        Err(e) => Err((
                            format!("删除 wpmmcc 凭证条目失败（系统钥匙串可能已锁定）: {e}"),
                            "请解锁系统钥匙串后重试，或仅删除 service=dev.wpmmcc.app 的 wpmmcc 自有条目（切勿清空整个登录钥匙串）。".to_string(),
                        )),
                    }
                }
                "profile_data" => {
                    let p = Path::new(&item.path_or_id);
                    if !p.exists() {
                        Ok(())
                    } else if !is_safe_wpmmcc_owned_profile_dir(p, &home_dir, &project_dirs) {
                        Err((
                            "安全边界拦截：目标 Profile 路径未通过归属校验，已拒绝删除".to_string(),
                            format!("请核对路径 {} 并手工清理。", p.display()),
                        ))
                    } else {
                        self.close_index_handles_for_uninstall();
                        let mut last_err: Option<std::io::Error> = None;
                        for attempt in 0..20 {
                            match fs::remove_dir_all(p) {
                                Ok(()) => {
                                    last_err = None;
                                    break;
                                }
                                Err(_) if !p.exists() => {
                                    last_err = None;
                                    break;
                                }
                                Err(e) => {
                                    last_err = Some(e);
                                    if attempt < 19 {
                                        tokio::time::sleep(std::time::Duration::from_millis(50))
                                            .await;
                                    }
                                }
                            }
                        }
                        match last_err {
                            None => Ok(()),
                            Some(e) => Err((
                                format!("删除 Profile 目录失败: {e}"),
                                format!("请确认无残留进程占用后重试删除 {}", p.display()),
                            )),
                        }
                    }
                }
                _ => Ok(()),
            };

            match step_res {
                Ok(()) => {
                    ledger.completed_steps.insert(step_id.clone());
                    ledger.deleted.push(item);
                }
                Err((reason, manual_action)) => {
                    if seen_failed_steps.insert(step_id.clone()) {
                        ledger.failed.push(UninstallFailedItem {
                            step_id: step_id.clone(),
                            category: item.category,
                            path_or_id: item.path_or_id,
                            reason,
                            manual_action,
                        });
                    }
                }
            }
            ledger.updated_at = Utc::now().to_rfc3339();
            save_ledger(&ledger);
        }

        let has_preserved = !preserved.is_empty();
        let has_failed = !ledger.failed.is_empty();
        Ok(json!({
            "ok": !has_failed,
            "plan_sha256": ledger.plan_sha256,
            "resume_state_path": ledger_path.to_string_lossy(),
            "deleted": ledger.deleted,
            "preserved": preserved,
            "failed": ledger.failed,
            "has_preserved": has_preserved,
            "has_failed": has_failed,
            "all_clean": !has_preserved && !has_failed,
            "summary": format!(
                "已删除 {} 项，已保留 {} 项（含用户项目与容器数据卷），未成功 {} 项。",
                ledger.deleted.len(),
                preserved.len(),
                ledger.failed.len()
            ),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;
    use wpmmcc_protocol::{CommandRequest, CommandSurface};

    use crate::{CallerContext, owner::OwnerLockGuard, profile::ProfileConfig};

    #[tokio::test]
    async fn t5_10_preview_cancel_leaves_zero_changes_and_blocks_when_owner_busy() {
        let home = std::env::temp_dir().join(format!("wpmmcc-t5-10-a-{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&home).unwrap();
        let profile = ProfileConfig::resolve_with_home(&home, Some("t510a"));
        profile.ensure_dirs().unwrap();

        // Stage a CLI shim & cache file
        let cli_bin = profile.bin_dir.join("wpmmcc-dev");
        fs::write(&cli_bin, b"staged-cli").unwrap();
        let cache_dir = profile.data_dir.join("webview-cache");
        fs::create_dir_all(&cache_dir).unwrap();
        fs::write(cache_dir.join("entry.dat"), b"cache-bytes").unwrap();

        let bus = CommandBus::new(profile.clone());

        // MCP must NEVER invoke uninstall commands!
        for cmd in [
            CommandRequest::UninstallPreview {
                include_profile_data: false,
                include_keychain_entries: false,
                include_agent_mcp_cleanup: true,
                include_webview_cache: true,
            },
            CommandRequest::UninstallExecute {
                plan_sha256: "abc".into(),
                include_profile_data: false,
                include_keychain_entries: false,
                include_agent_mcp_cleanup: true,
                include_webview_cache: true,
                confirm_stop_owner: true,
                resume_state_path: None,
            },
        ] {
            assert!(!cmd.descriptor().supported_surfaces.contains(&CommandSurface::Mcp));
            let res = bus
                .dispatch(
                    &CallerContext::AgentMcp {
                        session_project_id: None,
                        session_id: "s".into(),
                    },
                    None,
                    cmd,
                )
                .await;
            assert!(!res.ok);
        }

        // Preview leaves ZERO changes
        let prev = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::UninstallPreview {
                    include_profile_data: false,
                    include_keychain_entries: false,
                    include_agent_mcp_cleanup: true,
                    include_webview_cache: true,
                },
            )
            .await;
        assert!(prev.ok, "preview failed: {:?}", prev.error);
        let pdata = prev.data.unwrap();
        let sha = pdata["plan_sha256"].as_str().unwrap().to_string();
        assert!(cli_bin.exists());
        assert!(cache_dir.exists());

        // Hold `owner.lock` -> UninstallExecute MUST fail with ResourceBusy and delete ZERO files!
        let _lock = OwnerLockGuard::try_acquire(&profile.owner_lock_file).unwrap();
        let blocked = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::UninstallExecute {
                    plan_sha256: sha,
                    include_profile_data: false,
                    include_keychain_entries: false,
                    include_agent_mcp_cleanup: true,
                    include_webview_cache: true,
                    confirm_stop_owner: true,
                    resume_state_path: None,
                },
            )
            .await;
        assert!(!blocked.ok, "uninstall must fail when owner.lock is held");
        assert_eq!(
            blocked.error.as_ref().map(|e| e.code),
            Some(ErrorCode::ResourceBusy)
        );
        assert!(cli_bin.exists(), "staged CLI must NOT be deleted when owner busy");
        assert!(cache_dir.exists(), "cache must NOT be deleted when owner busy");

        drop(_lock);
        let _ = fs::remove_dir_all(&home);
    }

    #[tokio::test]
    async fn t5_10_execute_preserves_projects_backups_other_mcp_corrupt_json_and_resumes() {
        let home = std::env::temp_dir().join(format!("wpmmcc-t5-10-b-{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&home).unwrap();
        let profile = ProfileConfig::resolve_with_home(&home, Some("t510b"));
        profile.ensure_dirs().unwrap();

        // 1. User project dir + backup file MUST be preserved by default!
        let user_proj = profile.effective_projects_dir().join("my-app");
        fs::create_dir_all(&user_proj).unwrap();
        fs::write(user_proj.join("main.rs"), b"fn main() {}").unwrap();
        fs::write(profile.backups_dir.join("snap.tar.gz"), b"backup").unwrap();

        // 2. Staged CLI/MCP + client cache SHOULD be deleted
        let cli_bin = profile.bin_dir.join("wpmmcc-dev");
        let mcp_bin = profile.bin_dir.join("wpmmcc-dev-mcp");
        fs::write(&cli_bin, b"cli").unwrap();
        fs::write(&mcp_bin, b"mcp").unwrap();
        let cache_dir = profile.data_dir.join("webview-cache");
        fs::create_dir_all(&cache_dir).unwrap();
        fs::write(cache_dir.join("c.bin"), b"1234").unwrap();

        // 3. Valid MCP config with BOTH `wpmmcc-dev` and `other-tool`: removes ONLY `wpmmcc-dev`!
        let claude_cfg = home.join(".claude.json");
        fs::write(
            &claude_cfg,
            json!({
                "mcpServers": {
                    "wpmmcc-dev": { "command": "wpmmcc-dev-mcp" },
                    "other-tool": { "command": "other-mcp" }
                }
            })
            .to_string(),
        )
        .unwrap();

        // 4. Corrupt Cursor MCP config: MUST be left untouched AND reported in `failed`!
        let cursor_cfg = home.join(".cursor").join("mcp.json");
        fs::create_dir_all(cursor_cfg.parent().unwrap()).unwrap();
        let corrupt_raw = "{ not valid json !!!";
        fs::write(&cursor_cfg, corrupt_raw).unwrap();

        let bus = CommandBus::new(profile.clone());
        let prev = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::UninstallPreview {
                    include_profile_data: false,
                    include_keychain_entries: false,
                    include_agent_mcp_cleanup: true,
                    include_webview_cache: true,
                },
            )
            .await;
        assert!(prev.ok);
        let sha = prev.data.unwrap()["plan_sha256"].as_str().unwrap().to_string();

        let resume_file = home.join("uninstall-resume.json");
        let exec = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::UninstallExecute {
                    plan_sha256: sha.clone(),
                    include_profile_data: false,
                    include_keychain_entries: false,
                    include_agent_mcp_cleanup: true,
                    include_webview_cache: true,
                    confirm_stop_owner: true,
                    resume_state_path: Some(resume_file.to_string_lossy().to_string()),
                },
            )
            .await;
        assert!(exec.ok, "execute envelope should succeed with structured 3-column report");
        let r = exec.data.unwrap();
        assert_eq!(r["has_preserved"], true);
        assert_eq!(r["has_failed"], true);
        assert_eq!(r["all_clean"], false, "must NOT claim all_clean when preserved/failed exist");

        // Deleted items removed
        assert!(!cli_bin.exists());
        assert!(!mcp_bin.exists());
        assert!(!cache_dir.exists());

        // User project & backups preserved intact
        assert!(user_proj.join("main.rs").is_file());
        assert!(profile.backups_dir.join("snap.tar.gz").is_file());

        // Claude config had ONLY wpmmcc-dev removed; other-tool preserved!
        let claude_after: Value = serde_json::from_str(&fs::read_to_string(&claude_cfg).unwrap()).unwrap();
        assert!(claude_after["mcpServers"].get("wpmmcc-dev").is_none());
        assert!(claude_after["mcpServers"].get("other-tool").is_some());

        // Corrupt Cursor config left untouched AND reported in failed
        assert_eq!(fs::read_to_string(&cursor_cfg).unwrap(), corrupt_raw);
        assert!(r["failed"].to_string().contains("mcp.json"));

        // Re-running with same resume_state_path is idempotent!
        let resumed = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::UninstallExecute {
                    plan_sha256: sha,
                    include_profile_data: false,
                    include_keychain_entries: false,
                    include_agent_mcp_cleanup: true,
                    include_webview_cache: true,
                    confirm_stop_owner: true,
                    resume_state_path: Some(resume_file.to_string_lossy().to_string()),
                },
            )
            .await;
        assert!(resumed.ok);

        let _ = fs::remove_dir_all(&home);
    }
}
