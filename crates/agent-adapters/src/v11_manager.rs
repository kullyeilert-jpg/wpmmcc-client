//! Dev5 Milestone 3 (M5-01..M5-06): Single-Agent Management v1.1.
//!
//! Strictly single-Agent scoped (no cross-Agent bulk push) with:
//! - Full v1.1 capability matrix from `registry/agent-adapters.json`
//! - Native MCP config read/write/delete (JSON, JSONC, TOML) with secret masking & preservation on edit,
//!   diff preview, automatic backup before atomic write, and corrupt-syntax refusal
//! - Single-Agent plugin & skill management with recoverable quarantine on remove
//! - Metadata-only file-level session listing, sort, filename search & recoverable quarantine cleanup
//!   (ZERO session content parsing, ZERO chat continuation; canonicalized whitelist + symlink escape guard)

use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map as JsonMap, Value as JsonValue, json};
use toml_edit::{Array as TomlArray, DocumentMut, InlineTable, Item as TomlItem, Table as TomlTable, Value as TomlValue};
use wpmmcc_protocol::{
    AgentCapabilityMatrixDto, AgentInventoryItemDto, AgentMcpServerEntryDto, AgentPluginEntryDto,
    AgentSessionFileEntryDto, AgentSkillEntryDto,
};

use crate::{
    EMBEDDED_ADAPTERS_JSON, backup_if_exists, canonical_agent_id,
    expand_path_vars as expand_home, resolve_cli_binary_path, scan_agents_scoped,
    strip_json_comments as strip_jsonc_comments,
};

pub const MASKED_SECRET_SENTINEL: &str = "******";

#[derive(Debug, Clone, Deserialize)]
struct V11RegistryFile {
    #[allow(dead_code)]
    #[serde(default)]
    schema_version: String,
    adapters: Vec<V11AdapterEntry>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum V11DesktopPaths {
    List(Vec<String>),
    ByOs(BTreeMap<String, Vec<String>>),
}

impl Default for V11DesktopPaths {
    fn default() -> Self {
        Self::List(Vec::new())
    }
}

impl V11DesktopPaths {
    fn for_current_os(&self) -> &[String] {
        match self {
            Self::List(list) => list.as_slice(),
            Self::ByOs(map) => map
                .get(std::env::consts::OS)
                .map(Vec::as_slice)
                .unwrap_or(&[]),
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
struct V11PluginsSpec {
    #[serde(default)]
    supported: bool,
    #[serde(default)]
    dirs: Vec<String>,
    #[serde(default)]
    note: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct V11SessionsSpec {
    #[serde(default)]
    layout: String,
    #[serde(default)]
    roots: Vec<String>,
    #[serde(default)]
    extensions: Vec<String>,
    #[serde(default)]
    cleanup_supported: bool,
    #[serde(default)]
    unsupported_reason: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct V11McpSpec {
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    global_path: Option<String>,
    #[serde(default)]
    global_paths_by_os: BTreeMap<String, String>,
    #[serde(default)]
    project_path: Option<String>,
    format: String,
    root_key: String,
    #[serde(default)]
    server_key: Option<String>,
    #[serde(default)]
    install_mode: String,
}

#[derive(Debug, Clone, Deserialize)]
struct V11AdapterEntry {
    id: String,
    name: String,
    region: String,
    #[serde(default)]
    kind: String,
    #[serde(default)]
    cli_names: Vec<String>,
    #[serde(default)]
    config_dirs: Vec<String>,
    #[serde(default)]
    desktop_paths: V11DesktopPaths,
    #[serde(default)]
    capabilities: AgentCapabilityMatrixDto,
    #[serde(default)]
    plugins: V11PluginsSpec,
    #[serde(default)]
    sessions: V11SessionsSpec,
    #[serde(default)]
    skills_dir: Option<String>,
    mcp: V11McpSpec,
}

fn load_v11_registry(override_path: Option<&Path>) -> V11RegistryFile {
    if let Some(p) = override_path
        && p.is_file()
        && let Ok(raw) = fs::read_to_string(p)
        && let Ok(parsed) = serde_json::from_str::<V11RegistryFile>(&raw)
    {
        return parsed;
    }
    serde_json::from_str::<V11RegistryFile>(EMBEDDED_ADAPTERS_JSON)
        .expect("embedded agent-adapters.json must be valid v1.1")
}

fn find_adapter(agent_id: &str, override_path: Option<&Path>) -> Result<V11AdapterEntry, String> {
    let canonical = canonical_agent_id(agent_id.trim());
    load_v11_registry(override_path)
        .adapters
        .into_iter()
        .find(|a| a.id == canonical || a.id == agent_id.trim())
        .ok_or_else(|| format!("未知的 Agent 适配器 `{agent_id}`"))
}

fn resolve_v11_global_mcp_path(entry: &V11AdapterEntry, home_dir: &Path) -> Option<PathBuf> {
    let raw = entry
        .mcp
        .global_paths_by_os
        .get(std::env::consts::OS)
        .or(entry.mcp.global_path.as_ref())?;
    Some(expand_home(raw, home_dir))
}

fn resolve_v11_mcp_path(
    entry: &V11AdapterEntry,
    home_dir: &Path,
    scope: Option<&str>,
    project_dir: Option<&Path>,
) -> Result<(PathBuf, String), String> {
    let requested = scope.unwrap_or("").trim().to_ascii_lowercase();
    let effective_scope = if requested == "project" {
        "project"
    } else if requested == "global" {
        "global"
    } else if entry.mcp.scope.as_deref() == Some("project") {
        "project"
    } else {
        "global"
    };
    if effective_scope == "project" {
        if entry.mcp.scope.as_deref() == Some("global_only") {
            return Err(format!("`{}` 仅支持全局 MCP 配置文件 (global_only)", entry.id));
        }
        let pdir = project_dir.ok_or_else(|| "查看或编辑项目级 MCP 配置需要先选择项目目录".to_string())?;
        let rel = entry.mcp.project_path.as_deref().unwrap_or(".mcp.json");
        let target = pdir.join(rel);
        Ok((target, "project".into()))
    } else {
        if entry.mcp.scope.as_deref() == Some("project") {
            return Err(format!("`{}` 仅支持项目级 MCP 配置文件 (project)", entry.id));
        }
        let path = resolve_v11_global_mcp_path(entry, home_dir)
            .ok_or_else(|| format!("`{}` 未声明全局 MCP 配置文件路径", entry.id))?;
        Ok((path, "global".into()))
    }
}

fn resolve_skills_root(entry: &V11AdapterEntry, home_dir: &Path) -> Option<PathBuf> {
    let raw = entry.skills_dir.as_deref()?.trim();
    if raw.is_empty() {
        return None;
    }
    let expanded = expand_home(raw, home_dir);
    // `skills_dir` in 1.0 points to `<root>/wpmmcc-dev` (or `~/.cursor/rules`).
    // If its last segment is `wpmmcc-dev`, the Agent's native skills root is its parent dir.
    if expanded.file_name().and_then(|n| n.to_str()) == Some("wpmmcc-dev") {
        expanded.parent().map(Path::to_path_buf)
    } else {
        Some(expanded)
    }
}

fn is_secret_key(key: &str) -> bool {
    let upper = key.trim().to_ascii_uppercase();
    [
        "TOKEN",
        "SECRET",
        "PASSWORD",
        "PASSWD",
        "API_KEY",
        "APIKEY",
        "ACCESS_KEY",
        "PRIVATE_KEY",
        "AUTHORIZATION",
        "BEARER",
        "CREDENTIAL",
        "COOKIE",
        "KEY",
    ]
    .iter()
    .any(|kw| upper.contains(kw))
}

fn mask_map_secrets(raw: &BTreeMap<String, String>, prefix: &str, redacted: &mut Vec<String>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (k, v) in raw {
        if !v.is_empty() && is_secret_key(k) {
            redacted.push(format!("{prefix}{k}"));
            out.insert(k.clone(), MASKED_SECRET_SENTINEL.to_string());
        } else {
            out.insert(k.clone(), v.clone());
        }
    }
    out
}

fn merge_preserved_secrets(
    incoming: &BTreeMap<String, String>,
    existing: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (k, v) in incoming {
        if v == MASKED_SECRET_SENTINEL
            && let Some(prev) = existing.get(k)
        {
            out.insert(k.clone(), prev.clone());
        } else {
            out.insert(k.clone(), v.clone());
        }
    }
    out
}

fn build_line_diff(before: &str, after: &str) -> String {
    let old_lines: Vec<&str> = before.lines().collect();
    let new_lines: Vec<&str> = after.lines().collect();
    let mut out = Vec::new();
    let max_len = old_lines.len().max(new_lines.len());
    for idx in 0..max_len {
        let a = old_lines.get(idx).copied();
        let b = new_lines.get(idx).copied();
        if a == b {
            continue;
        }
        if let Some(l) = a {
            out.push(format!("- {l}"));
        }
        if let Some(l) = b {
            out.push(format!("+ {l}"));
        }
    }
    if out.is_empty() {
        "(no changes)".to_string()
    } else {
        out.join("\n")
    }
}

fn safe_single_segment(raw: &str, label: &str) -> Result<String, String> {
    let clean = raw.trim();
    if clean.is_empty()
        || clean == "."
        || clean == ".."
        || clean.contains('/')
        || clean.contains('\\')
        || clean.contains('\0')
        || clean.contains("..")
    {
        return Err(format!("非法 {label}: `{raw}`"));
    }
    Ok(clean.to_string())
}

fn system_time_rfc3339(t: std::time::SystemTime) -> String {
    DateTime::<Utc>::from(t).to_rfc3339()
}

fn copy_or_move_to_quarantine(src: &Path, dst: &Path) -> Result<u64, String> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("创建隔离目录失败: {e}"))?;
    }
    let meta = fs::symlink_metadata(src).map_err(|e| format!("读取源路径失败: {e}"))?;
    let bytes = if meta.is_file() { meta.len() } else { dir_size_bytes(src) };
    if fs::rename(src, dst).is_ok() {
        return Ok(bytes);
    }
    if meta.is_dir() {
        copy_dir_recursive(src, dst)?;
        fs::remove_dir_all(src).map_err(|e| format!("清理已隔离目录失败: {e}"))?;
    } else {
        fs::copy(src, dst).map_err(|e| format!("复制文件到隔离区失败: {e}"))?;
        fs::remove_file(src).map_err(|e| format!("移除已隔离原文件失败: {e}"))?;
    }
    Ok(bytes)
}

fn dir_size_bytes(dir: &Path) -> u64 {
    let mut total = 0u64;
    if let Ok(rd) = fs::read_dir(dir) {
        for entry in rd.flatten() {
            let p = entry.path();
            if let Ok(m) = fs::symlink_metadata(&p) {
                if m.is_file() {
                    total = total.saturating_add(m.len());
                } else if m.is_dir() {
                    total = total.saturating_add(dir_size_bytes(&p));
                }
            }
        }
    }
    total
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<(), String> {
    fs::create_dir_all(dst).map_err(|e| format!("创建目录失败: {e}"))?;
    for entry in fs::read_dir(src).map_err(|e| format!("读取目录失败: {e}"))? {
        let entry = entry.map_err(|e| format!("读取目录项失败: {e}"))?;
        let sp = entry.path();
        let dp = dst.join(entry.file_name());
        let meta = fs::symlink_metadata(&sp).map_err(|e| format!("读取元数据失败: {e}"))?;
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            copy_dir_recursive(&sp, &dp)?;
        } else if meta.is_file() {
            fs::copy(&sp, &dp).map_err(|e| format!("复制文件失败: {e}"))?;
        }
    }
    Ok(())
}

/// T5-7 (REQ-25): Normalize raw scan/probe states into the 4 canonical agent detection states:
/// `not_installed`, `installed_unconfigured`, `ready`, `detect_failed`.
pub fn normalize_agent_detection_state(raw: &str, detected: bool) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "detect_failed" | "probe_failed" | "error" => "detect_failed",
        "ready" | "connected_healthy" | "guided_manual_ready" => "ready",
        "installed_unconfigured"
        | "installed_not_connected"
        | "connected_needs_update"
        | "detected_not_configured" => "installed_unconfigured",
        "not_installed" | "not_detected" | "missing" => {
            if detected {
                "installed_unconfigured"
            } else {
                "not_installed"
            }
        }
        _ => {
            if detected {
                "installed_unconfigured"
            } else {
                "not_installed"
            }
        }
    }
}

/// 1. List full v1.1 inventory for all registered Agents.
pub fn list_agent_inventory(
    home_dir: &Path,
    project_dir: Option<&Path>,
    mcp_bin_path: &Path,
    override_path: Option<&Path>,
) -> Vec<AgentInventoryItemDto> {
    let reg = load_v11_registry(override_path);
    let scanned = scan_agents_scoped(home_dir, project_dir, mcp_bin_path, override_path);
    let status_by_id: BTreeMap<String, _> = scanned
        .into_iter()
        .map(|s| (s.id.clone(), s))
        .collect();

    reg.adapters
        .into_iter()
        .map(|entry| {
            let scan = status_by_id.get(&entry.id);
            let binary_path = entry
                .cli_names
                .iter()
                .find_map(|bin| resolve_cli_binary_path(bin, home_dir))
                .map(|p| p.to_string_lossy().to_string());
            let desktop_app_path = entry
                .desktop_paths
                .for_current_os()
                .iter()
                .map(|p| expand_home(p, home_dir))
                .find(|p| p.exists())
                .map(|p| p.to_string_lossy().to_string());
            let config_dirs: Vec<String> = entry
                .config_dirs
                .iter()
                .map(|d| expand_home(d, home_dir).to_string_lossy().to_string())
                .collect();
            let mcp_config_path = resolve_v11_global_mcp_path(&entry, home_dir)
                .map(|p| p.to_string_lossy().to_string())
                .or_else(|| {
                    project_dir
                        .and_then(|pd| entry.mcp.project_path.as_deref().map(|rel| pd.join(rel)))
                        .map(|p| p.to_string_lossy().to_string())
                });
            let raw_status = scan
                .map(|s| s.status.clone())
                .unwrap_or_else(|| "not_installed".to_string());
            // T2-13 & T5-7 (REQ-25/REQ-42): `not_detected` / `not_installed` / `detect_failed`
            // MUST NEVER coerce into `detected: true`, and status is unified to the 4 canonical states:
            // `not_installed` | `installed_unconfigured` | `ready` | `detect_failed`.
            let is_detect_failed = matches!(
                raw_status.trim().to_ascii_lowercase().as_str(),
                "detect_failed" | "probe_failed" | "error"
            );
            let detected = !is_detect_failed
                && (binary_path.is_some()
                    || desktop_app_path.is_some()
                    || !matches!(
                        raw_status.as_str(),
                        "not_installed" | "not_detected" | "detect_failed"
                    ));
            let status = normalize_agent_detection_state(&raw_status, detected).to_string();
            let plugin_dirs = entry
                .plugins
                .dirs
                .iter()
                .map(|d| expand_home(d, home_dir).to_string_lossy().to_string())
                .collect();
            let skills_root = resolve_skills_root(&entry, home_dir)
                .map(|p| p.to_string_lossy().to_string());
            let session_roots = entry
                .sessions
                .roots
                .iter()
                .map(|d| expand_home(d, home_dir).to_string_lossy().to_string())
                .collect();
            AgentInventoryItemDto {
                id: entry.id.clone(),
                name: entry.name.clone(),
                region: entry.region.clone(),
                kind: if entry.kind.is_empty() {
                    "cli".into()
                } else {
                    entry.kind.clone()
                },
                detected,
                status,
                binary_path,
                desktop_app_path,
                config_dirs,
                mcp_config_path,
                mcp_format: entry.mcp.format.clone(),
                mcp_root_key: entry.mcp.root_key.clone(),
                mcp_scope: entry
                    .mcp
                    .scope
                    .clone()
                    .unwrap_or_else(|| "global_and_project".into()),
                capabilities: entry.capabilities.clone(),
                plugin_dirs,
                plugins_note: entry.plugins.note.clone(),
                skills_root,
                session_layout: if entry.sessions.layout.is_empty() {
                    "unsupported".into()
                } else {
                    entry.sessions.layout.clone()
                },
                session_roots,
                session_unsupported_reason: entry.sessions.unsupported_reason.clone(),
            }
        })
        .collect()
}

/// Read raw unmasked MCP map for a single Agent (used internally to preserve secrets on edit).
fn parse_mcp_servers_unmasked(
    entry: &V11AdapterEntry,
    raw: &str,
) -> Result<BTreeMap<String, AgentMcpServerEntryDto>, String> {
    let mut out = BTreeMap::new();
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(out);
    }
    let wpmmcc_key = entry
        .mcp
        .server_key
        .as_deref()
        .unwrap_or("wpmmcc-dev");

    if entry.mcp.format == "toml" {
        let doc = raw
            .parse::<DocumentMut>()
            .map_err(|e| format!("TOML 配置文件语法错误，已拒绝覆盖: {e}"))?;
        let Some(root_item) = doc.get(&entry.mcp.root_key) else {
            return Ok(out);
        };
        let Some(table) = root_item.as_table() else {
            return Err(format!("TOML 根键 `{}` 不是表结构", entry.mcp.root_key));
        };
        for (key, item) in table.iter() {
            let Some(srv) = item.as_table_like() else {
                continue;
            };
            let command = srv
                .get("command")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let url = srv.get("url").and_then(|v| v.as_str()).map(str::to_string);
            let args: Vec<String> = srv
                .get("args")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            let mut env = BTreeMap::new();
            if let Some(env_tbl) = srv.get("env").and_then(|v| v.as_table_like()) {
                for (ek, ev) in env_tbl.iter() {
                    if let Some(s) = ev.as_str() {
                        env.insert(ek.to_string(), s.to_string());
                    }
                }
            }
            let mut headers = BTreeMap::new();
            if let Some(hdr_tbl) = srv
                .get("http_headers")
                .or_else(|| srv.get("headers"))
                .and_then(|v| v.as_table_like())
            {
                for (hk, hv) in hdr_tbl.iter() {
                    if let Some(s) = hv.as_str() {
                        headers.insert(hk.to_string(), s.to_string());
                    }
                }
            }
            let enabled = srv
                .get("enabled")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            let transport = if url.is_some() {
                "http".to_string()
            } else {
                "stdio".to_string()
            };
            out.insert(
                key.to_string(),
                AgentMcpServerEntryDto {
                    server_key: key.to_string(),
                    transport,
                    command,
                    args,
                    url,
                    env,
                    headers,
                    enabled,
                    redacted_keys: vec![],
                    is_wpmmcc_managed: key == wpmmcc_key || key == "wpmmcc-dev",
                },
            );
        }
        return Ok(out);
    }

    let cleaned = if entry.mcp.format == "jsonc" {
        strip_jsonc_comments(raw)
    } else {
        raw.to_string()
    };
    let parsed: JsonValue = serde_json::from_str(&cleaned)
        .map_err(|e| format!("JSON/JSONC 配置文件语法错误，已拒绝覆盖: {e}"))?;
    let Some(root_obj) = parsed.as_object() else {
        return Err("MCP 配置文件根节点必须为 JSON 对象".into());
    };
    let Some(servers_val) = root_obj.get(&entry.mcp.root_key) else {
        return Ok(out);
    };
    let Some(servers_obj) = servers_val.as_object() else {
        return Err(format!("MCP 根键 `{}` 必须为 JSON 对象", entry.mcp.root_key));
    };

    for (key, val) in servers_obj {
        let Some(obj) = val.as_object() else {
            continue;
        };
        let (command, args) = if entry.id == "opencode"
            && let Some(cmd_arr) = obj.get("command").and_then(|v| v.as_array())
        {
            let parts: Vec<String> = cmd_arr
                .iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect();
            let c = parts.first().cloned();
            let a = if parts.len() > 1 {
                parts[1..].to_vec()
            } else {
                vec![]
            };
            (c, a)
        } else {
            let c = obj
                .get("command")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let a = obj
                .get("args")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            (c, a)
        };
        let url = obj
            .get("url")
            .or_else(|| obj.get("serverUrl"))
            .or_else(|| obj.get("baseUrl"))
            .and_then(|v| v.as_str())
            .map(str::to_string);
        let mut env = BTreeMap::new();
        if let Some(env_obj) = obj
            .get("env")
            .or_else(|| obj.get("environment"))
            .and_then(|v| v.as_object())
        {
            for (ek, ev) in env_obj {
                if let Some(s) = ev.as_str() {
                    env.insert(ek.clone(), s.to_string());
                }
            }
        }
        let mut headers = BTreeMap::new();
        if let Some(hdr_obj) = obj.get("headers").and_then(|v| v.as_object()) {
            for (hk, hv) in hdr_obj {
                if let Some(s) = hv.as_str() {
                    headers.insert(hk.clone(), s.to_string());
                }
            }
        }
        let enabled = obj
            .get("enabled")
            .and_then(|v| v.as_bool())
            .unwrap_or_else(|| !obj.get("disabled").and_then(|v| v.as_bool()).unwrap_or(false));
        let transport = obj
            .get("type")
            .or_else(|| obj.get("transport"))
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .unwrap_or_else(|| {
                if url.is_some() {
                    "http".into()
                } else {
                    "stdio".into()
                }
            });
        out.insert(
            key.clone(),
            AgentMcpServerEntryDto {
                server_key: key.clone(),
                transport,
                command,
                args,
                url,
                env,
                headers,
                enabled,
                redacted_keys: vec![],
                is_wpmmcc_managed: key == wpmmcc_key || key == "wpmmcc-dev",
            },
        );
    }
    Ok(out)
}

/// Minimal dependency-free FIPS 180-4 SHA-256 hex digest for optimistic file concurrency (`T2-7`).
pub fn sha256_hex_bytes(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (slot, delta) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *slot = slot.wrapping_add(delta);
        }
    }
    let mut out = String::with_capacity(64);
    for word in h {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{word:08x}");
    }
    out
}

pub fn sha256_hex_str(raw: &str) -> String {
    sha256_hex_bytes(raw.as_bytes())
}

#[derive(Debug, Clone, Serialize)]
pub struct AgentMcpListResult {
    pub agent_id: String,
    pub scope: String,
    pub config_path: String,
    pub exists: bool,
    pub format: String,
    pub root_key: String,
    pub writable: bool,
    pub syntax_error: Option<String>,
    pub file_sha256: String,
    pub servers: Vec<AgentMcpServerEntryDto>,
}

/// 2. List all existing MCP servers in a single Agent's native config file (with secrets redacted).
pub fn list_agent_mcp_servers(
    home_dir: &Path,
    agent_id: &str,
    scope: Option<&str>,
    project_dir: Option<&Path>,
    override_path: Option<&Path>,
) -> Result<AgentMcpListResult, String> {
    let entry = find_adapter(agent_id, override_path)?;
    let (config_path, resolved_scope) =
        resolve_v11_mcp_path(&entry, home_dir, scope, project_dir)?;
    let exists = config_path.is_file();
    let writable = entry.capabilities.mcp_write
        && !(resolved_scope == "global" && entry.mcp.install_mode == "guided_manual_global");
    if !exists {
        return Ok(AgentMcpListResult {
            agent_id: entry.id,
            scope: resolved_scope,
            config_path: config_path.to_string_lossy().to_string(),
            exists: false,
            format: entry.mcp.format,
            root_key: entry.mcp.root_key,
            writable,
            syntax_error: None,
            file_sha256: sha256_hex_str(""),
            servers: vec![],
        });
    }
    let raw = fs::read_to_string(&config_path)
        .map_err(|e| format!("读取 Agent MCP 配置文件失败: {e}"))?;
    let file_sha256 = sha256_hex_str(&raw);
    match parse_mcp_servers_unmasked(&entry, &raw) {
        Ok(map) => {
            let servers = map
                .into_values()
                .map(|mut s| {
                    let mut redacted = Vec::new();
                    s.env = mask_map_secrets(&s.env, "env.", &mut redacted);
                    s.headers = mask_map_secrets(&s.headers, "headers.", &mut redacted);
                    s.redacted_keys = redacted;
                    s
                })
                .collect();
            Ok(AgentMcpListResult {
                agent_id: entry.id,
                scope: resolved_scope,
                config_path: config_path.to_string_lossy().to_string(),
                exists: true,
                format: entry.mcp.format,
                root_key: entry.mcp.root_key,
                writable,
                syntax_error: None,
                file_sha256,
                servers,
            })
        }
        Err(syntax_err) => Ok(AgentMcpListResult {
            agent_id: entry.id,
            scope: resolved_scope,
            config_path: config_path.to_string_lossy().to_string(),
            exists: true,
            format: entry.mcp.format,
            root_key: entry.mcp.root_key,
            writable: false,
            syntax_error: Some(syntax_err),
            file_sha256,
            servers: vec![],
        }),
    }
}

#[derive(Debug, Clone)]
pub struct AgentMcpUpsertInput {
    pub agent_id: String,
    pub scope: Option<String>,
    pub project_dir: Option<PathBuf>,
    pub server_key: String,
    pub transport: Option<String>,
    pub command: Option<String>,
    pub args: Vec<String>,
    pub url: Option<String>,
    pub env: BTreeMap<String, String>,
    pub headers: BTreeMap<String, String>,
    pub enabled: Option<bool>,
    pub preview_only: bool,
    pub patch_mode: bool,
    pub set_args: Option<Vec<String>>,
    pub set_env: Option<BTreeMap<String, String>>,
    pub set_headers: Option<BTreeMap<String, String>>,
    pub clear_fields: Vec<String>,
    pub expected_sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AgentMcpMutationResult {
    pub agent_id: String,
    pub scope: String,
    pub config_path: String,
    pub server_key: String,
    pub preview_only: bool,
    pub applied: bool,
    pub backup_created: bool,
    pub file_sha256: String,
    pub diff_preview: String,
}

fn render_updated_mcp_content(
    entry: &V11AdapterEntry,
    existing_raw: &str,
    server_key: &str,
    upsert: Option<&AgentMcpServerEntryDto>,
    clear_fields: &[String],
) -> Result<String, String> {
    let has_clear = |field: &str| clear_fields.iter().any(|f| f.eq_ignore_ascii_case(field));
    if entry.mcp.format == "toml" {
        let mut doc = if existing_raw.trim().is_empty() {
            DocumentMut::new()
        } else {
            existing_raw
                .parse::<DocumentMut>()
                .map_err(|e| format!("TOML 配置文件语法错误，已拒绝覆盖: {e}"))?
        };
        if !doc.contains_key(&entry.mcp.root_key) {
            if upsert.is_none() {
                return Ok(existing_raw.to_string());
            }
            doc[&entry.mcp.root_key] = TomlItem::Table(TomlTable::new());
        }
        let root_tbl = doc[&entry.mcp.root_key]
            .as_table_mut()
            .ok_or_else(|| format!("TOML 根键 `{}` 不是表结构", entry.mcp.root_key))?;
        match upsert {
            None => {
                root_tbl.remove(server_key);
            }
            Some(srv) => {
                // Mutate existing table IN PLACE to preserve unknown keys and comments (`T2-7`).
                if !root_tbl.contains_key(server_key) || !root_tbl[server_key].is_table() {
                    root_tbl.insert(server_key, TomlItem::Table(TomlTable::new()));
                }
                let tbl = root_tbl[server_key]
                    .as_table_mut()
                    .ok_or_else(|| format!("TOML 表 `{server_key}` 不可写"))?;
                if let Some(ref url) = srv.url
                    && !url.trim().is_empty()
                {
                    tbl["url"] = toml_edit::value(url.trim());
                    tbl.remove("command");
                    tbl.remove("args");
                } else if let Some(ref cmd) = srv.command
                    && !cmd.trim().is_empty()
                {
                    tbl["command"] = toml_edit::value(cmd.trim());
                    tbl.remove("url");
                    let mut arr = TomlArray::new();
                    for a in &srv.args {
                        arr.push(a.as_str());
                    }
                    tbl["args"] = TomlItem::Value(TomlValue::Array(arr));
                }
                if srv.env.is_empty() {
                    if has_clear("env") || tbl.contains_key("env") {
                        tbl.remove("env");
                    }
                } else {
                    let mut env_tbl = InlineTable::new();
                    for (k, v) in &srv.env {
                        env_tbl.insert(k, TomlValue::from(v.as_str()));
                    }
                    tbl["env"] = TomlItem::Value(TomlValue::InlineTable(env_tbl));
                }
                if srv.headers.is_empty() {
                    if has_clear("headers") || tbl.contains_key("http_headers") || tbl.contains_key("headers") {
                        tbl.remove("http_headers");
                        tbl.remove("headers");
                    }
                } else {
                    let mut hdr_tbl = InlineTable::new();
                    for (k, v) in &srv.headers {
                        hdr_tbl.insert(k, TomlValue::from(v.as_str()));
                    }
                    tbl["http_headers"] = TomlItem::Value(TomlValue::InlineTable(hdr_tbl));
                }
                if !srv.enabled {
                    tbl["enabled"] = toml_edit::value(false);
                } else if tbl.contains_key("enabled") {
                    tbl["enabled"] = toml_edit::value(true);
                }
            }
        }
        return Ok(doc.to_string());
    }

    let cleaned = if existing_raw.trim().is_empty() {
        "{}".to_string()
    } else if entry.mcp.format == "jsonc" {
        strip_jsonc_comments(existing_raw)
    } else {
        existing_raw.to_string()
    };
    let mut root: JsonValue = serde_json::from_str(&cleaned)
        .map_err(|e| format!("JSON/JSONC 配置文件语法错误，已拒绝覆盖: {e}"))?;
    let root_obj = root
        .as_object_mut()
        .ok_or_else(|| "MCP 配置文件根节点必须为 JSON 对象".to_string())?;
    let servers = root_obj
        .entry(entry.mcp.root_key.clone())
        .or_insert_with(|| JsonValue::Object(JsonMap::new()))
        .as_object_mut()
        .ok_or_else(|| format!("MCP 根键 `{}` 必须为 JSON 对象", entry.mcp.root_key))?;

    match upsert {
        None => {
            servers.remove(server_key);
        }
        Some(srv) => {
            // Mutate existing server object IN PLACE so unknown fields are never stripped (`T2-7`).
            let existing_obj = servers
                .get_mut(server_key)
                .and_then(JsonValue::as_object_mut);
            let mut fresh_obj = JsonMap::new();
            let obj = match existing_obj {
                Some(o) => o,
                None => &mut fresh_obj,
            };
            let is_http = srv.url.as_deref().is_some_and(|u| !u.trim().is_empty());
            if entry.id == "opencode" {
                if is_http {
                    obj.insert("type".into(), json!("remote"));
                    obj.insert("url".into(), json!(srv.url.as_deref().unwrap_or("").trim()));
                    obj.remove("command");
                } else {
                    obj.insert("type".into(), json!("local"));
                    let mut cmd_arr = Vec::new();
                    if let Some(ref c) = srv.command {
                        cmd_arr.push(json!(c.trim()));
                    }
                    for a in &srv.args {
                        cmd_arr.push(json!(a));
                    }
                    obj.insert("command".into(), JsonValue::Array(cmd_arr));
                    obj.remove("url");
                }
                obj.insert("enabled".into(), json!(srv.enabled));
                if srv.env.is_empty() {
                    obj.remove("environment");
                    obj.remove("env");
                } else {
                    obj.insert("environment".into(), json!(srv.env));
                }
                if srv.headers.is_empty() {
                    obj.remove("headers");
                } else {
                    obj.insert("headers".into(), json!(srv.headers));
                }
            } else {
                if is_http {
                    if !srv.transport.is_empty() {
                        obj.insert("type".into(), json!(srv.transport));
                    }
                    obj.insert("url".into(), json!(srv.url.as_deref().unwrap_or("").trim()));
                    obj.remove("command");
                    obj.remove("args");
                } else {
                    if let Some(ref c) = srv.command {
                        obj.insert("command".into(), json!(c.trim()));
                    }
                    obj.insert("args".into(), json!(srv.args));
                    obj.remove("url");
                }
                if srv.env.is_empty() {
                    obj.remove("env");
                } else {
                    obj.insert("env".into(), json!(srv.env));
                }
                if srv.headers.is_empty() {
                    obj.remove("headers");
                } else {
                    obj.insert("headers".into(), json!(srv.headers));
                }
                if !srv.enabled {
                    obj.insert("disabled".into(), json!(true));
                } else {
                    obj.remove("disabled");
                }
            }
            if servers.get(server_key).and_then(JsonValue::as_object).is_none() {
                servers.insert(server_key.to_string(), JsonValue::Object(fresh_obj));
            }
        }
    }

    let mut rendered =
        serde_json::to_string_pretty(&root).map_err(|e| format!("序列化 MCP 配置失败: {e}"))?;
    rendered.push('\n');
    Ok(rendered)
}

pub(crate) fn atomic_write_utf8(path: &Path, content: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("创建配置目录失败: {e}"))?;
    }
    let tmp = path.with_extension(format!("wpmmcc-tmp-{}", std::process::id()));
    fs::write(&tmp, content).map_err(|e| format!("写入临时配置失败: {e}"))?;
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("原子替换配置文件失败: {e}")
    })
}

/// 3. Upsert a single MCP server entry for ONE Agent (lossless delta patch, masked secrets,
///    optimistic SHA-256 concurrency check, diff preview & automatic backup).
pub fn upsert_agent_mcp_server(
    home_dir: &Path,
    backups_dir: &Path,
    input: &AgentMcpUpsertInput,
    override_path: Option<&Path>,
) -> Result<AgentMcpMutationResult, String> {
    let entry = find_adapter(&input.agent_id, override_path)?;
    let key = safe_single_segment(&input.server_key, "server_key")?;
    let (config_path, resolved_scope) = resolve_v11_mcp_path(
        &entry,
        home_dir,
        input.scope.as_deref(),
        input.project_dir.as_deref(),
    )?;
    if !entry.capabilities.mcp_write
        || (resolved_scope == "global" && entry.mcp.install_mode == "guided_manual_global")
    {
        return Err(format!(
            "`{}` 当前作用域 ({resolved_scope}) 仅支持只读/手动引导配置",
            entry.id
        ));
    }

    let existing_raw = if config_path.is_file() {
        fs::read_to_string(&config_path).map_err(|e| format!("读取原配置失败: {e}"))?
    } else {
        String::new()
    };
    let existing_sha256 = sha256_hex_str(&existing_raw);
    if !input.preview_only
        && let Some(expected) = input
            .expected_sha256
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        && !expected.eq_ignore_ascii_case(&existing_sha256)
    {
        return Err(format!(
            "VERSION_CONFLICT: 配置文件在预览后已被外部修改（expected={expected}, current={existing_sha256}），请重新预览后再应用"
        ));
    }

    // Parse existing first -> refuses corrupt syntax AND extracts original unmasked secrets!
    let existing_map = parse_mcp_servers_unmasked(&entry, &existing_raw)?;
    let prev = existing_map.get(&key);
    let has_clear = |field: &str| {
        input
            .clear_fields
            .iter()
            .any(|f| f.eq_ignore_ascii_case(field))
    };

    let (eff_command, eff_args, eff_url, eff_env, eff_headers, eff_enabled, eff_transport) =
        if input.patch_mode {
            let cmd = if has_clear("command") {
                None
            } else if let Some(ref c) = input.command {
                let t = c.trim();
                if t.is_empty() {
                    None
                } else {
                    Some(t.to_string())
                }
            } else {
                prev.and_then(|p| p.command.clone())
            };
            let url = if has_clear("url") {
                None
            } else if let Some(ref u) = input.url {
                let t = u.trim();
                if t.is_empty() {
                    None
                } else {
                    Some(t.to_string())
                }
            } else {
                prev.and_then(|p| p.url.clone())
            };
            let args = if has_clear("args") {
                Vec::new()
            } else if let Some(ref a) = input.set_args {
                a.clone()
            } else if prev.is_none() && !input.args.is_empty() {
                input.args.clone()
            } else {
                prev.map(|p| p.args.clone()).unwrap_or_default()
            };
            let env = if has_clear("env") {
                BTreeMap::new()
            } else if let Some(ref e) = input.set_env {
                prev.map(|p| merge_preserved_secrets(e, &p.env))
                    .unwrap_or_else(|| e.clone())
            } else if prev.is_none() && !input.env.is_empty() {
                input.env.clone()
            } else {
                prev.map(|p| p.env.clone()).unwrap_or_default()
            };
            let headers = if has_clear("headers") {
                BTreeMap::new()
            } else if let Some(ref h) = input.set_headers {
                prev.map(|p| merge_preserved_secrets(h, &p.headers))
                    .unwrap_or_else(|| h.clone())
            } else if prev.is_none() && !input.headers.is_empty() {
                input.headers.clone()
            } else {
                prev.map(|p| p.headers.clone()).unwrap_or_default()
            };
            let enabled = input
                .enabled
                .or_else(|| prev.map(|p| p.enabled))
                .unwrap_or(true);
            let transport = input
                .transport
                .clone()
                .or_else(|| prev.map(|p| p.transport.clone()))
                .unwrap_or_else(|| {
                    if url.as_deref().is_some_and(|s| !s.trim().is_empty()) {
                        "http".into()
                    } else {
                        "stdio".into()
                    }
                });
            (cmd, args, url, env, headers, enabled, transport)
        } else {
            let cmd = input.command.clone();
            let url = input.url.clone();
            let args = input.set_args.clone().unwrap_or_else(|| input.args.clone());
            let env_src = input.set_env.as_ref().unwrap_or(&input.env);
            let hdr_src = input.set_headers.as_ref().unwrap_or(&input.headers);
            let env = prev
                .map(|p| merge_preserved_secrets(env_src, &p.env))
                .unwrap_or_else(|| env_src.clone());
            // In non-patch mode, if the caller omitted headers (`headers.is_empty()`) and didn't
            // explicitly request clearing headers, preserve existing headers on an existing entry!
            let headers = if hdr_src.is_empty() && !has_clear("headers") && input.set_headers.is_none() {
                prev.map(|p| p.headers.clone()).unwrap_or_default()
            } else {
                prev.map(|p| merge_preserved_secrets(hdr_src, &p.headers))
                    .unwrap_or_else(|| hdr_src.clone())
            };
            let enabled = input.enabled.unwrap_or(true);
            let transport = input.transport.clone().unwrap_or_else(|| {
                if url.as_deref().is_some_and(|s| !s.trim().is_empty()) {
                    "http".into()
                } else {
                    "stdio".into()
                }
            });
            (cmd, args, url, env, headers, enabled, transport)
        };

    let has_cmd = eff_command.as_deref().is_some_and(|s| !s.trim().is_empty());
    let has_url = eff_url.as_deref().is_some_and(|s| !s.trim().is_empty());
    if !has_cmd && !has_url {
        return Err("MCP Server 必须提供 command (stdio) 或 url (http/sse)".into());
    }

    let merged = AgentMcpServerEntryDto {
        server_key: key.clone(),
        transport: eff_transport,
        command: eff_command,
        args: eff_args,
        url: eff_url,
        env: eff_env,
        headers: eff_headers,
        enabled: eff_enabled,
        redacted_keys: vec![],
        is_wpmmcc_managed: false,
    };

    // Lossless semantic no-op check (`T2-7` / REQ-24): if an existing entry has zero semantic
    // changes, return `existing_raw` verbatim so formatting, key order, and JSONC comments stay 100% intact!
    let semantically_unchanged = prev.is_some_and(|p| {
        p.command == merged.command
            && p.args == merged.args
            && p.url == merged.url
            && p.env == merged.env
            && p.headers == merged.headers
            && p.enabled == merged.enabled
            && p.transport == merged.transport
    });
    let updated_raw = if semantically_unchanged {
        existing_raw.clone()
    } else {
        render_updated_mcp_content(&entry, &existing_raw, &key, Some(&merged), &input.clear_fields)?
    };
    // Mask secret values on BOTH before and after sides so plaintext secrets NEVER leak into diff_preview!
    let mut safe_before = existing_raw.clone();
    for srv in existing_map.values() {
        for (ek, ev) in srv.env.iter().chain(srv.headers.iter()) {
            if !ev.is_empty() && is_secret_key(ek) {
                safe_before = safe_before.replace(ev, MASKED_SECRET_SENTINEL);
            }
        }
    }
    let mut safe_after = updated_raw.clone();
    for srv in existing_map.values() {
        for (ek, ev) in srv.env.iter().chain(srv.headers.iter()) {
            if !ev.is_empty() && is_secret_key(ek) {
                safe_after = safe_after.replace(ev, MASKED_SECRET_SENTINEL);
            }
        }
    }
    for (ek, ev) in merged.env.iter().chain(merged.headers.iter()) {
        if !ev.is_empty() && is_secret_key(ek) {
            safe_after = safe_after.replace(ev, MASKED_SECRET_SENTINEL);
        }
    }
    let diff_preview = build_line_diff(&safe_before, &safe_after);

    if input.preview_only {
        return Ok(AgentMcpMutationResult {
            agent_id: entry.id,
            scope: resolved_scope,
            config_path: config_path.to_string_lossy().to_string(),
            server_key: key,
            preview_only: true,
            applied: false,
            backup_created: false,
            file_sha256: existing_sha256,
            diff_preview,
        });
    }

    let backup_created = config_path.is_file() && !semantically_unchanged;
    if !semantically_unchanged {
        if backup_created {
            backup_if_exists(&config_path, backups_dir, &entry.id)?;
        }
        atomic_write_utf8(&config_path, &updated_raw)?;
    }

    Ok(AgentMcpMutationResult {
        agent_id: entry.id,
        scope: resolved_scope,
        config_path: config_path.to_string_lossy().to_string(),
        server_key: key,
        preview_only: false,
        applied: true,
        backup_created,
        file_sha256: sha256_hex_str(&updated_raw),
        diff_preview,
    })
}

/// 4. Delete a single MCP server entry from ONE Agent's native config file.
#[allow(clippy::too_many_arguments)]
pub fn delete_agent_mcp_server(
    home_dir: &Path,
    backups_dir: &Path,
    agent_id: &str,
    scope: Option<&str>,
    project_dir: Option<&Path>,
    server_key: &str,
    preview_only: bool,
    expected_sha256: Option<&str>,
    override_path: Option<&Path>,
) -> Result<AgentMcpMutationResult, String> {
    let entry = find_adapter(agent_id, override_path)?;
    let key = safe_single_segment(server_key, "server_key")?;
    let (config_path, resolved_scope) =
        resolve_v11_mcp_path(&entry, home_dir, scope, project_dir)?;
    if !entry.capabilities.mcp_write
        || (resolved_scope == "global" && entry.mcp.install_mode == "guided_manual_global")
    {
        return Err(format!("`{}` 当前作用域不支持写入删除 MCP", entry.id));
    }
    if !config_path.is_file() {
        return Err("MCP 配置文件不存在".into());
    }
    let existing_raw = fs::read_to_string(&config_path).map_err(|e| format!("读取原配置失败: {e}"))?;
    let existing_sha256 = sha256_hex_str(&existing_raw);
    if !preview_only
        && let Some(expected) = expected_sha256
            .map(str::trim)
            .filter(|s| !s.is_empty())
        && !expected.eq_ignore_ascii_case(&existing_sha256)
    {
        return Err(format!(
            "VERSION_CONFLICT: 配置文件在预览后已被外部修改（expected={expected}, current={existing_sha256}），请重新预览后再删除"
        ));
    }
    let existing_map = parse_mcp_servers_unmasked(&entry, &existing_raw)?;
    let updated_raw = render_updated_mcp_content(&entry, &existing_raw, &key, None, &[])?;
    let mut safe_before = existing_raw.clone();
    let mut safe_after = updated_raw.clone();
    for srv in existing_map.values() {
        for (ek, ev) in srv.env.iter().chain(srv.headers.iter()) {
            if !ev.is_empty() && is_secret_key(ek) {
                safe_before = safe_before.replace(ev, MASKED_SECRET_SENTINEL);
                safe_after = safe_after.replace(ev, MASKED_SECRET_SENTINEL);
            }
        }
    }
    let diff_preview = build_line_diff(&safe_before, &safe_after);
    if preview_only {
        return Ok(AgentMcpMutationResult {
            agent_id: entry.id,
            scope: resolved_scope,
            config_path: config_path.to_string_lossy().to_string(),
            server_key: key,
            preview_only: true,
            applied: false,
            backup_created: false,
            file_sha256: existing_sha256,
            diff_preview,
        });
    }
    backup_if_exists(&config_path, backups_dir, &entry.id)?;
    atomic_write_utf8(&config_path, &updated_raw)?;
    Ok(AgentMcpMutationResult {
        agent_id: entry.id,
        scope: resolved_scope,
        config_path: config_path.to_string_lossy().to_string(),
        server_key: key,
        preview_only: false,
        applied: true,
        backup_created: true,
        file_sha256: sha256_hex_str(&updated_raw),
        diff_preview,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct AgentPluginListResult {
    pub agent_id: String,
    pub supported: bool,
    pub dirs: Vec<String>,
    pub note: Option<String>,
    pub plugins: Vec<AgentPluginEntryDto>,
}

/// 5. List plugins inside a single Agent's declared plugin directories.
pub fn list_agent_plugins(
    home_dir: &Path,
    agent_id: &str,
    override_path: Option<&Path>,
) -> Result<AgentPluginListResult, String> {
    let entry = find_adapter(agent_id, override_path)?;
    let expanded_dirs: Vec<PathBuf> = entry
        .plugins
        .dirs
        .iter()
        .map(|d| expand_home(d, home_dir))
        .collect();
    let dirs_str: Vec<String> = expanded_dirs
        .iter()
        .map(|p| p.to_string_lossy().to_string())
        .collect();
    if !entry.capabilities.plugins || !entry.plugins.supported {
        return Ok(AgentPluginListResult {
            agent_id: entry.id,
            supported: false,
            dirs: dirs_str,
            note: entry.plugins.note,
            plugins: vec![],
        });
    }
    let mut plugins = Vec::new();
    for dir in &expanded_dirs {
        let Ok(rd) = fs::read_dir(dir) else {
            continue;
        };
        for item in rd.flatten() {
            let path = item.path();
            let raw_name = item.file_name().to_string_lossy().to_string();
            if raw_name.starts_with('.') {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            let (plugin_id, enabled) = if let Some(stripped) = raw_name.strip_suffix(".disabled") {
                (stripped.to_string(), false)
            } else {
                (raw_name.clone(), true)
            };
            let modified_at = meta.modified().ok().map(system_time_rfc3339);
            plugins.push(AgentPluginEntryDto {
                plugin_id: plugin_id.clone(),
                name: plugin_id,
                path: path.to_string_lossy().to_string(),
                enabled,
                is_dir: meta.is_dir(),
                modified_at,
            });
        }
    }
    plugins.sort_by(|a, b| a.plugin_id.cmp(&b.plugin_id));
    Ok(AgentPluginListResult {
        agent_id: entry.id,
        supported: true,
        dirs: dirs_str,
        note: entry.plugins.note,
        plugins,
    })
}

/// 6. Toggle (enable/disable via `.disabled` suffix) a single plugin for ONE Agent.
pub fn toggle_agent_plugin(
    home_dir: &Path,
    agent_id: &str,
    plugin_id: &str,
    enabled: bool,
    override_path: Option<&Path>,
) -> Result<AgentPluginEntryDto, String> {
    let entry = find_adapter(agent_id, override_path)?;
    if !entry.capabilities.plugins || !entry.plugins.supported {
        return Err(format!("`{}` 不支持插件启停管理", entry.id));
    }
    let clean_id = safe_single_segment(plugin_id, "plugin_id")?;
    let base_id = clean_id.strip_suffix(".disabled").unwrap_or(&clean_id);
    for dir_raw in &entry.plugins.dirs {
        let dir = expand_home(dir_raw, home_dir);
        let active_path = dir.join(base_id);
        let disabled_path = dir.join(format!("{base_id}.disabled"));
        if enabled && disabled_path.exists() {
            fs::rename(&disabled_path, &active_path)
                .map_err(|e| format!("启用插件失败: {e}"))?;
            let meta = fs::symlink_metadata(&active_path).ok();
            return Ok(AgentPluginEntryDto {
                plugin_id: base_id.to_string(),
                name: base_id.to_string(),
                path: active_path.to_string_lossy().to_string(),
                enabled: true,
                is_dir: meta.as_ref().is_some_and(|m| m.is_dir()),
                modified_at: meta.and_then(|m| m.modified().ok()).map(system_time_rfc3339),
            });
        }
        if !enabled && active_path.exists() {
            fs::rename(&active_path, &disabled_path)
                .map_err(|e| format!("停用插件失败: {e}"))?;
            let meta = fs::symlink_metadata(&disabled_path).ok();
            return Ok(AgentPluginEntryDto {
                plugin_id: base_id.to_string(),
                name: base_id.to_string(),
                path: disabled_path.to_string_lossy().to_string(),
                enabled: false,
                is_dir: meta.as_ref().is_some_and(|m| m.is_dir()),
                modified_at: meta.and_then(|m| m.modified().ok()).map(system_time_rfc3339),
            });
        }
        if enabled && active_path.exists() {
            let meta = fs::symlink_metadata(&active_path).ok();
            return Ok(AgentPluginEntryDto {
                plugin_id: base_id.to_string(),
                name: base_id.to_string(),
                path: active_path.to_string_lossy().to_string(),
                enabled: true,
                is_dir: meta.as_ref().is_some_and(|m| m.is_dir()),
                modified_at: meta.and_then(|m| m.modified().ok()).map(system_time_rfc3339),
            });
        }
    }
    Err(format!("未找到插件 `{base_id}`"))
}

/// 7. Remove (quarantine) a single plugin for ONE Agent.
pub fn remove_agent_plugin(
    home_dir: &Path,
    quarantine_root: &Path,
    agent_id: &str,
    plugin_id: &str,
    override_path: Option<&Path>,
) -> Result<JsonValue, String> {
    let entry = find_adapter(agent_id, override_path)?;
    if !entry.capabilities.plugins || !entry.plugins.supported {
        return Err(format!("`{}` 不支持插件卸载管理", entry.id));
    }
    let clean_id = safe_single_segment(plugin_id, "plugin_id")?;
    let base_id = clean_id.strip_suffix(".disabled").unwrap_or(&clean_id);
    for dir_raw in &entry.plugins.dirs {
        let dir = expand_home(dir_raw, home_dir);
        for candidate in [dir.join(base_id), dir.join(format!("{base_id}.disabled"))] {
            if candidate.exists() {
                let ts = Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
                let qdir = quarantine_root
                    .join("agent-plugins")
                    .join(&entry.id)
                    .join(&ts);
                let dst = qdir.join(candidate.file_name().unwrap_or_default());
                let bytes = copy_or_move_to_quarantine(&candidate, &dst)?;
                let manifest_path = qdir.join("manifest.json");
                let _ = fs::write(
                    &manifest_path,
                    serde_json::to_string_pretty(&json!({
                        "agent_id": entry.id,
                        "plugin_id": base_id,
                        "original_path": candidate.to_string_lossy(),
                        "quarantined_path": dst.to_string_lossy(),
                        "bytes": bytes,
                        "quarantined_at": Utc::now().to_rfc3339(),
                    }))
                    .unwrap_or_default(),
                );
                return Ok(json!({
                    "ok": true,
                    "agent_id": entry.id,
                    "plugin_id": base_id,
                    "quarantine_dir": qdir.to_string_lossy(),
                    "bytes": bytes,
                }));
            }
        }
    }
    Err(format!("未找到插件 `{base_id}`"))
}

#[derive(Debug, Clone, Serialize)]
pub struct AgentSkillListResult {
    pub agent_id: String,
    pub supported: bool,
    pub skills_root: Option<String>,
    pub skills: Vec<AgentSkillEntryDto>,
}

/// 8. List all skills in ONE Agent's native skills directory.
pub fn list_agent_skills(
    home_dir: &Path,
    agent_id: &str,
    override_path: Option<&Path>,
) -> Result<AgentSkillListResult, String> {
    let entry = find_adapter(agent_id, override_path)?;
    let Some(root) = resolve_skills_root(&entry, home_dir) else {
        return Ok(AgentSkillListResult {
            agent_id: entry.id,
            supported: false,
            skills_root: None,
            skills: vec![],
        });
    };
    let mut skills = Vec::new();
    if let Ok(rd) = fs::read_dir(&root) {
        for item in rd.flatten() {
            let name = item.file_name().to_string_lossy().to_string();
            if name.starts_with('.') {
                continue;
            }
            let path = item.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            let size = if meta.is_file() {
                Some(meta.len())
            } else if meta.is_dir() {
                Some(dir_size_bytes(&path))
            } else {
                None
            };
            skills.push(AgentSkillEntryDto {
                skill_name: name.clone(),
                path: path.to_string_lossy().to_string(),
                is_dir: meta.is_dir(),
                size_bytes: size,
                modified_at: meta.modified().ok().map(system_time_rfc3339),
                is_wpmmcc_managed: name == "wpmmcc-dev" || name == "wpmmcc-dev.mdc",
            });
        }
    }
    skills.sort_by(|a, b| a.skill_name.cmp(&b.skill_name));
    Ok(AgentSkillListResult {
        agent_id: entry.id,
        supported: entry.capabilities.skills,
        skills_root: Some(root.to_string_lossy().to_string()),
        skills,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct AgentSkillInstallOutcome {
    pub ok: bool,
    pub conflict: bool,
    pub cancelled: bool,
    pub backup_created: bool,
    pub skill: Option<AgentSkillEntryDto>,
    pub existing_path: Option<String>,
    pub existing_content: Option<String>,
    pub proposed_content: Option<String>,
    pub diff_preview: Option<String>,
}

/// 9b. Scope-aware single-agent skill install (`T5-7` / `REQ-25`):
/// When `scope == "project"` and the agent does NOT declare project-level skill support,
/// explicitly fails and NEVER silently writes to the global skills directory!
#[allow(clippy::too_many_arguments)]
pub fn install_single_agent_skill_with_scope_and_policy(
    home_dir: &Path,
    project_dir: Option<&Path>,
    backups_dir: &Path,
    agent_id: &str,
    scope: &str,
    skill_name: &str,
    skill_markdown: &str,
    conflict_policy: Option<&str>,
    rename_to: Option<&str>,
    override_path: Option<&Path>,
) -> Result<AgentSkillInstallOutcome, String> {
    let norm_scope = scope.trim().to_ascii_lowercase();
    if norm_scope == "project" {
        let entry = find_adapter(agent_id, override_path)?;
        let project_supported = entry.capabilities.skills
            && entry.mcp.project_path.is_some()
            && entry.mcp.scope.as_deref() != Some("global_only");
        let Some(proj_root) = project_dir else {
            return Err(format!(
                "项目级安装 `{}` Skill 需要先打开一个项目目录；不会回退写入全局目录",
                entry.id
            ));
        };
        if !project_supported {
            return Err(format!(
                "`{}` 不支持项目级 Skill 目录；已取消操作，不会静默写入全局目录",
                entry.id
            ));
        }
        let proj_skills_root = proj_root.join(".wpmmcc-dev").join("skills").join(&entry.id);
        let safe_name = safe_single_segment(skill_name, "skill_name")?;
        if skill_markdown.trim().is_empty() {
            return Err("Skill 内容不能为空".into());
        }
        fs::create_dir_all(&proj_skills_root)
            .map_err(|e| format!("创建项目级 Skills 目录失败: {e}"))?;
        let target_dir = proj_skills_root.join(&safe_name);
        let target_file = target_dir.join("SKILL.md");
        fs::create_dir_all(&target_dir)
            .map_err(|e| format!("创建项目级 Skill 目录失败: {e}"))?;
        atomic_write_utf8(&target_file, skill_markdown)?;
        return Ok(AgentSkillInstallOutcome {
            ok: true,
            conflict: false,
            cancelled: false,
            backup_created: false,
            skill: Some(AgentSkillEntryDto {
                skill_name: safe_name,
                path: target_dir.to_string_lossy().to_string(),
                is_dir: true,
                size_bytes: Some(skill_markdown.len() as u64),
                modified_at: Some(Utc::now().to_rfc3339()),
                is_wpmmcc_managed: true,
            }),
            existing_path: None,
            existing_content: None,
            proposed_content: None,
            diff_preview: None,
        });
    }
    install_single_agent_skill_with_policy(
        home_dir,
        backups_dir,
        agent_id,
        skill_name,
        skill_markdown,
        conflict_policy,
        rename_to,
        override_path,
    )
}

/// 9. Install a skill into ONE Agent's skills directory with explicit duplicate conflict handling (`T2-7`).
#[allow(clippy::too_many_arguments)]
pub fn install_single_agent_skill_with_policy(
    home_dir: &Path,
    backups_dir: &Path,
    agent_id: &str,
    skill_name: &str,
    skill_markdown: &str,
    conflict_policy: Option<&str>,
    rename_to: Option<&str>,
    override_path: Option<&Path>,
) -> Result<AgentSkillInstallOutcome, String> {
    let entry = find_adapter(agent_id, override_path)?;
    if !entry.capabilities.skills {
        return Err(format!("`{}` 不支持 Skill 目录安装", entry.id));
    }
    let policy = conflict_policy
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
        .unwrap_or_else(|| "confirm".to_string());
    if policy == "cancel" {
        return Ok(AgentSkillInstallOutcome {
            ok: false,
            conflict: false,
            cancelled: true,
            backup_created: false,
            skill: None,
            existing_path: None,
            existing_content: None,
            proposed_content: None,
            diff_preview: None,
        });
    }
    let effective_name = if policy == "rename" {
        let renamed = rename_to
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "conflict_policy=rename 时必须提供 rename_to".to_string())?;
        safe_single_segment(renamed, "rename_to")?
    } else {
        safe_single_segment(skill_name, "skill_name")?
    };
    if skill_markdown.trim().is_empty() {
        return Err("Skill 内容不能为空".into());
    }
    let root = resolve_skills_root(&entry, home_dir)
        .ok_or_else(|| format!("`{}` 未配置 Skills 目录", entry.id))?;
    fs::create_dir_all(&root).map_err(|e| format!("创建 Skills 目录失败: {e}"))?;

    let (target_entry, target_file) = if entry.id == "cursor" {
        let fname = if effective_name.ends_with(".mdc") {
            effective_name.clone()
        } else {
            format!("{effective_name}.mdc")
        };
        let p = root.join(&fname);
        (p.clone(), p)
    } else {
        let dir = root.join(&effective_name);
        (dir.clone(), dir.join("SKILL.md"))
    };

    let already_exists = target_file.is_file() || target_entry.exists();
    if already_exists && policy != "overwrite" {
        let existing_content = fs::read_to_string(&target_file).unwrap_or_default();
        let diff_preview = build_line_diff(&existing_content, skill_markdown);
        return Ok(AgentSkillInstallOutcome {
            ok: false,
            conflict: true,
            cancelled: false,
            backup_created: false,
            skill: None,
            existing_path: Some(target_file.to_string_lossy().to_string()),
            existing_content: Some(existing_content),
            proposed_content: Some(skill_markdown.to_string()),
            diff_preview: Some(diff_preview),
        });
    }

    let mut backup_created = false;
    if already_exists && target_file.is_file() {
        backup_if_exists(&target_file, backups_dir, &format!("{}-skill", entry.id))?;
        backup_created = true;
    }
    if entry.id != "cursor" {
        fs::create_dir_all(&target_entry).map_err(|e| format!("创建 Skill 子目录失败: {e}"))?;
    }
    atomic_write_utf8(&target_file, skill_markdown)?;

    let meta = fs::symlink_metadata(&target_entry).ok();
    let dto = AgentSkillEntryDto {
        skill_name: target_entry
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(&effective_name)
            .to_string(),
        path: target_entry.to_string_lossy().to_string(),
        is_dir: meta.as_ref().is_some_and(|m| m.is_dir()),
        size_bytes: Some(skill_markdown.len() as u64),
        modified_at: Some(Utc::now().to_rfc3339()),
        is_wpmmcc_managed: false,
    };
    Ok(AgentSkillInstallOutcome {
        ok: true,
        conflict: false,
        cancelled: false,
        backup_created,
        skill: Some(dto),
        existing_path: None,
        existing_content: None,
        proposed_content: None,
        diff_preview: None,
    })
}

/// Legacy single-skill install wrapper (defaults to confirm-on-duplicate, returns skill or error).
pub fn install_single_agent_skill(
    home_dir: &Path,
    agent_id: &str,
    skill_name: &str,
    skill_markdown: &str,
    override_path: Option<&Path>,
) -> Result<AgentSkillEntryDto, String> {
    let tmp_backup = home_dir.join(".wpmmcc-skill-backups");
    let outcome = install_single_agent_skill_with_policy(
        home_dir,
        &tmp_backup,
        agent_id,
        skill_name,
        skill_markdown,
        Some("overwrite"),
        None,
        override_path,
    )?;
    outcome
        .skill
        .ok_or_else(|| "安装 Skill 失败".to_string())
}

/// 10. Remove (quarantine) a single skill from ONE Agent's skills directory.
pub fn remove_single_agent_skill(
    home_dir: &Path,
    quarantine_root: &Path,
    agent_id: &str,
    skill_name: &str,
    override_path: Option<&Path>,
) -> Result<JsonValue, String> {
    let entry = find_adapter(agent_id, override_path)?;
    let clean = safe_single_segment(skill_name, "skill_name")?;
    let root = resolve_skills_root(&entry, home_dir)
        .ok_or_else(|| format!("`{}` 未配置 Skills 目录", entry.id))?;
    let target = root.join(&clean);
    if !target.exists() {
        return Err(format!("未找到 Skill `{clean}`"));
    }
    let ts = Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
    let qdir = quarantine_root
        .join("agent-skills")
        .join(&entry.id)
        .join(&ts);
    let dst = qdir.join(&clean);
    let bytes = copy_or_move_to_quarantine(&target, &dst)?;
    let _ = fs::write(
        qdir.join("manifest.json"),
        serde_json::to_string_pretty(&json!({
            "agent_id": entry.id,
            "skill_name": clean,
            "original_path": target.to_string_lossy(),
            "quarantined_path": dst.to_string_lossy(),
            "bytes": bytes,
            "quarantined_at": Utc::now().to_rfc3339(),
        }))
        .unwrap_or_default(),
    );
    Ok(json!({
        "ok": true,
        "agent_id": entry.id,
        "skill_name": clean,
        "quarantine_dir": qdir.to_string_lossy(),
        "bytes": bytes,
    }))
}

#[derive(Debug, Clone, Serialize)]
pub struct AgentSessionListResult {
    pub agent_id: String,
    pub supported: bool,
    pub cleanup_supported: bool,
    pub layout: String,
    pub roots: Vec<String>,
    pub unsupported_reason: Option<String>,
    pub total_files: usize,
    pub total_bytes: u64,
    pub sessions: Vec<AgentSessionFileEntryDto>,
}

fn collect_session_files_metadata_only(
    canon_root: &Path,
    current: &Path,
    exts: &[String],
    depth: usize,
    out: &mut Vec<(AgentSessionFileEntryDto, std::time::SystemTime)>,
) {
    // T5-7 (REQ-25): Do NOT stop at 2000 files before filtering/sorting!
    // Collect full metadata (never reading file contents) up to a generous safety bound (100_000),
    // so filter + sort happen BEFORE pagination even when >2000 session files exist.
    if depth > 8 || out.len() >= 100_000 {
        return;
    }
    let Ok(rd) = fs::read_dir(current) else {
        return;
    };
    for item in rd.flatten() {
        let p = item.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        // Security: never traverse symlinks (prevents escaping canonical session root).
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            collect_session_files_metadata_only(canon_root, &p, exts, depth + 1, out);
        } else if meta.is_file() {
            if !exts.is_empty() {
                let ext = p
                    .extension()
                    .and_then(|e| e.to_str())
                    .map(|s| s.to_ascii_lowercase())
                    .unwrap_or_default();
                if !exts.iter().any(|allowed| allowed.eq_ignore_ascii_case(&ext)) {
                    continue;
                }
            }
            let Ok(canon_file) = fs::canonicalize(&p) else {
                continue;
            };
            if !canon_file.starts_with(canon_root) {
                continue;
            }
            let Ok(rel) = canon_file.strip_prefix(canon_root) else {
                continue;
            };
            let rel_str = rel.to_string_lossy().replace('\\', "/");
            let file_name = canon_file
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("")
                .to_string();
            let modified = meta.modified().unwrap_or(std::time::UNIX_EPOCH);
            out.push((
                AgentSessionFileEntryDto {
                    rel_path: rel_str,
                    file_name,
                    root_path: canon_root.to_string_lossy().to_string(),
                    size_bytes: meta.len(),
                    modified_at: system_time_rfc3339(modified),
                },
                modified,
            ));
        }
    }
}

/// 11. List session files (metadata ONLY — zero content parsing, zero chat continuation).
pub fn list_agent_sessions(
    home_dir: &Path,
    agent_id: &str,
    query: Option<&str>,
    sort_by: Option<&str>,
    limit: Option<u32>,
    override_path: Option<&Path>,
) -> Result<AgentSessionListResult, String> {
    let entry = find_adapter(agent_id, override_path)?;
    let expanded_roots: Vec<PathBuf> = entry
        .sessions
        .roots
        .iter()
        .map(|r| expand_home(r, home_dir))
        .collect();
    let roots_str: Vec<String> = expanded_roots
        .iter()
        .map(|p| p.to_string_lossy().to_string())
        .collect();
    let layout = if entry.sessions.layout.is_empty() {
        "unsupported".to_string()
    } else {
        entry.sessions.layout.clone()
    };
    if !entry.capabilities.sessions_list || layout == "unsupported" {
        return Ok(AgentSessionListResult {
            agent_id: entry.id,
            supported: false,
            cleanup_supported: false,
            layout,
            roots: roots_str,
            unsupported_reason: entry.sessions.unsupported_reason,
            total_files: 0,
            total_bytes: 0,
            sessions: vec![],
        });
    }

    let mut collected = Vec::new();
    for root in &expanded_roots {
        if !root.is_dir() {
            continue;
        }
        let Ok(canon_root) = fs::canonicalize(root) else {
            continue;
        };
        collect_session_files_metadata_only(
            &canon_root,
            &canon_root,
            &entry.sessions.extensions,
            0,
            &mut collected,
        );
    }

    let kw = query.unwrap_or("").trim().to_ascii_lowercase();
    if !kw.is_empty() {
        collected.retain(|(item, _)| {
            item.file_name.to_ascii_lowercase().contains(&kw)
                || item.rel_path.to_ascii_lowercase().contains(&kw)
        });
    }

    match sort_by.unwrap_or("modified_desc").trim() {
        "size_desc" => collected.sort_by(|a, b| {
            b.0.size_bytes
                .cmp(&a.0.size_bytes)
                .then_with(|| a.0.rel_path.cmp(&b.0.rel_path))
        }),
        "name_asc" => collected.sort_by(|a, b| a.0.file_name.cmp(&b.0.file_name)),
        _ => collected.sort_by(|a, b| {
            b.1.cmp(&a.1)
                .then_with(|| a.0.rel_path.cmp(&b.0.rel_path))
        }),
    }

    let total_files = collected.len();
    let total_bytes: u64 = collected.iter().map(|(s, _)| s.size_bytes).sum();
    let max_items = limit.unwrap_or(200).clamp(1, 1000) as usize;
    let sessions: Vec<AgentSessionFileEntryDto> = collected
        .into_iter()
        .take(max_items)
        .map(|(s, _)| s)
        .collect();

    Ok(AgentSessionListResult {
        agent_id: entry.id,
        supported: true,
        cleanup_supported: entry.capabilities.sessions_cleanup && entry.sessions.cleanup_supported,
        layout,
        roots: roots_str,
        unsupported_reason: None,
        total_files,
        total_bytes,
        sessions,
    })
}

fn validate_relative_session_path(rel: &str) -> Result<PathBuf, String> {
    let trimmed = rel.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err("会话相对路径不能为空".into());
    }
    let p = Path::new(trimmed);
    if p.is_absolute() {
        return Err(format!("禁止传入绝对路径: `{trimmed}`"));
    }
    let mut clean = PathBuf::new();
    for comp in p.components() {
        match comp {
            Component::Normal(seg) => clean.push(seg),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!("检测到非法路径穿越字符: `{trimmed}`"));
            }
        }
    }
    if clean.as_os_str().is_empty() {
        return Err("会话相对路径无效".into());
    }
    Ok(clean)
}

/// 12. Recoverable quarantine cleanup of selected session files (strict canonical whitelist, never `rm -rf`).
pub fn cleanup_agent_sessions(
    home_dir: &Path,
    quarantine_root: &Path,
    agent_id: &str,
    rel_paths: &[String],
    override_path: Option<&Path>,
) -> Result<JsonValue, String> {
    let entry = find_adapter(agent_id, override_path)?;
    if !entry.capabilities.sessions_cleanup
        || !entry.sessions.cleanup_supported
        || entry.sessions.layout == "unsupported"
    {
        return Err(entry.sessions.unsupported_reason.unwrap_or_else(|| {
            format!("`{}` 不支持文件级会话清理", entry.id)
        }));
    }
    if rel_paths.is_empty() {
        return Err("请至少选择一个会话文件进行隔离清理".into());
    }

    let canon_roots: Vec<PathBuf> = entry
        .sessions
        .roots
        .iter()
        .map(|r| expand_home(r, home_dir))
        .filter_map(|p| fs::canonicalize(p).ok())
        .collect();
    if canon_roots.is_empty() {
        return Err("未找到有效的 Agent 会话根目录".into());
    }

    let ts = Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
    let qdir = quarantine_root
        .join("agent-sessions")
        .join(&entry.id)
        .join(&ts);
    let mut moved_entries = Vec::new();
    let mut freed_bytes = 0u64;

    for raw_rel in rel_paths {
        let rel = validate_relative_session_path(raw_rel)?;
        let mut resolved: Option<(PathBuf, PathBuf)> = None;
        for root in &canon_roots {
            let candidate = root.join(&rel);
            let Ok(meta) = fs::symlink_metadata(&candidate) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                return Err(format!("拒绝清理符号链接会话路径: `{raw_rel}`"));
            }
            if !meta.is_file() {
                return Err(format!("仅允许清理单个会话文件: `{raw_rel}`"));
            }
            let Ok(canon_file) = fs::canonicalize(&candidate) else {
                continue;
            };
            if !canon_file.starts_with(root) {
                return Err(format!("会话文件逃逸白名单根目录，已拒绝: `{raw_rel}`"));
            }
            resolved = Some((root.clone(), canon_file));
            break;
        }
        let Some((_root, src_file)) = resolved else {
            return Err(format!("未在白名单会话目录中找到文件: `{raw_rel}`"));
        };
        let dst = qdir.join(&rel);
        let bytes = copy_or_move_to_quarantine(&src_file, &dst)?;
        freed_bytes = freed_bytes.saturating_add(bytes);
        moved_entries.push(json!({
            "rel_path": raw_rel,
            "original_path": src_file.to_string_lossy(),
            "quarantined_path": dst.to_string_lossy(),
            "size_bytes": bytes,
        }));
    }

    let manifest_path = qdir.join("manifest.json");
    let manifest = json!({
        "agent_id": entry.id,
        "quarantined_at": Utc::now().to_rfc3339(),
        "recoverable": true,
        "moved_count": moved_entries.len(),
        "freed_bytes": freed_bytes,
        "files": moved_entries,
    });
    fs::create_dir_all(&qdir).map_err(|e| format!("创建隔离区目录失败: {e}"))?;
    fs::write(
        &manifest_path,
        serde_json::to_string_pretty(&manifest).unwrap_or_default(),
    )
    .map_err(|e| format!("写入会话隔离清单失败: {e}"))?;

    Ok(json!({
        "ok": true,
        "agent_id": entry.id,
        "moved_count": moved_entries.len(),
        "freed_bytes": freed_bytes,
        "quarantine_dir": qdir.to_string_lossy(),
        "manifest_path": manifest_path.to_string_lossy(),
    }))
}

/// 13. Resolve a whitelisted directory path for `AgentOpenPath` (config / mcp / plugins / skills / sessions).
pub fn resolve_whitelisted_agent_open_path(
    home_dir: &Path,
    agent_id: &str,
    target_kind: &str,
    project_dir: Option<&Path>,
    override_path: Option<&Path>,
) -> Result<PathBuf, String> {
    let entry = find_adapter(agent_id, override_path)?;
    match target_kind.trim().to_ascii_lowercase().as_str() {
        "config" => entry
            .config_dirs
            .first()
            .map(|d| expand_home(d, home_dir))
            .ok_or_else(|| format!("`{}` 未声明配置目录", entry.id)),
        "mcp" => {
            let (p, _) = resolve_v11_mcp_path(&entry, home_dir, None, project_dir)
                .or_else(|_| resolve_v11_mcp_path(&entry, home_dir, Some("project"), project_dir))?;
            Ok(p.parent().map(Path::to_path_buf).unwrap_or(p))
        }
        "plugins" => entry
            .plugins
            .dirs
            .first()
            .map(|d| expand_home(d, home_dir))
            .ok_or_else(|| format!("`{}` 未声明插件目录", entry.id)),
        "skills" => resolve_skills_root(&entry, home_dir)
            .ok_or_else(|| format!("`{}` 未声明 Skills 目录", entry.id)),
        "sessions" => entry
            .sessions
            .roots
            .first()
            .map(|d| expand_home(d, home_dir))
            .ok_or_else(|| format!("`{}` 未声明会话目录", entry.id)),
        other => Err(format!("不支持的打开目录类型: `{other}`")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    struct TmpDir(PathBuf);
    impl TmpDir {
        fn new(label: &str) -> Self {
            let p = std::env::temp_dir().join(format!(
                "wpmmcc-agent-v11-{label}-{}",
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for TmpDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn v11_registry_has_17_adapters_with_capability_matrix_and_sqlite_degradation() {
        let tmp = TmpDir::new("inv");
        let inv = list_agent_inventory(&tmp.0, None, Path::new("/usr/bin/true"), None);
        assert_eq!(inv.len(), 17);
        let claude = inv.iter().find(|a| a.id == "claude-code").unwrap();
        assert_eq!(claude.kind, "cli");
        assert!(claude.capabilities.sessions_list);
        assert!(claude.capabilities.sessions_cleanup);
        let cursor = inv.iter().find(|a| a.id == "cursor").unwrap();
        assert_eq!(cursor.kind, "gui");
        assert!(!cursor.capabilities.sessions_list);
        assert_eq!(cursor.session_layout, "unsupported");
        assert!(cursor.session_unsupported_reason.is_some());
    }

    #[test]
    fn mcp_json_jsonc_toml_roundtrip_masks_and_preserves_secrets_and_refuses_corrupt_files() {
        let tmp = TmpDir::new("mcp");
        let home = tmp.0.join("home");
        let backups = tmp.0.join("backups");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&backups).unwrap();

        // 1. JSON (claude-code): write server with secret env, read back redacted, edit args while keeping sentinel -> original secret preserved!
        let first = upsert_agent_mcp_server(
            &home,
            &backups,
            &AgentMcpUpsertInput {
                agent_id: "claude-code".into(),
                scope: Some("global".into()),
                project_dir: None,
                server_key: "github-custom".into(),
                transport: Some("stdio".into()),
                command: Some("npx".into()),
                args: vec!["-y".into(), "@modelcontextprotocol/server-github".into()],
                url: None,
                env: BTreeMap::from([
                    ("GITHUB_TOKEN".into(), "ghp_super_secret_12345".into()),
                    ("LOG_LEVEL".into(), "info".into()),
                ]),
                headers: BTreeMap::new(),
                enabled: Some(true),
                preview_only: false,
                patch_mode: false,
                set_args: None,
                set_env: None,
                set_headers: None,
                clear_fields: vec![],
                expected_sha256: None,
            },
            None,
        )
        .unwrap();
        assert!(first.applied);

        let listed = list_agent_mcp_servers(&home, "claude-code", Some("global"), None, None).unwrap();
        assert_eq!(listed.servers.len(), 1);
        let srv = &listed.servers[0];
        assert_eq!(srv.env.get("GITHUB_TOKEN").map(String::as_str), Some(MASKED_SECRET_SENTINEL));
        assert_eq!(srv.env.get("LOG_LEVEL").map(String::as_str), Some("info"));
        assert!(srv.redacted_keys.contains(&"env.GITHUB_TOKEN".to_string()));

        // Edit args & keep sentinel `"******"` for GITHUB_TOKEN -> real secret on disk MUST be preserved!
        let edited = upsert_agent_mcp_server(
            &home,
            &backups,
            &AgentMcpUpsertInput {
                agent_id: "claude-code".into(),
                scope: Some("global".into()),
                project_dir: None,
                server_key: "github-custom".into(),
                transport: Some("stdio".into()),
                command: Some("npx".into()),
                args: vec!["-y".into(), "@modelcontextprotocol/server-github@latest".into()],
                url: None,
                env: BTreeMap::from([
                    ("GITHUB_TOKEN".into(), MASKED_SECRET_SENTINEL.into()),
                    ("LOG_LEVEL".into(), "debug".into()),
                ]),
                headers: BTreeMap::new(),
                enabled: Some(true),
                preview_only: false,
                patch_mode: false,
                set_args: None,
                set_env: None,
                set_headers: None,
                clear_fields: vec![],
                expected_sha256: None,
            },
            None,
        )
        .unwrap();
        assert!(edited.applied && edited.backup_created);
        assert!(!edited.diff_preview.contains("ghp_super_secret_12345"));
        let disk_raw = fs::read_to_string(home.join(".claude.json")).unwrap();
        assert!(disk_raw.contains("ghp_super_secret_12345"), "original secret was clobbered: {disk_raw}");
        assert!(disk_raw.contains("debug"));

        // 2. TOML (codex) + JSONC (opencode)
        let codex_up = upsert_agent_mcp_server(
            &home,
            &backups,
            &AgentMcpUpsertInput {
                agent_id: "codex".into(),
                scope: Some("global".into()),
                project_dir: None,
                server_key: "linear".into(),
                transport: Some("http".into()),
                command: None,
                args: vec![],
                url: Some("https://mcp.linear.app/sse".into()),
                env: BTreeMap::new(),
                headers: BTreeMap::from([("Authorization".into(), "Bearer lin_secret".into())]),
                enabled: Some(true),
                preview_only: false,
                patch_mode: false,
                set_args: None,
                set_env: None,
                set_headers: None,
                clear_fields: vec![],
                expected_sha256: None,
            },
            None,
        )
        .unwrap();
        assert!(codex_up.applied);
        let codex_list = list_agent_mcp_servers(&home, "codex", Some("global"), None, None).unwrap();
        assert_eq!(codex_list.servers[0].headers.get("Authorization").map(String::as_str), Some(MASKED_SECRET_SENTINEL));

        let oc_dir = home.join(".config/opencode");
        fs::create_dir_all(&oc_dir).unwrap();
        fs::write(
            oc_dir.join("opencode.jsonc"),
            "// user comment\n{\n  \"mcp\": {\n    \"my-local\": { \"type\": \"local\", \"command\": [\"node\", \"srv.js\"] }\n  }\n}\n",
        )
        .unwrap();
        let oc_list = list_agent_mcp_servers(&home, "opencode", Some("global"), None, None).unwrap();
        assert_eq!(oc_list.servers.len(), 1);
        assert_eq!(oc_list.servers[0].command.as_deref(), Some("node"));

        // 3. Corrupt JSON file must refuse write!
        fs::write(home.join(".claude.json"), "{ invalid json !!!").unwrap();
        let corrupt_res = upsert_agent_mcp_server(
            &home,
            &backups,
            &AgentMcpUpsertInput {
                agent_id: "claude-code".into(),
                scope: Some("global".into()),
                project_dir: None,
                server_key: "other".into(),
                transport: Some("stdio".into()),
                command: Some("echo".into()),
                args: vec![],
                url: None,
                env: BTreeMap::new(),
                headers: BTreeMap::new(),
                enabled: Some(true),
                preview_only: false,
                patch_mode: false,
                set_args: None,
                set_env: None,
                set_headers: None,
                clear_fields: vec![],
                expected_sha256: None,
            },
            None,
        );
        assert!(corrupt_res.is_err());
    }

    #[test]
    fn sessions_metadata_list_rejects_traversal_and_symlinks_and_quarantines_recoverably() {
        let tmp = TmpDir::new("sess");
        let home = tmp.0.join("home");
        let qroot = tmp.0.join("quarantine");
        let sess_root = home.join(".claude/projects/proj-a");
        fs::create_dir_all(&sess_root).unwrap();
        fs::write(sess_root.join("alpha.jsonl"), "{\"line\":1}\n").unwrap();
        fs::write(sess_root.join("beta.jsonl"), "{\"line\":222222222}\n").unwrap();
        // Outside file + symlink inside session root pointing outside (must be ignored & rejected!).
        let outside = tmp.0.join("outside.jsonl");
        fs::write(&outside, "DO NOT DELETE").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside, sess_root.join("escape.jsonl")).unwrap();

        let listed = list_agent_sessions(&home, "claude-code", Some("beta"), Some("size_desc"), Some(20), None).unwrap();
        assert!(listed.supported && listed.cleanup_supported);
        assert_eq!(listed.sessions.len(), 1);
        assert_eq!(listed.sessions[0].file_name, "beta.jsonl");

        // All sessions listing must exclude symlink `escape.jsonl`.
        let all_listed = list_agent_sessions(&home, "claude-code", None, Some("name_asc"), Some(20), None).unwrap();
        assert_eq!(all_listed.sessions.len(), 2);
        assert!(all_listed.sessions.iter().all(|s| s.file_name != "escape.jsonl"));

        // Path traversal & symlink cleanup must be rejected!
        assert!(cleanup_agent_sessions(&home, &qroot, "claude-code", &["../outside.jsonl".into()], None).is_err());
        #[cfg(unix)]
        assert!(cleanup_agent_sessions(&home, &qroot, "claude-code", &["proj-a/escape.jsonl".into()], None).is_err());
        assert!(outside.is_file());

        // Valid cleanup moves file to recoverable quarantine with manifest!
        let cleaned = cleanup_agent_sessions(&home, &qroot, "claude-code", &["proj-a/alpha.jsonl".into()], None).unwrap();
        assert_eq!(cleaned["moved_count"], 1);
        assert!(!sess_root.join("alpha.jsonl").exists());
        let manifest_path = PathBuf::from(cleaned["manifest_path"].as_str().unwrap());
        assert!(manifest_path.is_file());

        // SQLite/GUI Agent (`cursor`) degrades gracefully as unsupported.
        let cur = list_agent_sessions(&home, "cursor", None, None, None, None).unwrap();
        assert!(!cur.supported && !cur.cleanup_supported);
        assert!(cur.unsupported_reason.is_some());
    }

    #[test]
    fn t2_7_mcp_lossless_patch_evidence_concurrency_and_skill_conflict() {
        assert_eq!(
            sha256_hex_str(""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex_str("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );

        let tmp = TmpDir::new("t2-7-lossless");
        let home = tmp.0.join("home");
        let backups = tmp.0.join("backups");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&backups).unwrap();

        // Exact evidence fixture from docs/07-business/evidence/mcp-before.json
        let evidence_before = r#"{
  "userCustomSetting": { "keep": true },
  "mcpServers": {
    "existing": {
      "command": "synthetic-server",
      "args": ["--label", "value with spaces"],
      "env": { "KEEP": "synthetic" },
      "headers": { "X-Test": "synthetic" }
    }
  }
}"#;
        let cfg_path = home.join(".claude.json");
        fs::write(&cfg_path, evidence_before).unwrap();

        // 1. Unchanged patch_mode save produces 0 diff and preserves file byte-for-byte!
        let noop_preview = upsert_agent_mcp_server(
            &home,
            &backups,
            &AgentMcpUpsertInput {
                agent_id: "claude-code".into(),
                scope: Some("global".into()),
                project_dir: None,
                server_key: "existing".into(),
                transport: None,
                command: None,
                args: vec![],
                url: None,
                env: BTreeMap::new(),
                headers: BTreeMap::new(),
                enabled: None,
                preview_only: true,
                patch_mode: true,
                set_args: None,
                set_env: None,
                set_headers: None,
                clear_fields: vec![],
                expected_sha256: None,
            },
            None,
        )
        .unwrap();
        assert_eq!(noop_preview.diff_preview, "(no changes)");
        assert_eq!(noop_preview.file_sha256, sha256_hex_str(evidence_before));

        // 2. Patch ONLY env without touching args or headers -> args with spaces, headers, and userCustomSetting survive!
        let env_preview = upsert_agent_mcp_server(
            &home,
            &backups,
            &AgentMcpUpsertInput {
                agent_id: "claude-code".into(),
                scope: Some("global".into()),
                project_dir: None,
                server_key: "existing".into(),
                transport: None,
                command: None,
                args: vec![],
                url: None,
                env: BTreeMap::new(),
                headers: BTreeMap::new(),
                enabled: None,
                preview_only: true,
                patch_mode: true,
                set_args: None,
                set_env: Some(BTreeMap::from([
                    ("KEEP".into(), "synthetic".into()),
                    ("ADDED".into(), "yes".into()),
                ])),
                set_headers: None,
                clear_fields: vec![],
                expected_sha256: None,
            },
            None,
        )
        .unwrap();
        assert!(!env_preview.applied);

        // 3. Stale expected_sha256 must fail with VERSION_CONFLICT!
        let stale_err = upsert_agent_mcp_server(
            &home,
            &backups,
            &AgentMcpUpsertInput {
                agent_id: "claude-code".into(),
                scope: Some("global".into()),
                project_dir: None,
                server_key: "existing".into(),
                transport: None,
                command: None,
                args: vec![],
                url: None,
                env: BTreeMap::new(),
                headers: BTreeMap::new(),
                enabled: None,
                preview_only: false,
                patch_mode: true,
                set_args: None,
                set_env: Some(BTreeMap::from([("KEEP".into(), "synthetic".into())])),
                set_headers: None,
                clear_fields: vec![],
                expected_sha256: Some("0000000000000000000000000000000000000000000000000000000000000000".into()),
            },
            None,
        )
        .unwrap_err();
        assert!(stale_err.starts_with("VERSION_CONFLICT:"), "{stale_err}");

        // 4. Apply with matching expected_sha256 succeeds and preserves args/headers/userCustomSetting!
        let applied = upsert_agent_mcp_server(
            &home,
            &backups,
            &AgentMcpUpsertInput {
                agent_id: "claude-code".into(),
                scope: Some("global".into()),
                project_dir: None,
                server_key: "existing".into(),
                transport: None,
                command: None,
                args: vec![],
                url: None,
                env: BTreeMap::new(),
                headers: BTreeMap::new(),
                enabled: None,
                preview_only: false,
                patch_mode: true,
                set_args: None,
                set_env: Some(BTreeMap::from([
                    ("KEEP".into(), "synthetic".into()),
                    ("ADDED".into(), "yes".into()),
                ])),
                set_headers: None,
                clear_fields: vec![],
                expected_sha256: Some(env_preview.file_sha256.clone()),
            },
            None,
        )
        .unwrap();
        assert!(applied.applied && applied.backup_created);
        let parsed: JsonValue =
            serde_json::from_str(&fs::read_to_string(&cfg_path).unwrap()).unwrap();
        assert_eq!(parsed["userCustomSetting"]["keep"], true);
        assert_eq!(
            parsed["mcpServers"]["existing"]["args"],
            json!(["--label", "value with spaces"])
        );
        assert_eq!(
            parsed["mcpServers"]["existing"]["headers"]["X-Test"],
            "synthetic"
        );
        assert_eq!(parsed["mcpServers"]["existing"]["env"]["ADDED"], "yes");

        // 5. Delete preview + stale sha256 conflict + valid delete apply!
        let del_prev = delete_agent_mcp_server(
            &home,
            &backups,
            "claude-code",
            Some("global"),
            None,
            "existing",
            true,
            None,
            None,
        )
        .unwrap();
        assert!(!del_prev.applied);
        assert!(del_prev.diff_preview.contains("-"));
        let del_conflict = delete_agent_mcp_server(
            &home,
            &backups,
            "claude-code",
            Some("global"),
            None,
            "existing",
            false,
            Some("deadbeef"),
            None,
        )
        .unwrap_err();
        assert!(del_conflict.starts_with("VERSION_CONFLICT:"));
        let del_ok = delete_agent_mcp_server(
            &home,
            &backups,
            "claude-code",
            Some("global"),
            None,
            "existing",
            false,
            Some(&del_prev.file_sha256),
            None,
        )
        .unwrap();
        assert!(del_ok.applied && del_ok.backup_created);

        // 6. Skill duplicate confirmation -> conflict (no silent overwrite) -> overwrite creates backup -> rename works!
        let s1 = install_single_agent_skill_with_policy(
            &home,
            &backups,
            "claude-code",
            "audit-skill",
            "# V1\n",
            None,
            None,
            None,
        )
        .unwrap();
        assert!(s1.ok && !s1.conflict);

        let dup = install_single_agent_skill_with_policy(
            &home,
            &backups,
            "claude-code",
            "audit-skill",
            "# V2\n",
            None,
            None,
            None,
        )
        .unwrap();
        assert!(!dup.ok && dup.conflict);
        assert_eq!(dup.existing_content.as_deref(), Some("# V1\n"));
        assert_eq!(dup.proposed_content.as_deref(), Some("# V2\n"));
        // File on disk must STILL be V1!
        assert_eq!(
            fs::read_to_string(home.join(".claude/skills/audit-skill/SKILL.md")).unwrap(),
            "# V1\n"
        );

        let renamed = install_single_agent_skill_with_policy(
            &home,
            &backups,
            "claude-code",
            "audit-skill",
            "# V2\n",
            Some("rename"),
            Some("audit-skill-v2"),
            None,
        )
        .unwrap();
        assert!(renamed.ok && !renamed.conflict);
        assert_eq!(
            fs::read_to_string(home.join(".claude/skills/audit-skill-v2/SKILL.md")).unwrap(),
            "# V2\n"
        );

        let overwritten = install_single_agent_skill_with_policy(
            &home,
            &backups,
            "claude-code",
            "audit-skill",
            "# V3\n",
            Some("overwrite"),
            None,
            None,
        )
        .unwrap();
        assert!(overwritten.ok && overwritten.backup_created);
        assert_eq!(
            fs::read_to_string(home.join(".claude/skills/audit-skill/SKILL.md")).unwrap(),
            "# V3\n"
        );
    }

    #[test]
    fn t5_7_sessions_filter_and_sort_past_2000_files_without_reading_bodies() {
        let tmp = std::env::temp_dir().join(format!(
            "wpmmcc-t5-7-sess-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let sess_dir = tmp.join(".claude/projects/demo-proj");
        fs::create_dir_all(&sess_dir).unwrap();

        // Create 2000 older session files + 1 newest file (`zzz-newest-2001.jsonl`)!
        for i in 0..2000u32 {
            let p = sess_dir.join(format!("sess_{i:04}.jsonl"));
            fs::write(&p, b"").unwrap();
        }
        // Sleep slightly (or bump mtime explicitly via write after small wait) so #2001 is strictly newest
        std::thread::sleep(std::time::Duration::from_millis(25));
        let newest_path = sess_dir.join("zzz-newest-2001.jsonl");
        fs::write(&newest_path, b"not-parsed-secret-body").unwrap();

        let res = list_agent_sessions(&tmp, "claude-code", None, Some("modified_desc"), Some(20), None)
            .expect("list_agent_sessions must succeed");
        assert!(res.supported);
        assert_eq!(res.total_files, 2001, "must scan past 2000 files before truncating");
        assert_eq!(res.sessions.len(), 20);
        assert_eq!(
            res.sessions[0].file_name, "zzz-newest-2001.jsonl",
            "newest 2001st session file must sort FIRST before pagination"
        );

        let filtered = list_agent_sessions(
            &tmp,
            "claude-code",
            Some("newest-2001"),
            Some("modified_desc"),
            Some(10),
            None,
        )
        .unwrap();
        assert_eq!(filtered.total_files, 1);
        assert_eq!(filtered.sessions[0].file_name, "zzz-newest-2001.jsonl");
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn t5_7_canonical_detection_states_and_project_scope_never_writes_global() {
        assert_eq!(normalize_agent_detection_state("not_detected", false), "not_installed");
        assert_eq!(normalize_agent_detection_state("not_installed", false), "not_installed");
        assert_eq!(normalize_agent_detection_state("installed_not_connected", true), "installed_unconfigured");
        assert_eq!(normalize_agent_detection_state("connected_needs_update", true), "installed_unconfigured");
        assert_eq!(normalize_agent_detection_state("connected_healthy", true), "ready");
        assert_eq!(normalize_agent_detection_state("guided_manual_ready", true), "ready");
        assert_eq!(normalize_agent_detection_state("detect_failed", false), "detect_failed");
        assert_eq!(normalize_agent_detection_state("detect_failed", true), "detect_failed");

        // Project-scope skill install for a global-only tool (`claude-desktop`) MUST fail
        // and MUST NOT write anything to the global home directory!
        let home = std::env::temp_dir().join(format!(
            "wpmmcc-t5-7-home-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let proj = std::env::temp_dir().join(format!(
            "wpmmcc-t5-7-proj-{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&proj).unwrap();
        let backups = home.join("backups");
        fs::create_dir_all(&backups).unwrap();
        let err = install_single_agent_skill_with_scope_and_policy(
            &home,
            Some(&proj),
            &backups,
            "claude-desktop",
            "project",
            "proj-only-skill",
            "# Test\n",
            Some("overwrite"),
            None,
            None,
        )
        .unwrap_err();
        assert!(err.contains("不支持项目级"), "unexpected error: {err}");
        // Verify nothing leaked into global home dir
        assert!(!home.join(".claude").exists());
        let _ = fs::remove_dir_all(&home);
        let _ = fs::remove_dir_all(&proj);
    }
}
