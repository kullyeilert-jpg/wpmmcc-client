//! Channel project publishing, revisions, working copies, runtime sync and export (`docs/02` §4, `docs/05` D14–D17).

use super::*;
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use wpmmcc_protocol::{
    ChannelProjectPublication, ChannelProjectRevision, LocalProjectChannelLink,
    ProjectPublicationSourceKind, ProjectPublicationStatus, ProjectSnapshotFile,
    ProjectSnapshotManifest, WorkingCopyChannelOrigin, WpmmccProject,
};

const SNAPSHOT_SCHEMA_VERSION: u32 = 1;
const SNAPSHOT_SYNTHETIC_FILE: &str = "wpmmcc-project.json";
const RUNTIME_CACHE_MARKER: &str = ".wpmmcc-runtime-cache.json";
const MAX_PROJECT_PUBLICATION_JSON_BYTES: usize = 90 << 20;

#[derive(Clone)]
pub(super) struct ChannelConn {
    pub ws: FadeWorkspace,
    pub org_url: String,
    pub token: String,
    pub pubkey: Option<String>,
}

pub(super) struct ProjectSnapshotBuild {
    pub bytes: Vec<u8>,
    pub sha256: String,
    pub manifest: ProjectSnapshotManifest,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct PendingChannelPublication {
    local_project_id: String,
    channel_workspace_id: String,
    channel_project_id: String,
    publication_id: String,
    submitted_by_member_id: String,
    base_revision: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct ChannelProjectDestination {
    pub path: PathBuf,
    pub expected_parent: PathBuf,
    pub source_app_id: Option<String>,
    pub source_version: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct PendingChannelProjectCreation {
    pub publication_id: String,
    pub project_id: String,
    pub submitted_by_member_id: String,
    pub source_kind: ProjectPublicationSourceKind,
    pub archive_sha256: String,
    pub destination: ChannelProjectDestination,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub idempotency_key: Option<String>,
    #[serde(default)]
    pub submitted_at: Option<String>,
    #[serde(default)]
    pub sync_error: Option<String>,
}

/// Computes the 4 independent channel project lifecycle states (`T2-2`, REQ-13 rule 3–4 / §9.3).
pub(crate) fn compute_channel_project_four_states(
    device: Option<&wpmmcc_protocol::FadeDeviceRecord>,
    mg: Option<&FadeOrgMemberGrant>,
    approved: bool,
    remote_only: bool,
    local_synced: bool,
    sync_error: Option<&str>,
) -> Value {
    if !approved {
        return json!({
            "approved": false,
            "approved_reason": "pending_review",
            "source_readable": false,
            "source_readable_reason": "pending_review",
            "local_synced": false,
            "local_synced_reason": "pending_review",
            "local_runnable": false,
            "local_runnable_reason": "pending_review",
        });
    }
    let has_source_read = mg.is_some_and(|g| g.has_action(FadeAction::ProjectSourceRead));
    let (source_readable, source_readable_reason) = if remote_only {
        (false, "project_remote_only")
    } else if !has_source_read {
        (false, "missing_project_source_read")
    } else {
        (true, "ok")
    };

    let (synced_flag, synced_reason) = if local_synced {
        (true, "ok".to_string())
    } else if let Some(err) = sync_error.filter(|s| !s.trim().is_empty()) {
        (false, format!("sync_failed:{err}"))
    } else if !source_readable {
        (false, source_readable_reason.to_string())
    } else {
        (false, "not_synced".to_string())
    };

    let has_local_exec = mg.is_some_and(|g| g.has_action(FadeAction::LocalRuntimeExec));
    let device_exec_ok = device.is_none_or(|d| d.local_exec_authorized);
    let (local_runnable, local_runnable_reason) = if !synced_flag {
        (false, "not_synced")
    } else if !has_local_exec {
        (false, "missing_local_runtime_exec")
    } else if !device_exec_ok {
        (false, "device_local_exec_disabled")
    } else {
        (true, "ok")
    };

    json!({
        "approved": true,
        "approved_reason": "ok",
        "source_readable": source_readable,
        "source_readable_reason": source_readable_reason,
        "local_synced": synced_flag,
        "local_synced_reason": synced_reason,
        "local_runnable": local_runnable,
        "local_runnable_reason": local_runnable_reason,
    })
}

pub(super) fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

pub(super) fn normalize_channel_conn(
    reg: &PersistedFadeRegistry,
    workspace_id: &str,
) -> Result<ChannelConn, CommandError> {
    let ws_id = workspace_id.trim();
    let ws = reg
        .workspaces
        .iter()
        .find(|w| w.workspace_id == ws_id)
        .cloned()
        .ok_or_else(|| fade_err(ErrorCode::AuthScopeViolation, format!("频道工作空间 `{ws_id}` 不存在或未连接"), "请先连接频道后再操作。"))?;
    if ws.workspace_type != FadeWorkspaceType::Organization {
        return Err(fade_err(
            ErrorCode::AuthScopeViolation,
            "该操作仅支持频道工作空间",
            "请切换到已连接的频道工作空间。",
        ));
    }
    let org_url = ws
        .org_server_url
        .as_deref()
        .map(CommandBus::normalize_org_server_url)
        .transpose()?
        .ok_or_else(|| fade_err(ErrorCode::AuthScopeViolation, "频道未配置服务地址", "请重新连接频道。"))?;
    let token = reg
        .org_tokens
        .get(ws_id)
        .cloned()
        .filter(|t| !t.trim().is_empty())
        .ok_or_else(|| {
            fade_err(
                ErrorCode::AuthScopeViolation,
                format!("频道工作空间 `{ws_id}` 缺少登录凭据"),
                "请重新登录频道或刷新策略同步。",
            )
        })?;
    let pubkey = reg.org_pubkeys.get(ws_id).cloned();
    Ok(ChannelConn { ws, org_url, token, pubkey })
}

fn http_error_from_value(status: u16, body: &Value, fallback: &str) -> CommandError {
    let code_str = body
        .get("code")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let message = body
        .get("error")
        .and_then(Value::as_str)
        .unwrap_or(fallback)
        .to_string();
    let code = match code_str.as_str() {
        "REVISION_STALE" | "REVISION_CONFLICT" | "PUBLICATION_NOT_PENDING"
        | "REVISION_ALREADY_CURRENT" | "RUNTIME_BINDING_REVOKED" | "ROLE_IN_USE" => {
            ErrorCode::VersionConflict
        }
        "PROJECT_REMOTE_ONLY_ENFORCED" | "ORG_PROJECT_SCOPE_DENIED" | "PUBLICATION_SCOPE_DENIED"
        | "ORG_LOCAL_EXEC_DEVICE_DENIED" | "ORG_PROJECT_REVISION_MISMATCH"
        | "ORG_PROJECT_REVISION_NOT_AVAILABLE" => ErrorCode::AuthScopeViolation,
        "PROJECT_NOT_FOUND" | "PUBLICATION_NOT_FOUND" | "RUNTIME_BINDING_NOT_FOUND"
        | "ORG_PROJECT_NOT_FOUND" => ErrorCode::ProjectNotFound,
        "PROJECT_SYMLINK_REJECTED" | "PROJECT_PATH_TRAVERSAL"
        | "PROJECT_ARCHIVE_SENSITIVE_FILE_REJECTED" | "ARCHIVE_SHA256_MISMATCH"
        | "ARCHIVE_REQUIRED" | "BASE_REVISION_REQUIRED" | "INVALID_SNAPSHOT_MANIFEST" => {
            ErrorCode::ValidationFailed
        }
        _ => match status {
            401 | 403 => ErrorCode::AuthScopeViolation,
            404 => ErrorCode::ProjectNotFound,
            409 => ErrorCode::VersionConflict,
            400 | 413 | 422 => ErrorCode::ValidationFailed,
            500..=599 => ErrorCode::EnvUnavailable,
            _ => ErrorCode::ValidationFailed,
        },
    };
    fade_err(
        code,
        format!(
            "{}{}",
            if code_str.is_empty() { String::new() } else { format!("[{code_str}] ") },
            message
        ),
        "请检查频道连接、授权状态与请求内容后重试。",
    )
}

pub(super) async fn channel_send_json(
    conn: &ChannelConn,
    method: reqwest::Method,
    path: &str,
    body: Option<&Value>,
) -> Result<Value, CommandError> {
    let client = CommandBus::build_org_http_client(&conn.org_url, 60)?;
    let url = format!("{}{}", conn.org_url, path);
    let mut req = client
        .request(method.clone(), &url)
        .bearer_auth(&conn.token);
    if let Some(b) = body {
        if method == reqwest::Method::POST && path == "/v1/channel/project-publications" {
            let encoded = serde_json::to_vec(b).map_err(|e| {
                fade_err(
                    ErrorCode::InvalidParams,
                    format!("编码项目发布请求失败: {e}"),
                    "",
                )
            })?;
            if encoded.len() > MAX_PROJECT_PUBLICATION_JSON_BYTES {
                return Err(fade_err(
                    ErrorCode::ValidationFailed,
                    format!(
                        "项目发布 JSON 请求超过上限 {MAX_PROJECT_PUBLICATION_JSON_BYTES} bytes"
                    ),
                    "请缩减快照或提交说明后重试。",
                ));
            }
            req = req
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(encoded);
        } else {
            req = req.json(b);
        }
    }
    let resp = req.send().await.map_err(|e| {
        fade_err(
            ErrorCode::EnvUnavailable,
            format!("频道服务请求失败 ({method} {path}): {e}"),
            "请检查频道服务是否可达，稍后重试。",
        )
    })?;
    let status = resp.status().as_u16();
    let text = resp.text().await.unwrap_or_default();
    let parsed: Value = serde_json::from_str(&text).unwrap_or_else(|_| json!({}));
    if !(200..300).contains(&status) {
        return Err(http_error_from_value(status, &parsed, &text));
    }
    if parsed.is_object() {
        Ok(parsed)
    } else {
        Err(fade_err(
            ErrorCode::EnvUnavailable,
            format!("频道服务返回了非预期响应 ({method} {path})"),
            "请确认频道服务版本与客户端匹配。",
        ))
    }
}

pub(super) async fn channel_get_json(conn: &ChannelConn, path: &str) -> Result<Value, CommandError> {
    channel_send_json(conn, reqwest::Method::GET, path, None).await
}

pub(super) async fn channel_post_json(
    conn: &ChannelConn,
    path: &str,
    body: &Value,
) -> Result<Value, CommandError> {
    channel_send_json(conn, reqwest::Method::POST, path, Some(body)).await
}

async fn channel_get_bytes(
    conn: &ChannelConn,
    path: &str,
) -> Result<(Vec<u8>, Option<String>), CommandError> {
    let client = CommandBus::build_org_http_client(&conn.org_url, 120)?;
    let url = format!("{}{}", conn.org_url, path);
    let mut resp = client
        .get(&url)
        .bearer_auth(&conn.token)
        .send()
        .await
        .map_err(|e| {
            fade_err(
                ErrorCode::EnvUnavailable,
                format!("下载频道项目归档失败 ({path}): {e}"),
                "请检查频道连接后重试。",
            )
        })?;
    let status = resp.status().as_u16();
    let content_sha = resp
        .headers()
        .get("x-wpmmcc-artifact-sha256")
        .or_else(|| resp.headers().get("x-content-sha256"))
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_ascii_lowercase());
    let content_type = resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    let too_large = || {
        fade_err(
            ErrorCode::ValidationFailed,
            format!("频道项目归档超过上限 {MAX_EXTRACT_ARCHIVE_COMPRESSED_BYTES} bytes"),
            "",
        )
    };
    if resp
        .content_length()
        .is_some_and(|size| size > MAX_EXTRACT_ARCHIVE_COMPRESSED_BYTES)
    {
        return Err(too_large());
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|_| {
        fade_err(
            ErrorCode::EnvUnavailable,
            "频道项目归档下载中断",
            "请稍后重试。",
        )
    })? {
        if (bytes.len().saturating_add(chunk.len()) as u64) > MAX_EXTRACT_ARCHIVE_COMPRESSED_BYTES {
            return Err(too_large());
        }
        bytes.extend_from_slice(&chunk);
    }
    if !(200..300).contains(&status) {
        let parsed: Value = serde_json::from_slice(&bytes).unwrap_or_else(|_| json!({}));
        return Err(http_error_from_value(
            status,
            &parsed,
            &String::from_utf8_lossy(&bytes),
        ));
    }
    if content_type.contains("application/json") {
        let parsed: Value = serde_json::from_slice(&bytes).unwrap_or_else(|_| json!({}));
        if parsed.get("ok").and_then(Value::as_bool) == Some(false) {
            return Err(http_error_from_value(
                status,
                &parsed,
                "频道项目归档下载被拒绝",
            ));
        }
        return Err(fade_err(
            ErrorCode::EnvUnavailable,
            "频道项目归档响应为 JSON 而非归档字节流",
            "请确认频道服务已升级到支持修订归档的版本。",
        ));
    }
    Ok((bytes, content_sha))
}

async fn fetch_channel_projects(
    conn: &ChannelConn,
) -> Result<Vec<(FadeAssetEnvelope, u32, String)>, CommandError> {
    let res = channel_get_json(conn, "/v1/channel/projects").await?;
    let items = res
        .get("projects")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut out = Vec::new();
    for item in items {
        let env_val = item.get("envelope").cloned().unwrap_or_else(|| item.clone());
        let Ok(env) = serde_json::from_value::<FadeAssetEnvelope>(env_val) else {
            continue;
        };
        let current_revision = item
            .get("current_revision")
            .and_then(Value::as_u64)
            .unwrap_or(0) as u32;
        let creation_source = item
            .get("creation_source")
            .and_then(Value::as_str)
            .unwrap_or("channel_blank")
            .to_string();
        out.push((env, current_revision, creation_source));
    }
    Ok(out)
}

pub(super) async fn fetch_channel_project(
    conn: &ChannelConn,
    project_id: &str,
) -> Result<(FadeAssetEnvelope, u32, String), CommandError> {
    let projects = fetch_channel_projects(conn).await?;
    projects
        .into_iter()
        .find(|(env, _, _)| env.asset_id == project_id)
        .ok_or_else(|| {
            fade_err(
                ErrorCode::ProjectNotFound,
                format!("频道项目 `{project_id}` 不存在或当前成员未获授权"),
                "请刷新频道项目列表或确认项目授权范围。",
            )
        })
}

async fn fetch_channel_revisions(
    conn: &ChannelConn,
    project_id: &str,
) -> Result<Vec<ChannelProjectRevision>, CommandError> {
    let res = channel_get_json(
        conn,
        &format!("/v1/channel/projects/{project_id}/revisions"),
    )
    .await?;
    let items = res
        .get("revisions")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    Ok(items
        .into_iter()
        .filter_map(|v| serde_json::from_value::<ChannelProjectRevision>(v).ok())
        .collect())
}

async fn download_revision_bytes(
    conn: &ChannelConn,
    project_id: &str,
    revision: &ChannelProjectRevision,
) -> Result<Vec<u8>, CommandError> {
    let (bytes, header_sha) = channel_get_bytes(
        conn,
        &format!(
            "/v1/channel/projects/{project_id}/revisions/{}/archive",
            revision.revision
        ),
    )
    .await?;
    let actual_sha = sha256_hex(&bytes);
    if !revision.archive_sha256.is_empty() && actual_sha != revision.archive_sha256.to_ascii_lowercase() {
        return Err(fade_err(
            ErrorCode::ValidationFailed,
            format!(
                "频道修订归档校验失败: 期望 {} 实际 {}",
                revision.archive_sha256, actual_sha
            ),
            "归档可能在传输中被篡改或损坏，已拒绝写入本地。",
        ));
    }
    if let Some(h) = header_sha
        && h != actual_sha
    {
        return Err(fade_err(
            ErrorCode::ValidationFailed,
            format!("频道修订归档响应头校验失败: 期望 {h} 实际 {actual_sha}"),
            "归档可能在传输中被篡改或损坏，已拒绝写入本地。",
        ));
    }
    Ok(bytes)
}

fn sanitize_relative_path(path: &Path) -> Option<String> {
    let mut parts = Vec::new();
    for comp in path.components() {
        match comp {
            std::path::Component::Normal(p) => parts.push(p.to_string_lossy().to_string()),
            std::path::Component::CurDir => {}
            _ => return None,
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

fn excluded_dir_name(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        ".git"
            | "node_modules"
            | "target"
            | ".wpmmcc-dev"
            | ".next"
            | ".nuxt"
            | ".turbo"
            | ".cache"
            | "__pycache__"
            | ".venv"
            | "venv"
            | ".idea"
            | ".gradle"
            | ".dart_tool"
            | "Pods"
    )
}

fn excluded_file_name(rel: &str, name: &str) -> bool {
    if matches!(
        name,
        ".DS_Store" | "Thumbs.db" | ".npmrc" | ".netrc" | "id_rsa" | "id_ed25519"
    ) {
        return true;
    }
    let lower = name.to_ascii_lowercase();
    if lower == ".env" {
        return true;
    }
    if let Some(suffix) = lower.strip_prefix(".env.")
        && !matches!(suffix, "example" | "sample" | "template" | "dist")
    {
        return true;
    }
    if lower.ends_with(".pem")
        || lower.ends_with(".key")
        || lower.ends_with(".p12")
        || lower.ends_with(".pfx")
        || lower.ends_with(".jks")
    {
        return true;
    }
    if matches!(lower.as_str(), "credentials.json" | "id_rsa" | "id_ed25519")
        || lower.starts_with("service-account") && lower.ends_with(".json")
    {
        return true;
    }
    let _ = rel;
    false
}

struct SnapshotSourceFile {
    relative_path: String,
    path: PathBuf,
    mode: u32,
}

fn snapshot_file_mode(metadata: &fs::Metadata) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o111 != 0 {
            return 0o755;
        }
    }
    let _ = metadata;
    0o644
}

fn collect_snapshot_files(
    root: &Path,
) -> Result<(Vec<SnapshotSourceFile>, Vec<String>), CommandError> {
    let mut files = Vec::new();
    let mut excluded = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let mut entries: Vec<_> = fs::read_dir(&dir)
            .map_err(|e| fade_err(ErrorCode::InternalError, format!("读取项目目录失败: {e}"), ""))?
            .filter_map(Result::ok)
            .collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let path = entry.path();
            let rel = match path.strip_prefix(root).ok().and_then(sanitize_relative_path) {
                Some(v) => v,
                None => {
                    excluded.push(path.to_string_lossy().to_string());
                    continue;
                }
            };
            let name = entry.file_name().to_string_lossy().to_string();
            let meta = match fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(_) => continue,
            };
            if meta.file_type().is_symlink() {
                excluded.push(rel);
                continue;
            }
            if meta.is_dir() {
                if excluded_dir_name(&name) {
                    excluded.push(format!("{rel}/"));
                } else {
                    stack.push(path);
                }
                continue;
            }
            if !meta.is_file() {
                excluded.push(rel);
                continue;
            }
            if excluded_file_name(&rel, &name) {
                excluded.push(rel);
                continue;
            }
            if files.len() >= MAX_EXTRACT_ARCHIVE_ENTRIES {
                return Err(fade_err(
                    ErrorCode::ValidationFailed,
                    format!("项目文件数量超过快照上限 {MAX_EXTRACT_ARCHIVE_ENTRIES}"),
                    "请将大体积生成物/依赖目录加入排除规则后再发布。",
                ));
            }
            files.push(SnapshotSourceFile {
                relative_path: rel,
                path,
                mode: snapshot_file_mode(&meta),
            });
        }
    }
    files.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
    excluded.sort();
    Ok((files, excluded))
}

fn read_snapshot_file(rel: &str, path: &Path) -> Result<Vec<u8>, CommandError> {
    let read_error = |e| {
        fade_err(
            ErrorCode::InternalError,
            format!("读取项目文件 `{rel}` 失败: {e}"),
            "",
        )
    };
    let mut bytes = Vec::new();
    fs::File::open(path)
        .map_err(read_error)?
        .take(MAX_EXTRACT_ARCHIVE_ENTRY_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(read_error)?;
    if bytes.len() as u64 > MAX_EXTRACT_ARCHIVE_ENTRY_BYTES {
        return Err(fade_err(
            ErrorCode::ValidationFailed,
            format!("项目文件 `{rel}` 超过单文件上限 {MAX_EXTRACT_ARCHIVE_ENTRY_BYTES} bytes"),
            "请排除大体积资源后再发布。",
        ));
    }
    Ok(bytes)
}

fn working_copy_manifest(
    root: &Path,
    local_id: &str,
    name: &str,
    created_at: &str,
) -> WpmmccProject {
    let mut manifest = crate::load_project(root).unwrap_or_else(|_| WpmmccProject {
        schema_version: "1.0".into(),
        project_id: local_id.into(),
        slug: local_id.into(),
        name: name.into(),
        profile: wpmmcc_protocol::ProjectProfile::Web,
        mode: wpmmcc_protocol::ProjectMode::DevLocal,
        governance_level: "soft_advisory".into(),
        created_at: created_at.into(),
        spec_frozen: false,
        code_baseline: None,
    });
    manifest.project_id = local_id.into();
    manifest.slug = local_id.into();
    manifest.name = name.into();
    manifest.created_at = created_at.into();
    manifest
}

fn published_files_match(expected: &Path, local: &Path) -> Result<bool, CommandError> {
    let (expected_files, _) = collect_snapshot_files(expected)?;
    let (local_files, _) = collect_snapshot_files(local)?;
    if expected_files.len() != local_files.len() {
        return Ok(false);
    }
    for (expected, local) in expected_files.iter().zip(&local_files) {
        if expected.relative_path != local.relative_path
            || expected.mode != local.mode
            || read_snapshot_file(&expected.relative_path, &expected.path)?
                != read_snapshot_file(&local.relative_path, &local.path)?
        {
            return Ok(false);
        }
    }
    Ok(true)
}

fn replaceable_directories(root: &Path) -> Result<Option<BTreeSet<PathBuf>>, CommandError> {
    let mut directories = BTreeSet::new();
    let mut stack = vec![root.to_owned()];
    let mut count = 0;
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(dir).map_err(working_copy_update_io)? {
            let entry = entry.map_err(working_copy_update_io)?;
            let path = entry.path();
            let relative = path.strip_prefix(root).expect("descendant");
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                return Ok(None);
            };
            let Some(normalized) = sanitize_relative_path(relative) else {
                return Ok(None);
            };
            let kind = entry.file_type().map_err(working_copy_update_io)?;
            count += 1;
            if count > MAX_EXTRACT_ARCHIVE_ENTRIES * 2 {
                return Ok(None);
            }
            if kind.is_dir() && !excluded_dir_name(&name) {
                directories.insert(relative.to_owned());
                stack.push(path);
            } else if !kind.is_file() || excluded_file_name(&normalized, &name) {
                return Ok(None);
            }
        }
    }
    Ok(Some(directories))
}

fn clean_working_copy(base: &Path, local: &Path) -> Result<bool, CommandError> {
    let (Some(base_dirs), Some(local_dirs)) = (
        replaceable_directories(base)?,
        replaceable_directories(local)?,
    ) else {
        return Ok(false);
    };
    Ok(base_dirs == local_dirs && published_files_match(base, local)?)
}

fn working_copy_update_io(err: std::io::Error) -> CommandError {
    fade_err(
        ErrorCode::InternalError,
        format!("工作副本文件事务失败: {err}"),
        "请保留原目录与事务恢复目录后重试。",
    )
}

fn working_copy_update_conflict() -> CommandError {
    fade_err(
        ErrorCode::VersionConflict,
        "本地工作副本与原基线不一致或含本地专用文件，未更新文件或基线",
        "请从频道项目创建另一份工作副本，并排核对后再提交。",
    )
}

fn working_copy_update_pending() -> CommandError {
    fade_err(
        ErrorCode::ResourceBusy,
        "工作副本有未完成的文件事务，暂不能发布",
        "请重新运行更新基线以恢复原工作副本。",
    )
}

fn stage_working_copy_revision(
    archive: &[u8],
    destination: &Path,
    record: &FadeProjectRecord,
) -> Result<WpmmccProject, CommandError> {
    extract_project_snapshot_into_dir(archive, destination)?;
    let manifest = working_copy_manifest(
        destination,
        &record.envelope.asset_id,
        &record.envelope.display_name,
        &record.envelope.created_at,
    );
    atomic_write_json(&destination.join("wpmmcc.json"), &manifest)
        .map_err(crate::pm_err_to_cmd_err)?;
    Ok(manifest)
}

fn update_path_exists(path: &Path) -> Result<bool, CommandError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        _ => Err(fade_err(
            ErrorCode::ResourceBusy,
            "工作副本路径不是普通目录，未移动文件",
            "",
        )),
    }
}

fn move_working_copy_dir(from: &Path, to: &Path) -> Result<(), CommandError> {
    if !update_path_exists(from)? || update_path_exists(to)? {
        return Err(fade_err(
            ErrorCode::ResourceBusy,
            "工作副本目录在更新时发生变化，未覆盖已有目录",
            "",
        ));
    }
    fs::rename(from, to).map_err(working_copy_update_io)
}

fn restore_working_copy_dirs(local: &Path, transaction: &Path) -> Result<(), CommandError> {
    let previous = transaction.join("previous");
    let next = transaction.join("next");
    if update_path_exists(&previous)? {
        if update_path_exists(local)? {
            // If a writer opened the replacement before the interruption, retain those edits too.
            move_working_copy_dir(local, &next)?;
        }
        move_working_copy_dir(&previous, local)?;
    } else if !update_path_exists(local)? || !update_path_exists(&next)? {
        return Err(fade_err(
            ErrorCode::ResourceBusy,
            "工作副本事务缺少恢复所需的目录，未自动覆盖文件",
            "",
        ));
    }
    Ok(())
}

const FROZEN_SNAPSHOT_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct FrozenProjectSnapshot {
    schema_version: u32,
    snapshot_id: String,
    source_workspace_id: String,
    local_project_id: String,
    display_name: String,
    archive_sha256: String,
    archive_size_bytes: u64,
    manifest: ProjectSnapshotManifest,
    created_at: String,
}

fn validate_frozen_snapshot_id(raw: &str) -> Result<String, CommandError> {
    let trimmed = raw.trim();
    let valid = trimmed.strip_prefix("snap_").is_some_and(|rest| {
        rest.len() == 32 && rest.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    });
    if !valid {
        return Err(fade_err(
            ErrorCode::ValidationFailed,
            "发布快照标识无效",
            "请重新预览项目快照后再提交。",
        ));
    }
    Ok(trimmed.to_string())
}

fn remove_frozen_snapshot_files(dir: &Path, id: &str) {
    let _ = fs::remove_file(dir.join(format!("{id}.json")));
    let _ = fs::remove_file(dir.join(format!("{id}.tar.gz")));
}

impl CommandBus {
    fn frozen_snapshot_dir(&self) -> PathBuf {
        self.fade_root_dir().join("publish-previews")
    }

    fn save_frozen_snapshot(
        &self,
        record: &FrozenProjectSnapshot,
        bytes: &[u8],
    ) -> Result<(), CommandError> {
        let id = validate_frozen_snapshot_id(&record.snapshot_id)?;
        let dir = self.frozen_snapshot_dir();
        fs::create_dir_all(&dir).map_err(|e| {
            fade_err(
                ErrorCode::InternalError,
                format!("创建发布快照缓存目录失败: {e}"),
                "",
            )
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
        }
        let archive_tmp = dir.join(format!(".{id}.bytes.{}", Uuid::new_v4().simple()));
        fs::write(&archive_tmp, bytes).map_err(|e| {
            fade_err(
                ErrorCode::InternalError,
                format!("写入冻结项目快照失败: {e}"),
                "",
            )
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&archive_tmp, fs::Permissions::from_mode(0o600));
        }
        if let Err(e) = fs::rename(&archive_tmp, dir.join(format!("{id}.tar.gz"))) {
            let _ = fs::remove_file(&archive_tmp);
            return Err(fade_err(
                ErrorCode::InternalError,
                format!("保存冻结项目快照失败: {e}"),
                "",
            ));
        }
        let meta_path = dir.join(format!("{id}.json"));
        if let Err(e) = atomic_write_json(&meta_path, record) {
            remove_frozen_snapshot_files(&dir, &id);
            return Err(fade_err(
                ErrorCode::InternalError,
                format!("保存冻结快照清单失败: {e}"),
                "",
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&meta_path, fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }

    fn load_frozen_snapshot(
        &self,
        raw_id: &str,
    ) -> Result<(FrozenProjectSnapshot, Vec<u8>), CommandError> {
        let id = validate_frozen_snapshot_id(raw_id)?;
        let dir = self.frozen_snapshot_dir();
        let meta_path = dir.join(format!("{id}.json"));
        let archive_path = dir.join(format!("{id}.tar.gz"));
        let meta_raw = fs::read_to_string(&meta_path).map_err(|_| {
            fade_err(
                ErrorCode::ValidationFailed,
                format!("冻结项目快照 `{id}` 不存在或已失效"),
                "请重新预览项目快照后再提交。",
            )
        })?;
        let record: FrozenProjectSnapshot = serde_json::from_str(&meta_raw).map_err(|e| {
            fade_err(
                ErrorCode::ValidationFailed,
                format!("冻结项目快照清单损坏: {e}"),
                "请重新预览项目快照后再提交。",
            )
        })?;
        if record.schema_version != FROZEN_SNAPSHOT_SCHEMA_VERSION || record.snapshot_id != id {
            return Err(fade_err(
                ErrorCode::ValidationFailed,
                "冻结项目快照版本或标识不匹配",
                "请重新预览项目快照后再提交。",
            ));
        }
        let bytes = fs::read(&archive_path).map_err(|_| {
            fade_err(
                ErrorCode::ValidationFailed,
                format!("冻结项目快照 `{id}` 的归档文件缺失"),
                "请重新预览项目快照后再提交。",
            )
        })?;
        let actual_sha = sha256_hex(&bytes);
        if bytes.len() as u64 != record.archive_size_bytes
            || !actual_sha.eq_ignore_ascii_case(&record.archive_sha256)
        {
            return Err(fade_err(
                ErrorCode::ValidationFailed,
                format!("冻结项目快照 `{id}` 的归档内容与清单摘要不一致"),
                "请重新预览项目快照后再提交。",
            ));
        }
        Ok((record, bytes))
    }
}

pub(super) fn build_project_snapshot(
    project_dir: &Path,
    source_project_id: &str,
    display_name: &str,
    submitted_by_member_id: &str,
    base_revision: Option<u32>,
    now_rfc3339: &str,
) -> Result<ProjectSnapshotBuild, CommandError> {
    if !project_dir.is_dir() {
        return Err(fade_err(
            ErrorCode::ProjectNotFound,
            format!("项目目录不存在: {}", project_dir.display()),
            "请确认项目已正确克隆或创建工作目录。",
        ));
    }
    let (raw_files, excluded) = collect_snapshot_files(project_dir)?;
    let mut snapshot_files: Vec<ProjectSnapshotFile> = Vec::new();
    let mut file_payloads: Vec<(&str, Vec<u8>, u32)> = Vec::new();
    let mut total_bytes: u64 = 0;
    for file in &raw_files {
        let bytes = read_snapshot_file(&file.relative_path, &file.path)?;
        total_bytes = total_bytes.saturating_add(bytes.len() as u64);
        if total_bytes > MAX_EXTRACT_ARCHIVE_TOTAL_BYTES {
            return Err(fade_err(
                ErrorCode::ValidationFailed,
                format!("项目快照未压缩体积超过上限 {MAX_EXTRACT_ARCHIVE_TOTAL_BYTES} bytes"),
                "请排除大体积资源后再发布。",
            ));
        }
        let sha = sha256_hex(&bytes);
        snapshot_files.push(ProjectSnapshotFile {
            path: file.relative_path.clone(),
            size_bytes: bytes.len() as u64,
            sha256: sha,
        });
        file_payloads.push((&file.relative_path, bytes, file.mode));
    }
    if file_payloads.is_empty() {
        let synthetic = serde_json::to_vec_pretty(&json!({
            "schema_version": SNAPSHOT_SCHEMA_VERSION,
            "source_project_id": source_project_id,
            "display_name": display_name,
            "created_at": now_rfc3339,
        }))
        .unwrap_or_else(|_| b"{}".to_vec());
        let sha = sha256_hex(&synthetic);
        snapshot_files.push(ProjectSnapshotFile {
            path: SNAPSHOT_SYNTHETIC_FILE.to_string(),
            size_bytes: synthetic.len() as u64,
            sha256: sha,
        });
        file_payloads.push((SNAPSHOT_SYNTHETIC_FILE, synthetic, 0o644));
    }
    let mut tar_buf: Vec<u8> = Vec::new();
    {
        let enc = flate2::write::GzEncoder::new(&mut tar_buf, flate2::Compression::default());
        let mut tar = tar::Builder::new(enc);
        tar.mode(tar::HeaderMode::Deterministic);
        for (rel, bytes, mode) in &file_payloads {
            let mut header = tar::Header::new_gnu();
            header.set_size(bytes.len() as u64);
            header.set_mode(*mode);
            header.set_mtime(0);
            header.set_cksum();
            tar.append_data(&mut header, *rel, bytes.as_slice())
                .map_err(|e| {
                    fade_err(
                        ErrorCode::InternalError,
                        format!("打包项目快照失败: {e}"),
                        "",
                    )
                })?;
        }
        tar.finish().map_err(|e| {
            fade_err(
                ErrorCode::InternalError,
                format!("结束项目快照归档失败: {e}"),
                "",
            )
        })?;
        let enc = tar.into_inner().map_err(|e| {
            fade_err(
                ErrorCode::InternalError,
                format!("完成项目快照压缩失败: {e}"),
                "",
            )
        })?;
        enc.finish().map_err(|e| {
            fade_err(
                ErrorCode::InternalError,
                format!("写入项目快照失败: {e}"),
                "",
            )
        })?;
    }
    if tar_buf.len() as u64 > MAX_EXTRACT_ARCHIVE_COMPRESSED_BYTES {
        return Err(fade_err(
            ErrorCode::ValidationFailed,
            format!("压缩后的项目快照超过上限 {MAX_EXTRACT_ARCHIVE_COMPRESSED_BYTES} bytes"),
            "请排除大体积资源后再发布。",
        ));
    }
    let sha256 = sha256_hex(&tar_buf);
    let manifest = ProjectSnapshotManifest {
        schema_version: SNAPSHOT_SCHEMA_VERSION,
        source_project_id: Some(source_project_id.to_string()),
        display_name: display_name.to_string(),
        submitted_by_member_id: Some(submitted_by_member_id.to_string()),
        created_at: Some(now_rfc3339.to_string()),
        base_revision,
        files: snapshot_files,
        excluded,
    };
    Ok(ProjectSnapshotBuild {
        bytes: tar_buf,
        sha256,
        manifest,
    })
}

fn is_managed_runtime_cache_dir(dir: &Path) -> bool {
    fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir())
        && fs::symlink_metadata(dir.join(RUNTIME_CACHE_MARKER)).is_ok_and(|m| m.is_file())
}

fn read_runtime_cache_marker(dir: &Path) -> Option<Value> {
    if !is_managed_runtime_cache_dir(dir) {
        return None;
    }
    let mut marker = Vec::new();
    fs::File::open(dir.join(RUNTIME_CACHE_MARKER))
        .ok()?
        .take(4097)
        .read_to_end(&mut marker)
        .ok()?;
    (marker.len() <= 4096)
        .then(|| serde_json::from_slice(&marker).ok())
        .flatten()
}

fn marker_revision(marker: &Value, project_id: &str) -> Option<u32> {
    if marker["project_id"].as_str()? != project_id || !marker["read_only"].as_bool()? {
        return None;
    }
    u32::try_from(marker["revision"].as_u64()?)
        .ok()
        .filter(|rev| *rev > 0)
}

pub(super) fn runtime_cache_revision(dir: &Path, project_id: &str) -> Option<u32> {
    marker_revision(&read_runtime_cache_marker(dir)?, project_id)
}

fn remove_dir_if_managed_cache(dir: &Path) -> Result<(), CommandError> {
    if !dir.exists() {
        return Ok(());
    }
    let is_empty = fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir())
        && fs::read_dir(dir).is_ok_and(|mut it| it.next().is_none());
    if !is_empty && !is_managed_runtime_cache_dir(dir) {
        return Err(fade_err(
            ErrorCode::ResourceBusy,
            format!("目录 `{}` 已存在且非受管运行缓存，拒绝覆盖", dir.display()),
            "请先清理该目录或改用其他项目标识。",
        ));
    }
    fs::remove_dir_all(dir)
        .map_err(|e| fade_err(ErrorCode::InternalError, format!("清理旧的运行缓存失败: {e}"), ""))
}

fn read_only_tree(root: &Path) {
    set_tree_writable(root, false);
}

#[cfg(test)]
fn make_tree_writable(root: &Path) {
    set_tree_writable(root, true);
}

fn set_tree_writable(root: &Path, writable: bool) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut stack = vec![root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            if let Ok(entries) = fs::read_dir(&dir) {
                for entry in entries.flatten() {
                    let Ok(meta) = entry.metadata() else {
                        continue;
                    };
                    if meta.is_dir() {
                        stack.push(entry.path());
                    } else if meta.is_file() {
                        let mode = snapshot_file_mode(&meta);
                        let mode = if writable { mode } else { mode & !0o222 };
                        let _ = fs::set_permissions(entry.path(), fs::Permissions::from_mode(mode));
                    }
                }
            }
        }
    }
    #[cfg(not(unix))]
    let _ = (root, writable);
}

pub(super) fn record_audit(
    index: &wpmmcc_pm_engine::index::LocalIndex,
    command_id: &str,
    project_scope: &str,
    detail: String,
) {
    let _ = index.record_audit_log(
        "human",
        "local_user",
        command_id,
        "L2ControlledEnv",
        project_scope,
        true,
        None,
        &detail,
        0,
    );
}

fn copy_dir_filtered_for_channel_stage(src: &Path, dst: &Path) -> Result<(), CommandError> {
    fs::create_dir_all(dst)
        .map_err(|e| fade_err(ErrorCode::InternalError, format!("创建暂存目录失败: {e}"), ""))?;
    let mut stack = vec![(src.to_path_buf(), dst.to_path_buf())];
    while let Some((cur_src, cur_dst)) = stack.pop() {
        let entries = fs::read_dir(&cur_src).map_err(|e| {
            fade_err(
                ErrorCode::InternalError,
                format!("读取源目录 `{}` 失败: {e}", cur_src.display()),
                "",
            )
        })?;
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if matches!(
                name_str.as_ref(),
                ".git" | "node_modules" | "target" | ".DS_Store"
            ) {
                continue;
            }
            if name_str == ".env"
                || (name_str.starts_with(".env.")
                    && name_str != ".env.example"
                    && name_str != ".env.prod.example")
            {
                continue;
            }
            let src_path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&src_path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            let dst_path = cur_dst.join(&name);
            if meta.is_dir() {
                fs::create_dir_all(&dst_path).map_err(|e| {
                    fade_err(ErrorCode::InternalError, format!("创建暂存子目录失败: {e}"), "")
                })?;
                stack.push((src_path, dst_path));
            } else if meta.is_file() {
                fs::copy(&src_path, &dst_path).map_err(|e| {
                    fade_err(
                        ErrorCode::InternalError,
                        format!("复制文件到暂存目录失败 `{}`: {e}", src_path.display()),
                        "",
                    )
                })?;
            }
        }
    }
    Ok(())
}

fn find_personal_project(
    part: &WorkspacePartitionStore,
    project_id: &str,
) -> Option<FadeProjectRecord> {
    part.projects
        .iter()
        .find(|p| p.envelope.asset_id == project_id)
        .cloned()
}

impl CommandBus {
    pub(super) async fn reconcile_channel_project_creations(
        &self,
        reg: &PersistedFadeRegistry,
        workspace_id: &str,
    ) -> Result<(), CommandError> {
        let pending = self
            .load_workspace_partition(workspace_id)?
            .pending_channel_creations;
        if pending.is_empty() {
            return Ok(());
        }
        let conn = normalize_channel_conn(reg, workspace_id)?;
        let listed = channel_get_json(&conn, "/v1/channel/project-publications").await?;
        let rows = listed["publications"]
            .as_array()
            .ok_or_else(|| fade_err(ErrorCode::ValidationFailed, "频道发布申请列表无效", ""))?;
        for receipt in pending {
            if conn.ws.active_member_id.as_deref() != Some(&receipt.submitted_by_member_id) {
                continue;
            }
            let Some(row) = rows.iter().find_map(|row| {
                if row["publication_id"] != receipt.publication_id {
                    return None;
                }
                let row: ChannelProjectPublication = serde_json::from_value(row.clone()).ok()?;
                (row.target_project_id.as_deref() == Some(&receipt.project_id)
                    && row.submitted_by_member_id == receipt.submitted_by_member_id
                    && row.source_kind == receipt.source_kind
                    && row.base_revision.is_none()
                    && row
                        .archive_sha256
                        .eq_ignore_ascii_case(&receipt.archive_sha256))
                .then_some(row)
            }) else {
                continue;
            };
            match row.status {
                ProjectPublicationStatus::PendingReview => continue,
                ProjectPublicationStatus::Rejected | ProjectPublicationStatus::Withdrawn => {}
                ProjectPublicationStatus::Approved => {
                    let Some(revision) = row.proposed_revision.filter(|rev| *rev > 0) else {
                        continue;
                    };
                    if let Err(err) = self
                        .materialize_approved_channel_creation(reg, &conn, &receipt, revision)
                        .await
                    {
                        let err_note = format!("{:?}: {}", err.code, err.message);
                        tracing::warn!(code = ?err.code, publication_id = %receipt.publication_id, "approved project materialization deferred");
                        // T2-2 (§9.3): Persist the sync failure reason onto both pending receipt
                        // and workspace project metadata so the UI shows why local sync failed.
                        if let Ok(mut part) = self.load_workspace_partition(workspace_id) {
                            if let Some(p) = part
                                .pending_channel_creations
                                .iter_mut()
                                .find(|p| p.publication_id == receipt.publication_id)
                            {
                                p.sync_error = Some(err_note.clone());
                            }
                            if let Some(proj) = part
                                .projects
                                .iter_mut()
                                .find(|p| p.envelope.asset_id == receipt.project_id)
                            {
                                proj.channel_sync_error = Some(err_note);
                            }
                            let _ = self.save_workspace_partition(workspace_id, &part);
                        }
                        continue;
                    }
                }
            }
            let mut part = self.load_workspace_partition(workspace_id)?;
            if let Some(index) = part
                .pending_channel_creations
                .iter()
                .position(|p| p.publication_id == receipt.publication_id)
            {
                part.pending_channel_creations.remove(index);
                self.save_workspace_partition(workspace_id, &part)?;
            }
        }
        Ok(())
    }

    async fn materialize_approved_channel_creation(
        &self,
        reg: &PersistedFadeRegistry,
        conn: &ChannelConn,
        receipt: &PendingChannelProjectCreation,
        revision: u32,
    ) -> Result<(), CommandError> {
        let workspace_id = &conn.ws.workspace_id;
        let project_id = &receipt.project_id;
        let (envelope, current_revision, source) = fetch_channel_project(conn, project_id).await?;
        if envelope.workspace_id != *workspace_id
            || envelope.organization_id != conn.ws.organization_id
            || envelope.workspace_type != FadeWorkspaceType::Organization
            || envelope.asset_type != FadeAssetType::Project
            || current_revision < revision
        {
            return Err(fade_err(
                ErrorCode::ValidationFailed,
                "批准项目不属于当前频道或修订尚不可用",
                "",
            ));
        }
        if envelope.remote_only {
            return Ok(());
        }
        self.channel_project_auth(
            reg,
            workspace_id,
            Some(envelope.clone()),
            FadeAction::ProjectSourceRead,
            &CallerContext::HumanUi,
        )
        .await?;
        let rev = fetch_channel_revisions(conn, project_id)
            .await?
            .into_iter()
            .find(|row| {
                row.revision == revision
                    && row.publication_id == receipt.publication_id
                    && row
                        .archive_sha256
                        .eq_ignore_ascii_case(&receipt.archive_sha256)
            })
            .ok_or_else(|| {
                fade_err(
                    ErrorCode::ValidationFailed,
                    "批准修订与原提交归档不一致",
                    "",
                )
            })?;
        if rev.remote_only {
            return Ok(());
        }
        let archive = download_revision_bytes(conn, project_id, &rev).await?;
        let destination = &receipt.destination;
        let actual_parent = destination
            .path
            .parent()
            .ok_or_else(|| fade_err(ErrorCode::InvalidParams, "建项目标没有父目录", ""))?;
        if normalize_path_for_conflict_check(actual_parent)? != destination.expected_parent {
            return Err(fade_err(
                ErrorCode::ValidationFailed,
                "审核期间建项目标父目录发生变化",
                "",
            ));
        }
        let target = destination.expected_parent.join(
            destination
                .path
                .file_name()
                .ok_or_else(|| fade_err(ErrorCode::InvalidParams, "建项目标目录无效", ""))?,
        );
        let all_workspaces = self.fade_root_dir().join("workspaces");
        if target.starts_with(normalize_path_for_conflict_check(&all_workspaces)?)
            && !target.starts_with(normalize_path_for_conflict_check(
                &self.fade_workspace_dir(workspace_id),
            )?)
        {
            return Err(fade_err(
                ErrorCode::GuardrailPathOutOfSandbox,
                "建项目标位于其他工作空间",
                "",
            ));
        }
        ensure_new_or_empty_project_dir(&target)?;
        for entry in self
            .index
            .list_projects()
            .map_err(crate::pm_err_to_cmd_err)?
        {
            let root = normalize_path_for_conflict_check(Path::new(&entry.root_path))?;
            if entry.project_id == *project_id
                || root.starts_with(&target)
                || target.starts_with(root)
            {
                return Err(fade_err(
                    ErrorCode::VersionConflict,
                    "建项目标与已有项目冲突",
                    "",
                ));
            }
        }
        let (staging, mut guard) =
            create_project_staging_dir(&destination.expected_parent, "approved-creation")?;
        extract_project_snapshot_into_dir(&archive, &staging)?;
        let manifest = crate::load_project(&staging)?;
        if manifest.project_id != *project_id {
            return Err(fade_err(
                ErrorCode::ValidationFailed,
                "批准归档的项目标识与回执不一致",
                "",
            ));
        }
        self.index
            .upsert_project(&manifest, &target)
            .map_err(crate::pm_err_to_cmd_err)?;
        if let Err(err) =
            materialize_project_staging(&staging, &destination.path, &destination.expected_parent)
        {
            self.index
                .remove_project(project_id)
                .map_err(crate::pm_err_to_cmd_err)?;
            return Err(err);
        }
        guard.disarm();
        let mut part = self.load_workspace_partition(workspace_id)?;
        part.projects.retain(|p| p.envelope.asset_id != *project_id);
        part.projects.push(FadeProjectRecord {
            envelope,
            project_dir: target.to_string_lossy().into_owned(),
            source_app_id: destination.source_app_id.clone(),
            source_version: destination.source_version.clone(),
            channel_origin: None,
            channel_links: Vec::new(),
            channel_current_revision: Some(current_revision),
            channel_creation_source: Some(source),
            channel_sync_error: None,
            status_override: None,
            status_override_by: None,
            status_override_at: None,
            status_override_reason: None,
        });
        part.pending_channel_creations
            .retain(|p| p.publication_id != receipt.publication_id);
        self.save_workspace_partition(workspace_id, &part)
    }

    pub(super) async fn reconcile_channel_publications(
        &self,
        reg: &PersistedFadeRegistry,
        source_workspace_id: &str,
        channel_workspace_id: &str,
    ) -> Result<(), CommandError> {
        let mut part = self.load_workspace_partition(source_workspace_id)?;
        if !part
            .pending_channel_publications
            .iter()
            .any(|p| p.channel_workspace_id == channel_workspace_id)
        {
            return Ok(());
        }
        let conn = normalize_channel_conn(reg, channel_workspace_id)?;
        let result = channel_get_json(&conn, "/v1/channel/project-publications").await?;
        let rows: Vec<ChannelProjectPublication> = result
            .get("publications")
            .cloned()
            .and_then(|rows| serde_json::from_value(rows).ok())
            .ok_or_else(|| fade_err(ErrorCode::ValidationFailed, "频道发布申请列表无效", ""))?;
        let now = Utc::now().to_rfc3339();
        let mut changed = false;
        part.pending_channel_publications.retain(|pending| {
            if pending.channel_workspace_id != channel_workspace_id {
                return true;
            }
            let Some(row) = rows.iter().find(|row| {
                row.publication_id == pending.publication_id
                    && row.target_project_id.as_deref() == Some(&pending.channel_project_id)
                    && row.submitted_by_member_id == pending.submitted_by_member_id
                    && conn.ws.active_member_id.as_deref() == Some(&pending.submitted_by_member_id)
                    && row.base_revision == pending.base_revision
            }) else {
                return true;
            };
            match row.status {
                ProjectPublicationStatus::PendingReview => return true,
                ProjectPublicationStatus::Approved => {
                    let Some(revision) = row.proposed_revision.filter(|rev| *rev != 0) else {
                        return true;
                    };
                    if let Some(project) = part
                        .projects
                        .iter_mut()
                        .find(|p| p.envelope.asset_id == pending.local_project_id)
                    {
                        let current_link = project
                            .channel_links
                            .iter()
                            .find(|link| link.channel_workspace_id == channel_workspace_id);
                        if current_link.is_none_or(|link| {
                            link.channel_project_id == pending.channel_project_id
                                && link.base_revision.is_none_or(|base| base < revision)
                        }) {
                            Self::upsert_local_channel_link(
                                project,
                                channel_workspace_id,
                                &pending.channel_project_id,
                                Some(revision),
                                Some(row.publication_id.clone()),
                                pending.base_revision,
                                &now,
                            );
                        }
                    }
                }
                ProjectPublicationStatus::Rejected | ProjectPublicationStatus::Withdrawn => {}
            }
            changed = true;
            false
        });
        if changed {
            self.save_workspace_partition(source_workspace_id, &part)?;
        }
        Ok(())
    }

    async fn channel_project_auth(
        &self,
        reg: &PersistedFadeRegistry,
        channel_workspace_id: &str,
        target: Option<FadeAssetEnvelope>,
        action: FadeAction,
        caller: &CallerContext,
    ) -> Result<FadeWorkspace, CommandError> {
        self.check_workspace_auth(reg, channel_workspace_id, target, action, caller, false)
    }

    fn upsert_local_channel_link(
        rec: &mut FadeProjectRecord,
        channel_ws_id: &str,
        channel_project_id: &str,
        base_revision: Option<u32>,
        publication_id: Option<String>,
        submitted_base: Option<u32>,
        now: &str,
    ) {
        if let Some(link) = rec.channel_links.iter_mut().find(|l| {
            l.channel_workspace_id == channel_ws_id && l.channel_project_id == channel_project_id
        }) {
            if let Some(rev) = base_revision {
                link.base_revision = Some(rev);
            }
            if let Some(pid) = publication_id {
                link.last_publication_id = Some(pid);
            }
            if let Some(b) = submitted_base {
                link.last_submitted_base_revision = Some(b);
            }
            link.updated_at = now.to_string();
            return;
        }
        rec.channel_links.push(LocalProjectChannelLink {
            channel_workspace_id: channel_ws_id.to_string(),
            channel_project_id: channel_project_id.to_string(),
            base_revision,
            last_publication_id: publication_id,
            last_submitted_base_revision: submitted_base,
            updated_at: now.to_string(),
        });
    }

    pub(super) async fn handle_channel_project_command(
        &self,
        reg: &mut PersistedFadeRegistry,
        caller: &CallerContext,
        request: CommandRequest,
    ) -> Result<Value, CommandError> {
        match request {
            CommandRequest::FadeChannelProjectCreate {
                workspace_id,
                source,
                display_name,
                profile,
                project_id,
                idempotency_key,
                target_dir,
                remote_only,
                archetype,
                capabilities,
                scan_dir,
                git_repo_url,
                git_branch,
                git_base_dir,
                existing_local_dir,
            } => {
                self.cmd_channel_project_create(
                    reg,
                    caller,
                    workspace_id,
                    source,
                    display_name,
                    profile.unwrap_or(ProjectProfile::Web),
                    project_id,
                    idempotency_key,
                    target_dir,
                    remote_only.unwrap_or(false),
                    archetype,
                    capabilities,
                    scan_dir,
                    git_repo_url,
                    git_branch,
                    git_base_dir,
                    existing_local_dir,
                )
                .await
            }
            CommandRequest::FadeChannelProjectPublish {
                source_workspace_id,
                channel_workspace_id,
                project_id,
                target_project_id,
                base_revision,
                source_kind,
                display_name,
                remote_only,
                export_allowed,
                note,
                snapshot_id,
                expected_archive_sha256,
            } => {
                self.cmd_channel_project_publish(
                    reg,
                    caller,
                    source_workspace_id,
                    channel_workspace_id,
                    project_id,
                    target_project_id,
                    base_revision,
                    source_kind,
                    display_name,
                    remote_only,
                    export_allowed,
                    note,
                    snapshot_id,
                    expected_archive_sha256,
                )
                .await
            }
            CommandRequest::FadeChannelProjectPublishPreview {
                source_workspace_id,
                project_id,
                display_name,
            } => {
                self.cmd_channel_project_publish_preview(
                    reg,
                    source_workspace_id,
                    project_id,
                    display_name,
                )
                .await
            }
            CommandRequest::FadeChannelProjectPublicationsList {
                workspace_id,
                status,
                target_project_id,
            } => {
                let conn = normalize_channel_conn(reg, &workspace_id)?;
                let mut path = String::from("/v1/channel/project-publications?");
                if let Some(s) = status.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    path.push_str(&format!("status={}&", urlencoding(s)));
                }
                if let Some(p) = target_project_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    path.push_str(&format!("target_project_id={}&", urlencoding(p)));
                }
                let mut res = channel_get_json(&conn, path.trim_end_matches('&')).await?;
                if let Ok(part) = self.load_workspace_partition(&workspace_id)
                    && let Some(obj) = res.as_object_mut()
                {
                    obj.insert(
                        "pending_creations".into(),
                        serde_json::to_value(&part.pending_channel_creations)
                            .unwrap_or_else(|_| json!([])),
                    );
                }
                Ok(res)
            }
            CommandRequest::FadeChannelProjectPublicationReview {
                workspace_id,
                publication_id,
                action,
                note,
                remote_only,
                export_allowed,
            } => {
                let conn = normalize_channel_conn(reg, &workspace_id)?;
                self.check_workspace_auth(
                    reg,
                    &workspace_id,
                    None,
                    FadeAction::ProjectPublishApprove,
                    caller,
                    false,
                )?;
                let action_norm = action.trim().to_ascii_lowercase();
                if action_norm != "approve" && action_norm != "reject" {
                    return Err(fade_err(
                        ErrorCode::ValidationFailed,
                        "审核动作仅支持 approve 或 reject",
                        "",
                    ));
                }
                let mut body = json!({ "action": action_norm, "note": note });
                if let Some(v) = remote_only {
                    body["remote_only"] = json!(v);
                }
                if let Some(v) = export_allowed {
                    body["export_allowed"] = json!(v);
                }
                let res = channel_post_json(
                    &conn,
                    &format!(
                        "/v1/channel/project-publications/{}/review",
                        urlencoding(publication_id.trim())
                    ),
                    &body,
                )
                .await?;
                record_audit(
                    &self.index,
                    &format!("fade.channel.project_publication.review.{action_norm}"),
                    publication_id.trim(),
                    format!(
                        "workspace={} action={} note={:?}",
                        workspace_id, action_norm, note
                    ),
                );
                Ok(res)
            }
            CommandRequest::FadeChannelProjectPublicationWithdraw {
                workspace_id,
                publication_id,
            } => {
                let conn = normalize_channel_conn(reg, &workspace_id)?;
                let res = channel_post_json(
                    &conn,
                    &format!(
                        "/v1/channel/project-publications/{}/withdraw",
                        urlencoding(publication_id.trim())
                    ),
                    &json!({ "reason": null }),
                )
                .await?;
                Ok(res)
            }
            CommandRequest::FadeChannelProjectRevisions {
                workspace_id,
                project_id,
            } => {
                let conn = normalize_channel_conn(reg, &workspace_id)?;
                let res = channel_get_json(
                    &conn,
                    &format!("/v1/channel/projects/{}/revisions", urlencoding(project_id.trim())),
                )
                .await?;
                Ok(res)
            }
            CommandRequest::FadeChannelProjectRollback {
                workspace_id,
                project_id,
                revision,
                note,
            } => {
                let conn = normalize_channel_conn(reg, &workspace_id)?;
                self.check_workspace_auth(
                    reg,
                    &workspace_id,
                    None,
                    FadeAction::ProjectPublishApprove,
                    caller,
                    false,
                )?;
                let res = channel_post_json(
                    &conn,
                    &format!(
                        "/v1/channel/projects/{}/revisions/{}/rollback",
                        urlencoding(project_id.trim()),
                        revision
                    ),
                    &json!({ "note": note }),
                )
                .await?;
                record_audit(
                    &self.index,
                    "fade.channel.project_rollback",
                    project_id.trim(),
                    format!("workspace={} rollback_to_revision={}", workspace_id, revision),
                );
                Ok(res)
            }
            CommandRequest::FadeChannelWorkingCopyCreate {
                channel_workspace_id,
                project_id,
                revision,
                local_workspace_id,
                local_project_id,
                display_name,
            } => {
                self.cmd_working_copy_create(
                    reg,
                    caller,
                    channel_workspace_id,
                    project_id,
                    revision,
                    local_workspace_id,
                    local_project_id,
                    display_name,
                )
                .await
            }
            CommandRequest::FadeChannelWorkingCopyRebase {
                local_workspace_id,
                local_project_id,
                revision,
            } => {
                self.cmd_working_copy_rebase(
                    reg,
                    caller,
                    local_workspace_id,
                    local_project_id,
                    revision,
                )
                .await
            }
            CommandRequest::FadeChannelProjectRuntimeSync {
                workspace_id,
                project_id,
                revision,
            } => {
                self.cmd_project_runtime_sync(reg, caller, workspace_id, project_id, revision)
                    .await
            }
            CommandRequest::FadeChannelProjectExport {
                workspace_id,
                project_id,
                output_path,
                note,
            } => {
                self.cmd_project_export(reg, caller, workspace_id, project_id, output_path, note)
                    .await
            }
            CommandRequest::FadeChannelAdminRequest {
                workspace_id,
                base_url,
                method,
                path,
                body,
            } => {
                self.cmd_channel_admin_request(
                    reg,
                    workspace_id.as_deref(),
                    base_url.as_deref(),
                    &method,
                    &path,
                    body.as_ref(),
                )
                .await
            }
            CommandRequest::FadeChannelRuntimeContainerCandidates { .. }
            | CommandRequest::FadeChannelRuntimeBindingCreate { .. }
            | CommandRequest::FadeChannelRuntimeBindingStart { .. }
            | CommandRequest::FadeChannelRuntimeBindingVerify { .. }
            | CommandRequest::FadeChannelRuntimeBindingStop { .. }
            | CommandRequest::FadeChannelRuntimeBindingsList { .. }
            | CommandRequest::FadeChannelRuntimeBindingsSweep { .. }
            | CommandRequest::FadeContainerJoinChannel { .. }
            | CommandRequest::FadeContainerLeaveChannel { .. }
            | CommandRequest::FadeChannelContainersList { .. }
            | CommandRequest::FadeChannelContainerSetStatus { .. } => {
                Box::pin(crate::fade_runtime::channel_runtime::handle_runtime_command(
                    self, reg, caller, request,
                ))
                .await
            }
            _ => Err(fade_err(ErrorCode::InternalError, "非频道项目命令被误路由", "")),
        }
    }

    async fn cmd_channel_project_publish_preview(
        &self,
        _reg: &mut PersistedFadeRegistry,
        source_workspace_id: String,
        project_id: String,
        display_name: Option<String>,
    ) -> Result<Value, CommandError> {
        let source_ws = source_workspace_id.trim().to_string();
        if source_ws.is_empty() {
            return Err(fade_err(
                ErrorCode::ValidationFailed,
                "预览发布快照缺少来源工作空间",
                "请在个人工作空间项目中选择发布。",
            ));
        }
        let part = self.load_workspace_partition(&source_ws)?;
        let rec = find_personal_project(&part, project_id.trim()).ok_or_else(|| {
            fade_err(
                ErrorCode::ProjectNotFound,
                format!(
                    "本地项目 `{}` 不存在于工作空间 `{source_ws}`",
                    project_id.trim()
                ),
                "请确认本地项目仍在当前工作空间。",
            )
        })?;
        if part
            .pending_working_copy_updates
            .contains_key(project_id.trim())
        {
            return Err(working_copy_update_pending());
        }
        if let Some(origin) = rec.channel_origin.as_ref()
            && origin.locked
        {
            return Err(fade_err(
                ErrorCode::AuthScopeViolation,
                format!(
                    "工作副本已锁定（{}），禁止准备发布快照",
                    origin
                        .locked_reason
                        .clone()
                        .unwrap_or_else(|| "授权失效".into())
                ),
                "请先恢复频道访问授权并重新验证工作副本。",
            ));
        }
        if rec.envelope.remote_only {
            return Err(fade_err(
                ErrorCode::AuthScopeViolation,
                "本地项目标记为 remote_only，不可上传发布",
                "",
            ));
        }
        let clean_name = display_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&rec.envelope.display_name)
            .to_string();
        let now = Utc::now().to_rfc3339();
        let mut snapshot = build_project_snapshot(
            &PathBuf::from(&rec.project_dir),
            project_id.trim(),
            &clean_name,
            "",
            None,
            &now,
        )?;
        snapshot.manifest.submitted_by_member_id = None;
        let snapshot_id = format!("snap_{}", Uuid::new_v4().simple());
        let record = FrozenProjectSnapshot {
            schema_version: FROZEN_SNAPSHOT_SCHEMA_VERSION,
            snapshot_id: snapshot_id.clone(),
            source_workspace_id: source_ws.clone(),
            local_project_id: project_id.trim().to_string(),
            display_name: clean_name.clone(),
            archive_sha256: snapshot.sha256.clone(),
            archive_size_bytes: snapshot.bytes.len() as u64,
            manifest: snapshot.manifest.clone(),
            created_at: now.clone(),
        };
        self.save_frozen_snapshot(&record, &snapshot.bytes)?;
        let total_uncompressed_bytes: u64 = snapshot
            .manifest
            .files
            .iter()
            .map(|f| f.size_bytes)
            .sum();
        let pending_channel_workspace_ids: Vec<String> = part
            .pending_channel_publications
            .iter()
            .filter(|p| p.local_project_id == project_id.trim())
            .map(|p| p.channel_workspace_id.clone())
            .collect();
        Ok(json!({
            "ok": true,
            "snapshot_id": snapshot_id,
            "source_workspace_id": source_ws,
            "local_project_id": project_id.trim(),
            "display_name": clean_name,
            "archive_sha256": snapshot.sha256,
            "archive_size_bytes": snapshot.bytes.len() as u64,
            "total_uncompressed_bytes": total_uncompressed_bytes,
            "file_count": snapshot.manifest.files.len(),
            "files": snapshot.manifest.files,
            "excluded": snapshot.manifest.excluded,
            "created_at": now,
            "remote_only": rec.envelope.remote_only,
            "working_copy_origin": rec.channel_origin,
            "pending_channel_workspace_ids": pending_channel_workspace_ids,
        }))
    }

    #[allow(clippy::too_many_arguments)]
    async fn cmd_channel_project_publish(
        &self,
        reg: &mut PersistedFadeRegistry,
        caller: &CallerContext,
        source_workspace_id: String,
        channel_workspace_id: String,
        project_id: String,
        target_project_id: Option<String>,
        base_revision: Option<u32>,
        source_kind: ProjectPublicationSourceKind,
        display_name: Option<String>,
        remote_only: bool,
        export_allowed: bool,
        note: Option<String>,
        snapshot_id: Option<String>,
        expected_archive_sha256: Option<String>,
    ) -> Result<Value, CommandError> {
        let conn = normalize_channel_conn(reg, &channel_workspace_id)?;
        let source_ws = source_workspace_id.trim().to_string();
        self.reconcile_channel_publications(reg, &source_ws, channel_workspace_id.trim())
            .await?;
        let src_part = self.load_workspace_partition(&source_ws)?;
        let mut rec = find_personal_project(&src_part, project_id.trim()).ok_or_else(|| {
            fade_err(
                ErrorCode::ProjectNotFound,
                format!(
                    "本地项目 `{}` 不存在于工作空间 `{source_ws}`",
                    project_id.trim()
                ),
                "请确认本地项目仍在当前工作空间。",
            )
        })?;
        if src_part
            .pending_working_copy_updates
            .contains_key(project_id.trim())
        {
            return Err(working_copy_update_pending());
        }
        if let Some(pending) = src_part.pending_channel_publications.iter().find(|p| {
            p.local_project_id == project_id.trim()
                && p.channel_workspace_id == channel_workspace_id.trim()
        }) {
            return Err(fade_err(
                ErrorCode::ResourceBusy,
                format!("已有待审核的频道发布申请 `{}`", pending.publication_id),
                "请查看原申请，或撤回后重新提交。",
            ));
        }
        let now = Utc::now().to_rfc3339();
        let mut source_kind = source_kind;
        if rec.channel_origin.is_some() && source_kind == ProjectPublicationSourceKind::LocalPublish
        {
            source_kind = ProjectPublicationSourceKind::WorkingCopyRevision;
        }
        let is_direct_kind = source_kind.is_channel_direct_create();
        let mut working_copy_target = target_project_id.clone();
        let mut effective_base = base_revision;
        if !is_direct_kind
            && source_kind != ProjectPublicationSourceKind::WorkingCopyRevision
            && let Some(link) = rec.channel_links.iter().find(|l| {
                l.channel_workspace_id == channel_workspace_id.trim()
                    && l.base_revision.is_some()
                    && working_copy_target
                        .as_ref()
                        .is_none_or(|id| id == &l.channel_project_id)
            })
        {
            if working_copy_target.is_none() && !link.channel_project_id.is_empty() {
                working_copy_target = Some(link.channel_project_id.clone());
            }
            if effective_base.is_none() {
                effective_base = link.base_revision;
            }
        }
        if let Some(origin) = rec.channel_origin.clone() {
            if origin.locked {
                return Err(fade_err(
                    ErrorCode::AuthScopeViolation,
                    format!(
                        "工作副本已锁定（{}），禁止提交发布",
                        origin.locked_reason.clone().unwrap_or_else(|| "授权失效".into())
                    ),
                    "请先恢复频道访问授权并重新验证工作副本。",
                ));
            }
            if source_kind != ProjectPublicationSourceKind::WorkingCopyRevision
                || origin.channel_workspace_id != channel_workspace_id.trim()
                || working_copy_target
                    .as_deref()
                    .is_some_and(|target| target.trim() != origin.channel_project_id)
            {
                return Err(fade_err(
                    ErrorCode::AuthScopeViolation,
                    "工作副本只能向原频道的原项目提交修订",
                    "",
                ));
            }
            if effective_base.is_some_and(|base| base != origin.base_revision) {
                return Err(fade_err(
                    ErrorCode::VersionConflict,
                    format!(
                        "工作副本的已知基线为 v{}，不能用其他修订号提交",
                        origin.base_revision
                    ),
                    "请先核对当前文件与频道修订，再更新基线。",
                ));
            }
            working_copy_target = Some(origin.channel_project_id);
            effective_base = Some(origin.base_revision);
        }
        let target_env = if let Some(tid) = working_copy_target.as_deref() {
            if effective_base.is_none() {
                return Err(fade_err(
                    ErrorCode::VersionConflict,
                    "缺少已知的本地基线，不能提交修订",
                    "请同步或创建频道工作副本后重试。",
                ));
            }
            let (env, _, _) = fetch_channel_project(&conn, tid).await?;
            Some(env)
        } else {
            None
        };
        if is_direct_kind {
            self.channel_project_auth(
                reg,
                &channel_workspace_id,
                target_env.clone(),
                FadeAction::ProjectCreate,
                caller,
            )
            .await?;
        } else {
            self.channel_project_auth(
                reg,
                &channel_workspace_id,
                target_env.clone(),
                FadeAction::ProjectPublishSubmit,
                caller,
            )
            .await?;
        }
        if rec.envelope.remote_only {
            return Err(fade_err(
                ErrorCode::AuthScopeViolation,
                "本地项目标记为 remote_only，不可上传发布",
                "",
            ));
        }
        let member_id = reg
            .member_grants
            .get(channel_workspace_id.trim())
            .map(|m| m.member_id.clone())
            .or_else(|| conn.ws.active_member_id.clone())
            .unwrap_or_else(|| "local_user".into());
        let project_dir = PathBuf::from(&rec.project_dir);
        let clean_name = display_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&rec.envelope.display_name)
            .to_string();
        let snapshot_id_used = snapshot_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let expected_sha = expected_archive_sha256
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let snapshot = if let Some(id) = snapshot_id_used.as_deref() {
            let (frozen, bytes) = self.load_frozen_snapshot(id)?;
            if frozen.source_workspace_id != source_ws
                || frozen.local_project_id != project_id.trim()
            {
                return Err(fade_err(
                    ErrorCode::ValidationFailed,
                    "冻结快照不属于当前来源工作空间或本地项目",
                    "请重新预览项目快照后再提交。",
                ));
            }
            let mut manifest = frozen.manifest;
            manifest.display_name = clean_name.clone();
            manifest.submitted_by_member_id = Some(member_id.clone());
            manifest.base_revision = effective_base;
            ProjectSnapshotBuild {
                bytes,
                sha256: frozen.archive_sha256,
                manifest,
            }
        } else {
            build_project_snapshot(
                &project_dir,
                project_id.trim(),
                &clean_name,
                &member_id,
                effective_base,
                &now,
            )?
        };
        if let Some(expected) = expected_sha
            && !expected.eq_ignore_ascii_case(&snapshot.sha256)
        {
            return Err(fade_err(
                ErrorCode::VersionConflict,
                "项目快照摘要与预览不一致，未提交发布",
                "项目文件可能已变化，请重新预览项目快照后再提交。",
            ));
        }
        let mut body = json!({
            "source_kind": source_kind.as_str(),
            "source_project_id": project_id.trim(),
            "display_name": clean_name,
            "manifest_json": snapshot.manifest.clone(),
            "archive_base64": B64.encode(&snapshot.bytes),
            "archive_sha256": snapshot.sha256,
            "archive_size_bytes": snapshot.bytes.len() as u64,
            "remote_only": remote_only,
            "export_allowed": export_allowed,
        });
        if let Some(t) = working_copy_target.as_deref() {
            body["target_project_id"] = json!(t);
        }
        if let Some(b) = effective_base {
            body["base_revision"] = json!(b);
        }
        if is_direct_kind {
            body["project_id"] = json!(project_id.trim());
        }
        if let Some(n) = note.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            body["note"] = json!(n);
        }
        let res = channel_post_json(&conn, "/v1/channel/project-publications", &body).await?;
        let approved = res.get("approved").and_then(Value::as_bool).unwrap_or(false);
        let publication: Option<ChannelProjectPublication> = res
            .get("publication")
            .cloned()
            .and_then(|v| serde_json::from_value(v).ok());
        let submitted_base = working_copy_target.as_ref().and(effective_base);
        let channel_pid = res
            .get("project")
            .and_then(|p| p.get("asset_id").or_else(|| p.get("project_id")))
            .and_then(Value::as_str)
            .map(str::to_string)
            .or_else(|| {
                res.get("publication")
                    .and_then(|p| p.get("target_project_id"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
            })
            .or(working_copy_target)
            .or_else(|| is_direct_kind.then(|| project_id.trim().to_string()))
            .ok_or_else(|| {
                fade_err(
                    ErrorCode::ValidationFailed,
                    "频道返回的发布回执缺少目标项目标识",
                    "请先在频道发布申请中核对结果再重试。",
                )
            })?;
        let new_revision = if approved {
            res.get("revision")
                .and_then(|r| r.get("revision"))
                .and_then(Value::as_u64)
                .map(|v| v as u32)
                .or_else(|| {
                    publication
                        .as_ref()
                        .and_then(|p| p.proposed_revision)
                })
        } else {
            None
        };
        let mut part = src_part;
        if approved {
            Self::upsert_local_channel_link(
                &mut rec,
                &channel_workspace_id,
                &channel_pid,
                new_revision.or(effective_base),
                publication.as_ref().map(|p| p.publication_id.clone()),
                Some(effective_base.unwrap_or(0)),
                &now,
            );
        } else {
            let publication_id = res
                .get("publication")
                .and_then(|p| p.get("publication_id"))
                .and_then(Value::as_str)
                .filter(|id| !id.is_empty())
                .ok_or_else(|| {
                    fade_err(
                        ErrorCode::ValidationFailed,
                        "频道返回的待审回执缺少申请标识",
                        "请先在频道发布申请中核对结果再重试。",
                    )
                })?;
            part.pending_channel_publications
                .push(PendingChannelPublication {
                    local_project_id: project_id.trim().to_string(),
                    channel_workspace_id: channel_workspace_id.trim().to_string(),
                    channel_project_id: channel_pid.clone(),
                    publication_id: publication_id.to_string(),
                    submitted_by_member_id: member_id.clone(),
                    base_revision: submitted_base,
                });
        }
        if let Some(origin) = rec.channel_origin.as_mut() {
            if let Some(pid) = publication.as_ref().map(|p| p.publication_id.clone()) {
                origin.last_submitted_revision = Some(
                    new_revision
                        .or(effective_base)
                        .unwrap_or(origin.base_revision),
                );
                let _ = pid;
            }
            origin.updated_at = now.clone();
        }
        if let Some(slot) = part
            .projects
            .iter_mut()
            .find(|p| p.envelope.asset_id == project_id.trim())
        {
            *slot = rec.clone();
        }
        self.save_workspace_partition(&source_ws, &part)?;
        record_audit(
            &self.index,
            "fade.channel.project_publish",
            project_id.trim(),
            format!(
                "channel_ws={} target={} kind={} approved={} sha={}",
                channel_workspace_id,
                channel_pid,
                source_kind.as_str(),
                approved,
                snapshot.sha256
            ),
        );
        Ok(json!({
            "ok": true,
            "approved": approved,
            "publication": res.get("publication").cloned().unwrap_or(Value::Null),
            "project": res.get("project").cloned().unwrap_or(Value::Null),
            "revision": res.get("revision").cloned().unwrap_or(Value::Null),
            "channel_project_id": channel_pid,
            "local_project_id": project_id.trim(),
            "archive_sha256": snapshot.sha256,
            "archive_size_bytes": snapshot.bytes.len() as u64,
            "snapshot_id": snapshot_id_used,
            "manifest_json": snapshot.manifest,
        }))
    }

    #[allow(clippy::too_many_arguments)]
    async fn cmd_working_copy_create(
        &self,
        reg: &mut PersistedFadeRegistry,
        caller: &CallerContext,
        channel_workspace_id: String,
        project_id: String,
        revision: Option<u32>,
        local_workspace_id: Option<String>,
        local_project_id: Option<String>,
        display_name: Option<String>,
    ) -> Result<Value, CommandError> {
        let conn = normalize_channel_conn(reg, &channel_workspace_id)?;
        let channel_ws_id = channel_workspace_id.trim().to_string();
        let channel_pid = project_id.trim().to_string();
        let (env, current_revision, creation_source) =
            fetch_channel_project(&conn, &channel_pid).await?;
        if env.remote_only {
            return Err(fade_err(
                ErrorCode::AuthScopeViolation,
                "该频道项目标记为 remote_only，不允许创建本地工作副本",
                "请仅使用运行时同步或在线运行能力。",
            ));
        }
        self.channel_project_auth(
            reg,
            &channel_ws_id,
            Some(env.clone()),
            FadeAction::ProjectSourceRead,
            caller,
        )
        .await?;
        let revisions = fetch_channel_revisions(&conn, &channel_pid).await?;
        let target_rev = revision.unwrap_or(current_revision);
        if target_rev == 0 {
            return Err(fade_err(
                ErrorCode::ProjectNotFound,
                "该频道项目尚无已批准修订",
                "请等待审核通过后再创建工作副本。",
            ));
        }
        let rev_row = revisions
            .iter()
            .find(|r| r.revision == target_rev)
            .cloned()
            .ok_or_else(|| {
                fade_err(
                    ErrorCode::ProjectNotFound,
                    format!("频道项目修订 v{target_rev} 不存在"),
                    "",
                )
            })?;
        if rev_row.remote_only || env.remote_only {
            return Err(fade_err(
                ErrorCode::AuthScopeViolation,
                "该修订标记为 remote_only，不允许下载到本地工作副本",
                "",
            ));
        }
        let archive = download_revision_bytes(&conn, &channel_pid, &rev_row).await?;
        let local_ws = local_workspace_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s == PERSONAL_WORKSPACE_ID)
            .unwrap_or(PERSONAL_WORKSPACE_ID)
            .to_string();
        if local_ws != PERSONAL_WORKSPACE_ID {
            return Err(fade_err(
                ErrorCode::AuthScopeViolation,
                "工作副本只能创建在个人工作空间",
                "",
            ));
        }
        let local_pid = local_project_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("wc_{}", &Uuid::new_v4().simple().to_string()[..10]));
        if local_pid.contains('/') || local_pid.contains('\\') || local_pid.contains("..") {
            return Err(fade_err(ErrorCode::ValidationFailed, "本地项目标识非法", ""));
        }
        let mut part = self.load_workspace_partition(PERSONAL_WORKSPACE_ID)?;
        if find_personal_project(&part, &local_pid).is_some() {
            return Err(fade_err(
                ErrorCode::VersionConflict,
                format!("本地项目标识 `{local_pid}` 已存在"),
                "请更换 local_project_id 或复用现有工作副本。",
            ));
        }
        let projects_root = self
            .fade_workspace_dir(PERSONAL_WORKSPACE_ID)
            .join("projects");
        fs::create_dir_all(&projects_root).map_err(|e| {
            fade_err(
                ErrorCode::InternalError,
                format!("创建个人项目目录失败: {e}"),
                "",
            )
        })?;
        let projects_root = fs::canonicalize(projects_root).map_err(|e| {
            fade_err(
                ErrorCode::InternalError,
                format!("解析个人项目目录失败: {e}"),
                "",
            )
        })?;
        let final_dir = projects_root.join(&local_pid);
        if ensure_new_or_empty_project_dir(&final_dir)? {
            return Err(fade_err(
                ErrorCode::ResourceBusy,
                format!("目标目录 `{}` 已存在", final_dir.display()),
                "请更换 local_project_id 后重试。",
            ));
        }
        if self
            .index
            .list_projects()
            .map_err(crate::pm_err_to_cmd_err)?
            .iter()
            .any(|p| p.project_id == local_pid || Path::new(&p.root_path) == final_dir)
        {
            return Err(fade_err(
                ErrorCode::VersionConflict,
                format!("本地项目标识或目标目录已登记: `{local_pid}`"),
                "请更换 local_project_id 后重试。",
            ));
        }
        let (staging, mut staging_guard) =
            create_project_staging_dir(&projects_root, "working-copy")?;
        extract_project_snapshot_into_dir(&archive, &staging)?;
        let now = Utc::now().to_rfc3339();
        let personal_ws = reg
            .workspaces
            .iter()
            .find(|w| w.workspace_id == PERSONAL_WORKSPACE_ID)
            .cloned();
        let policy_version = personal_ws.as_ref().map(|w| w.policy_version).unwrap_or(1);
        let clean_name = display_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&env.display_name)
            .to_string();
        let manifest = working_copy_manifest(&staging, &local_pid, &clean_name, &now);
        atomic_write_json(&staging.join("wpmmcc.json"), &manifest).map_err(|e| {
            fade_err(
                ErrorCode::InternalError,
                format!("写入工作副本标识失败: {e}"),
                "",
            )
        })?;
        let origin = WorkingCopyChannelOrigin {
            channel_workspace_id: channel_ws_id.clone(),
            channel_instance_id: conn.ws.org_instance_id.clone().unwrap_or_default(),
            channel_id: conn.ws.organization_id.clone().unwrap_or_default(),
            channel_project_id: channel_pid.clone(),
            base_revision: target_rev,
            archive_sha256: rev_row.archive_sha256.to_ascii_lowercase(),
            base_remote_only: env.remote_only,
            locked: false,
            locked_reason: None,
            last_submitted_revision: None,
            created_at: now.clone(),
            updated_at: now.clone(),
        };
        let rec = FadeProjectRecord {
            envelope: FadeAssetEnvelope {
                workspace_id: PERSONAL_WORKSPACE_ID.into(),
                workspace_type: FadeWorkspaceType::Personal,
                organization_id: None,
                asset_type: FadeAssetType::Project,
                asset_id: local_pid.clone(),
                display_name: clean_name.clone(),
                owner_id: "local_personal".into(),
                created_by: "local_personal".into(),
                policy_version,
                host_id: None,
                remote_only: false,
                export_allowed: false,
                created_at: now.clone(),
                updated_at: now.clone(),
            },
            project_dir: final_dir.to_string_lossy().to_string(),
            source_app_id: None,
            source_version: Some(format!("channel@{channel_pid}:v{target_rev}")),
            channel_origin: Some(origin),
            channel_links: Vec::new(),
            channel_current_revision: Some(current_revision),
            channel_creation_source: Some(creation_source),
            channel_sync_error: None,
            status_override: None,
            status_override_by: None,
            status_override_at: None,
            status_override_reason: None,
        };
        self.index
            .upsert_project(&manifest, &final_dir)
            .map_err(crate::pm_err_to_cmd_err)?;
        part.projects.push(rec.clone());
        if let Err(err) = self.save_workspace_partition(PERSONAL_WORKSPACE_ID, &part) {
            self.index
                .remove_project(&local_pid)
                .map_err(crate::pm_err_to_cmd_err)?;
            return Err(err);
        }
        if let Err(err) = materialize_project_staging(&staging, &final_dir, &projects_root) {
            part.projects.pop();
            let partition_rollback = self.save_workspace_partition(PERSONAL_WORKSPACE_ID, &part);
            let index_rollback = self
                .index
                .remove_project(&local_pid)
                .map_err(crate::pm_err_to_cmd_err);
            partition_rollback?;
            index_rollback?;
            return Err(err);
        }
        staging_guard.disarm();
        record_audit(
            &self.index,
            "fade.channel.working_copy.create",
            &local_pid,
            format!(
                "channel_ws={} channel_project={} revision=v{} sha={}",
                channel_ws_id, channel_pid, target_rev, rev_row.archive_sha256
            ),
        );
        Ok(json!({
            "ok": true,
            "project": rec,
            "local_project_id": local_pid,
            "channel_project_id": channel_pid,
            "revision": target_rev,
            "archive_sha256": rev_row.archive_sha256,
            "files_extracted": fs::read_dir(&final_dir).map(|it| it.count()).unwrap_or(0),
        }))
    }

    async fn cmd_working_copy_rebase(
        &self,
        reg: &mut PersistedFadeRegistry,
        caller: &CallerContext,
        local_workspace_id: String,
        local_project_id: String,
        revision: Option<u32>,
    ) -> Result<Value, CommandError> {
        if local_workspace_id.trim() != PERSONAL_WORKSPACE_ID {
            return Err(fade_err(
                ErrorCode::AuthScopeViolation,
                "工作副本只能位于个人工作空间",
                "",
            ));
        }
        let mut part = self.load_workspace_partition(PERSONAL_WORKSPACE_ID)?;
        let mut rec = find_personal_project(&part, local_project_id.trim()).ok_or_else(|| {
            fade_err(
                ErrorCode::ProjectNotFound,
                format!("本地工作副本 `{}` 不存在", local_project_id.trim()),
                "",
            )
        })?;
        let origin = rec
            .channel_origin
            .clone()
            .ok_or_else(|| fade_err(ErrorCode::ValidationFailed, "该项目不是频道工作副本", ""))?;
        let local_id = &rec.envelope.asset_id;
        self.require_project_claim(reg, PERSONAL_WORKSPACE_ID, local_id)?;
        if part.pending_working_copy_updates.contains_key(local_id) {
            self.recover_working_copy_update(&rec, &mut part)?;
            return Err(fade_err(
                ErrorCode::ResourceBusy,
                "已恢复更新中断前的工作副本和原基线",
                "请核对工作副本后再次运行更新。",
            ));
        }
        if origin.locked {
            return Err(fade_err(
                ErrorCode::AuthScopeViolation,
                format!(
                    "工作副本已锁定（{}），禁止更新基线",
                    origin
                        .locked_reason
                        .clone()
                        .unwrap_or_else(|| "授权失效".into())
                ),
                "请恢复频道授权后重新验证。",
            ));
        }
        if part
            .pending_channel_publications
            .iter()
            .any(|pending| pending.local_project_id == *local_id)
        {
            return Err(fade_err(
                ErrorCode::ResourceBusy,
                "当前工作副本有待审申请，暂不能更新基线",
                "请等待审核或撤回后再更新。",
            ));
        }
        let conn = normalize_channel_conn(reg, &origin.channel_workspace_id)?;
        if conn.ws.org_instance_id.as_deref() != Some(origin.channel_instance_id.as_str())
            || conn.ws.organization_id.as_deref() != Some(origin.channel_id.as_str())
        {
            return Err(fade_err(
                ErrorCode::AuthScopeViolation,
                "工作副本来源频道身份不匹配",
                "",
            ));
        }
        let (env, current_revision, _) =
            fetch_channel_project(&conn, &origin.channel_project_id).await?;
        if env.remote_only {
            return Err(fade_err(
                ErrorCode::AuthScopeViolation,
                "频道项目已切换为 remote_only，工作副本被锁定",
                "",
            ));
        }
        self.channel_project_auth(
            reg,
            &origin.channel_workspace_id,
            Some(env.clone()),
            FadeAction::ProjectSourceRead,
            caller,
        )
        .await?;
        let revisions = fetch_channel_revisions(&conn, &origin.channel_project_id).await?;
        let target_rev = revision.unwrap_or(current_revision);
        let rev_row = revisions
            .iter()
            .find(|r| r.revision == target_rev)
            .cloned()
            .ok_or_else(|| {
                fade_err(
                    ErrorCode::ProjectNotFound,
                    format!("频道项目修订 v{target_rev} 不存在"),
                    "",
                )
            })?;
        if rev_row.remote_only {
            return Err(fade_err(
                ErrorCode::AuthScopeViolation,
                "仅远程修订不能成为本地基线",
                "",
            ));
        }
        if rev_row.archive_sha256.is_empty() {
            return Err(fade_err(
                ErrorCode::ValidationFailed,
                "频道修订没有可验证的归档摘要",
                "",
            ));
        }
        if target_rev == origin.base_revision
            && !rev_row
                .archive_sha256
                .eq_ignore_ascii_case(&origin.archive_sha256)
        {
            return Err(working_copy_update_conflict());
        }
        let local = Path::new(&rec.project_dir);
        if !fs::symlink_metadata(local).is_ok_and(|meta| meta.is_dir()) {
            return Err(fade_err(
                ErrorCode::ProjectNotFound,
                "没有可核对的本地工作副本目录",
                "",
            ));
        }
        let archive = download_revision_bytes(&conn, &origin.channel_project_id, &rev_row).await?;
        let parent = self.working_copy_update_parent(&rec)?;
        let (staging, mut guard) = create_project_staging_dir(&parent, "working-copy-update")?;
        let next = staging.join("next");
        extract_project_snapshot_into_dir(&archive, &staging)?;
        // A downloaded working copy has its own identity; compare using that same projection.
        let manifest = stage_working_copy_revision(&archive, &next, &rec)?;
        let files_overwritten = !published_files_match(&next, local)?;
        let mut recovery_path = None;
        if files_overwritten {
            let base_rev = revisions
                .iter()
                .find(|revision| {
                    revision.revision == origin.base_revision
                        && !revision.remote_only
                        && !revision.archive_sha256.is_empty()
                        && revision
                            .archive_sha256
                            .eq_ignore_ascii_case(&origin.archive_sha256)
                })
                .ok_or_else(working_copy_update_conflict)?;
            if target_rev == origin.base_revision || replaceable_directories(&next)?.is_none() {
                return Err(working_copy_update_conflict());
            }
            let base_archive =
                download_revision_bytes(&conn, &origin.channel_project_id, base_rev).await?;
            let (baseline, _baseline_guard) =
                create_project_staging_dir(&parent, "verify-working-copy")?;
            stage_working_copy_revision(&base_archive, &baseline, &rec)?;
            if !clean_working_copy(&baseline, local)? {
                return Err(working_copy_update_conflict());
            }
            let name = staging
                .file_name()
                .and_then(|s| s.to_str())
                .expect("generated staging name");
            part.pending_working_copy_updates
                .insert(local_id.clone(), name.to_owned());
            self.save_workspace_partition(PERSONAL_WORKSPACE_ID, &part)?;
            guard.disarm();
            let previous = staging.join("previous");
            let replace = (|| {
                move_working_copy_dir(local, &previous)?;
                if !clean_working_copy(&baseline, &previous)? {
                    return Err(working_copy_update_conflict());
                }
                move_working_copy_dir(&next, local)?;
                self.index
                    .upsert_project(&manifest, local)
                    .map_err(crate::pm_err_to_cmd_err)?;
                Ok(())
            })();
            if let Err(error) = replace {
                self.recover_working_copy_update(&rec, &mut part)?;
                return Err(error);
            }
            recovery_path = Some(previous);
        }
        let old_rec = rec.clone();
        let now = Utc::now().to_rfc3339();
        if let Some(origin_mut) = rec.channel_origin.as_mut() {
            origin_mut.base_revision = target_rev;
            origin_mut.archive_sha256 = rev_row.archive_sha256.to_ascii_lowercase();
            origin_mut.base_remote_only = env.remote_only;
            origin_mut.locked = false;
            origin_mut.locked_reason = None;
            origin_mut.last_submitted_revision = None;
            origin_mut.updated_at = now.clone();
        }
        rec.channel_current_revision = Some(current_revision);
        rec.source_version = Some(format!(
            "channel@{}:v{target_rev}",
            origin.channel_project_id
        ));
        rec.envelope.updated_at = now.clone();
        if let Some(slot) = part
            .projects
            .iter_mut()
            .find(|p| p.envelope.asset_id == local_project_id.trim())
        {
            *slot = rec.clone();
        }
        part.pending_working_copy_updates
            .remove(&rec.envelope.asset_id);
        if let Err(error) = self.save_workspace_partition(PERSONAL_WORKSPACE_ID, &part) {
            if files_overwritten {
                let mut stored = self.load_workspace_partition(PERSONAL_WORKSPACE_ID)?;
                self.recover_working_copy_update(&old_rec, &mut stored)?;
            }
            return Err(error);
        }
        record_audit(
            &self.index,
            "fade.channel.working_copy.rebase",
            local_project_id.trim(),
            format!(
                "channel_project={} base_revision=v{} files_overwritten={}",
                origin.channel_project_id, target_rev, files_overwritten
            ),
        );
        Ok(json!({
            "ok": true,
            "project": rec,
            "revision": target_rev,
            "files_overwritten": files_overwritten,
            "recovery_path": recovery_path,
        }))
    }

    fn working_copy_update_parent(
        &self,
        record: &FadeProjectRecord,
    ) -> Result<PathBuf, CommandError> {
        let projects = self
            .fade_workspace_dir(PERSONAL_WORKSPACE_ID)
            .join("projects");
        let parent = fs::canonicalize(projects).map_err(working_copy_update_io)?;
        let id = &record.envelope.asset_id;
        if Path::new(id).file_name().and_then(|name| name.to_str()) != Some(id.as_str())
            || Path::new(&record.project_dir) != parent.join(id)
        {
            return Err(fade_err(
                ErrorCode::AuthScopeViolation,
                "非受管工作副本目录，拒绝更新",
                "",
            ));
        }
        Ok(parent)
    }

    fn recover_working_copy_update(
        &self,
        record: &FadeProjectRecord,
        part: &mut WorkspacePartitionStore,
    ) -> Result<(), CommandError> {
        let id = &record.envelope.asset_id;
        let Some(name) = part.pending_working_copy_updates.get(id) else {
            return Ok(());
        };
        let parent = self.working_copy_update_parent(record)?;
        if !name
            .strip_prefix(".wpmmcc-working-copy-update-staging-")
            .is_some_and(|suffix| suffix.len() == 32 && Uuid::parse_str(suffix).is_ok())
        {
            return Err(fade_err(
                ErrorCode::CorruptTrustStore,
                "工作副本恢复记录无效",
                "",
            ));
        }
        let transaction = parent.join(name);
        if !update_path_exists(&transaction)? {
            return Err(fade_err(
                ErrorCode::ResourceBusy,
                "工作副本恢复目录缺失，未改动文件",
                "",
            ));
        }
        let local = Path::new(&record.project_dir);
        restore_working_copy_dirs(local, &transaction)?;
        let manifest = crate::load_project(local)?;
        if &manifest.project_id != id {
            return Err(fade_err(
                ErrorCode::VersionConflict,
                "恢复目录中的项目身份不匹配",
                "",
            ));
        }
        self.index
            .upsert_project(&manifest, local)
            .map_err(crate::pm_err_to_cmd_err)?;
        part.pending_working_copy_updates.remove(id);
        self.save_workspace_partition(PERSONAL_WORKSPACE_ID, part)
    }

    async fn cmd_project_runtime_sync(
        &self,
        reg: &mut PersistedFadeRegistry,
        caller: &CallerContext,
        workspace_id: String,
        project_id: String,
        revision: Option<u32>,
    ) -> Result<Value, CommandError> {
        let conn = normalize_channel_conn(reg, &workspace_id)?;
        let ws_id = workspace_id.trim().to_string();
        let project_id = project_id.trim().to_string();
        let (env, current_revision, creation_source) =
            fetch_channel_project(&conn, &project_id).await?;
        self.channel_project_auth(
            reg,
            &ws_id,
            Some(env.clone()),
            FadeAction::ProjectSourceRead,
            caller,
        )
        .await?;
        let revisions = fetch_channel_revisions(&conn, &project_id).await?;
        let target_rev = revision.unwrap_or(current_revision);
        let rev_row = revisions
            .iter()
            .find(|r| r.revision == target_rev)
            .cloned()
            .ok_or_else(|| {
                fade_err(
                    ErrorCode::ProjectNotFound,
                    format!("频道项目修订 v{target_rev} 不存在"),
                    "",
                )
            })?;
        if rev_row.remote_only || env.remote_only {
            return Err(fade_err(
                ErrorCode::AuthScopeViolation,
                "该修订为 remote_only，仅可在频道环境运行，禁止本地运行同步",
                "",
            ));
        }
        let archive = download_revision_bytes(&conn, &project_id, &rev_row).await?;
        let projects_root = self.fade_workspace_dir(&ws_id).join("projects");
        fs::create_dir_all(&projects_root).map_err(|e| {
            fade_err(
                ErrorCode::InternalError,
                format!("创建运行缓存目录失败: {e}"),
                "",
            )
        })?;
        let dest = projects_root.join(&project_id);
        let staging = projects_root.join(format!(".sync-staging-{}", Uuid::new_v4().simple()));
        let files = match extract_project_snapshot_into_dir(&archive, &staging) {
            Ok(files) => files,
            Err(err) => {
                let _ = fs::remove_dir_all(&staging);
                return Err(err);
            }
        };
        let marker = json!({
            "workspace_id": ws_id,
            "project_id": project_id,
            "revision": target_rev,
            "archive_sha256": rev_row.archive_sha256,
            "synced_at": Utc::now().to_rfc3339(),
            "read_only": true,
        });
        if let Err(e) = fs::write(
            staging.join(RUNTIME_CACHE_MARKER),
            serde_json::to_vec_pretty(&marker).unwrap_or_default(),
        ) {
            let _ = fs::remove_dir_all(&staging);
            return Err(fade_err(
                ErrorCode::InternalError,
                format!("写入运行缓存标记失败: {e}"),
                "",
            ));
        }
        if let Err(error) = remove_dir_if_managed_cache(&dest) {
            let _ = fs::remove_dir_all(&staging);
            return Err(error);
        }
        if let Err(e) = fs::rename(&staging, &dest) {
            let _ = fs::remove_dir_all(&staging);
            return Err(fade_err(
                ErrorCode::InternalError,
                format!("提交运行缓存目录失败: {e}"),
                "",
            ));
        }
        read_only_tree(&dest);
        let now = Utc::now().to_rfc3339();
        let mut ws_env = env.clone();
        ws_env.updated_at = now.clone();
        let mut part = self.load_workspace_partition(&ws_id)?;
        let mut rec = find_personal_project(&part, &project_id).unwrap_or(FadeProjectRecord {
            envelope: ws_env.clone(),
            project_dir: dest.to_string_lossy().to_string(),
            source_app_id: None,
            source_version: None,
            channel_origin: None,
            channel_links: Vec::new(),
            channel_current_revision: None,
            channel_creation_source: None,
            channel_sync_error: None,
            status_override: None,
            status_override_by: None,
            status_override_at: None,
            status_override_reason: None,
        });
        rec.envelope = ws_env.clone();
        rec.project_dir = dest.to_string_lossy().to_string();
        rec.channel_current_revision = Some(current_revision);
        rec.channel_creation_source = Some(creation_source);
        if let Some(slot) = part
            .projects
            .iter_mut()
            .find(|p| p.envelope.asset_id == project_id)
        {
            *slot = rec.clone();
        } else {
            part.projects.push(rec.clone());
        }
        part.denied_runtime_cache_projects.remove(&project_id);
        self.save_workspace_partition(&ws_id, &part)?;
        record_audit(
            &self.index,
            "fade.channel.project_runtime_sync",
            &project_id,
            format!(
                "channel_ws={} revision=v{} sha={} cache={} (runtime cache, not export)",
                ws_id,
                target_rev,
                rev_row.archive_sha256,
                dest.display()
            ),
        );
        Ok(json!({
            "ok": true,
            "project": rec,
            "revision": target_rev,
            "archive_sha256": rev_row.archive_sha256,
            "cache_dir": dest.to_string_lossy(),
            "files_extracted": files.len(),
            "read_only": true,
            "kind": "runtime_sync",
        }))
    }

    async fn cmd_project_export(
        &self,
        reg: &mut PersistedFadeRegistry,
        caller: &CallerContext,
        workspace_id: String,
        project_id: String,
        output_path: String,
        note: Option<String>,
    ) -> Result<Value, CommandError> {
        let conn = normalize_channel_conn(reg, &workspace_id)?;
        let ws_id = workspace_id.trim().to_string();
        let project_id = project_id.trim().to_string();
        let (env, current_revision, _) = fetch_channel_project(&conn, &project_id).await?;
        if env.remote_only {
            return Err(fade_err(
                ErrorCode::AuthScopeViolation,
                "该项目为 remote_only，禁止对外导出",
                "",
            ));
        }
        self.channel_project_auth(
            reg,
            &ws_id,
            Some(env.clone()),
            FadeAction::ProjectExport,
            caller,
        )
        .await?;
        let grant = reg.member_grants.get(&ws_id);
        let authorized_ids = grant
            .map(|g| g.export_authorized_project_ids.clone())
            .unwrap_or_default();
        if !env.export_allowed || !authorized_ids.iter().any(|id| id == &project_id) {
            return Err(fade_err(
                ErrorCode::AuthScopeViolation,
                "该项目未开启对外导出或当前成员未获导出授权",
                "请联系频道管理员在项目策略中开启 export_allowed 并授予导出范围。",
            ));
        }
        if grant.is_none() {
            return Err(fade_err(
                ErrorCode::AuthScopeViolation,
                "缺少频道成员授权上下文",
                "",
            ));
        }
        let revisions = fetch_channel_revisions(&conn, &project_id).await?;
        let rev_row = revisions
            .iter()
            .find(|r| r.revision == current_revision)
            .cloned()
            .ok_or_else(|| {
                fade_err(
                    ErrorCode::ProjectNotFound,
                    "频道项目当前修订不可用",
                    "",
                )
            })?;
        if rev_row.remote_only || !rev_row.export_allowed {
            return Err(fade_err(
                ErrorCode::AuthScopeViolation,
                "当前修订未开启对外导出",
                "",
            ));
        }
        let archive = download_revision_bytes(&conn, &project_id, &rev_row).await?;
        let out = PathBuf::from(output_path.trim());
        if output_path.trim().is_empty() {
            return Err(fade_err(ErrorCode::ValidationFailed, "导出路径不能为空", ""));
        }
        if let Some(parent) = out.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|e| {
                fade_err(
                    ErrorCode::InternalError,
                    format!("创建导出目录失败: {e}"),
                    "",
                )
            })?;
        }
        fs::write(&out, &archive).map_err(|e| {
            fade_err(
                ErrorCode::InternalError,
                format!("写入导出归档失败: {e}"),
                "",
            )
        })?;
        record_audit(
            &self.index,
            "fade.channel.project_export",
            &project_id,
            format!(
                "workspace={} revision=v{} output={} note={:?} sha={}",
                ws_id,
                current_revision,
                out.display(),
                note,
                rev_row.archive_sha256
            ),
        );
        Ok(json!({
            "ok": true,
            "project_id": project_id,
            "revision": current_revision,
            "output_path": out.to_string_lossy(),
            "archive_sha256": rev_row.archive_sha256,
            "archive_size_bytes": archive.len() as u64,
        }))
    }

    /// Submit a channel-side direct project creation publication (`channel_template` /
    /// `channel_app_convert` / `channel_blank` / `channel_import`) from an already staged directory.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn submit_channel_direct_publication(
        &self,
        reg: &PersistedFadeRegistry,
        ws: &FadeWorkspace,
        project_dir: &Path,
        project_id: &str,
        display_name: &str,
        source_kind: ProjectPublicationSourceKind,
        remote_only: bool,
        submitted_by_member_id: &str,
        destination: ChannelProjectDestination,
    ) -> Result<Value, CommandError> {
        let conn = normalize_channel_conn(reg, &ws.workspace_id)?;
        let equivalent_destination = &destination.expected_parent.join(
            destination
                .path
                .file_name()
                .ok_or_else(|| fade_err(ErrorCode::InvalidParams, "项目目标目录无效", ""))?,
        );
        let part = self.load_workspace_partition(&ws.workspace_id)?;
        if let Some(pending) = part.pending_channel_creations.iter().find(|pending| {
            pending
                .destination
                .expected_parent
                .join(pending.destination.path.file_name().unwrap_or_default())
                == *equivalent_destination
        }) {
            return Err(fade_err(
                ErrorCode::ResourceBusy,
                format!(
                    "该目录已有发布申请 `{}`，请勿重复建项",
                    pending.publication_id
                ),
                "请先在频道查看原申请结果并刷新。",
            ));
        }
        let now = Utc::now().to_rfc3339();
        let snapshot = build_project_snapshot(
            project_dir,
            project_id,
            display_name,
            submitted_by_member_id,
            None,
            &now,
        )?;
        let body = json!({
            "source_kind": source_kind.as_str(),
            "project_id": project_id,
            "display_name": display_name,
            "manifest_json": snapshot.manifest,
            "archive_base64": B64.encode(&snapshot.bytes),
            "archive_sha256": snapshot.sha256,
            "archive_size_bytes": snapshot.bytes.len() as u64,
            "remote_only": remote_only,
            "export_allowed": false,
        });
        let response = channel_post_json(&conn, "/v1/channel/project-publications", &body).await?;
        if response["approved"] != true {
            let receipt = &response["publication"];
            let publication_id = receipt["publication_id"]
                .as_str()
                .filter(|id| !id.is_empty())
                .filter(|_| {
                    receipt["target_project_id"] == project_id
                        && receipt["status"] == "pending_review"
                })
                .ok_or_else(|| {
                    fade_err(
                        ErrorCode::ValidationFailed,
                        "频道未返回匹配的建项申请回执",
                        "请先在发布审核列表核对结果，不要重复提交。",
                    )
                })?;
            let mut part = self.load_workspace_partition(&ws.workspace_id)?;
            part.pending_channel_creations
                .push(PendingChannelProjectCreation {
                    publication_id: publication_id.to_string(),
                    project_id: project_id.to_string(),
                    submitted_by_member_id: submitted_by_member_id.to_string(),
                    source_kind,
                    archive_sha256: snapshot.sha256,
                    destination,
                    display_name: display_name.to_string(),
                    idempotency_key: None,
                    submitted_at: Some(now),
                    sync_error: None,
                });
            self.save_workspace_partition(&ws.workspace_id, &part)?;
        }
        Ok(response)
    }

    /// `T2-2` (`REQ-13` / `02-design.md` §9.3): Create a project directly inside a channel workspace
    /// using an isolated temp staging directory, idempotent pending-review recovery, and 4 independent
    /// post-approval status fields (`approved`, `source_readable`, `local_synced`, `local_runnable`).
    #[allow(clippy::too_many_arguments)]
    async fn cmd_channel_project_create(
        &self,
        reg: &mut PersistedFadeRegistry,
        caller: &CallerContext,
        workspace_id: String,
        source: String,
        display_name: String,
        profile: ProjectProfile,
        project_id: Option<String>,
        idempotency_key: Option<String>,
        target_dir: Option<String>,
        remote_only: bool,
        archetype: Option<String>,
        capabilities: Vec<String>,
        scan_dir: Option<String>,
        git_repo_url: Option<String>,
        git_branch: Option<String>,
        git_base_dir: Option<String>,
        existing_local_dir: Option<String>,
    ) -> Result<Value, CommandError> {
        let ws_id = workspace_id.trim().to_string();
        let ws = reg
            .workspaces
            .iter()
            .find(|w| w.workspace_id == ws_id)
            .cloned()
            .ok_or_else(|| {
                fade_err(
                    ErrorCode::AuthScopeViolation,
                    format!("频道工作空间 `{ws_id}` 不存在或未连接"),
                    "请先连接频道后再创建频道项目。",
                )
            })?;
        if ws.workspace_type != FadeWorkspaceType::Organization {
            return Err(fade_err(
                ErrorCode::InvalidParams,
                "fade.channel.project_create 仅用于频道工作空间；个人项目请使用 project.init",
                "请切换到已连接的频道空间。",
            ));
        }
        // REQ-13 rule 6: explicit permission check before scaffolding; never silently convert to personal!
        self.check_workspace_auth(reg, &ws_id, None, FadeAction::ProjectCreate, caller, false)
            .map_err(|mut err| {
                err.hint = "您缺少频道创建项目权限（ProjectCreate），请联系频道管理员开通；不会转为个人项目。".to_string();
                err
            })?;

        let trimmed_name = display_name.trim().to_string();
        if trimmed_name.is_empty() {
            return Err(fade_err(ErrorCode::InvalidParams, "项目名称不能为空", ""));
        }
        let clean_source = source.trim().to_ascii_lowercase();
        let source_kind = match clean_source.as_str() {
            "blank" | "smart" => ProjectPublicationSourceKind::ChannelBlank,
            "git" | "local" => ProjectPublicationSourceKind::ChannelImport,
            other => {
                return Err(fade_err(
                    ErrorCode::InvalidParams,
                    format!("不支持的频道建项来源 `{other}`，仅支持 blank / smart / git / local"),
                    "",
                ));
            }
        };

        let clean_idem = idempotency_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        // Idempotent recovery: if the same idempotency_key already has a pending creation in this
        // channel workspace, return that exact receipt without creating a duplicate submission.
        let part_snapshot = self.load_workspace_partition(&ws_id)?;
        if let Some(ref idem) = clean_idem
            && let Some(existing) = part_snapshot
                .pending_channel_creations
                .iter()
                .find(|p| p.idempotency_key.as_deref() == Some(idem.as_str()))
        {
            let mg = reg.member_grants.get(&ws_id);
            let mut out = json!({
                "ok": true,
                "workspace_id": ws_id,
                "project_id": existing.project_id,
                "display_name": if existing.display_name.is_empty() { trimmed_name } else { existing.display_name.clone() },
                "publication_id": existing.publication_id,
                "pending_review": true,
                "idempotent_replay": true,
                "sync_error": existing.sync_error,
            });
            let states = compute_channel_project_four_states(
                reg.device_records.get(&ws_id),
                mg,
                false,
                remote_only,
                false,
                existing.sync_error.as_deref(),
            );
            if let (Some(dst), Some(src)) = (out.as_object_mut(), states.as_object()) {
                for (k, v) in src {
                    dst.insert(k.clone(), v.clone());
                }
            }
            return Ok(out);
        }

        let pid = match project_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => wpmmcc_protocol::validate_channel_project_id(raw)
                .map_err(|msg| fade_err(ErrorCode::InvalidParams, msg, ""))?,
            None => format!("proj_chn_{}", &Uuid::new_v4().simple().to_string()[..10]),
        };

        let profile_key = match profile {
            ProjectProfile::Web => "web",
            ProjectProfile::Script => "script",
            ProjectProfile::AiLlm => "ai-llm",
            ProjectProfile::Monorepo => "monorepo",
            ProjectProfile::App => "app",
            ProjectProfile::Hardware => "hardware",
        };
        let slug = wpmmcc_protocol::derive_project_dir_slug(&trimmed_name, profile_key);
        let default_projects_root = self.fade_workspace_dir(&ws_id).join("projects");
        fs::create_dir_all(&default_projects_root)
            .map_err(|e| fade_err(ErrorCode::InternalError, format!("创建频道项目根目录失败: {e}"), ""))?;

        let raw_target = target_dir
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                let mut cand = default_projects_root.join(&slug);
                if cand.exists() {
                    for idx in 2u32..=999 {
                        let next = default_projects_root.join(format!("{slug}-{idx}"));
                        if !next.exists() {
                            cand = next;
                            break;
                        }
                    }
                }
                cand
            });
        let abs_target = std::path::absolute(&raw_target)
            .map_err(|e| fade_err(ErrorCode::InvalidParams, format!("无法解析目标目录: {e}"), ""))?;
        let parent = abs_target
            .parent()
            .filter(|_| abs_target.file_name().is_some())
            .ok_or_else(|| fade_err(ErrorCode::InvalidParams, "项目目标目录无效", ""))?;
        fs::create_dir_all(parent)
            .map_err(|e| fade_err(ErrorCode::InternalError, format!("无法创建目标父目录: {e}"), ""))?;
        let expected_parent = normalize_path_for_conflict_check(parent)?;

        // Never touch user files: stage strictly inside an isolated workspace `.staging` dir!
        let staging_root = self.fade_workspace_dir(&ws_id).join(".staging");
        fs::create_dir_all(&staging_root)
            .map_err(|e| fade_err(ErrorCode::InternalError, format!("创建临时暂存根目录失败: {e}"), ""))?;
        let (staging_dir, mut staging_guard) =
            create_project_staging_dir(&staging_root, "channel-create")?;

        let now = Utc::now().to_rfc3339();
        let wpmmcc_proj = WpmmccProject {
            schema_version: "1.0".into(),
            project_id: pid.clone(),
            slug: slug.clone(),
            name: trimmed_name.clone(),
            profile,
            mode: ProjectMode::DevLocal,
            governance_level: "soft_advisory".into(),
            created_at: now.clone(),
            spec_frozen: false,
            code_baseline: None,
        };

        match clean_source.as_str() {
            "blank" => {
                let ws_toml = crate::render_workspace_toml(profile, &slug);
                let run_json = crate::render_default_run_json(profile);
                fs::write(staging_dir.join("workspace.toml"), ws_toml)
                    .map_err(|e| fade_err(ErrorCode::InternalError, e.to_string(), ""))?;
                fs::write(staging_dir.join("run.json"), run_json)
                    .map_err(|e| fade_err(ErrorCode::InternalError, e.to_string(), ""))?;
                fs::write(
                    staging_dir.join(".env.prod.example"),
                    "# 生产环境变量模板\nAPP_PORT=8080\n",
                )
                .map_err(|e| fade_err(ErrorCode::InternalError, e.to_string(), ""))?;
                fs::write(
                    staging_dir.join("README.md"),
                    format!("# {trimmed_name}\n\nCreated in channel workspace `{ws_id}`.\n"),
                )
                .map_err(|e| fade_err(ErrorCode::InternalError, e.to_string(), ""))?;
            }
            "smart" => {
                let synth_input = wpmmcc_protocol::ContainerSynthesisInput {
                    project_name: trimmed_name.clone(),
                    profile,
                    archetype,
                    capabilities,
                    scan_dir,
                    include_compose: Some(true),
                    runtime_preference: None,
                };
                let reg_dir = self.profile.effective_registry_dir();
                let hw_report = self.get_cached_hardware_report();
                let plan = wpmmcc_pm_engine::smart_container::SmartContainerRuleEngine::synthesize_with_report(
                    &synth_input,
                    &hw_report,
                    Some(&reg_dir),
                )
                .map_err(crate::pm_err_to_cmd_err)?;
                fs::write(staging_dir.join("workspace.toml"), &plan.workspace_toml)
                    .map_err(|e| fade_err(ErrorCode::InternalError, e.to_string(), ""))?;
                fs::write(staging_dir.join("run.json"), &plan.run_json)
                    .map_err(|e| fade_err(ErrorCode::InternalError, e.to_string(), ""))?;
                fs::write(staging_dir.join(".env.prod.example"), &plan.env_prod_example)
                    .map_err(|e| fade_err(ErrorCode::InternalError, e.to_string(), ""))?;
                if let Some(ref yml) = plan.compose_yml {
                    let rel = plan
                        .compose_file_rel
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or("deploy/docker-compose.yml");
                    let dest_c = staging_dir.join(rel);
                    if let Some(cp) = dest_c.parent() {
                        fs::create_dir_all(cp)
                            .map_err(|e| fade_err(ErrorCode::InternalError, e.to_string(), ""))?;
                    }
                    fs::write(&dest_c, yml)
                        .map_err(|e| fade_err(ErrorCode::InternalError, e.to_string(), ""))?;
                }
            }
            "local" => {
                let src_raw = existing_local_dir
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        fade_err(
                            ErrorCode::InvalidParams,
                            "source=local 时必须提供 existing_local_dir",
                            "",
                        )
                    })?;
                let src_dir = PathBuf::from(src_raw);
                if !src_dir.is_dir() {
                    return Err(fade_err(
                        ErrorCode::InvalidParams,
                        format!("本地导入目录不存在: `{src_raw}`"),
                        "",
                    ));
                }
                copy_dir_filtered_for_channel_stage(&src_dir, &staging_dir)?;
            }
            "git" => {
                let repo_url = git_repo_url
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        fade_err(
                            ErrorCode::InvalidParams,
                            "source=git 时必须提供 git_repo_url",
                            "",
                        )
                    })?;
                let mut cmd = std::process::Command::new("git");
                cmd.args(["clone", "--depth", "1"]);
                if let Some(br) = git_branch.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    cmd.args(["--branch", br]);
                }
                let clone_dir = staging_root.join(format!("git-{}", Uuid::new_v4().simple()));
                let clone_out = cmd
                    .arg(repo_url)
                    .arg(&clone_dir)
                    .output()
                    .map_err(|e| fade_err(ErrorCode::EnvUnavailable, format!("无法调用 git 克隆仓库: {e}"), ""))?;
                if !clone_out.status.success() {
                    let _ = fs::remove_dir_all(&clone_dir);
                    return Err(fade_err(
                        ErrorCode::EnvUnavailable,
                        format!(
                            "git 克隆失败: {}",
                            String::from_utf8_lossy(&clone_out.stderr).trim()
                        ),
                        "",
                    ));
                }
                let copy_src = git_base_dir
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|sub| clone_dir.join(sub))
                    .unwrap_or_else(|| clone_dir.clone());
                let copy_res = if copy_src.is_dir() {
                    copy_dir_filtered_for_channel_stage(&copy_src, &staging_dir)
                } else {
                    Err(fade_err(ErrorCode::InvalidParams, "指定的仓库子目录不存在", ""))
                };
                let _ = fs::remove_dir_all(&clone_dir);
                copy_res?;
            }
            _ => unreachable!(),
        }

        // Always stamp authoritative channel wpmmcc.json inside staging_dir.
        atomic_write_json(&staging_dir.join("wpmmcc.json"), &wpmmcc_proj)
            .map_err(|e| fade_err(ErrorCode::InternalError, e.to_string(), ""))?;

        let actor = ws
            .active_member_id
            .clone()
            .unwrap_or_else(|| "local_user".into());
        let pub_res = self
            .submit_channel_direct_publication(
                reg,
                &ws,
                &staging_dir,
                &pid,
                &trimmed_name,
                source_kind,
                remote_only,
                &actor,
                ChannelProjectDestination {
                    path: abs_target.clone(),
                    expected_parent: expected_parent.clone(),
                    source_app_id: None,
                    source_version: None,
                },
            )
            .await?;

        let approved = pub_res
            .get("approved")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let mg = reg.member_grants.get(&ws_id).cloned();

        if !approved {
            // Attach idempotency_key + display_name to the newly created pending receipt.
            let pub_id = pub_res["publication"]["publication_id"]
                .as_str()
                .unwrap_or("")
                .to_string();
            if !pub_id.is_empty()
                && let Ok(mut part) = self.load_workspace_partition(&ws_id)
                && let Some(rec) = part
                    .pending_channel_creations
                    .iter_mut()
                    .find(|p| p.publication_id == pub_id)
            {
                rec.idempotency_key = clean_idem;
                rec.display_name = trimmed_name.clone();
                let _ = self.save_workspace_partition(&ws_id, &part);
            }
            let mut out = json!({
                "ok": true,
                "workspace_id": ws_id,
                "project_id": pid,
                "display_name": trimmed_name,
                "publication_id": pub_id,
                "publication": pub_res.get("publication").cloned().unwrap_or(Value::Null),
                "pending_review": true,
            });
            let states = compute_channel_project_four_states(
                reg.device_records.get(&ws_id),
                mg.as_ref(),
                false,
                remote_only,
                false,
                None,
            );
            if let (Some(dst), Some(src)) = (out.as_object_mut(), states.as_object()) {
                for (k, v) in src {
                    dst.insert(k.clone(), v.clone());
                }
            }
            return Ok(out);
        }

        // Auto-approved (project_create_requires_review == false):
        // REQ-13 rule 4: approval adds project scope only, NEVER grants ProjectSourceRead!
        let has_source_read = mg
            .as_ref()
            .is_some_and(|g| g.has_action(FadeAction::ProjectSourceRead));
        let rev_no = pub_res
            .get("revision")
            .and_then(|r| r.get("revision"))
            .and_then(Value::as_u64)
            .unwrap_or(1) as u32;

        let mut local_synced = false;
        let mut sync_error: Option<String> = None;
        let mut materialized_dir = String::new();

        if !remote_only && has_source_read {
            match ensure_new_or_empty_project_dir(&abs_target).and_then(|_| {
                materialize_project_staging(&staging_dir, &abs_target, &expected_parent)
            }) {
                Ok(()) => {
                    staging_guard.disarm();
                    local_synced = true;
                    materialized_dir = abs_target.to_string_lossy().to_string();
                    if let Ok(loaded) = crate::load_project(&abs_target) {
                        let _ = self.index.upsert_project(&loaded, &abs_target);
                    }
                }
                Err(err) => {
                    sync_error = Some(format!("{:?}: {}", err.code, err.message));
                }
            }
        }

        // Persist project metadata in the channel workspace partition (including sync_error if any).
        let mut part = self.load_workspace_partition(&ws_id)?;
        let now_rfc3339 = Utc::now().to_rfc3339();
        part.projects.retain(|p| p.envelope.asset_id != pid);
        part.projects.push(FadeProjectRecord {
            envelope: FadeAssetEnvelope {
                workspace_id: ws.workspace_id.clone(),
                workspace_type: FadeWorkspaceType::Organization,
                organization_id: ws.organization_id.clone(),
                asset_type: FadeAssetType::Project,
                asset_id: pid.clone(),
                display_name: trimmed_name.clone(),
                owner_id: ws
                    .organization_id
                    .clone()
                    .unwrap_or_else(|| ws.workspace_id.clone()),
                created_by: actor.clone(),
                policy_version: ws.policy_version,
                host_id: None,
                remote_only,
                export_allowed: false,
                created_at: now_rfc3339.clone(),
                updated_at: now_rfc3339,
            },
            project_dir: materialized_dir.clone(),
            source_app_id: None,
            source_version: None,
            channel_origin: None,
            channel_links: Vec::new(),
            channel_current_revision: Some(rev_no),
            channel_creation_source: Some(source_kind.as_str().to_string()),
            channel_sync_error: sync_error.clone(),
            status_override: None,
            status_override_by: None,
            status_override_at: None,
            status_override_reason: None,
        });
        self.save_workspace_partition(&ws_id, &part)?;

        // Update local member grant project scope immediately so the creator sees their own project.
        if let Some(mg_mut) = reg.member_grants.get_mut(&ws_id)
            && !mg_mut.granted_project_ids.contains(&pid)
        {
            mg_mut.granted_project_ids.push(pid.clone());
            let _ = self.save_fade_registry(reg);
        }

        let mut out = json!({
            "ok": true,
            "workspace_id": ws_id,
            "project_id": pid,
            "display_name": trimmed_name,
            "revision": rev_no,
            "project_dir": if local_synced { Value::String(materialized_dir) } else { Value::Null },
            "pending_review": false,
            "sync_error": sync_error,
        });
        let states = compute_channel_project_four_states(
            reg.device_records.get(&ws_id),
            mg.as_ref(),
            true,
            remote_only,
            local_synced,
            sync_error.as_deref(),
        );
        if let (Some(dst), Some(src)) = (out.as_object_mut(), states.as_object()) {
            for (k, v) in src {
                dst.insert(k.clone(), v.clone());
            }
        }
        Ok(out)
    }

    /// Lock / unlock personal working copies whenever channel access changes.
    pub(super) fn refresh_working_copy_locks(&self, reg: &PersistedFadeRegistry) -> Result<(), CommandError> {
        let mut part = self.load_workspace_partition(PERSONAL_WORKSPACE_ID)?;
        let mut changed = false;
        let now = Utc::now().to_rfc3339();
        for rec in &mut part.projects {
            let Some(origin) = rec.channel_origin.clone() else {
                continue;
            };
            let mut deny_reason: Option<String> = None;
            if origin.base_remote_only {
                deny_reason = Some("project_remote_only".into());
            }
            if deny_reason.is_none() {
                let channel_ws = reg
                    .workspaces
                    .iter()
                    .find(|w| w.workspace_id == origin.channel_workspace_id);
                match channel_ws {
                    None => deny_reason = Some("channel_workspace_missing".into()),
                    Some(ws) => {
                        if ws.connection_state == FadeConnectionState::DisconnectedLocked
                            || ws.connection_state == FadeConnectionState::RevokedLocked
                            || ws.license_state == FadeLicenseState::ExpiredRestricted
                        {
                            deny_reason = Some(format!(
                                "channel_access_denied:{:?}:{:?}",
                                ws.connection_state, ws.license_state
                            ));
                        } else if ws.connection_state == FadeConnectionState::OfflineLeaseValid {
                            if ws
                                .offline_lease_expires_at
                                .as_deref()
                                .is_some_and(|exp| exp < now.as_str())
                            {
                                deny_reason = Some("offline_lease_expired".into());
                            } else if let Some(lease) =
                                reg.offline_leases.get(&origin.channel_workspace_id)
                            {
                                if lease.payload.expires_at.as_str() < now.as_str() {
                                    deny_reason = Some("offline_lease_expired".into());
                                } else if !lease
                                    .payload
                                    .allowed_actions
                                    .contains(&FadeAction::ProjectSourceRead)
                                {
                                    deny_reason = Some("offline_lease_action_revoked".into());
                                }
                            } else {
                                deny_reason = Some("offline_lease_missing".into());
                            }
                        } else if ws.connection_state != FadeConnectionState::ActiveOnline {
                            deny_reason = Some(format!("channel_state:{:?}", ws.connection_state));
                        } else if let Some(member) = reg.member_grants.get(&origin.channel_workspace_id) {
                            if member.status != "active" {
                                deny_reason = Some("member_inactive".into());
                            } else if !member.has_action(FadeAction::ProjectSourceRead) {
                                deny_reason = Some("project_source_read_revoked".into());
                            } else if !member.is_owner()
                                && !member.granted_project_ids.contains(&origin.channel_project_id)
                            {
                                deny_reason = Some("project_scope_revoked".into());
                            }
                        } else {
                            deny_reason = Some("member_grant_missing".into());
                        }
                    }
                }
                if let Some(device) = reg.device_records.get(&origin.channel_workspace_id)
                    && !device.local_exec_authorized
                    && deny_reason.is_none()
                {
                    // Device local_exec toggle does not revoke read-only working copy access by itself.
                }
            }
            let should_lock = deny_reason.is_some();
            if origin.locked != should_lock
                || (should_lock && origin.locked_reason != deny_reason)
            {
                if let Some(origin_mut) = rec.channel_origin.as_mut() {
                    origin_mut.locked = should_lock;
                    origin_mut.locked_reason = deny_reason;
                    origin_mut.updated_at = now.clone();
                    changed = true;
                }
                rec.envelope.updated_at = now.clone();
            }
        }
        if changed {
            self.save_workspace_partition(PERSONAL_WORKSPACE_ID, &part)?;
        }
        Ok(())
    }

    async fn cmd_channel_admin_request(
        &self,
        reg: &PersistedFadeRegistry,
        workspace_id: Option<&str>,
        base_url: Option<&str>,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Value, CommandError> {
        let ws_id = match workspace_id.map(str::trim).filter(|s| !s.is_empty()) {
            Some(id) => id.to_string(),
            None => {
                let raw_base = base_url
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        fade_err(
                            ErrorCode::InvalidParams,
                            "频道管理请求缺少 workspace_id 或 base_url",
                            "请从当前频道工作空间发起操作。",
                        )
                    })?;
                let normalized = Self::normalize_org_server_url(raw_base)?;
                let matches = reg
                    .workspaces
                    .iter()
                    .filter(|w| {
                        w.workspace_type == FadeWorkspaceType::Organization
                            && w.org_server_url
                                .as_deref()
                                .map(str::trim)
                                .map(|u| u.trim_end_matches('/') == normalized)
                                .unwrap_or(false)
                    })
                    .collect::<Vec<_>>();
                matches
                    .iter()
                    .find(|w| w.workspace_id == reg.active_workspace_id)
                    .or_else(|| matches.first())
                    .map(|w| w.workspace_id.clone())
                    .ok_or_else(|| {
                        fade_err(
                            ErrorCode::AuthScopeViolation,
                            format!("未找到地址为 `{normalized}` 的已连接频道工作空间"),
                            "请先连接该频道工作空间或刷新工作空间列表。",
                        )
                    })?
            }
        };
        let conn = normalize_channel_conn(reg, &ws_id)?;
        let method_norm = method.trim().to_ascii_uppercase();
        let http_method = match method_norm.as_str() {
            "GET" => reqwest::Method::GET,
            "POST" => reqwest::Method::POST,
            "PUT" => reqwest::Method::PUT,
            "DELETE" => reqwest::Method::DELETE,
            _ => {
                return Err(fade_err(
                    ErrorCode::ValidationFailed,
                    format!("不支持的频道管理 HTTP 方法 `{method}`"),
                    "仅支持 GET/POST/PUT/DELETE。",
                ));
            }
        };
        let safe_path = validate_channel_admin_path(&method_norm, path)?;
        let payload = if matches!(http_method, reqwest::Method::POST | reqwest::Method::PUT) {
            body
        } else {
            None
        };
        channel_send_json(&conn, http_method, &safe_path, payload).await
    }

    fn managed_runtime_cache_root(&self, workspace_id: &str) -> Option<PathBuf> {
        if workspace_id.is_empty()
            || workspace_id == PERSONAL_WORKSPACE_ID
            || !workspace_id
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
        {
            return None;
        }
        let workspace = self.fade_workspace_dir(workspace_id);
        let projects = workspace.join("projects");
        let fade = self.fade_root_dir();
        [
            fade.clone(),
            fade.join("workspaces"),
            workspace,
            projects.clone(),
        ]
        .iter()
        .all(|path| fs::symlink_metadata(path).is_ok_and(|m| m.is_dir()))
        .then_some(projects)
    }

    pub(super) fn managed_runtime_cache_projects(
        &self,
        workspace_id: &str,
    ) -> Result<BTreeSet<String>, CommandError> {
        let Some(root) = self.managed_runtime_cache_root(workspace_id) else {
            return Ok(BTreeSet::new());
        };
        let io_error = |e| {
            fade_err(
                ErrorCode::InternalError,
                format!("读取受管运行缓存目录失败: {e}"),
                "",
            )
        };
        let mut ids = BTreeSet::new();
        for entry in fs::read_dir(root).map_err(io_error)? {
            let entry = entry.map_err(io_error)?;
            if let Ok(id) = entry.file_name().into_string()
                && cache_marker_matches(&entry.path(), workspace_id, &id)
            {
                ids.insert(id);
            }
        }
        Ok(ids)
    }

    pub(super) fn cleanup_runtime_cache(
        &self,
        workspace_id: &str,
        project_id: &str,
    ) -> Result<(), CommandError> {
        let Some(root) = self.managed_runtime_cache_root(workspace_id) else {
            return Ok(());
        };
        if Path::new(project_id).file_name() != Some(std::ffi::OsStr::new(project_id))
            || project_id.contains('\\')
        {
            return Ok(());
        }
        let dest = root.join(project_id);
        if !cache_marker_matches(&dest, workspace_id, project_id) {
            return Ok(());
        }
        let io_error = |e| {
            fade_err(
                ErrorCode::InternalError,
                format!("清理受管运行缓存失败: {e}"),
                "",
            )
        };
        let canonical_dest = dest.canonicalize().map_err(io_error)?;
        let overlaps = |path: &str| {
            let path = Path::new(path);
            let overlaps_dir = |candidate: &Path, directory: &Path| {
                candidate.starts_with(directory) || directory.starts_with(candidate)
            };
            overlaps_dir(path, &dest)
                || path
                    .canonicalize()
                    .is_ok_and(|p| overlaps_dir(&p, &canonical_dest))
        };
        if self
            .index
            .list_projects()
            .map_err(crate::pm_err_to_cmd_err)?
            .iter()
            .any(|p| overlaps(&p.root_path))
            || self
                .load_workspace_partition(PERSONAL_WORKSPACE_ID)?
                .projects
                .iter()
                .any(|p| overlaps(&p.project_dir))
        {
            return Ok(());
        }
        // Runtime materialization removes write access only from files. Directory entries
        // can be removed without changing file permissions or visiting symlink targets.
        fs::remove_dir_all(&dest).map_err(io_error)
    }
}

fn cache_marker_matches(dir: &Path, workspace_id: &str, project_id: &str) -> bool {
    read_runtime_cache_marker(dir).is_some_and(|marker| {
        marker_revision(&marker, project_id).is_some()
            && marker
                .get("workspace_id")
                .is_none_or(|id| id.as_str() == Some(workspace_id))
    })
}

pub(super) fn validate_channel_admin_path(
    method: &str,
    raw_path: &str,
) -> Result<String, CommandError> {
    let invalid = || {
        fade_err(
            ErrorCode::AuthScopeViolation,
            "频道管理请求路径不在允许的频道接口范围内",
            "请刷新应用；频道管理仅允许访问 /v1/channel 下的角色、策略、成员、资产、审核与运行绑定接口。",
        )
    };
    let path = raw_path.trim();
    if !path.starts_with("/v1/channel/")
        || path.contains("..")
        || path.contains('\\')
        || path.contains("//")
        || path.contains('#')
        || path.chars().any(char::is_control)
    {
        return Err(invalid());
    }
    let (path_only, query) = match path.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (path, None),
    };
    let segs: Vec<&str> = path_only
        .trim_start_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
    if segs.first() != Some(&"v1") || segs.get(1) != Some(&"channel") {
        return Err(invalid());
    }
    let rest = &segs[2..];
    let allowed = matches!(
        (method, rest),
        ("GET", ["roles"])
            | ("POST", ["roles"])
            | ("PUT", ["roles", _])
            | ("DELETE", ["roles", _])
            | ("GET", ["policy"])
            | ("PUT", ["policy"])
            | ("POST", ["policy"])
            | ("PUT", ["policy", "member-cap"])
            | ("POST", ["policy", "member-cap"])
            | ("GET", ["members"])
            | ("GET", ["members", _])
            | ("PUT", ["members", _, "grants"])
            | ("GET", ["assets"])
            | ("POST", ["assets"])
            | ("GET", ["audit-logs"])
            | ("GET", ["runtime-bindings"])
            | ("POST", ["runtime-bindings", _, "release"])
            | ("POST", ["runtime-bindings", _, "revoke"])
            | ("GET", ["containers"])
            | ("POST", ["containers"])
            | ("POST", ["containers", _, "leave"])
            | ("POST", ["containers", _, "status"])
            | ("POST", ["projects", _, "status"])
            | ("GET", ["project-publications"])
            | ("POST", ["project-publications"])
            | ("POST", ["project-publications", _, "review"])
            | ("POST", ["project-publications", _, "withdraw"])
            | ("GET", ["projects", _, "revisions"])
            | ("POST", ["projects", _, "revisions", _, "rollback"])
            | ("GET", ["auth", "me"])
            | ("POST", ["auth", "change-password"])
            | ("GET", ["join-requests"])
            | ("POST", ["join-requests", _, "decision"])
            | ("GET", ["join-delegation"])
            | ("PUT", ["join-delegation"])
            | ("POST", ["sync", "trigger"])
            | ("GET", ["sync", "status"])
    );
    if !allowed {
        return Err(invalid());
    }
    if let Some(q) = query {
        let query_allowed = method == "GET"
            && matches!(
                rest,
                ["audit-logs"]
                    | ["runtime-bindings"]
                    | ["project-publications"]
                    | ["projects", _, "revisions"]
                    | ["join-requests"]
            )
            && q.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '=' | '&' | '_' | '-' | '%' | '.'));
        if !query_allowed {
            return Err(invalid());
        }
    }
    Ok(path.to_string())
}

pub(super) fn urlencoding(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn channel_admin_path_allowlist_blocks_escape_and_unknown_routes() {
        for (method, path) in [
            ("GET", "/v1/channel/roles"),
            ("POST", "/v1/channel/roles"),
            ("PUT", "/v1/channel/roles/role_custom"),
            ("DELETE", "/v1/channel/roles/role_custom"),
            ("GET", "/v1/channel/policy"),
            ("PUT", "/v1/channel/policy"),
            ("PUT", "/v1/channel/policy/member-cap"),
            ("POST", "/v1/channel/policy/member-cap"),
            ("GET", "/v1/channel/members"),
            ("GET", "/v1/channel/members/m_1"),
            ("PUT", "/v1/channel/members/m_1/grants"),
            ("GET", "/v1/channel/auth/me"),
            ("POST", "/v1/channel/auth/change-password"),
            ("GET", "/v1/channel/join-requests"),
            ("GET", "/v1/channel/join-requests?status=pending&limit=50"),
            ("POST", "/v1/channel/join-requests/capp_1/decision"),
            ("GET", "/v1/channel/join-delegation"),
            ("PUT", "/v1/channel/join-delegation"),
            ("POST", "/v1/channel/sync/trigger"),
            ("GET", "/v1/channel/sync/status"),
            ("GET", "/v1/channel/assets"),
            ("GET", "/v1/channel/audit-logs?limit=20"),
            ("GET", "/v1/channel/runtime-bindings?status=active"),
            ("POST", "/v1/channel/runtime-bindings/b_1/release"),
            ("POST", "/v1/channel/runtime-bindings/b_1/revoke"),
            ("GET", "/v1/channel/project-publications?status=pending_review"),
            ("POST", "/v1/channel/project-publications"),
            ("POST", "/v1/channel/project-publications/p_1/review"),
            ("POST", "/v1/channel/project-publications/p_1/withdraw"),
            ("GET", "/v1/channel/projects/proj_1/revisions"),
            ("POST", "/v1/channel/projects/proj_1/revisions/1/rollback"),
        ] {
            assert!(
                validate_channel_admin_path(method, path).is_ok(),
                "expected allowed: {method} {path}"
            );
        }
        for (method, path) in [
            ("GET", "/v1/channel/../owner/export"),
            ("GET", "/v1/channel//roles"),
            ("GET", "/v1/channel/roles#frag"),
            ("GET", "/v1/channel/roles?x=1"),
            ("GET", "/v1/channel/projects"),
            ("POST", "/v1/channel/projects"),
            ("GET", "/v1/channel/auth/session"),
            ("DELETE", "/v1/channel/policy"),
            ("DELETE", "/v1/channel/members/m_1"),
            ("GET", "/v1/channel/audit"),
            ("POST", "/v1/channel/audit-logs"),
        ] {
            assert!(
                validate_channel_admin_path(method, path).is_err(),
                "expected rejected: {method} {path}"
            );
        }
    }

    #[test]
    fn working_copy_directory_recovery_preserves_late_edits_and_is_idempotent() {
        let (base, _guard) =
            create_project_staging_dir(&std::env::temp_dir(), "working-copy-recovery").unwrap();
        let local = base.join("local");
        let transaction = base.join("transaction");
        let previous = transaction.join("previous");
        let next = transaction.join("next");
        fs::create_dir(&local).unwrap();
        fs::create_dir_all(&next).unwrap();
        fs::write(local.join("version.txt"), b"r1").unwrap();
        fs::write(next.join("version.txt"), b"r2").unwrap();
        restore_working_copy_dirs(&local, &transaction).unwrap();
        assert_eq!(fs::read(&local.join("version.txt")).unwrap(), b"r1");

        move_working_copy_dir(&local, &previous).unwrap();
        restore_working_copy_dirs(&local, &transaction).unwrap();
        assert_eq!(fs::read(&local.join("version.txt")).unwrap(), b"r1");
        assert_eq!(fs::read(&next.join("version.txt")).unwrap(), b"r2");

        move_working_copy_dir(&local, &previous).unwrap();
        fs::create_dir(&local).unwrap();
        fs::write(
            local.join("editor.txt"),
            b"unrelated new directory contents",
        )
        .unwrap();
        assert_eq!(
            restore_working_copy_dirs(&local, &transaction)
                .unwrap_err()
                .code,
            ErrorCode::ResourceBusy
        );
        assert_eq!(
            fs::read(local.join("editor.txt")).unwrap(),
            b"unrelated new directory contents"
        );
        assert_eq!(fs::read(previous.join("version.txt")).unwrap(), b"r1");
        fs::rename(&local, base.join("unrelated")).unwrap();

        move_working_copy_dir(&next, &local).unwrap();
        fs::write(local.join("late.txt"), b"keep my edits").unwrap();
        for _ in 0..2 {
            restore_working_copy_dirs(&local, &transaction).unwrap();
            assert_eq!(fs::read(local.join("version.txt")).unwrap(), b"r1");
            assert_eq!(fs::read(next.join("version.txt")).unwrap(), b"r2");
            assert_eq!(fs::read(next.join("late.txt")).unwrap(), b"keep my edits");
        }
    }

    #[test]
    fn working_copy_update_treats_ignored_content_as_local_data() {
        let (root, _guard) =
            create_project_staging_dir(&std::env::temp_dir(), "working-copy-clean-check").unwrap();
        let (base, local) = (root.join("base"), root.join("local"));
        for dir in [&base, &local] {
            fs::create_dir(dir).unwrap();
            fs::write(dir.join("README.md"), b"same files").unwrap();
        }
        assert!(clean_working_copy(&base, &local).unwrap());
        fs::create_dir(local.join(".git")).unwrap();
        fs::write(local.join(".git").join("local-state"), b"preserve").unwrap();
        assert!(published_files_match(&base, &local).unwrap());
        assert!(!clean_working_copy(&base, &local).unwrap());
        assert_eq!(
            fs::read(local.join(".git").join("local-state")).unwrap(),
            b"preserve"
        );
    }

    #[test]
    fn project_snapshot_round_trips_at_entry_limit_and_preserves_scaffold() {
        let (base, _guard) =
            create_project_staging_dir(&std::env::temp_dir(), "snapshot-test").unwrap();
        let input = base.join("project");
        fs::create_dir_all(input.join("scaffold")).unwrap();
        fs::write(input.join("scaffold/index.txt"), b"inner").unwrap();
        fs::write(input.join("index.txt"), b"outer").unwrap();
        fs::write(input.join(".env.dist"), b"EXAMPLE=placeholder\n").unwrap();
        for i in 3..9_999 {
            fs::write(input.join(format!("{i}.txt")), b"x").unwrap();
        }
        let pack = || {
            build_project_snapshot(
                &input,
                "source",
                "Project",
                "owner",
                None,
                "2026-01-01T00:00:00Z",
            )
        };
        assert_eq!(pack().unwrap().manifest.files.len(), 9_999);
        fs::write(input.join("last.txt"), b"x").unwrap();
        let snapshot = pack().unwrap();
        assert_eq!(snapshot.manifest.files.len(), 10_000);
        let output = base.join("output");
        fs::create_dir(&output).unwrap();
        assert_eq!(
            extract_project_snapshot_into_dir(&snapshot.bytes, &output)
                .unwrap()
                .len(),
            10_000
        );
        assert_eq!(
            fs::read(output.join("scaffold/index.txt")).unwrap(),
            b"inner"
        );
        assert_eq!(fs::read(output.join("index.txt")).unwrap(), b"outer");
        assert!(output.join(".env.dist").is_file());
        fs::write(input.join("extra.txt"), b"x").unwrap();
        assert!(pack().err().unwrap().message.contains("10000"));
        fs::remove_file(input.join("extra.txt")).unwrap();
        fs::File::create(input.join("last.txt"))
            .unwrap()
            .set_len(MAX_EXTRACT_ARCHIVE_ENTRY_BYTES + 1)
            .unwrap();
        assert!(pack().err().unwrap().message.contains("单文件上限"));
    }

    #[test]
    fn project_snapshot_round_trips_at_size_limits() {
        const MIB: usize = 1 << 20;
        let (base, _guard) =
            create_project_staging_dir(&std::env::temp_dir(), "snapshot-size").unwrap();
        let input = base.join("compressible");
        fs::create_dir(&input).unwrap();
        let pack = |path: &Path| {
            build_project_snapshot(
                path,
                "source",
                "Project",
                "owner",
                None,
                "2026-01-01T00:00:00Z",
            )
        };
        for i in 0..8 {
            fs::File::create(input.join(format!("{i}.bin")))
                .unwrap()
                .set_len(16 << 20)
                .unwrap();
        }
        let snapshot = pack(&input).unwrap();
        assert!(snapshot.bytes.len() < MIB);
        let output = base.join("unpacked-compressible");
        assert_eq!(
            extract_project_snapshot_into_dir(&snapshot.bytes, &output)
                .unwrap()
                .len(),
            8
        );
        assert!(published_files_match(&input, &output).unwrap());
        fs::write(input.join("extra.bin"), [0]).unwrap();
        assert!(pack(&input).err().unwrap().message.contains("未压缩体积"));

        let input = base.join("incompressible");
        fs::create_dir(&input).unwrap();
        let mut state = 0x1234_5678_9abc_def0_u64;
        let mut bytes = vec![0; 16 * MIB];
        for i in 0..4 {
            for chunk in bytes.chunks_exact_mut(8) {
                // Deterministic high-entropy fixture, not security-sensitive randomness.
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                chunk.copy_from_slice(&state.to_le_bytes());
            }
            let len = if i == 3 { 15 * MIB } else { 16 * MIB };
            fs::write(input.join(format!("{i}.bin")), &bytes[..len]).unwrap();
        }
        let snapshot = pack(&input).unwrap();
        assert!((63 * MIB..=64 * MIB).contains(&snapshot.bytes.len()));
        let output = base.join("unpacked-incompressible");
        assert_eq!(
            extract_project_snapshot_into_dir(&snapshot.bytes, &output)
                .unwrap()
                .len(),
            4
        );
        assert!(published_files_match(&input, &output).unwrap());
        fs::write(input.join("3.bin"), bytes).unwrap();
        assert!(
            pack(&input)
                .err()
                .unwrap()
                .message
                .contains("压缩后的项目快照")
        );
    }

    #[test]
    fn project_snapshot_extracts_legacy_tar_layouts() {
        let (base, _guard) =
            create_project_staging_dir(&std::env::temp_dir(), "snapshot-legacy").unwrap();
        let contents = b"#!/bin/sh\nexit 0\n";
        let mut tar = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_ustar();
        header.set_size(contents.len() as u64);
        header.set_mode(0o755);
        header.set_cksum();
        tar.append_data(&mut header, "./scaffold/run.sh", contents.as_slice())
            .unwrap();
        let tar = tar.into_inner().unwrap();
        let zstd = zstd::stream::encode_all(tar.as_slice(), 1).unwrap();
        for (format, bytes) in [("tar", tar), ("zstd", zstd)] {
            let output = base.join(format);
            let files = extract_project_snapshot_into_dir(&bytes, &output).unwrap();
            assert_eq!(files, ["scaffold/run.sh"]);
            assert_eq!(fs::read(output.join("scaffold/run.sh")).unwrap(), contents);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                assert_eq!(
                    fs::metadata(output.join("scaffold/run.sh"))
                        .unwrap()
                        .permissions()
                        .mode()
                        & 0o777,
                    0o755
                );
            }
        }
    }

    #[test]
    #[cfg(unix)]
    fn project_snapshot_round_trips_executable_files() {
        use std::os::unix::fs::PermissionsExt;

        let (base, _guard) =
            create_project_staging_dir(&std::env::temp_dir(), "snapshot-mode").unwrap();
        let input = base.join("project");
        fs::create_dir(&input).unwrap();
        fs::write(input.join("start.sh"), b"#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(input.join("start.sh"), fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(input.join("README.md"), b"sample").unwrap();
        let snapshot = build_project_snapshot(
            &input,
            "source",
            "Project",
            "owner",
            None,
            "2026-01-01T00:00:00Z",
        )
        .unwrap();
        let output = base.join("output");
        extract_project_snapshot_into_dir(&snapshot.bytes, &output).unwrap();
        let mode = |name: &str| {
            fs::metadata(output.join(name))
                .unwrap()
                .permissions()
                .mode()
                & 0o777
        };
        assert_eq!(mode("start.sh"), 0o755);
        assert_eq!(mode("README.md"), 0o644);
        assert!(published_files_match(&input, &output).unwrap());
        read_only_tree(&output);
        assert_eq!(mode("start.sh"), 0o555);
        assert_eq!(mode("README.md"), 0o444);
        make_tree_writable(&output);
        assert_eq!(mode("start.sh"), 0o755);
        assert_eq!(mode("README.md"), 0o644);
        fs::set_permissions(output.join("start.sh"), fs::Permissions::from_mode(0o644)).unwrap();
        assert!(!published_files_match(&input, &output).unwrap());
    }

    #[test]
    fn snapshot_excludes_sensitive_files_cache_and_symlinks() {
        let base = std::env::temp_dir().join(format!("cp_snap_{}", Uuid::new_v4().simple()));
        let src = base.join("proj");
        fs::create_dir_all(src.join("src")).unwrap();
        fs::create_dir_all(src.join(".git")).unwrap();
        fs::create_dir_all(src.join("node_modules")).unwrap();
        fs::write(src.join("src").join("main.rs"), b"fn main() {}\n").unwrap();
        fs::write(src.join(".env"), b"SECRET=1").unwrap();
        fs::write(src.join(".env.example"), b"SECRET=").unwrap();
        fs::write(src.join(".git").join("config"), b"secret").unwrap();
        fs::write(src.join("node_modules").join("pkg.js"), b"x").unwrap();
        fs::write(src.join("id_rsa"), b"key").unwrap();
        fs::write(src.join("private.pem"), b"key").unwrap();
        fs::write(src.join(".DS_Store"), b"x").unwrap();
        #[cfg(unix)]
        {
            let _ = std::os::unix::fs::symlink(src.join("src").join("main.rs"), src.join("link.rs"));
        }
        let snap = build_project_snapshot(
            &src,
            "proj_snap",
            "Snap",
            "m_1",
            Some(2),
            "2026-12-28T00:00:00Z",
        )
        .unwrap();
        let paths: Vec<String> = snap.manifest.files.iter().map(|f| f.path.clone()).collect();
        assert!(paths.contains(&"src/main.rs".to_string()), "{paths:?}");
        assert!(paths.contains(&".env.example".to_string()), "{paths:?}");
        for forbidden in [".env", ".git/config", "node_modules/pkg.js", "id_rsa", "private.pem", ".DS_Store", "link.rs"] {
            assert!(!paths.iter().any(|p| p == forbidden), "unexpected {forbidden} in {paths:?}");
        }
        assert!(snap.manifest.excluded.iter().any(|p| p == ".env"));
        assert!(snap.manifest.excluded.iter().any(|p| p == ".git/"));
        assert_eq!(snap.sha256.len(), 64);
        assert_eq!(snap.manifest.base_revision, Some(2));
        let out = base.join("out");
        extract_archive_bytes_into_dir(&snap.bytes, &out).unwrap();
        assert_eq!(
            fs::read_to_string(out.join("src").join("main.rs")).unwrap(),
            "fn main() {}\n"
        );
        assert!(!out.join(".env").exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn publish_local_project_uploads_clean_snapshot_and_records_channel_link() {
        use axum::{Router, extract::Json, routing::get};
        use std::sync::{Arc, Mutex};
        use tokio::net::TcpListener;
        let base = std::env::temp_dir().join(format!("cp_pub_{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&base).unwrap();
        let now = Utc::now().to_rfc3339();
        let captured_approved = Arc::new(Mutex::new(Value::Null));
        let cap_clone = Arc::clone(&captured_approved);
        let pending_row = Arc::new(Mutex::new(Value::Null));
        let pending_list = Arc::clone(&pending_row);
        let pending_post = Arc::clone(&pending_row);
        let ws_id_for_route = FadeWorkspace::canonical_org_workspace_id("inst_pub", "org_pub");
        let ws_id_route = ws_id_for_route.clone();
        let now_route = now.clone();
        let app = Router::new()
            .route(
                "/v1/channel/projects",
                get(move || {
                    let ws_id = ws_id_route.clone();
                    let now = now_route.clone();
                    async move {
                        Json(json!({
                            "ok": true,
                            "projects": [{
                                "envelope": FadeAssetEnvelope {
                                    workspace_id: ws_id,
                                    workspace_type: FadeWorkspaceType::Organization,
                                    organization_id: Some("org_pub".into()),
                                    asset_type: FadeAssetType::Project,
                                    asset_id: "proj_ch".into(),
                                    display_name: "Channel Project".into(),
                                    owner_id: "org_pub".into(),
                                    created_by: "m_owner".into(),
                                    policy_version: 1,
                                    host_id: None,
                                    remote_only: false,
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
                "/v1/channel/project-publications",
                get(move || {
                    let row = pending_list.lock().unwrap().clone();
                    async move { Json(json!({"ok": true, "publications": [row]})) }
                })
                .post(move |Json(body): Json<Value>| {
                    let cap = Arc::clone(&cap_clone);
                    let pending = Arc::clone(&pending_post);
                    async move {
                        let first = body.get("target_project_id").is_none();
                        *cap.lock().unwrap() = body;
                        if first {
                            let row = pending.lock().unwrap().clone();
                            return Json(
                                json!({"ok": true, "approved": false, "publication": row}),
                            );
                        }
                        Json(json!({
                            "ok": true,
                            "approved": true,
                            "project": { "asset_id": "proj_ch" },
                            "revision": { "revision": 2 },
                        }))
                    }
                }),
            );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let bus = CommandBus::new_test_unlocked(crate::ProfileConfig::resolve_with_home(
            &base,
            Some("cp_pub"),
        ));
        let mut reg = bus.load_fade_registry().unwrap();
        let mut ws = reg.workspaces[0].clone();
        ws.workspace_id = ws_id_for_route.clone();
        ws.workspace_type = FadeWorkspaceType::Organization;
        ws.display_name = "Pub Org".into();
        ws.organization_id = Some("org_pub".into());
        ws.org_instance_id = Some("inst_pub".into());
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
        reg.org_tokens.insert(ws_id_for_route.clone(), "tok_pub".into());
        reg.member_grants.insert(
            ws_id_for_route.clone(),
            FadeOrgMemberGrant {
                member_id: "m_owner".into(),
                org_instance_id: "inst_pub".into(),
                organization_id: "org_pub".into(),
                login_handle: "owner".into(),
                display_name: "Owner".into(),
                department_id: None,
                role_id: "owner".into(),
                role_name: "Owner".into(),
                status: "active".into(),
                extra_actions: vec![],
                denied_actions: vec![],
                effective_actions: FadeOrgRole::Owner.default_template_actions(),
                granted_project_ids: vec!["proj_ch".into()],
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
            ws_id_for_route.clone(),
            FadeDeviceRecord {
                device_id: reg.device_id.clone(),
                organization_id: "org_pub".into(),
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
        let proj_dir = bus
            .fade_workspace_dir(PERSONAL_WORKSPACE_ID)
            .join("projects")
            .join("local_pub_1");
        fs::create_dir_all(proj_dir.join("src")).unwrap();
        fs::write(proj_dir.join("src").join("main.rs"), b"fn main() {}\n").unwrap();
        fs::write(proj_dir.join(".env"), b"API_KEY=secret").unwrap();
        fs::write(proj_dir.join(".env.example"), b"API_KEY=").unwrap();
        let mut part = bus.load_workspace_partition(PERSONAL_WORKSPACE_ID).unwrap();
        part.projects.push(FadeProjectRecord {
            envelope: FadeAssetEnvelope {
                workspace_id: PERSONAL_WORKSPACE_ID.into(),
                workspace_type: FadeWorkspaceType::Personal,
                organization_id: None,
                asset_type: FadeAssetType::Project,
                asset_id: "local_pub_1".into(),
                display_name: "Local Pub".into(),
                owner_id: "local_personal".into(),
                created_by: "local_personal".into(),
                policy_version: 1,
                host_id: None,
                remote_only: false,
                export_allowed: true,
                created_at: now.clone(),
                updated_at: now.clone(),
            },
            project_dir: proj_dir.to_string_lossy().to_string(),
            source_app_id: None,
            source_version: None,
            channel_origin: None,
            channel_links: vec![],
            channel_current_revision: None,
            channel_creation_source: None,
            channel_sync_error: None,
            status_override: None,
            status_override_by: None,
            status_override_at: None,
            status_override_reason: None,
        });
        bus.save_workspace_partition(PERSONAL_WORKSPACE_ID, &part)
            .unwrap();

        let publish_first = || {
            bus.dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeChannelProjectPublish {
                    source_workspace_id: PERSONAL_WORKSPACE_ID.into(),
                    channel_workspace_id: ws_id_for_route.clone(),
                    project_id: "local_pub_1".into(),
                    target_project_id: None,
                    base_revision: None,
                    source_kind: ProjectPublicationSourceKind::LocalPublish,
                    display_name: None,
                    remote_only: false,
                    export_allowed: false,
                    note: None,
                    snapshot_id: None,
                    expected_archive_sha256: None,
                },
            )
        };
        for (id, decision) in [
            ("pr_reject", "rejected"),
            ("pr_withdraw", "withdrawn"),
            ("pr_approve", "approved"),
        ] {
            *pending_row.lock().unwrap() = json!({
                "publication_id": id,
                "source_kind": "local_publish",
                "target_project_id": "proj_ch",
                "submitted_by_member_id": "m_owner",
                "submitted_at": now,
                "created_at": now,
                "updated_at": now,
                "status": "pending_review",
                "display_name": "Local Pub",
                "archive_sha256": "digest",
                "archive_size_bytes": 1,
                "remote_only": false,
                "export_allowed": false,
            });
            let response = publish_first().await;
            assert!(response.ok, "{id}: {:?}", response.error);
            assert_eq!(response.data.unwrap()["channel_project_id"], "proj_ch");
            let posted = captured_approved.lock().unwrap().clone();
            assert_eq!(posted["source_project_id"], "local_pub_1");
            assert!(posted.get("project_id").is_none());
            let matching = bus.load_workspace_partition(PERSONAL_WORKSPACE_ID).unwrap();
            assert_eq!(matching.pending_channel_publications.len(), 1);
            assert!(matching.projects[0].channel_links.is_empty());
            let repeat = publish_first().await;
            assert_eq!(repeat.error.unwrap().code, ErrorCode::ResourceBusy);

            pending_row.lock().unwrap()["status"] = json!(decision);
            if decision == "approved" {
                pending_row.lock().unwrap()["proposed_revision"] = json!(1);
            }
            bus.reconcile_channel_publications(&reg, PERSONAL_WORKSPACE_ID, &ws_id_for_route)
                .await
                .unwrap();
            let reread = bus.load_workspace_partition(PERSONAL_WORKSPACE_ID).unwrap();
            assert!(reread.pending_channel_publications.is_empty());
            if decision == "approved" {
                assert_eq!(reread.projects[0].channel_links[0].base_revision, Some(1));
            } else {
                assert!(reread.projects[0].channel_links.is_empty());
            }
        }

        let env = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeChannelProjectPublish {
                    source_workspace_id: PERSONAL_WORKSPACE_ID.into(),
                    channel_workspace_id: ws_id_for_route.clone(),
                    project_id: "local_pub_1".into(),
                    target_project_id: Some("proj_ch".into()),
                    base_revision: Some(1),
                    source_kind: ProjectPublicationSourceKind::LocalPublish,
                    display_name: Some("Local Pub".into()),
                    remote_only: false,
                    export_allowed: false,
                    note: Some("update".into()),
                    snapshot_id: None,
                    expected_archive_sha256: None,
                },
            )
            .await;
        assert!(env.ok, "{:?}", env.error);
        let data = env.data.unwrap();
        assert_eq!(data["approved"], true);
        assert_eq!(data["channel_project_id"], "proj_ch");
        let body = captured_approved.lock().unwrap().clone();
        assert_eq!(body["target_project_id"], "proj_ch");
        assert_eq!(body["base_revision"], 1);
        assert_eq!(body["source_kind"], "local_publish");
        let paths: Vec<String> = body["manifest_json"]["files"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["path"].as_str().unwrap().to_string())
            .collect();
        assert!(paths.contains(&"src/main.rs".to_string()));
        assert!(paths.contains(&".env.example".to_string()));
        assert!(!paths.iter().any(|p| p == ".env"), "{paths:?}");
        let archive = B64.decode(body["archive_base64"].as_str().unwrap()).unwrap();
        assert_eq!(sha256_hex(&archive), body["archive_sha256"].as_str().unwrap());
        let out = base.join("extracted");
        extract_archive_bytes_into_dir(&archive, &out).unwrap();
        assert!(out.join("src").join("main.rs").is_file());
        assert!(!out.join(".env").exists());
        let refreshed = bus.load_workspace_partition(PERSONAL_WORKSPACE_ID).unwrap();
        let rec = find_personal_project(&refreshed, "local_pub_1").unwrap();
        assert_eq!(rec.channel_links.len(), 1);
        assert_eq!(rec.channel_links[0].channel_project_id, "proj_ch");
        assert_eq!(rec.channel_links[0].base_revision, Some(2));
        assert_eq!(rec.channel_links[0].last_submitted_base_revision, Some(1));
        let _ = fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn publish_preview_freezes_snapshot_and_targets_record_independent_results() {
        use axum::{
            Router,
            extract::Json,
            http::{HeaderMap, StatusCode},
            response::IntoResponse,
            routing::post,
        };
        use std::sync::{
            Arc, Mutex,
            atomic::{AtomicU32, Ordering},
        };
        use tokio::net::TcpListener;

        let base = std::env::temp_dir().join(format!("cp_freeze_{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&base).unwrap();
        let now = Utc::now().to_rfc3339();
        let captured = Arc::new(Mutex::new(Vec::<(String, Value)>::new()));
        let captured_by_handler = Arc::clone(&captured);
        let a_posts = Arc::new(AtomicU32::new(0));
        let b_attempts = Arc::new(AtomicU32::new(0));
        let a_posts_route = Arc::clone(&a_posts);
        let b_attempts_route = Arc::clone(&b_attempts);
        let app = Router::new().route(
            "/v1/channel/project-publications",
            post(move |headers: HeaderMap, Json(body): Json<Value>| {
                let captured = Arc::clone(&captured_by_handler);
                let a_posts = Arc::clone(&a_posts_route);
                let b_attempts = Arc::clone(&b_attempts_route);
                async move {
                    let auth = headers
                        .get("authorization")
                        .and_then(|value| value.to_str().ok())
                        .unwrap_or_default()
                        .to_string();
                    if auth.ends_with("tok_a") {
                        a_posts.fetch_add(1, Ordering::SeqCst);
                        captured.lock().unwrap().push(("A".into(), body));
                        return (
                            StatusCode::OK,
                            Json(json!({
                                "ok": true,
                                "approved": true,
                                "project": { "asset_id": "proj_a" },
                                "revision": { "revision": 1 },
                            })),
                        )
                            .into_response();
                    }
                    if auth.ends_with("tok_b") {
                        if b_attempts.fetch_add(1, Ordering::SeqCst) == 0 {
                            return (
                                StatusCode::SERVICE_UNAVAILABLE,
                                Json(json!({
                                    "ok": false,
                                    "code": "temporary_unavailable",
                                    "message": "频道暂时不可用",
                                })),
                            )
                                .into_response();
                        }
                        captured.lock().unwrap().push(("B".into(), body));
                        return (
                            StatusCode::OK,
                            Json(json!({
                                "ok": true,
                                "approved": true,
                                "project": { "asset_id": "proj_b" },
                                "revision": { "revision": 1 },
                            })),
                        )
                            .into_response();
                    }
                    (
                        StatusCode::UNAUTHORIZED,
                        Json(json!({"ok": false, "message": "unknown token"})),
                    )
                        .into_response()
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let bus = CommandBus::new_test_unlocked(crate::ProfileConfig::resolve_with_home(
            &base,
            Some("cp_freeze"),
        ));
        let mut reg = bus.load_fade_registry().unwrap();
        for (inst, org, token, member, project) in [
            ("inst_a", "org_a", "tok_a", "m_a", "proj_a"),
            ("inst_b", "org_b", "tok_b", "m_b", "proj_b"),
        ] {
            let ws_id = FadeWorkspace::canonical_org_workspace_id(inst, org);
            let mut ws = reg.workspaces[0].clone();
            ws.workspace_id = ws_id.clone();
            ws.workspace_type = FadeWorkspaceType::Organization;
            ws.display_name = format!("Org {org}");
            ws.organization_id = Some(org.into());
            ws.org_instance_id = Some(inst.into());
            ws.org_server_url = Some(format!("http://{addr}"));
            ws.active_member_id = Some(member.into());
            ws.active_member_login = Some("owner".into());
            ws.active_role_id = Some("owner".into());
            ws.active_role_name = Some("Owner".into());
            ws.device_id = reg.device_id.clone();
            ws.connection_state = FadeConnectionState::ActiveOnline;
            ws.license_state = FadeLicenseState::Active;
            ws.policy_version = 1;
            ws.updated_at = now.clone();
            reg.workspaces.push(ws);
            reg.org_tokens.insert(ws_id.clone(), token.into());
            reg.member_grants.insert(
                ws_id.clone(),
                FadeOrgMemberGrant {
                    member_id: member.into(),
                    org_instance_id: inst.into(),
                    organization_id: org.into(),
                    login_handle: "owner".into(),
                    display_name: "Owner".into(),
                    department_id: None,
                    role_id: "owner".into(),
                    role_name: "Owner".into(),
                    status: "active".into(),
                    extra_actions: vec![],
                    denied_actions: vec![],
                    effective_actions: FadeOrgRole::Owner.default_template_actions(),
                    granted_project_ids: vec![project.into()],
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
                ws_id,
                FadeDeviceRecord {
                    device_id: reg.device_id.clone(),
                    organization_id: org.into(),
                    member_id: member.into(),
                    device_label: "dev".into(),
                    platform_os: "macos".into(),
                    status: "active".into(),
                    local_exec_authorized: true,
                    offline_lease_allowed: false,
                    offline_lease_ttl_hours: 24,
                    last_seen_at: now.clone(),
                },
            );
        }
        bus.save_fade_registry(&reg).unwrap();
        let ws_a = FadeWorkspace::canonical_org_workspace_id("inst_a", "org_a");
        let ws_b = FadeWorkspace::canonical_org_workspace_id("inst_b", "org_b");

        let make_rec = |id: &str, dir: &Path, name: &str, remote_only: bool| FadeProjectRecord {
            envelope: FadeAssetEnvelope {
                workspace_id: PERSONAL_WORKSPACE_ID.into(),
                workspace_type: FadeWorkspaceType::Personal,
                organization_id: None,
                asset_type: FadeAssetType::Project,
                asset_id: id.into(),
                display_name: name.into(),
                owner_id: "local_personal".into(),
                created_by: "local_personal".into(),
                policy_version: 1,
                host_id: None,
                remote_only,
                export_allowed: true,
                created_at: now.clone(),
                updated_at: now.clone(),
            },
            project_dir: dir.to_string_lossy().to_string(),
            source_app_id: None,
            source_version: None,
            channel_origin: None,
            channel_links: vec![],
            channel_current_revision: None,
            channel_creation_source: None,
            channel_sync_error: None,
            status_override: None,
            status_override_by: None,
            status_override_at: None,
            status_override_reason: None,
        };
        let personal_root = bus
            .fade_workspace_dir(PERSONAL_WORKSPACE_ID)
            .join("projects");
        let proj1 = personal_root.join("local_freeze_1");
        fs::create_dir_all(proj1.join("src")).unwrap();
        fs::write(proj1.join("src").join("main.rs"), b"fn main() { println!(\"v1\"); }\n").unwrap();
        fs::write(proj1.join(".env"), b"API_KEY=secret").unwrap();
        fs::write(proj1.join(".env.example"), b"API_KEY=").unwrap();
        let proj2 = personal_root.join("local_freeze_2");
        fs::create_dir_all(&proj2).unwrap();
        fs::write(proj2.join("README.md"), b"second project").unwrap();
        let proj_remote = personal_root.join("local_freeze_remote");
        fs::create_dir_all(&proj_remote).unwrap();
        fs::write(proj_remote.join("README.md"), b"remote only").unwrap();
        let mut part = bus.load_workspace_partition(PERSONAL_WORKSPACE_ID).unwrap();
        part.projects.push(make_rec(
            "local_freeze_1",
            &proj1,
            "Freeze One",
            false,
        ));
        part.projects.push(make_rec(
            "local_freeze_2",
            &proj2,
            "Freeze Two",
            false,
        ));
        part.projects.push(make_rec(
            "local_freeze_remote",
            &proj_remote,
            "Freeze Remote",
            true,
        ));
        bus.save_workspace_partition(PERSONAL_WORKSPACE_ID, &part)
            .unwrap();

        let caller = CallerContext::HumanUi;
        let preview_req = |project_id: &str, display_name: Option<&str>| {
            CommandRequest::FadeChannelProjectPublishPreview {
                source_workspace_id: PERSONAL_WORKSPACE_ID.into(),
                project_id: project_id.into(),
                display_name: display_name.map(str::to_string),
            }
        };
        let preview1 = bus.dispatch(&caller, None, preview_req("local_freeze_1", Some("Preview Name"))).await;
        assert!(preview1.ok, "{:?}", preview1.error);
        let preview1 = preview1.data.unwrap();
        let snapshot_id = preview1["snapshot_id"].as_str().unwrap().to_string();
        assert!(snapshot_id.starts_with("snap_"));
        assert_eq!(snapshot_id.len(), 37);
        let preview_sha = preview1["archive_sha256"].as_str().unwrap().to_string();
        assert_eq!(preview_sha.len(), 64);
        let preview_size = preview1["archive_size_bytes"].as_u64().unwrap();
        assert!(preview_size > 0);
        assert_eq!(preview1["display_name"], "Preview Name");
        let preview_files = preview1["files"].clone();
        let file_paths: Vec<String> = preview_files
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["path"].as_str().unwrap().to_string())
            .collect();
        assert!(file_paths.contains(&"src/main.rs".to_string()));
        assert!(file_paths.contains(&".env.example".to_string()));
        assert!(!file_paths.iter().any(|p| p == ".env"));
        assert_eq!(preview_files.as_array().unwrap().len(), 2);
        assert_eq!(preview1["file_count"], 2);
        assert!(
            preview1["excluded"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p == ".env")
        );
        let preview_uncompressed: u64 = preview_files
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["size_bytes"].as_u64().unwrap())
            .sum();
        assert_eq!(preview1["total_uncompressed_bytes"], preview_uncompressed);
        let frozen_dir = bus.frozen_snapshot_dir();
        let frozen_archive_path = frozen_dir.join(format!("{snapshot_id}.tar.gz"));
        #[cfg_attr(not(unix), allow(unused_variables))]
        let frozen_meta_path = frozen_dir.join(format!("{snapshot_id}.json"));
        assert_eq!(fs::metadata(&frozen_archive_path).unwrap().len(), preview_size);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&frozen_archive_path).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert_eq!(
                fs::metadata(&frozen_meta_path).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert_eq!(
                fs::metadata(&frozen_dir).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }

        // The preview freezes bytes; source edits after preview must not leak into the submission.
        fs::write(proj1.join("src").join("main.rs"), b"fn main() { println!(\"v2\"); }\n").unwrap();
        fs::write(proj1.join("new-after-preview.txt"), b"new").unwrap();
        fs::remove_file(proj1.join(".env.example")).unwrap();

        let publish_req = |snapshot_id: Option<String>,
                           expected: Option<String>,
                           source_ws: &str,
                           channel_ws: &str,
                           project_id: &str,
                           note: &str| {
            CommandRequest::FadeChannelProjectPublish {
                source_workspace_id: source_ws.into(),
                channel_workspace_id: channel_ws.into(),
                project_id: project_id.into(),
                target_project_id: None,
                base_revision: None,
                source_kind: ProjectPublicationSourceKind::LocalPublish,
                display_name: Some("Renamed Target".into()),
                remote_only: false,
                export_allowed: true,
                note: Some(note.into()),
                snapshot_id,
                expected_archive_sha256: expected,
            }
        };

        let preview2 = bus
            .dispatch(&caller, None, preview_req("local_freeze_1", None))
            .await;
        assert!(preview2.ok, "{:?}", preview2.error);
        let preview2 = preview2.data.unwrap();
        let snapshot_id_2 = preview2["snapshot_id"].as_str().unwrap().to_string();
        let preview_sha_2 = preview2["archive_sha256"].as_str().unwrap().to_string();
        assert_ne!(snapshot_id_2, snapshot_id);
        assert_ne!(preview_sha_2, preview_sha);

        let mismatch = bus
            .dispatch(
                &caller,
                None,
                publish_req(
                    Some(snapshot_id_2.clone()),
                    Some("0".repeat(64)),
                    PERSONAL_WORKSPACE_ID,
                    &ws_a,
                    "local_freeze_1",
                    "",
                ),
            )
            .await;
        assert!(!mismatch.ok);
        assert_eq!(mismatch.error.unwrap().code, ErrorCode::VersionConflict);
        assert_eq!(captured.lock().unwrap().len(), 0);

        let wrong_id = bus
            .dispatch(
                &caller,
                None,
                publish_req(
                    Some("snap_../../escape".into()),
                    None,
                    PERSONAL_WORKSPACE_ID,
                    &ws_a,
                    "local_freeze_1",
                    "",
                ),
            )
            .await;
        assert!(!wrong_id.ok);
        assert_eq!(wrong_id.error.unwrap().code, ErrorCode::ValidationFailed);

        let missing_snapshot = bus
            .dispatch(
                &caller,
                None,
                publish_req(
                    Some(format!("snap_{}", "0".repeat(32))),
                    None,
                    PERSONAL_WORKSPACE_ID,
                    &ws_a,
                    "local_freeze_1",
                    "",
                ),
            )
            .await;
        assert!(!missing_snapshot.ok);
        assert_eq!(missing_snapshot.error.unwrap().code, ErrorCode::ValidationFailed);

        let wrong_project = bus
            .dispatch(
                &caller,
                None,
                publish_req(
                    Some(snapshot_id_2.clone()),
                    Some(preview_sha_2.clone()),
                    PERSONAL_WORKSPACE_ID,
                    &ws_a,
                    "local_freeze_2",
                    "",
                ),
            )
            .await;
        assert!(!wrong_project.ok);
        assert_eq!(wrong_project.error.unwrap().code, ErrorCode::ValidationFailed);

        let wrong_source = bus
            .dispatch(
                &caller,
                None,
                publish_req(
                    Some(snapshot_id_2.clone()),
                    Some(preview_sha_2.clone()),
                    "missing_workspace",
                    &ws_a,
                    "local_freeze_1",
                    "",
                ),
            )
            .await;
        assert!(!wrong_source.ok);
        assert_eq!(captured.lock().unwrap().len(), 0);

        // Tampering with the cached archive bytes is rejected before any network submission.
        fs::write(frozen_dir.join(format!("{snapshot_id_2}.tar.gz")), b"tampered").unwrap();
        let corrupted = bus
            .dispatch(
                &caller,
                None,
                publish_req(
                    Some(snapshot_id_2),
                    Some(preview_sha_2),
                    PERSONAL_WORKSPACE_ID,
                    &ws_a,
                    "local_freeze_1",
                    "",
                ),
            )
            .await;
        assert!(!corrupted.ok);
        assert_eq!(corrupted.error.unwrap().code, ErrorCode::ValidationFailed);
        assert_eq!(captured.lock().unwrap().len(), 0);

        let send_a = bus
            .dispatch(
                &caller,
                None,
                publish_req(
                    Some(snapshot_id.clone()),
                    Some(preview_sha.clone()),
                    PERSONAL_WORKSPACE_ID,
                    &ws_a,
                    "local_freeze_1",
                    "note for A",
                ),
            )
            .await;
        assert!(send_a.ok, "{:?}", send_a.error);
        let send_a = send_a.data.unwrap();
        assert_eq!(send_a["snapshot_id"], snapshot_id);
        assert_eq!(send_a["approved"], true);
        assert_eq!(send_a["channel_project_id"], "proj_a");
        {
            let rows = captured.lock().unwrap();
            assert_eq!(rows.len(), 1);
            let (who, body) = &rows[0];
            assert_eq!(who, "A");
            assert_eq!(body["archive_sha256"], preview_sha);
            assert_eq!(body["archive_size_bytes"], preview_size);
            assert_eq!(body["manifest_json"]["files"], preview_files);
            assert_eq!(body["manifest_json"]["display_name"], "Renamed Target");
            assert_eq!(body["manifest_json"]["submitted_by_member_id"], "m_a");
            assert_eq!(body["display_name"], "Renamed Target");
            assert_eq!(body["note"], "note for A");
            assert_eq!(body["export_allowed"], true);
            assert_eq!(body["remote_only"], false);
            assert!(body.get("target_project_id").is_none());
            let archive = B64.decode(body["archive_base64"].as_str().unwrap()).unwrap();
            assert_eq!(sha256_hex(&archive), preview_sha);
            assert_eq!(archive.len() as u64, preview_size);
            let out = base.join("extracted-frozen");
            extract_archive_bytes_into_dir(&archive, &out).unwrap();
            assert_eq!(
                fs::read_to_string(out.join("src").join("main.rs")).unwrap(),
                "fn main() { println!(\"v1\"); }\n"
            );
            assert!(out.join(".env.example").is_file());
            assert!(!out.join("new-after-preview.txt").exists());
            assert!(!out.join(".env").exists());
        }

        // B fails transiently; the failure leaves A untouched and retrying resubmits only B.
        let first_b = bus
            .dispatch(
                &caller,
                None,
                publish_req(
                    Some(snapshot_id.clone()),
                    Some(preview_sha.clone()),
                    PERSONAL_WORKSPACE_ID,
                    &ws_b,
                    "local_freeze_1",
                    "note for B",
                ),
            )
            .await;
        assert!(!first_b.ok);
        assert_eq!(a_posts.load(Ordering::SeqCst), 1);
        assert_eq!(b_attempts.load(Ordering::SeqCst), 1);
        let after_failed_b = bus.load_workspace_partition(PERSONAL_WORKSPACE_ID).unwrap();
        let record_after_failed_b = find_personal_project(&after_failed_b, "local_freeze_1").unwrap();
        assert_eq!(record_after_failed_b.channel_links.len(), 1);
        assert_eq!(record_after_failed_b.channel_links[0].channel_workspace_id, ws_a);

        let retry_b = bus
            .dispatch(
                &caller,
                None,
                publish_req(
                    Some(snapshot_id.clone()),
                    Some(preview_sha.clone()),
                    PERSONAL_WORKSPACE_ID,
                    &ws_b,
                    "local_freeze_1",
                    "note for B retry",
                ),
            )
            .await;
        assert!(retry_b.ok, "{:?}", retry_b.error);
        let retry_b = retry_b.data.unwrap();
        assert_eq!(retry_b["snapshot_id"], snapshot_id);
        assert_eq!(retry_b["channel_project_id"], "proj_b");
        assert_eq!(a_posts.load(Ordering::SeqCst), 1);
        assert_eq!(b_attempts.load(Ordering::SeqCst), 2);
        {
            let rows = captured.lock().unwrap();
            assert_eq!(rows.len(), 2);
            let (who, body) = &rows[1];
            assert_eq!(who, "B");
            assert_eq!(body["archive_sha256"], preview_sha);
            assert_eq!(body["manifest_json"]["files"], preview_files);
            assert_eq!(body["manifest_json"]["submitted_by_member_id"], "m_b");
            assert_eq!(body["note"], "note for B retry");
            assert_eq!(rows[0].1["note"], "note for A");
        }
        let after_retry = bus.load_workspace_partition(PERSONAL_WORKSPACE_ID).unwrap();
        let record_after_retry = find_personal_project(&after_retry, "local_freeze_1").unwrap();
        assert_eq!(record_after_retry.channel_links.len(), 2);
        assert!(
            record_after_retry
                .channel_links
                .iter()
                .any(|link| link.channel_workspace_id == ws_a && link.channel_project_id == "proj_a")
        );
        assert!(
            record_after_retry
                .channel_links
                .iter()
                .any(|link| link.channel_workspace_id == ws_b && link.channel_project_id == "proj_b")
        );

        let remote_preview = bus
            .dispatch(&caller, None, preview_req("local_freeze_remote", None))
            .await;
        assert!(!remote_preview.ok);
        assert_eq!(remote_preview.error.unwrap().code, ErrorCode::AuthScopeViolation);

        let _ = fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn working_copy_runtime_sync_export_authorization_and_lock_on_revoke() {
        use axum::{
            Router,
            extract::{Json, Path as RoutePath},
            http::{HeaderValue, StatusCode, header},
            response::IntoResponse,
            routing::get,
        };
        use std::sync::{
            Arc, Mutex,
            atomic::{AtomicU32, Ordering},
        };
        use tokio::net::TcpListener;
        let base = std::env::temp_dir().join(format!("cp_wc_{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&base).unwrap();
        let now = Utc::now().to_rfc3339();
        let original_manifest = WpmmccProject {
            schema_version: "1.0".into(),
            project_id: "proj_ch".into(),
            slug: "original-project".into(),
            name: "Original project".into(),
            profile: wpmmcc_protocol::ProjectProfile::Web,
            mode: wpmmcc_protocol::ProjectMode::DevLocal,
            governance_level: "soft_advisory".into(),
            created_at: now.clone(),
            spec_frozen: false,
            code_baseline: None,
        };
        let manifest_bytes = serde_json::to_vec(&original_manifest).unwrap();
        let pack = |data: &[u8]| {
            let mut tar_bytes = Vec::new();
            let enc = flate2::write::GzEncoder::new(&mut tar_bytes, flate2::Compression::default());
            let mut tar = tar::Builder::new(enc);
            tar.mode(tar::HeaderMode::Deterministic);
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_mtime(0);
            header.set_cksum();
            tar.append_data(&mut header, "src/app.txt", &data[..])
                .unwrap();
            header.set_size(manifest_bytes.len() as u64);
            header.set_cksum();
            tar.append_data(&mut header, "wpmmcc.json", manifest_bytes.as_slice())
                .unwrap();
            tar.into_inner().unwrap().finish().unwrap();
            tar_bytes
        };
        let tar_bytes = pack(b"channel project source");
        let archive_sha = sha256_hex(&tar_bytes);
        let archive_v2 = Arc::new(pack(b"channel project source v2"));
        let sha_v2 = sha256_hex(&archive_v2);
        let expected_sha_v2 = sha_v2.clone();
        let archive = Arc::new(tar_bytes);
        let ws_id = FadeWorkspace::canonical_org_workspace_id("inst_wc", "org_wc");
        let ws_id_projects = ws_id.clone();
        let now_projects = now.clone();
        let head = Arc::new(AtomicU32::new(1));
        let advertised_head = Arc::clone(&head);
        let listing_mode = Arc::new(AtomicU32::new(0));
        let served_mode = Arc::clone(&listing_mode);
        let current_membership = Arc::new(Mutex::new(Value::Null));
        let served_membership = Arc::clone(&current_membership);
        let ws_id_revs = ws_id.clone();
        let archive_revs = Arc::clone(&archive);
        let sha_revs = archive_sha.clone();
        let sha_v2_revs = sha_v2.clone();
        let v2_len = archive_v2.len();
        let now_revs = now.clone();
        let archive_dl = Arc::clone(&archive);
        let sha_dl = archive_sha.clone();
        let app = Router::new()
            .route("/v1/channel/revocations/poll", get(|| async {
                Json(json!({"ok": true, "revocations": []}))
            }))
            .route("/v1/channel/auth/me", get(move || {
                let response = served_membership.lock().unwrap().clone();
                async move { Json(response) }
            }))
            .route(
                "/v1/channel/projects",
                get(move || {
                    let ws_id = ws_id_projects.clone();
                    let now = now_projects.clone();
                    let current_revision = advertised_head.load(Ordering::Relaxed);
                    let mode = served_mode.load(Ordering::Relaxed);
                    async move {
                        match mode {
                            1 => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
                            2 => return Json(json!({"ok": true, "projects": [{}]})).into_response(),
                            4 => return Json(json!({"ok": true, "projects": []})).into_response(),
                            _ => {}
                        }
                        Json(json!({
                            "ok": true,
                            "projects": [{
                                "envelope": FadeAssetEnvelope {
                                    workspace_id: ws_id,
                                    workspace_type: FadeWorkspaceType::Organization,
                                    organization_id: Some("org_wc".into()),
                                    asset_type: FadeAssetType::Project,
                                    asset_id: "proj_ch".into(),
                                    display_name: "Channel Project".into(),
                                    owner_id: "org_wc".into(),
                                    created_by: "m_owner".into(),
                                    policy_version: 1,
                                    host_id: None,
                                    remote_only: mode == 3,
                                    export_allowed: true,
                                    created_at: now.clone(),
                                    updated_at: now.clone(),
                                },
                                "current_revision": current_revision,
                                "creation_source": "channel_blank",
                                "updated_at": now,
                            }]
                        })).into_response()
                    }
                }),
            )
            .route(
                "/v1/channel/projects/proj_ch/revisions",
                get(move || {
                    let ws_id = ws_id_revs.clone();
                    let archive = Arc::clone(&archive_revs);
                    let sha = sha_revs.clone();
                    let sha_v2 = sha_v2_revs.clone();
                    let now = now_revs.clone();
                    async move {
                        let row = |revision, digest, len| json!({
                            "project_id": "proj_ch",
                            "revision": revision,
                            "publication_id": format!("pub_{revision}"),
                            "archive_sha256": digest,
                            "archive_size_bytes": len,
                            "manifest_json": {},
                            "remote_only": false,
                            "export_allowed": true,
                            "created_by_member_id": "m_owner",
                            "approved_by_member_id": "m_owner",
                            "approved_at": now,
                            "workspace_id": ws_id,
                        });
                        Json(json!({
                            "ok": true,
                            "project_id": "proj_ch",
                            "revisions": [row(1, &sha, archive.len()), row(2, &sha_v2, v2_len), row(3, &sha_v2, v2_len)]
                        }))
                    }
                }),
            )
            .route(
                "/v1/channel/projects/proj_ch/revisions/{revision}/archive",
                get(move |RoutePath(revision): RoutePath<u32>| {
                    let archive = if revision == 2 { Arc::clone(&archive_v2) } else { Arc::clone(&archive_dl) };
                    let sha = if revision == 1 { sha_dl.clone() } else { sha_v2.clone() };
                    async move {
                        let mut resp = archive.as_ref().clone().into_response();
                        resp.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/gzip"));
                        resp.headers_mut().insert(
                            header::HeaderName::from_static("x-wpmmcc-artifact-sha256"),
                            HeaderValue::from_str(&sha).unwrap(),
                        );
                        resp
                    }
                }),
            );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let bus = CommandBus::new_test_unlocked(crate::ProfileConfig::resolve_with_home(
            &base,
            Some("cp_wc"),
        ));
        let mut reg = bus.load_fade_registry().unwrap();
        let mut ws = reg.workspaces[0].clone();
        ws.workspace_id = ws_id.clone();
        ws.workspace_type = FadeWorkspaceType::Organization;
        ws.display_name = "WC Org".into();
        ws.organization_id = Some("org_wc".into());
        ws.org_instance_id = Some("inst_wc".into());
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
        reg.org_tokens.insert(ws_id.clone(), "tok_wc".into());
        reg.member_grants.insert(
            ws_id.clone(),
            FadeOrgMemberGrant {
                member_id: "m_owner".into(),
                org_instance_id: "inst_wc".into(),
                organization_id: "org_wc".into(),
                login_handle: "owner".into(),
                display_name: "Owner".into(),
                department_id: None,
                role_id: "owner".into(),
                role_name: "Owner".into(),
                status: "active".into(),
                extra_actions: vec![
                    FadeAction::ProjectSourceRead,
                    FadeAction::LocalRuntimeExec,
                    FadeAction::ProjectExport,
                ],
                denied_actions: vec![],
                effective_actions: {
                    let mut a = FadeOrgRole::Owner.default_template_actions();
                    a.extend([
                        FadeAction::ProjectSourceRead,
                        FadeAction::LocalRuntimeExec,
                        FadeAction::ProjectExport,
                    ]);
                    a
                },
                granted_project_ids: vec!["proj_ch".into()],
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
                organization_id: "org_wc".into(),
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
        *current_membership.lock().unwrap() = json!({
            "ok": true, "org_instance_id": "inst_wc", "organization_id": "org_wc",
            "device_id": reg.device_id, "member": reg.member_grants[&ws_id],
            "license_state": FadeLicenseState::Active, "offline_allowed": false, "policy_version": 1,
        });

        bus.sync_org_projects_for_ws(
            reg.workspaces.last().unwrap(),
            reg.org_tokens.get(&ws_id).map(String::as_str),
            &reg.member_grants[&ws_id],
        )
        .await
        .unwrap();
        let mut part = bus.load_workspace_partition(&ws_id).unwrap();
        let root = PathBuf::from(&part.projects[0].project_dir);
        for (id, approved) in [("proj_remote", Some(1)), ("proj_legacy", None)] {
            let mut record = part.projects[0].clone();
            record.envelope.asset_id = id.into();
            record.envelope.remote_only = true;
            record.channel_current_revision = approved;
            record.project_dir = root.with_file_name(id).to_string_lossy().into_owned();
            part.projects.push(record);
        }
        bus.save_workspace_partition(&ws_id, &part).unwrap();
        let caller = CallerContext::HumanUi;
        let switch = |workspace_id: &str| {
            bus.dispatch(
                &caller,
                None,
                CommandRequest::FadeWorkspaceSwitch {
                    workspace_id: workspace_id.into(),
                },
            )
        };
        let list = || bus.dispatch(&caller, None, CommandRequest::FadeWorkspaceList);
        assert!(switch(&ws_id).await.ok);
        let before = list().await.data.unwrap();
        let rows = before["channel_projects"].as_array().unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["envelope"]["asset_id"], "proj_ch");
        assert_eq!(rows[0]["current_revision"], 1);
        assert_eq!(rows[0]["cache_revision"], Value::Null);
        assert_eq!(rows[0]["can_sync"], true);
        assert_eq!(rows[1]["envelope"]["remote_only"], true);
        assert_eq!(rows[1]["can_sync"], false);
        assert!(!root.exists());
        assert!(bus.index.get_project("proj_ch").unwrap().is_none());
        let sync = bus
            .dispatch(
                &caller,
                None,
                CommandRequest::FadeChannelProjectRuntimeSync {
                    workspace_id: ws_id.clone(),
                    project_id: "proj_ch".into(),
                    revision: Some(1),
                },
            )
            .await;
        assert!(sync.ok, "{:?}", sync.error);
        let cached = list().await.data.unwrap();
        assert_eq!(cached["channel_projects"][0]["cache_revision"], 1);
        assert_eq!(cached["channel_projects"][0]["local_ready"], false);
        let local = bus
            .dispatch(&caller, None, CommandRequest::ProjectList)
            .await
            .data
            .unwrap();
        assert_eq!(local["projects"], json!([]));
        assert!(switch(PERSONAL_WORKSPACE_ID).await.ok);
        assert_eq!(list().await.data.unwrap()["channel_projects"], json!([]));
        let refresh = || {
            bus.dispatch(
                &caller,
                None,
                CommandRequest::FadeRevocationSync {
                    workspace_id: ws_id.clone(),
                    simulate_fail_asset_id: None,
                },
            )
        };
        let cache_source = root.join("src/app.txt");
        let other_channel = bus
            .fade_workspace_dir("other_chan")
            .join("projects/proj_ch");
        let unmanaged = root.with_file_name("unmanaged");
        for dir in [&other_channel, &unmanaged] {
            fs::create_dir_all(dir).unwrap();
            fs::write(dir.join("keep"), b"keep").unwrap();
        }
        let mut other_marker = read_runtime_cache_marker(&root).unwrap();
        other_marker["workspace_id"] = json!("other_chan");
        atomic_write_json(&other_channel.join(RUNTIME_CACHE_MARKER), &other_marker).unwrap();
        let mut offline_registry = bus.load_fade_registry().unwrap();
        let offline_ws = offline_registry
            .workspaces
            .iter_mut()
            .find(|w| w.workspace_id == ws_id)
            .unwrap();
        let online_url = offline_ws
            .org_server_url
            .replace("http://127.0.0.1:0".into());
        bus.save_fade_registry(&offline_registry).unwrap();
        let disconnected = refresh().await;
        assert!(disconnected.ok, "{:?}", disconnected.error);
        assert_eq!(
            disconnected.data.unwrap()["workspace"]["connection_state"],
            json!(FadeConnectionState::OfflineLeaseExpired),
        );
        // D23: expired/absent offline lease with zero active bindings purges unbound managed cache
        // while leaving other channels and unmanaged directories untouched.
        assert!(!root.exists());
        assert_eq!(fs::read(other_channel.join("keep")).unwrap(), b"keep");
        assert_eq!(fs::read(unmanaged.join("keep")).unwrap(), b"keep");
        let mut reconnected = bus.load_fade_registry().unwrap();
        reconnected
            .workspaces
            .iter_mut()
            .find(|w| w.workspace_id == ws_id)
            .unwrap()
            .org_server_url = online_url;
        bus.save_fade_registry(&reconnected).unwrap();
        let reconnected_refresh = refresh().await;
        assert!(reconnected_refresh.ok, "{:?}", reconnected_refresh.error);
        let resync = bus
            .dispatch(
                &caller,
                None,
                CommandRequest::FadeChannelProjectRuntimeSync {
                    workspace_id: ws_id.clone(),
                    project_id: "proj_ch".into(),
                    revision: Some(1),
                },
            )
            .await;
        assert!(resync.ok, "{:?}", resync.error);
        assert_eq!(fs::read(&cache_source).unwrap(), b"channel project source");
        for mode in [1, 2, 0] {
            listing_mode.store(mode, Ordering::Relaxed);
            let result = refresh().await;
            assert!(result.ok, "{:?}", result.error);
            assert_eq!(fs::read(&cache_source).unwrap(), b"channel project source");
        }
        for mode in [3, 4] {
            listing_mode.store(mode, Ordering::Relaxed);
            let result = refresh().await;
            assert!(result.ok, "{:?}", result.error);
            assert!(
                !root.exists(),
                "unbound cache remains after listing mode {mode}"
            );
            assert_eq!(fs::read(other_channel.join("keep")).unwrap(), b"keep");
            assert_eq!(fs::read(unmanaged.join("keep")).unwrap(), b"keep");
            listing_mode.store(0, Ordering::Relaxed);
            let sync = bus
                .dispatch(
                    &caller,
                    None,
                    CommandRequest::FadeChannelProjectRuntimeSync {
                        workspace_id: ws_id.clone(),
                        project_id: "proj_ch".into(),
                        revision: Some(1),
                    },
                )
                .await;
            assert!(sync.ok, "{:?}", sync.error);
            assert_eq!(fs::read(&cache_source).unwrap(), b"channel project source");
        }

        let original_dir = base.join("original");
        fs::create_dir(&original_dir).unwrap();
        fs::write(original_dir.join("wpmmcc.json"), &manifest_bytes).unwrap();
        bus.index
            .upsert_project(&original_manifest, &original_dir)
            .unwrap();

        // 1. Create working copy from approved revision.
        let wc = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeChannelWorkingCopyCreate {
                    channel_workspace_id: ws_id.clone(),
                    project_id: "proj_ch".into(),
                    revision: None,
                    local_workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
                    local_project_id: Some("wc_test".into()),
                    display_name: Some("WC Test".into()),
                },
            )
            .await;
        assert!(wc.ok, "{:?}", wc.error);
        let wc_data = wc.data.unwrap();
        assert_eq!(wc_data["revision"], 1);
        assert_eq!(wc_data["project"]["channel_origin"]["base_revision"], 1);
        assert_eq!(
            wc_data["project"]["channel_origin"]["archive_sha256"],
            archive_sha
        );
        assert_eq!(wc_data["project"]["envelope"]["export_allowed"], false);
        let wc_dir = PathBuf::from(wc_data["project"]["project_dir"].as_str().unwrap());
        assert_eq!(
            fs::read_to_string(wc_dir.join("src").join("app.txt")).unwrap(),
            "channel project source"
        );
        assert_eq!(crate::load_project(&wc_dir).unwrap().project_id, "wc_test");
        assert_eq!(
            bus.index.get_project("wc_test").unwrap().unwrap().root_path,
            wc_dir.to_string_lossy()
        );
        assert_eq!(
            wc_data["project"]["channel_origin"]["channel_project_id"],
            "proj_ch"
        );

        let original_membership = current_membership.lock().unwrap().clone();
        current_membership.lock().unwrap()["member"]["denied_actions"] =
            json!([FadeAction::ProjectSourceRead]);
        listing_mode.store(1, Ordering::Relaxed);
        let result = refresh().await;
        assert!(result.ok, "{:?}", result.error);
        assert!(
            !root.exists(),
            "source denial should remove the unbound cache even if the list is unavailable"
        );
        assert_eq!(
            fs::read(original_dir.join("wpmmcc.json")).unwrap(),
            manifest_bytes
        );
        assert_eq!(
            fs::read(wc_dir.join("src/app.txt")).unwrap(),
            b"channel project source"
        );
        *current_membership.lock().unwrap() = original_membership;
        let result = refresh().await;
        assert!(result.ok, "{:?}", result.error);
        listing_mode.store(0, Ordering::Relaxed);
        let sync = bus
            .dispatch(
                &caller,
                None,
                CommandRequest::FadeChannelProjectRuntimeSync {
                    workspace_id: ws_id.clone(),
                    project_id: "proj_ch".into(),
                    revision: Some(1),
                },
            )
            .await;
        assert!(sync.ok, "{:?}", sync.error);
        listing_mode.store(1, Ordering::Relaxed);
        let result = refresh().await;
        assert!(result.ok, "{:?}", result.error);
        assert_eq!(fs::read(&cache_source).unwrap(), b"channel project source");
        listing_mode.store(0, Ordering::Relaxed);
        let result = refresh().await;
        assert!(result.ok, "{:?}", result.error);

        for (id, expected_ok) in [("wc_second", true), ("proj_ch", false)] {
            let result = bus
                .dispatch(
                    &CallerContext::HumanUi,
                    None,
                    CommandRequest::FadeChannelWorkingCopyCreate {
                        channel_workspace_id: ws_id.clone(),
                        project_id: "proj_ch".into(),
                        revision: Some(1),
                        local_workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
                        local_project_id: Some(id.into()),
                        display_name: None,
                    },
                )
                .await;
            assert_eq!(result.ok, expected_ok, "{id}: {:?}", result.error);
            if expected_ok {
                let data = result.data.unwrap();
                let dir = data["project"]["project_dir"].as_str().unwrap();
                assert_ne!(Path::new(dir), wc_dir);
                assert_eq!(crate::load_project(Path::new(dir)).unwrap().project_id, id);
                assert_eq!(bus.index.get_project(id).unwrap().unwrap().root_path, dir);
            } else {
                assert_eq!(result.error.unwrap().code, ErrorCode::VersionConflict);
            }
        }
        assert_eq!(
            PathBuf::from(bus.index.get_project("proj_ch").unwrap().unwrap().root_path),
            fs::canonicalize(&original_dir).unwrap(),
        );
        assert_eq!(
            fs::read(original_dir.join("wpmmcc.json")).unwrap(),
            manifest_bytes
        );

        // 2. Runtime sync materializes read-only managed cache.
        for _ in 0..2 {
            let rs = bus
                .dispatch(
                    &CallerContext::HumanUi,
                    None,
                    CommandRequest::FadeChannelProjectRuntimeSync {
                        workspace_id: ws_id.clone(),
                        project_id: "proj_ch".into(),
                        revision: None,
                    },
                )
                .await;
            assert!(rs.ok, "{:?}", rs.error);
            let rs_data = rs.data.unwrap();
            assert_eq!(rs_data["revision"], 1);
            assert_eq!(rs_data["read_only"], true);
            let cache_dir = PathBuf::from(rs_data["cache_dir"].as_str().unwrap());
            assert!(cache_dir.join(".wpmmcc-runtime-cache.json").is_file());
            assert_eq!(fs::read_to_string(cache_dir.join("src").join("app.txt")).unwrap(), "channel project source");
        }

        // 3. Export denied without explicit per-project export authorization.
        let denied = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeChannelProjectExport {
                    workspace_id: ws_id.clone(),
                    project_id: "proj_ch".into(),
                    output_path: base.join("export_denied.pkg").to_string_lossy().to_string(),
                    note: None,
                },
            )
            .await;
        assert!(!denied.ok, "export without authorization must fail");
        let denied_err = denied.error.unwrap();
        assert!(
            denied_err.message.contains("ORG_PROJECT_EXPORT_DEFAULT_DENIED")
                || denied_err.message.contains("导出"),
            "unexpected error: {}",
            denied_err.message
        );

        // 4. Export allowed after explicit authorization + project export_allowed.
        let mut reg2 = bus.load_fade_registry().unwrap();
        if let Some(m) = reg2.member_grants.get_mut(&ws_id) {
            m.export_authorized_project_ids.push("proj_ch".into());
        }
        bus.save_fade_registry(&reg2).unwrap();
        let export_path = base.join("export_ok.pkg");
        let exported = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeChannelProjectExport {
                    workspace_id: ws_id.clone(),
                    project_id: "proj_ch".into(),
                    output_path: export_path.to_string_lossy().to_string(),
                    note: Some("audit".into()),
                },
            )
            .await;
        assert!(exported.ok, "{:?}", exported.error);
        assert_eq!(fs::read(&export_path).unwrap(), archive.as_ref().clone());

        head.store(2, Ordering::Relaxed);
        let rebase = |revision| {
            bus.dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeChannelWorkingCopyRebase {
                    local_workspace_id: PERSONAL_WORKSPACE_ID.into(),
                    local_project_id: "wc_test".into(),
                    revision: Some(revision),
                },
            )
        };
        let retained_baseline = || {
            let part = bus.load_workspace_partition(PERSONAL_WORKSPACE_ID).unwrap();
            find_personal_project(&part, "wc_test")
                .unwrap()
                .channel_origin
                .unwrap()
        };
        let clean = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeChannelWorkingCopyRebase {
                    local_workspace_id: PERSONAL_WORKSPACE_ID.into(),
                    local_project_id: "wc_second".into(),
                    revision: Some(2),
                },
            )
            .await;
        assert!(
            clean.ok,
            "an unmodified copy must sync its files: {:?}",
            clean.error
        );
        let clean = clean.data.unwrap();
        assert_eq!(clean["files_overwritten"], true);
        assert_eq!(clean["project"]["channel_origin"]["base_revision"], 2);
        let clean_dir = Path::new(clean["project"]["project_dir"].as_str().unwrap());
        assert_eq!(
            fs::read(clean_dir.join("src/app.txt")).unwrap(),
            b"channel project source v2"
        );
        assert_eq!(
            crate::load_project(clean_dir).unwrap().project_id,
            "wc_second"
        );
        let backup = Path::new(clean["recovery_path"].as_str().unwrap());
        assert_eq!(
            fs::read(backup.join("src/app.txt")).unwrap(),
            b"channel project source"
        );
        assert_eq!(
            bus.index
                .get_project("wc_second")
                .unwrap()
                .unwrap()
                .root_path,
            clean_dir.to_string_lossy()
        );

        // Interrupt a swap after the new path is installed but before the partition commits.
        let mut state = bus.load_workspace_partition(PERSONAL_WORKSPACE_ID).unwrap();
        let record = find_personal_project(&state, "wc_second").unwrap();
        assert!(state.pending_working_copy_updates.is_empty());
        let (transaction, _guard) =
            create_project_staging_dir(clean_dir.parent().unwrap(), "working-copy-update").unwrap();
        let next = transaction.join("next");
        stage_working_copy_revision(&archive, &next, &record).unwrap();
        state.pending_working_copy_updates.insert(
            "wc_second".into(),
            transaction.file_name().unwrap().to_str().unwrap().into(),
        );
        bus.save_workspace_partition(PERSONAL_WORKSPACE_ID, &state)
            .unwrap();
        move_working_copy_dir(clean_dir, &transaction.join("previous")).unwrap();
        move_working_copy_dir(&next, clean_dir).unwrap();
        fs::write(clean_dir.join("during-restart.txt"), b"keep this file").unwrap();
        let restarted = CommandBus::new_test_unlocked(crate::ProfileConfig::resolve_with_home(
            &base,
            Some("cp_wc"),
        ));
        let blocked = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeChannelProjectPublish {
                    source_workspace_id: PERSONAL_WORKSPACE_ID.into(),
                    channel_workspace_id: ws_id.clone(),
                    project_id: "wc_second".into(),
                    target_project_id: Some("proj_ch".into()),
                    base_revision: Some(2),
                    source_kind: ProjectPublicationSourceKind::WorkingCopyRevision,
                    display_name: None,
                    remote_only: false,
                    export_allowed: false,
                    note: None,
                    snapshot_id: None,
                    expected_archive_sha256: None,
                },
            )
            .await;
        assert_eq!(blocked.error.unwrap().code, ErrorCode::ResourceBusy);
        let recovery = restarted
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeChannelWorkingCopyRebase {
                    local_workspace_id: PERSONAL_WORKSPACE_ID.into(),
                    local_project_id: "wc_second".into(),
                    revision: Some(1),
                },
            )
            .await;
        assert!(
            recovery
                .error
                .is_some_and(|e| e.code == ErrorCode::ResourceBusy && e.message.contains("已恢复"))
        );
        let recovered = restarted
            .load_workspace_partition(PERSONAL_WORKSPACE_ID)
            .unwrap();
        assert!(recovered.pending_working_copy_updates.is_empty());
        assert_eq!(
            find_personal_project(&recovered, "wc_second")
                .unwrap()
                .channel_origin
                .unwrap()
                .base_revision,
            2
        );
        assert_eq!(
            fs::read(clean_dir.join("src/app.txt")).unwrap(),
            b"channel project source v2"
        );
        assert_eq!(
            fs::read(next.join("during-restart.txt")).unwrap(),
            b"keep this file"
        );
        drop(restarted);

        fs::write(wc_dir.join("local-notes.txt"), b"unpublished edit").unwrap();
        let stale = rebase(2).await;
        assert_eq!(
            stale
                .error
                .expect("edited files must not be overwritten by revision 2")
                .code,
            ErrorCode::VersionConflict
        );
        assert_eq!(
            fs::read(wc_dir.join("src/app.txt")).unwrap(),
            b"channel project source"
        );
        assert_eq!(
            fs::read(wc_dir.join("local-notes.txt")).unwrap(),
            b"unpublished edit"
        );
        let comparison = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeChannelWorkingCopyCreate {
                    channel_workspace_id: ws_id.clone(),
                    project_id: "proj_ch".into(),
                    revision: Some(2),
                    local_workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
                    local_project_id: None,
                    display_name: Some("WC Test Comparison".into()),
                },
            )
            .await;
        assert!(comparison.ok, "{:?}", comparison.error);
        let comparison = comparison.data.unwrap();
        let comparison_path = Path::new(comparison["project"]["project_dir"].as_str().unwrap());
        assert_ne!(comparison_path, wc_dir);
        assert_eq!(comparison["project"]["channel_origin"]["base_revision"], 2);
        assert_eq!(
            fs::read(comparison_path.join("src/app.txt")).unwrap(),
            b"channel project source v2"
        );
        assert_eq!(retained_baseline().base_revision, 1);
        assert_eq!(
            fs::read(wc_dir.join("local-notes.txt")).unwrap(),
            b"unpublished edit"
        );
        let broken_download = rebase(3).await;
        assert_eq!(
            broken_download.error.unwrap().code,
            ErrorCode::ValidationFailed
        );
        assert_eq!(retained_baseline().base_revision, 1);
        assert_eq!(retained_baseline().archive_sha256, archive_sha);
        let publish = |target: &str, base_revision| {
            bus.dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeChannelProjectPublish {
                    source_workspace_id: PERSONAL_WORKSPACE_ID.into(),
                    channel_workspace_id: ws_id.clone(),
                    project_id: "wc_test".into(),
                    target_project_id: Some(target.into()),
                    base_revision: Some(base_revision),
                    source_kind: ProjectPublicationSourceKind::WorkingCopyRevision,
                    display_name: None,
                    remote_only: false,
                    export_allowed: false,
                    note: None,
                    snapshot_id: None,
                    expected_archive_sha256: None,
                },
            )
        };
        assert_eq!(
            publish("proj_ch", 2).await.error.unwrap().code,
            ErrorCode::VersionConflict
        );
        assert_eq!(
            publish("another_project", 1).await.error.unwrap().code,
            ErrorCode::AuthScopeViolation
        );
        let source = wc_dir.join("src/app.txt");
        assert_eq!(fs::read(&source).unwrap(), b"channel project source");
        fs::write(&source, b"channel project source v2").unwrap();
        assert_eq!(
            rebase(2).await.error.unwrap().code,
            ErrorCode::VersionConflict
        );
        assert_eq!(
            fs::read(wc_dir.join("local-notes.txt")).unwrap(),
            b"unpublished edit"
        );
        fs::remove_file(wc_dir.join("local-notes.txt")).unwrap();
        let matched = rebase(2).await;
        assert!(matched.ok, "{:?}", matched.error);
        assert_eq!(matched.data.unwrap()["files_overwritten"], false);
        assert_eq!(retained_baseline().base_revision, 2);
        assert_eq!(retained_baseline().archive_sha256, expected_sha_v2);
        assert_eq!(fs::read(&source).unwrap(), b"channel project source v2");

        // 5. Revoke ProjectSourceRead -> sweep locks working copy, preserves files.
        let mut reg3 = bus.load_fade_registry().unwrap();
        if let Some(m) = reg3.member_grants.get_mut(&ws_id) {
            m.effective_actions.retain(|a| *a != FadeAction::ProjectSourceRead);
        }
        bus.save_fade_registry(&reg3).unwrap();
        let sweep = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeChannelRuntimeBindingsSweep {
                    local_workspace_id: PERSONAL_WORKSPACE_ID.into(),
                },
            )
            .await;
        assert!(sweep.ok, "{:?}", sweep.error);
        let part = bus.load_workspace_partition(PERSONAL_WORKSPACE_ID).unwrap();
        let locked = find_personal_project(&part, "wc_test").unwrap();
        let origin = locked.channel_origin.unwrap();
        assert!(origin.locked);
        assert_eq!(
            origin.locked_reason.as_deref(),
            Some("project_source_read_revoked")
        );
        assert_eq!(
            fs::read_to_string(wc_dir.join("src").join("app.txt")).unwrap(),
            "channel project source v2"
        );
        // Rebase after lock is denied.
        let rebase = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeChannelWorkingCopyRebase {
                    local_workspace_id: PERSONAL_WORKSPACE_ID.into(),
                    local_project_id: "wc_test".into(),
                    revision: Some(1),
                },
            )
            .await;
        assert!(!rebase.ok);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn snapshot_empty_project_is_valid_non_empty_archive() {
        let base = std::env::temp_dir().join(format!("cp_empty_{}", Uuid::new_v4().simple()));
        let src = base.join("empty");
        fs::create_dir_all(&src).unwrap();
        let snap = build_project_snapshot(
            &src,
            "proj_empty",
            "Empty",
            "m_1",
            None,
            "2026-12-28T00:00:00Z",
        )
        .unwrap();
        assert_eq!(snap.manifest.files.len(), 1);
        assert_eq!(snap.manifest.files[0].path, SNAPSHOT_SYNTHETIC_FILE);
        assert!(!snap.bytes.is_empty());
        let _ = fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn t2_2_channel_project_create_four_states_idempotency_and_t2_4_client_decoupled_reads() {
        use axum::{Router, extract::Json, routing::post};
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        use tokio::net::TcpListener;
        use wpmmcc_protocol::{FadeConnectionState, FadeLicenseState};

        let base = std::env::temp_dir().join(format!("cp_t2_2_{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&base).unwrap();
        let now = Utc::now().to_rfc3339();
        let ws_id = FadeWorkspace::canonical_org_workspace_id("inst_t22", "org_t22");

        // Mock channel server:
        // - 1st call ("Pending Demo"): returns approved=false (pending_review)
        // - 2nd call ("Auto No Read"): returns approved=true (auto-approved)
        let post_count = Arc::new(AtomicUsize::new(0));
        let post_count_srv = Arc::clone(&post_count);
        let app = Router::new().route(
            "/v1/channel/project-publications",
            post(move |Json(body): Json<Value>| {
                let cnt = Arc::clone(&post_count_srv);
                async move {
                    let n = cnt.fetch_add(1, Ordering::SeqCst);
                    let display_name = body["display_name"]
                        .as_str()
                        .unwrap_or("Proj")
                        .to_string();
                    let target_pid = body["project_id"]
                        .as_str()
                        .unwrap_or("proj_pending_1")
                        .to_string();
                    if display_name.contains("Pending") {
                        Json(json!({
                            "ok": true,
                            "approved": false,
                            "publication": {
                                "publication_id": format!("pub_pending_{n}"),
                                "target_project_id": target_pid,
                                "status": "pending_review",
                                "display_name": display_name,
                            }
                        }))
                    } else {
                        Json(json!({
                            "ok": true,
                            "approved": true,
                            "project": { "asset_id": target_pid },
                            "revision": { "revision": 1 }
                        }))
                    }
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let bus = CommandBus::new(crate::ProfileConfig::resolve_with_home(&base, Some("t22")));
        let mut reg = bus.load_fade_registry().unwrap();
        let mut ws = FadeWorkspace::personal_default(&reg.device_id, &now);
        ws.workspace_id = ws_id.clone();
        ws.workspace_type = FadeWorkspaceType::Organization;
        ws.display_name = "T2-2 Org".into();
        ws.organization_id = Some("org_t22".into());
        ws.org_instance_id = Some("inst_t22".into());
        ws.org_server_url = Some(format!("http://{addr}"));
        ws.active_member_id = Some("mem_creator".into());
        ws.active_member_login = Some("creator@t22.local".into());
        ws.active_role_id = Some("role_custom_creator".into());
        ws.active_role_name = Some("Custom Creator".into());
        ws.device_id = reg.device_id.clone();
        ws.connection_state = FadeConnectionState::ActiveOnline;
        ws.license_state = FadeLicenseState::Active;
        ws.policy_version = 1;
        ws.updated_at = now.clone();
        reg.workspaces.push(ws);
        // Creator has ProjectCreate + AppOperate + BastionUse, deliberately NO ProjectReadMeta and NO ProjectSourceRead!
        reg.member_grants.insert(
            ws_id.clone(),
            FadeOrgMemberGrant {
                member_id: "mem_creator".into(),
                org_instance_id: "inst_t22".into(),
                organization_id: "org_t22".into(),
                login_handle: "creator@t22.local".into(),
                display_name: "Creator".into(),
                department_id: None,
                role_id: "role_custom_creator".into(),
                role_name: "Custom Creator".into(),
                effective_actions: vec![
                    FadeAction::ProjectCreate,
                    FadeAction::AppOperate,
                    FadeAction::BastionUse,
                    FadeAction::LocalRuntimeExec,
                ],
                status: "active".into(),
                extra_actions: vec![],
                denied_actions: vec![],
                granted_project_ids: vec![],
                export_authorized_project_ids: vec![],
                granted_host_ids: vec!["host_t24".into()],
                granted_app_ids: vec!["app_t24".into()],
                granted_container_ids: vec![],
                authorized_device_ids: vec![reg.device_id.clone()],
                policy_version: 1,
                updated_at: now.clone(),
            },
        );
        reg.device_records.insert(
            ws_id.clone(),
            wpmmcc_protocol::FadeDeviceRecord {
                device_id: reg.device_id.clone(),
                organization_id: "org_t22".into(),
                member_id: "mem_creator".into(),
                device_label: "Devbox".into(),
                platform_os: "linux".into(),
                status: "active".into(),
                offline_lease_allowed: false,
                offline_lease_ttl_hours: 24,
                local_exec_authorized: true,
                last_seen_at: now.clone(),
            },
        );
        reg.org_tokens.insert(ws_id.clone(), "tok_t22".into());
        reg.active_workspace_id = ws_id.clone();
        bus.save_fade_registry(&reg).unwrap();

        // 1. Pending review creation + idempotency replay (must NOT hit channel server twice!)
        let r_pend = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeChannelProjectCreate {
                    workspace_id: ws_id.clone(),
                    display_name: "Pending Demo".into(),
                    project_id: None,
                    source: "blank".into(),
                    profile: Some(wpmmcc_protocol::ProjectProfile::Web),
                    archetype: None,
                    capabilities: vec![],
                    scan_dir: None,
                    existing_local_dir: None,
                    git_repo_url: None,
                    git_branch: None,
                    git_base_dir: None,
                    target_dir: None,
                    remote_only: Some(false),
                    idempotency_key: Some("idem-pend-1".into()),
                },
            )
            .await;
        assert!(r_pend.ok, "{:?}", r_pend.error);
        let pd = r_pend.data.unwrap();
        assert_eq!(pd["pending_review"], true);
        assert_eq!(pd["approved"], false);
        assert_eq!(pd["local_synced"], false);
        assert_eq!(post_count.load(Ordering::SeqCst), 1);

        let r_replay = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeChannelProjectCreate {
                    workspace_id: ws_id.clone(),
                    display_name: "Pending Demo".into(),
                    project_id: None,
                    source: "blank".into(),
                    profile: Some(wpmmcc_protocol::ProjectProfile::Web),
                    archetype: None,
                    capabilities: vec![],
                    scan_dir: None,
                    existing_local_dir: None,
                    git_repo_url: None,
                    git_branch: None,
                    git_base_dir: None,
                    target_dir: None,
                    remote_only: Some(false),
                    idempotency_key: Some("idem-pend-1".into()),
                },
            )
            .await;
        assert!(r_replay.ok, "{:?}", r_replay.error);
        assert_eq!(r_replay.data.unwrap()["idempotent_replay"], true);
        assert_eq!(post_count.load(Ordering::SeqCst), 1, "idempotency replay must not duplicate submission");

        // 2. Auto-approved creation WITHOUT ProjectSourceRead -> approved=true, source_readable=false, local_synced=false, NEVER auto-grants ProjectSourceRead!
        let r_auto = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeChannelProjectCreate {
                    workspace_id: ws_id.clone(),
                    display_name: "Auto No Read".into(),
                    project_id: None,
                    source: "blank".into(),
                    profile: Some(wpmmcc_protocol::ProjectProfile::Web),
                    archetype: None,
                    capabilities: vec![],
                    scan_dir: None,
                    existing_local_dir: None,
                    git_repo_url: None,
                    git_branch: None,
                    git_base_dir: None,
                    target_dir: None,
                    remote_only: Some(false),
                    idempotency_key: Some("idem-auto-1".into()),
                },
            )
            .await;
        assert!(r_auto.ok, "{:?}", r_auto.error);
        let ad = r_auto.data.unwrap();
        assert_eq!(ad["approved"], true);
        assert_eq!(ad["source_readable"], false);
        assert_eq!(ad["source_readable_reason"], "missing_project_source_read");
        assert_eq!(ad["local_synced"], false);
        assert_eq!(ad["local_runnable"], false);
        assert!(ad["project_dir"].is_null());
        let reg_after = bus.load_fade_registry().unwrap();
        assert!(
            !reg_after.member_grants[&ws_id].has_action(FadeAction::ProjectSourceRead),
            "REQ-13 rule 4: creation/approval must NEVER auto-grant ProjectSourceRead"
        );

        // 3. T2-4 client-side decoupled reads: member WITHOUT ProjectReadMeta can still call
        //    FadeAppList, ServerList, ContainerList, and FadeTemplateCatalogQuery!
        let app_list = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeAppList {
                    workspace_id: Some(ws_id.clone()),
                },
            )
            .await;
        assert!(app_list.ok, "FadeAppList should succeed without ProjectReadMeta: {:?}", app_list.error);
        assert!(
            app_list.data.unwrap()["denied_categories"]
                .as_array()
                .unwrap()
                .contains(&json!("projects"))
        );

        let srv_list = bus
            .dispatch(&CallerContext::HumanUi, None, CommandRequest::ServerList)
            .await;
        assert!(srv_list.ok, "ServerList should succeed for BastionUse without ProjectReadMeta: {:?}", srv_list.error);
        assert!(
            srv_list.data.unwrap()["servers"]
                .as_array()
                .unwrap()
                .iter()
                .any(|s| s["server_id"] == "host_t24")
        );

        let ctr_list = bus
            .dispatch(
                &CallerContext::HumanUi,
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
        assert!(ctr_list.ok, "ContainerList should succeed without ProjectReadMeta: {:?}", ctr_list.error);

        let tpl_list = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeTemplateCatalogQuery {
                    workspace_id: ws_id.clone(),
                    resource_kind: None,
                    target_platform: None,
                    direct_template_id: None,
                },
            )
            .await;
        assert!(tpl_list.ok, "FadeTemplateCatalogQuery should succeed without ProjectReadMeta: {:?}", tpl_list.error);
        assert_eq!(tpl_list.data.unwrap()["org_templates_denied"], true);

        let _ = fs::remove_dir_all(&base);
    }
}
