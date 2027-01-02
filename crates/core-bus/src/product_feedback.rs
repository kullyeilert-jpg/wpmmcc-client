//! T5-6 (REQ-29 / REQ-30 / 02-design.md §8.2–§8.3): Client product & channel feedback commands.
//!
//! - `product_feedback_submit`: Online submit to Portal (`POST /v1/feedback`, anonymous or
//!   logged-in, with explicit opt-in attachment upload via 1-hr `upload_token`), OR local offline
//!   redacted `.tar.gz` feedback bundle export (zero network, zero login).
//! - `product_feedback_status`: Lookup via `POST /v1/feedback/lookup` (`feedback_id` + `lookup_code`
//!   in request body, never in URL).
//! - `channel_feedback_submit`: Submit to active channel (`POST /v1/channel/feedback`), works even
//!   when channel license expired; when channel is unreachable and `fallback_to_product_on_unreachable`
//!   is true, falls back directly to Portal carrying ONLY client-side redacted info (no channel data).
//! - `channel_feedback_list`: List visible channel feedback (`GET /v1/channel/feedback`).
//!
//! All 4 commands are strictly UI+CLI only (never exposed to MCP).

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::Utc;
use flate2::{Compression, write::GzEncoder};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tar::Builder as TarBuilder;
use uuid::Uuid;
use wpmmcc_env_providers::redact_secrets;
use wpmmcc_protocol::{
    CommandError, ErrorCode, PERSONAL_WORKSPACE_ID,
    channel::{CHANNEL_TRACE_ID_HEADER, normalize_trace_id},
};

use crate::{CommandBus, OFFICIAL_CLOUD_API_BASE_URL, trace_ctx, validate_cloud_api_url};

const MAX_FEEDBACK_TITLE_CHARS: usize = 200;
const MAX_FEEDBACK_BODY_CHARS: usize = 10_000;
const MAX_SINGLE_ATTACHMENT_BYTES: usize = 10 * 1024 * 1024;
const MAX_TOTAL_ATTACHMENT_BYTES: usize = 50 * 1024 * 1024;

fn fb_err(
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

fn build_http_client(base_url: &str, timeout_secs: u64) -> Result<reqwest::Client, CommandError> {
    let mut builder = trace_ctx::apply_trace_header(
        reqwest::Client::builder()
            .timeout(Duration::from_secs(timeout_secs))
            .redirect(reqwest::redirect::Policy::none()),
    );
    let is_loopback = base_url.starts_with("http://127.0.0.1")
        || base_url.starts_with("http://localhost")
        || base_url.starts_with("http://[::1]");
    if is_loopback {
        builder = builder.no_proxy();
    }
    builder.build().map_err(|e| {
        fb_err(
            ErrorCode::InternalError,
            format!("初始化反馈网络客户端失败：{e}"),
            "请重试或改用离线导出反馈包。",
            true,
        )
    })
}

fn validate_title_body(
    title: &str,
    body: &str,
    category: &str,
) -> Result<(String, String, String), CommandError> {
    let clean_title = redact_secrets(title.trim());
    let clean_body = redact_secrets(body.trim());
    if clean_title.is_empty() {
        return Err(fb_err(
            ErrorCode::InvalidParams,
            "反馈标题不能为空",
            "请简述遇到的问题后再提交。",
            false,
        ));
    }
    if clean_title.chars().count() > MAX_FEEDBACK_TITLE_CHARS {
        return Err(fb_err(
            ErrorCode::InvalidParams,
            format!("反馈标题不能超过 {MAX_FEEDBACK_TITLE_CHARS} 个字符"),
            "请精简标题长度。",
            false,
        ));
    }
    if clean_body.is_empty() {
        return Err(fb_err(
            ErrorCode::InvalidParams,
            "反馈描述不能为空",
            "请填写问题现象或复现步骤。",
            false,
        ));
    }
    if clean_body.chars().count() > MAX_FEEDBACK_BODY_CHARS {
        return Err(fb_err(
            ErrorCode::InvalidParams,
            format!("反馈描述不能超过 {MAX_FEEDBACK_BODY_CHARS} 个字符"),
            "请精简正文或将详细日志作为附件勾选提交。",
            false,
        ));
    }
    let clean_cat = {
        let c = category.trim();
        if c.is_empty() {
            "bug".to_string()
        } else {
            c.chars().take(64).collect()
        }
    };
    Ok((clean_title, clean_body, clean_cat))
}

fn read_validated_attachments(paths: &[String]) -> Result<Vec<(String, Vec<u8>)>, CommandError> {
    let mut out = Vec::new();
    let mut total: usize = 0;
    for raw in paths {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let p = Path::new(trimmed);
        let meta = fs::metadata(p).map_err(|e| {
            fb_err(
                ErrorCode::InvalidParams,
                format!("无法读取所选附件 ({trimmed})：{e}"),
                "请确认附件文件存在且可读。",
                false,
            )
        })?;
        if !meta.is_file() {
            return Err(fb_err(
                ErrorCode::InvalidParams,
                format!("附件路径不是普通文件：{trimmed}"),
                "请选择单个日志文件、截图或 .tar.gz 诊断包。",
                false,
            ));
        }
        let len = meta.len() as usize;
        if len == 0 || len > MAX_SINGLE_ATTACHMENT_BYTES {
            return Err(fb_err(
                ErrorCode::InvalidParams,
                format!("附件 {trimmed} 大小无效或超过 10 MB 上限"),
                "单个附件不得为空且不得超过 10 MB。",
                false,
            ));
        }
        total = total.saturating_add(len);
        if total > MAX_TOTAL_ATTACHMENT_BYTES {
            return Err(fb_err(
                ErrorCode::InvalidParams,
                "所选附件总大小超过 50 MB 上限",
                "请取消勾选部分大附件后重试。",
                false,
            ));
        }
        let raw_bytes = fs::read(p).map_err(|e| {
            fb_err(
                ErrorCode::InternalError,
                format!("读取附件失败 ({trimmed})：{e}"),
                "",
                false,
            )
        })?;
        let fname = p
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("attachment.bin")
            .to_string();
        // Redact plain-text/JSON attachments before upload or offline export
        let bytes = if fname.ends_with(".txt") || fname.ends_with(".log") || fname.ends_with(".json")
        {
            match std::str::from_utf8(&raw_bytes) {
                Ok(s) => redact_secrets(s).into_bytes(),
                Err(_) => raw_bytes,
            }
        } else {
            raw_bytes
        };
        out.push((fname, bytes));
    }
    Ok(out)
}

fn client_meta_value() -> Value {
    json!({
        "client_version": env!("CARGO_PKG_VERSION"),
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
    })
}

fn append_tar_bytes(
    tar: &mut TarBuilder<GzEncoder<fs::File>>,
    rel_name: &str,
    data: &[u8],
) -> Result<(), CommandError> {
    let mut header = tar::Header::new_gnu();
    header.set_size(data.len() as u64);
    header.set_mode(0o600);
    header.set_mtime(Utc::now().timestamp().max(0) as u64);
    header.set_cksum();
    tar.append_data(&mut header, rel_name, data).map_err(|e| {
        fb_err(
            ErrorCode::InternalError,
            format!("写入离线反馈包条目 {rel_name} 失败：{e}"),
            "请检查磁盘空间和目标目录写权限。",
            false,
        )
    })
}

#[allow(clippy::too_many_arguments)]
fn export_offline_feedback_bundle(
    output_path: &str,
    category: &str,
    title: &str,
    body: &str,
    context_ref: Option<&str>,
    trace_id: Option<&str>,
    attachments: &[(String, Vec<u8>)],
    extra_diag_tar_path: Option<&Path>,
) -> Result<Value, CommandError> {
    let trimmed = output_path.trim();
    if trimmed.is_empty() {
        return Err(fb_err(
            ErrorCode::InvalidParams,
            "离线导出路径不能为空",
            "请指定输出的 .tar.gz 文件路径。",
            false,
        ));
    }
    let out_path = PathBuf::from(trimmed);
    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| {
            fb_err(
                ErrorCode::InternalError,
                format!("创建离线反馈包目录失败：{e}"),
                "",
                false,
            )
        })?;
    }
    let tmp_path = out_path.with_extension(format!("tmp.{}", Uuid::new_v4().simple()));
    let file = fs::File::create(&tmp_path).map_err(|e| {
        fb_err(
            ErrorCode::InternalError,
            format!("创建离线反馈包文件失败：{e}"),
            "请检查目录写权限。",
            false,
        )
    })?;
    let gz = GzEncoder::new(file, Compression::default());
    let mut tar = TarBuilder::new(gz);

    let feedback_doc = json!({
        "schema_version": 1,
        "mode": "offline_feedback_bundle",
        "exported_at": Utc::now().to_rfc3339(),
        "category": category,
        "title": title,
        "body": body,
        "context_ref": context_ref.unwrap_or(""),
        "trace_id": trace_id,
        "client_meta": client_meta_value(),
    });
    let feedback_bytes = serde_json::to_vec_pretty(&feedback_doc).unwrap_or_default();
    append_tar_bytes(&mut tar, "feedback.json", &feedback_bytes)?;

    let mut manifest_entries = vec![json!({
        "path": "feedback.json",
        "bytes": feedback_bytes.len(),
        "sha256": sha256_hex(&feedback_bytes),
    })];

    for (idx, (fname, data)) in attachments.iter().enumerate() {
        let safe: String = fname
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
            .take(64)
            .collect();
        let rel = format!(
            "attachments/{:02}-{}",
            idx + 1,
            if safe.is_empty() { "file.bin" } else { &safe }
        );
        append_tar_bytes(&mut tar, &rel, data)?;
        manifest_entries.push(json!({
            "path": rel,
            "bytes": data.len(),
            "sha256": sha256_hex(data),
        }));
    }

    if let Some(diag_path) = extra_diag_tar_path
        && let Ok(diag_bytes) = fs::read(diag_path)
    {
        append_tar_bytes(&mut tar, "diagnostics.tar.gz", &diag_bytes)?;
        manifest_entries.push(json!({
            "path": "diagnostics.tar.gz",
            "bytes": diag_bytes.len(),
            "sha256": sha256_hex(&diag_bytes),
        }));
    }

    let manifest_bytes = serde_json::to_vec_pretty(&json!({
        "schema_version": 1,
        "exported_at": Utc::now().to_rfc3339(),
        "trace_id": trace_id,
        "entries": manifest_entries,
    }))
    .unwrap_or_default();
    append_tar_bytes(&mut tar, "manifest.json", &manifest_bytes)?;

    let gz = tar.into_inner().map_err(|e| {
        fb_err(
            ErrorCode::InternalError,
            format!("完成离线反馈包归档失败：{e}"),
            "",
            false,
        )
    })?;
    gz.finish().map_err(|e| {
        fb_err(
            ErrorCode::InternalError,
            format!("压缩离线反馈包失败：{e}"),
            "",
            false,
        )
    })?;

    fs::rename(&tmp_path, &out_path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        fb_err(
            ErrorCode::InternalError,
            format!("保存离线反馈包失败：{e}"),
            "",
            false,
        )
    })?;
    let final_bytes = fs::read(&out_path).unwrap_or_default();

    Ok(json!({
        "ok": true,
        "mode": "offline_bundle",
        "output_path": out_path.to_string_lossy(),
        "bytes": final_bytes.len(),
        "sha256": sha256_hex(&final_bytes),
        "attachment_count": attachments.len() + usize::from(extra_diag_tar_path.is_some()),
        "trace_id": trace_id,
    }))
}

impl CommandBus {
    fn resolve_portal_feedback_base(&self, api_base_url: Option<&str>) -> Result<String, CommandError> {
        let raw = api_base_url
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .or_else(|| {
                std::env::var("WPMMCC_OFFICIAL_CLOUD_API_URL")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            })
            .or_else(|| self.require_cloud_session().ok().map(|(base, _)| base))
            .unwrap_or_else(|| OFFICIAL_CLOUD_API_BASE_URL.to_string());
        let allow_custom = std::env::var("WPMMCC_REGISTRY_SYNC_ALLOW_CUSTOM")
            .ok()
            .as_deref()
            == Some("1")
            || std::env::var("WPMMCC_ALLOW_LOCAL_API_URL").ok().as_deref() == Some("1")
            || api_base_url.is_some_and(|u| {
                u.starts_with("http://127.0.0.1") || u.starts_with("http://localhost")
            });
        let validated = validate_cloud_api_url(&raw, allow_custom)?;
        Ok(validated.trim_end_matches('/').to_string())
    }

    /// Resolve channel workspace URL and member bearer token without requiring an active license
    /// (REQ-29 rule 6: feedback must remain available even after channel license expiry).
    fn resolve_channel_feedback_endpoint(
        &self,
        workspace_id: Option<&str>,
    ) -> Result<(String, String, String), CommandError> {
        let reg = self.load_fade_registry()?;
        let ws_id = workspace_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&reg.active_workspace_id)
            .to_string();
        if ws_id == PERSONAL_WORKSPACE_ID {
            return Err(fb_err(
                ErrorCode::InvalidParams,
                "当前为个人免费空间，请使用产品反馈（product_feedback_submit）",
                "切换到已加入的频道空间后再提交频道反馈，或直接提交产品反馈。",
                false,
            ));
        }
        let ws = reg
            .workspaces
            .iter()
            .find(|w| w.workspace_id == ws_id)
            .ok_or_else(|| {
                fb_err(
                    ErrorCode::InvalidParams,
                    format!("未找到频道工作空间 {ws_id}"),
                    "请先连接并加入对应频道。",
                    false,
                )
            })?;
        let url = ws
            .org_server_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.trim_end_matches('/').to_string())
            .ok_or_else(|| {
                fb_err(
                    ErrorCode::EnvUnavailable,
                    "当前频道缺少服务地址（org_server_url）",
                    "请重新连接该频道，或改用直接向产品方反馈。",
                    true,
                )
            })?;
        let tok = reg
            .org_tokens
            .get(&ws.workspace_id)
            .cloned()
            .filter(|t| !t.trim().is_empty())
            .ok_or_else(|| {
                fb_err(
                    ErrorCode::AuthScopeViolation,
                    "当前频道会话未登录或已失效",
                    "请先重新登录频道账号，或直接向产品方提交反馈。",
                    false,
                )
            })?;
        Ok((ws.workspace_id.clone(), url, tok))
    }

    /// `product_feedback_submit` — Online submit (anonymous or logged-in) or offline redacted bundle export.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn handle_product_feedback_submit(
        &self,
        project_dir: Option<&Path>,
        category: &str,
        title: &str,
        body: &str,
        context_ref: Option<&str>,
        explicit_trace_id: Option<&str>,
        idempotency_key: Option<&str>,
        api_base_url: Option<&str>,
        offline_output_path: Option<&str>,
        attachment_paths: &[String],
        include_diagnostics: bool,
    ) -> Result<Value, CommandError> {
        let (clean_title, clean_body, clean_cat) = validate_title_body(title, body, category)?;
        let effective_trace_id = explicit_trace_id
            .and_then(normalize_trace_id)
            .or_else(trace_ctx::current_trace_id);
        let mut attachments = read_validated_attachments(attachment_paths)?;

        // Optional explicitly-opted-in redacted local diagnostics snapshot
        let mut temp_diag_path: Option<PathBuf> = None;
        if include_diagnostics {
            let tmp_diag = std::env::temp_dir()
                .join(format!("wpmmcc-fb-diag-{}.tar.gz", Uuid::new_v4().simple()));
            let diag_str = tmp_diag.to_string_lossy().to_string();
            if self
                .handle_diagnostics_export(project_dir, &diag_str, false, &[])
                .is_ok()
                && tmp_diag.is_file()
            {
                temp_diag_path = Some(tmp_diag);
            }
        }

        // Offline bundle mode (REQ-30 rule 2): zero network calls, zero login required!
        if let Some(out_path) = offline_output_path.map(str::trim).filter(|s| !s.is_empty()) {
            let res = export_offline_feedback_bundle(
                out_path,
                &clean_cat,
                &clean_title,
                &clean_body,
                context_ref,
                effective_trace_id.as_deref(),
                &attachments,
                temp_diag_path.as_deref(),
            );
            if let Some(p) = temp_diag_path {
                let _ = fs::remove_file(p);
            }
            return res;
        }

        if let Some(ref diag_p) = temp_diag_path
            && let Ok(bytes) = fs::read(diag_p)
            && bytes.len() <= MAX_SINGLE_ATTACHMENT_BYTES
        {
            attachments.push(("client-diagnostics.tar.gz".to_string(), bytes));
        }
        if let Some(p) = temp_diag_path {
            let _ = fs::remove_file(p);
        }

        let base = self.resolve_portal_feedback_base(api_base_url)?;
        let client = build_http_client(&base, 25)?;
        let optional_bearer = self.require_cloud_session().ok().map(|(_, t)| t);

        let mut req_builder = client.post(format!("{base}/v1/feedback")).json(&json!({
            "source_kind": if optional_bearer.is_some() { "portal" } else { "personal" },
            "category": clean_cat,
            "title": clean_title,
            "body": clean_body,
            "context_ref": context_ref.unwrap_or("").trim(),
            "client_meta": client_meta_value(),
            "idempotency_key": idempotency_key,
        }));
        if let Some(ref tok) = optional_bearer {
            req_builder = req_builder.bearer_auth(tok);
        }
        if let Some(key) = idempotency_key.map(str::trim).filter(|s| !s.is_empty()) {
            req_builder = req_builder.header("Idempotency-Key", key);
        }
        if let Some(ref tid) = effective_trace_id {
            req_builder = req_builder.header(CHANNEL_TRACE_ID_HEADER, tid);
        }

        let resp = req_builder.send().await.map_err(|e| {
            fb_err(
                ErrorCode::EnvUnavailable,
                format!("连接官网提交产品反馈失败：{e}"),
                "请检查网络连接，或选择“导出离线反馈包（无需联网）”。",
                true,
            )
        })?;
        let st = resp.status();
        let val: Value = resp.json().await.unwrap_or_else(|_| json!({}));
        if !st.is_success() {
            let msg = val["error"]
                .as_str()
                .unwrap_or("官网拒绝了产品反馈提交");
            let code = if st.as_u16() == 429 {
                ErrorCode::ResourceBusy
            } else {
                ErrorCode::EnvUnavailable
            };
            return Err(fb_err(
                code,
                format!("{msg} (HTTP {})", st.as_u16()),
                "若频率受限请稍后重试，或导出离线反馈包。",
                st.is_server_error() || st.as_u16() == 429,
            ));
        }

        let feedback_id = val["feedback_id"].as_str().unwrap_or("").to_string();
        let upload_token = val["upload_token"].as_str().map(ToString::to_string);
        let mut uploaded = Vec::new();
        let mut upload_warnings = Vec::new();

        if let Some(ref ut) = upload_token
            && !feedback_id.is_empty()
        {
            for (idx, (fname, bytes)) in attachments.into_iter().enumerate() {
                let seq = idx + 1;
                let mut ureq = client
                    .put(format!(
                        "{base}/v1/feedback/{feedback_id}/attachments/{seq}"
                    ))
                    .header("X-Feedback-Upload-Token", ut)
                    .header("X-Attachment-Filename", &fname)
                    .body(bytes);
                if let Some(ref tid) = effective_trace_id {
                    ureq = ureq.header(CHANNEL_TRACE_ID_HEADER, tid);
                }
                match ureq.send().await {
                    Ok(r) if r.status().is_success() => {
                        uploaded.push(json!({ "seq": seq, "filename": fname }));
                    }
                    Ok(r) => {
                        upload_warnings.push(format!(
                            "附件 {fname} 上传失败 (HTTP {})",
                            r.status().as_u16()
                        ));
                    }
                    Err(e) => {
                        upload_warnings.push(format!("附件 {fname} 上传网络错误：{e}"));
                    }
                }
            }
        }

        Ok(json!({
            "ok": true,
            "mode": "online",
            "feedback_id": feedback_id,
            "status": val["status"].as_str().unwrap_or("submitted"),
            "lookup_code": val["lookup_code"],
            "idempotent_replay": val["idempotent_replay"].as_bool().unwrap_or(false),
            "uploaded_attachments": uploaded,
            "upload_warnings": upload_warnings,
            "trace_id": val["trace_id"].as_str().map(ToString::to_string).or(effective_trace_id),
        }))
    }

    /// `product_feedback_status` — Lookup product feedback by `{ feedback_id, lookup_code }` in body.
    pub(crate) async fn handle_product_feedback_status(
        &self,
        feedback_id: &str,
        lookup_code: Option<&str>,
        api_base_url: Option<&str>,
    ) -> Result<Value, CommandError> {
        let fid = feedback_id.trim();
        if fid.is_empty() {
            return Err(fb_err(
                ErrorCode::InvalidParams,
                "反馈编号 feedback_id 不能为空",
                "请输入提交反馈时获得的反馈编号（pfb_...）。",
                false,
            ));
        }
        let base = self.resolve_portal_feedback_base(api_base_url)?;
        let client = build_http_client(&base, 20)?;
        let optional_bearer = self.require_cloud_session().ok().map(|(_, t)| t);

        let mut req_builder = client.post(format!("{base}/v1/feedback/lookup")).json(&json!({
            "feedback_id": fid,
            "lookup_code": lookup_code.map(str::trim).filter(|s| !s.is_empty()),
        }));
        if let Some(ref tok) = optional_bearer {
            req_builder = req_builder.bearer_auth(tok);
        }

        let resp = req_builder.send().await.map_err(|e| {
            fb_err(
                ErrorCode::EnvUnavailable,
                format!("查询产品反馈状态失败：{e}"),
                "请检查网络连接后重试。",
                true,
            )
        })?;
        let st = resp.status();
        let val: Value = resp.json().await.unwrap_or_else(|_| json!({}));
        if !st.is_success() {
            let msg = val["error"].as_str().unwrap_or("未找到匹配的反馈记录");
            return Err(fb_err(
                if st.as_u16() == 404 {
                    ErrorCode::InvalidParams
                } else {
                    ErrorCode::EnvUnavailable
                },
                msg,
                "请核对反馈编号与一次性查询码是否正确。",
                false,
            ));
        }
        Ok(val)
    }

    /// `channel_feedback_submit` — Submit channel feedback; supports direct-to-portal fallback
    /// carrying client-side info ONLY when channel server is unreachable (`REQ-29` rule 5).
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn handle_channel_feedback_submit(
        &self,
        workspace_id: Option<&str>,
        category: &str,
        title: &str,
        body: &str,
        explicit_trace_id: Option<&str>,
        idempotency_key: Option<&str>,
        attachment_paths: &[String],
        fallback_to_product_on_unreachable: bool,
        portal_api_base_url: Option<&str>,
    ) -> Result<Value, CommandError> {
        let (clean_title, clean_body, clean_cat) = validate_title_body(title, body, category)?;
        let effective_trace_id = explicit_trace_id
            .and_then(normalize_trace_id)
            .or_else(trace_ctx::current_trace_id);
        let attachments = read_validated_attachments(attachment_paths)?;

        let (ws_id, ch_base, ch_tok) = self.resolve_channel_feedback_endpoint(workspace_id)?;
        let client = build_http_client(&ch_base, 15)?;

        let mut req_builder = client
            .post(format!("{ch_base}/v1/channel/feedback"))
            .bearer_auth(&ch_tok)
            .json(&json!({
                "category": clean_cat,
                "title": clean_title,
                "body": clean_body,
                "idempotency_key": idempotency_key,
            }));
        if let Some(key) = idempotency_key.map(str::trim).filter(|s| !s.is_empty()) {
            req_builder = req_builder.header("Idempotency-Key", key);
        }
        if let Some(ref tid) = effective_trace_id {
            req_builder = req_builder.header(CHANNEL_TRACE_ID_HEADER, tid);
        }

        let send_res = req_builder.send().await;
        let unreachable_reason: Option<String> = match &send_res {
            Err(e) => Some(e.to_string()),
            Ok(r) if r.status().is_server_error() => {
                Some(format!("频道服务返回 HTTP {}", r.status().as_u16()))
            }
            Ok(_) => None,
        };

        if let Some(reason) = unreachable_reason {
            if fallback_to_product_on_unreachable {
                // REQ-29 rule 5: fallback to Product Portal with CLIENT-SIDE INFO ONLY (zero channel tokens/data!)
                let mut fb_res = self
                    .handle_product_feedback_submit(
                        None,
                        &clean_cat,
                        &clean_title,
                        &clean_body,
                        None, // intentionally NO channel workspace/member/org identifiers!
                        effective_trace_id.as_deref(),
                        idempotency_key,
                        portal_api_base_url,
                        None,
                        attachment_paths,
                        false,
                    )
                    .await?;
                if let Some(obj) = fb_res.as_object_mut() {
                    obj.insert("mode".to_string(), json!("product_fallback"));
                    obj.insert("fallback_used".to_string(), json!(true));
                    obj.insert("channel_unreachable_reason".to_string(), json!(reason));
                }
                return Ok(fb_res);
            }
            return Err(fb_err(
                ErrorCode::EnvUnavailable,
                format!("无法连接频道服务提交反馈：{reason}"),
                "频道当前不可达；您可勾选“直接提交给产品方（仅携带客户端侧脱敏信息）”或导出离线反馈包。",
                true,
            ));
        }

        let resp = send_res.unwrap();
        let st = resp.status();
        let val: Value = resp.json().await.unwrap_or_else(|_| json!({}));
        if !st.is_success() {
            let msg = val["error"].as_str().unwrap_or("频道拒绝了反馈提交");
            return Err(fb_err(
                ErrorCode::EnvUnavailable,
                format!("{msg} (HTTP {})", st.as_u16()),
                "请检查频道会话状态或重试。",
                false,
            ));
        }

        let feedback_id = val["feedback_id"].as_str().unwrap_or("").to_string();
        let mut uploaded = Vec::new();
        for (idx, (fname, bytes)) in attachments.into_iter().enumerate() {
            let seq = idx + 1;
            let mut ureq = client
                .put(format!(
                    "{ch_base}/v1/channel/feedback/{feedback_id}/attachments/{seq}"
                ))
                .bearer_auth(&ch_tok)
                .header("X-Attachment-Filename", &fname)
                .body(bytes);
            if let Some(ref tid) = effective_trace_id {
                ureq = ureq.header(CHANNEL_TRACE_ID_HEADER, tid);
            }
            if let Ok(r) = ureq.send().await
                && r.status().is_success()
            {
                uploaded.push(json!({ "seq": seq, "filename": fname }));
            }
        }

        Ok(json!({
            "ok": true,
            "mode": "channel",
            "fallback_used": false,
            "workspace_id": ws_id,
            "feedback_id": feedback_id,
            "status": val["status"].as_str().unwrap_or("submitted"),
            "idempotent_replay": val["idempotent_replay"].as_bool().unwrap_or(false),
            "uploaded_attachments": uploaded,
            "trace_id": val["trace_id"].as_str().map(ToString::to_string).or(effective_trace_id),
        }))
    }

    /// `channel_feedback_list` — List channel feedback visible to the current member.
    pub(crate) async fn handle_channel_feedback_list(
        &self,
        workspace_id: Option<&str>,
        status: Option<&str>,
        mine: bool,
    ) -> Result<Value, CommandError> {
        let (ws_id, ch_base, ch_tok) = self.resolve_channel_feedback_endpoint(workspace_id)?;
        let client = build_http_client(&ch_base, 15)?;
        let mut url = format!("{ch_base}/v1/channel/feedback");
        let mut qs = Vec::new();
        if let Some(st) = status.map(str::trim).filter(|s| !s.is_empty()) {
            qs.push(format!("status={st}"));
        }
        if mine {
            qs.push("mine=true".to_string());
        }
        if !qs.is_empty() {
            url.push('?');
            url.push_str(&qs.join("&"));
        }
        let req_builder = client.get(&url).bearer_auth(&ch_tok);
        let resp = req_builder.send().await.map_err(|e| {
            fb_err(
                ErrorCode::EnvUnavailable,
                format!("读取频道反馈列表失败：{e}"),
                "频道当前不可达，请稍后重试。",
                true,
            )
        })?;
        let st = resp.status();
        let mut val: Value = resp.json().await.unwrap_or_else(|_| json!({}));
        if !st.is_success() {
            let msg = val["error"].as_str().unwrap_or("无法读取频道反馈列表");
            return Err(fb_err(ErrorCode::EnvUnavailable, msg, "", false));
        }
        if let Some(obj) = val.as_object_mut() {
            obj.insert("workspace_id".to_string(), json!(ws_id));
        }
        Ok(val)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::io::Read;
    use std::sync::{Arc, Mutex};

    use axum::{Json, Router, extract::State, http::HeaderMap, routing::post};
    use flate2::read::GzDecoder;
    use tar::Archive;
    use tokio::net::TcpListener;
    use wpmmcc_protocol::{
        CommandRequest, CommandSurface, FadeConnectionState, FadeLicenseState, FadeWorkspace,
        FadeWorkspaceType,
    };

    use crate::{CallerContext, profile::ProfileConfig};

    type CapturedSubmissions = Arc<Mutex<Vec<(Option<String>, Value)>>>;

    #[derive(Clone, Default)]
    struct MockPortalCapture {
        submissions: CapturedSubmissions,
        lookups: Arc<Mutex<Vec<Value>>>,
    }

    async fn mock_submit(
        State(st): State<MockPortalCapture>,
        headers: HeaderMap,
        Json(body): Json<Value>,
    ) -> Json<Value> {
        let tid = headers
            .get("x-wpmmcc-trace")
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string);
        st.submissions.lock().unwrap().push((tid.clone(), body));
        Json(json!({
            "ok": true,
            "feedback_id": "pfb_mock_5601",
            "status": "submitted",
            "lookup_code": "LOOKUP_SECRET_5601",
            "upload_token": "fbup_mock_5601",
            "idempotent_replay": false,
            "trace_id": tid,
        }))
    }

    async fn mock_lookup(
        State(st): State<MockPortalCapture>,
        Json(body): Json<Value>,
    ) -> Json<Value> {
        st.lookups.lock().unwrap().push(body.clone());
        Json(json!({
            "ok": true,
            "feedback": {
                "feedback_id": body["feedback_id"],
                "status": "triaging",
                "title": "Tracked ticket"
            },
            "messages": [],
            "attachments": []
        }))
    }

    #[tokio::test]
    async fn t5_6_feedback_mcp_denied_offline_bundle_online_lookup_and_channel_fallback() {
        let home = std::env::temp_dir().join(format!("wpmmcc-t5-6-{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&home).unwrap();
        let profile = ProfileConfig::resolve_with_home(&home, Some("t56"));
        profile.ensure_dirs().unwrap();
        let bus = CommandBus::new(profile);

        // 1. All 4 commands MUST NOT expose MCP surface and MUST be rejected when called by AgentMcp!
        let cmds = vec![
            CommandRequest::ProductFeedbackSubmit {
                category: "bug".into(),
                title: "t".into(),
                body: "b".into(),
                context_ref: None,
                trace_id: None,
                idempotency_key: None,
                api_base_url: None,
                offline_output_path: None,
                attachment_paths: vec![],
                include_diagnostics: false,
            },
            CommandRequest::ProductFeedbackStatus {
                feedback_id: "pfb_1".into(),
                lookup_code: Some("abc".into()),
                api_base_url: None,
            },
            CommandRequest::ChannelFeedbackSubmit {
                workspace_id: Some("org_ws_1".into()),
                category: "bug".into(),
                title: "t".into(),
                body: "b".into(),
                trace_id: None,
                idempotency_key: None,
                attachment_paths: vec![],
                fallback_to_product_on_unreachable: false,
                portal_api_base_url: None,
            },
            CommandRequest::ChannelFeedbackList {
                workspace_id: Some("org_ws_1".into()),
                status: None,
                mine: false,
            },
        ];
        for cmd in cmds {
            let desc = cmd.descriptor();
            assert!(
                desc.mcp_tool_name.is_none(),
                "{} must have no MCP tool",
                desc.command_id
            );
            assert!(
                !desc.supported_surfaces.contains(&CommandSurface::Mcp),
                "{} must not allow MCP surface",
                desc.command_id
            );
            let res = bus
                .dispatch(
                    &CallerContext::AgentMcp {
                        session_project_id: None,
                        session_id: "sess_t56".into(),
                    },
                    None,
                    cmd,
                )
                .await;
            assert!(!res.ok, "MCP dispatch of {} must fail", desc.command_id);
            assert!(
                matches!(
                    res.error.as_ref().map(|e| e.code),
                    Some(ErrorCode::AuthHumanApprovalRequired | ErrorCode::AuthScopeViolation)
                ),
                "unexpected MCP rejection error for {}: {:?}",
                desc.command_id,
                res.error
            );
        }

        // 2. Offline feedback bundle export (no network, no login) redacts secrets cleanly!
        let secret_log = home.join("app.log");
        fs::write(
            &secret_log,
            "2026-12-30 failed Bearer sk-OfflineSecretToken99999 postgres://u:DbPass99@h/db\n",
        )
        .unwrap();
        let offline_tar = home.join("offline-feedback.tar.gz");
        let off_env = trace_ctx::with_trace_id(
            "tr_11112222333344445555666677778888".to_string(),
            bus.dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProductFeedbackSubmit {
                    category: "bug".into(),
                    title: "Offline crash report".into(),
                    body: "Crashed using token wpm_SuperSecretUserToken123456".into(),
                    context_ref: None,
                    trace_id: None,
                    idempotency_key: None,
                    api_base_url: None,
                    offline_output_path: Some(offline_tar.to_string_lossy().to_string()),
                    attachment_paths: vec![secret_log.to_string_lossy().to_string()],
                    include_diagnostics: false,
                },
            ),
        )
        .await;
        assert!(off_env.ok, "offline export failed: {:?}", off_env.error);
        assert!(offline_tar.is_file());
        let mut files = HashMap::<String, String>::new();
        let mut archive = Archive::new(GzDecoder::new(fs::File::open(&offline_tar).unwrap()));
        for entry in archive.entries().unwrap() {
            let mut e = entry.unwrap();
            let path = e.path().unwrap().to_string_lossy().to_string();
            let mut txt = String::new();
            e.read_to_string(&mut txt).unwrap();
            files.insert(path, txt);
        }
        assert!(files.contains_key("feedback.json"));
        assert!(files.contains_key("manifest.json"));
        let all_text: String = files.values().cloned().collect();
        assert!(!all_text.contains("wpm_SuperSecretUserToken123456"));
        assert!(!all_text.contains("sk-OfflineSecretToken99999"));
        assert!(!all_text.contains("DbPass99"));
        assert!(all_text.contains("tr_11112222333344445555666677778888"));

        // 3. Local mock Portal -> test online submit, lookup, and channel-unreachable fallback!
        let cap = MockPortalCapture::default();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let portal_base = format!("http://{}", listener.local_addr().unwrap());
        let router = Router::new()
            .route("/v1/feedback", post(mock_submit))
            .route("/v1/feedback/lookup", post(mock_lookup))
            .with_state(cap.clone());
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let online_env = trace_ctx::with_trace_id(
            "tr_aaaabbbbccccddddeeeeffff00001111".to_string(),
            bus.dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProductFeedbackSubmit {
                    category: "bug".into(),
                    title: "Online issue".into(),
                    body: "Body with Bearer sk-OnlineLeak88888888".into(),
                    context_ref: Some("ord_123".into()),
                    trace_id: None,
                    idempotency_key: Some("idemp-client-1".into()),
                    api_base_url: Some(portal_base.clone()),
                    offline_output_path: None,
                    attachment_paths: vec![],
                    include_diagnostics: false,
                },
            ),
        )
        .await;
        assert!(online_env.ok, "online submit failed: {:?}", online_env.error);
        let data = online_env.data.unwrap();
        assert_eq!(data["feedback_id"], "pfb_mock_5601");
        assert_eq!(data["lookup_code"], "LOOKUP_SECRET_5601");
        {
            let subs = cap.submissions.lock().unwrap();
            assert_eq!(subs.len(), 1);
            assert_eq!(
                subs[0].0.as_deref(),
                Some("tr_aaaabbbbccccddddeeeeffff00001111")
            );
            assert!(!subs[0].1.to_string().contains("sk-OnlineLeak88888888"));
        }

        let lookup_env = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProductFeedbackStatus {
                    feedback_id: "pfb_mock_5601".into(),
                    lookup_code: Some("LOOKUP_SECRET_5601".into()),
                    api_base_url: Some(portal_base.clone()),
                },
            )
            .await;
        assert!(lookup_env.ok, "lookup failed: {:?}", lookup_env.error);
        assert_eq!(lookup_env.data.unwrap()["feedback"]["status"], "triaging");

        // 4. Channel unreachable -> fallback_to_product_on_unreachable submits directly to Portal
        //    carrying ONLY client-side info (zero channel tokens or workspace IDs)!
        let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_port = closed_listener.local_addr().unwrap().port();
        drop(closed_listener);

        let mut reg = bus.load_fade_registry().unwrap();
        reg.workspaces.push(FadeWorkspace {
            workspace_id: "org_ws_dead_channel".into(),
            workspace_type: FadeWorkspaceType::Organization,
            display_name: "Dead Channel".into(),
            organization_id: Some("org_dead".into()),
            org_instance_id: Some("oinst_dead".into()),
            org_server_url: Some(format!("http://127.0.0.1:{closed_port}")),
            department_id: None,
            active_member_id: Some("mem_secret_99".into()),
            active_member_login: Some("alice_dead".into()),
            active_role_id: Some("developer".into()),
            active_role_name: Some("Developer".into()),
            device_id: "dev_t56".into(),
            connection_state: FadeConnectionState::ActiveOnline,
            license_state: FadeLicenseState::Active,
            offline_allowed: false,
            offline_lease_expires_at: None,
            policy_version: 1,
            updated_at: "2026-12-30T00:00:00Z".into(),
        });
        reg.org_tokens.insert(
            "org_ws_dead_channel".into(),
            "orgm_ChannelSecretBearerToken999999".into(),
        );
        bus.save_fade_registry(&reg).unwrap();

        let fb_fallback = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ChannelFeedbackSubmit {
                    workspace_id: Some("org_ws_dead_channel".into()),
                    category: "bug".into(),
                    title: "Channel offline problem".into(),
                    body: "Cannot reach channel server".into(),
                    trace_id: None,
                    idempotency_key: Some("idemp-ch-fb-1".into()),
                    attachment_paths: vec![],
                    fallback_to_product_on_unreachable: true,
                    portal_api_base_url: Some(portal_base.clone()),
                },
            )
            .await;
        assert!(
            fb_fallback.ok,
            "channel fallback submit failed: {:?}",
            fb_fallback.error
        );
        let fb_data = fb_fallback.data.unwrap();
        assert_eq!(fb_data["mode"], "product_fallback");
        assert_eq!(fb_data["fallback_used"], true);
        {
            let subs = cap.submissions.lock().unwrap();
            assert_eq!(subs.len(), 2);
            let fallback_payload_str = subs[1].1.to_string();
            assert!(!fallback_payload_str.contains("orgm_ChannelSecretBearerToken999999"));
            assert!(!fallback_payload_str.contains("org_ws_dead_channel"));
            assert!(!fallback_payload_str.contains("mem_secret_99"));
        }

        srv.abort();
        let _ = fs::remove_dir_all(&home);
    }
}

