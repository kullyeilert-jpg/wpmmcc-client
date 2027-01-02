//! REQ-38: Intelligent container image preflight, bounded 429 retry, cancellable progress-streaming
//! pull with isolated private-registry credentials, post-pull digest/platform verification, and
//! reference-aware prune preview.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sysinfo::Disks;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::sync::watch;

pub use crate::compose_cleanup::build_docker_scoped_env;
use crate::compose_cleanup::{
    format_bytes_human, list_docker_images_with_env, parse_docker_human_size_bytes,
    run_engine_lines, verify_local_docker_endpoint,
};
use crate::process_mgr::{detect_binary_in_path, project_process_env};
use crate::{EnvContext, EnvError, normalize_oci_platform, redact_secrets};
use wpmmcc_protocol::{DockerImageInfo, DockerImagesPruneReport};

/// Default upper bound for HTTP 429 rate-limit retries (`REQ-38`).
pub const DEFAULT_MAX_429_RETRIES: u32 = 3;
/// Default safety margin added on top of estimated unpacked image size (256 MiB).
pub const DEFAULT_DISK_SAFETY_MARGIN_BYTES: u64 = 256 * 1024 * 1024;
/// Maximum per-retry backoff sleep when registry sends `Retry-After` (capped for bounded waits).
pub const DEFAULT_MAX_BACKOFF_MS: u64 = 3_000;

/// Parsed canonical container image reference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedImageRef {
    pub raw: String,
    pub registry: String,
    pub repository: String,
    pub tag: Option<String>,
    pub pinned_digest: Option<String>,
    pub reference: String,
}

impl ParsedImageRef {
    /// Parse an OCI / Docker image reference into normalized registry, repository, tag, and optional digest.
    pub fn parse(raw: &str) -> Result<Self, EnvError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.chars().any(char::is_whitespace) {
            return Err(EnvError::Recipe(
                "镜像引用不能为空且不能包含空白字符".to_string(),
            ));
        }

        let (name_and_tag, pinned_digest) = match trimmed.split_once('@') {
            Some((left, d)) => {
                let d_clean = d.trim();
                if !is_valid_sha256_digest(d_clean) {
                    return Err(EnvError::Recipe(format!(
                        "非法镜像 digest 格式 `{d_clean}`（须为 sha256:<64位十六进制>）"
                    )));
                }
                (left, Some(d_clean.to_ascii_lowercase()))
            }
            None => (trimmed, None),
        };

        let (name_part, tag) = match name_and_tag.rsplit_once('/') {
            Some((prefix, tail)) => match tail.split_once(':') {
                Some((n, t)) if !t.is_empty() => (format!("{prefix}/{n}"), Some(t.to_string())),
                Some(_) => {
                    return Err(EnvError::Recipe(format!(
                        "镜像引用 `{trimmed}` 包含空标签"
                    )));
                }
                None => (name_and_tag.to_string(), None),
            },
            None => match name_and_tag.split_once(':') {
                Some((n, t)) if !t.is_empty() => (n.to_string(), Some(t.to_string())),
                Some(_) => {
                    return Err(EnvError::Recipe(format!(
                        "镜像引用 `{trimmed}` 包含空标签"
                    )));
                }
                None => (name_and_tag.to_string(), None),
            },
        };

        if name_part.is_empty() {
            return Err(EnvError::Recipe(format!("镜像名称无效: `{trimmed}`")));
        }

        let (registry, repository) = match name_part.split_once('/') {
            Some((first, rest))
                if !rest.is_empty()
                    && (first.contains('.')
                        || first.contains(':')
                        || first.eq_ignore_ascii_case("localhost")) =>
            {
                let norm_reg = match first.to_ascii_lowercase().as_str() {
                    "docker.io" | "index.docker.io" | "registry-1.docker.io" => {
                        "registry-1.docker.io".to_string()
                    }
                    other => other.to_string(),
                };
                let norm_repo = if norm_reg == "registry-1.docker.io" && !rest.contains('/') {
                    format!("library/{rest}")
                } else {
                    rest.to_string()
                };
                (norm_reg, norm_repo)
            }
            _ => {
                let norm_repo = if name_part.contains('/') {
                    name_part
                } else {
                    format!("library/{name_part}")
                };
                ("registry-1.docker.io".to_string(), norm_repo)
            }
        };

        let reference = pinned_digest
            .clone()
            .or_else(|| tag.clone())
            .unwrap_or_else(|| "latest".to_string());

        Ok(Self {
            raw: trimmed.to_string(),
            registry,
            repository,
            tag,
            pinned_digest,
            reference,
        })
    }
}

pub fn is_valid_sha256_digest(raw: &str) -> bool {
    let Some(hex) = raw.strip_prefix("sha256:") else {
        return false;
    };
    hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Resolve an explicit target OCI platform (`os/arch`), never leaving `None` silently.
pub fn resolve_target_platform(explicit: Option<&str>) -> (String, bool) {
    if let Some(p) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        return (normalize_oci_platform(p), true);
    }
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    };
    (format!("linux/{arch}"), false)
}

/// Scoped private registry credentials (NEVER serialized into logs, errors, or reports).
#[derive(Clone)]
pub struct PrivateRegistryCredential {
    pub username: String,
    pub password_or_token: String,
}

impl std::fmt::Debug for PrivateRegistryCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PrivateRegistryCredential")
            .field("username", &self.username)
            .field("password_or_token", &"[REDACTED]")
            .finish()
    }
}

/// Scrub both general secrets and the specific credential value + its base64 encoding.
pub fn scrub_registry_text(input: &str, cred: Option<&PrivateRegistryCredential>) -> String {
    let mut out = redact_secrets(input);
    if let Some(c) = cred
        && !c.password_or_token.is_empty()
    {
        out = out.replace(&c.password_or_token, "[REDACTED_REGISTRY_SECRET]");
        let raw_pair = format!("{}:{}", c.username, c.password_or_token);
        let b64 = encode_base64(raw_pair.as_bytes());
        out = out.replace(&b64, "[REDACTED_REGISTRY_AUTH]");
    }
    out
}

/// Request options for `preflight_image_pull`.
#[derive(Clone)]
pub struct ImagePreflightRequest {
    pub image_ref: String,
    pub target_platform: Option<String>,
    pub expected_digest: Option<String>,
    pub registry_base_url_override: Option<String>,
    pub credential: Option<PrivateRegistryCredential>,
    pub storage_path: Option<PathBuf>,
    pub disk_available_override_bytes: Option<u64>,
    pub safety_margin_bytes: u64,
    pub max_429_retries: u32,
    pub max_backoff_ms: u64,
    pub request_timeout: Duration,
}

impl Default for ImagePreflightRequest {
    fn default() -> Self {
        Self {
            image_ref: String::new(),
            target_platform: None,
            expected_digest: None,
            registry_base_url_override: None,
            credential: None,
            storage_path: None,
            disk_available_override_bytes: None,
            safety_margin_bytes: DEFAULT_DISK_SAFETY_MARGIN_BYTES,
            max_429_retries: DEFAULT_MAX_429_RETRIES,
            max_backoff_ms: DEFAULT_MAX_BACKOFF_MS,
            request_timeout: Duration::from_secs(10),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImagePreflightReport {
    pub ok: bool,
    pub failure_code: Option<String>,
    pub failure_reason: Option<String>,
    pub image: ParsedImageRef,
    pub resolved_platform: String,
    pub platform_explicit: bool,
    pub platform_supported: bool,
    pub available_platforms: Vec<String>,
    pub registry_reachable: bool,
    pub auth_status: String,
    pub rate_limited: bool,
    pub rate_limit_attempts: u32,
    pub resolved_digest: Option<String>,
    pub expected_digest: Option<String>,
    pub digest_matches: bool,
    pub estimated_compressed_bytes: Option<u64>,
    pub required_disk_bytes: u64,
    pub available_disk_bytes: Option<u64>,
    pub disk_ok: bool,
    pub verified_at: String,
}

fn registry_base_url(registry: &str, override_url: Option<&str>) -> String {
    if let Some(u) = override_url.map(str::trim).filter(|s| !s.is_empty()) {
        return u.trim_end_matches('/').to_string();
    }
    if registry.starts_with("127.")
        || registry.starts_with("localhost")
        || registry.starts_with("10.")
        || registry.starts_with("192.168.")
        || registry.contains(':')
    {
        format!("http://{}", registry.trim_end_matches('/'))
    } else {
        format!("https://{}", registry.trim_end_matches('/'))
    }
}

/// Detect available disk bytes for `target_path` (or system temp dir fallback).
pub fn available_disk_bytes_for_path(target_path: &Path) -> Option<u64> {
    let probe = if target_path.exists() {
        target_path.to_path_buf()
    } else {
        target_path
            .parent()
            .filter(|p| p.exists())
            .map(Path::to_path_buf)
            .unwrap_or_else(std::env::temp_dir)
    };
    let canonical = fs::canonicalize(&probe).unwrap_or(probe);
    let disks = Disks::new_with_refreshed_list().ok()?;
    disks
        .iter()
        .filter(|d| canonical.starts_with(d.mount_point()))
        .max_by_key(|d| d.mount_point().as_os_str().len())
        .map(|d| d.available_space())
}

fn parse_retry_after_ms(header_val: Option<&str>, attempt: u32, max_backoff_ms: u64) -> u64 {
    if let Some(raw) = header_val.map(str::trim)
        && let Ok(secs) = raw.parse::<u64>()
    {
        return secs.saturating_mul(1000).min(max_backoff_ms).max(10);
    }
    let exp = 100u64.saturating_mul(1u64 << attempt.min(5));
    exp.min(max_backoff_ms).max(10)
}

/// Execute an HTTP GET with bounded HTTP 429 retry honoring `Retry-After` (`REQ-38`).
async fn get_with_bounded_429_retry(
    client: &reqwest::Client,
    url: &str,
    accept: Option<&str>,
    cred: Option<&PrivateRegistryCredential>,
    max_429_retries: u32,
    max_backoff_ms: u64,
) -> Result<(reqwest::Response, bool, u32), EnvError> {
    let mut rate_limited = false;
    let mut attempts = 0u32;

    loop {
        let mut req = client.get(url);
        if let Some(a) = accept {
            req = req.header("Accept", a);
        }
        if let Some(c) = cred {
            req = req.basic_auth(&c.username, Some(&c.password_or_token));
        }
        let resp = req.send().await.map_err(|e| {
            EnvError::Unavailable(scrub_registry_text(
                &format!("连接镜像仓库失败: {e}"),
                cred,
            ))
        })?;

        if resp.status().as_u16() == 429 {
            rate_limited = true;
            if attempts >= max_429_retries {
                return Ok((resp, rate_limited, attempts));
            }
            let retry_after = resp
                .headers()
                .get("retry-after")
                .and_then(|v| v.to_str().ok());
            let delay_ms = parse_retry_after_ms(retry_after, attempts, max_backoff_ms);
            attempts = attempts.saturating_add(1);
            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            continue;
        }
        return Ok((resp, rate_limited, attempts));
    }
}

/// Inspect live OCI registry manifest, platform compatibility, auth status, digest pinning,
/// rate limits (bounded 429 retry), and local disk space BEFORE pulling (`REQ-38`).
pub async fn preflight_image_pull(
    req: &ImagePreflightRequest,
) -> Result<ImagePreflightReport, EnvError> {
    let parsed = ParsedImageRef::parse(&req.image_ref)?;
    let (resolved_platform, platform_explicit) =
        resolve_target_platform(req.target_platform.as_deref());
    let expected_digest = req
        .expected_digest
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
        .or_else(|| parsed.pinned_digest.clone());
    if let Some(ref d) = expected_digest
        && !is_valid_sha256_digest(d)
    {
        return Err(EnvError::Recipe(format!(
            "期望的镜像摘要格式无效: `{d}`"
        )));
    }

    let base_url = registry_base_url(
        &parsed.registry,
        req.registry_base_url_override.as_deref(),
    );
    let client = reqwest::Client::builder()
        .connect_timeout(req.request_timeout.min(Duration::from_secs(5)))
        .timeout(req.request_timeout)
        .redirect(reqwest::redirect::Policy::limited(4))
        .build()
        .map_err(|e| EnvError::Exec(format!("初始化镜像预检 HTTP 客户端失败: {e}")))?;

    let storage_probe_path = req
        .storage_path
        .clone()
        .unwrap_or_else(std::env::temp_dir);
    let available_disk_bytes = req
        .disk_available_override_bytes
        .or_else(|| available_disk_bytes_for_path(&storage_probe_path));

    let verified_at = chrono::Utc::now().to_rfc3339();
    let v2_url = format!("{base_url}/v2/");
    let (v2_resp, mut rate_limited, mut rl_attempts) = match get_with_bounded_429_retry(
        &client,
        &v2_url,
        None,
        req.credential.as_ref(),
        req.max_429_retries,
        req.max_backoff_ms,
    )
    .await
    {
        Ok(r) => r,
        Err(err) => {
            return Ok(ImagePreflightReport {
                ok: false,
                failure_code: Some("registry_unreachable".to_string()),
                failure_reason: Some(scrub_registry_text(&err.to_string(), req.credential.as_ref())),
                image: parsed,
                resolved_platform,
                platform_explicit,
                platform_supported: false,
                available_platforms: Vec::new(),
                registry_reachable: false,
                auth_status: "unreachable".to_string(),
                rate_limited: false,
                rate_limit_attempts: 0,
                resolved_digest: None,
                expected_digest,
                digest_matches: false,
                estimated_compressed_bytes: None,
                required_disk_bytes: req.safety_margin_bytes,
                available_disk_bytes,
                disk_ok: true,
                verified_at,
            });
        }
    };

    let v2_code = v2_resp.status().as_u16();
    if v2_code == 429 {
        return Ok(ImagePreflightReport {
            ok: false,
            failure_code: Some("rate_limited_exhausted".to_string()),
            failure_reason: Some(format!(
                "镜像仓库返回 HTTP 429 限流，已按上限重试 {rl_attempts} 次仍被限流，请稍后重试或使用已登录账号。"
            )),
            image: parsed,
            resolved_platform,
            platform_explicit,
            platform_supported: false,
            available_platforms: Vec::new(),
            registry_reachable: true,
            auth_status: "rate_limited".to_string(),
            rate_limited: true,
            rate_limit_attempts: rl_attempts,
            resolved_digest: None,
            expected_digest,
            digest_matches: false,
            estimated_compressed_bytes: None,
            required_disk_bytes: req.safety_margin_bytes,
            available_disk_bytes,
            disk_ok: true,
            verified_at,
        });
    }
    if v2_code == 401 || v2_code == 403 {
        let auth_status = if v2_code == 401 {
            "unauthorized"
        } else {
            "forbidden"
        };
        return Ok(ImagePreflightReport {
            ok: false,
            failure_code: Some(format!("registry_{auth_status}")),
            failure_reason: Some(format!(
                "私有镜像仓库鉴权失败 (HTTP {v2_code})：请核对凭据或仓库访问权限。"
            )),
            image: parsed,
            resolved_platform,
            platform_explicit,
            platform_supported: false,
            available_platforms: Vec::new(),
            registry_reachable: true,
            auth_status: auth_status.to_string(),
            rate_limited,
            rate_limit_attempts: rl_attempts,
            resolved_digest: None,
            expected_digest,
            digest_matches: false,
            estimated_compressed_bytes: None,
            required_disk_bytes: req.safety_margin_bytes,
            available_disk_bytes,
            disk_ok: true,
            verified_at,
        });
    }

    let manifest_url = format!(
        "{base_url}/v2/{}/manifests/{}",
        parsed.repository, parsed.reference
    );
    let accept_header = concat!(
        "application/vnd.oci.image.index.v1+json, ",
        "application/vnd.docker.distribution.manifest.list.v2+json, ",
        "application/vnd.oci.image.manifest.v1+json, ",
        "application/vnd.docker.distribution.manifest.v2+json"
    );
    let (m_resp, m_rl, m_attempts) = get_with_bounded_429_retry(
        &client,
        &manifest_url,
        Some(accept_header),
        req.credential.as_ref(),
        req.max_429_retries,
        req.max_backoff_ms,
    )
    .await?;
    rate_limited |= m_rl;
    rl_attempts = rl_attempts.saturating_add(m_attempts);

    let m_code = m_resp.status().as_u16();
    if m_code == 429 {
        return Ok(ImagePreflightReport {
            ok: false,
            failure_code: Some("rate_limited_exhausted".to_string()),
            failure_reason: Some(format!(
                "拉取镜像清单遭遇 HTTP 429 限流，已按有界策略重试 {rl_attempts} 次仍失败。"
            )),
            image: parsed,
            resolved_platform,
            platform_explicit,
            platform_supported: false,
            available_platforms: Vec::new(),
            registry_reachable: true,
            auth_status: "rate_limited".to_string(),
            rate_limited: true,
            rate_limit_attempts: rl_attempts,
            resolved_digest: None,
            expected_digest,
            digest_matches: false,
            estimated_compressed_bytes: None,
            required_disk_bytes: req.safety_margin_bytes,
            available_disk_bytes,
            disk_ok: true,
            verified_at,
        });
    }
    if m_code == 401 || m_code == 403 {
        let auth_status = if m_code == 401 {
            "unauthorized"
        } else {
            "forbidden"
        };
        return Ok(ImagePreflightReport {
            ok: false,
            failure_code: Some(format!("registry_{auth_status}")),
            failure_reason: Some(format!(
                "读取私有镜像清单被拒绝 (HTTP {m_code})：请确认凭据权限有效。"
            )),
            image: parsed,
            resolved_platform,
            platform_explicit,
            platform_supported: false,
            available_platforms: Vec::new(),
            registry_reachable: true,
            auth_status: auth_status.to_string(),
            rate_limited,
            rate_limit_attempts: rl_attempts,
            resolved_digest: None,
            expected_digest,
            digest_matches: false,
            estimated_compressed_bytes: None,
            required_disk_bytes: req.safety_margin_bytes,
            available_disk_bytes,
            disk_ok: true,
            verified_at,
        });
    }
    if !m_resp.status().is_success() {
        return Ok(ImagePreflightReport {
            ok: false,
            failure_code: Some("manifest_unavailable".to_string()),
            failure_reason: Some(format!(
                "远端仓库返回 HTTP {m_code}，未能解析镜像清单 `{}`。",
                parsed.raw
            )),
            image: parsed,
            resolved_platform,
            platform_explicit,
            platform_supported: false,
            available_platforms: Vec::new(),
            registry_reachable: true,
            auth_status: "ok".to_string(),
            rate_limited,
            rate_limit_attempts: rl_attempts,
            resolved_digest: None,
            expected_digest,
            digest_matches: false,
            estimated_compressed_bytes: None,
            required_disk_bytes: req.safety_margin_bytes,
            available_disk_bytes,
            disk_ok: true,
            verified_at,
        });
    }

    let header_digest = m_resp
        .headers()
        .get("docker-content-digest")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| is_valid_sha256_digest(s));
    let body_bytes = m_resp
        .bytes()
        .await
        .map_err(|e| EnvError::Unavailable(format!("读取镜像清单正文失败: {e}")))?;
    let computed_digest = {
        let mut h = Sha256::new();
        h.update(&body_bytes);
        format!("sha256:{:x}", h.finalize())
    };
    let resolved_digest = header_digest.unwrap_or(computed_digest);
    let manifest_json: serde_json::Value =
        serde_json::from_slice(&body_bytes).unwrap_or_else(|_| serde_json::json!({}));

    let mut available_platforms: Vec<String> = Vec::new();
    let mut estimated_compressed_bytes: Option<u64> = None;
    if let Some(manifests) = manifest_json.get("manifests").and_then(|v| v.as_array()) {
        for item in manifests {
            if let Some(p) = item.get("platform") {
                let os = p.get("os").and_then(|v| v.as_str()).unwrap_or("");
                let arch = p.get("architecture").and_then(|v| v.as_str()).unwrap_or("");
                if !os.is_empty() && !arch.is_empty() && os != "unknown" && arch != "unknown" {
                    let norm = normalize_oci_platform(&format!("{os}/{arch}"));
                    if !available_platforms.contains(&norm) {
                        available_platforms.push(norm.clone());
                    }
                    if norm == resolved_platform
                        && let Some(sz) = item.get("size").and_then(|v| v.as_u64())
                    {
                        estimated_compressed_bytes = Some(
                            estimated_compressed_bytes
                                .unwrap_or(0)
                                .saturating_add(sz),
                        );
                    }
                }
            }
        }
    } else {
        // Single-arch OCI / Docker v2 manifest
        if let Some(layers) = manifest_json.get("layers").and_then(|v| v.as_array()) {
            let sum: u64 = layers
                .iter()
                .filter_map(|l| l.get("size").and_then(|s| s.as_u64()))
                .sum();
            let cfg_sz = manifest_json
                .get("config")
                .and_then(|c| c.get("size"))
                .and_then(|s| s.as_u64())
                .unwrap_or(0);
            if sum > 0 || cfg_sz > 0 {
                estimated_compressed_bytes = Some(sum.saturating_add(cfg_sz));
            }
        }
        let os = manifest_json
            .get("platform")
            .and_then(|p| p.get("os"))
            .and_then(|v| v.as_str())
            .or_else(|| manifest_json.get("os").and_then(|v| v.as_str()));
        let arch = manifest_json
            .get("platform")
            .and_then(|p| p.get("architecture"))
            .and_then(|v| v.as_str())
            .or_else(|| manifest_json.get("architecture").and_then(|v| v.as_str()));
        if let (Some(o), Some(a)) = (os, arch) {
            available_platforms.push(normalize_oci_platform(&format!("{o}/{a}")));
        }
    }

    let platform_supported =
        available_platforms.is_empty() || available_platforms.contains(&resolved_platform);
    let digest_matches = match expected_digest.as_deref() {
        Some(exp) => exp.eq_ignore_ascii_case(&resolved_digest),
        None => true,
    };
    let expanded_estimate = estimated_compressed_bytes
        .unwrap_or(0)
        .saturating_mul(5)
        / 2;
    let required_disk_bytes = expanded_estimate.saturating_add(req.safety_margin_bytes);
    let disk_ok = available_disk_bytes
        .map(|avail| avail >= required_disk_bytes)
        .unwrap_or(true);

    let (failure_code, failure_reason) = if !digest_matches {
        (
            Some("digest_mismatch".to_string()),
            Some(format!(
                "远端镜像摘要不匹配：期望 `{}`，实际 `{}`（已拦截，拒绝拉取）",
                expected_digest.as_deref().unwrap_or(""),
                resolved_digest
            )),
        )
    } else if !platform_supported {
        (
            Some("platform_mismatch".to_string()),
            Some(format!(
                "镜像平台不匹配：需要 `{resolved_platform}`，远端仅提供 [{}]",
                available_platforms.join(", ")
            )),
        )
    } else if !disk_ok {
        (
            Some("disk_insufficient".to_string()),
            Some(format!(
                "可用磁盘空间不足：可用 {}，拉取与解压预估需至少 {}",
                format_bytes_human(available_disk_bytes.unwrap_or(0)),
                format_bytes_human(required_disk_bytes)
            )),
        )
    } else {
        (None, None)
    };

    Ok(ImagePreflightReport {
        ok: failure_code.is_none(),
        failure_code,
        failure_reason,
        image: parsed,
        resolved_platform,
        platform_explicit,
        platform_supported,
        available_platforms,
        registry_reachable: true,
        auth_status: if req.credential.is_some() {
            "authenticated".to_string()
        } else {
            "anonymous".to_string()
        },
        rate_limited,
        rate_limit_attempts: rl_attempts,
        resolved_digest: Some(resolved_digest),
        expected_digest,
        digest_matches,
        estimated_compressed_bytes,
        required_disk_bytes,
        available_disk_bytes,
        disk_ok,
        verified_at,
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImagePullProgressEvent {
    pub phase: String,
    pub layer_id: Option<String>,
    pub status: String,
    pub downloaded_bytes: Option<u64>,
    pub total_bytes: Option<u64>,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedImagePullResult {
    pub ok: bool,
    pub status: String,
    pub image: String,
    pub resolved_platform: String,
    pub verified_digest: Option<String>,
    pub observed_platform: Option<String>,
    pub events: Vec<ImagePullProgressEvent>,
    pub verified_at: String,
}

struct EphemeralDockerConfigGuard {
    dir: PathBuf,
}

impl Drop for EphemeralDockerConfigGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn create_ephemeral_docker_config(
    registry: &str,
    cred: &PrivateRegistryCredential,
) -> Result<EphemeralDockerConfigGuard, EnvError> {
    let dir = std::env::temp_dir().join(format!(
        "wpmmcc-docker-auth-{}",
        uuid::Uuid::new_v4().simple()
    ));
    fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
    }
    let b64 = encode_base64(format!("{}:{}", cred.username, cred.password_or_token).as_bytes());
    let cfg_path = dir.join("config.json");
    let body = serde_json::json!({
        "auths": {
            registry: {
                "auth": b64
            }
        }
    });
    fs::write(&cfg_path, serde_json::to_vec(&body).unwrap_or_default())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&cfg_path, fs::Permissions::from_mode(0o600));
    }
    Ok(EphemeralDockerConfigGuard { dir })
}

/// Parse a line emitted by `docker pull` / `podman pull` into a structured layer/byte progress event.
pub fn parse_pull_progress_line(
    line: &str,
    cred: Option<&PrivateRegistryCredential>,
) -> ImagePullProgressEvent {
    let clean = scrub_registry_text(line.trim(), cred);
    let mut layer_id = None;
    let mut status = "pulling".to_string();
    let mut downloaded_bytes = None;
    let mut total_bytes = None;

    if let Some((left, right)) = clean.split_once(':') {
        let l = left.trim();
        if l.len() >= 6
            && l.len() <= 20
            && l.bytes().all(|b| b.is_ascii_hexdigit())
        {
            layer_id = Some(l.to_string());
        }
        let lower_r = right.to_ascii_lowercase();
        if lower_r.contains("pull complete") || lower_r.contains("already exists") {
            status = "complete".to_string();
        } else if lower_r.contains("extracting") {
            status = "extracting".to_string();
        } else if lower_r.contains("downloading") {
            status = "downloading".to_string();
        } else if lower_r.contains("verifying") {
            status = "verifying".to_string();
        }
        // Parse `12.5MB/50MB` or `12.5MiB / 50MiB` byte counters when present
        if let Some((dl, tot)) = extract_byte_fraction(&clean) {
            downloaded_bytes = Some(dl);
            total_bytes = Some(tot);
        }
    }

    ImagePullProgressEvent {
        phase: "pull".to_string(),
        layer_id,
        status,
        downloaded_bytes,
        total_bytes,
        detail: clean,
    }
}

fn extract_byte_fraction(line: &str) -> Option<(u64, u64)> {
    // Look for token pairs separated by `/` where both sides parse as human sizes
    for token in line.split_whitespace() {
        if let Some((a, b)) = token.split_once('/') {
            let a_clean = a.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '.');
            let b_clean = b.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '.');
            if a_clean.chars().any(|c| c.is_ascii_digit())
                && b_clean.chars().any(|c| c.is_ascii_digit())
                && (a_clean.to_ascii_lowercase().ends_with('b')
                    || b_clean.to_ascii_lowercase().ends_with('b'))
            {
                let dl = parse_docker_human_size_bytes(a_clean);
                let tot = parse_docker_human_size_bytes(b_clean);
                if tot > 0 {
                    return Some((dl, tot));
                }
            }
        }
    }
    None
}

/// Pull an OCI image with explicit platform, real-time line progress streaming, cooperative cancellation
/// (killing the subprocess and deleting task-scoped `DOCKER_CONFIG`), and mandatory post-pull digest
/// and platform verification (`REQ-38`).
#[allow(clippy::too_many_arguments)]
pub async fn pull_image_with_progress_and_cancel<F>(
    engine_bin: &Path,
    ctx: &EnvContext,
    image_ref: &str,
    platform: Option<&str>,
    expected_digest: Option<&str>,
    credential: Option<&PrivateRegistryCredential>,
    mut cancel_rx: Option<watch::Receiver<bool>>,
    mut on_progress: F,
) -> Result<ManagedImagePullResult, EnvError>
where
    F: FnMut(&ImagePullProgressEvent),
{
    let parsed = ParsedImageRef::parse(image_ref)?;
    let (resolved_platform, _) = resolve_target_platform(platform);
    let expected_digest = expected_digest
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
        .or_else(|| parsed.pinned_digest.clone());

    let auth_guard = match credential {
        Some(c) => Some(create_ephemeral_docker_config(&parsed.registry, c)?),
        None => None,
    };

    if let Some(ref rx) = cancel_rx
        && *rx.borrow()
    {
        drop(auth_guard);
        return Err(EnvError::Cancelled("拉取任务在启动前已取消".to_string()));
    }

    let mut cmd = tokio::process::Command::new(engine_bin);
    cmd.args(["pull", "--platform", &resolved_platform, &parsed.raw])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    crate::process_mgr::sanitize_local_docker_child_env(&mut cmd, &ctx.scoped_env);
    if let Some(ref g) = auth_guard {
        cmd.env("DOCKER_CONFIG", &g.dir);
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| EnvError::RuntimeMissing(format!("启动镜像拉取进程失败: {e}")))?;

    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let mut out_lines = stdout.map(|s| BufReader::new(s).lines());
    let mut err_lines = stderr.map(|s| BufReader::new(s).lines());
    let mut events: Vec<ImagePullProgressEvent> = Vec::new();
    let mut stderr_tail: Vec<String> = Vec::new();

    let mut out_done = out_lines.is_none();
    let mut err_done = err_lines.is_none();

    while !out_done || !err_done {
        tokio::select! {
            biased;
            _ = async {
                if let Some(ref mut rx) = cancel_rx {
                    let _ = rx.changed().await;
                } else {
                    std::future::pending::<()>().await;
                }
            }, if cancel_rx.as_ref().is_some_and(|_| true) => {
                if cancel_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
                    let _ = child.kill().await;
                    let _ = child.wait().await;
                    drop(auth_guard);
                    return Err(EnvError::Cancelled(
                        "用户已取消镜像拉取，已停止传输并清理本次临时凭据目录".to_string(),
                    ));
                }
            }
            res = async {
                match out_lines.as_mut() {
                    Some(l) => l.next_line().await,
                    None => Ok(None),
                }
            }, if !out_done => {
                match res {
                    Ok(Some(line)) => {
                        let ev = parse_pull_progress_line(&line, credential);
                        on_progress(&ev);
                        events.push(ev);
                    }
                    _ => { out_done = true; }
                }
            }
            res = async {
                match err_lines.as_mut() {
                    Some(l) => l.next_line().await,
                    None => Ok(None),
                }
            }, if !err_done => {
                match res {
                    Ok(Some(line)) => {
                        let scrubbed = scrub_registry_text(&line, credential);
                        if !scrubbed.trim().is_empty() {
                            stderr_tail.push(scrubbed.clone());
                            if stderr_tail.len() > 20 {
                                stderr_tail.remove(0);
                            }
                            let ev = parse_pull_progress_line(&line, credential);
                            on_progress(&ev);
                            events.push(ev);
                        }
                    }
                    _ => { err_done = true; }
                }
            }
        }
    }

    let status = child
        .wait()
        .await
        .map_err(|e| EnvError::Exec(format!("等待镜像拉取退出失败: {e}")))?;
    // Immediately drop ephemeral DOCKER_CONFIG as soon as pull completes!
    drop(auth_guard);

    if !status.success() {
        let joined = scrub_registry_text(&stderr_tail.join(" | "), credential);
        return Err(EnvError::Exec(format!(
            "拉取镜像 `{}` 失败 (exit={}): {}",
            parsed.raw,
            status.code().unwrap_or(-1),
            joined
        )));
    }

    // Post-pull mandatory verification via `image inspect`: RepoDigests + Os/Architecture!
    let mut inspect_cmd = tokio::process::Command::new(engine_bin);
    inspect_cmd
        .args([
            "image",
            "inspect",
            "--format",
            "{{.Os}}/{{.Architecture}}|{{range .RepoDigests}}{{.}},{{end}}",
            &parsed.raw,
        ])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    crate::process_mgr::sanitize_local_docker_child_env(&mut inspect_cmd, &ctx.scoped_env);
    let insp = tokio::time::timeout(Duration::from_secs(10), inspect_cmd.output())
        .await
        .map_err(|_| EnvError::Exec("拉取后校验镜像摘要与平台超时 (10s)".to_string()))??;
    if !insp.status.success() {
        return Err(EnvError::Exec(format!(
            "拉取后未能校验镜像 `{}` 的本地摘要与平台信息",
            parsed.raw
        )));
    }
    let insp_str = String::from_utf8_lossy(&insp.stdout).trim().to_string();
    let (obs_plat_raw, digests_raw) = insp_str.split_once('|').unwrap_or((&insp_str, ""));
    let observed_platform = if obs_plat_raw.trim().is_empty() {
        None
    } else {
        Some(normalize_oci_platform(obs_plat_raw))
    };
    let observed_digests: Vec<String> = digests_raw
        .split(',')
        .filter_map(|entry| {
            let trimmed = entry.trim();
            if trimmed.is_empty() {
                return None;
            }
            trimmed
                .split_once('@')
                .map(|(_, d)| d.trim().to_ascii_lowercase())
                .or_else(|| {
                    is_valid_sha256_digest(trimmed).then(|| trimmed.to_ascii_lowercase())
                })
        })
        .collect();

    if let Some(ref obs_p) = observed_platform
        && obs_p != &resolved_platform
    {
        return Err(EnvError::Exec(format!(
            "拉取后平台校验失败：期望 `{resolved_platform}`，实际落盘 `{obs_p}`（拒绝标记可用）"
        )));
    }
    if let Some(ref exp_d) = expected_digest
        && !observed_digests
            .iter()
            .any(|d| d.eq_ignore_ascii_case(exp_d))
    {
        return Err(EnvError::Exec(format!(
            "拉取后 digest 校验失败：期望 `{exp_d}`，实际 RepoDigests={:?}（已拦截，拒绝启动）",
            observed_digests
        )));
    }

    Ok(ManagedImagePullResult {
        ok: true,
        status: "ready".to_string(),
        image: parsed.raw,
        resolved_platform,
        verified_digest: observed_digests.first().cloned().or(expected_digest),
        observed_platform,
        events,
        verified_at: chrono::Utc::now().to_rfc3339(),
    })
}

/// Reference-aware image prune preview & execution result (`REQ-38`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReferencedImagePruneReport {
    pub executed: bool,
    pub ok: bool,
    pub reclaimed_bytes: u64,
    pub deleted_count: u32,
    pub referenced_images: Vec<String>,
    pub referenced_preserved_count: u32,
    pub reclaimable_dangling: Vec<DockerImageInfo>,
    pub summary: String,
}

impl From<ReferencedImagePruneReport> for DockerImagesPruneReport {
    fn from(r: ReferencedImagePruneReport) -> Self {
        Self {
            executed: r.executed,
            ok: r.ok,
            reclaimed_bytes: r.reclaimed_bytes,
            deleted_count: r.deleted_count,
            summary: r.summary,
        }
    }
}

/// Preview or execute dangling-only image prune while inspecting live container references AND
/// caller-supplied `protected_image_refs` so referenced resources are always preserved by default (`REQ-38`).
pub async fn preview_and_prune_images_with_refs(
    extra_bin_dirs: &[PathBuf],
    base_env: &BTreeMap<String, String>,
    protected_image_refs: &[String],
    execute: bool,
) -> Result<ReferencedImagePruneReport, EnvError> {
    let scoped = build_docker_scoped_env(extra_bin_dirs, base_env);
    let bin = detect_binary_in_path("docker", &scoped)
        .ok_or_else(|| EnvError::RuntimeMissing("未检测到 Docker CLI，无法执行镜像清理".into()))?;
    let exec_env = project_process_env(&scoped);
    verify_local_docker_endpoint(&bin, &exec_env).await?;

    let mut referenced: BTreeSet<String> = protected_image_refs
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();

    if let Ok(ps_lines) = run_engine_lines(
        "docker",
        &bin,
        &exec_env,
        &["ps", "-a", "--format", "{{.Image}}"],
        10,
    )
    .await
    {
        for line in ps_lines {
            let trimmed = line.trim();
            if !trimmed.is_empty() {
                referenced.insert(trimmed.to_string());
            }
        }
    }

    let listed = list_docker_images_with_env(extra_bin_dirs, base_env).await;
    if !listed.engine_reachable {
        return Err(EnvError::Unavailable(listed.summary));
    }

    let mut reclaimable_dangling = Vec::new();
    let mut reclaimable_bytes = 0u64;
    let mut referenced_preserved_count = 0u32;
    for img in &listed.images {
        let full_ref = format!("{}:{}", img.repository, img.tag);
        let is_ref = referenced.contains(&full_ref)
            || referenced.contains(&img.image_id)
            || referenced.contains(&img.repository);
        if is_ref || !img.dangling {
            if is_ref {
                referenced_preserved_count = referenced_preserved_count.saturating_add(1);
            }
            continue;
        }
        reclaimable_bytes = reclaimable_bytes.saturating_add(img.size_bytes);
        reclaimable_dangling.push(img.clone());
    }

    if !execute {
        return Ok(ReferencedImagePruneReport {
            executed: false,
            ok: true,
            reclaimed_bytes: reclaimable_bytes,
            deleted_count: reclaimable_dangling.len() as u32,
            referenced_images: referenced.into_iter().collect(),
            referenced_preserved_count,
            reclaimable_dangling: reclaimable_dangling.clone(),
            summary: format!(
                "演练预览：将仅清理 {} 个未被引用的悬空 (<none>) 镜像层（预计释放 {}），默认保留 {} 个被项目/容器引用的受保护镜像及全部数据卷。",
                reclaimable_dangling.len(),
                format_bytes_human(reclaimable_bytes),
                referenced_preserved_count
            ),
        });
    }

    let lines = run_engine_lines("docker", &bin, &exec_env, &["image", "prune", "-f"], 30).await?;
    let mut deleted_count = 0u32;
    let mut reclaimed_bytes = 0u64;
    for line in &lines {
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("deleted:") {
            deleted_count = deleted_count.saturating_add(1);
        } else if let Some(rest) = lower.strip_prefix("total reclaimed space:") {
            reclaimed_bytes = parse_docker_human_size_bytes(rest);
        }
    }

    Ok(ReferencedImagePruneReport {
        executed: true,
        ok: true,
        reclaimed_bytes,
        deleted_count,
        referenced_images: referenced.into_iter().collect(),
        referenced_preserved_count,
        reclaimable_dangling,
        summary: format!(
            "已清理 {} 个悬空镜像层（释放 {}），已保留 {} 个被项目/容器引用的受保护镜像。",
            deleted_count,
            format_bytes_human(reclaimed_bytes),
            referenced_preserved_count
        ),
    })
}

/// Minimal dependency-free standard Base64 encoder for ephemeral `DOCKER_CONFIG` auth entries.
fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        Router,
        extract::State,
        http::{HeaderMap, StatusCode},
        response::IntoResponse,
        routing::get,
    };
    use std::sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    };

    #[derive(Clone)]
    struct MockRegistryState {
        require_auth_b64: Option<String>,
        fail_429_count: Arc<AtomicU32>,
        manifest_body: String,
        manifest_digest: String,
    }

    async fn mock_v2(State(st): State<MockRegistryState>, headers: HeaderMap) -> impl IntoResponse {
        if let Some(ref expected) = st.require_auth_b64 {
            let auth = headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if auth != format!("Basic {expected}") {
                return (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
            }
        }
        (StatusCode::OK, "{}").into_response()
    }

    async fn mock_manifest(
        State(st): State<MockRegistryState>,
        headers: HeaderMap,
    ) -> impl IntoResponse {
        if let Some(ref expected) = st.require_auth_b64 {
            let auth = headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if auth != format!("Basic {expected}") {
                return (StatusCode::FORBIDDEN, "forbidden").into_response();
            }
        }
        let rem = st.fail_429_count.load(Ordering::SeqCst);
        if rem > 0 {
            st.fail_429_count.fetch_sub(1, Ordering::SeqCst);
            return (
                StatusCode::TOO_MANY_REQUESTS,
                [("retry-after", "0")],
                "rate limit exceeded",
            )
                .into_response();
        }
        (
            StatusCode::OK,
            [
                ("content-type", "application/vnd.oci.image.index.v1+json"),
                ("docker-content-digest", st.manifest_digest.as_str()),
            ],
            st.manifest_body.clone(),
        )
            .into_response()
    }

    async fn spawn_mock_registry(st: MockRegistryState) -> String {
        let app = Router::new()
            .route("/v2/", get(mock_v2))
            .route("/v2/{*rest}", get(mock_manifest))
            .with_state(st);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn t6_1_preflight_checks_auth_429_backoff_platform_digest_disk_and_redacts_secrets() {
        let secret_pass = "reg_secret_token_super_999111";
        let expected_b64 = encode_base64(format!("ci-user:{secret_pass}").as_bytes());
        let good_digest = format!("sha256:{}", "a".repeat(64));
        let manifest_body = serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": [
                {
                    "digest": good_digest,
                    "size": 100_000_000u64,
                    "platform": { "os": "linux", "architecture": "amd64" }
                }
            ]
        })
        .to_string();

        let fail_counter = Arc::new(AtomicU32::new(0));
        let base_url = spawn_mock_registry(MockRegistryState {
            require_auth_b64: Some(expected_b64),
            fail_429_count: fail_counter.clone(),
            manifest_body,
            manifest_digest: good_digest.clone(),
        })
        .await;

        // 1. Missing private registry creds -> 401 unauthorized, zero secret leak
        let r_unauth = preflight_image_pull(&ImagePreflightRequest {
            image_ref: "registry.internal.local/team/app:1.0".into(),
            target_platform: Some("linux/amd64".into()),
            registry_base_url_override: Some(base_url.clone()),
            ..Default::default()
        })
        .await
        .unwrap();
        assert!(!r_unauth.ok);
        assert_eq!(r_unauth.failure_code.as_deref(), Some("registry_unauthorized"));

        // 2. Wrong creds -> 401 unauthorized, and secret_pass MUST NOT appear in report JSON
        let bad_cred = PrivateRegistryCredential {
            username: "ci-user".into(),
            password_or_token: "wrong_pass_must_not_leak_777".into(),
        };
        let r_bad_cred = preflight_image_pull(&ImagePreflightRequest {
            image_ref: "registry.internal.local/team/app:1.0".into(),
            target_platform: Some("linux/amd64".into()),
            registry_base_url_override: Some(base_url.clone()),
            credential: Some(bad_cred),
            ..Default::default()
        })
        .await
        .unwrap();
        assert!(!r_bad_cred.ok);
        assert!(!serde_json::to_string(&r_bad_cred)
            .unwrap()
            .contains("wrong_pass_must_not_leak_777"));

        let good_cred = PrivateRegistryCredential {
            username: "ci-user".into(),
            password_or_token: secret_pass.into(),
        };

        // 3. Transient HTTP 429 (2 times) -> bounded retry succeeds!
        fail_counter.store(2, Ordering::SeqCst);
        let r_ok_after_429 = preflight_image_pull(&ImagePreflightRequest {
            image_ref: "registry.internal.local/team/app:1.0".into(),
            target_platform: Some("linux/amd64".into()),
            expected_digest: Some(good_digest.clone()),
            registry_base_url_override: Some(base_url.clone()),
            credential: Some(good_cred.clone()),
            disk_available_override_bytes: Some(2 * 1024 * 1024 * 1024),
            max_429_retries: 3,
            max_backoff_ms: 50,
            ..Default::default()
        })
        .await
        .unwrap();
        assert!(r_ok_after_429.ok, "unexpected failure: {:?}", r_ok_after_429);
        assert!(r_ok_after_429.rate_limited);
        assert_eq!(r_ok_after_429.rate_limit_attempts, 2);
        assert!(r_ok_after_429.digest_matches);
        assert!(!serde_json::to_string(&r_ok_after_429)
            .unwrap()
            .contains(secret_pass));

        // 4. Persistent HTTP 429 exceeding max_429_retries -> fails closed (never infinite!)
        fail_counter.store(99, Ordering::SeqCst);
        let r_429_exhaust = preflight_image_pull(&ImagePreflightRequest {
            image_ref: "registry.internal.local/team/app:1.0".into(),
            target_platform: Some("linux/amd64".into()),
            registry_base_url_override: Some(base_url.clone()),
            credential: Some(good_cred.clone()),
            max_429_retries: 2,
            max_backoff_ms: 20,
            ..Default::default()
        })
        .await
        .unwrap();
        assert!(!r_429_exhaust.ok);
        assert_eq!(
            r_429_exhaust.failure_code.as_deref(),
            Some("rate_limited_exhausted")
        );
        assert_eq!(r_429_exhaust.rate_limit_attempts, 2);

        // 5. Platform mismatch (requesting linux/arm64 when only linux/amd64 exists) -> rejected!
        fail_counter.store(0, Ordering::SeqCst);
        let r_plat = preflight_image_pull(&ImagePreflightRequest {
            image_ref: "registry.internal.local/team/app:1.0".into(),
            target_platform: Some("linux/arm64".into()),
            registry_base_url_override: Some(base_url.clone()),
            credential: Some(good_cred.clone()),
            disk_available_override_bytes: Some(2 * 1024 * 1024 * 1024),
            ..Default::default()
        })
        .await
        .unwrap();
        assert!(!r_plat.ok);
        assert_eq!(r_plat.failure_code.as_deref(), Some("platform_mismatch"));

        // 6. Digest mismatch -> rejected!
        let wrong_digest = format!("sha256:{}", "b".repeat(64));
        let r_dig = preflight_image_pull(&ImagePreflightRequest {
            image_ref: "registry.internal.local/team/app:1.0".into(),
            target_platform: Some("linux/amd64".into()),
            expected_digest: Some(wrong_digest),
            registry_base_url_override: Some(base_url.clone()),
            credential: Some(good_cred.clone()),
            disk_available_override_bytes: Some(2 * 1024 * 1024 * 1024),
            ..Default::default()
        })
        .await
        .unwrap();
        assert!(!r_dig.ok);
        assert_eq!(r_dig.failure_code.as_deref(), Some("digest_mismatch"));

        // 7. Insufficient disk space -> rejected BEFORE pulling!
        let r_disk = preflight_image_pull(&ImagePreflightRequest {
            image_ref: "registry.internal.local/team/app:1.0".into(),
            target_platform: Some("linux/amd64".into()),
            registry_base_url_override: Some(base_url),
            credential: Some(good_cred),
            disk_available_override_bytes: Some(10 * 1024 * 1024),
            ..Default::default()
        })
        .await
        .unwrap();
        assert!(!r_disk.ok);
        assert_eq!(r_disk.failure_code.as_deref(), Some("disk_insufficient"));
        assert!(!r_disk.disk_ok);
    }

    #[cfg(not(target_os = "windows"))]
    #[tokio::test]
    async fn t6_1_cancellable_pull_digest_verify_temp_auth_cleanup_and_ref_prune_preview() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!(
            "wpmmcc-t6-1-pull-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let bin = dir.join("bin");
        fs::create_dir_all(&bin).unwrap();
        let auth_dir_log = dir.join("auth-dir.txt");
        let expected_digest = format!("sha256:{}", "c".repeat(64));

        let fake_docker = bin.join("docker");
        fs::write(
            &fake_docker,
            format!(
                r#"#!/bin/sh
if [ "$1" = "context" ]; then
  echo "unix:///var/run/docker.sock"
  exit 0
fi
if [ "$1" = "pull" ]; then
  if [ -n "$DOCKER_CONFIG" ]; then
    echo "$DOCKER_CONFIG" > "{auth_log}"
  fi
  echo "a1b2c3d4e5f6: Downloading 10MB/50MB"
  if echo "$*" | grep -q "slow-cancel"; then
    sleep 15
  fi
  echo "a1b2c3d4e5f6: Pull complete"
  exit 0
fi
if [ "$1" = "image" ] && [ "$2" = "inspect" ]; then
  if echo "$*" | grep -q "bad-digest"; then
    echo "linux/amd64|example.local/app@sha256:{bad_d},"
  else
    echo "linux/amd64|example.local/app@{good_d},"
  fi
  exit 0
fi
if [ "$1" = "ps" ]; then
  echo "nginx:1.27-alpine"
  exit 0
fi
if [ "$1" = "image" ] && [ "$2" = "ls" ]; then
  echo '{{"Repository":"nginx","Tag":"1.27-alpine","ID":"sha256:1111","Size":"42MB","CreatedSince":"2 days ago"}}'
  echo '{{"Repository":"<none>","Tag":"<none>","ID":"sha256:2222","Size":"18MB","CreatedSince":"5 days ago"}}'
  exit 0
fi
exit 0
"#,
                auth_log = auth_dir_log.display(),
                good_d = expected_digest,
                bad_d = "d".repeat(64)
            ),
        )
        .unwrap();
        fs::set_permissions(&fake_docker, fs::Permissions::from_mode(0o755)).unwrap();

        let ctx = EnvContext {
            project_id: "p-t6-1".into(),
            project_root: dir.clone(),
            scoped_env: BTreeMap::new(),
            allocated_ports: BTreeMap::new(),
            explicit_env_keys: BTreeSet::new(),
        };
        let cred = PrivateRegistryCredential {
            username: "bot".into(),
            password_or_token: "super_secret_pull_cred_888".into(),
        };

        // 1. Successful pull with progress events, digest verified, and ephemeral DOCKER_CONFIG cleaned!
        let mut seen_events = Vec::new();
        let res = pull_image_with_progress_and_cancel(
            &fake_docker,
            &ctx,
            "example.local/app:1.0",
            Some("linux/amd64"),
            Some(&expected_digest),
            Some(&cred),
            None,
            |ev| seen_events.push(ev.clone()),
        )
        .await
        .unwrap();
        assert!(res.ok);
        assert_eq!(res.verified_digest.as_deref(), Some(expected_digest.as_str()));
        assert!(seen_events.iter().any(|e| e.downloaded_bytes == Some(10_000_000)));
        let captured_auth_dir = fs::read_to_string(&auth_dir_log).unwrap();
        assert!(
            !Path::new(captured_auth_dir.trim()).exists(),
            "ephemeral DOCKER_CONFIG dir MUST be cleaned after pull"
        );

        // 2. Post-pull digest mismatch -> fails closed!
        let bad = pull_image_with_progress_and_cancel(
            &fake_docker,
            &ctx,
            "example.local/bad-digest:1.0",
            Some("linux/amd64"),
            Some(&expected_digest),
            None,
            None,
            |_| {},
        )
        .await;
        assert!(bad.is_err());
        assert!(bad.unwrap_err().to_string().contains("digest"));

        // 3. Cancellation terminates in-flight pull and deletes ephemeral DOCKER_CONFIG!
        let (tx, rx) = watch::channel(false);
        let cancel_handle = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(120)).await;
            let _ = tx.send(true);
        });
        let cancelled = pull_image_with_progress_and_cancel(
            &fake_docker,
            &ctx,
            "example.local/slow-cancel:1.0",
            Some("linux/amd64"),
            None,
            Some(&cred),
            Some(rx),
            |_| {},
        )
        .await;
        let _ = cancel_handle.await;
        assert!(matches!(cancelled, Err(EnvError::Cancelled(_))));
        let cancelled_auth_dir = fs::read_to_string(&auth_dir_log).unwrap();
        assert!(
            !Path::new(cancelled_auth_dir.trim()).exists(),
            "ephemeral DOCKER_CONFIG dir MUST be cleaned on cancel"
        );

        // 4. Reference-aware prune preview preserves referenced `nginx:1.27-alpine` and lists only dangling!
        let mut base_env = BTreeMap::new();
        base_env.insert("PATH".into(), bin.to_string_lossy().to_string());
        let prune_preview = preview_and_prune_images_with_refs(
            std::slice::from_ref(&bin),
            &base_env,
            &["project-custom:2.0".into()],
            false,
        )
        .await
        .unwrap();
        assert!(!prune_preview.executed);
        assert_eq!(prune_preview.deleted_count, 1);
        assert_eq!(prune_preview.referenced_preserved_count, 1);
        assert!(prune_preview
            .referenced_images
            .contains(&"nginx:1.27-alpine".to_string()));
        assert!(prune_preview
            .referenced_images
            .contains(&"project-custom:2.0".to_string()));

        let _ = fs::remove_dir_all(&dir);
    }
}
