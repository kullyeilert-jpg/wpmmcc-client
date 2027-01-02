//! Agentless Direct SSH Docker Compose deployment driver (`ARCH-18` · W11-03).

use std::fs;
use std::path::Path;

use async_trait::async_trait;
use wpmmcc_protocol::RemoteNodeProbeDto;
use wpmmcc_runtime_mgr::build_scoped_env_with_override;

use crate::drivers::{
    DeployApplyResult, DriverContext, HealthVerification, NodeDeploySlice, RemoteTargetDriver,
};
use crate::error::RemoteDeployError;
use crate::image_pull::ensure_remote_images_smart;
use crate::ssh::{SshClientSession, probe_node_via_ssh, shell_single_quote};

pub struct DirectSshContainerDriver;

fn extract_dockerfile_from_images(bundle_dir: &Path) -> Vec<String> {
    let mut images = Vec::new();
    let mut stages = std::collections::BTreeSet::new();
    for rel in ["Dockerfile", "deploy/Dockerfile"] {
        let p = bundle_dir.join(rel);
        let Ok(raw) = fs::read_to_string(&p) else {
            continue;
        };
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let mut parts = trimmed.split_whitespace();
            let Some(kw) = parts.next() else {
                continue;
            };
            if !kw.eq_ignore_ascii_case("FROM") {
                continue;
            }
            let mut tokens: Vec<&str> = parts.collect();
            while let Some(first) = tokens.first() {
                if first.starts_with("--") {
                    tokens.remove(0);
                } else {
                    break;
                }
            }
            let Some(img) = tokens.first().copied() else {
                continue;
            };
            if tokens.len() >= 3 && tokens[1].eq_ignore_ascii_case("AS") {
                stages.insert(tokens[2].to_ascii_lowercase());
            }
            if !img.eq_ignore_ascii_case("scratch")
                && !img.contains('$')
                && !stages.contains(&img.to_ascii_lowercase())
                && !images.iter().any(|x| x == img)
            {
                images.push(img.to_string());
            }
        }
    }
    images
}

fn remote_stack_root(slug: &str) -> String {
    format!("/opt/wpmmcc/stacks/{slug}")
}

/// Max single deliverable file streamed over SFTP (`T2-10` / REQ-32: 2 GiB streaming ceiling,
/// NEVER silently skips files > 32 MiB).
const MAX_DEPLOY_BUNDLE_FILE_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// Collected deliverable file entry inside `bundle_dir` (path only, streamed on upload without RAM buffering).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleUploadEntry {
    pub rel_path: String,
    pub local_path: std::path::PathBuf,
    pub size_bytes: u64,
}

/// Collect ALL regular deliverable files inside `bundle_dir` (`deploy/`, `app/`, `release-manifest.json`, etc.).
/// Never silently drops large files (> 32 MiB); explicitly fails if any file exceeds `MAX_DEPLOY_BUNDLE_FILE_BYTES`.
pub fn collect_bundle_entries(
    root: &Path,
    sub: &str,
    out: &mut Vec<BundleUploadEntry>,
) -> Result<(), RemoteDeployError> {
    let dir = if sub.is_empty() {
        root.to_path_buf()
    } else {
        root.join(sub)
    };
    if !dir.is_dir() {
        return Ok(());
    }
    let mut entries: Vec<_> = fs::read_dir(&dir)?.collect::<Result<Vec<_>, _>>()?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == ".env" || name == ".DS_Store" || name == "secrets" {
            continue;
        }
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            continue;
        }
        let rel = if sub.is_empty() {
            name.clone()
        } else {
            format!("{sub}/{name}")
        };
        if meta.is_dir() {
            collect_bundle_entries(root, &rel, out)?;
        } else if meta.is_file() {
            if meta.len() > MAX_DEPLOY_BUNDLE_FILE_BYTES {
                return Err(RemoteDeployError::InvalidParam(format!(
                    "发布产物文件 `{rel}` 大小 ({} bytes) 超过流式上传上限 ({MAX_DEPLOY_BUNDLE_FILE_BYTES} bytes)，拒绝静默跳过",
                    meta.len()
                )));
            }
            out.push(BundleUploadEntry {
                rel_path: rel,
                local_path: path,
                size_bytes: meta.len(),
            });
        }
    }
    Ok(())
}

/// Parse `docker compose ps --format json` output (both NDJSON lines and JSON array) and require:
/// - At least 1 container reported (empty output is UNHEALTHY!)
/// - Every container has `State == "running"`
/// - No container has `Health == "unhealthy"` or `"starting"`
pub fn evaluate_compose_ps_json_health(stdout: &str) -> Result<usize, String> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Err("docker compose ps 返回空列表，未发现任何运行中服务".to_string());
    }
    let mut items: Vec<serde_json::Value> = Vec::new();
    if trimmed.starts_with('[') {
        let parsed: serde_json::Value = serde_json::from_str(trimmed)
            .map_err(|e| format!("解析 docker compose ps JSON 数组失败: {e}"))?;
        let Some(arr) = parsed.as_array() else {
            return Err("docker compose ps 输出格式无效".to_string());
        };
        items.extend(arr.iter().cloned());
    } else {
        for line in trimmed.lines() {
            let l = line.trim();
            if l.is_empty() {
                continue;
            }
            let obj: serde_json::Value = serde_json::from_str(l)
                .map_err(|e| format!("解析 docker compose ps NDJSON 行失败: {e}"))?;
            items.push(obj);
        }
    }
    if items.is_empty() {
        return Err("docker compose ps 未包含任何容器实例".to_string());
    }
    for (idx, item) in items.iter().enumerate() {
        let name = item
            .get("Service")
            .or_else(|| item.get("Name"))
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");
        let state = item
            .get("State")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let health = item
            .get("Health")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if state != "running" {
            return Err(format!(
                "服务 #{idx} `{name}` 当前状态为 `{state}`（要求 `running`）"
            ));
        }
        if !health.is_empty() && health != "healthy" {
            return Err(format!(
                "服务 #{idx} `{name}` 健康检查尚未通过（Health=`{health}`）"
            ));
        }
    }
    Ok(items.len())
}

/// Only report `public_urls` when a real reverse-proxy / TLS ingress configuration is present in the bundle
/// (`T2-10` / REQ-32: NEVER fabricate `https://<domain>` when direct SSH only started raw containers).
pub fn honest_direct_ssh_public_urls(slice: &NodeDeploySlice) -> Vec<String> {
    let Some(domain) = slice
        .binding
        .domain
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Vec::new();
    };
    let has_proxy_config = slice.bundle_dir.join("deploy/Caddyfile").is_file()
        || slice.bundle_dir.join("deploy/nginx.conf").is_file()
        || slice.bundle_dir.join("Caddyfile").is_file()
        || slice.compose_yaml.as_deref().is_some_and(|y| {
            let lower = y.to_ascii_lowercase();
            lower.contains("caddy") || lower.contains("traefik") || lower.contains("nginx")
        });
    if !has_proxy_config {
        return Vec::new();
    }
    let scheme = if slice.tls_mode == "none" {
        "http"
    } else {
        "https"
    };
    vec![format!("{scheme}://{domain}")]
}

/// Return `true` iff `key` is a valid POSIX / Docker Compose `.env` identifier (`^[A-Za-z_][A-Za-z0-9_]*$`).
pub fn is_valid_env_var_key(key: &str) -> bool {
    let mut chars = key.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Safely format a single `.env` value using double-quoted `compose-go/dotenv` literals (`"..."`)
/// escaping `\ -> \\`, `" -> \"`, and `$ -> \$` so Compose and dotenv parsers treat `$`, `#`, quotes,
/// backslashes, and whitespace literally without `${HOST_VAR}` interpolation or comment truncation.
pub fn quote_dotenv_value(raw: &str) -> String {
    let clean: String = raw
        .chars()
        .filter(|c| !matches!(*c, '\r' | '\n' | '\0'))
        .collect();
    let needs_quotes = clean.chars().any(|c| {
        matches!(c, '$' | '"' | '\'' | '#' | '\\' | ';' | '`') || c.is_whitespace()
    });
    if !needs_quotes {
        return clean;
    }
    let escaped = clean
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('$', "\\$");
    format!("\"{escaped}\"")
}

/// Build the remote shell command that snapshots `path` to `path.prev` with `0600` permissions
/// before any `.env` overwrite (or records `path.prev.absent` and removes any stale `.prev` when
/// `path` does not yet exist so rollback cleanly removes newly created override files).
fn build_env_snapshot_command(env_path: &str) -> String {
    let prev_path = format!("{env_path}.prev");
    let absent_path = format!("{prev_path}.absent");
    format!(
        "if [ -f {0} ]; then rm -f {2} && cp -f {0} {1} && chmod 600 {1}; else rm -f {1} && : > {2}; fi",
        shell_single_quote(env_path),
        shell_single_quote(&prev_path),
        shell_single_quote(&absent_path),
    )
}

/// Build the rollback `docker compose ... up -d` command, restoring `shared/.env.prev` -> `shared/.env`
/// and `shared/.wpmmcc.override.env.prev` -> `shared/.wpmmcc.override.env` whenever `.prev` exists
/// (or removing files marked `.prev.absent`), and including `shared/.wpmmcc.override.env` whenever
/// the override file exists on the remote host.
fn build_rollback_compose_command(
    target_rel_dir: &str,
    proj_ns: &str,
    compose_rel: &str,
    active_env_path: &str,
    override_env_path: &str,
    symlink_target: Option<&str>,
) -> String {
    let link_prefix = match symlink_target {
        Some(cur_link) => format!(
            "ln -sfn {} {} && ",
            shell_single_quote(target_rel_dir),
            shell_single_quote(cur_link)
        ),
        None => String::new(),
    };
    let active_prev = format!("{active_env_path}.prev");
    let override_prev = format!("{override_env_path}.prev");
    let active_absent = format!("{active_prev}.absent");
    let override_absent = format!("{override_prev}.absent");
    let restore_env = format!(
        "if [ -f {0} ]; then cp -f {0} {1} && chmod 600 {1}; elif [ -f {4} ]; then rm -f {1} {4}; fi && if [ -f {2} ]; then cp -f {2} {3} && chmod 600 {3}; elif [ -f {5} ]; then rm -f {3} {5}; fi",
        shell_single_quote(&active_prev),
        shell_single_quote(active_env_path),
        shell_single_quote(&override_prev),
        shell_single_quote(override_env_path),
        shell_single_quote(&active_absent),
        shell_single_quote(&override_absent),
    );
    format!(
        "if [ -d {0} ]; then {link_prefix}{restore_env} && cd {0} && OV_FLAG=''; if [ -f {4} ]; then OV_FLAG=\"--env-file {5}\"; fi && docker compose -p {1} -f {2} --env-file {3} $OV_FLAG up -d; fi",
        shell_single_quote(target_rel_dir),
        shell_single_quote(proj_ns),
        shell_single_quote(compose_rel),
        shell_single_quote(active_env_path),
        shell_single_quote(override_env_path),
        override_env_path.replace('\\', "\\\\").replace('"', "\\\""),
    )
}

/// Format sorted `KEY=VALUE` lines with strict key validation (`^[A-Za-z_][A-Za-z0-9_]*$`) and
/// single-quoted literal escaping for values containing `$`, `#`, quotes, or whitespace.
pub fn format_env_lines(vars: &std::collections::BTreeMap<String, String>) -> String {
    let mut s = String::new();
    for (k, v) in vars {
        let ck = k.trim();
        if !is_valid_env_var_key(ck) {
            continue;
        }
        let quoted = quote_dotenv_value(v);
        s.push_str(&format!("{ck}={quoted}\n"));
    }
    s
}

#[async_trait]
impl RemoteTargetDriver for DirectSshContainerDriver {
    fn driver_id(&self) -> &'static str {
        "direct_ssh_container"
    }

    async fn probe_readonly(
        &self,
        ctx: &DriverContext<'_>,
    ) -> Result<RemoteNodeProbeDto, RemoteDeployError> {
        probe_node_via_ssh(ctx.target, ctx.auth).await
    }

    async fn apply_deploy(
        &self,
        ctx: &DriverContext<'_>,
        slice: &NodeDeploySlice,
    ) -> Result<DeployApplyResult, RemoteDeployError> {
        let mut sess = SshClientSession::connect(ctx.target, ctx.auth).await?;
        let base_dir = remote_stack_root(&slice.deploy_slug);
        let release_dir = format!("{base_dir}/releases/{}", slice.release_id);
        let active_env_path = format!("{base_dir}/shared/.env");
        let override_env_path = format!("{base_dir}/shared/.wpmmcc.override.env");

        sess.ensure_remote_dir(&release_dir, Some(ctx.auth)).await?;
        sess.ensure_remote_dir(&format!("{base_dir}/shared"), Some(ctx.auth))
            .await?;

        // Check Docker presence cleanly before transferring large artifacts
        let chk = sess
            .exec_redacted("command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1", Some(ctx.auth))
            .await?;
        if chk.exit_code != 0 {
            sess.close().await;
            return Err(RemoteDeployError::DockerMissing(format!(
                "目标节点 `{}` 未就绪 Docker Engine / Compose v2",
                ctx.target.target_id
            )));
        }

        // Record currently active image digests for rollback pointer before updating
        let prev_release_file = format!("{base_dir}/.current_release");
        if let Ok(cur_bytes) = sess.sftp_read_limited(&prev_release_file, 128).await {
            let cur = String::from_utf8_lossy(&cur_bytes).trim().to_string();
            if !cur.is_empty() && cur != slice.release_id {
                let _ = sess
                    .sftp_write_file(&format!("{base_dir}/.previous_release"), cur.as_bytes())
                    .await;
            }
        }

        // Stream ALL clean release bundle files with per-file SHA-256 verification (no silent >32 MiB drop!)
        let mut entries = Vec::new();
        collect_bundle_entries(&slice.bundle_dir, "", &mut entries)?;
        let mut manifest_lines = Vec::with_capacity(entries.len());
        for entry in &entries {
            if let Some((parent_rel, _)) = entry.rel_path.rsplit_once('/') {
                sess.ensure_remote_dir(&format!("{release_dir}/{parent_rel}"), Some(ctx.auth))
                    .await?;
            }
            let remote_path = format!("{release_dir}/{}", entry.rel_path);
            let (_bytes, sha256) = sess
                .sftp_upload_file(&entry.local_path, &remote_path, MAX_DEPLOY_BUNDLE_FILE_BYTES)
                .await?;
            manifest_lines.push(format!("{sha256}  {}", entry.rel_path));
        }
        let manifest_body = format!("{}\n", manifest_lines.join("\n"));
        sess.sftp_write_file(
            &format!("{release_dir}/release-upload-manifest.sha256"),
            manifest_body.as_bytes(),
        )
        .await?;

        // T2-10 (REQ-32): chmod +x deploy/*.sh BEFORE testing/executing deploy/init-env.sh,
        // fail-fast on non-zero exit, enforce 0600 on shared/.env, and symlink <release>/.env -> shared/.env!
        let chmod_cmd = format!(
            "cd {} && chmod +x deploy/*.sh 2>/dev/null || true",
            shell_single_quote(&release_dir)
        );
        let _ = sess.exec_redacted(&chmod_cmd, Some(ctx.auth)).await?;

        // Preserve existing production .env unless missing or explicitly overwritten;
        // always snapshot `.env.prev` before overwriting `shared/.env`.
        let env_exists = sess.sftp_exists(&active_env_path).await?;
        if !env_exists || !slice.preserve_remote_env {
            let snap_cmd = build_env_snapshot_command(&active_env_path);
            let _ = sess.exec_redacted(&snap_cmd, Some(ctx.auth)).await?;
            let init_cmd = format!(
                "cd {} && if [ -f deploy/init-env.sh ]; then chmod +x deploy/init-env.sh && sh deploy/init-env.sh && mv -f .env {}; elif [ -f .env.prod.example ]; then cp .env.prod.example {}; fi && if [ -f {} ]; then chmod 600 {}; fi",
                shell_single_quote(&release_dir),
                shell_single_quote(&active_env_path),
                shell_single_quote(&active_env_path),
                shell_single_quote(&active_env_path),
                shell_single_quote(&active_env_path)
            );
            let init_res = sess.exec_redacted(&init_cmd, Some(ctx.auth)).await?;
            if init_res.exit_code != 0 {
                sess.close().await;
                return Err(RemoteDeployError::ExecutionFailed(format!(
                    "远端环境初始化脚本 deploy/init-env.sh 执行失败 (exit={}): {}",
                    init_res.exit_code,
                    init_res.stderr.trim()
                )));
            }
        }
        // Keep `<release>/.env` symlinked to `<base>/shared/.env` (0600) so `env_file: ../.env`
        // inside `deploy/docker-compose.prod.yml` and `--env-file shared/.env` always resolve identically!
        let env_link_cmd = format!(
            "if [ -f {0} ]; then chmod 600 {0} && ln -sfn {0} {1}; fi",
            shell_single_quote(&active_env_path),
            shell_single_quote(&format!("{release_dir}/.env"))
        );
        let _ = sess.exec_redacted(&env_link_cmd, Some(ctx.auth)).await?;

        // Inject least-privilege sharded cross-node env overrides alongside shared .env
        if !slice.sharded_env.is_empty() {
            let ov_snap_cmd = build_env_snapshot_command(&override_env_path);
            let _ = sess.exec_redacted(&ov_snap_cmd, Some(ctx.auth)).await?;
            let ov_content = format_env_lines(&slice.sharded_env);
            sess.sftp_write_file(&override_env_path, ov_content.as_bytes())
                .await?;
        }

        // Derive mirror build args matching the target mirror preset (global vs CN mirrors)
        let scoped = build_scoped_env_with_override(
            ctx.project_root.join(".wpmmcc-dev/tmp-rt").as_path(),
            ctx.project_root.join(".wpmmcc-dev/tmp-bin").as_path(),
            ctx.mirror_preset,
            ctx.mirrors_override_path,
        );
        let mut build_args = String::new();
        for key in [
            "APT_MIRROR",
            "ALPINE_MIRROR",
            "NPM_CONFIG_REGISTRY",
            "PIP_INDEX_URL",
            "GOPROXY",
            "TORCH_CUDA_INDEX_URL",
        ] {
            if let Some(v) = scoped.get(key) {
                build_args.push_str(&format!(" --build-arg {}={}", key, shell_single_quote(v)));
            }
        }

        let compose_rel = "deploy/docker-compose.prod.yml";
        let compose_raw = slice.compose_yaml.clone().or_else(|| {
            fs::read_to_string(slice.bundle_dir.join(compose_rel)).ok()
        });
        let mut required_images = compose_raw
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(wpmmcc_env_providers::extract_compose_images_from_yaml)
            .unwrap_or_default();
        for base_img in extract_dockerfile_from_images(&slice.bundle_dir) {
            if !required_images.contains(&base_img) {
                required_images.push(base_img);
            }
        }
        if !required_images.is_empty()
            && let Err(err) = ensure_remote_images_smart(
                &mut sess,
                ctx.target,
                ctx.auth,
                &required_images,
                ctx.mirror_preset,
                ctx.mirrors_override_path,
                None,
                true,
            )
            .await
        {
            sess.close().await;
            return Err(err);
        }

        let proj_ns = format!("wpmmcc-{}", slice.deploy_slug);
        let ov_env_flag = if !slice.sharded_env.is_empty() {
            format!(" --env-file {}", shell_single_quote(&override_env_path))
        } else {
            String::new()
        };
        let up_cmd = format!(
            "cd {} && chmod +x deploy/*.sh 2>/dev/null || true; \
             docker compose -p {} -f {} --env-file {}{} build{} && \
             docker compose -p {} -f {} --env-file {}{} up -d --remove-orphans",
            shell_single_quote(&release_dir),
            shell_single_quote(&proj_ns),
            shell_single_quote(compose_rel),
            shell_single_quote(&active_env_path),
            ov_env_flag,
            build_args,
            shell_single_quote(&proj_ns),
            shell_single_quote(compose_rel),
            shell_single_quote(&active_env_path),
            ov_env_flag,
        );

        let res = sess.exec_redacted(&up_cmd, Some(ctx.auth)).await?;
        if res.exit_code != 0 {
            let tail_lines: Vec<String> = res
                .stderr
                .lines()
                .rev()
                .take(40)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .map(ToOwned::to_owned)
                .collect();
            sess.close().await;
            return Err(RemoteDeployError::ExecutionFailed(format!(
                "远端 Compose 部署失败 (exit={}): {}",
                res.exit_code,
                tail_lines.join("\n")
            )));
        }

        // T2-10 (REQ-32): Verify EVERY service is running & healthy BEFORE flipping `current` symlink!
        let ps_cmd = format!(
            "cd {} && docker compose -p {} -f {} ps --format json",
            shell_single_quote(&release_dir),
            shell_single_quote(&proj_ns),
            shell_single_quote(compose_rel)
        );
        let mut health_ok = Err("尚未执行健康检查".to_string());
        for attempt in 0..6 {
            let ps_out = sess.exec_redacted(&ps_cmd, Some(ctx.auth)).await?;
            if ps_out.exit_code == 0 {
                match evaluate_compose_ps_json_health(&ps_out.stdout) {
                    Ok(cnt) => {
                        health_ok = Ok(cnt);
                        break;
                    }
                    Err(msg) => {
                        let waiting_start = msg.contains("starting");
                        health_ok = Err(msg);
                        if waiting_start && attempt < 5 {
                            tokio::time::sleep(std::time::Duration::from_secs(3)).await;
                            continue;
                        }
                        break;
                    }
                }
            } else {
                health_ok = Err(format!(
                    "docker compose ps 执行失败 (exit={}): {}",
                    ps_out.exit_code,
                    ps_out.stderr.trim()
                ));
                break;
            }
        }
        if let Err(reason) = health_ok {
            // Auto-rollback to `.previous_release` if present so `current` never points to a broken release!
            let mut rollback_note = String::new();
            if let Ok(prev_bytes) = sess
                .sftp_read_limited(&format!("{base_dir}/.previous_release"), 128)
                .await
            {
                let prev_ver = String::from_utf8_lossy(&prev_bytes).trim().to_string();
                if !prev_ver.is_empty() && prev_ver != slice.release_id {
                    let prev_dir = format!("{base_dir}/releases/{prev_ver}");
                    let rb_cmd = build_rollback_compose_command(
                        &prev_dir,
                        &proj_ns,
                        compose_rel,
                        &active_env_path,
                        &override_env_path,
                        None,
                    );
                    let rb_out = sess.exec_redacted(&rb_cmd, Some(ctx.auth)).await;
                    if rb_out.is_ok_and(|o| o.exit_code == 0) {
                        rollback_note = format!("（已自动回滚到上一健康版本 `{prev_ver}`）");
                    }
                }
            }
            sess.close().await;
            return Err(RemoteDeployError::ExecutionFailed(format!(
                "远端服务健康检查未通过，已阻止切换 current 指针：{reason}{rollback_note}"
            )));
        }

        // Only AFTER health passes: atomically update current symlink + release pointer!
        let link_cmd = format!(
            "ln -sfn {} {}",
            shell_single_quote(&release_dir),
            shell_single_quote(&format!("{base_dir}/current"))
        );
        let link_res = sess.exec_redacted(&link_cmd, Some(ctx.auth)).await?;
        if link_res.exit_code != 0 {
            sess.close().await;
            return Err(RemoteDeployError::ExecutionFailed(format!(
                "切换 current 符号链接失败: {}",
                link_res.stderr.trim()
            )));
        }
        sess.sftp_write_file(&prev_release_file, slice.release_id.as_bytes())
            .await?;

        let mut logs = Vec::new();
        for l in res.stdout.lines().take(25) {
            logs.push(l.to_string());
        }
        sess.close().await;

        let resolved_port = slice.service_spec.as_ref().and_then(|s| s.port).unwrap_or(80);
        let urls = honest_direct_ssh_public_urls(slice);

        Ok(DeployApplyResult {
            driver_used: self.driver_id().to_string(),
            release_id: slice.release_id.clone(),
            endpoint_resolved: Some(format!("{}:{resolved_port}", ctx.target.host)),
            public_urls: urls,
            message: format!(
                "已通过 Direct SSH Compose 部署 `{}` 版本 `{}` 至 `{}`",
                slice.deploy_slug, slice.release_id, ctx.target.target_id
            ),
            log_excerpt: logs,
        })
    }

    async fn verify_health(
        &self,
        ctx: &DriverContext<'_>,
        slice: &NodeDeploySlice,
    ) -> Result<HealthVerification, RemoteDeployError> {
        let mut sess = SshClientSession::connect(ctx.target, ctx.auth).await?;
        let base_dir = remote_stack_root(&slice.deploy_slug);
        let release_dir = format!("{base_dir}/releases/{}", slice.release_id);
        let proj_ns = format!("wpmmcc-{}", slice.deploy_slug);
        let cmd = format!(
            "cd {} && docker compose -p {} -f deploy/docker-compose.prod.yml ps --format json",
            shell_single_quote(&release_dir),
            shell_single_quote(&proj_ns)
        );
        let out = sess.exec_redacted(&cmd, Some(ctx.auth)).await?;
        sess.close().await;
        let lines = out.stdout.lines().map(ToOwned::to_owned).take(20).collect();
        if out.exit_code != 0 {
            return Ok(HealthVerification {
                healthy: false,
                message: format!(
                    "docker compose ps 检查失败 (exit={}): {}",
                    out.exit_code,
                    out.stderr.trim()
                ),
                log_excerpt: lines,
            });
        }
        match evaluate_compose_ps_json_health(&out.stdout) {
            Ok(count) => Ok(HealthVerification {
                healthy: true,
                message: format!("容器编排服务健康检查通过（{count} 个服务均为 running/healthy）"),
                log_excerpt: lines,
            }),
            Err(reason) => Ok(HealthVerification {
                healthy: false,
                message: format!("部分容器未进入 running/healthy 状态: {reason}"),
                log_excerpt: lines,
            }),
        }
    }

    async fn fetch_logs_redacted(
        &self,
        ctx: &DriverContext<'_>,
        slice: &NodeDeploySlice,
        tail: u32,
    ) -> Result<Vec<String>, RemoteDeployError> {
        let mut sess = SshClientSession::connect(ctx.target, ctx.auth).await?;
        let base_dir = remote_stack_root(&slice.deploy_slug);
        let proj_ns = format!("wpmmcc-{}", slice.deploy_slug);
        let n = tail.clamp(10, 500);
        let cmd = format!(
            "cd {}/current && docker compose -p {} -f deploy/docker-compose.prod.yml logs --no-color --tail {} {}",
            shell_single_quote(&base_dir),
            shell_single_quote(&proj_ns),
            n,
            shell_single_quote(&slice.binding.service_id)
        );
        let out = sess.exec_redacted(&cmd, Some(ctx.auth)).await?;
        sess.close().await;
        let mut lines: Vec<String> = out.stdout.lines().map(ToOwned::to_owned).collect();
        if lines.is_empty() && !out.stderr.trim().is_empty() {
            lines = out.stderr.lines().map(ToOwned::to_owned).collect();
        }
        Ok(lines)
    }

    async fn rollback(
        &self,
        ctx: &DriverContext<'_>,
        slice: &NodeDeploySlice,
        to_release: Option<&str>,
    ) -> Result<DeployApplyResult, RemoteDeployError> {
        let mut sess = SshClientSession::connect(ctx.target, ctx.auth).await?;
        let base_dir = remote_stack_root(&slice.deploy_slug);
        let target_ver = match to_release.map(str::trim).filter(|s| !s.is_empty()) {
            Some(v) => v.to_string(),
            None => {
                let bytes = sess
                    .sftp_read_limited(&format!("{base_dir}/.previous_release"), 128)
                    .await
                    .map_err(|_| {
                        RemoteDeployError::NotFound("远端无上一版本回滚记录 (`.previous_release`)".into())
                    })?;
                let v = String::from_utf8_lossy(&bytes).trim().to_string();
                if v.is_empty() {
                    return Err(RemoteDeployError::NotFound(
                        "`.previous_release` 为空，无法自动回滚".into(),
                    ));
                }
                v
            }
        };
        let target_rel_dir = format!("{base_dir}/releases/{target_ver}");
        let active_env = format!("{base_dir}/shared/.env");
        let override_env = format!("{base_dir}/shared/.wpmmcc.override.env");
        let current_link = format!("{base_dir}/current");
        let proj_ns = format!("wpmmcc-{}", slice.deploy_slug);
        let cmd = build_rollback_compose_command(
            &target_rel_dir,
            &proj_ns,
            "deploy/docker-compose.prod.yml",
            &active_env,
            &override_env,
            Some(&current_link),
        );
        let out = sess.exec_redacted(&cmd, Some(ctx.auth)).await?;
        if out.exit_code == 0 {
            let _ = sess
                .sftp_write_file(&format!("{base_dir}/.current_release"), target_ver.as_bytes())
                .await;
        }
        sess.close().await;
        if out.exit_code != 0 {
            return Err(RemoteDeployError::ExecutionFailed(format!(
                "回滚至 `{target_ver}` 失败: {}",
                out.stderr
            )));
        }
        Ok(DeployApplyResult {
            driver_used: self.driver_id().to_string(),
            release_id: target_ver.clone(),
            endpoint_resolved: None,
            public_urls: vec![],
            message: format!("已原子回滚容器栈 `{}` 至版本 `{target_ver}`", slice.deploy_slug),
            log_excerpt: out.stdout.lines().map(ToOwned::to_owned).take(20).collect(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{
        build_env_snapshot_command, build_rollback_compose_command, format_env_lines,
        is_valid_env_var_key, quote_dotenv_value,
    };
    use std::collections::BTreeMap;

    #[test]
    fn stage8_format_env_lines_validates_keys_and_prevents_compose_dollar_or_comment_injection() {
        assert!(is_valid_env_var_key("APP_PORT"));
        assert!(is_valid_env_var_key("_INTERNAL_1"));
        assert!(!is_valid_env_var_key(""));
        assert!(!is_valid_env_var_key("9BAD"));
        assert!(!is_valid_env_var_key("BAD-KEY"));
        assert!(!is_valid_env_var_key("BAD=KEY"));
        assert!(!is_valid_env_var_key("BAD\nKEY"));

        let mut vars = BTreeMap::new();
        vars.insert("PUBLIC_URL".into(), "https://app.example.com:8443".into());
        vars.insert("DB_PASS".into(), "p@ss${HOST_SECRET}#not_a_comment".into());
        vars.insert("WITH_QUOTES".into(), "a 'single' and \"double\" val".into());
        vars.insert("WITH_SLASH".into(), "c:\\path\\to\\file".into());
        vars.insert("INJECT=EVIL".into(), "ignored".into());
        vars.insert("9INVALID".into(), "ignored".into());

        let out = format_env_lines(&vars);
        assert!(out.contains("PUBLIC_URL=https://app.example.com:8443\n"), "{out}");
        assert!(
            out.contains("DB_PASS=\"p@ss\\${HOST_SECRET}#not_a_comment\"\n"),
            "must double-quote & escape $ per compose-go/dotenv spec: {out}"
        );
        assert!(
            out.contains("WITH_QUOTES=\"a 'single' and \\\"double\\\" val\"\n"),
            "must escape double quotes inside double-quoted dotenv literal: {out}"
        );
        assert!(
            out.contains("WITH_SLASH=\"c:\\\\path\\\\to\\\\file\"\n"),
            "must escape backslashes inside double-quoted dotenv literal: {out}"
        );
        assert!(!out.contains("INJECT"), "invalid key must be rejected: {out}");
        assert!(!out.contains("9INVALID"), "numeric-leading key must be rejected: {out}");
        assert_eq!(quote_dotenv_value("line1\nEVIL=1\r"), "line1EVIL=1");
    }

    #[test]
    fn cr06_env_snapshot_and_rollback_preserve_override_env_flag() {
        let snap = build_env_snapshot_command("/opt/wpmmcc/demo/shared/.env");
        assert!(snap.contains("shared/.env.prev"), "{snap}");
        assert!(snap.contains("shared/.env.prev.absent"), "{snap}");
        assert!(snap.contains("chmod 600"), "{snap}");
        assert!(snap.contains("rm -f"), "{snap}");
        assert!(snap.contains(": >"), "{snap}");

        let auto_rb = build_rollback_compose_command(
            "/opt/wpmmcc/demo/releases/v1",
            "wpmmcc-demo",
            "deploy/docker-compose.prod.yml",
            "/opt/wpmmcc/demo/shared/.env",
            "/opt/wpmmcc/demo/shared/.wpmmcc.override.env",
            None,
        );
        assert!(auto_rb.contains("--env-file /opt/wpmmcc/demo/shared/.wpmmcc.override.env"), "{auto_rb}");
        assert!(!auto_rb.contains("ln -sfn"), "{auto_rb}");
        assert!(
            auto_rb.contains("cp -f '/opt/wpmmcc/demo/shared/.env.prev' '/opt/wpmmcc/demo/shared/.env'"),
            "auto rollback must restore shared/.env.prev: {auto_rb}"
        );
        assert!(
            auto_rb.contains("cp -f '/opt/wpmmcc/demo/shared/.wpmmcc.override.env.prev' '/opt/wpmmcc/demo/shared/.wpmmcc.override.env'"),
            "auto rollback must restore shared/.wpmmcc.override.env.prev: {auto_rb}"
        );
        assert!(
            auto_rb.contains("elif [ -f '/opt/wpmmcc/demo/shared/.wpmmcc.override.env.prev.absent' ]; then rm -f '/opt/wpmmcc/demo/shared/.wpmmcc.override.env' '/opt/wpmmcc/demo/shared/.wpmmcc.override.env.prev.absent'; fi"),
            "auto rollback must remove newly created override env when marked .prev.absent: {auto_rb}"
        );

        let manual_rb = build_rollback_compose_command(
            "/opt/wpmmcc/demo/releases/v1",
            "wpmmcc-demo",
            "deploy/docker-compose.prod.yml",
            "/opt/wpmmcc/demo/shared/.env",
            "/opt/wpmmcc/demo/shared/.wpmmcc.override.env",
            Some("/opt/wpmmcc/demo/current"),
        );
        assert!(manual_rb.contains("ln -sfn '/opt/wpmmcc/demo/releases/v1' '/opt/wpmmcc/demo/current'"), "{manual_rb}");
        assert!(manual_rb.contains("--env-file /opt/wpmmcc/demo/shared/.wpmmcc.override.env"), "{manual_rb}");
        assert!(
            manual_rb.contains("cp -f '/opt/wpmmcc/demo/shared/.env.prev' '/opt/wpmmcc/demo/shared/.env'"),
            "manual rollback must restore shared/.env.prev: {manual_rb}"
        );
        assert!(
            manual_rb.contains("cp -f '/opt/wpmmcc/demo/shared/.wpmmcc.override.env.prev' '/opt/wpmmcc/demo/shared/.wpmmcc.override.env'"),
            "manual rollback must restore shared/.wpmmcc.override.env.prev: {manual_rb}"
        );
        assert!(
            manual_rb.contains("elif [ -f '/opt/wpmmcc/demo/shared/.wpmmcc.override.env.prev.absent' ]; then rm -f '/opt/wpmmcc/demo/shared/.wpmmcc.override.env' '/opt/wpmmcc/demo/shared/.wpmmcc.override.env.prev.absent'; fi"),
            "manual rollback must remove newly created override env when marked .prev.absent: {manual_rb}"
        );
    }
}
