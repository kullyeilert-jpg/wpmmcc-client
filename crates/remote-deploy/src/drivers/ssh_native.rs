//! Lightweight bare-metal native deployment driver (`ARCH-18` · W11-04/05).
//! Deploys isolated Go/Rust/Node/uv-Python services to `releases/` + `shared/` + atomic `current` symlink,
//! resolves verified runtimes via `runtime_mgr::smart_resolver`, and configures `systemd` / `launchd` / `WinSW` + `Caddy`.

use std::collections::BTreeMap;

use async_trait::async_trait;
use wpmmcc_protocol::RemoteNodeProbeDto;
use wpmmcc_runtime_mgr::smart_resolver::{SmartResolveRequest, smart_resolve_mirror_resource};

use crate::drivers::ssh_container::format_env_lines;
use crate::drivers::{
    DeployApplyResult, DriverContext, HealthVerification, NodeDeploySlice, RemoteTargetDriver,
};
use crate::error::RemoteDeployError;
use crate::ssh::{SshClientSession, probe_node_via_ssh, shell_single_quote};
use crate::supervisors::{
    NativeServiceUnitSpec, render_caddyfile, render_launchd_plist, render_systemd_service,
    render_winsw_xml,
};

/// Max single deliverable file streamed over SFTP (`REQ-32`: 2 GiB streaming ceiling,
/// NEVER silently skips files > 32 MiB).
const MAX_DEPLOY_BUNDLE_FILE_BYTES: u64 = 2 * 1024 * 1024 * 1024;

pub struct DirectSshNativeDriver;

fn native_app_root(slug: &str) -> String {
    format!("/opt/wpmmcc/apps/{slug}")
}

fn build_native_init_env_cmd(release_dir: &str, shared_env: &str) -> String {
    format!(
        "cd {rel} && test ! -d {env} && if [ -f deploy/init-env.sh ]; then chmod +x deploy/init-env.sh && sh deploy/init-env.sh && mv -f .env {env}; elif [ -f .env.prod.example ]; then cp .env.prod.example {env}; else touch {env}; fi && chmod 600 {env}",
        rel = shell_single_quote(release_dir),
        env = shell_single_quote(shared_env),
    )
}

fn provider_runtime_query(provider: &str) -> Option<&'static str> {
    match provider.trim().to_ascii_lowercase().as_str() {
        "mise" | "node" | "nodejs" => Some("node"),
        "uv" | "python" => Some("uv"),
        "go" | "golang" => Some("go"),
        "caddy" => Some("caddy"),
        _ => None,
    }
}

#[async_trait]
impl RemoteTargetDriver for DirectSshNativeDriver {
    fn driver_id(&self) -> &'static str {
        "direct_ssh_native"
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
        let base_dir = native_app_root(&slice.deploy_slug);
        let release_dir = format!("{base_dir}/releases/{}", slice.release_id);
        let shared_env = format!("{base_dir}/shared/.env");
        let shared_logs = format!("{base_dir}/shared/logs");
        let shared_data = format!("{base_dir}/shared/data");
        let runtime_bin_dir = format!("{base_dir}/runtimes/bin");

        for d in [&release_dir, &shared_logs, &shared_data, &runtime_bin_dir] {
            sess.ensure_remote_dir(d, Some(ctx.auth)).await?;
        }

        // Determine target OS & Arch for isolated mirror runtime resolution
        let target_os = ctx.target.os.as_deref().unwrap_or("linux");
        let target_arch = ctx.target.arch.as_deref().unwrap_or("amd64");
        let provider = slice
            .service_spec
            .as_ref()
            .map(|s| s.provider.as_str())
            .unwrap_or("uv");

        let mut runtime_note = String::new();
        if let Some(rt_query) = provider_runtime_query(provider)
            && let Ok(resolved) = smart_resolve_mirror_resource(&SmartResolveRequest {
                kind: "runtime".into(),
                query: rt_query.into(),
                version: None,
                preset: ctx.mirror_preset.to_string(),
                target_os: Some(target_os.to_string()),
                target_arch: Some(target_arch.to_string()),
                cuda: None,
                override_path: ctx.mirrors_override_path.map(ToOwned::to_owned),
            })
            .await
            && let (Some(url), Some(sha)) = (resolved.resolved_url, resolved.sha256)
        {
            // Verify checksum safely via curl + sha256sum in isolated runtimes dir (never global /usr/bin)
            let dl_cmd = format!(
                "mkdir -p {rt_dir} && TMPF={rt_dir}/pkg.tar.gz && curl -fsSL {url_q} -o \"$TMPF\" && \
                 ACTUAL=$(sha256sum \"$TMPF\" 2>/dev/null | awk '{{print $1}}' || shasum -a 256 \"$TMPF\" | awk '{{print $1}}') && \
                 [ \"$ACTUAL\" = {sha_q} ] && tar -xzf \"$TMPF\" -C {rt_dir} && rm -f \"$TMPF\"",
                rt_dir = shell_single_quote(&format!("{base_dir}/runtimes")),
                url_q = shell_single_quote(&url),
                sha_q = shell_single_quote(&sha),
            );
            let dl_out = sess.exec_redacted(&dl_cmd, Some(ctx.auth)).await?;
            if dl_out.exit_code == 0 {
                runtime_note = format!("已从镜像源校验并安装 {rt_query} SHA256={}", &sha[..12]);
            }
        }

        // Upload deploy/init-env.sh (at exact deploy/ depth so BUNDLE_DIR="$(dirname "$SCRIPT_DIR")"
        // resolves to release_dir) and .env.prod.example if present.
        // Track uploaded relative paths so `app/` never triggers a duplicate SFTP v3 rename onto
        // an existing target path (OpenSSH SFTP v3 SSH_FXP_RENAME fails if destination exists).
        let mut uploaded_rel_paths = std::collections::BTreeSet::<String>::new();
        let deploy_sh = slice.bundle_dir.join("deploy/init-env.sh");
        if deploy_sh.is_file() {
            sess.ensure_remote_dir(&format!("{release_dir}/deploy"), Some(ctx.auth))
                .await?;
            sess.sftp_upload_file(
                &deploy_sh,
                &format!("{release_dir}/deploy/init-env.sh"),
                MAX_DEPLOY_BUNDLE_FILE_BYTES,
            )
            .await?;
            uploaded_rel_paths.insert("deploy/init-env.sh".to_string());
        }
        let env_ex = slice.bundle_dir.join(".env.prod.example");
        if env_ex.is_file() {
            sess.sftp_upload_file(
                &env_ex,
                &format!("{release_dir}/.env.prod.example"),
                MAX_DEPLOY_BUNDLE_FILE_BYTES,
            )
            .await?;
            uploaded_rel_paths.insert(".env.prod.example".to_string());
        }

        // Stream ALL clean `app/` files into `release_dir` over SFTP with per-file SHA-256 verification
        // (no silent >32 MiB drop and no full-file RAM buffering).
        let app_src = slice.bundle_dir.join("app");
        if app_src.is_dir() {
            let files = walk_regular_files(&app_src)?;
            let mut manifest_lines = Vec::with_capacity(files.len());
            for entry in files {
                let rel = entry
                    .strip_prefix(&app_src)
                    .map_err(|e| RemoteDeployError::ExecutionFailed(e.to_string()))?;
                let rel_posix = rel.to_string_lossy().replace('\\', "/");
                if !uploaded_rel_paths.insert(rel_posix.clone()) {
                    continue;
                }
                if let Some((parent, _)) = rel_posix.rsplit_once('/') {
                    sess.ensure_remote_dir(&format!("{release_dir}/{parent}"), Some(ctx.auth))
                        .await?;
                }
                let (_bytes, sha256) = sess
                    .sftp_upload_file(
                        &entry,
                        &format!("{release_dir}/{rel_posix}"),
                        MAX_DEPLOY_BUNDLE_FILE_BYTES,
                    )
                    .await?;
                manifest_lines.push(format!("{sha256}  {rel_posix}"));
            }
            let manifest_body = format!("{}\n", manifest_lines.join("\n"));
            sess.sftp_write_file(
                &format!("{release_dir}/release-upload-manifest.sha256"),
                manifest_body.as_bytes(),
            )
            .await?;
        }

        // Preserve shared .env & fail closed if deploy/init-env.sh or chmod fails (NEVER flip `current` on error!)
        if !sess.sftp_exists(&shared_env).await? || !slice.preserve_remote_env {
            let init_cmd = build_native_init_env_cmd(&release_dir, &shared_env);
            let init_res = sess.exec_redacted(&init_cmd, Some(ctx.auth)).await?;
            if init_res.exit_code != 0 {
                sess.close().await;
                return Err(RemoteDeployError::ExecutionFailed(format!(
                    "远端原生环境初始化失败 (exit={}): {}",
                    init_res.exit_code,
                    init_res.stderr.trim()
                )));
            }
        }
        let env_link_cmd = format!(
            "if [ -f {0} ]; then chmod 600 {0} && ln -sfn {0} {1}; fi",
            shell_single_quote(&shared_env),
            shell_single_quote(&format!("{release_dir}/.env"))
        );
        let env_link_res = sess.exec_redacted(&env_link_cmd, Some(ctx.auth)).await?;
        if env_link_res.exit_code != 0 {
            sess.close().await;
            return Err(RemoteDeployError::ExecutionFailed(format!(
                "链接远端共享环境文件失败 (exit={}): {}",
                env_link_res.exit_code,
                env_link_res.stderr.trim()
            )));
        }
        if !slice.sharded_env.is_empty() {
            let ov_lines = format_env_lines(&slice.sharded_env);
            sess.sftp_write_file(&format!("{base_dir}/shared/.wpmmcc.override.env"), ov_lines.as_bytes())
                .await?;
        }

        // Preserve previous release version ONLY after upload + init succeeded, right before atomic swap
        let current_rec = format!("{base_dir}/.current_release");
        if let Ok(cur_b) = sess.sftp_read_limited(&current_rec, 128).await {
            let prev = String::from_utf8_lossy(&cur_b).trim().to_string();
            if !prev.is_empty() && prev != slice.release_id {
                sess.sftp_write_file(&format!("{base_dir}/.previous_release"), prev.as_bytes())
                    .await?;
            }
        }

        // Atomic symlink swap: current -> release_dir (fail closed on non-zero exit!)
        let swap_cmd = format!(
            "ln -sfn {} {} && ln -sfn {} {}/data",
            shell_single_quote(&release_dir),
            shell_single_quote(&format!("{base_dir}/current")),
            shell_single_quote(&shared_data),
            shell_single_quote(&release_dir),
        );
        let swap_res = sess.exec_redacted(&swap_cmd, Some(ctx.auth)).await?;
        if swap_res.exit_code != 0 {
            sess.close().await;
            return Err(RemoteDeployError::ExecutionFailed(format!(
                "原子切换远端 current 符号链接失败 (exit={}): {}",
                swap_res.exit_code,
                swap_res.stderr.trim()
            )));
        }
        sess.sftp_write_file(&current_rec, slice.release_id.as_bytes())
            .await?;

        // Render OS-native supervisor unit (systemd / launchd / WinSW) + optional Caddy reverse proxy
        let unit_name = format!("wpmmcc-{}-{}", slice.deploy_slug, slice.binding.service_id);
        let start_cmd = slice
            .service_spec
            .as_ref()
            .and_then(|s| s.start_cmd.as_deref())
            .unwrap_or("./server");
        let mut tokens = start_cmd.split_whitespace();
        let exe = tokens.next().unwrap_or("./server");
        let args_owned: Vec<String> = tokens.map(ToOwned::to_owned).collect();
        let arg_refs: Vec<&str> = args_owned.iter().map(String::as_str).collect();
        let current_wd = format!("{base_dir}/current");
        let mut extra_env: BTreeMap<String, String> = slice.sharded_env.clone();
        if let Some(p) = slice.service_spec.as_ref().and_then(|s| s.port) {
            extra_env.insert("PORT".into(), p.to_string());
        }

        let unit_spec = NativeServiceUnitSpec {
            unit_name: &unit_name,
            display_name: &slice.binding.service_id,
            workdir: &current_wd,
            executable: exe,
            args: &arg_refs,
            env_file_path: &shared_env,
            log_dir: &shared_logs,
            extra_env: &extra_env,
        };

        let unit_mode = match slice.binding.runtime_mode.as_str() {
            "native_launchd" => "launchd",
            "native_winsw" => "winsw",
            _ if target_os == "macos" => "launchd",
            _ if target_os == "windows" => "winsw",
            _ => "systemd",
        };

        let mut logs = Vec::new();
        if !runtime_note.is_empty() {
            logs.push(runtime_note);
        }

        match unit_mode {
            "launchd" => {
                let plist = render_launchd_plist(&unit_spec);
                let plist_path = format!("{base_dir}/shared/{unit_name}.plist");
                sess.sftp_write_file(&plist_path, plist.as_bytes()).await?;
                let out = sess
                    .exec_redacted(
                        &format!(
                            "launchctl unload {} 2>/dev/null || true; launchctl load {}",
                            shell_single_quote(&plist_path),
                            shell_single_quote(&plist_path)
                        ),
                        Some(ctx.auth),
                    )
                    .await?;
                logs.push(format!("launchd loaded (exit={})", out.exit_code));
            }
            "winsw" => {
                let xml = render_winsw_xml(&unit_spec);
                sess.sftp_write_file(&format!("{base_dir}/shared/{unit_name}.xml"), xml.as_bytes())
                    .await?;
                logs.push(format!("已生成 WinSW (MIT) Windows 服务清单: {unit_name}.xml"));
            }
            _ => {
                let service_txt = render_systemd_service(&unit_spec);
                let unit_local = format!("{base_dir}/shared/{unit_name}.service");
                sess.sftp_write_file(&unit_local, service_txt.as_bytes())
                    .await?;
                let reload_cmd = format!(
                    "if [ -w /etc/systemd/system ]; then cp {src} /etc/systemd/system/{u}.service && systemctl daemon-reload && systemctl enable --now {u}; else mkdir -p ~/.config/systemd/user && cp {src} ~/.config/systemd/user/{u}.service && systemctl --user daemon-reload && systemctl --user restart {u} || true; fi",
                    src = shell_single_quote(&unit_local),
                    u = unit_name
                );
                let out = sess.exec_redacted(&reload_cmd, Some(ctx.auth)).await?;
                logs.push(format!("systemd reloaded (exit={})", out.exit_code));
            }
        }

        // Write Caddyfile if domain bound & reload Caddy cleanly if available
        let mut urls = Vec::new();
        if let Some(domain) = slice.binding.domain.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            let port = slice.service_spec.as_ref().and_then(|s| s.port).unwrap_or(8080);
            let cf = render_caddyfile(
                domain,
                &slice.tls_mode,
                &[format!("127.0.0.1:{port}")],
                "/health",
            );
            let cf_path = format!("{base_dir}/shared/Caddyfile");
            sess.sftp_write_file(&cf_path, cf.as_bytes()).await?;
            let _ = sess
                .exec_redacted(
                    &format!("if command -v caddy >/dev/null 2>&1; then caddy reload --config {} 2>/dev/null || true; fi", shell_single_quote(&cf_path)),
                    Some(ctx.auth),
                )
                .await;
            let scheme = if slice.tls_mode == "none" { "http" } else { "https" };
            urls.push(format!("{scheme}://{domain}"));
        }

        sess.close().await;
        let port = slice.service_spec.as_ref().and_then(|s| s.port).unwrap_or(8080);
        Ok(DeployApplyResult {
            driver_used: self.driver_id().to_string(),
            release_id: slice.release_id.clone(),
            endpoint_resolved: Some(format!("{}:{port}", ctx.target.host)),
            public_urls: urls,
            message: format!(
                "已通过原生隔离部署（{unit_mode}）发布 `{}` 版本 `{}` 到 `{}`",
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
        let unit_name = format!("wpmmcc-{}-{}", slice.deploy_slug, slice.binding.service_id);
        let cmd = format!(
            "systemctl is-active {u} 2>/dev/null || systemctl --user is-active {u} 2>/dev/null || launchctl list | grep -q {u}",
            u = shell_single_quote(&unit_name)
        );
        let out = sess.exec_redacted(&cmd, Some(ctx.auth)).await?;
        sess.close().await;
        let healthy = out.exit_code == 0;
        Ok(HealthVerification {
            healthy,
            message: if healthy {
                format!("原生守护服务 `{unit_name}` 运行正常")
            } else {
                format!("原生服务 `{unit_name}` 未处于 active 状态")
            },
            log_excerpt: out.stdout.lines().map(ToOwned::to_owned).take(20).collect(),
        })
    }

    async fn fetch_logs_redacted(
        &self,
        ctx: &DriverContext<'_>,
        slice: &NodeDeploySlice,
        tail: u32,
    ) -> Result<Vec<String>, RemoteDeployError> {
        let mut sess = SshClientSession::connect(ctx.target, ctx.auth).await?;
        let base_dir = native_app_root(&slice.deploy_slug);
        let unit_name = format!("wpmmcc-{}-{}", slice.deploy_slug, slice.binding.service_id);
        let n = tail.clamp(10, 500);
        let cmd = format!(
            "journalctl -u {u} -n {n} --no-pager 2>/dev/null || journalctl --user -u {u} -n {n} --no-pager 2>/dev/null || tail -n {n} {logdir}/{u}*.log 2>/dev/null || true",
            u = shell_single_quote(&unit_name),
            logdir = shell_single_quote(&format!("{base_dir}/shared/logs")),
        );
        let out = sess.exec_redacted(&cmd, Some(ctx.auth)).await?;
        sess.close().await;
        Ok(out.stdout.lines().map(ToOwned::to_owned).collect())
    }

    async fn rollback(
        &self,
        ctx: &DriverContext<'_>,
        slice: &NodeDeploySlice,
        to_release: Option<&str>,
    ) -> Result<DeployApplyResult, RemoteDeployError> {
        let mut sess = SshClientSession::connect(ctx.target, ctx.auth).await?;
        let base_dir = native_app_root(&slice.deploy_slug);
        let target_ver = match to_release.map(str::trim).filter(|s| !s.is_empty()) {
            Some(v) => v.to_string(),
            None => {
                let b = sess
                    .sftp_read_limited(&format!("{base_dir}/.previous_release"), 128)
                    .await
                    .map_err(|_| RemoteDeployError::NotFound("无上一原生版本记录".into()))?;
                let s = String::from_utf8_lossy(&b).trim().to_string();
                if s.is_empty() {
                    return Err(RemoteDeployError::NotFound("`.previous_release` 为空".into()));
                }
                s
            }
        };
        let unit_name = format!("wpmmcc-{}-{}", slice.deploy_slug, slice.binding.service_id);
        let rel_dir = format!("{base_dir}/releases/{target_ver}");
        let cmd = format!(
            "test -d {rd} && ln -sfn {rd} {cur} && (systemctl restart {u} 2>/dev/null || systemctl --user restart {u} 2>/dev/null || true)",
            rd = shell_single_quote(&rel_dir),
            cur = shell_single_quote(&format!("{base_dir}/current")),
            u = shell_single_quote(&unit_name),
        );
        let out = sess.exec_redacted(&cmd, Some(ctx.auth)).await?;
        sess.close().await;
        if out.exit_code != 0 {
            return Err(RemoteDeployError::ExecutionFailed(format!(
                "原生服务回滚至 `{target_ver}` 失败: {}",
                out.stderr
            )));
        }
        Ok(DeployApplyResult {
            driver_used: self.driver_id().to_string(),
            release_id: target_ver.clone(),
            endpoint_resolved: None,
            public_urls: vec![],
            message: format!("已原子切回原生版本 `{target_ver}` 并重启服务 `{unit_name}`"),
            log_excerpt: vec![],
        })
    }
}

fn walk_regular_files(dir: &std::path::Path) -> Result<Vec<std::path::PathBuf>, RemoteDeployError> {
    let mut out = Vec::new();
    let mut entries: Vec<_> = std::fs::read_dir(dir)?.collect::<Result<Vec<_>, _>>()?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == ".env"
            || name == ".DS_Store"
            || name == "node_modules"
            || name == ".venv"
            || name == "secrets"
        {
            continue;
        }
        let meta = std::fs::symlink_metadata(entry.path())?;
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            out.extend(walk_regular_files(&entry.path())?);
        } else if meta.is_file() {
            if meta.len() > MAX_DEPLOY_BUNDLE_FILE_BYTES {
                return Err(RemoteDeployError::ExecutionFailed(format!(
                    "单文件 `{}` 大小 ({} bytes) 超过 SFTP 流式传输上限 ({} bytes)",
                    entry.path().display(),
                    meta.len(),
                    MAX_DEPLOY_BUNDLE_FILE_BYTES
                )));
            }
            out.push(entry.path());
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defect_r3_01_walk_regular_files_keeps_over_32mib_and_skips_secrets() {
        let root = std::env::temp_dir().join(format!(
            "wpmmcc-r3-01-native-walk-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(root.join("secrets")).unwrap();
        std::fs::write(root.join(".env"), "SECRET=1\n").unwrap();
        std::fs::write(root.join("secrets/key.pem"), "PRIVATE\n").unwrap();
        let big = root.join("weights33m.bin");
        let f = std::fs::File::create(&big).unwrap();
        f.set_len(33 * 1024 * 1024).unwrap();

        let collected = walk_regular_files(&root).unwrap();
        assert_eq!(collected, vec![big]);

        let cmd = build_native_init_env_cmd("/opt/wpmmcc/apps/demo/releases/v1", "/opt/wpmmcc/apps/demo/shared/.env");
        assert!(cmd.contains("if [ -f deploy/init-env.sh ]; then"), "cmd must invoke deploy/init-env.sh unconditionally when present: {cmd}");
        assert!(cmd.contains("test ! -d"), "cmd must fail closed if shared/.env is a directory: {cmd}");
        assert!(cmd.contains("chmod 600"), "cmd must enforce 0600 on shared/.env: {cmd}");

        let _ = std::fs::remove_dir_all(&root);
    }
}
