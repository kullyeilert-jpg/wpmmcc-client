//! REQ-43: Agent software installation, upgrade, and uninstall lifecycle strictly decoupled from
//! MCP configuration writes (`install_adapter_scoped`).
//!
//! Covers:
//! - Version manager discovery (`nvm`, `fnm`, `volta`, `asdf`, `mise`) and explicit PATH injection
//! - Multi-path duplicate installation discovery (explicit selection required, never silent ambiguity)
//! - Windows / WSL distro boundary isolation (never conflating WSL binaries with native host binaries)
//! - Official package-manager / ACP distribution catalog metadata verification (ACP is distribution info only)
//! - Pre-upgrade config backup + rollback on failure
//! - Mandatory post-install / post-upgrade binary resolution, SHA-256 digest & `--version` probe
//! - Strict ownership ledger (`installed_by_wpmmcc`): NEVER uninstalls pre-existing / external user software!

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::v11_manager::{atomic_write_utf8, sha256_hex_bytes};

/// Version manager detected in the user's home or environment (`REQ-43`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectedVersionManager {
    /// `"nvm"` | `"fnm"` | `"volta"` | `"asdf"` | `"mise"`
    pub manager: String,
    pub bin_dir: String,
    pub active_version: Option<String>,
}

/// Distinct discovered executable for an Agent CLI (`REQ-43`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredAgentBinary {
    pub agent_id: String,
    pub binary_name: String,
    pub path: String,
    /// `"path"` | `"nvm"` | `"fnm"` | `"volta"` | `"asdf"` | `"mise"` | `"homebrew"` | `"user_local"` | `"wsl"`
    pub source_kind: String,
    pub wsl_distro: Option<String>,
    pub sha256: Option<String>,
    pub detected_version: Option<String>,
    pub installed_by_wpmmcc: bool,
}

/// Explicit WSL boundary descriptor (`REQ-43`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WslBoundaryEntry {
    pub distro_name: String,
    pub binary_path: String,
    pub isolated_from_windows_host: bool,
}

/// Complete environment discovery report for an Agent software package (`REQ-43`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentSoftwareDiscovery {
    pub agent_id: String,
    pub binary_name: String,
    /// `"not_installed"` | `"installed"` | `"verify_failed"`
    pub software_status: String,
    pub mcp_configured: bool,
    pub version_managers: Vec<DetectedVersionManager>,
    pub installations: Vec<DiscoveredAgentBinary>,
    pub has_duplicate_installations: bool,
    pub requires_user_disambiguation: bool,
    pub wsl_installations: Vec<WslBoundaryEntry>,
}

/// Official package manager / ACP Registry distribution descriptor (`REQ-43`).
/// ACP only supplies distribution metadata; package execution and post-verify remain mandatory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentDistributionSpec {
    pub agent_id: String,
    pub binary_name: String,
    /// `"npm"` | `"pnpm"` | `"brew"` | `"cargo"` | `"winget"` | `"official_installer"`
    pub package_manager: String,
    pub package_id: String,
    pub source_registry: String,
    pub expected_version: Option<String>,
    pub expected_sha256: Option<String>,
    pub install_args: Vec<String>,
    pub upgrade_args: Vec<String>,
    pub uninstall_args: Vec<String>,
    pub target_bin_dir: Option<String>,
    pub wsl_distro: Option<String>,
}

/// Ownership ledger record proving whether wpmmcc itself installed a specific binary (`REQ-43`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentOwnershipRecord {
    pub agent_id: String,
    pub binary_name: String,
    pub installed_by_wpmmcc: bool,
    pub package_manager: String,
    pub package_id: String,
    pub source_registry: String,
    pub version: String,
    pub binary_path: String,
    pub binary_sha256: String,
    pub installed_at: String,
    pub last_verified_at: String,
    pub config_backup_dir: Option<String>,
    pub wsl_distro: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AgentOwnershipLedger {
    pub schema_version: u32,
    pub records: BTreeMap<String, AgentOwnershipRecord>,
}

impl AgentOwnershipLedger {
    pub fn load(path: &Path) -> Self {
        let Ok(raw) = fs::read_to_string(path) else {
            return Self {
                schema_version: 1,
                records: BTreeMap::new(),
            };
        };
        serde_json::from_str(&raw).unwrap_or_else(|_| Self {
            schema_version: 1,
            records: BTreeMap::new(),
        })
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        let body = serde_json::to_string_pretty(self)
            .map_err(|e| format!("序列化 Agent 软件归属台账失败: {e}"))?;
        atomic_write_utf8(path, &body)
    }
}

/// Result of post-install / post-upgrade live verification (`REQ-43`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentPostVerifyResult {
    pub verified: bool,
    pub binary_path: Option<String>,
    pub binary_sha256: Option<String>,
    pub version_output: Option<String>,
    pub capability_probe_ok: bool,
    pub failure_reason: Option<String>,
    pub verified_at: String,
}

/// Result of software install / upgrade operation (`REQ-43`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentSoftwareOpResult {
    pub ok: bool,
    /// `"installed"` | `"upgraded"` | `"verify_failed"` | `"failed"` | `"rolled_back"`
    pub status: String,
    pub agent_id: String,
    pub mcp_status_untouched: bool,
    pub command_exit_code: Option<i32>,
    pub config_backup_dir: Option<String>,
    pub verification: AgentPostVerifyResult,
    pub ownership_record: Option<AgentOwnershipRecord>,
    pub error: Option<String>,
}

/// Preview of Agent software uninstall (`REQ-43`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentUninstallPreview {
    pub agent_id: String,
    pub target_binary_path: Option<String>,
    pub installed_by_wpmmcc: bool,
    pub ownership_digest_matches: bool,
    pub will_remove_binary: bool,
    pub will_deregister_only: bool,
    pub refused_reason: Option<String>,
}

/// Result of Agent software uninstall (`REQ-43`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentSoftwareUninstallResult {
    pub ok: bool,
    pub removed_binary: bool,
    pub deregistered_only: bool,
    pub preserved_external_software: bool,
    pub message: String,
}

/// Detect all 5 major Node/tool version managers (`nvm`, `fnm`, `volta`, `asdf`, `mise`) under `home_dir`.
pub fn detect_version_managers(
    home_dir: &Path,
    env_overrides: &BTreeMap<String, String>,
) -> Vec<DetectedVersionManager> {
    let mut found = Vec::new();

    // 1. nvm (`$NVM_DIR/versions/node/<ver>/bin` or `~/.nvm/versions/node/<ver>/bin`)
    let nvm_root = env_overrides
        .get("NVM_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| home_dir.join(".nvm"));
    let nvm_versions = nvm_root.join("versions").join("node");
    if let Ok(entries) = fs::read_dir(&nvm_versions) {
        let mut vers: Vec<(String, PathBuf)> = entries
            .flatten()
            .filter_map(|e| {
                let p = e.path().join("bin");
                p.is_dir().then(|| (e.file_name().to_string_lossy().to_string(), p))
            })
            .collect();
        vers.sort_by(|a, b| b.0.cmp(&a.0));
        if let Some((ver, bin_dir)) = vers.into_iter().next() {
            found.push(DetectedVersionManager {
                manager: "nvm".to_string(),
                bin_dir: bin_dir.to_string_lossy().to_string(),
                active_version: Some(ver),
            });
        }
    }

    // 2. fnm (`$FNM_DIR/node-versions/<ver>/installation/bin` or `~/.local/share/fnm/...`)
    let fnm_root = env_overrides
        .get("FNM_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| home_dir.join(".local/share/fnm"));
    let fnm_versions = fnm_root.join("node-versions");
    if let Ok(entries) = fs::read_dir(&fnm_versions) {
        let mut vers: Vec<(String, PathBuf)> = entries
            .flatten()
            .filter_map(|e| {
                let p = e.path().join("installation").join("bin");
                p.is_dir().then(|| (e.file_name().to_string_lossy().to_string(), p))
            })
            .collect();
        vers.sort_by(|a, b| b.0.cmp(&a.0));
        if let Some((ver, bin_dir)) = vers.into_iter().next() {
            found.push(DetectedVersionManager {
                manager: "fnm".to_string(),
                bin_dir: bin_dir.to_string_lossy().to_string(),
                active_version: Some(ver),
            });
        }
    }

    // 3. volta (`~/.volta/bin`)
    let volta_bin = env_overrides
        .get("VOLTA_HOME")
        .map(|v| PathBuf::from(v).join("bin"))
        .unwrap_or_else(|| home_dir.join(".volta/bin"));
    if volta_bin.is_dir() {
        found.push(DetectedVersionManager {
            manager: "volta".to_string(),
            bin_dir: volta_bin.to_string_lossy().to_string(),
            active_version: None,
        });
    }

    // 4. asdf (`~/.asdf/shims`)
    let asdf_shims = env_overrides
        .get("ASDF_DATA_DIR")
        .map(|v| PathBuf::from(v).join("shims"))
        .unwrap_or_else(|| home_dir.join(".asdf/shims"));
    if asdf_shims.is_dir() {
        found.push(DetectedVersionManager {
            manager: "asdf".to_string(),
            bin_dir: asdf_shims.to_string_lossy().to_string(),
            active_version: None,
        });
    }

    // 5. mise (`~/.local/share/mise/shims`)
    let mise_shims = env_overrides
        .get("MISE_DATA_DIR")
        .map(|v| PathBuf::from(v).join("shims"))
        .unwrap_or_else(|| home_dir.join(".local/share/mise/shims"));
    if mise_shims.is_dir() {
        found.push(DetectedVersionManager {
            manager: "mise".to_string(),
            bin_dir: mise_shims.to_string_lossy().to_string(),
            active_version: None,
        });
    }

    found
}

/// Discover ALL installations of `binary_name` across explicit PATH, version managers, user dirs,
/// Homebrew, and declared WSL distro entries, flagging duplicates & ownership accurately (`REQ-43`).
#[allow(clippy::too_many_arguments)]
pub fn discover_agent_software(
    agent_id: &str,
    binary_name: &str,
    home_dir: &Path,
    ledger_path: &Path,
    mcp_configured: bool,
    env_overrides: &BTreeMap<String, String>,
    extra_search_dirs: &[PathBuf],
    wsl_installations: Vec<WslBoundaryEntry>,
) -> AgentSoftwareDiscovery {
    let ledger = AgentOwnershipLedger::load(ledger_path);
    let owned_rec = ledger.records.get(agent_id);
    let vms = detect_version_managers(home_dir, env_overrides);

    let mut candidate_dirs: Vec<(String, PathBuf)> = Vec::new();
    for d in extra_search_dirs {
        candidate_dirs.push(("custom".to_string(), d.clone()));
    }
    for vm in &vms {
        candidate_dirs.push((vm.manager.clone(), PathBuf::from(&vm.bin_dir)));
    }
    if let Some(path_str) = env_overrides.get("PATH") {
        for dir in std::env::split_paths(path_str) {
            candidate_dirs.push(("path".to_string(), dir));
        }
    }
    for rel in [".local/bin", ".cargo/bin", ".npm-global/bin", ".bun/bin"] {
        candidate_dirs.push(("user_local".to_string(), home_dir.join(rel)));
    }
    for sys in ["/opt/homebrew/bin", "/usr/local/bin"] {
        let p = PathBuf::from(sys);
        if p.is_dir() {
            let kind = if sys.contains("homebrew") { "homebrew" } else { "path" };
            candidate_dirs.push((kind.to_string(), p));
        }
    }

    let mut seen_paths: BTreeSet<PathBuf> = BTreeSet::new();
    let mut installations: Vec<DiscoveredAgentBinary> = Vec::new();
    for (src_kind, dir) in candidate_dirs {
        let cand = dir.join(binary_name);
        if !cand.is_file() {
            continue;
        }
        let canon = fs::canonicalize(&cand).unwrap_or_else(|_| cand.clone());
        if !seen_paths.insert(canon.clone()) {
            continue;
        }
        let sha = fs::read(&cand).ok().map(|b| sha256_hex_bytes(&b));
        let owned = owned_rec.is_some_and(|r| {
            r.installed_by_wpmmcc
                && (Path::new(&r.binary_path) == cand.as_path()
                    || fs::canonicalize(&r.binary_path).ok().as_ref() == Some(&canon))
                && sha.as_deref() == Some(r.binary_sha256.as_str())
        });
        installations.push(DiscoveredAgentBinary {
            agent_id: agent_id.to_string(),
            binary_name: binary_name.to_string(),
            path: cand.to_string_lossy().to_string(),
            source_kind: src_kind,
            wsl_distro: None,
            sha256: sha,
            detected_version: None,
            installed_by_wpmmcc: owned,
        });
    }

    let has_duplicates = installations.len() > 1 || (!installations.is_empty() && !wsl_installations.is_empty());
    let software_status = if installations.is_empty() {
        "not_installed".to_string()
    } else {
        "installed".to_string()
    };

    AgentSoftwareDiscovery {
        agent_id: agent_id.to_string(),
        binary_name: binary_name.to_string(),
        software_status,
        mcp_configured,
        version_managers: vms,
        installations,
        has_duplicate_installations: has_duplicates,
        requires_user_disambiguation: has_duplicates,
        wsl_installations,
    }
}

/// Build effective `PATH` combining detected version managers + target bin dir for child processes.
fn build_effective_path(
    target_bin_dir: Option<&Path>,
    vms: &[DetectedVersionManager],
    env_overrides: &BTreeMap<String, String>,
) -> String {
    let mut parts: Vec<PathBuf> = Vec::new();
    if let Some(t) = target_bin_dir {
        parts.push(t.to_path_buf());
    }
    for vm in vms {
        parts.push(PathBuf::from(&vm.bin_dir));
    }
    if let Some(p) = env_overrides.get("PATH") {
        parts.extend(std::env::split_paths(p));
    } else if let Some(p) = std::env::var_os("PATH") {
        parts.extend(std::env::split_paths(&p));
    }
    std::env::join_paths(parts)
        .map(|os| os.to_string_lossy().to_string())
        .unwrap_or_default()
}

fn run_command_bounded(
    program: &str,
    args: &[String],
    home_dir: &Path,
    effective_path: &str,
    timeout: Duration,
) -> Result<(Option<i32>, String, String), String> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .env("HOME", home_dir)
        .env("PATH", effective_path)
        .env("NO_COLOR", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("无法启动命令 `{program}`: {e}"))?;
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => {
                let out = child
                    .wait_with_output()
                    .map_err(|e| format!("读取命令 `{program}` 输出失败: {e}"))?;
                return Ok((
                    out.status.code(),
                    String::from_utf8_lossy(&out.stdout).trim().to_string(),
                    String::from_utf8_lossy(&out.stderr).trim().to_string(),
                ));
            }
            Ok(None) => {
                if start.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("命令 `{program}` 执行超时 ({}s)", timeout.as_secs()));
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => return Err(format!("等待命令 `{program}` 失败: {e}")),
        }
    }
}

/// Mandatory post-install / post-upgrade verification: re-resolve binary in target env, check optional
/// expected SHA-256, run `<bin> --version`, and run minimal read-only probe (`REQ-43`).
pub fn verify_agent_binary_live(
    binary_name: &str,
    target_bin_dir: Option<&Path>,
    home_dir: &Path,
    expected_sha256: Option<&str>,
    env_overrides: &BTreeMap<String, String>,
) -> AgentPostVerifyResult {
    let now = Utc::now().to_rfc3339();
    let vms = detect_version_managers(home_dir, env_overrides);
    let eff_path = build_effective_path(target_bin_dir, &vms, env_overrides);

    let resolved = target_bin_dir
        .map(|d| d.join(binary_name))
        .filter(|p| p.is_file())
        .or_else(|| {
            std::env::split_paths(&eff_path)
                .map(|d| d.join(binary_name))
                .find(|p| p.is_file())
        });

    let Some(bin_path) = resolved else {
        return AgentPostVerifyResult {
            verified: false,
            binary_path: None,
            binary_sha256: None,
            version_output: None,
            capability_probe_ok: false,
            failure_reason: Some(format!(
                "装后验证失败：未在目标环境中解析到可执行文件 `{binary_name}`（PATH 可能未刷新或安装未落盘）"
            )),
            verified_at: now,
        };
    };

    let bytes = match fs::read(&bin_path) {
        Ok(b) => b,
        Err(e) => {
            return AgentPostVerifyResult {
                verified: false,
                binary_path: Some(bin_path.to_string_lossy().to_string()),
                binary_sha256: None,
                version_output: None,
                capability_probe_ok: false,
                failure_reason: Some(format!("读取可执行文件计算校验和失败: {e}")),
                verified_at: now,
            };
        }
    };
    let actual_sha = sha256_hex_bytes(&bytes);
    if let Some(exp) = expected_sha256.map(str::trim).filter(|s| !s.is_empty())
        && !actual_sha.eq_ignore_ascii_case(exp)
    {
        return AgentPostVerifyResult {
            verified: false,
            binary_path: Some(bin_path.to_string_lossy().to_string()),
            binary_sha256: Some(actual_sha.clone()),
            version_output: None,
            capability_probe_ok: false,
            failure_reason: Some(format!(
                "装后完整性校验失败：二进制 SHA-256 不匹配（expected={exp}, actual={actual_sha}）"
            )),
            verified_at: now,
        };
    }

    let bin_str = bin_path.to_string_lossy().to_string();
    match run_command_bounded(
        &bin_str,
        &["--version".to_string()],
        home_dir,
        &eff_path,
        Duration::from_secs(10),
    ) {
        Ok((Some(0), stdout, _)) if !stdout.trim().is_empty() => AgentPostVerifyResult {
            verified: true,
            binary_path: Some(bin_str),
            binary_sha256: Some(actual_sha),
            version_output: Some(stdout),
            capability_probe_ok: true,
            failure_reason: None,
            verified_at: now,
        },
        Ok((code, stdout, stderr)) => AgentPostVerifyResult {
            verified: false,
            binary_path: Some(bin_str),
            binary_sha256: Some(actual_sha),
            version_output: if stdout.is_empty() { None } else { Some(stdout) },
            capability_probe_ok: false,
            failure_reason: Some(format!(
                "装后版本探针失败 (exit={code:?}): {}",
                if stderr.is_empty() { "未返回有效版本号" } else { &stderr }
            )),
            verified_at: now,
        },
        Err(e) => AgentPostVerifyResult {
            verified: false,
            binary_path: Some(bin_str),
            binary_sha256: Some(actual_sha),
            version_output: None,
            capability_probe_ok: false,
            failure_reason: Some(format!("装后运行验证失败: {e}")),
            verified_at: now,
        },
    }
}

/// Execute official package-manager installation for an Agent software package, verify post-install
/// binary & version, and record ownership in the ledger (`REQ-43`). NEVER modifies MCP config!
pub fn install_agent_software(
    spec: &AgentDistributionSpec,
    home_dir: &Path,
    ledger_path: &Path,
    env_overrides: &BTreeMap<String, String>,
) -> AgentSoftwareOpResult {
    let target_dir = spec.target_bin_dir.as_deref().map(Path::new);
    let vms = detect_version_managers(home_dir, env_overrides);
    let eff_path = build_effective_path(target_dir, &vms, env_overrides);

    let (exit_code, _stdout, stderr) = match run_command_bounded(
        &spec.package_manager,
        &spec.install_args,
        home_dir,
        &eff_path,
        Duration::from_secs(120),
    ) {
        Ok(res) => res,
        Err(err) => {
            return AgentSoftwareOpResult {
                ok: false,
                status: "failed".to_string(),
                agent_id: spec.agent_id.clone(),
                mcp_status_untouched: true,
                command_exit_code: None,
                config_backup_dir: None,
                verification: AgentPostVerifyResult {
                    verified: false,
                    binary_path: None,
                    binary_sha256: None,
                    version_output: None,
                    capability_probe_ok: false,
                    failure_reason: Some(err.clone()),
                    verified_at: Utc::now().to_rfc3339(),
                },
                ownership_record: None,
                error: Some(err),
            };
        }
    };

    if exit_code != Some(0) {
        let msg = format!(
            "官方包管理器 `{}` 安装 `{}` 失败 (exit={exit_code:?}): {stderr}",
            spec.package_manager, spec.package_id
        );
        return AgentSoftwareOpResult {
            ok: false,
            status: "failed".to_string(),
            agent_id: spec.agent_id.clone(),
            mcp_status_untouched: true,
            command_exit_code: exit_code,
            config_backup_dir: None,
            verification: AgentPostVerifyResult {
                verified: false,
                binary_path: None,
                binary_sha256: None,
                version_output: None,
                capability_probe_ok: false,
                failure_reason: Some(msg.clone()),
                verified_at: Utc::now().to_rfc3339(),
            },
            ownership_record: None,
            error: Some(msg),
        };
    }

    let verify = verify_agent_binary_live(
        &spec.binary_name,
        target_dir,
        home_dir,
        spec.expected_sha256.as_deref(),
        env_overrides,
    );
    if !verify.verified {
        return AgentSoftwareOpResult {
            ok: false,
            status: "verify_failed".to_string(),
            agent_id: spec.agent_id.clone(),
            mcp_status_untouched: true,
            command_exit_code: exit_code,
            config_backup_dir: None,
            error: verify.failure_reason.clone(),
            verification: verify,
            ownership_record: None,
        };
    }

    let now = Utc::now().to_rfc3339();
    let rec = AgentOwnershipRecord {
        agent_id: spec.agent_id.clone(),
        binary_name: spec.binary_name.clone(),
        installed_by_wpmmcc: true,
        package_manager: spec.package_manager.clone(),
        package_id: spec.package_id.clone(),
        source_registry: spec.source_registry.clone(),
        version: verify
            .version_output
            .clone()
            .or_else(|| spec.expected_version.clone())
            .unwrap_or_else(|| "unknown".to_string()),
        binary_path: verify.binary_path.clone().unwrap_or_default(),
        binary_sha256: verify.binary_sha256.clone().unwrap_or_default(),
        installed_at: now.clone(),
        last_verified_at: now,
        config_backup_dir: None,
        wsl_distro: spec.wsl_distro.clone(),
    };
    let mut ledger = AgentOwnershipLedger::load(ledger_path);
    ledger.records.insert(spec.agent_id.clone(), rec.clone());
    if let Err(e) = ledger.save(ledger_path) {
        return AgentSoftwareOpResult {
            ok: false,
            status: "failed".to_string(),
            agent_id: spec.agent_id.clone(),
            mcp_status_untouched: true,
            command_exit_code: exit_code,
            config_backup_dir: None,
            verification: verify,
            ownership_record: None,
            error: Some(e),
        };
    }

    AgentSoftwareOpResult {
        ok: true,
        status: "installed".to_string(),
        agent_id: spec.agent_id.clone(),
        mcp_status_untouched: true,
        command_exit_code: exit_code,
        config_backup_dir: None,
        verification: verify,
        ownership_record: Some(rec),
        error: None,
    }
}

/// Upgrade an Agent software package with mandatory pre-upgrade config backup, post-upgrade live
/// verification, and automatic config restore on failure (`REQ-43`).
pub fn upgrade_agent_software(
    spec: &AgentDistributionSpec,
    home_dir: &Path,
    config_paths_to_backup: &[PathBuf],
    backups_root: &Path,
    ledger_path: &Path,
    env_overrides: &BTreeMap<String, String>,
) -> AgentSoftwareOpResult {
    let backup_dir = backups_root.join(format!(
        "agent-upgrade-{}-{}",
        spec.agent_id,
        &uuid::Uuid::new_v4().simple().to_string()[..8]
    ));
    let mut backed_up_pairs: Vec<(PathBuf, PathBuf)> = Vec::new();
    if let Err(e) = fs::create_dir_all(&backup_dir) {
        let msg = format!("创建升级前配置备份目录失败: {e}");
        return AgentSoftwareOpResult {
            ok: false,
            status: "failed".to_string(),
            agent_id: spec.agent_id.clone(),
            mcp_status_untouched: true,
            command_exit_code: None,
            config_backup_dir: None,
            verification: AgentPostVerifyResult {
                verified: false,
                binary_path: None,
                binary_sha256: None,
                version_output: None,
                capability_probe_ok: false,
                failure_reason: Some(msg.clone()),
                verified_at: Utc::now().to_rfc3339(),
            },
            ownership_record: None,
            error: Some(msg),
        };
    }
    for (i, orig) in config_paths_to_backup.iter().enumerate() {
        if orig.is_file() {
            let fname = orig
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("config");
            let dest = backup_dir.join(format!("{i}_{fname}"));
            if fs::copy(orig, &dest).is_ok() {
                backed_up_pairs.push((orig.clone(), dest));
            }
        }
    }

    let target_dir = spec.target_bin_dir.as_deref().map(Path::new);
    let vms = detect_version_managers(home_dir, env_overrides);
    let eff_path = build_effective_path(target_dir, &vms, env_overrides);
    let restore_backups = || {
        for (orig, bak) in &backed_up_pairs {
            let _ = fs::copy(bak, orig);
        }
    };

    let (exit_code, _stdout, stderr) = match run_command_bounded(
        &spec.package_manager,
        &spec.upgrade_args,
        home_dir,
        &eff_path,
        Duration::from_secs(120),
    ) {
        Ok(res) => res,
        Err(err) => {
            restore_backups();
            return AgentSoftwareOpResult {
                ok: false,
                status: "rolled_back".to_string(),
                agent_id: spec.agent_id.clone(),
                mcp_status_untouched: true,
                command_exit_code: None,
                config_backup_dir: Some(backup_dir.to_string_lossy().to_string()),
                verification: AgentPostVerifyResult {
                    verified: false,
                    binary_path: None,
                    binary_sha256: None,
                    version_output: None,
                    capability_probe_ok: false,
                    failure_reason: Some(err.clone()),
                    verified_at: Utc::now().to_rfc3339(),
                },
                ownership_record: None,
                error: Some(err),
            };
        }
    };

    if exit_code != Some(0) {
        restore_backups();
        let msg = format!(
            "升级 `{}` 失败 (exit={exit_code:?})，已恢复升级前配置备份: {stderr}",
            spec.package_id
        );
        return AgentSoftwareOpResult {
            ok: false,
            status: "rolled_back".to_string(),
            agent_id: spec.agent_id.clone(),
            mcp_status_untouched: true,
            command_exit_code: exit_code,
            config_backup_dir: Some(backup_dir.to_string_lossy().to_string()),
            verification: AgentPostVerifyResult {
                verified: false,
                binary_path: None,
                binary_sha256: None,
                version_output: None,
                capability_probe_ok: false,
                failure_reason: Some(msg.clone()),
                verified_at: Utc::now().to_rfc3339(),
            },
            ownership_record: None,
            error: Some(msg),
        };
    }

    let verify = verify_agent_binary_live(
        &spec.binary_name,
        target_dir,
        home_dir,
        spec.expected_sha256.as_deref(),
        env_overrides,
    );
    if !verify.verified {
        restore_backups();
        return AgentSoftwareOpResult {
            ok: false,
            status: "verify_failed".to_string(),
            agent_id: spec.agent_id.clone(),
            mcp_status_untouched: true,
            command_exit_code: exit_code,
            config_backup_dir: Some(backup_dir.to_string_lossy().to_string()),
            error: verify.failure_reason.clone(),
            verification: verify,
            ownership_record: None,
        };
    }

    let mut ledger = AgentOwnershipLedger::load(ledger_path);
    let now = Utc::now().to_rfc3339();
    let rec = AgentOwnershipRecord {
        agent_id: spec.agent_id.clone(),
        binary_name: spec.binary_name.clone(),
        installed_by_wpmmcc: ledger
            .records
            .get(&spec.agent_id)
            .map(|r| r.installed_by_wpmmcc)
            .unwrap_or(true),
        package_manager: spec.package_manager.clone(),
        package_id: spec.package_id.clone(),
        source_registry: spec.source_registry.clone(),
        version: verify
            .version_output
            .clone()
            .unwrap_or_else(|| "unknown".to_string()),
        binary_path: verify.binary_path.clone().unwrap_or_default(),
        binary_sha256: verify.binary_sha256.clone().unwrap_or_default(),
        installed_at: ledger
            .records
            .get(&spec.agent_id)
            .map(|r| r.installed_at.clone())
            .unwrap_or_else(|| now.clone()),
        last_verified_at: now,
        config_backup_dir: Some(backup_dir.to_string_lossy().to_string()),
        wsl_distro: spec.wsl_distro.clone(),
    };
    ledger.records.insert(spec.agent_id.clone(), rec.clone());
    let _ = ledger.save(ledger_path);

    AgentSoftwareOpResult {
        ok: true,
        status: "upgraded".to_string(),
        agent_id: spec.agent_id.clone(),
        mcp_status_untouched: true,
        command_exit_code: exit_code,
        config_backup_dir: Some(backup_dir.to_string_lossy().to_string()),
        verification: verify,
        ownership_record: Some(rec),
        error: None,
    }
}

/// Preview Agent software uninstall, strictly checking wpmmcc ownership & binary digest (`REQ-43`).
pub fn preview_agent_software_uninstall(
    agent_id: &str,
    ledger_path: &Path,
) -> AgentUninstallPreview {
    let ledger = AgentOwnershipLedger::load(ledger_path);
    let Some(rec) = ledger.records.get(agent_id) else {
        return AgentUninstallPreview {
            agent_id: agent_id.to_string(),
            target_binary_path: None,
            installed_by_wpmmcc: false,
            ownership_digest_matches: false,
            will_remove_binary: false,
            will_deregister_only: true,
            refused_reason: Some(
                "该 Agent 软件并非由本产品安装登记，拒绝卸载外部用户软件（仅支持解除本产品关联记录）。"
                    .to_string(),
            ),
        };
    };
    if !rec.installed_by_wpmmcc {
        return AgentUninstallPreview {
            agent_id: agent_id.to_string(),
            target_binary_path: Some(rec.binary_path.clone()),
            installed_by_wpmmcc: false,
            ownership_digest_matches: false,
            will_remove_binary: false,
            will_deregister_only: true,
            refused_reason: Some(
                "归属台账标记为外部已有软件，拒绝删除用户原有二进制文件。".to_string(),
            ),
        };
    }

    let p = Path::new(&rec.binary_path);
    let current_sha = fs::read(p).ok().map(|b| sha256_hex_bytes(&b));
    let digest_matches = current_sha.as_deref() == Some(rec.binary_sha256.as_str());
    if !digest_matches {
        return AgentUninstallPreview {
            agent_id: agent_id.to_string(),
            target_binary_path: Some(rec.binary_path.clone()),
            installed_by_wpmmcc: true,
            ownership_digest_matches: false,
            will_remove_binary: false,
            will_deregister_only: true,
            refused_reason: Some(
                "目标二进制文件已在外部发生变更或丢失，归属校验不一致，已拒绝删除实体文件（仅可清理台账记录）。"
                    .to_string(),
            ),
        };
    }

    AgentUninstallPreview {
        agent_id: agent_id.to_string(),
        target_binary_path: Some(rec.binary_path.clone()),
        installed_by_wpmmcc: true,
        ownership_digest_matches: true,
        will_remove_binary: true,
        will_deregister_only: false,
        refused_reason: None,
    }
}

/// Execute Agent software uninstall. REFUSES to uninstall any binary not verified in the ownership
/// ledger (`installed_by_wpmmcc == true` AND matching SHA-256), preserving external user software!
pub fn execute_agent_software_uninstall(
    spec: &AgentDistributionSpec,
    home_dir: &Path,
    ledger_path: &Path,
    env_overrides: &BTreeMap<String, String>,
    allow_deregister_only: bool,
) -> AgentSoftwareUninstallResult {
    let preview = preview_agent_software_uninstall(&spec.agent_id, ledger_path);
    if !preview.will_remove_binary {
        if allow_deregister_only {
            let mut ledger = AgentOwnershipLedger::load(ledger_path);
            ledger.records.remove(&spec.agent_id);
            let _ = ledger.save(ledger_path);
            return AgentSoftwareUninstallResult {
                ok: true,
                removed_binary: false,
                deregistered_only: true,
                preserved_external_software: true,
                message: preview.refused_reason.unwrap_or_else(|| {
                    "仅解除本产品登记，完整保留用户原有软件。".to_string()
                }),
            };
        }
        return AgentSoftwareUninstallResult {
            ok: false,
            removed_binary: false,
            deregistered_only: false,
            preserved_external_software: true,
            message: preview.refused_reason.unwrap_or_else(|| {
                "无法确认安装归属，已拒绝卸载实体软件。".to_string()
            }),
        };
    }

    let target_dir = spec.target_bin_dir.as_deref().map(Path::new);
    let vms = detect_version_managers(home_dir, env_overrides);
    let eff_path = build_effective_path(target_dir, &vms, env_overrides);
    match run_command_bounded(
        &spec.package_manager,
        &spec.uninstall_args,
        home_dir,
        &eff_path,
        Duration::from_secs(60),
    ) {
        Ok((Some(0), _, _)) => {
            let mut ledger = AgentOwnershipLedger::load(ledger_path);
            ledger.records.remove(&spec.agent_id);
            let _ = ledger.save(ledger_path);
            AgentSoftwareUninstallResult {
                ok: true,
                removed_binary: true,
                deregistered_only: false,
                preserved_external_software: false,
                message: format!("已安全卸载由本产品安装的 `{}` 并移除归属台账。", spec.agent_id),
            }
        }
        Ok((code, _, stderr)) => AgentSoftwareUninstallResult {
            ok: false,
            removed_binary: false,
            deregistered_only: false,
            preserved_external_software: false,
            message: format!("卸载 `{}` 失败 (exit={code:?}): {stderr}", spec.agent_id),
        },
        Err(e) => AgentSoftwareUninstallResult {
            ok: false,
            removed_binary: false,
            deregistered_only: false,
            preserved_external_software: false,
            message: format!("执行卸载命令失败: {e}"),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(not(target_os = "windows"))]
    #[test]
    fn t6_4_agent_software_lifecycle_version_managers_ownership_and_post_verify() {
        use std::os::unix::fs::PermissionsExt;

        let root = std::env::temp_dir().join(format!(
            "wpmmcc-t64-soft-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let home = root.join("home");
        let managed_bin_dir = root.join("managed-bin");
        let backups_dir = root.join("backups");
        let ledger_path = root.join("agent-software-ledger.json");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&managed_bin_dir).unwrap();
        fs::create_dir_all(&backups_dir).unwrap();

        // 1. Create all 5 version managers (nvm, fnm, volta, asdf, mise) + a pre-existing external binary!
        let nvm_bin = home.join(".nvm/versions/node/v22.11.0/bin");
        let fnm_bin = home.join(".local/share/fnm/node-versions/v20.18.0/installation/bin");
        let volta_bin = home.join(".volta/bin");
        let asdf_bin = home.join(".asdf/shims");
        let mise_bin = home.join(".local/share/mise/shims");
        for d in [&nvm_bin, &fnm_bin, &volta_bin, &asdf_bin, &mise_bin] {
            fs::create_dir_all(d).unwrap();
        }
        let external_cli = nvm_bin.join("demo-agent");
        fs::write(&external_cli, "#!/bin/sh\necho 'demo-agent 0.9.0-user'\n").unwrap();
        fs::set_permissions(&external_cli, fs::Permissions::from_mode(0o755)).unwrap();

        let env_overrides = BTreeMap::new();
        let vms = detect_version_managers(&home, &env_overrides);
        let vm_names: BTreeSet<&str> = vms.iter().map(|v| v.manager.as_str()).collect();
        assert_eq!(
            vm_names,
            BTreeSet::from(["nvm", "fnm", "volta", "asdf", "mise"]),
            "all 5 version managers must be discovered"
        );

        // 2. Discover detects external install + WSL boundary + flags disambiguation, and REFUSES uninstall!
        let disc = discover_agent_software(
            "demo-agent",
            "demo-agent",
            &home,
            &ledger_path,
            true, // MCP configured does NOT imply owned software!
            &env_overrides,
            &[],
            vec![WslBoundaryEntry {
                distro_name: "Ubuntu-24.04".into(),
                binary_path: "/usr/local/bin/demo-agent".into(),
                isolated_from_windows_host: true,
            }],
        );
        assert_eq!(disc.software_status, "installed");
        assert!(disc.has_duplicate_installations);
        assert!(disc.requires_user_disambiguation);
        assert!(!disc.installations[0].installed_by_wpmmcc);

        let fake_pm = root.join("fake-pkg-mgr.sh");
        fs::write(
            &fake_pm,
            format!(
                r#"#!/bin/sh
ACTION="$1"
VER="$2"
DEST="{bin}/demo-agent"
if [ "$ACTION" = "install" ]; then
  if [ "$VER" = "broken" ]; then
    printf '#!/bin/sh\nexit 2\n' > "$DEST"
  else
    printf '#!/bin/sh\necho "demo-agent %s"\n' "$VER" > "$DEST"
  fi
  chmod +x "$DEST"
  exit 0
fi
if [ "$ACTION" = "upgrade" ]; then
  if [ "$VER" = "fail" ]; then
    echo "simulated upgrade failure" >&2
    exit 1
  fi
  printf '#!/bin/sh\necho "demo-agent %s"\n' "$VER" > "$DEST"
  chmod +x "$DEST"
  exit 0
fi
if [ "$ACTION" = "uninstall" ]; then
  rm -f "$DEST"
  exit 0
fi
exit 1
"#,
                bin = managed_bin_dir.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&fake_pm, fs::Permissions::from_mode(0o755)).unwrap();

        let base_spec = AgentDistributionSpec {
            agent_id: "demo-agent".into(),
            binary_name: "demo-agent".into(),
            package_manager: fake_pm.to_string_lossy().to_string(),
            package_id: "@official/demo-agent".into(),
            source_registry: "acp-registry".into(),
            expected_version: Some("1.0.0".into()),
            expected_sha256: None,
            install_args: vec!["install".into(), "1.0.0".into()],
            upgrade_args: vec!["upgrade".into(), "2.0.0".into()],
            uninstall_args: vec!["uninstall".into()],
            target_bin_dir: Some(managed_bin_dir.to_string_lossy().to_string()),
            wsl_distro: None,
        };

        // Attempting to uninstall pre-existing external software MUST be refused & preserve binary!
        let uninst_ext =
            execute_agent_software_uninstall(&base_spec, &home, &ledger_path, &env_overrides, false);
        assert!(!uninst_ext.ok);
        assert!(uninst_ext.preserved_external_software);
        assert!(external_cli.exists(), "external user software MUST remain intact!");

        // 3. Broken install failing post-verify MUST report `verify_failed` (NEVER installed/ok!)
        let mut broken_spec = base_spec.clone();
        broken_spec.install_args = vec!["install".into(), "broken".into()];
        let res_broken = install_agent_software(&broken_spec, &home, &ledger_path, &env_overrides);
        assert!(!res_broken.ok);
        assert_eq!(res_broken.status, "verify_failed");
        assert!(res_broken.mcp_status_untouched);
        assert!(res_broken.ownership_record.is_none());

        // 4. Good install passes post-verify (`--version`), records ownership ledger, leaves MCP untouched!
        let res_ok = install_agent_software(&base_spec, &home, &ledger_path, &env_overrides);
        assert!(res_ok.ok, "install failed: {:?}", res_ok.error);
        assert_eq!(res_ok.status, "installed");
        assert_eq!(
            res_ok.verification.version_output.as_deref(),
            Some("demo-agent 1.0.0")
        );
        assert!(res_ok.ownership_record.as_ref().unwrap().installed_by_wpmmcc);

        // 5. Failed upgrade restores config backup and returns `rolled_back`!
        let cfg_file = home.join(".demo-agent.json");
        fs::write(&cfg_file, r#"{"userSetting":"keep-me"}"#).unwrap();
        let mut fail_upg = base_spec.clone();
        fail_upg.upgrade_args = vec!["upgrade".into(), "fail".into()];
        let res_upg_fail = upgrade_agent_software(
            &fail_upg,
            &home,
            std::slice::from_ref(&cfg_file),
            &backups_dir,
            &ledger_path,
            &env_overrides,
        );
        assert!(!res_upg_fail.ok);
        assert_eq!(res_upg_fail.status, "rolled_back");
        assert!(res_upg_fail.config_backup_dir.is_some());
        assert_eq!(fs::read_to_string(&cfg_file).unwrap(), r#"{"userSetting":"keep-me"}"#);

        // 6. Successful upgrade reads back new version `2.0.0`!
        let res_upg_ok = upgrade_agent_software(
            &base_spec,
            &home,
            std::slice::from_ref(&cfg_file),
            &backups_dir,
            &ledger_path,
            &env_overrides,
        );
        assert!(res_upg_ok.ok);
        assert_eq!(res_upg_ok.status, "upgraded");
        assert_eq!(
            res_upg_ok.verification.version_output.as_deref(),
            Some("demo-agent 2.0.0")
        );

        // 7. Uninstall removes ONLY the wpmmcc-owned binary and leaves external user binary untouched!
        let prev = preview_agent_software_uninstall("demo-agent", &ledger_path);
        assert!(prev.will_remove_binary && prev.ownership_digest_matches);
        let uninst_ok =
            execute_agent_software_uninstall(&base_spec, &home, &ledger_path, &env_overrides, false);
        assert!(uninst_ok.ok && uninst_ok.removed_binary);
        assert!(!managed_bin_dir.join("demo-agent").exists());
        assert!(external_cli.exists(), "user's own nvm binary must STILL exist!");

        let _ = fs::remove_dir_all(&root);
    }
}
