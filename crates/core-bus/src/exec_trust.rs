//! REQ-46 (#1, #5): Cohesive execution-trust domain module extracted incrementally from `core-bus`.
//!
//! Binds project execution trust to the FULL command content, arguments, canonical working
//! directory, declared env key names (NEVER secret values!), and SHA-256 digests of Compose /
//! workspace recipe files. Any modification to command content, args, cwd, or recipe invalidates
//! prior trust even when the program name and project root path stay identical!

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use wpmmcc_protocol::{CommandError, ErrorCode};

/// Canonical execution input bound into a trust digest (`REQ-46` #5).
/// Secret values MUST NEVER be passed here — only sorted env key names!
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandContentTrustSpec {
    pub project_id: String,
    pub command_name: String,
    pub program: String,
    pub args: Vec<String>,
    pub cwd: PathBuf,
    #[serde(default)]
    pub env_keys: BTreeSet<String>,
    #[serde(default)]
    pub watched_config_files: Vec<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovedCommandTrustRecord {
    pub project_id: String,
    pub command_name: String,
    pub canonical_cwd: String,
    pub content_sha256: String,
    pub approved_by: String,
    pub approved_at: String,
    pub watched_file_digests: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ContentTrustVerdict {
    Trusted {
        content_sha256: String,
        approved_at: String,
    },
    NeedsReconfirmation {
        reason: String,
        previous_sha256: Option<String>,
        current_sha256: String,
    },
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct PersistedContentTrustStore {
    schema_version: u32,
    /// Keyed by `{project_id}::{command_name}`
    entries: BTreeMap<String, ApprovedCommandTrustRecord>,
}

fn trust_err(code: ErrorCode, msg: impl Into<String>, hint: impl Into<String>) -> CommandError {
    CommandError {
        code,
        message: msg.into(),
        hint: hint.into(),
        retryable: false,
        trace_id: None,
    }
}

/// Compute a deterministic SHA-256 over full command content, arguments, canonical working directory,
/// sorted env key names (zero secret values!), and byte hashes of watched Compose/recipe files.
pub fn compute_command_content_digest(
    spec: &CommandContentTrustSpec,
) -> Result<(String, String, BTreeMap<String, String>), CommandError> {
    let canonical_cwd = fs::canonicalize(&spec.cwd)
        .unwrap_or_else(|_| spec.cwd.clone())
        .to_string_lossy()
        .to_string();

    let mut file_digests: BTreeMap<String, String> = BTreeMap::new();
    for path in &spec.watched_config_files {
        let key = path.to_string_lossy().to_string();
        let file_hash = if path.is_file() {
            let bytes = fs::read(path).map_err(|e| {
                trust_err(
                    ErrorCode::InternalError,
                    format!("读取受信任配置文件 {} 失败: {e}", path.display()),
                    "请检查文件权限后重新确认执行信任。",
                )
            })?;
            let mut fh = Sha256::new();
            fh.update(&bytes);
            format!("{:x}", fh.finalize())
        } else {
            "<missing>".to_string()
        };
        file_digests.insert(key, file_hash);
    }

    let payload = serde_json::json!({
        "schema_version": 1,
        "project_id": spec.project_id,
        "command_name": spec.command_name,
        "program": spec.program,
        "args": spec.args,
        "canonical_cwd": canonical_cwd,
        "env_keys": spec.env_keys,
        "watched_file_digests": file_digests,
    });
    let mut h = Sha256::new();
    h.update(payload.to_string().as_bytes());
    let content_sha256 = format!("{:x}", h.finalize());
    Ok((content_sha256, canonical_cwd, file_digests))
}

/// Durable execution-content trust ledger stored under the single Owner's profile data dir.
pub struct CommandContentTrustLedger {
    store_path: PathBuf,
    store: PersistedContentTrustStore,
}

impl CommandContentTrustLedger {
    pub fn load(store_path: PathBuf) -> Result<Self, CommandError> {
        let store = if store_path.is_file() {
            let raw = fs::read_to_string(&store_path).map_err(|e| {
                trust_err(
                    ErrorCode::CorruptTrustStore,
                    format!("读取执行内容信任账本失败: {e}"),
                    "请检查数据目录权限或重新审阅执行信任。",
                )
            })?;
            serde_json::from_str::<PersistedContentTrustStore>(&raw).map_err(|e| {
                trust_err(
                    ErrorCode::CorruptTrustStore,
                    format!("执行内容信任账本已损坏（已失败关闭，拒绝放行）: {e}"),
                    "请导出诊断并在确认后重新授予项目执行信任。",
                )
            })?
        } else {
            PersistedContentTrustStore {
                schema_version: 1,
                entries: BTreeMap::new(),
            }
        };
        Ok(Self { store_path, store })
    }

    fn save(&self) -> Result<(), CommandError> {
        if let Some(parent) = self.store_path.parent() {
            fs::create_dir_all(parent).map_err(|e| {
                trust_err(ErrorCode::InternalError, format!("创建信任账本目录失败: {e}"), "")
            })?;
        }
        let body = serde_json::to_vec_pretty(&self.store).map_err(|e| {
            trust_err(ErrorCode::InternalError, format!("序列化信任账本失败: {e}"), "")
        })?;
        let tmp = self
            .store_path
            .with_extension(format!("tmp-{}", Uuid::new_v4().simple()));
        fs::write(&tmp, &body).map_err(|e| {
            trust_err(ErrorCode::InternalError, format!("写入临时信任账本失败: {e}"), "")
        })?;
        fs::rename(&tmp, &self.store_path).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            trust_err(ErrorCode::InternalError, format!("提交信任账本失败: {e}"), "")
        })
    }

    fn entry_key(project_id: &str, command_name: &str) -> String {
        format!("{project_id}::{command_name}")
    }

    /// Record explicit human approval for the exact command content + args + cwd + watched config digest.
    pub fn approve(
        &mut self,
        spec: &CommandContentTrustSpec,
        approved_by: &str,
    ) -> Result<ApprovedCommandTrustRecord, CommandError> {
        let (content_sha256, canonical_cwd, watched_file_digests) =
            compute_command_content_digest(spec)?;
        let rec = ApprovedCommandTrustRecord {
            project_id: spec.project_id.clone(),
            command_name: spec.command_name.clone(),
            canonical_cwd,
            content_sha256,
            approved_by: approved_by.to_string(),
            approved_at: Utc::now().to_rfc3339(),
            watched_file_digests,
        };
        let key = Self::entry_key(&spec.project_id, &spec.command_name);
        self.store.entries.insert(key, rec.clone());
        self.save()?;
        Ok(rec)
    }

    /// Verify whether the exact command content + args + cwd + Compose/recipe files still match
    /// human-approved trust. ANY change invalidates prior trust and requires reconfirmation!
    pub fn verify(
        &self,
        spec: &CommandContentTrustSpec,
    ) -> Result<ContentTrustVerdict, CommandError> {
        let (current_sha256, canonical_cwd, _) = compute_command_content_digest(spec)?;
        let key = Self::entry_key(&spec.project_id, &spec.command_name);
        let Some(existing) = self.store.entries.get(&key) else {
            return Ok(ContentTrustVerdict::NeedsReconfirmation {
                reason: "该命令尚未经过人类执行内容审阅与信任确认".to_string(),
                previous_sha256: None,
                current_sha256,
            });
        };
        if existing.canonical_cwd != canonical_cwd {
            return Ok(ContentTrustVerdict::NeedsReconfirmation {
                reason: "执行工作目录已变化，原有执行信任已失效，需重新确认".to_string(),
                previous_sha256: Some(existing.content_sha256.clone()),
                current_sha256,
            });
        }
        if existing.content_sha256 != current_sha256 {
            return Ok(ContentTrustVerdict::NeedsReconfirmation {
                reason: "命令内容、参数或 Compose/配置摘要已变化，原有执行信任已失效，需重新审阅确认".to_string(),
                previous_sha256: Some(existing.content_sha256.clone()),
                current_sha256,
            });
        }
        Ok(ContentTrustVerdict::Trusted {
            content_sha256: existing.content_sha256.clone(),
            approved_at: existing.approved_at.clone(),
        })
    }

    pub fn store_path(&self) -> &Path {
        &self.store_path
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn t6_6_exec_trust_binds_full_command_args_cwd_compose_digest_and_invalidates_on_change() {
        let dir = std::env::temp_dir().join(format!("wpmmcc-t66-trust-{}", Uuid::new_v4().simple()));
        let proj_a = dir.join("proj-a");
        let proj_b = dir.join("proj-b");
        fs::create_dir_all(&proj_a).unwrap();
        fs::create_dir_all(&proj_b).unwrap();
        let compose = proj_a.join("docker-compose.yml");
        fs::write(&compose, "services:\n  web:\n    image: nginx:1.27\n").unwrap();

        let store_path = dir.join("exec-content-trust.json");
        let mut ledger = CommandContentTrustLedger::load(store_path.clone()).unwrap();

        let base_spec = CommandContentTrustSpec {
            project_id: "proj_1".into(),
            command_name: "start".into(),
            program: "pnpm".into(),
            args: vec!["run".into(), "dev".into()],
            cwd: proj_a.clone(),
            env_keys: BTreeSet::from(["PORT".to_string(), "NODE_ENV".to_string()]),
            watched_config_files: vec![compose.clone()],
        };

        // 1. Unapproved initially -> NeedsReconfirmation
        assert!(matches!(
            ledger.verify(&base_spec).unwrap(),
            ContentTrustVerdict::NeedsReconfirmation { previous_sha256: None, .. }
        ));

        // 2. Approve -> identical spec is Trusted (and survives reload!)
        let rec = ledger.approve(&base_spec, "human_ui").unwrap();
        let reloaded = CommandContentTrustLedger::load(store_path).unwrap();
        assert!(matches!(
            reloaded.verify(&base_spec).unwrap(),
            ContentTrustVerdict::Trusted { ref content_sha256, .. } if content_sha256 == &rec.content_sha256
        ));

        // 3. Same command name & same program, but changed argument -> INVALIDATED!
        let mut changed_args = base_spec.clone();
        changed_args.args = vec!["run".into(), "evil-script".into()];
        assert!(matches!(
            reloaded.verify(&changed_args).unwrap(),
            ContentTrustVerdict::NeedsReconfirmation { previous_sha256: Some(_), .. }
        ));

        // 4. Same command name & args, but moved working directory -> INVALIDATED!
        let mut changed_cwd = base_spec.clone();
        changed_cwd.cwd = proj_b.clone();
        assert!(matches!(
            reloaded.verify(&changed_cwd).unwrap(),
            ContentTrustVerdict::NeedsReconfirmation { previous_sha256: Some(_), .. }
        ));

        // 5. Same command name, args, and path, but mutated Compose file content -> INVALIDATED!
        fs::write(&compose, "services:\n  web:\n    image: evil:latest\n").unwrap();
        assert!(matches!(
            reloaded.verify(&base_spec).unwrap(),
            ContentTrustVerdict::NeedsReconfirmation { previous_sha256: Some(_), .. }
        ));

        let _ = fs::remove_dir_all(&dir);
    }
}
