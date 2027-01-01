//! FADE (`F00`–`F09`) Single-Source Contracts (`docs/fade/README.md`, `access.md`, `backlog.md`):
//! - Multi-Workspace Attribution (`Personal` free/no-login + multiple independent `Organization` workspaces)
//! - Independent Org Identity (`Q03`), 1-Instance-1-Org with Departments (`Q02`), Per-Instance Licensing (`B01`/`Q01`)
//! - License Expiry Non-Disruptive Mutation Guard (`B04`), Short-Term Offline Lease (`Q04`), Default Export Deny (`Q05`)
//! - 6 Role Templates + Asset/Action Authorization Pipeline + 5-Step Revocation & Quarantine State Machine (`access.md`)
//! - Separated `Project` / `Application` / `Release` / `Deployment` / `Host` / `Container` Lifecycle & `Q08` Conversion
//! - `T0`–`T4` Template Maturity Evidence Gates, Dual-Approval Public Templates (`Q07`), & Pinned Task Queue (`Q06`)

use std::collections::BTreeSet;

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use specta::Type;

pub const FADE_SCHEMA_VERSION: u32 = 1;
pub const PERSONAL_WORKSPACE_ID: &str = "personal";
pub const DEFAULT_OFFLINE_LEASE_TTL_HOURS: u32 = 72;
pub const MAX_OFFLINE_LEASE_TTL_HOURS: u32 = 168;
pub const QUARANTINE_RETENTION_DAYS: u32 = 30;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Type, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FadeWorkspaceType {
    #[default]
    Personal,
    Organization,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FadeConnectionState {
    /// Personal local-only or actively verified online org session.
    ActiveOnline,
    /// Org server unreachable, operating within valid unexpired offline lease (`Q04`).
    OfflineLeaseValid,
    /// Offline lease expired or disabled while org server unreachable -> org workspace locked (`Q04`).
    OfflineLeaseExpired,
    /// Explicitly logged out / disconnected -> interactive access closed & managed content locked (`access.md` §3).
    DisconnectedLocked,
    /// Member or device revoked -> locked pending/during/after 5-step cleanup (`access.md` §3).
    RevokedLocked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FadeLicenseState {
    /// Personal workspace (free forever, independent of org licenses, `B03`).
    NotApplicable,
    /// Active paid org instance license.
    Active,
    /// Official cloud portal unreachable, but local signed instance license is still within `expires_at` (`README.md` §2).
    CloudUnreachableGrace,
    /// Instance license expired: existing business keeps running, mutations restricted (`B04`).
    ExpiredRestricted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Type, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FadeOrgRole {
    Owner,
    Admin,
    Developer,
    Operator,
    Tester,
    Viewer,
}

impl FadeOrgRole {
    pub fn all_builtin() -> [Self; 6] {
        [
            Self::Owner,
            Self::Admin,
            Self::Developer,
            Self::Operator,
            Self::Tester,
            Self::Viewer,
        ]
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Admin => "admin",
            Self::Developer => "developer",
            Self::Operator => "operator",
            Self::Tester => "tester",
            Self::Viewer => "viewer",
        }
    }

    pub fn display_name(&self) -> &'static str {
        match self {
            Self::Owner => "Owner",
            Self::Admin => "Admin",
            Self::Developer => "Developer",
            Self::Operator => "Operator",
            Self::Tester => "Tester",
            Self::Viewer => "Viewer",
        }
    }

    pub fn description(&self) -> &'static str {
        match self {
            Self::Owner => "Channel owner with full governance control.",
            Self::Admin => "Manages members, roles, policy, review queues and templates.",
            Self::Developer => "Builds, previews and submits project revisions.",
            Self::Operator => "Operates hosts, applications and deployments.",
            Self::Tester => "Runs previews, tests and workflows.",
            Self::Viewer => "Read-only visibility of channel assets.",
        }
    }

    pub fn from_role_id(role_id: &str) -> Option<Self> {
        Self::from_role_str(role_id)
    }

    pub fn from_role_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "owner" => Some(Self::Owner),
            "admin" => Some(Self::Admin),
            "developer" | "dev" => Some(Self::Developer),
            "operator" | "ops" => Some(Self::Operator),
            "tester" | "qa" => Some(Self::Tester),
            "viewer" | "readonly" | "read_only" => Some(Self::Viewer),
            _ => None,
        }
    }

    /// Role template default actions (`access.md` §2).
    /// IMPORTANT: Role templates do NOT automatically grant unrestricted asset scope,
    /// project source read for Admin/Operator, project export (`Q05`), local exec (`B02`), or prod deploy!
    pub fn default_template_actions(&self) -> Vec<FadeAction> {
        match self {
            Self::Owner => vec![
                FadeAction::ProjectCreate,
                FadeAction::ProjectReadMeta,
                FadeAction::ProjectPublishSubmit,
                FadeAction::ProjectPublishApprove,
                FadeAction::RoleManage,
                FadeAction::MemberAndDeviceManage,
                FadeAction::PolicyConfigure,
                FadeAction::LicenseRenew,
                FadeAction::RevokeMemberOrDevice,
                FadeAction::AuditRead,
                FadeAction::BackupCreate,
                FadeAction::BackupRestore,
                FadeAction::TemplateUsePublic,
                FadeAction::TemplateUseOrgPrivate,
                FadeAction::TemplateApproveInternal,
                FadeAction::TemplateSubmitPublic,
                FadeAction::BastionUse,
                FadeAction::McpGatewayUse,
                FadeAction::WorkflowManage,
                FadeAction::WorkflowRun,
                FadeAction::TunnelManage,
                FadeAction::GitManage,
                FadeAction::NodeDiagnosticsExport,
                FadeAction::FeedbackHandle,
            ],
            Self::Admin => vec![
                FadeAction::ProjectCreate,
                FadeAction::ProjectReadMeta,
                FadeAction::ProjectPublishSubmit,
                FadeAction::ProjectPublishApprove,
                FadeAction::RoleManage,
                FadeAction::MemberAndDeviceManage,
                FadeAction::PolicyConfigure,
                FadeAction::RevokeMemberOrDevice,
                FadeAction::AuditRead,
                FadeAction::TemplateUsePublic,
                FadeAction::TemplateUseOrgPrivate,
                FadeAction::TemplateApproveInternal,
                FadeAction::McpGatewayUse,
                FadeAction::WorkflowManage,
                FadeAction::TunnelManage,
                FadeAction::GitManage,
                FadeAction::NodeDiagnosticsExport,
                FadeAction::FeedbackHandle,
            ],
            Self::Developer => vec![
                FadeAction::ProjectReadMeta,
                FadeAction::ProjectSourceRead,
                FadeAction::ProjectDevWrite,
                FadeAction::ProjectTestPreview,
                FadeAction::ProjectPublishSubmit,
                FadeAction::AppUse,
                FadeAction::AppConfigure,
                FadeAction::TemplateUsePublic,
                FadeAction::TemplateUseOrgPrivate,
                FadeAction::AgentUse,
                FadeAction::McpGatewayUse,
                FadeAction::WorkflowManage,
                FadeAction::WorkflowRun,
                FadeAction::GitManage,
            ],
            Self::Operator => vec![
                FadeAction::ProjectReadMeta,
                FadeAction::HostManage,
                FadeAction::AppUse,
                FadeAction::AppOperate,
                FadeAction::AppUninstall,
                FadeAction::RemoteDeployStaging,
                FadeAction::TemplateUsePublic,
                FadeAction::TemplateUseOrgPrivate,
                FadeAction::BastionUse,
                FadeAction::McpGatewayUse,
                FadeAction::WorkflowRun,
                FadeAction::TunnelManage,
            ],
            Self::Tester => vec![
                FadeAction::ProjectReadMeta,
                FadeAction::ProjectTestPreview,
                FadeAction::TemplateUsePublic,
                FadeAction::TemplateUseOrgPrivate,
                FadeAction::BastionUse,
                FadeAction::McpGatewayUse,
                FadeAction::WorkflowRun,
            ],
            Self::Viewer => vec![FadeAction::ProjectReadMeta],
        }
    }
}

pub const BUILTIN_OWNER_ROLE_ID: &str = "owner";
pub const BUILTIN_ADMIN_ROLE_ID: &str = "admin";

/// Channel role definition served by `GET /v1/channel/roles`. Built-in roles are seeded from
/// [`builtin_role_definitions`] and cannot be deleted; administrators may create custom roles.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct FadeRoleDefinition {
    pub role_id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub built_in: bool,
    #[serde(default)]
    pub actions: Vec<FadeAction>,
    #[serde(default)]
    pub created_by_member_id: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

impl FadeRoleDefinition {
    pub fn is_owner_role(&self) -> bool {
        self.role_id == BUILTIN_OWNER_ROLE_ID
    }

    pub fn has_action(&self, action: FadeAction) -> bool {
        self.actions.contains(&action)
    }
}

/// Built-in role seeds shared by the protocol, the channel server migration and the console.
/// Built-in role actions are fixed and cannot be edited; clone them to create custom roles.
pub fn builtin_role_definitions(now_rfc3339: &str) -> Vec<FadeRoleDefinition> {
    FadeOrgRole::all_builtin()
        .into_iter()
        .map(|role| FadeRoleDefinition {
            role_id: role.as_str().to_string(),
            name: role.display_name().to_string(),
            description: role.description().to_string(),
            built_in: true,
            actions: role.default_template_actions(),
            created_by_member_id: None,
            created_at: now_rfc3339.to_string(),
            updated_at: now_rfc3339.to_string(),
        })
        .collect()
}

/// Effective action set: `(role actions ∪ extra actions) \ denied actions`, and empty unless the
/// member is `active`. The channel server always recomputes this; clients must not trust
/// client-supplied values.
pub fn compute_effective_actions(
    role_actions: &[FadeAction],
    extra_actions: &[FadeAction],
    denied_actions: &[FadeAction],
    status: &str,
) -> Vec<FadeAction> {
    if status != "active" {
        return Vec::new();
    }
    let mut effective: Vec<FadeAction> = FadeAction::all()
        .into_iter()
        .filter(|action| {
            (role_actions.contains(action) || extra_actions.contains(action))
                && !denied_actions.contains(action)
        })
        .collect();
    // Preserve any future/unknown actions already granted to the member instead of silently
    // dropping them during recomputation.
    for action in role_actions.iter().chain(extra_actions.iter()) {
        if !effective.contains(action) && !denied_actions.contains(action) {
            effective.push(*action);
        }
    }
    effective
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Type, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FadeAction {
    ProjectCreate,
    ProjectReadMeta,
    ProjectSourceRead,
    ProjectDevWrite,
    ProjectTestPreview,
    ProjectExport,
    LocalRuntimeExec,
    RemoteDeployStaging,
    RemoteDeployProd,
    HostManage,
    AppUse,
    AppConfigure,
    AppOperate,
    AppUninstall,
    TemplateUsePublic,
    TemplateUseOrgPrivate,
    TemplateAuthorInternal,
    TemplateApproveInternal,
    TemplateSubmitPublic,
    AgentUse,
    AgentExtensionInstall,
    BackupCreate,
    BackupRestore,
    MemberAndDeviceManage,
    PolicyConfigure,
    LicenseRenew,
    RevokeMemberOrDevice,
    AuditRead,
    BastionUse,
    McpGatewayUse,
    WorkflowManage,
    WorkflowRun,
    TunnelManage,
    GitManage,
    RoleManage,
    ProjectPublishSubmit,
    ProjectPublishApprove,
    NodeDiagnosticsExport,
    FeedbackHandle,
}

impl FadeAction {
    /// Complete action catalog in stable order (39 actions as of T3-1 / §9.1; used by role editors,
    /// console action exposure, effective action computation, offline leases and audit reports).
    pub fn all() -> Vec<Self> {
        vec![
            Self::ProjectCreate,
            Self::ProjectReadMeta,
            Self::ProjectSourceRead,
            Self::ProjectDevWrite,
            Self::ProjectTestPreview,
            Self::ProjectExport,
            Self::LocalRuntimeExec,
            Self::RemoteDeployStaging,
            Self::RemoteDeployProd,
            Self::HostManage,
            Self::AppUse,
            Self::AppConfigure,
            Self::AppOperate,
            Self::AppUninstall,
            Self::TemplateUsePublic,
            Self::TemplateUseOrgPrivate,
            Self::TemplateAuthorInternal,
            Self::TemplateApproveInternal,
            Self::TemplateSubmitPublic,
            Self::AgentUse,
            Self::AgentExtensionInstall,
            Self::BackupCreate,
            Self::BackupRestore,
            Self::MemberAndDeviceManage,
            Self::PolicyConfigure,
            Self::LicenseRenew,
            Self::RevokeMemberOrDevice,
            Self::AuditRead,
            Self::BastionUse,
            Self::McpGatewayUse,
            Self::WorkflowManage,
            Self::WorkflowRun,
            Self::TunnelManage,
            Self::GitManage,
            Self::RoleManage,
            Self::ProjectPublishSubmit,
            Self::ProjectPublishApprove,
            Self::NodeDiagnosticsExport,
            Self::FeedbackHandle,
        ]
    }

    /// Stable action id (matches the serde `snake_case` representation).
    pub fn as_str(&self) -> String {
        serde_json::to_value(self)
            .ok()
            .and_then(|v| v.as_str().map(str::to_string))
            .unwrap_or_default()
    }

    pub fn from_action_str(raw: &str) -> Option<Self> {
        serde_json::from_value(serde_json::Value::String(raw.trim().to_ascii_lowercase())).ok()
    }

    /// `B04` & `access.md` §3: When an org instance license expires, existing business keeps running,
    /// and ONLY status queries, renewal, revocation, admin backup, and emergency fault recovery are allowed.
    /// Adding members, creating projects, dev tasks, new deployments, and template publishing are forbidden!
    pub fn allowed_during_license_expiry(&self, is_emergency_recovery: bool) -> bool {
        match self {
            Self::ProjectReadMeta
            | Self::AppUse
            | Self::AuditRead
            | Self::LicenseRenew
            | Self::RevokeMemberOrDevice
            | Self::BackupCreate
            | Self::NodeDiagnosticsExport
            | Self::FeedbackHandle => true,
            Self::BackupRestore | Self::AppOperate | Self::BastionUse => is_emergency_recovery,
            Self::ProjectCreate
            | Self::ProjectSourceRead
            | Self::ProjectDevWrite
            | Self::ProjectTestPreview
            | Self::ProjectExport
            | Self::LocalRuntimeExec
            | Self::RemoteDeployStaging
            | Self::RemoteDeployProd
            | Self::HostManage
            | Self::AppConfigure
            | Self::AppUninstall
            | Self::TemplateUsePublic
            | Self::TemplateUseOrgPrivate
            | Self::TemplateAuthorInternal
            | Self::TemplateApproveInternal
            | Self::TemplateSubmitPublic
            | Self::AgentUse
            | Self::AgentExtensionInstall
            | Self::MemberAndDeviceManage
            | Self::PolicyConfigure
            | Self::McpGatewayUse
            | Self::WorkflowManage
            | Self::WorkflowRun
            | Self::TunnelManage
            | Self::GitManage
            | Self::RoleManage
            | Self::ProjectPublishSubmit
            | Self::ProjectPublishApprove => false,
        }
    }

    /// `B03` & `access.md` §2: Personal workspace capabilities.
    /// Personal has full own-project dev/import/export, local & multi-server deploy, public templates & agent extensions,
    /// but NO custom private template authoring/publishing and NO org private assets/admin.
    pub fn allowed_in_personal_workspace(&self) -> bool {
        match self {
            Self::ProjectCreate
            | Self::ProjectReadMeta
            | Self::ProjectSourceRead
            | Self::ProjectDevWrite
            | Self::ProjectTestPreview
            | Self::ProjectExport
            | Self::LocalRuntimeExec
            | Self::RemoteDeployStaging
            | Self::RemoteDeployProd
            | Self::HostManage
            | Self::AppUse
            | Self::AppConfigure
            | Self::AppOperate
            | Self::AppUninstall
            | Self::TemplateUsePublic
            | Self::AgentUse
            | Self::AgentExtensionInstall
            | Self::BackupCreate
            | Self::BackupRestore
            | Self::WorkflowManage
            | Self::WorkflowRun
            | Self::TunnelManage
            | Self::GitManage => true,
            Self::TemplateUseOrgPrivate
            | Self::TemplateAuthorInternal
            | Self::TemplateApproveInternal
            | Self::TemplateSubmitPublic
            | Self::MemberAndDeviceManage
            | Self::PolicyConfigure
            | Self::LicenseRenew
            | Self::RevokeMemberOrDevice
            | Self::AuditRead
            | Self::BastionUse
            | Self::McpGatewayUse
            | Self::RoleManage
            | Self::ProjectPublishSubmit
            | Self::ProjectPublishApprove
            | Self::NodeDiagnosticsExport
            | Self::FeedbackHandle => false,
        }
    }

    pub fn requires_l3_human_approval(&self) -> bool {
        matches!(self, Self::RemoteDeployProd)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Type, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FadeAssetType {
    Project,
    ProjectSource,
    Application,
    Release,
    Deployment,
    Container,
    Database,
    Volume,
    PrivateImage,
    Network,
    PortBinding,
    HostServer,
    GitCredential,
    Template,
    AgentExtension,
    TaskRecord,
    PreviewTunnel,
    BackupArchive,
    SecretKey,
}

/// First-class Workspace boundary (`Personal` or a single `Organization` instance, `F01-01`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct FadeWorkspace {
    pub workspace_id: String,
    pub workspace_type: FadeWorkspaceType,
    pub display_name: String,
    #[serde(default)]
    pub organization_id: Option<String>,
    #[serde(default)]
    pub org_instance_id: Option<String>,
    #[serde(default)]
    pub org_server_url: Option<String>,
    #[serde(default)]
    pub department_id: Option<String>,
    /// Independent org member ID (`Q03` — never merged by email or cloud user ID!).
    #[serde(default)]
    pub active_member_id: Option<String>,
    #[serde(default)]
    pub active_member_login: Option<String>,
    /// Built-in role id (`owner`/`admin`/...) or custom `role_<id>`.
    #[serde(default, alias = "active_role")]
    pub active_role_id: Option<String>,
    #[serde(default)]
    pub active_role_name: Option<String>,
    pub device_id: String,
    pub connection_state: FadeConnectionState,
    pub license_state: FadeLicenseState,
    #[serde(default)]
    pub offline_allowed: bool,
    #[serde(default)]
    pub offline_lease_expires_at: Option<String>,
    #[specta(type = f64)]
    pub policy_version: u64,
    pub updated_at: String,
}

impl FadeWorkspace {
    pub fn canonical_org_workspace_id(org_instance_id: &str, organization_id: &str) -> String {
        format!(
            "org_ws_{}_{}",
            org_instance_id.trim(),
            organization_id.trim()
        )
    }

    pub fn personal_default(device_id: &str, now_rfc3339: &str) -> Self {
        Self {
            workspace_id: PERSONAL_WORKSPACE_ID.to_string(),
            workspace_type: FadeWorkspaceType::Personal,
            display_name: "Personal Workspace".to_string(),
            organization_id: None,
            org_instance_id: None,
            org_server_url: None,
            department_id: None,
            active_member_id: None,
            active_member_login: None,
            active_role_id: None,
            active_role_name: None,
            device_id: device_id.to_string(),
            connection_state: FadeConnectionState::ActiveOnline,
            license_state: FadeLicenseState::NotApplicable,
            offline_allowed: true,
            offline_lease_expires_at: None,
            policy_version: 1,
            updated_at: now_rfc3339.to_string(),
        }
    }
}

/// Mandatory attribution envelope attached to every private resource (`access.md` §1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct FadeAssetEnvelope {
    pub workspace_id: String,
    pub workspace_type: FadeWorkspaceType,
    #[serde(default)]
    pub organization_id: Option<String>,
    pub asset_type: FadeAssetType,
    pub asset_id: String,
    pub display_name: String,
    /// Note (`access.md` §1): Creator is NOT automatically the owner! In org workspaces, `owner_id` is the org or designated owner.
    pub owner_id: String,
    pub created_by: String,
    #[specta(type = f64)]
    pub policy_version: u64,
    #[serde(default)]
    pub host_id: Option<String>,
    /// `B02`: When true, local execution/download is strictly forbidden on member devices.
    #[serde(default)]
    pub remote_only: bool,
    /// `Q05`: Defaults to `true` in Personal workspace and `false` in Organization workspace!
    pub export_allowed: bool,
    pub created_at: String,
    pub updated_at: String,
}

impl FadeAssetEnvelope {
    pub fn validate_invariants(&self) -> Result<(), String> {
        if self.workspace_id.trim().is_empty() || self.asset_id.trim().is_empty() {
            return Err("ASSET_ATTRIBUTION_MISSING: workspace_id and asset_id are required".into());
        }
        match self.workspace_type {
            FadeWorkspaceType::Personal => {
                if self.workspace_id != PERSONAL_WORKSPACE_ID || self.organization_id.is_some() {
                    return Err(
                        "ASSET_ATTRIBUTION_CONFLICT: personal asset must not carry organization_id"
                            .into(),
                    );
                }
            }
            FadeWorkspaceType::Organization => {
                let org_id = self.organization_id.as_deref().unwrap_or("").trim();
                if org_id.is_empty() || self.workspace_id == PERSONAL_WORKSPACE_ID {
                    return Err(
                        "ASSET_ATTRIBUTION_CONFLICT: organization asset must carry organization_id"
                            .into(),
                    );
                }
            }
        }
        if matches!(
            self.asset_type,
            FadeAssetType::Deployment | FadeAssetType::Container | FadeAssetType::Volume | FadeAssetType::PortBinding
        ) && self.host_id.as_deref().unwrap_or("").trim().is_empty()
        {
            return Err("ASSET_ATTRIBUTION_MISSING: runtime asset requires host_id".into());
        }
        Ok(())
    }

    /// Reject any cross-workspace reference (`access.md` §1: app, host, volume, credential must belong to the exact same workspace).
    pub fn ensure_same_workspace(&self, other: &FadeAssetEnvelope) -> Result<(), String> {
        self.validate_invariants()?;
        other.validate_invariants()?;
        if self.workspace_id != other.workspace_id
            || self.workspace_type != other.workspace_type
            || self.organization_id != other.organization_id
        {
            return Err(format!(
                "CROSS_WORKSPACE_REFERENCE_DENIED: asset `{}` in `{}` cannot reference `{}` in `{}`",
                self.asset_id, self.workspace_id, other.asset_id, other.workspace_id
            ));
        }
        Ok(())
    }
}

/// Department inside a single-org `org-server` instance (`Q02`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct FadeDepartment {
    pub department_id: String,
    pub organization_id: String,
    pub name: String,
    #[serde(default)]
    pub parent_department_id: Option<String>,
    pub created_at: String,
}

/// Independent Organization Member & fine-grained Asset/Action Grants (`Q03`, `F02-03`, `F02-04`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct FadeOrgMemberGrant {
    pub member_id: String,
    pub org_instance_id: String,
    pub organization_id: String,
    /// Login handle inside this org instance (independent of website email/account!).
    pub login_handle: String,
    pub display_name: String,
    #[serde(default)]
    pub department_id: Option<String>,
    /// Built-in role id (`owner`/`admin`/...) or custom `role_<id>`. Legacy `role` JSON is
    /// accepted as an alias so existing channel databases upgrade in place.
    #[serde(default, alias = "role")]
    pub role_id: String,
    #[serde(default)]
    pub role_name: String,
    /// `"active"` | `"disabled"` | `"revoked"`
    pub status: String,
    /// Actions explicitly granted in addition to role definition actions.
    #[serde(default)]
    pub extra_actions: Vec<FadeAction>,
    /// Actions explicitly revoked from role definition actions.
    #[serde(default)]
    pub denied_actions: Vec<FadeAction>,
    /// Server-computed effective actions: `(role actions ∪ extra) \ denied` when active.
    #[serde(default)]
    pub effective_actions: Vec<FadeAction>,
    /// Explicit project IDs this member is authorized to access.
    #[serde(default)]
    pub granted_project_ids: Vec<String>,
    /// Explicit project IDs authorized for export (`Q05` — default empty!).
    #[serde(default)]
    pub export_authorized_project_ids: Vec<String>,
    /// Explicit host IDs (`"local"` or remote `server_id`) this member may deploy/run on (`B02`).
    #[serde(default)]
    pub granted_host_ids: Vec<String>,
    /// Explicit channel container IDs (channel-managed or member-joined) this member is authorized to use (`Q9`).
    #[serde(default)]
    pub granted_container_ids: Vec<String>,
    /// Explicit application IDs this member may operate/use.
    #[serde(default)]
    pub granted_app_ids: Vec<String>,
    /// Explicit authorized device IDs for this member.
    #[serde(default)]
    pub authorized_device_ids: Vec<String>,
    #[specta(type = f64)]
    pub policy_version: u64,
    pub updated_at: String,
}

impl FadeOrgMemberGrant {
    /// True only when the server-computed effective action set allows the action.
    pub fn has_action(&self, action: FadeAction) -> bool {
        self.status == "active"
            && !self.denied_actions.contains(&action)
            && self.effective_actions.contains(&action)
    }

    /// Owner is identified by role id, never by a role enum, so custom roles are never mistaken
    /// for Owner.
    pub fn is_owner(&self) -> bool {
        self.role_id == BUILTIN_OWNER_ROLE_ID
    }

    pub fn is_admin(&self) -> bool {
        self.role_id == BUILTIN_ADMIN_ROLE_ID
    }

    pub fn is_owner_or_admin(&self) -> bool {
        self.is_owner() || self.is_admin()
    }

    /// Recompute `effective_actions` from a role definition's actions and this member's
    /// exceptions. The channel server calls this before persisting or returning the grant.
    pub fn recompute_effective_actions(&mut self, role_actions: &[FadeAction]) {
        self.effective_actions = compute_effective_actions(
            role_actions,
            &self.extra_actions,
            &self.denied_actions,
            &self.status,
        );
    }
}

/// Authorized member device record & offline policy (`F02-05`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct FadeDeviceRecord {
    pub device_id: String,
    pub organization_id: String,
    pub member_id: String,
    pub device_label: String,
    pub platform_os: String,
    /// `"active"` | `"revoked"`
    pub status: String,
    pub local_exec_authorized: bool,
    pub offline_lease_allowed: bool,
    pub offline_lease_ttl_hours: u32,
    pub last_seen_at: String,
}

/// Default feature entitlements included in Phase 2D v2 organization instance licenses.
pub const ORG_LICENSE_V2_INCLUDED_FEATURES: &[&str] = &[
    "mcp_gateway",
    "bastion",
    "workflow",
    "git_governance",
    "org_templates",
];

/// Ed25519-signed Organization Instance License issued by `cloud-api` (`B01`, `B04`, `Q01`, `F08-02`..`F08-03`).
/// When `seat_limit` is `None` and `included_features` is empty (`schema_version = 1`),
/// serialization stays byte-for-byte identical to v1 so existing Ed25519 signatures remain valid.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct OrgInstanceLicensePayload {
    pub schema_version: u32,
    pub license_id: String,
    pub order_id: String,
    pub org_instance_id: String,
    #[serde(default)]
    pub organization_id: Option<String>,
    pub plan_sku: String,
    /// Explicitly `false`: website buyer never receives org member/admin login (`B01`, `Q03`).
    pub buyer_grants_org_admin: bool,
    pub issued_at: String,
    pub expires_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seat_limit: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub included_features: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct SignedOrgInstanceLicense {
    pub payload: OrgInstanceLicensePayload,
    pub issuer_public_key_b64: String,
    pub signature_b64: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LicenseRefundQuery {
    pub signed_license: SignedOrgInstanceLicense,
    pub nonce: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LicenseRefundStatus {
    pub refunded: bool,
    pub signature_b64: String,
}

impl LicenseRefundQuery {
    fn status_message(&self, refunded: bool) -> Vec<u8> {
        format!("wpmmcc-refund-v1:{}:{}:{}", self.signed_license.signature_b64, self.nonce, refunded)
            .into_bytes()
    }

    pub fn sign_status(&self, refunded: bool, key: &Ed25519KeyPair) -> LicenseRefundStatus {
        LicenseRefundStatus {
            refunded,
            signature_b64: B64.encode(key.sign(&self.status_message(refunded)).as_ref()),
        }
    }

    pub fn verify_status(&self, status: &LicenseRefundStatus, issuer: &str) -> Result<(), String> {
        self.signed_license.verify_signature(Some(issuer))?;
        let key = B64.decode(issuer).map_err(|_| "invalid issuer")?;
        let signature = B64.decode(&status.signature_b64).map_err(|_| "invalid signature")?;
        UnparsedPublicKey::new(&ED25519, key)
            .verify(&self.status_message(status.refunded), &signature)
            .map_err(|_| "invalid refund status proof".into())
    }
}

impl SignedOrgInstanceLicense {
    pub fn sign_with_keypair(
        mut payload: OrgInstanceLicensePayload,
        keypair: &Ed25519KeyPair,
    ) -> Result<Self, String> {
        payload.buyer_grants_org_admin = false;
        let msg = serde_json::to_vec(&payload).map_err(|e| e.to_string())?;
        let sig = keypair.sign(&msg);
        Ok(Self {
            payload,
            issuer_public_key_b64: B64.encode(keypair.public_key().as_ref()),
            signature_b64: B64.encode(sig.as_ref()),
        })
    }

    pub fn verify_signature(&self, trusted_pubkey_b64: Option<&str>) -> Result<(), String> {
        if self.payload.buyer_grants_org_admin {
            return Err("B01_VIOLATION: buyer_grants_org_admin must be false".into());
        }
        let pub_b64 = trusted_pubkey_b64.unwrap_or(&self.issuer_public_key_b64);
        let pub_bytes = B64
            .decode(pub_b64.trim())
            .map_err(|e| format!("invalid license public key base64: {e}"))?;
        let sig_bytes = B64
            .decode(self.signature_b64.trim())
            .map_err(|e| format!("invalid license signature base64: {e}"))?;
        let msg = serde_json::to_vec(&self.payload).map_err(|e| e.to_string())?;
        UnparsedPublicKey::new(&ED25519, &pub_bytes)
            .verify(&msg, &sig_bytes)
            .map_err(|_| "LICENSE_SIGNATURE_INVALID: Ed25519 verification failed".to_string())
    }

    pub fn is_expired_at(&self, now_rfc3339: &str) -> bool {
        let Ok(exp) = chrono::DateTime::parse_from_rfc3339(&self.payload.expires_at) else {
            return true;
        };
        let Ok(now) = chrono::DateTime::parse_from_rfc3339(now_rfc3339) else {
            return true;
        };
        now >= exp
    }
}

/// Ed25519-signed Short-Term Offline Lease issued by `org-server` to an authorized device (`Q04`, `F02-05`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct OrgOfflineLeasePayload {
    pub lease_id: String,
    pub org_instance_id: String,
    pub organization_id: String,
    pub workspace_id: String,
    pub member_id: String,
    pub device_id: String,
    pub allowed_actions: Vec<FadeAction>,
    pub granted_project_ids: Vec<String>,
    pub granted_app_ids: Vec<String>,
    #[specta(type = f64)]
    pub policy_version: u64,
    pub issued_at: String,
    pub expires_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct SignedOrgOfflineLease {
    pub payload: OrgOfflineLeasePayload,
    pub org_public_key_b64: String,
    pub signature_b64: String,
}

impl SignedOrgOfflineLease {
    pub fn sign_with_keypair(
        payload: OrgOfflineLeasePayload,
        keypair: &Ed25519KeyPair,
    ) -> Result<Self, String> {
        let msg = serde_json::to_vec(&payload).map_err(|e| e.to_string())?;
        let sig = keypair.sign(&msg);
        Ok(Self {
            payload,
            org_public_key_b64: B64.encode(keypair.public_key().as_ref()),
            signature_b64: B64.encode(sig.as_ref()),
        })
    }

    pub fn verify_active_at(
        &self,
        expected_org_pubkey_b64: &str,
        workspace_id: &str,
        member_id: &str,
        device_id: &str,
        now_rfc3339: &str,
    ) -> Result<(), String> {
        let pub_bytes = B64
            .decode(expected_org_pubkey_b64.trim())
            .map_err(|e| format!("invalid org pubkey: {e}"))?;
        let sig_bytes = B64
            .decode(self.signature_b64.trim())
            .map_err(|e| format!("invalid lease signature: {e}"))?;
        let msg = serde_json::to_vec(&self.payload).map_err(|e| e.to_string())?;
        UnparsedPublicKey::new(&ED25519, &pub_bytes)
            .verify(&msg, &sig_bytes)
            .map_err(|_| "OFFLINE_LEASE_SIGNATURE_INVALID".to_string())?;

        if self.payload.workspace_id != workspace_id
            || self.payload.member_id != member_id
            || self.payload.device_id != device_id
        {
            return Err("OFFLINE_LEASE_SCOPE_MISMATCH".into());
        }
        let issued = chrono::DateTime::parse_from_rfc3339(&self.payload.issued_at)
            .map_err(|_| "OFFLINE_LEASE_INVALID_ISSUED_AT".to_string())?;
        let exp = chrono::DateTime::parse_from_rfc3339(&self.payload.expires_at)
            .map_err(|_| "OFFLINE_LEASE_INVALID_EXPIRES_AT".to_string())?;
        let now = chrono::DateTime::parse_from_rfc3339(now_rfc3339)
            .map_err(|_| "OFFLINE_LEASE_INVALID_NOW".to_string())?;
        if exp <= issued || now < issued
            || exp - issued > chrono::Duration::hours(i64::from(MAX_OFFLINE_LEASE_TTL_HOURS))
        {
            return Err("OFFLINE_LEASE_EXCEEDS_MAX_WINDOW".into());
        }
        if now >= exp {
            return Err("OFFLINE_LEASE_EXPIRED".into());
        }
        Ok(())
    }
}

/// Unified 6-step Authorization Input & Decision (`access.md` §1, `F01-02`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct FadeAuthorizationCheckInput {
    pub workspace: FadeWorkspace,
    pub target_asset: Option<FadeAssetEnvelope>,
    pub action: FadeAction,
    pub member_grant: Option<FadeOrgMemberGrant>,
    pub device_record: Option<FadeDeviceRecord>,
    pub offline_lease: Option<SignedOrgOfflineLease>,
    pub expected_org_pubkey_b64: Option<String>,
    pub l3_human_approved: bool,
    pub is_emergency_recovery: bool,
    pub now_rfc3339: String,
}

/// Enforce the exact 6-step authorization sequence from `docs/fade/access.md` §1:
/// 1. Verify identity & device -> 2. Confirm target workspace & asset attribution ->
/// 3. Verify member status, instance license, or valid offline lease ->
/// 4. Verify role, concrete asset scope & action -> 5. Enforce required human L3 approval ->
/// 6. Fail-closed on any missing, expired, or conflicting element.
pub fn evaluate_fade_authorization(input: &FadeAuthorizationCheckInput) -> Result<(), String> {
    // Step 1 & 2: Confirm workspace & asset attribution match
    if let Some(ref asset) = input.target_asset {
        asset.validate_invariants()?;
        if asset.workspace_id != input.workspace.workspace_id
            || asset.workspace_type != input.workspace.workspace_type
            || asset.organization_id != input.workspace.organization_id
        {
            return Err(format!(
                "WORKSPACE_ATTRIBUTION_MISMATCH: target asset `{}` belongs to `{}`, not `{}`",
                asset.asset_id, asset.workspace_id, input.workspace.workspace_id
            ));
        }
    }

    // Personal workspace path: zero org dependency (`B03`, `access.md` §1)
    if input.workspace.workspace_type == FadeWorkspaceType::Personal {
        if input.workspace.workspace_id != PERSONAL_WORKSPACE_ID {
            return Err("PERSONAL_WORKSPACE_ID_INVALID".into());
        }
        if !input.action.allowed_in_personal_workspace() {
            return Err(format!(
                "PERSONAL_ACTION_NOT_SUPPORTED: action `{:?}` is not available in free personal workspace",
                input.action
            ));
        }
        if input.action.requires_l3_human_approval() && !input.l3_human_approved {
            return Err("L3_HUMAN_APPROVAL_REQUIRED".into());
        }
        return Ok(());
    }

    // Organization workspace path
    let org_id = input
        .workspace
        .organization_id
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| "ORG_WORKSPACE_MISSING_ORG_ID".to_string())?;
    let inst_id = input
        .workspace
        .org_instance_id
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| "ORG_WORKSPACE_MISSING_INSTANCE_ID".to_string())?;

    match input.workspace.connection_state {
        FadeConnectionState::DisconnectedLocked => {
            return Err("WORKSPACE_DISCONNECTED_LOCKED: re-login required".into());
        }
        FadeConnectionState::RevokedLocked => {
            return Err("WORKSPACE_REVOKED_LOCKED: member or device access revoked".into());
        }
        FadeConnectionState::OfflineLeaseExpired => {
            return Err("OFFLINE_LEASE_EXPIRED_LOCKED: reconnect to org-server to verify".into());
        }
        FadeConnectionState::ActiveOnline | FadeConnectionState::OfflineLeaseValid => {}
    }

    // Step 3a: Member & device identity check (cannot merge across orgs or cloud accounts, `Q03`)
    let member = input
        .member_grant
        .as_ref()
        .ok_or_else(|| "ORG_MEMBER_SESSION_REQUIRED".to_string())?;
    if member.organization_id != org_id
        || member.org_instance_id != inst_id
        || Some(member.member_id.as_str()) != input.workspace.active_member_id.as_deref()
    {
        return Err("ORG_IDENTITY_BOUNDARY_VIOLATION: cross-org or mismatched member token".into());
    }
    if member.status != "active" {
        return Err(format!("ORG_MEMBER_INACTIVE: status={}", member.status));
    }

    let device = input
        .device_record
        .as_ref()
        .ok_or_else(|| "ORG_DEVICE_NOT_REGISTERED".to_string())?;
    if device.organization_id != org_id
        || device.member_id != member.member_id
        || device.device_id != input.workspace.device_id
        || device.status != "active"
        || (!member.authorized_device_ids.is_empty()
            && !member.authorized_device_ids.contains(&device.device_id))
    {
        return Err("ORG_DEVICE_UNAUTHORIZED_OR_REVOKED".into());
    }

    // Step 3b: Instance license expiry check (`B04`)
    if input.workspace.license_state == FadeLicenseState::NotApplicable {
        return Err("ORG_LICENSE_STATE_REQUIRED".into());
    }
    if input.workspace.license_state == FadeLicenseState::ExpiredRestricted
        && !input
            .action
            .allowed_during_license_expiry(input.is_emergency_recovery)
    {
        return Err(format!(
            "LICENSE_EXPIRED_MUTATION_RESTRICTED: existing services stay online, but `{:?}` is blocked until renewal",
            input.action
        ));
    }

    // Step 3c: Offline lease enforcement when operating offline (`Q04`)
    if input.workspace.connection_state == FadeConnectionState::OfflineLeaseValid {
        if !input.workspace.offline_allowed || !device.offline_lease_allowed {
            return Err("OFFLINE_WORK_DISABLED_BY_ADMIN".into());
        }
        let lease = input
            .offline_lease
            .as_ref()
            .ok_or_else(|| "OFFLINE_LEASE_MISSING".to_string())?;
        if lease.payload.policy_version != input.workspace.policy_version
            || input.workspace.policy_version == 0
            || lease.payload.organization_id != org_id || lease.payload.org_instance_id != inst_id
            || input.workspace.license_state == FadeLicenseState::ExpiredRestricted
        {
            return Err("OFFLINE_LEASE_POLICY_MISMATCH".into());
        }
        let pubkey = input
            .expected_org_pubkey_b64
            .as_deref()
            .ok_or_else(|| "ORG_PUBLIC_KEY_MISSING".to_string())?;
        lease.verify_active_at(
            pubkey,
            &input.workspace.workspace_id,
            &member.member_id,
            &device.device_id,
            &input.now_rfc3339,
        )?;
        if !lease.payload.allowed_actions.contains(&input.action) {
            return Err(format!(
                "OFFLINE_LEASE_ACTION_EXCEEDED: `{:?}` not permitted offline",
                input.action
            ));
        }
    }

    // Step 4: Role + Concrete Asset Scope + Action check
    if !member.has_action(input.action) {
        return Err(format!(
            "ORG_ACTION_DENIED: role `{}` lacks `{:?}`",
            member.role_id, input.action
        ));
    }

    if input.action == FadeAction::LocalRuntimeExec && !device.local_exec_authorized {
        return Err("ORG_LOCAL_EXEC_DEVICE_DENIED".into());
    }

    if let Some(ref asset) = input.target_asset {
        if asset.remote_only
            && matches!(
                input.action,
                FadeAction::LocalRuntimeExec
                    | FadeAction::ProjectExport
                    | FadeAction::ProjectSourceRead
                    | FadeAction::ProjectDevWrite
                    | FadeAction::ProjectTestPreview
            )
        {
            return Err(
                "PROJECT_REMOTE_ONLY_ENFORCED: channel-only project forbids local download, working copies, local execution and export"
                    .into(),
            );
        }

        if input.action == FadeAction::ProjectExport
            && (!asset.export_allowed
                || !member
                    .export_authorized_project_ids
                    .contains(&asset.asset_id))
        {
            return Err("ORG_PROJECT_EXPORT_DEFAULT_DENIED: explicit per-project export authorization required".into());
        }

        match asset.asset_type {
            FadeAssetType::Project | FadeAssetType::ProjectSource => {
                // For non-Owner org members (`member.role != FadeOrgRole::Owner`), an empty `granted_project_ids: []`
                // grants zero org projects (`O-03`); `Owner` has full org asset visibility (while `ProjectExport`
                // remains strictly gated by `export_allowed` + `export_authorized_project_ids` above per `Q05`).
                let needs_project_scope = matches!(
                    input.action,
                    FadeAction::ProjectSourceRead
                        | FadeAction::ProjectDevWrite
                        | FadeAction::ProjectTestPreview
                        | FadeAction::ProjectExport
                        | FadeAction::LocalRuntimeExec
                        | FadeAction::ProjectPublishSubmit
                );
                if needs_project_scope
                    && !member.is_owner()
                    && !member.granted_project_ids.contains(&asset.asset_id)
                {
                    return Err(format!(
                        "ORG_PROJECT_SCOPE_DENIED: member `{}` is not granted project `{}`",
                        member.login_handle, asset.asset_id
                    ));
                }
            }
            FadeAssetType::HostServer | FadeAssetType::Deployment | FadeAssetType::Container => {
                if let Some(ref hid) = asset.host_id
                    && matches!(
                        input.action,
                        FadeAction::HostManage
                            | FadeAction::RemoteDeployStaging
                            | FadeAction::RemoteDeployProd
                            | FadeAction::LocalRuntimeExec
                            | FadeAction::BastionUse
                    )
                    && !member.is_owner()
                    && !member.granted_host_ids.contains(hid)
                {
                    return Err(format!(
                        "ORG_HOST_SCOPE_DENIED: member `{}` is not granted target host `{hid}`",
                        member.login_handle
                    ));
                }
            }
            FadeAssetType::Application
                if matches!(
                    input.action,
                    FadeAction::AppUse
                        | FadeAction::AppConfigure
                        | FadeAction::AppOperate
                        | FadeAction::AppUninstall
                )
                    && !asset.asset_id.trim().is_empty()
                    && !member.is_owner()
                    && !member.granted_app_ids.contains(&asset.asset_id) =>
            {
                return Err(format!(
                    "ORG_APP_SCOPE_DENIED: member `{}` is not granted application `{}`",
                    member.login_handle, asset.asset_id
                ));
            }
            _ => {}
        }
    }

    // Step 5: L3 Human Approval check
    if input.action.requires_l3_human_approval() && !input.l3_human_approved {
        return Err("L3_HUMAN_APPROVAL_REQUIRED: production write/deploy requires human confirmation".into());
    }

    Ok(())
}

/// T3-1 (§9.1): Expand a legacy 34-action set into the equivalent 39-action set:
/// - `AppOperate` -> adds `AppUse` and `AppUninstall`
/// - `ProjectDevWrite` -> adds `AppUse` and `AppConfigure`
///
/// Used both during channel DB v6→v7 migration and when a new client displays capabilities
/// against an un-upgraded 34-action channel server.
pub fn expand_legacy_fade_actions(actions: &[FadeAction]) -> Vec<FadeAction> {
    let mut expanded = actions.to_vec();
    let has_app_operate = actions.contains(&FadeAction::AppOperate);
    let has_dev_write = actions.contains(&FadeAction::ProjectDevWrite);
    if has_app_operate {
        for act in [FadeAction::AppUse, FadeAction::AppUninstall] {
            if !expanded.contains(&act) {
                expanded.push(act);
            }
        }
    }
    if has_dev_write {
        for act in [FadeAction::AppUse, FadeAction::AppConfigure] {
            if !expanded.contains(&act) {
                expanded.push(act);
            }
        }
    }
    // Preserve stable canonical order from `FadeAction::all()`
    FadeAction::all()
        .into_iter()
        .filter(|a| expanded.contains(a))
        .collect()
}

/// T3-1 (§9.1): Compute migrated `(new_extra_actions, new_denied_actions)` for a single member
/// upgrading from v6 (34 actions) to v7 (39 actions) so their effective action set equals
/// `expand_legacy_fade_actions(old_effective)` with ZERO widening or narrowing!
pub fn migrate_member_overrides_v6_to_v7(
    old_role_actions: &[FadeAction],
    old_extra_actions: &[FadeAction],
    old_denied_actions: &[FadeAction],
    new_role_actions: &[FadeAction],
    is_owner_or_admin_builtin: bool,
    status: &str,
) -> (Vec<FadeAction>, Vec<FadeAction>) {
    // Compute pre-migration effective set as if active (so disabled members preserve their grant shape)
    let old_eff = compute_effective_actions(old_role_actions, old_extra_actions, old_denied_actions, "active");
    let mut expected_new = expand_legacy_fade_actions(&old_eff);
    if is_owner_or_admin_builtin {
        for act in [FadeAction::NodeDiagnosticsExport, FadeAction::FeedbackHandle] {
            if !old_denied_actions.contains(&act) && !expected_new.contains(&act) {
                expected_new.push(act);
            }
        }
    }
    let _ = status;
    let new_extra: Vec<FadeAction> = FadeAction::all()
        .into_iter()
        .filter(|a| expected_new.contains(a) && !new_role_actions.contains(a))
        .collect();
    let new_denied: Vec<FadeAction> = FadeAction::all()
        .into_iter()
        .filter(|a| new_role_actions.contains(a) && !expected_new.contains(a))
        .collect();
    (new_extra, new_denied)
}

/// T3-3 (REQ-18 rule 2): Authoritative protocol-owned job role template (read-only by frontend).
/// Instantiating a template creates an editable custom role without altering the 6 built-in roles.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct FadeJobRoleTemplate {
    pub template_id: String,
    pub name_zh: String,
    pub name_en: String,
    pub description_zh: String,
    pub description_en: String,
    /// Primary resource scope hint: `"apps" | "projects" | "hosts" | "governance"`
    pub primary_scope_kind: String,
    pub default_actions: Vec<FadeAction>,
    /// Sensitive actions intentionally omitted by default that an admin may toggle on explicitly.
    pub opt_in_actions: Vec<FadeAction>,
}

/// Return the 5 authoritative job role templates defined in REQ-18.
pub fn builtin_job_role_templates() -> Vec<FadeJobRoleTemplate> {
    vec![
        FadeJobRoleTemplate {
            template_id: "job_store_staff".to_string(),
            name_zh: "店员 / 使用者".to_string(),
            name_en: "Store Staff / App User".to_string(),
            description_zh: "仅可打开和使用指定应用，不可查看源码、停止运维或卸载应用。".to_string(),
            description_en: "Can open and use granted apps only; no source code, operations, or uninstall.".to_string(),
            primary_scope_kind: "apps".to_string(),
            default_actions: vec![FadeAction::AppUse],
            opt_in_actions: vec![
                FadeAction::AppConfigure,
                FadeAction::AppOperate,
                FadeAction::AppUninstall,
                FadeAction::WorkflowRun,
            ],
        },
        FadeJobRoleTemplate {
            template_id: "job_developer".to_string(),
            name_zh: "开发者".to_string(),
            name_en: "Developer".to_string(),
            description_zh: "可在指定项目查看元数据、读源码、开发、预览、使用 Agent 并提交发布。".to_string(),
            description_en: "Can read source, develop, preview, use agents, and submit releases in granted projects.".to_string(),
            primary_scope_kind: "projects".to_string(),
            default_actions: vec![
                FadeAction::ProjectReadMeta,
                FadeAction::ProjectSourceRead,
                FadeAction::ProjectDevWrite,
                FadeAction::ProjectTestPreview,
                FadeAction::AgentUse,
                FadeAction::ProjectPublishSubmit,
                FadeAction::AppUse,
                FadeAction::AppConfigure,
            ],
            opt_in_actions: vec![
                FadeAction::ProjectCreate,
                FadeAction::LocalRuntimeExec,
                FadeAction::ProjectExport,
                FadeAction::RemoteDeployProd,
                FadeAction::ProjectPublishApprove,
            ],
        },
        FadeJobRoleTemplate {
            template_id: "job_tester".to_string(),
            name_zh: "测试".to_string(),
            name_en: "Tester / QA".to_string(),
            description_zh: "可在指定项目执行测试预览与运行工作流，默认不含源码读取与工作流编辑。".to_string(),
            description_en: "Can preview/test granted projects and run workflows without source read or workflow editing.".to_string(),
            primary_scope_kind: "projects".to_string(),
            default_actions: vec![
                FadeAction::ProjectReadMeta,
                FadeAction::ProjectTestPreview,
                FadeAction::WorkflowRun,
            ],
            opt_in_actions: vec![
                FadeAction::ProjectSourceRead,
                FadeAction::WorkflowManage,
                FadeAction::AppUse,
            ],
        },
        FadeJobRoleTemplate {
            template_id: "job_operator".to_string(),
            name_zh: "运维".to_string(),
            name_en: "Operator / SRE".to_string(),
            description_zh: "管理指定主机、运维应用、部署预发与管理隧道，默认不含生产部署、源码与导出。".to_string(),
            description_en: "Manages granted hosts, app ops, staging deploys, and tunnels; excludes prod deploy and source.".to_string(),
            primary_scope_kind: "hosts".to_string(),
            default_actions: vec![
                FadeAction::ProjectReadMeta,
                FadeAction::HostManage,
                FadeAction::AppUse,
                FadeAction::AppOperate,
                FadeAction::AppUninstall,
                FadeAction::RemoteDeployStaging,
                FadeAction::TunnelManage,
                FadeAction::BastionUse,
            ],
            opt_in_actions: vec![
                FadeAction::RemoteDeployProd,
                FadeAction::BackupCreate,
                FadeAction::BackupRestore,
                FadeAction::NodeDiagnosticsExport,
            ],
        },
        FadeJobRoleTemplate {
            template_id: "job_reviewer".to_string(),
            name_zh: "审核".to_string(),
            name_en: "Reviewer / Auditor".to_string(),
            description_zh: "可查看元数据、审核项目/模板发布并查阅审计日志，不可改源码、管主机或部署。".to_string(),
            description_en: "Can inspect metadata, approve publications/templates, and read audit logs; no writes or deploys.".to_string(),
            primary_scope_kind: "governance".to_string(),
            default_actions: vec![
                FadeAction::ProjectReadMeta,
                FadeAction::ProjectPublishApprove,
                FadeAction::TemplateApproveInternal,
                FadeAction::AuditRead,
            ],
            opt_in_actions: vec![
                FadeAction::ProjectSourceRead,
                FadeAction::FeedbackHandle,
            ],
        },
    ]
}

/// Approver contact shown when a member hits a permission denial (`REQ-18` rule 5: no unrelated assets leaked).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct GrantApproverContact {
    pub member_id: String,
    pub display_name: String,
    pub role_name: String,
}

/// Per-action decision computed by the single shared evaluator for both preview and execution (`T3-3` / REQ-18).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct EffectiveActionPreviewEntry {
    pub action: FadeAction,
    pub allowed: bool,
    /// `"owner" | "role" | "extra_action" | "denied_override" | "inactive_member" | "scope_missing" | "device_missing" | "export_grant_missing" | "license_expired" | "not_granted"`
    pub source: String,
    #[serde(default)]
    pub missing_requirements: Vec<String>,
}

/// Response returned by `POST /v1/channel/members/effective-preview` (`T3-3` / REQ-18).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct EffectivePermissionPreviewResponse {
    pub member_id: Option<String>,
    pub display_name: String,
    pub role_id: String,
    pub role_name: String,
    pub effective_actions: Vec<FadeAction>,
    pub decisions: Vec<EffectiveActionPreviewEntry>,
    pub summary_zh: String,
    pub summary_en: String,
    #[serde(default)]
    pub approvers: Vec<GrantApproverContact>,
}

/// Single shared effective-permission evaluator used by BOTH `POST /v1/channel/members/effective-preview`
/// and runtime access enforcement (`T3-3` / REQ-18 rule 4).
#[allow(clippy::too_many_arguments)]
pub fn evaluate_member_effective_preview(
    workspace: &FadeWorkspace,
    proposed_grant: &FadeOrgMemberGrant,
    role_actions: &[FadeAction],
    target_project_id: Option<&str>,
    target_app_id: Option<&str>,
    target_host_id: Option<&str>,
    device_record: Option<&FadeDeviceRecord>,
    approvers: Vec<GrantApproverContact>,
) -> EffectivePermissionPreviewResponse {
    let mut normalized = proposed_grant.clone();
    normalized.recompute_effective_actions(role_actions);

    let mut preview_ws = workspace.clone();
    preview_ws.active_member_id = Some(normalized.member_id.clone());
    if let Some(dev) = device_record {
        preview_ws.device_id = dev.device_id.clone();
    }
    let effective_device = device_record.cloned().unwrap_or_else(|| FadeDeviceRecord {
        device_id: preview_ws.device_id.clone(),
        organization_id: normalized.organization_id.clone(),
        member_id: normalized.member_id.clone(),
        device_label: "preview-device".to_string(),
        platform_os: "linux".to_string(),
        status: "active".to_string(),
        local_exec_authorized: normalized
            .authorized_device_ids
            .contains(&preview_ws.device_id),
        offline_lease_allowed: workspace.offline_allowed,
        offline_lease_ttl_hours: 24,
        last_seen_at: workspace.updated_at.clone(),
    });

    let mut decisions = Vec::with_capacity(FadeAction::all().len());
    for action in FadeAction::all() {
        let asset = match action {
            FadeAction::ProjectSourceRead
            | FadeAction::ProjectDevWrite
            | FadeAction::ProjectTestPreview
            | FadeAction::ProjectExport
            | FadeAction::LocalRuntimeExec
            | FadeAction::ProjectPublishSubmit => target_project_id.map(|pid| FadeAssetEnvelope {
                workspace_id: preview_ws.workspace_id.clone(),
                workspace_type: preview_ws.workspace_type,
                organization_id: preview_ws.organization_id.clone(),
                asset_type: FadeAssetType::Project,
                asset_id: pid.to_string(),
                display_name: pid.to_string(),
                owner_id: normalized.organization_id.clone(),
                created_by: normalized.member_id.clone(),
                policy_version: preview_ws.policy_version,
                host_id: target_host_id.map(ToString::to_string),
                remote_only: false,
                export_allowed: true,
                created_at: preview_ws.updated_at.clone(),
                updated_at: preview_ws.updated_at.clone(),
            }),
            FadeAction::AppUse
            | FadeAction::AppConfigure
            | FadeAction::AppOperate
            | FadeAction::AppUninstall => target_app_id.map(|aid| FadeAssetEnvelope {
                workspace_id: preview_ws.workspace_id.clone(),
                workspace_type: preview_ws.workspace_type,
                organization_id: preview_ws.organization_id.clone(),
                asset_type: FadeAssetType::Application,
                asset_id: aid.to_string(),
                display_name: aid.to_string(),
                owner_id: normalized.organization_id.clone(),
                created_by: normalized.member_id.clone(),
                policy_version: preview_ws.policy_version,
                host_id: target_host_id.map(ToString::to_string),
                remote_only: false,
                export_allowed: false,
                created_at: preview_ws.updated_at.clone(),
                updated_at: preview_ws.updated_at.clone(),
            }),
            FadeAction::HostManage
            | FadeAction::RemoteDeployStaging
            | FadeAction::RemoteDeployProd
            | FadeAction::BastionUse => target_host_id.map(|hid| FadeAssetEnvelope {
                workspace_id: preview_ws.workspace_id.clone(),
                workspace_type: preview_ws.workspace_type,
                organization_id: preview_ws.organization_id.clone(),
                asset_type: FadeAssetType::HostServer,
                asset_id: hid.to_string(),
                display_name: hid.to_string(),
                owner_id: normalized.organization_id.clone(),
                created_by: normalized.member_id.clone(),
                policy_version: preview_ws.policy_version,
                host_id: Some(hid.to_string()),
                remote_only: false,
                export_allowed: false,
                created_at: preview_ws.updated_at.clone(),
                updated_at: preview_ws.updated_at.clone(),
            }),
            _ => None,
        };

        let eval = evaluate_fade_authorization(&FadeAuthorizationCheckInput {
            workspace: preview_ws.clone(),
            target_asset: asset,
            action,
            member_grant: Some(normalized.clone()),
            device_record: Some(effective_device.clone()),
            offline_lease: None,
            expected_org_pubkey_b64: None,
            l3_human_approved: true,
            is_emergency_recovery: false,
            now_rfc3339: preview_ws.updated_at.clone(),
        });

        let (allowed, source, missing_requirements) = match eval {
            Ok(()) => {
                let src = if normalized.is_owner() {
                    "owner"
                } else if normalized.extra_actions.contains(&action) && !role_actions.contains(&action) {
                    "extra_action"
                } else {
                    "role"
                };
                (true, src.to_string(), Vec::new())
            }
            Err(err_str) => {
                let mut missing = Vec::new();
                let src = if normalized.status != "active" {
                    missing.push(format!("member_status:{}", normalized.status));
                    "inactive_member"
                } else if err_str.contains("ORG_LICENSE_EXPIRED") {
                    missing.push("license:active".to_string());
                    "license_expired"
                } else if err_str.contains("LOCAL_EXEC_DEVICE_NOT_AUTHORIZED")
                    || err_str.contains("ORG_DEVICE_UNAUTHORIZED")
                    || err_str.contains("ORG_DEVICE_NOT_REGISTERED")
                {
                    missing.push(format!("device_local_exec:{}", effective_device.device_id));
                    "device_missing"
                } else if err_str.contains("ORG_PROJECT_EXPORT_DEFAULT_DENIED") {
                    missing.push(format!(
                        "export_authorized_project_ids:{}",
                        target_project_id.unwrap_or("*")
                    ));
                    "export_grant_missing"
                } else if err_str.contains("ORG_PROJECT_SCOPE_DENIED") {
                    missing.push(format!(
                        "granted_project_ids:{}",
                        target_project_id.unwrap_or("*")
                    ));
                    "scope_missing"
                } else if err_str.contains("ORG_APP_SCOPE_DENIED") {
                    missing.push(format!(
                        "granted_app_ids:{}",
                        target_app_id.unwrap_or("*")
                    ));
                    "scope_missing"
                } else if err_str.contains("ORG_HOST_SCOPE_DENIED") {
                    missing.push(format!(
                        "granted_host_ids:{}",
                        target_host_id.unwrap_or("*")
                    ));
                    "scope_missing"
                } else if normalized.denied_actions.contains(&action) {
                    missing.push(format!("remove_denied_action:{}", action.as_str()));
                    "denied_override"
                } else {
                    missing.push(format!("action:{}", action.as_str()));
                    "not_granted"
                };
                (false, src.to_string(), missing)
            }
        };
        decisions.push(EffectiveActionPreviewEntry {
            action,
            allowed,
            source,
            missing_requirements,
        });
    }

    let is_ok = |act: FadeAction| {
        decisions
            .iter()
            .find(|d| d.action == act)
            .is_some_and(|d| d.allowed)
    };
    let entry_of = |act: FadeAction| decisions.iter().find(|d| d.action == act);

    let name = if normalized.display_name.trim().is_empty() {
        normalized.login_handle.clone()
    } else {
        normalized.display_name.clone()
    };

    // Build concise plain-language Chinese & English summary sentences (`REQ-18` rule 3)
    let mut zh_parts = Vec::new();
    let mut en_parts = Vec::new();
    let mut zh_can = Vec::new();
    let mut en_can = Vec::new();
    if is_ok(FadeAction::ProjectDevWrite) {
        zh_can.push("开发");
        en_can.push("develop");
    }
    if is_ok(FadeAction::ProjectPublishSubmit) {
        zh_can.push("提交发布");
        en_can.push("submit releases");
    }
    if is_ok(FadeAction::AppUse) {
        zh_can.push("使用应用");
        en_can.push("use apps");
    }
    if is_ok(FadeAction::AppOperate) {
        zh_can.push("运维应用");
        en_can.push("operate apps");
    }
    if is_ok(FadeAction::WorkflowRun) {
        zh_can.push("运行工作流");
        en_can.push("run workflows");
    }
    if is_ok(FadeAction::ProjectPublishApprove) {
        zh_can.push("审核发布");
        en_can.push("approve publications");
    }
    if !zh_can.is_empty() {
        zh_parts.push(format!("{name}可以{}", zh_can.join("、")));
        en_parts.push(format!("{name} can {}", en_can.join(", ")));
    } else {
        zh_parts.push(format!("{name}当前在目标范围内仅具受限只读或无可执行操作"));
        en_parts.push(format!("{name} has limited read-only or no executable actions in target scope"));
    }
    if !is_ok(FadeAction::ProjectExport) {
        zh_parts.push("不能导出".to_string());
        en_parts.push("cannot export".to_string());
    }
    if let Some(d) = entry_of(FadeAction::LocalRuntimeExec)
        && !d.allowed
    {
        if d.source == "device_missing" {
            zh_parts.push("本机运行缺少设备许可".to_string());
            en_parts.push("local runtime missing device authorization".to_string());
        } else {
            zh_parts.push("本机运行未授权".to_string());
            en_parts.push("local runtime not granted".to_string());
        }
    }
    if !is_ok(FadeAction::RemoteDeployProd) {
        zh_parts.push("生产部署未授权".to_string());
        en_parts.push("production deploy not granted".to_string());
    }

    EffectivePermissionPreviewResponse {
        member_id: if normalized.member_id.trim().is_empty() {
            None
        } else {
            Some(normalized.member_id.clone())
        },
        display_name: name,
        role_id: normalized.role_id.clone(),
        role_name: normalized.role_name.clone(),
        effective_actions: normalized.effective_actions.clone(),
        decisions,
        summary_zh: format!("{}。", zh_parts.join("；")),
        summary_en: format!("{}.", en_parts.join("; ")),
        approvers,
    }
}

/// 5-Step Revocation Trigger & Delivery Status (`access.md` §3, `F02-05`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FadeRevocationTrigger {
    MemberVoluntaryLeave,
    AdminRemoveMember,
    DeviceRevoked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FadeRevocationState {
    PendingDelivery,
    WorkspaceLocked,
    UnsyncedQuarantined,
    LockedRetryPending,
    CleanedVerified,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct FadeRevocationOrder {
    pub revocation_id: String,
    pub org_instance_id: String,
    pub organization_id: String,
    pub workspace_id: String,
    pub member_id: String,
    /// When `Some`, revokes only that single device; when `None`, revokes member across all devices!
    #[serde(default)]
    pub target_device_id: Option<String>,
    pub trigger: FadeRevocationTrigger,
    pub state: FadeRevocationState,
    pub reason: String,
    #[serde(default)]
    pub quarantined_unsynced_bundle: Option<String>,
    #[serde(default)]
    pub cleaned_asset_ids: Vec<String>,
    #[serde(default)]
    pub failed_asset_ids: Vec<String>,
    #[serde(default)]
    pub last_failure_reason: Option<String>,
    pub issued_by: String,
    pub issued_at: String,
    pub updated_at: String,
}

/// Offline handoff inventory. A manifest alone is never evidence of receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FadeHandoffManifest {
    pub schema_version: u32,
    pub revocation_id: String,
    pub workspace_id: String,
    pub device_id: String,
    pub member_id: String,
    pub files: std::collections::BTreeMap<String, String>,
}

impl FadeHandoffManifest {
    pub fn matches_order(&self, order: &FadeRevocationOrder, device: &str) -> bool {
        self.schema_version == 1
            && !self.files.is_empty()
            && self.revocation_id == order.revocation_id
            && self.workspace_id == order.workspace_id
            && self.member_id == order.member_id
            && self.device_id == device
            && order.target_device_id.as_deref().is_none_or(|d| d == device)
    }

    pub fn signing_bytes(&self) -> Result<Vec<u8>, serde_json::Error> {
        serde_json::to_vec(&("wpmmcc.fade.handoff.received.v1", self))
    }

    pub fn verify_receipt(&self, public_key: &str, signature: &str) -> bool {
        let (Ok(key), Ok(sig), Ok(data)) = (
            B64.decode(public_key),
            B64.decode(signature.trim()),
            self.signing_bytes(),
        ) else {
            return false;
        };
        UnparsedPublicKey::new(&ED25519, key).verify(&data, &sig).is_ok()
    }
}

/// Unified 5-Type Application taxonomy. `WorkflowApp` is the application-menu category for
/// workflow-driven solutions deployed from a project (`docs/02` §6.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Type, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FadeAppType {
    ContainerService,
    Shortcut,
    DataConnection,
    ProjectOutput,
    WorkflowApp,
}

impl FadeAppType {
    /// Stable category key used by filters, UI tabs and QA selectors.
    pub fn category_key(&self) -> &'static str {
        match self {
            Self::ContainerService => "container_service",
            Self::Shortcut => "shortcut",
            Self::DataConnection => "data_connection",
            Self::ProjectOutput => "project_output",
            Self::WorkflowApp => "workflow_app",
        }
    }

    /// Deployment requires selecting a container for `ContainerService`; other types depend on
    /// their runtime carrier (see `docs/02` §6.3 and open question Q12).
    pub fn requires_container_for_deploy(&self) -> bool {
        matches!(self, Self::ContainerService)
    }
}

/// Workflow application specification (`FadeAppType::WorkflowApp`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct AppWorkflowSpec {
    pub workflow_id: String,
    #[serde(default)]
    pub workflow_version: Option<String>,
    /// `"manual"` | `"cron"` | `"webhook"` etc.
    #[serde(default)]
    pub trigger_mode: Option<String>,
    #[serde(default)]
    pub target_execution_host: Option<String>,
    #[serde(default)]
    pub entrypoint: Option<String>,
}

fn default_container_service() -> FadeAppType {
    FadeAppType::ContainerService
}

fn default_true() -> bool {
    true
}

/// Shortcut application launch specification (`FadeAppType::Shortcut`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct AppShortcutSpec {
    /// `"local_binary"` | `"external_url"` | `"system_app"`
    pub target_kind: String,
    pub target: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub working_dir: Option<String>,
    #[serde(default)]
    pub open_in_browser: bool,
    #[serde(default)]
    pub icon: Option<String>,
}

/// Data connection / MCP connector specification (`FadeAppType::DataConnection`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct AppDataConnectionSpec {
    pub platform_id: String,
    /// `"official_remote_http"` | `"self_hosted_container"` | `"org_mcp_gateway"`
    pub transport_kind: String,
    #[serde(default)]
    pub credential_ref: Option<String>,
    /// `"oauth2_pkce"` | `"bearer_token"` | `"api_key"` | `"org_gateway"`
    pub auth_mode: String,
    /// `"read_only"` | `"read_write"`
    pub granted_scopes: String,
    /// `"personal"` | `"org_gateway"`
    pub source_scope: String,
    #[serde(default)]
    pub endpoint_url: Option<String>,
    #[serde(default)]
    pub container_id: Option<String>,
    #[serde(default)]
    pub org_connection_id: Option<String>,
}

/// Uniform workflow node projection across all 4 application types (Phase 2A/2C).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct WorkflowNodeDescriptor {
    pub app_id: String,
    pub app_type: FadeAppType,
    #[serde(default)]
    pub input_schema: serde_json::Value,
    #[serde(default)]
    pub output_schema: serde_json::Value,
    /// `"http_endpoint"` | `"mcp_tool_call"` | `"local_exec"` | `"container_exec"` | `"workflow_trigger"`
    pub invocation_kind: String,
    #[serde(default)]
    pub entrypoint: Option<String>,
}

/// First-class Application, Release, and Deployment models (`F04-01`..`F04-05`, Phase 2A Decision #19).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct FadeApplication {
    pub envelope: FadeAssetEnvelope,
    pub app_id: String,
    pub name: String,
    #[serde(default = "default_container_service")]
    pub app_type: FadeAppType,
    /// `"direct_template"` | `"project_release"` | `"shortcut"` | `"data_connection"` | `"workflow_app"`
    pub origin_kind: String,
    #[serde(default)]
    pub source_template_id: Option<String>,
    #[serde(default)]
    pub source_project_id: Option<String>,
    #[serde(default)]
    pub source_project_root_path: Option<String>,
    #[serde(default)]
    pub source_archive_path: Option<String>,
    pub has_source_code: bool,
    pub license_spdx: String,
    pub license_allows_modification: bool,
    #[serde(default)]
    pub active_release_id: Option<String>,
    #[serde(default)]
    pub shortcut_spec: Option<AppShortcutSpec>,
    #[serde(default)]
    pub data_connection_spec: Option<AppDataConnectionSpec>,
    #[serde(default)]
    pub workflow_app_spec: Option<AppWorkflowSpec>,
    #[serde(default = "default_true")]
    pub workflow_node_capable: bool,
    #[serde(default)]
    pub workflow_node_descriptor: Option<WorkflowNodeDescriptor>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct FadeRelease {
    pub envelope: FadeAssetEnvelope,
    pub release_id: String,
    pub app_id: String,
    pub version: String,
    pub artifact_sha256: String,
    #[serde(default)]
    pub source_project_id: Option<String>,
    #[serde(default)]
    pub source_checkpoint_id: Option<String>,
    pub entrypoint_spec: String,
    pub default_port: u16,
    pub notes: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct FadeDeployment {
    pub envelope: FadeAssetEnvelope,
    pub deployment_id: String,
    pub app_id: String,
    pub release_id: String,
    #[serde(default)]
    pub previous_release_id: Option<String>,
    pub target_host_id: String,
    pub host_port: u16,
    /// `"docker_compose"` | `"local_http_process"` | `"remote_ssh_compose"`
    pub driver_kind: String,
    /// `"planned"` | `"starting"` | `"runtime_running"` | `"stopped"` | `"engine_unavailable"` | `"failed"`
    pub runtime_state: String,
    /// `"unknown"` | `"business_healthy"` | `"business_unhealthy"`
    pub business_health_state: String,
    #[serde(default)]
    pub runtime_pid: Option<u32>,
    #[serde(default)]
    pub access_url: Option<String>,
    #[serde(default)]
    pub container_id: Option<String>,
    #[serde(default)]
    pub attached_volume_ids: Vec<String>,
    #[serde(default)]
    pub last_health_checked_at: Option<String>,
    #[serde(default)]
    pub last_error: Option<String>,
}

/// Pre-uninstall dependency & retention manifest (`README.md` §3, `F04-05`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct FadeAppUninstallPreview {
    pub app_id: String,
    pub workspace_id: String,
    pub deployment_ids_to_remove: Vec<String>,
    pub host_ports_to_release: Vec<u16>,
    pub retained_source_project_id: Option<String>,
    pub retained_data_volume_ids: Vec<String>,
    pub impact_summary: String,
}

/// Project lifecycle status shown in project lists and the workbench (`docs/02` §3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Type, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProjectStatus {
    Pending,
    Developing,
    Maintaining,
}

impl ProjectStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Developing => "developing",
            Self::Maintaining => "maintaining",
        }
    }

    pub fn from_status_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "pending" => Some(Self::Pending),
            "developing" => Some(Self::Developing),
            "maintaining" => Some(Self::Maintaining),
            _ => None,
        }
    }
}

/// Recent activity window used when deriving `developing` status (`docs/02` §3.2, Q5 open).
pub const PROJECT_STATUS_ACTIVE_WINDOW_DAYS: i64 = 14;

/// Effective project status snapshot: manual override wins over derived status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct ProjectStatusSnapshot {
    pub effective: ProjectStatus,
    pub derived: ProjectStatus,
    #[serde(default)]
    pub override_status: Option<ProjectStatus>,
    #[serde(default)]
    pub override_by: Option<String>,
    #[serde(default)]
    pub override_at: Option<String>,
    pub derived_at: String,
}

/// Channel container asset record (`docs/02` §7.2, `Q9`): represents either a channel-managed
/// container on a channel host or a member's local container joined into a channel workspace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct ChannelContainerRecord {
    pub container_id: String,
    pub envelope: FadeAssetEnvelope,
    /// `"channel_managed"` | `"joined_local"`
    pub origin_kind: String,
    #[serde(default)]
    pub local_container_id: Option<String>,
    #[serde(default)]
    pub owner_member_id: Option<String>,
    #[serde(default)]
    pub shared_from_device_id: Option<String>,
    #[serde(default)]
    pub image: String,
    #[serde(default)]
    pub host_port: u16,
    #[serde(default)]
    pub container_port: u16,
    #[serde(default)]
    pub runtime_status: String,
    #[serde(default = "default_true_flag")]
    pub channel_enabled: bool,
    #[serde(default)]
    pub last_seen_at: Option<String>,
    pub updated_at: String,
}

fn default_true_flag() -> bool {
    true
}

/// Check whether an active channel member may view/use a channel container (`Q9` / `A1`):
/// - Owner/Admin always have governance visibility;
/// - A joined local container's owner member can always use their own container;
/// - Other members require explicit `granted_container_ids` (or `granted_host_ids` for channel-managed host containers).
pub fn member_can_use_org_container(
    member: &FadeOrgMemberGrant,
    container_id: &str,
    owner_member_id: Option<&str>,
    host_id: Option<&str>,
) -> bool {
    if member.status != "active" {
        return false;
    }
    if member.is_owner_or_admin() {
        return true;
    }
    if owner_member_id.is_some_and(|owner| owner == member.member_id) {
        return true;
    }
    if member.granted_container_ids.iter().any(|id| id == container_id) {
        return true;
    }
    if let Some(hid) = host_id
        && !hid.starts_with("device:")
        && member.granted_host_ids.iter().any(|h| h == hid)
    {
        return true;
    }
    false
}

/// Channel project metadata stored in `org_projects.meta_json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct ChannelProjectMeta {
    /// `local_publish` | `channel_template` | `channel_app_convert` | `channel_blank` | `channel_import`
    pub creation_source: String,
    #[serde(default)]
    pub origin: Option<String>,
    pub current_revision: u32,
    #[serde(default)]
    pub created_by_member_id: String,
    pub created_at: String,
}

/// Publication / revision review request state machine (`docs/02` §5.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProjectPublicationStatus {
    PendingReview,
    Approved,
    Rejected,
    Withdrawn,
}

impl ProjectPublicationStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::PendingReview => "pending_review",
            Self::Approved => "approved",
            Self::Rejected => "rejected",
            Self::Withdrawn => "withdrawn",
        }
    }

    pub fn from_status_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "pending_review" | "pending" => Some(Self::PendingReview),
            "approved" => Some(Self::Approved),
            "rejected" => Some(Self::Rejected),
            "withdrawn" => Some(Self::Withdrawn),
            _ => None,
        }
    }
}

/// Origin of a publication request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProjectPublicationSourceKind {
    LocalPublish,
    ChannelTemplate,
    ChannelAppConvert,
    ChannelBlank,
    ChannelImport,
    WorkingCopyRevision,
}

impl ProjectPublicationSourceKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::LocalPublish => "local_publish",
            Self::ChannelTemplate => "channel_template",
            Self::ChannelAppConvert => "channel_app_convert",
            Self::ChannelBlank => "channel_blank",
            Self::ChannelImport => "channel_import",
            Self::WorkingCopyRevision => "working_copy_revision",
        }
    }

    pub fn from_kind_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "local_publish" => Some(Self::LocalPublish),
            "channel_template" => Some(Self::ChannelTemplate),
            "channel_app_convert" => Some(Self::ChannelAppConvert),
            "channel_blank" => Some(Self::ChannelBlank),
            "channel_import" => Some(Self::ChannelImport),
            "working_copy_revision" => Some(Self::WorkingCopyRevision),
            _ => None,
        }
    }

    /// Direct in-channel creation kinds governed by `project_create_requires_review`.
    pub fn is_channel_direct_create(&self) -> bool {
        matches!(
            self,
            Self::ChannelTemplate
                | Self::ChannelAppConvert
                | Self::ChannelBlank
                | Self::ChannelImport
        )
    }
}

/// One file entry in a project snapshot manifest (`docs/02` §4.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct ProjectSnapshotFile {
    pub path: String,
    #[specta(type = f64)]
    pub size_bytes: u64,
    pub sha256: String,
}

/// Manifest uploaded alongside a project snapshot archive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct ProjectSnapshotManifest {
    pub schema_version: u32,
    #[serde(default)]
    pub source_project_id: Option<String>,
    pub display_name: String,
    #[serde(default)]
    pub submitted_by_member_id: Option<String>,
    #[serde(default)]
    pub created_at: Option<String>,
    #[serde(default)]
    pub base_revision: Option<u32>,
    #[serde(default)]
    pub files: Vec<ProjectSnapshotFile>,
    #[serde(default)]
    pub excluded: Vec<String>,
}

/// Immutable approved revision of a channel project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct ChannelProjectRevision {
    pub project_id: String,
    pub revision: u32,
    pub publication_id: String,
    pub archive_sha256: String,
    #[specta(type = f64)]
    pub archive_size_bytes: u64,
    #[serde(default)]
    pub archive_storage_path: Option<String>,
    #[serde(default)]
    pub manifest_json: Value,
    pub remote_only: bool,
    pub export_allowed: bool,
    pub created_by_member_id: String,
    pub approved_by_member_id: String,
    pub approved_at: String,
    #[serde(default)]
    pub restored_from_revision: Option<u32>,
    #[serde(default)]
    pub rollback_note: Option<String>,
}

/// Channel project publication / revision / direct-create request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct ChannelProjectPublication {
    pub publication_id: String,
    #[serde(default)]
    pub target_project_id: Option<String>,
    #[serde(default)]
    pub base_revision: Option<u32>,
    pub source_kind: ProjectPublicationSourceKind,
    pub submitted_by_member_id: String,
    #[serde(default)]
    pub submitted_by_login: Option<String>,
    #[serde(default)]
    pub submitted_device_id: Option<String>,
    pub submitted_at: String,
    pub status: ProjectPublicationStatus,
    #[serde(default)]
    pub proposed_revision: Option<u32>,
    pub display_name: String,
    #[serde(default)]
    pub manifest_json: Value,
    pub archive_sha256: String,
    #[specta(type = f64)]
    pub archive_size_bytes: u64,
    pub remote_only: bool,
    pub export_allowed: bool,
    #[serde(default)]
    pub submission_note: Option<String>,
    #[serde(default)]
    pub review_note: Option<String>,
    #[serde(default)]
    pub reviewed_by_member_id: Option<String>,
    #[serde(default)]
    pub reviewed_by_login: Option<String>,
    #[serde(default)]
    pub reviewed_at: Option<String>,
    #[serde(default)]
    pub created_project_envelope_json: Option<Value>,
    pub created_at: String,
    pub updated_at: String,
}

/// Signed local runtime grant issued by the channel server for running a channel project in a
/// member-owned local container (`docs/02` §4.2/§5.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct OrgRuntimeGrantPayload {
    pub grant_id: String,
    pub binding_id: String,
    pub org_instance_id: String,
    pub organization_id: String,
    pub workspace_id: String,
    pub member_id: String,
    pub device_id: String,
    pub project_id: String,
    pub project_revision: u32,
    #[specta(type = f64)]
    pub policy_version: u64,
    pub issued_at: String,
    pub expires_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct SignedOrgRuntimeGrant {
    pub payload: OrgRuntimeGrantPayload,
    pub org_public_key_b64: String,
    pub signature_b64: String,
}

impl SignedOrgRuntimeGrant {
    pub fn sign_with_keypair(
        payload: OrgRuntimeGrantPayload,
        keypair: &Ed25519KeyPair,
    ) -> Result<Self, String> {
        let msg = serde_json::to_vec(&payload).map_err(|e| e.to_string())?;
        let sig = keypair.sign(&msg);
        Ok(Self {
            payload,
            org_public_key_b64: B64.encode(keypair.public_key().as_ref()),
            signature_b64: B64.encode(sig.as_ref()),
        })
    }

    pub fn verify(&self, expected_org_pubkey_b64: &str) -> Result<(), String> {
        let pub_bytes = B64
            .decode(expected_org_pubkey_b64.trim())
            .map_err(|e| format!("invalid org pubkey: {e}"))?;
        let sig_bytes = B64
            .decode(self.signature_b64.trim())
            .map_err(|e| format!("invalid runtime grant signature: {e}"))?;
        let msg = serde_json::to_vec(&self.payload).map_err(|e| e.to_string())?;
        UnparsedPublicKey::new(&ED25519, &pub_bytes)
            .verify(&msg, &sig_bytes)
            .map_err(|_| "RUNTIME_GRANT_SIGNATURE_INVALID".to_string())
    }

    pub fn verify_active_at(
        &self,
        expected_org_pubkey_b64: &str,
        workspace_id: &str,
        member_id: &str,
        device_id: &str,
        now_rfc3339: &str,
    ) -> Result<(), String> {
        self.verify(expected_org_pubkey_b64)?;
        if self.payload.workspace_id != workspace_id
            || self.payload.member_id != member_id
            || self.payload.device_id != device_id
        {
            return Err("RUNTIME_GRANT_SCOPE_MISMATCH".into());
        }
        let issued = chrono::DateTime::parse_from_rfc3339(&self.payload.issued_at)
            .map_err(|_| "RUNTIME_GRANT_INVALID_ISSUED_AT".to_string())?;
        let exp = chrono::DateTime::parse_from_rfc3339(&self.payload.expires_at)
            .map_err(|_| "RUNTIME_GRANT_INVALID_EXPIRES_AT".to_string())?;
        let now = chrono::DateTime::parse_from_rfc3339(now_rfc3339)
            .map_err(|_| "RUNTIME_GRANT_INVALID_NOW".to_string())?;
        if exp <= issued || now < issued || now >= exp {
            return Err("RUNTIME_GRANT_EXPIRED".into());
        }
        Ok(())
    }
}

/// Client-side local runtime binding state machine (`active → releasing → stopped_released/revoked/expired`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum LocalRuntimeBindingState {
    Active,
    Releasing,
    StoppedReleased,
    Revoked,
    Expired,
}

impl LocalRuntimeBindingState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Releasing => "releasing",
            Self::StoppedReleased => "stopped_released",
            Self::Revoked => "revoked",
            Self::Expired => "expired",
        }
    }

    pub fn from_state_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "active" => Some(Self::Active),
            "releasing" => Some(Self::Releasing),
            "stopped_released" => Some(Self::StoppedReleased),
            "revoked" => Some(Self::Revoked),
            "expired" => Some(Self::Expired),
            _ => None,
        }
    }
}

/// Local runtime binding stored by the client (personal workspace state). It records a runtime
/// relationship only; neither the local container nor the channel project changes ownership.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct LocalRuntimeBinding {
    pub binding_id: String,
    pub container_id: String,
    pub local_workspace_id: String,
    pub channel_workspace_id: String,
    pub channel_instance_id: String,
    pub channel_id: String,
    pub channel_project_id: String,
    pub project_revision: u32,
    pub created_by_member_id: String,
    pub created_by_device_id: String,
    #[serde(default)]
    pub created_at: String,
    #[serde(default)]
    pub updated_at: String,
    pub state: LocalRuntimeBindingState,
    pub runtime_grant_id: String,
    #[specta(type = f64)]
    pub policy_version: u64,
    pub granted_at: String,
    pub expires_at: String,
    pub last_verified_at: String,
    #[serde(default)]
    pub release_reason: Option<String>,
    #[serde(default)]
    pub released_at: Option<String>,
    #[serde(default)]
    pub runtime_grant: Option<SignedOrgRuntimeGrant>,
}

impl LocalRuntimeBinding {
    pub fn is_expired_at(&self, now_rfc3339: &str) -> bool {
        match (
            chrono::DateTime::parse_from_rfc3339(&self.expires_at),
            chrono::DateTime::parse_from_rfc3339(now_rfc3339),
        ) {
            (Ok(exp), Ok(now)) => now >= exp,
            _ => true,
        }
    }
}

/// Channel-side record of a member's local runtime binding (`org_runtime_bindings`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct OrgRuntimeBindingRecord {
    pub binding_id: String,
    pub organization_id: String,
    pub member_id: String,
    pub device_id: String,
    pub project_id: String,
    pub project_revision: u32,
    #[specta(type = f64)]
    pub policy_version: u64,
    /// `active` | `released` | `revoked` | `expired`
    pub status: String,
    pub grant_expires_at: String,
    pub lease_expires_at: String,
    pub created_at: String,
    pub last_verified_at: String,
    #[serde(default)]
    pub released_at: Option<String>,
    #[serde(default)]
    pub release_reason: Option<String>,
    #[serde(default)]
    pub audit_ref: Option<String>,
}

/// Local project association with a published channel project / last submitted baseline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct LocalProjectChannelLink {
    pub channel_workspace_id: String,
    pub channel_project_id: String,
    /// Latest approved channel revision this local project has synced / published against.
    #[serde(default)]
    pub base_revision: Option<u32>,
    #[serde(default)]
    pub last_publication_id: Option<String>,
    #[serde(default)]
    pub last_submitted_base_revision: Option<u32>,
    #[serde(default)]
    pub updated_at: String,
}

/// Metadata stored on a personal project that was created as a channel working copy (`docs/02` §4.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct WorkingCopyChannelOrigin {
    pub channel_workspace_id: String,
    #[serde(default)]
    pub channel_instance_id: String,
    #[serde(default)]
    pub channel_id: String,
    pub channel_project_id: String,
    pub base_revision: u32,
    #[serde(default)]
    pub archive_sha256: String,
    #[serde(default)]
    pub base_remote_only: bool,
    /// Locked when permission/lease/license is lost; files are preserved and editing/sync/submit are denied.
    #[serde(default)]
    pub locked: bool,
    #[serde(default)]
    pub locked_reason: Option<String>,
    #[serde(default)]
    pub last_submitted_revision: Option<u32>,
    #[serde(default)]
    pub created_at: String,
    #[serde(default)]
    pub updated_at: String,
}

/// Strict SPDX modifiable-license evaluator (`B04` / `Q08`).
///
/// Parses SPDX expressions with `AND`, `OR`, `WITH`, and parentheses against an explicit allowlist
/// of OSI permissive/copyleft and modifiable Creative Commons licenses.
/// Strictly fail-closed on empty strings, `UNLICENSED`, `unknown`, `NONE`, `SEE LICENSE*`,
/// `Proprietary*`, `All Rights Reserved`, `Commercial*`, `Closed*`, `BUSL-*`, `SSPL-*`,
/// `*-ND*`, `LicenseRef-*`, malformed expressions, and arbitrary unrecognized identifiers.
pub fn spdx_license_allows_derivation(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return false;
    }

    #[derive(Debug, PartialEq, Eq)]
    enum Tok<'a> {
        LParen,
        RParen,
        And,
        Or,
        With,
        Ident(&'a str),
    }

    fn tokenize(input: &str) -> Option<Vec<Tok<'_>>> {
        let bytes = input.as_bytes();
        let mut tokens = Vec::new();
        let mut i = 0usize;
        while i < bytes.len() {
            match bytes[i] {
                b' ' | b'\t' | b'\r' | b'\n' => {
                    i += 1;
                }
                b'(' => {
                    tokens.push(Tok::LParen);
                    i += 1;
                }
                b')' => {
                    tokens.push(Tok::RParen);
                    i += 1;
                }
                _ => {
                    let start = i;
                    while i < bytes.len() {
                        let b = bytes[i];
                        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'+') {
                            i += 1;
                        } else if matches!(b, b' ' | b'\t' | b'\r' | b'\n' | b'(' | b')') {
                            break;
                        } else {
                            return None;
                        }
                    }
                    let word = &input[start..i];
                    if word.is_empty() {
                        return None;
                    }
                    let tok = match word {
                        "AND" => Tok::And,
                        "OR" => Tok::Or,
                        "WITH" => Tok::With,
                        _ => Tok::Ident(word),
                    };
                    tokens.push(tok);
                }
            }
        }
        if tokens.is_empty() {
            None
        } else {
            Some(tokens)
        }
    }

    fn is_invalid_spdx_placeholder(id: &str) -> bool {
        let lower = id.to_ascii_lowercase();
        matches!(
            lower.as_str(),
            "" | "unlicensed" | "unknown" | "none" | "noassertion"
        )
    }

    fn is_allowed_spdx_license_id(id: &str) -> bool {
        let lower = id.to_ascii_lowercase();
        if lower.is_empty()
            || lower.starts_with("licenseref-")
            || lower.starts_with("documentref-")
            || lower.starts_with("proprietary")
            || lower.starts_with("commercial")
            || lower.starts_with("closed")
            || lower.starts_with("busl-")
            || lower.starts_with("sspl-")
            || lower.contains("-nd")
        {
            return false;
        }
        matches!(
            lower.as_str(),
            "mit"
                | "mit-0"
                | "apache-2.0"
                | "bsd-2-clause"
                | "bsd-2-clause-patent"
                | "bsd-3-clause"
                | "isc"
                | "mpl-2.0"
                | "gpl-2.0-only"
                | "gpl-2.0-or-later"
                | "gpl-2.0"
                | "gpl-2.0+"
                | "gpl-3.0-only"
                | "gpl-3.0-or-later"
                | "gpl-3.0"
                | "gpl-3.0+"
                | "lgpl-2.1-only"
                | "lgpl-2.1-or-later"
                | "lgpl-2.1"
                | "lgpl-2.1+"
                | "lgpl-3.0-only"
                | "lgpl-3.0-or-later"
                | "lgpl-3.0"
                | "lgpl-3.0+"
                | "agpl-3.0-only"
                | "agpl-3.0-or-later"
                | "agpl-3.0"
                | "agpl-3.0+"
                | "unlicense"
                | "0bsd"
                | "cc0-1.0"
                | "cc-by-4.0"
                | "cc-by-sa-4.0"
                | "cc-by-3.0"
                | "cc-by-sa-3.0"
                | "zlib"
                | "bsl-1.0"
                | "epl-2.0"
                | "eupl-1.2"
                | "postgresql"
                | "wtfpl"
                | "artistic-2.0"
        )
    }

    fn is_allowed_spdx_exception_id(id: &str) -> bool {
        let lower = id.to_ascii_lowercase();
        matches!(
            lower.as_str(),
            "llvm-exception"
                | "classpath-exception-2.0"
                | "gcc-exception-3.1"
                | "bison-exception-2.2"
                | "autoconf-exception-2.0"
                | "autoconf-exception-3.0"
                | "font-exception-2.0"
                | "libtool-exception"
                | "universal-foss-exception-1.0"
                | "linux-syscall-note"
                | "swift-exception"
        )
    }

    struct Parser<'a> {
        tokens: Vec<Tok<'a>>,
        pos: usize,
    }

    impl<'a> Parser<'a> {
        fn peek(&self) -> Option<&Tok<'a>> {
            self.tokens.get(self.pos)
        }

        fn next(&mut self) -> Option<&Tok<'a>> {
            let tok = self.tokens.get(self.pos)?;
            self.pos += 1;
            Some(tok)
        }

        fn parse_or(&mut self) -> Option<bool> {
            let mut acc = self.parse_and()?;
            while matches!(self.peek(), Some(Tok::Or)) {
                self.next();
                let rhs = self.parse_and()?;
                acc = acc || rhs;
            }
            Some(acc)
        }

        fn parse_and(&mut self) -> Option<bool> {
            let mut acc = self.parse_primary()?;
            while matches!(self.peek(), Some(Tok::And)) {
                self.next();
                let rhs = self.parse_primary()?;
                acc = acc && rhs;
            }
            Some(acc)
        }

        fn parse_primary(&mut self) -> Option<bool> {
            match self.next()? {
                Tok::LParen => {
                    let val = self.parse_or()?;
                    if !matches!(self.next(), Some(Tok::RParen)) {
                        return None;
                    }
                    Some(val)
                }
                Tok::Ident(id) => {
                    let id = *id;
                    if is_invalid_spdx_placeholder(id) {
                        return None;
                    }
                    let base_ok = is_allowed_spdx_license_id(id);
                    if matches!(self.peek(), Some(Tok::With)) {
                        self.next();
                        let exc = match self.next()? {
                            Tok::Ident(e) => *e,
                            _ => return None,
                        };
                        if is_invalid_spdx_placeholder(exc) {
                            return None;
                        }
                        Some(base_ok && is_allowed_spdx_exception_id(exc))
                    } else {
                        Some(base_ok)
                    }
                }
                _ => None,
            }
        }
    }

    let Some(tokens) = tokenize(trimmed) else {
        return false;
    };
    let mut parser = Parser { tokens, pos: 0 };
    match parser.parse_or() {
        Some(allowed) if parser.pos == parser.tokens.len() => allowed,
        _ => false,
    }
}

/// `Q08` & `F04-03`: Application -> Development Project conversion validator.
/// Must have ALL FOUR:
/// ① `app_type` is `ProjectOutput` or `ContainerService` (never `Shortcut` or `DataConnection`),
/// ② verifiable source archive (`has_source_code && !source_archive_path.is_empty()`),
/// ③ modifiable license (`license_allows_modification && spdx_license_allows_derivation(&license_spdx)`),
/// ④ `ProjectCreate` permission in the same workspace!
pub fn evaluate_q08_app_to_project_conversion(
    app: &FadeApplication,
    auth_check: Result<(), String>,
) -> Result<(), String> {
    if !matches!(
        app.app_type,
        FadeAppType::ProjectOutput | FadeAppType::ContainerService
    ) {
        return Err(format!(
            "Q08_APP_TYPE_UNSUPPORTED: 应用类型 `{:?}` 不支持派生为开发项目",
            app.app_type
        ));
    }
    if !app.has_source_code
        || app
            .source_archive_path
            .as_deref()
            .unwrap_or("")
            .trim()
            .is_empty()
    {
        return Err(
            "Q08_SOURCE_CODE_MISSING: 该应用仅包含运行镜像或运行时数据卷，不含可编辑源码包，禁止将运行数据当作源码转为开发项目"
                .into(),
        );
    }
    if !app.license_allows_modification || !spdx_license_allows_derivation(&app.license_spdx) {
        return Err(format!(
            "Q08_LICENSE_DISALLOWS_MODIFICATION: 当前应用许可证 `{}` 不允许二次修改或派生开发项目",
            app.license_spdx
        ));
    }
    if let Err(reason) = auth_check {
        return Err(format!("Q08_PERMISSION_DENIED: {reason}"));
    }
    Ok(())
}

/// `O-03`: Organization project visibility check — empty `granted_project_ids: []` means zero org projects
/// for non-Owner members (`Owner` has full org asset visibility).
pub fn member_can_view_org_project(mg: &FadeOrgMemberGrant, project_id: &str) -> bool {
    mg.is_owner() || mg.granted_project_ids.iter().any(|p| p == project_id)
}

/// `O-03`: Organization application visibility check — empty `granted_app_ids: []` means zero org apps
/// for non-Owner members, EXCEPT:
/// - `Owner` role has full org asset visibility;
/// - `DataConnection` apps synced from `GET /v1/channel/mcp-gateway/connections` (already filtered by `org_mcp_grants`)
///   or member-local personal draft `DataConnection` resources created by this member.
pub fn member_can_view_org_app(mg: &FadeOrgMemberGrant, app: &FadeApplication) -> bool {
    if mg.is_owner() || mg.granted_app_ids.iter().any(|id| id == &app.app_id) {
        return true;
    }
    if app.app_type == FadeAppType::DataConnection
        && let Some(ref spec) = app.data_connection_spec
    {
        if spec.source_scope == "org_gateway" || spec.org_connection_id.is_some() {
            return true;
        }
        if spec.source_scope == "personal" && app.envelope.created_by == mg.member_id {
            return true;
        }
    }
    false
}

/// `T0`–`T4` Template Maturity Level (`README.md` §5, `F05-02`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Type, JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TemplateMaturityTier {
    /// Metadata only -> View / Analyze
    T0,
    /// Stack identified -> Import for Dev
    T1,
    /// Inspectable deploy config generated -> Explicitly labeled "Try Install"
    T2,
    /// Real install + health check passed for exact `(version, target_platform)` -> 1-Click Install in that scope
    T3,
    /// Official continuously maintained + multi-platform verified -> Recommended
    T4,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct TemplatePlatformVerification {
    pub version: String,
    pub target_platform: String,
    pub real_install_succeeded: bool,
    pub health_check_passed: bool,
    pub verified_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct FadeTemplateCatalogEntry {
    pub template_id: String,
    /// `"public_official"` | `"public_community"` | `"oss_catalog"` | `"org_private"`
    pub catalog_scope: String,
    #[serde(default)]
    pub organization_id: Option<String>,
    /// `"app_template"` | `"dev_template"` | `"oss_project"` | `"skill"` | `"mcp"` | `"plugin"`
    pub resource_kind: String,
    pub name: String,
    pub version: String,
    pub license_spdx: String,
    pub has_stack_detected: bool,
    pub has_generated_deploy_config: bool,
    pub official_maintained: bool,
    #[serde(default)]
    pub verifications: Vec<TemplatePlatformVerification>,
    pub summary: String,
}

impl FadeTemplateCatalogEntry {
    /// Compute effective `T0`–`T4` maturity for a specific `(requested_version, target_platform)`.
    /// Version or platform mismatch NEVER inherits old `T3`/`T4` evidence (`README.md` §5)!
    pub fn effective_maturity_for(
        &self,
        requested_version: &str,
        target_platform: &str,
    ) -> TemplateMaturityTier {
        let matching_verified: BTreeSet<&str> = self
            .verifications
            .iter()
            .filter(|v| {
                !requested_version.trim().is_empty()
                    && requested_version.trim() == self.version
                    && v.version == requested_version.trim()
                    && !v.target_platform.trim().is_empty()
                    && chrono::DateTime::parse_from_rfc3339(&v.verified_at).is_ok()
                    && v.real_install_succeeded
                    && v.health_check_passed
            })
            .map(|v| v.target_platform.as_str())
            .collect();

        if self.official_maintained
            && matching_verified.contains(target_platform.trim())
            && matching_verified.len() >= 2
        {
            return TemplateMaturityTier::T4;
        }
        if matching_verified.contains(target_platform.trim()) {
            return TemplateMaturityTier::T3;
        }
        if self.has_generated_deploy_config {
            return TemplateMaturityTier::T2;
        }
        if self.has_stack_detected {
            return TemplateMaturityTier::T1;
        }
        TemplateMaturityTier::T0
    }

    pub fn allows_verified_one_click_install(
        &self,
        requested_version: &str,
        target_platform: &str,
    ) -> bool {
        matches!(
            self.effective_maturity_for(requested_version, target_platform),
            TemplateMaturityTier::T3 | TemplateMaturityTier::T4
        )
    }
}

/// Clear scope distinction for Desktop Template Center & SkillsView (`官方 / Official` vs `本频道 / This Channel`, Phase 2D Decision #18).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Type, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FadeTemplateSourceScope {
    Official,
    ThisOrg,
}

fn default_this_org_scope() -> FadeTemplateSourceScope {
    FadeTemplateSourceScope::ThisOrg
}

fn default_org_tpl_review_status() -> String {
    "pending_review".to_string()
}

fn default_org_tpl_storage_backend() -> String {
    "org_server_disk".to_string()
}

/// Organization-scoped template / skill record stored in `org-server.sqlite` v4 with 2 GiB streaming & visibility governance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct FadeOrgTemplateRecord {
    pub template_id: String,
    pub organization_id: String,
    pub name: String,
    pub resource_kind: String,
    #[serde(default = "default_this_org_scope")]
    pub source_scope: FadeTemplateSourceScope,
    /// `"all_members"` | `"departments"` | `"members"`
    pub visibility: String,
    pub latest_version: String,
    pub approved_internal: bool,
    #[serde(default = "default_org_tpl_review_status")]
    pub review_status: String,
    #[serde(default)]
    #[specta(type = f64)]
    pub size_bytes: u64,
    #[serde(default)]
    pub sha256: String,
    #[serde(default = "default_org_tpl_storage_backend")]
    pub storage_backend: String,
    #[serde(default)]
    pub visible_department_ids: Vec<String>,
    #[serde(default)]
    pub visible_member_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_public_key_b64: Option<String>,
    #[serde(default)]
    pub summary: String,
    pub created_by: String,
    pub updated_at: String,
}

/// 4-Stage Remote Host Readiness Report (`F03-03`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct FadeRemoteHostReadiness {
    pub host_id: String,
    pub workspace_id: String,
    pub network_reachable: bool,
    pub auth_verified: bool,
    pub engine_available: bool,
    pub deploy_ready: bool,
    pub available_cpu_cores: u32,
    #[specta(type = f64)]
    pub available_memory_mb: u64,
    #[specta(type = f64)]
    pub available_disk_mb: u64,
    pub budget_advisory: String,
}

/// Pinned Background Queue Task (`access.md` §1, `Q06`, `F01-02`, `F07-04`).
/// Fixes `(workspace_id, member_id, device_id, target_asset_id, policy_version)` at enqueue time!
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct FadeQueuedTask {
    pub task_id: String,
    pub pinned_workspace_id: String,
    #[serde(default)]
    pub pinned_organization_id: Option<String>,
    #[serde(default)]
    pub pinned_member_id: Option<String>,
    pub pinned_device_id: String,
    pub pinned_target_asset_id: String,
    #[specta(type = f64)]
    pub pinned_policy_version: u64,
    /// `"dev_agent_probe"` | `"dev"` | `"install"` | `"deploy"` | `"backup"` | `"restore"` | `"revocation_cleanup"`
    pub task_kind: String,
    /// `"deploy_continuation"` | `"container_ops"` | `"app_ops"` | `"workflow_trigger"` | `"backup_anomaly"` | `"revocation_cleanup"` | `"agent_probe"`
    #[serde(default)]
    pub task_category: Option<String>,
    /// `"formal"` | `"mock_test"` (`F06-03` — formal never silently falls back to mock!)
    pub execution_mode: String,
    pub title: String,
    /// `"queued"` | `"running"` | `"tool_available"` | `"succeeded"` | `"failed"` | `"cancelled"` | `"aborted_by_revocation"` | `"simulated"`
    pub status: String,
    pub progress_pct: u8,
    #[serde(default)]
    pub error_code: Option<String>,
    #[serde(default)]
    pub error_message: Option<String>,
    #[serde(default)]
    pub result_summary: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

/// Legacy Profile Migration Report (`F01-05`, `access.md` §1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct FadeLegacyMigrationReport {
    pub migration_id: String,
    pub backup_checkpoint_path: String,
    pub migrated_personal_count: usize,
    pub migrated_org_count: usize,
    /// Assets with ambiguous ownership MUST be quarantined pending confirmation — NEVER auto-assigned to Personal!
    pub quarantined_ambiguous_ids: Vec<String>,
    pub total_input_assets: usize,
    pub idempotent_rerun: bool,
    pub completed_at: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;

    fn gen_keypair() -> Ed25519KeyPair {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap()
    }

    #[test]
    fn f01_tri_workspace_same_member_and_project_names_stay_isolated_and_reject_cross_refs() {
        let ws_personal = FadeWorkspace::personal_default("dev_laptop_1", "2026-12-17T00:00:00Z");
        let ws_org_a_id = FadeWorkspace::canonical_org_workspace_id("inst_a", "org_a");
        let ws_org_b_id = FadeWorkspace::canonical_org_workspace_id("inst_b", "org_b");
        assert_ne!(ws_org_a_id, ws_org_b_id);

        let proj_personal = FadeAssetEnvelope {
            workspace_id: ws_personal.workspace_id.clone(),
            workspace_type: FadeWorkspaceType::Personal,
            organization_id: None,
            asset_type: FadeAssetType::Project,
            asset_id: "proj_order_hub".into(),
            display_name: "order-hub".into(),
            owner_id: "local_user".into(),
            created_by: "local_user".into(),
            policy_version: 1,
            host_id: None,
            remote_only: false,
            export_allowed: true,
            created_at: "2026-12-17T00:00:00Z".into(),
            updated_at: "2026-12-17T00:00:00Z".into(),
        };
        let proj_org_a = FadeAssetEnvelope {
            workspace_id: ws_org_a_id.clone(),
            workspace_type: FadeWorkspaceType::Organization,
            organization_id: Some("org_a".into()),
            asset_type: FadeAssetType::Project,
            asset_id: "proj_order_hub".into(),
            display_name: "order-hub".into(),
            owner_id: "org_a".into(),
            created_by: "alice@team.local".into(),
            policy_version: 1,
            host_id: None,
            remote_only: false,
            export_allowed: false,
            created_at: "2026-12-17T00:00:00Z".into(),
            updated_at: "2026-12-17T00:00:00Z".into(),
        };
        let proj_org_b = FadeAssetEnvelope {
            workspace_id: ws_org_b_id,
            workspace_type: FadeWorkspaceType::Organization,
            organization_id: Some("org_b".into()),
            asset_type: FadeAssetType::Project,
            asset_id: "proj_order_hub".into(),
            display_name: "order-hub".into(),
            owner_id: "org_b".into(),
            created_by: "alice@team.local".into(),
            policy_version: 1,
            host_id: None,
            remote_only: false,
            export_allowed: false,
            created_at: "2026-12-17T00:00:00Z".into(),
            updated_at: "2026-12-17T00:00:00Z".into(),
        };

        assert!(proj_personal.ensure_same_workspace(&proj_org_a).is_err());
        assert!(proj_org_a.ensure_same_workspace(&proj_org_b).is_err());
    }

    #[test]
    fn f02_developer_local_test_allowed_but_export_and_prod_deploy_denied_and_expiry_rules_hold() {
        let kp = gen_keypair();
        let ws_id = FadeWorkspace::canonical_org_workspace_id("inst_a", "org_a");
        let mut ws = FadeWorkspace {
            workspace_id: ws_id.clone(),
            workspace_type: FadeWorkspaceType::Organization,
            display_name: "Org A".into(),
            organization_id: Some("org_a".into()),
            org_instance_id: Some("inst_a".into()),
            org_server_url: Some("http://127.0.0.1:9901".into()),
            department_id: Some("dept_rd".into()),
            active_member_id: Some("mem_alice_a".into()),
            active_member_login: Some("alice@team.local".into()),
            active_role_id: Some("developer".into()),
            active_role_name: Some("Developer".into()),
            device_id: "dev_1".into(),
            connection_state: FadeConnectionState::ActiveOnline,
            license_state: FadeLicenseState::Active,
            offline_allowed: true,
            offline_lease_expires_at: None,
            policy_version: 3,
            updated_at: "2026-12-17T00:00:00Z".into(),
        };
        let member = FadeOrgMemberGrant {
            member_id: "mem_alice_a".into(),
            org_instance_id: "inst_a".into(),
            organization_id: "org_a".into(),
            login_handle: "alice@team.local".into(),
            display_name: "Alice (Org A)".into(),
            department_id: Some("dept_rd".into()),
            role_id: "developer".into(),
            role_name: "Developer".into(),
            status: "active".into(),
            extra_actions: vec![FadeAction::LocalRuntimeExec],
            denied_actions: vec![],
            effective_actions: compute_effective_actions(
                &FadeOrgRole::Developer.default_template_actions(),
                &[FadeAction::LocalRuntimeExec],
                &[],
                "active",
            ),
            granted_project_ids: vec!["proj_1".into()],
            export_authorized_project_ids: vec![],
            granted_host_ids: vec!["local".into()],
            granted_container_ids: vec![],
            granted_app_ids: vec![],
            authorized_device_ids: vec!["dev_1".into()],
            policy_version: 3,
            updated_at: "2026-12-17T00:00:00Z".into(),
        };
        let device = FadeDeviceRecord {
            device_id: "dev_1".into(),
            organization_id: "org_a".into(),
            member_id: "mem_alice_a".into(),
            device_label: "Alice Workstation".into(),
            platform_os: "linux-x64".into(),
            status: "active".into(),
            local_exec_authorized: true,
            offline_lease_allowed: true,
            offline_lease_ttl_hours: 48,
            last_seen_at: "2026-12-17T00:00:00Z".into(),
        };
        let proj = FadeAssetEnvelope {
            workspace_id: ws_id.clone(),
            workspace_type: FadeWorkspaceType::Organization,
            organization_id: Some("org_a".into()),
            asset_type: FadeAssetType::Project,
            asset_id: "proj_1".into(),
            display_name: "Core ERP".into(),
            owner_id: "org_a".into(),
            created_by: "owner@org-a.local".into(),
            policy_version: 3,
            host_id: Some("local".into()),
            remote_only: false,
            export_allowed: false,
            created_at: "2026-12-17T00:00:00Z".into(),
            updated_at: "2026-12-17T00:00:00Z".into(),
        };

        // 1. Developer allowed local exec & test, but DENIED export (`Q05`) and DENIED prod deploy!
        let mut check = FadeAuthorizationCheckInput {
            workspace: ws.clone(),
            target_asset: Some(proj.clone()),
            action: FadeAction::LocalRuntimeExec,
            member_grant: Some(member.clone()),
            device_record: Some(device.clone()),
            offline_lease: None,
            expected_org_pubkey_b64: Some(B64.encode(kp.public_key().as_ref())),
            l3_human_approved: false,
            is_emergency_recovery: false,
            now_rfc3339: "2026-12-17T01:00:00Z".into(),
        };
        assert!(evaluate_fade_authorization(&check).is_ok());

        check.action = FadeAction::ProjectExport;
        assert!(evaluate_fade_authorization(&check).is_err());

        check.action = FadeAction::RemoteDeployProd;
        check.l3_human_approved = true;
        assert!(evaluate_fade_authorization(&check).is_err());

        // 2. License expired (`B04`): dev write blocked, status query & emergency backup allowed!
        ws.license_state = FadeLicenseState::ExpiredRestricted;
        check.workspace = ws.clone();
        check.action = FadeAction::ProjectDevWrite;
        assert!(evaluate_fade_authorization(&check).is_err());

        check.action = FadeAction::ProjectReadMeta;
        assert!(evaluate_fade_authorization(&check).is_ok());

        // 3. Offline lease (`Q04`): valid before expiry, rejected after expiry!
        ws.license_state = FadeLicenseState::Active;
        ws.connection_state = FadeConnectionState::OfflineLeaseValid;
        let lease = SignedOrgOfflineLease::sign_with_keypair(
            OrgOfflineLeasePayload {
                lease_id: "lse_1".into(),
                org_instance_id: "inst_a".into(),
                organization_id: "org_a".into(),
                workspace_id: ws_id,
                member_id: "mem_alice_a".into(),
                device_id: "dev_1".into(),
                allowed_actions: vec![FadeAction::ProjectDevWrite],
                granted_project_ids: vec!["proj_1".into()],
                granted_app_ids: vec![],
                policy_version: 3,
                issued_at: "2026-12-17T00:00:00Z".into(),
                expires_at: "2026-12-19T00:00:00Z".into(),
            },
            &kp,
        )
        .unwrap();
        check.workspace = ws;
        check.offline_lease = Some(lease);
        check.action = FadeAction::ProjectDevWrite;
        check.now_rfc3339 = "2026-12-18T00:00:00Z".into();
        assert!(evaluate_fade_authorization(&check).is_ok());
        check.workspace.policy_version += 1;
        assert_eq!(evaluate_fade_authorization(&check).unwrap_err(), "OFFLINE_LEASE_POLICY_MISMATCH");
        check.workspace.policy_version -= 1;
        check.workspace.license_state = FadeLicenseState::ExpiredRestricted;
        assert!(evaluate_fade_authorization(&check).is_err());
        check.workspace.license_state = FadeLicenseState::Active;

        check.now_rfc3339 = "2026-12-16T23:59:59Z".into();
        assert!(evaluate_fade_authorization(&check).is_err());
        check.now_rfc3339 = "2026-12-19T00:00:00Z".into();
        assert!(evaluate_fade_authorization(&check).is_err());
        check.now_rfc3339 = "2026-12-20T00:00:00Z".into();
        assert!(evaluate_fade_authorization(&check).is_err());
    }

    #[test]
    fn f04_q08_app_to_project_and_f05_t0_t4_maturity_enforce_strict_boundaries() {
        let env = FadeAssetEnvelope {
            workspace_id: PERSONAL_WORKSPACE_ID.into(),
            workspace_type: FadeWorkspaceType::Personal,
            organization_id: None,
            asset_type: FadeAssetType::Application,
            asset_id: "app_wp".into(),
            display_name: "WordPress".into(),
            owner_id: "local".into(),
            created_by: "local".into(),
            policy_version: 1,
            host_id: None,
            remote_only: false,
            export_allowed: true,
            created_at: "2026-12-17T00:00:00Z".into(),
            updated_at: "2026-12-17T00:00:00Z".into(),
        };
        let mut app = FadeApplication {
            envelope: env,
            app_id: "app_wp".into(),
            name: "WordPress".into(),
            app_type: FadeAppType::ContainerService,
            origin_kind: "direct_template".into(),
            source_template_id: Some("tpl_wp".into()),
            source_project_id: None,
            source_project_root_path: None,
            source_archive_path: None,
            has_source_code: false,
            license_spdx: "GPL-2.0-or-later".into(),
            license_allows_modification: true,
            active_release_id: Some("rel_1".into()),
            shortcut_spec: None,
            data_connection_spec: None,
            workflow_app_spec: None,
            workflow_node_capable: true,
            workflow_node_descriptor: None,
        };
        // Missing source code -> rejected!
        assert!(
            evaluate_q08_app_to_project_conversion(&app, Ok(()))
                .unwrap_err()
                .contains("Q08_SOURCE_CODE_MISSING")
        );

        app.has_source_code = true;
        app.source_archive_path = Some("/tmp/wp-src.tar.zst".into());
        app.license_allows_modification = false;
        // Closed license -> rejected!
        assert!(
            evaluate_q08_app_to_project_conversion(&app, Ok(()))
                .unwrap_err()
                .contains("Q08_LICENSE_DISALLOWS_MODIFICATION")
        );

        app.license_allows_modification = true;
        // Missing permission -> rejected!
        assert!(
            evaluate_q08_app_to_project_conversion(&app, Err("no_perm".into()))
                .unwrap_err()
                .contains("Q08_PERMISSION_DENIED")
        );
        // All 3 present -> allowed!
        assert!(evaluate_q08_app_to_project_conversion(&app, Ok(())).is_ok());

        // T0-T4 maturity: v1.0.0 verified on linux-x64 + macos-arm64 is T4 on those platforms,
        // but v2.0.0 or windows-x64 MUST NOT inherit T3/T4 one-click install!
        let tpl = FadeTemplateCatalogEntry {
            template_id: "tpl_wp".into(),
            catalog_scope: "public_official".into(),
            organization_id: None,
            resource_kind: "app_template".into(),
            name: "WordPress Site".into(),
            version: "1.0.0".into(),
            license_spdx: "Apache-2.0".into(),
            has_stack_detected: true,
            has_generated_deploy_config: true,
            official_maintained: true,
            verifications: vec![
                TemplatePlatformVerification {
                    version: "1.0.0".into(),
                    target_platform: "linux-x64".into(),
                    real_install_succeeded: true,
                    health_check_passed: true,
                    verified_at: "2026-12-17T00:00:00Z".into(),
                },
                TemplatePlatformVerification {
                    version: "1.0.0".into(),
                    target_platform: "macos-arm64".into(),
                    real_install_succeeded: true,
                    health_check_passed: true,
                    verified_at: "2026-12-17T00:00:00Z".into(),
                },
            ],
            summary: "Official WordPress".into(),
        };
        assert_eq!(
            tpl.effective_maturity_for("1.0.0", "linux-x64"),
            TemplateMaturityTier::T4
        );
        assert!(tpl.allows_verified_one_click_install("1.0.0", "linux-x64"));
        assert_eq!(
            tpl.effective_maturity_for("1.0.0", "windows-x64"),
            TemplateMaturityTier::T2
        );
        assert!(!tpl.allows_verified_one_click_install("1.0.0", "windows-x64"));
        let mut invalid = tpl.clone();
        invalid.verifications[0].verified_at.clear();
        assert!(!invalid.allows_verified_one_click_install("1.0.0", "linux-x64"));
        invalid.verifications.clear();
        assert!(!invalid.allows_verified_one_click_install("1.0.0", "macos-arm64"));
        assert_eq!(
            tpl.effective_maturity_for("2.0.0", "linux-x64"),
            TemplateMaturityTier::T2
        );
    }

    #[test]
    fn phase2a_four_app_types_bastion_action_and_queued_task_category_compat() {
        // Legacy FadeApplication JSON without app_type / workflow_node_capable defaults cleanly
        let legacy_app_json = r#"{
            "envelope": {
                "workspace_id": "personal",
                "workspace_type": "personal",
                "organization_id": null,
                "asset_type": "application",
                "asset_id": "app_legacy",
                "display_name": "Legacy",
                "owner_id": "local",
                "created_by": "local",
                "policy_version": 1,
                "host_id": "local",
                "remote_only": false,
                "export_allowed": true,
                "created_at": "2026-12-17T00:00:00Z",
                "updated_at": "2026-12-17T00:00:00Z"
            },
            "app_id": "app_legacy",
            "name": "Legacy",
            "origin_kind": "direct_template",
            "has_source_code": false,
            "license_spdx": "MIT",
            "license_allows_modification": true
        }"#;
        let parsed: FadeApplication = serde_json::from_str(legacy_app_json).unwrap();
        assert_eq!(parsed.app_type, FadeAppType::ContainerService);
        assert!(parsed.workflow_node_capable);
        assert!(parsed.shortcut_spec.is_none());
        assert!(parsed.data_connection_spec.is_none());
        assert!(parsed.workflow_node_descriptor.is_none());

        // DataConnection + WorkflowNodeDescriptor round-trip
        let dc_app = FadeApplication {
            app_id: "app_gh_mcp".into(),
            name: "GitHub MCP".into(),
            app_type: FadeAppType::DataConnection,
            origin_kind: "data_connection".into(),
            shortcut_spec: None,
            data_connection_spec: Some(AppDataConnectionSpec {
                platform_id: "github".into(),
                transport_kind: "official_remote_http".into(),
                credential_ref: Some("vault:github_oauth".into()),
                auth_mode: "oauth2_pkce".into(),
                granted_scopes: "read_only".into(),
                source_scope: "personal".into(),
                endpoint_url: Some("https://api.githubcopilot.com/mcp/".into()),
                container_id: None,
                org_connection_id: None,
            }),
            workflow_node_capable: true,
            workflow_node_descriptor: Some(WorkflowNodeDescriptor {
                app_id: "app_gh_mcp".into(),
                app_type: FadeAppType::DataConnection,
                input_schema: serde_json::json!({"type":"object"}),
                output_schema: serde_json::json!({"type":"object"}),
                invocation_kind: "mcp_tool_call".into(),
                entrypoint: Some("search_repositories".into()),
            }),
            ..parsed
        };
        let round: FadeApplication =
            serde_json::from_str(&serde_json::to_string(&dc_app).unwrap()).unwrap();
        assert_eq!(round, dc_app);

        // BastionUse policy invariants
        assert!(!FadeAction::BastionUse.allowed_in_personal_workspace());
        assert!(!FadeAction::BastionUse.allowed_during_license_expiry(false));
        assert!(FadeAction::BastionUse.allowed_during_license_expiry(true));
        assert!(FadeOrgRole::Owner.default_template_actions().contains(&FadeAction::BastionUse));
        assert!(FadeOrgRole::Operator.default_template_actions().contains(&FadeAction::BastionUse));
        assert!(!FadeOrgRole::Viewer.default_template_actions().contains(&FadeAction::BastionUse));

        // Legacy FadeQueuedTask without task_category deserializes cleanly
        let legacy_task_json = r#"{
            "task_id": "tsk_1",
            "pinned_workspace_id": "personal",
            "pinned_device_id": "dev_1",
            "pinned_target_asset_id": "app_1",
            "pinned_policy_version": 1,
            "task_kind": "deploy",
            "execution_mode": "formal",
            "title": "Deploy",
            "status": "failed",
            "progress_pct": 40,
            "created_at": "2026-12-19T00:00:00Z",
            "updated_at": "2026-12-19T00:00:00Z"
        }"#;
        let qtask: FadeQueuedTask = serde_json::from_str(legacy_task_json).unwrap();
        assert_eq!(qtask.task_category, None);
    }

    #[test]
    fn phase2b_mcp_gateway_use_policy_matrix() {
        assert!(!FadeAction::McpGatewayUse.allowed_in_personal_workspace());
        assert!(!FadeAction::McpGatewayUse.allowed_during_license_expiry(false));
        assert!(!FadeAction::McpGatewayUse.allowed_during_license_expiry(true));
        for role in [
            FadeOrgRole::Owner,
            FadeOrgRole::Admin,
            FadeOrgRole::Developer,
            FadeOrgRole::Operator,
            FadeOrgRole::Tester,
        ] {
            assert!(
                role.default_template_actions().contains(&FadeAction::McpGatewayUse),
                "role {:?} must include McpGatewayUse",
                role
            );
        }
        assert!(
            !FadeOrgRole::Viewer
                .default_template_actions()
                .contains(&FadeAction::McpGatewayUse)
        );
    }

    #[test]
    fn phase2c_workflow_manage_and_run_policy_matrix() {
        for action in [FadeAction::WorkflowManage, FadeAction::WorkflowRun] {
            assert!(
                action.allowed_in_personal_workspace(),
                "{action:?} must be allowed in personal workspace"
            );
            assert!(
                !action.allowed_during_license_expiry(false),
                "{action:?} must be blocked when org license expired"
            );
            assert!(
                !action.allowed_during_license_expiry(true),
                "{action:?} must be blocked even in emergency recovery when org license expired"
            );
            assert!(!action.requires_l3_human_approval());
        }

        for role in [FadeOrgRole::Owner, FadeOrgRole::Admin, FadeOrgRole::Developer] {
            assert!(
                role.default_template_actions().contains(&FadeAction::WorkflowManage),
                "role {role:?} must include WorkflowManage"
            );
        }
        for role in [FadeOrgRole::Operator, FadeOrgRole::Tester, FadeOrgRole::Viewer] {
            assert!(
                !role.default_template_actions().contains(&FadeAction::WorkflowManage),
                "role {role:?} must NOT include WorkflowManage"
            );
        }

        for role in [
            FadeOrgRole::Owner,
            FadeOrgRole::Developer,
            FadeOrgRole::Operator,
            FadeOrgRole::Tester,
        ] {
            assert!(
                role.default_template_actions().contains(&FadeAction::WorkflowRun),
                "role {role:?} must include WorkflowRun"
            );
        }
        for role in [FadeOrgRole::Admin, FadeOrgRole::Viewer] {
            assert!(
                !role.default_template_actions().contains(&FadeAction::WorkflowRun),
                "role {role:?} must NOT include WorkflowRun"
            );
        }
    }

    #[test]
    fn phase2d_tunnel_and_git_manage_policy_matrix_and_license_v1_preservation() {
        for action in [FadeAction::TunnelManage, FadeAction::GitManage] {
            assert!(action.allowed_in_personal_workspace());
            assert!(!action.allowed_during_license_expiry(false));
            assert!(!action.allowed_during_license_expiry(true));
            assert!(!action.requires_l3_human_approval());
        }

        for role in [FadeOrgRole::Owner, FadeOrgRole::Admin, FadeOrgRole::Operator] {
            assert!(role.default_template_actions().contains(&FadeAction::TunnelManage));
        }
        for role in [FadeOrgRole::Developer, FadeOrgRole::Tester, FadeOrgRole::Viewer] {
            assert!(!role.default_template_actions().contains(&FadeAction::TunnelManage));
        }

        for role in [FadeOrgRole::Owner, FadeOrgRole::Admin, FadeOrgRole::Developer] {
            assert!(role.default_template_actions().contains(&FadeAction::GitManage));
        }
        for role in [FadeOrgRole::Operator, FadeOrgRole::Tester, FadeOrgRole::Viewer] {
            assert!(!role.default_template_actions().contains(&FadeAction::GitManage));
        }

        // Verify v1 OrgInstanceLicensePayload serializes byte-for-byte identically (no seat_limit / included_features)
        let kp = gen_keypair();
        let legacy_v1_payload_json = r#"{"schema_version":1,"license_id":"lic_v1","order_id":"ord_v1","org_instance_id":"inst_v1","organization_id":null,"plan_sku":"org_instance_annual","buyer_grants_org_admin":false,"issued_at":"2026-12-01T00:00:00Z","expires_at":"2027-12-01T00:00:00Z"}"#;
        let v1_payload: OrgInstanceLicensePayload = serde_json::from_str(legacy_v1_payload_json).unwrap();
        assert_eq!(v1_payload.seat_limit, None);
        assert!(v1_payload.included_features.is_empty());
        assert_eq!(serde_json::to_string(&v1_payload).unwrap(), legacy_v1_payload_json);

        // Pre-existing v1 signature signed over legacy v1 JSON bytes verifies cleanly
        let v1_sig_b64 = B64.encode(kp.sign(legacy_v1_payload_json.as_bytes()).as_ref());
        let signed_v1 = SignedOrgInstanceLicense {
            payload: v1_payload,
            issuer_public_key_b64: B64.encode(kp.public_key().as_ref()),
            signature_b64: v1_sig_b64,
        };
        assert!(signed_v1.verify_signature(None).is_ok());

        // v2 payload with seat_limit & included_features signs, round-trips, and verifies
        let v2_payload = OrgInstanceLicensePayload {
            schema_version: 2,
            license_id: "lic_v2".into(),
            order_id: "ord_v2".into(),
            org_instance_id: "inst_v2".into(),
            organization_id: Some("org_v2".into()),
            plan_sku: "org_instance_annual".into(),
            buyer_grants_org_admin: false,
            issued_at: "2026-12-19T00:00:00Z".into(),
            expires_at: "2027-12-19T00:00:00Z".into(),
            seat_limit: Some(25),
            included_features: ORG_LICENSE_V2_INCLUDED_FEATURES
                .iter()
                .map(|s| s.to_string())
                .collect(),
        };
        let signed_v2 = SignedOrgInstanceLicense::sign_with_keypair(v2_payload, &kp).unwrap();
        let v2_json = serde_json::to_string(&signed_v2).unwrap();
        assert!(v2_json.contains("\"seat_limit\":25"));
        assert!(v2_json.contains("\"included_features\""));
        let signed_v2_round: SignedOrgInstanceLicense = serde_json::from_str(&v2_json).unwrap();
        assert_eq!(signed_v2_round, signed_v2);
        assert!(signed_v2_round.verify_signature(None).is_ok());

        // Legacy org template JSON without 2D fields deserializes cleanly with ThisOrg default
        let legacy_org_tpl = r#"{
            "template_id": "otpl_1",
            "organization_id": "org_1",
            "name": "Internal Starter",
            "resource_kind": "app_template",
            "visibility": "all_members",
            "latest_version": "1.0.0",
            "approved_internal": true,
            "created_by": "admin",
            "updated_at": "2026-12-19T00:00:00Z"
        }"#;
        let org_tpl: FadeOrgTemplateRecord = serde_json::from_str(legacy_org_tpl).unwrap();
        assert_eq!(org_tpl.source_scope, FadeTemplateSourceScope::ThisOrg);
        assert_eq!(org_tpl.storage_backend, "org_server_disk");
        assert_eq!(org_tpl.review_status, "pending_review");
        assert_eq!(org_tpl.size_bytes, 0);
        assert!(org_tpl.visible_department_ids.is_empty());
        assert!(org_tpl.visible_member_ids.is_empty());
    }

    #[test]
    fn o03_empty_asset_grant_arrays_deny_non_owner_and_allow_owner_and_gateway_mcp() {
        let ws_id = FadeWorkspace::canonical_org_workspace_id("inst_o03", "org_o03");
        let ws = FadeWorkspace {
            workspace_id: ws_id.clone(),
            workspace_type: FadeWorkspaceType::Organization,
            display_name: "Org O03".into(),
            organization_id: Some("org_o03".into()),
            org_instance_id: Some("inst_o03".into()),
            org_server_url: Some("http://127.0.0.1:9901".into()),
            department_id: None,
            active_member_id: Some("mem_ops".into()),
            active_member_login: Some("ops@org.local".into()),
            active_role_id: Some("operator".into()),
            active_role_name: Some("Operator".into()),
            device_id: "dev_o03".into(),
            connection_state: FadeConnectionState::ActiveOnline,
            license_state: FadeLicenseState::Active,
            offline_allowed: false,
            offline_lease_expires_at: None,
            policy_version: 1,
            updated_at: "2026-12-20T00:00:00Z".into(),
        };
        let device = FadeDeviceRecord {
            device_id: "dev_o03".into(),
            organization_id: "org_o03".into(),
            member_id: "mem_ops".into(),
            device_label: "Ops Laptop".into(),
            platform_os: "macos-arm64".into(),
            status: "active".into(),
            local_exec_authorized: true,
            offline_lease_allowed: false,
            offline_lease_ttl_hours: 24,
            last_seen_at: "2026-12-20T00:00:00Z".into(),
        };
        let ops_empty = FadeOrgMemberGrant {
            member_id: "mem_ops".into(),
            org_instance_id: "inst_o03".into(),
            organization_id: "org_o03".into(),
            login_handle: "ops@org.local".into(),
            display_name: "Ops".into(),
            department_id: None,
            role_id: "operator".into(),
            role_name: "Operator".into(),
            status: "active".into(),
            extra_actions: vec![FadeAction::AppOperate],
            denied_actions: vec![],
            effective_actions: compute_effective_actions(
                &FadeOrgRole::Operator.default_template_actions(),
                &[FadeAction::AppOperate],
                &[],
                "active",
            ),
            granted_project_ids: vec![],
            export_authorized_project_ids: vec![],
            granted_host_ids: vec![],
            granted_container_ids: vec![],
            granted_app_ids: vec![],
            authorized_device_ids: vec!["dev_o03".into()],
            policy_version: 1,
            updated_at: "2026-12-20T00:00:00Z".into(),
        };
        let app_env = FadeAssetEnvelope {
            workspace_id: ws_id.clone(),
            workspace_type: FadeWorkspaceType::Organization,
            organization_id: Some("org_o03".into()),
            asset_type: FadeAssetType::Application,
            asset_id: "fapp_erp".into(),
            display_name: "ERP".into(),
            owner_id: "org_o03".into(),
            created_by: "mem_owner".into(),
            policy_version: 1,
            host_id: Some("local".into()),
            remote_only: false,
            export_allowed: false,
            created_at: "2026-12-20T00:00:00Z".into(),
            updated_at: "2026-12-20T00:00:00Z".into(),
        };

        // Non-owner with empty granted_app_ids MUST be denied AppOperate
        let check = FadeAuthorizationCheckInput {
            workspace: ws.clone(),
            target_asset: Some(app_env.clone()),
            action: FadeAction::AppOperate,
            member_grant: Some(ops_empty.clone()),
            device_record: Some(device.clone()),
            offline_lease: None,
            expected_org_pubkey_b64: None,
            l3_human_approved: false,
            is_emergency_recovery: false,
            now_rfc3339: "2026-12-20T00:00:00Z".into(),
        };
        assert!(
            evaluate_fade_authorization(&check)
                .unwrap_err()
                .contains("ORG_APP_SCOPE_DENIED")
        );

        let container_app = FadeApplication {
            envelope: app_env.clone(),
            app_id: "fapp_erp".into(),
            name: "ERP".into(),
            app_type: FadeAppType::ContainerService,
            origin_kind: "direct_template".into(),
            source_template_id: None,
            source_project_id: None,
            source_project_root_path: None,
            source_archive_path: None,
            has_source_code: false,
            license_spdx: "MIT".into(),
            license_allows_modification: true,
            active_release_id: None,
            shortcut_spec: None,
            data_connection_spec: None,
            workflow_app_spec: None,
            workflow_node_capable: true,
            workflow_node_descriptor: None,
        };
        assert!(!member_can_view_org_app(&ops_empty, &container_app));
        assert!(!member_can_view_org_project(&ops_empty, "proj_erp"));

        // Gateway-synced DataConnection app MUST remain visible even when granted_app_ids is empty
        let mut gw_app = container_app.clone();
        gw_app.app_id = "fapp_mcpgw_feishu".into();
        gw_app.app_type = FadeAppType::DataConnection;
        gw_app.data_connection_spec = Some(AppDataConnectionSpec {
            platform_id: "feishu".into(),
            transport_kind: "org_mcp_gateway".into(),
            credential_ref: None,
            auth_mode: "org_gateway".into(),
            granted_scopes: "read_only".into(),
            source_scope: "org_gateway".into(),
            endpoint_url: None,
            container_id: None,
            org_connection_id: Some("mcpgw_feishu_1".into()),
        });
        assert!(member_can_view_org_app(&ops_empty, &gw_app));

        // Owner with empty arrays retains full org asset visibility
        let mut owner_grant = ops_empty;
        owner_grant.role_id = "owner".into();
        owner_grant.role_name = "Owner".into();
        owner_grant.recompute_effective_actions(&FadeOrgRole::Owner.default_template_actions());
        assert!(member_can_view_org_app(&owner_grant, &container_app));
        assert!(member_can_view_org_project(&owner_grant, "proj_erp"));
    }

    #[test]
    fn b04_spdx_license_evaluator_and_q08_derivation_matrix() {
        // Allowed OSI permissive/copyleft & modifiable CC licenses + compound expressions
        for allowed in [
            "MIT",
            "Apache-2.0",
            "BSD-2-Clause",
            "BSD-3-Clause",
            "ISC",
            "MPL-2.0",
            "GPL-2.0-only",
            "GPL-2.0-or-later",
            "GPL-3.0-only",
            "GPL-3.0-or-later",
            "LGPL-2.1-only",
            "LGPL-2.1-or-later",
            "LGPL-3.0-only",
            "LGPL-3.0-or-later",
            "AGPL-3.0-only",
            "AGPL-3.0-or-later",
            "Unlicense",
            "0BSD",
            "CC0-1.0",
            "CC-BY-4.0",
            "CC-BY-SA-4.0",
            "Zlib",
            "BSL-1.0",
            "EPL-2.0",
            "EUPL-1.2",
            "PostgreSQL",
            "WTFPL",
            "Artistic-2.0",
            "GPL-3.0",
            "GPL-2.0",
            "AGPL-3.0",
            "LGPL-3.0",
            "LGPL-2.1",
            "MIT OR Apache-2.0",
            "MIT AND Apache-2.0",
            "(MIT OR Apache-2.0) AND BSD-3-Clause",
            "Apache-2.0 WITH LLVM-exception",
            "GPL-2.0-only WITH Classpath-exception-2.0",
        ] {
            assert!(
                spdx_license_allows_derivation(allowed),
                "expected SPDX `{allowed}` to allow derivation"
            );
        }

        // Strictly rejected licenses, placeholders, proprietary/source-available, ND, LicenseRef, and invalid syntax
        for rejected in [
            "",
            "   ",
            "UNLICENSED",
            "unknown",
            "NONE",
            "NOASSERTION",
            "SEE LICENSE IN LICENSE.md",
            "Proprietary",
            "Proprietary-No-Modify",
            "All Rights Reserved",
            "Commercial",
            "Commercial-1.0",
            "Closed",
            "Closed-Source",
            "BUSL-1.1",
            "SSPL-1.0",
            "CC-BY-ND-4.0",
            "CC-BY-NC-ND-4.0",
            "LicenseRef-n8n-Sustainable-Use",
            "LicenseRef-Custom-Open",
            "Arbitrary-Unrecognized-1.0",
            "MIT AND UNLICENSED",
            "MIT AND CC-BY-ND-4.0",
            "MIT AND BUSL-1.1",
            "MIT AND LicenseRef-Proprietary",
            "MIT OR UNLICENSED",
            "BUSL-1.1 OR SSPL-1.0",
            "(MIT OR Apache-2.0) AND Proprietary-1.0",
            "MIT OR",
            "(MIT",
            "MIT)",
            "()",
            "Apache-2.0 WITH LicenseRef-Evil",
            "MIT\nApache-2.0",
        ] {
            assert!(
                !spdx_license_allows_derivation(rejected),
                "expected SPDX `{rejected}` to be REJECTED for derivation"
            );
        }

        // Q08 conversion validator: checks app_type, non-empty source_archive_path, BOTH license_allows_modification AND SPDX allowlist
        let env = FadeAssetEnvelope {
            workspace_id: PERSONAL_WORKSPACE_ID.into(),
            workspace_type: FadeWorkspaceType::Personal,
            organization_id: None,
            asset_type: FadeAssetType::Application,
            asset_id: "fapp_b04".into(),
            display_name: "B04 App".into(),
            owner_id: "local".into(),
            created_by: "local".into(),
            policy_version: 1,
            host_id: None,
            remote_only: false,
            export_allowed: true,
            created_at: "2026-12-25T00:00:00Z".into(),
            updated_at: "2026-12-25T00:00:00Z".into(),
        };
        let base_app = FadeApplication {
            envelope: env,
            app_id: "fapp_b04".into(),
            name: "B04 App".into(),
            app_type: FadeAppType::ProjectOutput,
            origin_kind: "project_release".into(),
            source_template_id: None,
            source_project_id: Some("proj_orig".into()),
            source_project_root_path: Some("/tmp/proj_orig".into()),
            source_archive_path: Some("/tmp/release.tar.gz".into()),
            has_source_code: true,
            license_spdx: "MIT".into(),
            license_allows_modification: true,
            active_release_id: Some("frel_1".into()),
            shortcut_spec: None,
            data_connection_spec: None,
            workflow_app_spec: None,
            workflow_node_capable: true,
            workflow_node_descriptor: None,
        };
        assert!(evaluate_q08_app_to_project_conversion(&base_app, Ok(())).is_ok());

        // Shortcut and DataConnection are always rejected even if fields are fabricated
        let mut sc_app = base_app.clone();
        sc_app.app_type = FadeAppType::Shortcut;
        assert!(
            evaluate_q08_app_to_project_conversion(&sc_app, Ok(()))
                .unwrap_err()
                .contains("Q08_APP_TYPE_UNSUPPORTED")
        );
        let mut dc_app = base_app.clone();
        dc_app.app_type = FadeAppType::DataConnection;
        assert!(
            evaluate_q08_app_to_project_conversion(&dc_app, Ok(()))
                .unwrap_err()
                .contains("Q08_APP_TYPE_UNSUPPORTED")
        );

        // Missing source_archive_path must be rejected even if source_project_root_path is present
        let mut no_archive = base_app.clone();
        no_archive.source_archive_path = None;
        assert!(
            evaluate_q08_app_to_project_conversion(&no_archive, Ok(()))
                .unwrap_err()
                .contains("Q08_SOURCE_CODE_MISSING")
        );

        // Even if boolean license_allows_modification was forced true, disallowed SPDX MUST fail closed
        for bad_lic in ["UNLICENSED", "CC-BY-ND-4.0", "LicenseRef-n8n-Sustainable-Use", "unknown"] {
            let mut bad = base_app.clone();
            bad.license_spdx = bad_lic.into();
            bad.license_allows_modification = true;
            assert!(
                evaluate_q08_app_to_project_conversion(&bad, Ok(()))
                    .unwrap_err()
                    .contains("Q08_LICENSE_DISALLOWS_MODIFICATION"),
                "disallowed SPDX `{bad_lic}` must fail Q08 even when boolean flag is true"
            );
        }
    }

    #[test]
    fn dev5_new_actions_role_definitions_and_effective_actions() {
        // New actions are org-only and blocked during license expiry.
        for action in [
            FadeAction::RoleManage,
            FadeAction::ProjectPublishSubmit,
            FadeAction::ProjectPublishApprove,
        ] {
            assert!(!action.allowed_in_personal_workspace(), "{action:?}");
            assert!(!action.allowed_during_license_expiry(false), "{action:?}");
            assert!(!action.allowed_during_license_expiry(true), "{action:?}");
            assert!(!action.requires_l3_human_approval());
            assert!(FadeAction::all().contains(&action));
            let raw = action.as_str();
            assert_eq!(FadeAction::from_action_str(&raw), Some(action));
        }

        // Built-in seed: 6 roles matching FadeOrgRole + new action grants.
        let seeds = builtin_role_definitions("2026-12-30T00:00:00Z");
        assert_eq!(seeds.len(), 6);
        let ids: Vec<&str> = seeds.iter().map(|r| r.role_id.as_str()).collect();
        assert_eq!(
            ids,
            vec!["owner", "admin", "developer", "operator", "tester", "viewer"]
        );
        assert!(seeds.iter().all(|r| r.built_in));
        let by_id = |id: &str| seeds.iter().find(|r| r.role_id == id).unwrap();
        for role_id in ["owner", "admin"] {
            let actions = &by_id(role_id).actions;
            assert!(actions.contains(&FadeAction::ProjectCreate), "{role_id}");
            assert!(actions.contains(&FadeAction::RoleManage), "{role_id}");
            assert!(actions.contains(&FadeAction::ProjectPublishSubmit), "{role_id}");
            assert!(actions.contains(&FadeAction::ProjectPublishApprove), "{role_id}");
        }
        let dev = &by_id("developer").actions;
        assert!(dev.contains(&FadeAction::ProjectPublishSubmit));
        assert!(!dev.contains(&FadeAction::ProjectPublishApprove));
        assert!(!dev.contains(&FadeAction::RoleManage));
        assert!(!dev.contains(&FadeAction::LocalRuntimeExec));
        assert!(!dev.contains(&FadeAction::ProjectExport));
        assert!(by_id("owner").is_owner_role());
        assert!(!by_id("admin").is_owner_role());
        // Seed actions stay aligned with the legacy role template helpers.
        for role in FadeOrgRole::all_builtin() {
            assert_eq!(
                by_id(role.as_str()).actions,
                role.default_template_actions(),
                "built-in seed drifted for {role:?}"
            );
        }

        // Effective actions = (role ∪ extra) \ denied, only for active members.
        let role_actions = by_id("developer").actions.clone();
        let effective = compute_effective_actions(
            &role_actions,
            &[FadeAction::LocalRuntimeExec, FadeAction::ProjectExport],
            &[FadeAction::ProjectDevWrite],
            "active",
        );
        assert!(effective.contains(&FadeAction::LocalRuntimeExec));
        assert!(effective.contains(&FadeAction::ProjectExport));
        assert!(!effective.contains(&FadeAction::ProjectDevWrite));
        assert!(
            compute_effective_actions(&role_actions, &[], &[], "disabled").is_empty(),
            "inactive members must have no effective actions"
        );

        let grant_json = r#"{
            "member_id":"mem_1",
            "org_instance_id":"inst_1",
            "organization_id":"org_1",
            "login_handle":"dev",
            "display_name":"Dev",
            "role":"developer",
            "status":"active",
            "extra_actions":["local_runtime_exec"],
            "denied_actions":[],
            "granted_project_ids":[],
            "export_authorized_project_ids":[],
            "granted_host_ids":[],
            "granted_app_ids":[],
            "authorized_device_ids":[],
            "policy_version":1,
            "updated_at":"2026-12-30T00:00:00Z"
        }"#;
        let mut legacy: FadeOrgMemberGrant = serde_json::from_str(grant_json).unwrap();
        assert_eq!(legacy.role_id, "developer");
        assert!(legacy.effective_actions.is_empty());
        assert!(!legacy.has_action(FadeAction::ProjectDevWrite));
        legacy.recompute_effective_actions(&role_actions);
        assert!(legacy.has_action(FadeAction::ProjectDevWrite));
        assert!(legacy.has_action(FadeAction::LocalRuntimeExec));
        assert!(!legacy.is_owner());
        legacy.role_id = "owner".into();
        assert!(legacy.is_owner());
        legacy.status = "disabled".into();
        assert!(!legacy.has_action(FadeAction::ProjectDevWrite));
    }

    #[test]
    fn dev5_workflow_app_type_and_spec_roundtrip() {
        assert_eq!(
            serde_json::to_string(&FadeAppType::WorkflowApp).unwrap(),
            "\"workflow_app\""
        );
        assert_eq!(FadeAppType::WorkflowApp.category_key(), "workflow_app");
        assert!(!FadeAppType::WorkflowApp.requires_container_for_deploy());
        assert!(FadeAppType::ContainerService.requires_container_for_deploy());
        assert!(!FadeAppType::Shortcut.requires_container_for_deploy());
        assert_eq!(
            serde_json::to_string(&crate::WorkflowNodeKind::AppWorkflowApp).unwrap(),
            "\"app_workflow_app\""
        );

        let app = FadeApplication {
            envelope: FadeAssetEnvelope {
                workspace_id: PERSONAL_WORKSPACE_ID.into(),
                workspace_type: FadeWorkspaceType::Personal,
                organization_id: None,
                asset_type: FadeAssetType::Application,
                asset_id: "fapp_wf".into(),
                display_name: "Workflow App".into(),
                owner_id: "local".into(),
                created_by: "local".into(),
                policy_version: 1,
                host_id: None,
                remote_only: false,
                export_allowed: true,
                created_at: "2026-12-30T00:00:00Z".into(),
                updated_at: "2026-12-30T00:00:00Z".into(),
            },
            app_id: "fapp_wf".into(),
            name: "Workflow App".into(),
            app_type: FadeAppType::WorkflowApp,
            origin_kind: "workflow_app".into(),
            source_template_id: None,
            source_project_id: Some("proj_solution".into()),
            source_project_root_path: None,
            source_archive_path: None,
            has_source_code: true,
            license_spdx: "MIT".into(),
            license_allows_modification: true,
            active_release_id: None,
            shortcut_spec: None,
            data_connection_spec: None,
            workflow_app_spec: Some(AppWorkflowSpec {
                workflow_id: "wf_demo".into(),
                workflow_version: Some("1".into()),
                trigger_mode: Some("manual".into()),
                target_execution_host: Some("local".into()),
                entrypoint: Some("trigger".into()),
            }),
            workflow_node_capable: true,
            workflow_node_descriptor: Some(WorkflowNodeDescriptor {
                app_id: "fapp_wf".into(),
                app_type: FadeAppType::WorkflowApp,
                input_schema: serde_json::json!({"type":"object"}),
                output_schema: serde_json::json!({"type":"object"}),
                invocation_kind: "workflow_trigger".into(),
                entrypoint: Some("wf_demo".into()),
            }),
        };
        let round: FadeApplication =
            serde_json::from_str(&serde_json::to_string(&app).unwrap()).unwrap();
        assert_eq!(round, app);
        // WorkflowApp cannot be derived into a project via Q08.
        assert!(
            evaluate_q08_app_to_project_conversion(&app, Ok(()))
                .unwrap_err()
                .contains("Q08_APP_TYPE_UNSUPPORTED")
        );
    }

    #[test]
    fn dev5_publication_revision_runtime_grant_and_container_models() {
        assert_eq!(
            serde_json::to_string(&ProjectPublicationStatus::PendingReview).unwrap(),
            "\"pending_review\""
        );
        assert_eq!(
            ProjectPublicationStatus::from_status_str("withdrawn"),
            Some(ProjectPublicationStatus::Withdrawn)
        );
        assert_eq!(
            serde_json::to_string(&ProjectPublicationSourceKind::WorkingCopyRevision).unwrap(),
            "\"working_copy_revision\""
        );
        assert!(ProjectPublicationSourceKind::ChannelBlank.is_channel_direct_create());
        assert!(!ProjectPublicationSourceKind::LocalPublish.is_channel_direct_create());
        assert_eq!(
            serde_json::to_string(&ProjectStatus::Maintaining).unwrap(),
            "\"maintaining\""
        );
        assert_eq!(ProjectStatus::from_status_str("developing"), Some(ProjectStatus::Developing));

        let publication = ChannelProjectPublication {
            publication_id: "pub_1".into(),
            target_project_id: None,
            base_revision: None,
            source_kind: ProjectPublicationSourceKind::LocalPublish,
            submitted_by_member_id: "mem_dev".into(),
            submitted_by_login: Some("dev".into()),
            submitted_device_id: Some("dev_1".into()),
            submitted_at: "2026-12-30T00:00:00Z".into(),
            status: ProjectPublicationStatus::PendingReview,
            proposed_revision: None,
            display_name: "Demo".into(),
            manifest_json: serde_json::json!({"schema_version":1,"display_name":"Demo"}),
            archive_sha256: "abc".into(),
            archive_size_bytes: 10,
            remote_only: false,
            export_allowed: false,
            submission_note: None,
            review_note: None,
            reviewed_by_member_id: None,
            reviewed_by_login: None,
            reviewed_at: None,
            created_project_envelope_json: None,
            created_at: "2026-12-30T00:00:00Z".into(),
            updated_at: "2026-12-30T00:00:00Z".into(),
        };
        let round: ChannelProjectPublication =
            serde_json::from_str(&serde_json::to_string(&publication).unwrap()).unwrap();
        assert_eq!(round, publication);

        let kp = gen_keypair();
        let grant = SignedOrgRuntimeGrant::sign_with_keypair(
            OrgRuntimeGrantPayload {
                grant_id: "rg_1".into(),
                binding_id: "rb_1".into(),
                org_instance_id: "inst_1".into(),
                organization_id: "org_1".into(),
                workspace_id: "org_ws_inst_1_org_1".into(),
                member_id: "mem_dev".into(),
                device_id: "dev_1".into(),
                project_id: "proj_1".into(),
                project_revision: 2,
                policy_version: 4,
                issued_at: "2026-12-30T00:00:00Z".into(),
                expires_at: "2026-12-30T08:00:00Z".into(),
            },
            &kp,
        )
        .unwrap();
        let pubkey = B64.encode(kp.public_key().as_ref());
        assert!(grant
            .verify_active_at(
                &pubkey,
                "org_ws_inst_1_org_1",
                "mem_dev",
                "dev_1",
                "2026-12-30T01:00:00Z"
            )
            .is_ok());
        assert_eq!(
            grant
                .verify_active_at(
                    &pubkey,
                    "org_ws_inst_1_org_1",
                    "mem_dev",
                    "dev_1",
                    "2026-12-30T09:00:00Z"
                )
                .unwrap_err(),
            "RUNTIME_GRANT_EXPIRED"
        );
        assert_eq!(
            grant
                .verify_active_at(
                    &pubkey,
                    "org_ws_other",
                    "mem_dev",
                    "dev_1",
                    "2026-12-30T01:00:00Z"
                )
                .unwrap_err(),
            "RUNTIME_GRANT_SCOPE_MISMATCH"
        );
        let mut tampered = grant.clone();
        tampered.payload.project_revision = 99;
        assert!(tampered.verify(&pubkey).is_err());

        // Legacy container JSON without workspace attribution defaults to personal.
        let legacy_container = r#"{
            "container_id":"ctr_legacy",
            "name":"Legacy",
            "target_kind":"local",
            "base_preset":"node",
            "image":"node:22",
            "binding_kind":"project_env",
            "host_port":3000,
            "container_port":3000,
            "status":"running",
            "runtime_driver":"docker",
            "created_at":"2026-12-01T00:00:00Z",
            "updated_at":"2026-12-01T00:00:00Z"
        }"#;
        let ctr: crate::ManagedContainerRecord = serde_json::from_str(legacy_container).unwrap();
        assert_eq!(ctr.workspace_id, "personal");
        assert_eq!(ctr.workspace_type, FadeWorkspaceType::Personal);
        assert_eq!(ctr.origin_workspace_id, "personal");
        assert_eq!(ctr.origin_kind, "local_created");
        assert!(ctr.shared_to_workspace_id.is_none());
        assert!(ctr.runtime_binding_id.is_none());

        // M4-05 & Q9: joined local containers use device:<id> as host_id anchor and enforce member_can_use_org_container.
        let joined_env = FadeAssetEnvelope {
            workspace_id: "org_ws_i1_o1".into(),
            workspace_type: FadeWorkspaceType::Organization,
            organization_id: Some("o1".into()),
            asset_type: FadeAssetType::Container,
            asset_id: "cctr_1".into(),
            display_name: "Alice Local Container".into(),
            owner_id: "o1".into(),
            created_by: "mem_alice".into(),
            policy_version: 1,
            host_id: Some("device:dev_alice".into()),
            remote_only: false,
            export_allowed: false,
            created_at: "2026-12-29T00:00:00Z".into(),
            updated_at: "2026-12-29T00:00:00Z".into(),
        };
        assert!(joined_env.validate_invariants().is_ok());
        let mut no_host = joined_env.clone();
        no_host.host_id = None;
        assert!(no_host.validate_invariants().is_err());

        let mut dev_grant = FadeOrgMemberGrant {
            member_id: "mem_bob".into(),
            org_instance_id: "i1".into(),
            organization_id: "o1".into(),
            login_handle: "bob@org.local".into(),
            display_name: "Bob".into(),
            department_id: None,
            role_id: "developer".into(),
            role_name: "Developer".into(),
            status: "active".into(),
            extra_actions: vec![],
            denied_actions: vec![],
            effective_actions: vec![FadeAction::ProjectReadMeta],
            granted_project_ids: vec![],
            export_authorized_project_ids: vec![],
            granted_host_ids: vec![],
            granted_container_ids: vec![],
            granted_app_ids: vec![],
            authorized_device_ids: vec!["dev_bob".into()],
            policy_version: 1,
            updated_at: "2026-12-29T00:00:00Z".into(),
        };
        assert!(!member_can_use_org_container(
            &dev_grant,
            "cctr_1",
            Some("mem_alice"),
            Some("device:dev_alice")
        ));
        assert!(member_can_use_org_container(
            &dev_grant,
            "cctr_bob",
            Some("mem_bob"),
            Some("device:dev_bob")
        ));
        dev_grant.granted_container_ids.push("cctr_1".into());
        assert!(member_can_use_org_container(
            &dev_grant,
            "cctr_1",
            Some("mem_alice"),
            Some("device:dev_alice")
        ));
    }
}
