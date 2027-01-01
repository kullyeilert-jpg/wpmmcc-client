//! Messages exchanged between the official portal and a self-hosted channel server.
//!
//! The two sides never share sessions or passwords. They trust each other only through the
//! signed messages below; `CHANNEL_CONTRACT.md` next to this crate describes the full flows.

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use ring::signature::{ED25519, Ed25519KeyPair, UnparsedPublicKey};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use specta::Type;

use crate::{FadeOrgRole, SignedOrgInstanceLicense};

/// Fixed category list of the channel directory.
pub const CHANNEL_CATEGORIES: [&str; 8] = [
    "ai-engineering",
    "fullstack-web",
    "ecommerce-saas",
    "devops-cloud",
    "data-analytics",
    "creator-media",
    "open-community",
    "enterprise-internal",
];

/// Lifetime of a sign-in grant, in seconds.
pub const CHANNEL_SSO_TTL_SECS: i64 = 300;
/// Lifetime of a bind challenge and of the proof that answers it, in seconds.
pub const CHANNEL_BIND_TTL_SECS: i64 = 600;
/// Lifetime of a portal <-> channel sync request or response, in seconds.
pub const CHANNEL_SYNC_TTL_SECS: i64 = 300;
/// Clock difference tolerated between the portal and a channel server, in seconds.
pub const CHANNEL_CLOCK_SKEW_SECS: i64 = 60;
/// Maximum commands delivered in a single `ChannelSyncResponse` batch.
pub const CHANNEL_SYNC_MAX_COMMANDS_PER_BATCH: usize = 20;
/// Maximum events reported in a single `ChannelSyncRequest` batch.
pub const CHANNEL_SYNC_MAX_EVENTS_PER_BATCH: usize = 20;
/// Soft serialized response payload budget so signed sync responses stay well under 32 KiB.
pub const CHANNEL_SYNC_RESPONSE_SOFT_BYTES: usize = 24 * 1024;
/// Hard byte cap for any signed channel message payload.
pub const MAX_CHANNEL_MESSAGE_BYTES: usize = 32 * 1024;
/// Cross-end correlation header (`tr_<32 lowercase hex chars>`).
pub const CHANNEL_TRACE_ID_HEADER: &str = "X-Wpmmcc-Trace";

/// Validate a 32-character hex nonce used by sync and profile-snapshot queries.
pub fn is_valid_channel_nonce(raw: &str) -> bool {
    raw.len() == 32 && raw.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Validate and normalize a cross-end trace id (`tr_<32 hex chars>`).
pub fn normalize_trace_id(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let hex = trimmed.strip_prefix("tr_")?;
    if hex.len() == 32 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(format!("tr_{}", hex.to_ascii_lowercase()))
    } else {
        None
    }
}

/// Generate a fresh cross-end trace id (`tr_<32 lowercase hex chars>`) using OS CSPRNG.
pub fn generate_trace_id() -> String {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut bytes = [0u8; 16];
    let rng = SystemRandom::new();
    if rng.fill(&mut bytes).is_err() {
        let now = chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0) as u128;
        bytes = now.to_be_bytes();
    }
    let mut out = String::with_capacity(35);
    out.push_str("tr_");
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Return the trailing 8 characters of a trace id for concise UI display while keeping full copy.
pub fn short_trace_id(trace_id: &str) -> String {
    let trimmed = trace_id.trim();
    if trimmed.len() <= 8 {
        trimmed.to_string()
    } else {
        trimmed[trimmed.len() - 8..].to_string()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChannelMessageError {
    /// The configured public key is unusable. This is a local configuration problem.
    BadTrustedKey,
    /// Wrong key, wrong message kind, or modified content.
    BadSignature,
    /// Correctly signed, but the content is not a message this version understands.
    BadPayload,
    /// Outside its validity window, or the window is longer than the protocol allows.
    Expired,
}

impl std::fmt::Display for ChannelMessageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::BadTrustedKey => "可信公钥无效",
            Self::BadSignature => "签名无效",
            Self::BadPayload => "消息内容无法识别",
            Self::Expired => "消息已过期或有效期超出上限",
        })
    }
}

impl std::error::Error for ChannelMessageError {}

/// A message kind. `DOMAIN` is part of the signed bytes, so a signature made for one kind
/// (or for a licence or a template, which use the same issuer key) never verifies as another.
pub trait ChannelMessage: Serialize + DeserializeOwned {
    const DOMAIN: &'static str;
    /// Longest accepted `expires_at - issued_at`, in seconds.
    const MAX_TTL_SECS: i64;
    fn window(&self) -> (&str, &str);
}

/// Carries the exact signed text, so verification never depends on re-serialising JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SignedChannelMessage {
    pub payload: String,
    pub signature_b64: String,
}

fn signing_bytes(domain: &str, payload: &str) -> Vec<u8> {
    format!("{domain}\n{payload}").into_bytes()
}

impl SignedChannelMessage {
    pub fn sign<M: ChannelMessage>(message: &M, key: &Ed25519KeyPair) -> Result<Self, String> {
        let payload = serde_json::to_string(message).map_err(|e| e.to_string())?;
        if payload.len() > MAX_CHANNEL_MESSAGE_BYTES {
            return Err(format!(
                "频道签名消息长度 {} 超过上限 {} 字节",
                payload.len(),
                MAX_CHANNEL_MESSAGE_BYTES
            ));
        }
        let signature_b64 = B64.encode(key.sign(&signing_bytes(M::DOMAIN, &payload)).as_ref());
        Ok(Self { payload, signature_b64 })
    }

    /// Sign the exact same `DOMAIN + "\n" + payload` bytes with a second key (for example,
    /// the panel node key on `POST /v1/channels/sync`).
    pub fn sign_additional<M: ChannelMessage>(&self, key: &Ed25519KeyPair) -> String {
        B64.encode(key.sign(&signing_bytes(M::DOMAIN, &self.payload)).as_ref())
    }

    /// Verify a detached signature over this message's exact `DOMAIN + "\n" + payload` bytes
    /// using a caller-supplied trusted public key.
    pub fn verify_additional_signature<M: ChannelMessage>(
        &self,
        signature_b64: &str,
        trusted_public_key_b64: &str,
    ) -> Result<(), ChannelMessageError> {
        let key = B64
            .decode(trusted_public_key_b64.trim())
            .ok()
            .filter(|k| k.len() == 32)
            .ok_or(ChannelMessageError::BadTrustedKey)?;
        if self.payload.len() > MAX_CHANNEL_MESSAGE_BYTES {
            return Err(ChannelMessageError::BadPayload);
        }
        let signature =
            B64.decode(signature_b64.trim()).map_err(|_| ChannelMessageError::BadSignature)?;
        UnparsedPublicKey::new(&ED25519, key)
            .verify(&signing_bytes(M::DOMAIN, &self.payload), &signature)
            .map_err(|_| ChannelMessageError::BadSignature)
    }

    /// The caller must supply the key it already trusts. The message never names its own key.
    pub fn verify<M: ChannelMessage>(
        &self,
        trusted_public_key_b64: &str,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<M, ChannelMessageError> {
        let key = B64
            .decode(trusted_public_key_b64.trim())
            .ok()
            .filter(|k| k.len() == 32)
            .ok_or(ChannelMessageError::BadTrustedKey)?;
        if self.payload.len() > MAX_CHANNEL_MESSAGE_BYTES {
            return Err(ChannelMessageError::BadPayload);
        }
        let signature =
            B64.decode(&self.signature_b64).map_err(|_| ChannelMessageError::BadSignature)?;
        UnparsedPublicKey::new(&ED25519, key)
            .verify(&signing_bytes(M::DOMAIN, &self.payload), &signature)
            .map_err(|_| ChannelMessageError::BadSignature)?;
        let message: M =
            serde_json::from_str(&self.payload).map_err(|_| ChannelMessageError::BadPayload)?;
        let (issued, expires) = message.window();
        let parse = |raw: &str| {
            chrono::DateTime::parse_from_rfc3339(raw).map_err(|_| ChannelMessageError::BadPayload)
        };
        let (issued, expires) = (parse(issued)?, parse(expires)?);
        let ttl = (expires - issued).num_seconds();
        if ttl <= 0
            || ttl > M::MAX_TTL_SECS
            || now >= expires
            || issued > now + chrono::Duration::seconds(CHANNEL_CLOCK_SKEW_SECS)
        {
            return Err(ChannelMessageError::Expired);
        }
        Ok(message)
    }
}

/// Why the portal lets this official account enter the channel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "source", rename_all = "snake_case")]
pub enum ChannelSsoSource {
    /// Legacy pre-T1-4 grant issued when portal approved an application before the channel created
    /// the member. Modern channel servers reject unbound `ApprovedApplication` grants with
    /// `CHANNEL_APPROVAL_REQUIRED` and never auto-create members on first SSO.
    ApprovedApplication { login_handle: String, role: FadeOrgRole },
    /// The official account is linked to an existing channel member (either approved in channel
    /// or bound via password confirmation).
    BoundAccount { member_id: String },
}

/// Portal -> channel, signed with the licence issuer key. Single use.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelSsoGrant {
    pub ticket_id: String,
    pub channel_id: String,
    pub instance_id: String,
    pub official_user_id: String,
    pub official_email: String,
    pub grant: ChannelSsoSource,
    pub issued_at: String,
    pub expires_at: String,
}

impl ChannelMessage for ChannelSsoGrant {
    const DOMAIN: &'static str = "wpmmcc-channel/sso-grant/v1";
    const MAX_TTL_SECS: i64 = CHANNEL_SSO_TTL_SECS;
    fn window(&self) -> (&str, &str) {
        (&self.issued_at, &self.expires_at)
    }
}

/// Portal -> channel, signed with the licence issuer key: this official account asks to be bound.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelBindChallenge {
    pub challenge_id: String,
    pub channel_id: String,
    pub instance_id: String,
    pub official_user_id: String,
    pub official_email: String,
    pub issued_at: String,
    pub expires_at: String,
}

impl ChannelMessage for ChannelBindChallenge {
    const DOMAIN: &'static str = "wpmmcc-channel/bind-challenge/v1";
    const MAX_TTL_SECS: i64 = CHANNEL_BIND_TTL_SECS;
    fn window(&self) -> (&str, &str) {
        (&self.issued_at, &self.expires_at)
    }
}

/// Channel -> portal, signed with the instance key: a member confirmed the challenge with the
/// channel password.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelBindProof {
    pub challenge_id: String,
    pub instance_id: String,
    pub member_id: String,
    pub login_handle: String,
    pub issued_at: String,
    pub expires_at: String,
}

impl ChannelMessage for ChannelBindProof {
    const DOMAIN: &'static str = "wpmmcc-channel/bind-proof/v1";
    const MAX_TTL_SECS: i64 = CHANNEL_BIND_TTL_SECS;
    fn window(&self) -> (&str, &str) {
        (&self.issued_at, &self.expires_at)
    }
}

/// Body of `POST /v1/channels/bindings/complete`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChannelBindCompleteReq {
    /// Used to find the key that must verify `proof`; the signed value has to match.
    pub challenge_id: String,
    pub proof: SignedChannelMessage,
}

/// Body of `POST /v1/channels/profile-snapshot`. The instance licence identifies the caller.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChannelProfileQuery {
    pub signed_license: SignedOrgInstanceLicense,
    pub nonce: String,
}

/// Portal -> channel, signed with the licence issuer key: the profile the owner configured.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelProfileSnapshot {
    pub instance_id: String,
    /// Echo of the query nonce, so an old response cannot be replayed.
    pub nonce: String,
    pub channel_id: Option<String>,
    pub revision: i64,
    /// `None` until the owner has configured the channel.
    pub profile: Option<ChannelProfile>,
    pub issued_at: String,
    pub expires_at: String,
}

impl ChannelMessage for ChannelProfileSnapshot {
    const DOMAIN: &'static str = "wpmmcc-channel/profile-snapshot/v1";
    const MAX_TTL_SECS: i64 = CHANNEL_SSO_TTL_SECS;
    fn window(&self) -> (&str, &str) {
        (&self.issued_at, &self.expires_at)
    }
}

/// Command kind queued by the portal and delivered to a channel server during `POST /v1/channels/sync`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChannelSyncCommandKind {
    ApplicationSubmitted,
    ApplicationWithdrawn,
    DelegatedDecision,
    RevokeMembership,
    UnbindOfficialAccount,
    HolderChanged,
    LicenseUpdated,
    FeedbackUpdated,
    #[serde(other)]
    Unknown,
}

impl ChannelSyncCommandKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ApplicationSubmitted => "application_submitted",
            Self::ApplicationWithdrawn => "application_withdrawn",
            Self::DelegatedDecision => "delegated_decision",
            Self::RevokeMembership => "revoke_membership",
            Self::UnbindOfficialAccount => "unbind_official_account",
            Self::HolderChanged => "holder_changed",
            Self::LicenseUpdated => "license_updated",
            Self::FeedbackUpdated => "feedback_updated",
            Self::Unknown => "unknown",
        }
    }
}

/// Event kind emitted by a channel server and reported to the portal during `POST /v1/channels/sync`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChannelSyncEventKind {
    ApplicationDecided,
    BindingReported,
    BindingRemoved,
    MembershipRevoked,
    MembershipSuspended,
    MembershipRestored,
    DelegationChanged,
    #[serde(other)]
    Unknown,
}

impl ChannelSyncEventKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ApplicationDecided => "application_decided",
            Self::BindingReported => "binding_reported",
            Self::BindingRemoved => "binding_removed",
            Self::MembershipRevoked => "membership_revoked",
            Self::MembershipSuspended => "membership_suspended",
            Self::MembershipRestored => "membership_restored",
            Self::DelegationChanged => "delegation_changed",
            Self::Unknown => "unknown",
        }
    }
}

/// Report of a portal command that a channel server could not apply.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelSyncFailedCommand {
    pub command_id: String,
    pub code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Command delivered by the portal to the channel server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelSyncCommand {
    pub command_id: String,
    pub kind: ChannelSyncCommandKind,
    pub data: serde_json::Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    /// Originating portal cross-end correlation id (`tr_<32 lowercase hex>`), propagated into
    /// channel audit logs when the command is applied (`O-H3` / `NFR-08`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<String>,
}

/// Event reported by the channel server to the portal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelSyncEvent {
    pub event_id: String,
    pub kind: ChannelSyncEventKind,
    pub data: serde_json::Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
}

/// Channel -> portal sync request, signed with the instance key (`wpmmcc-channel/sync-request/v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelSyncRequest {
    pub instance_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
    pub nonce: String,
    pub license_id: String,
    pub license_issued_at: String,
    pub server_version: String,
    #[serde(default)]
    pub applied_command_ids: Vec<String>,
    #[serde(default)]
    pub failed_commands: Vec<ChannelSyncFailedCommand>,
    #[serde(default)]
    pub events: Vec<ChannelSyncEvent>,
    /// Set to `true` once a retiring node has persisted its read-only state (T4-9).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_retire_acked: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<String>,
    pub issued_at: String,
    pub expires_at: String,
}

impl ChannelMessage for ChannelSyncRequest {
    const DOMAIN: &'static str = "wpmmcc-channel/sync-request/v1";
    const MAX_TTL_SECS: i64 = CHANNEL_SYNC_TTL_SECS;
    fn window(&self) -> (&str, &str) {
        (&self.issued_at, &self.expires_at)
    }
}

/// Portal -> channel sync response, signed with the licence issuer key (`wpmmcc-channel/sync-response/v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelSyncResponse {
    pub instance_id: String,
    pub nonce: String,
    pub refunded: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license: Option<SignedOrgInstanceLicense>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_status: Option<String>,
    #[serde(default)]
    pub accepted_event_ids: Vec<String>,
    #[serde(default)]
    pub commands: Vec<ChannelSyncCommand>,
    #[serde(default)]
    pub has_more: bool,
    /// Authoritative revoked official user IDs on Portal for DR restore-set reconciliation (`DEFECT-TA03-1`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub revoked_official_user_ids: Vec<String>,
    /// Authoritative suspended member IDs on Portal for DR restore-set reconciliation (`DEFECT-TA03-1`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub suspended_member_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<String>,
    pub issued_at: String,
    pub expires_at: String,
}

impl ChannelMessage for ChannelSyncResponse {
    const DOMAIN: &'static str = "wpmmcc-channel/sync-response/v1";
    const MAX_TTL_SECS: i64 = CHANNEL_SYNC_TTL_SECS;
    fn window(&self) -> (&str, &str) {
        (&self.issued_at, &self.expires_at)
    }
}

/// HTTP body of `POST /v1/channels/sync`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChannelSyncHttpReq {
    /// Used to look up the registered instance (and optional node) public keys before parsing;
    /// must match the signed `ChannelSyncRequest.instance_id`.
    pub instance_id: String,
    /// Instance-key signed `ChannelSyncRequest`.
    pub request: SignedChannelMessage,
    /// Optional node-key signature over the exact same `DOMAIN + "\n" + payload` bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_signature_b64: Option<String>,
}

// ---- Typed payloads for portal -> channel commands ----

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelSyncApplicationSubmitted {
    pub application_id: String,
    pub version: i64,
    pub official_user_id: String,
    pub official_email: String,
    pub requested_handle: String,
    #[serde(default)]
    pub note: String,
    pub submitted_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelSyncApplicationWithdrawn {
    pub application_id: String,
    pub version: i64,
    pub official_user_id: String,
    pub withdrawn_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelSyncDelegatedDecision {
    pub application_id: String,
    pub version: i64,
    /// `"approve"` or `"reject"`.
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login_handle: Option<String>,
    #[serde(default)]
    pub review_note: String,
    pub decided_by_official_user_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelSyncRevokeMembership {
    pub official_user_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application_id: Option<String>,
    #[serde(default)]
    pub reason: String,
    pub requested_by_official_user_id: String,
}

/// Sent when a password-bound member unbinds their official account on Portal (`DEFECT-TA02-2`).
/// Channel server MUST remove ONLY `source = 'password'` bindings (never application identities).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelSyncUnbindOfficialAccount {
    pub official_user_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member_id: Option<String>,
    pub unbound_at: String,
}

/// Sent when instance license ownership transfers; intentionally contains NO holder emails.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelSyncHolderChanged {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transfer_id: Option<String>,
    pub changed_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelSyncLicenseUpdated {
    pub license_id: String,
    pub issued_at: String,
    pub expires_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelSyncFeedbackUpdated {
    pub channel_feedback_id: String,
    pub product_feedback_id: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_body: Option<String>,
    pub updated_at: String,
}

// ---- Typed payloads for channel -> portal events ----

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelSyncApplicationDecided {
    pub application_id: String,
    pub version: i64,
    /// `"approved"` or `"rejected"`.
    pub decision: String,
    #[serde(default)]
    pub review_note: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login_handle: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role_id: Option<String>,
    /// `"channel"` or `"holder"`.
    pub decided_via: String,
    pub decided_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelSyncBindingReported {
    pub official_user_id: String,
    pub member_id: String,
    pub login_handle: String,
    /// `"application"` or `"bind"`.
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelSyncBindingRemoved {
    pub official_user_id: String,
    pub member_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelSyncMembershipRevoked {
    pub official_user_id: String,
    pub member_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application_id: Option<String>,
    #[serde(default)]
    pub reason: String,
    pub revoked_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelSyncMembershipSuspended {
    pub official_user_id: String,
    pub member_id: String,
    pub suspended_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelSyncMembershipRestored {
    pub official_user_id: String,
    pub member_id: String,
    pub restored_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct ChannelDelegatableRole {
    pub role_id: String,
    pub role_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelSyncDelegationChanged {
    pub enabled: bool,
    #[serde(default)]
    pub allowed_roles: Vec<ChannelDelegatableRole>,
    pub version: i64,
    pub updated_at: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ChannelPricing {
    Free,
    Paid,
}

impl ChannelPricing {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Free => "free",
            Self::Paid => "paid",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ChannelMediaAccounts {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub website: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub github: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x_twitter: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wechat: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bilibili: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub youtube: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discord: Option<String>,
}

/// Public description of a channel, edited by the channel owner on the portal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ChannelProfile {
    pub name: String,
    pub summary: String,
    pub category: String,
    #[serde(default)]
    pub tags: Vec<String>,
    pub pricing: ChannelPricing,
    /// Free text such as `¥99/年`. The portal does not collect this money.
    #[serde(default)]
    pub price_label: String,
    #[serde(default)]
    pub media_accounts: ChannelMediaAccounts,
    /// Origin of the channel server, for example `https://channel.example.com`.
    pub homepage_url: String,
}

fn clean(field: &str, raw: &str, min: usize, max: usize) -> Result<String, String> {
    let value = raw.trim();
    let count = value.chars().count();
    if count < min || count > max {
        return Err(format!("{field}长度须为 {min} 到 {max} 个字符"));
    }
    if value.chars().any(|c| c.is_control() && c != '\n') {
        return Err(format!("{field}包含不可用的控制字符"));
    }
    Ok(value.to_string())
}

/// Accepts `https://host[:port]`, or plain `http` for a loopback host. Returns it without a
/// trailing slash.
pub fn normalize_channel_origin(raw: &str) -> Result<String, String> {
    let value = raw.trim();
    let value = value.strip_suffix('/').unwrap_or(value);
    let (secure, authority) = if let Some(rest) = value.strip_prefix("https://") {
        (true, rest)
    } else if let Some(rest) = value.strip_prefix("http://") {
        (false, rest)
    } else {
        return Err("频道地址须以 https:// 开头".into());
    };
    if authority.is_empty() || authority.contains(['/', '?', '#', '@', '\\']) {
        return Err("频道地址只能包含域名和端口，不能带路径、账号或参数".into());
    }
    let (host, port, is_ipv6_literal) = if let Some(rest) = authority.strip_prefix('[') {
        let Some((ip, after)) = rest.split_once(']') else {
            return Err("频道地址只能包含域名和端口，不能带路径、账号或参数".into());
        };
        if ip.parse::<std::net::Ipv6Addr>().is_err() {
            return Err("频道地址方括号内必须是合法的 IPv6 地址".into());
        }
        (ip, after, true)
    } else {
        match authority.split_once(':') {
            Some((h, _)) => (h, &authority[h.len()..], false),
            None => (authority, "", false),
        }
    };
    let port_ok = port.is_empty()
        || port.strip_prefix(':').is_some_and(|p| p.parse::<u16>().is_ok_and(|n| n > 0));
    let host_ok = if is_ipv6_literal {
        true
    } else {
        !host.is_empty()
            && host.len() <= 253
            && !host.starts_with('.')
            && !host.ends_with('.')
            && !host.contains("..")
            && host.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
            && host.split('.').all(|label| {
                !label.is_empty() && !label.starts_with('-') && !label.ends_with('-')
            })
    };
    if !port_ok || !host_ok {
        return Err("频道地址只能包含域名和端口，不能带路径、账号或参数".into());
    }
    let is_loopback = if is_ipv6_literal {
        host.parse::<std::net::Ipv6Addr>().is_ok_and(|ip| ip.is_loopback())
    } else {
        matches!(host.to_ascii_lowercase().as_str(), "127.0.0.1" | "localhost")
    };
    if !secure && !is_loopback {
        return Err("非本机的频道地址必须使用 https".into());
    }
    Ok(value.to_string())
}

/// Login handle rule shared by the application form, the review form and the channel server.
pub fn normalize_channel_handle(raw: &str) -> Result<String, String> {
    let value = raw.trim().to_ascii_lowercase();
    let ok = (2..=32).contains(&value.len())
        && value.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'));
    if ok { Ok(value) } else { Err("频道用户名须为 2 到 32 位字母、数字、点、下划线或短横线".into()) }
}

/// Roles a channel owner may hand out from the portal. Owner and admin are assigned only inside
/// the channel server.
pub fn channel_role_assignable_from_portal(role: FadeOrgRole) -> bool {
    !matches!(role, FadeOrgRole::Owner | FadeOrgRole::Admin)
}

impl ChannelProfile {
    pub fn normalized(self) -> Result<Self, String> {
        let category = self.category.trim().to_string();
        if !CHANNEL_CATEGORIES.contains(&category.as_str()) {
            return Err("频道分类不在可选范围内".into());
        }
        let mut tags: Vec<String> = Vec::new();
        for raw in &self.tags {
            if raw.trim().is_empty() {
                continue;
            }
            let tag = clean("标签", raw, 1, 24)?;
            if !tags.iter().any(|t| t.eq_ignore_ascii_case(&tag)) {
                tags.push(tag);
            }
        }
        if tags.len() > 10 {
            return Err("标签最多 10 个".into());
        }
        let price_label = clean("价格说明", &self.price_label, 0, 40)?;
        if self.pricing == ChannelPricing::Paid && price_label.is_empty() {
            return Err("收费频道须填写价格说明".into());
        }
        let media = |field: &str, raw: Option<String>| -> Result<Option<String>, String> {
            raw.map(|v| clean(field, &v, 0, 200)).transpose().map(|v| v.filter(|s| !s.is_empty()))
        };
        let m = self.media_accounts;
        let website = media("网站", m.website)?;
        if let Some(w) = website.as_deref() {
            let rest = w
                .strip_prefix("https://")
                .or_else(|| w.strip_prefix("http://"))
                .unwrap_or("");
            let host_part = rest.split(['/', '?', '#']).next().unwrap_or("");
            if rest.is_empty() || host_part.is_empty() || w.chars().any(char::is_whitespace) {
                return Err("网站须为合法的 http 或 https 地址".into());
            }
        }
        Ok(Self {
            name: clean("频道名称", &self.name, 2, 60)?,
            summary: clean("频道简介", &self.summary, 4, 600)?,
            category,
            tags,
            pricing: self.pricing,
            price_label,
            media_accounts: ChannelMediaAccounts {
                website,
                github: media("GitHub", m.github)?,
                x_twitter: media("X", m.x_twitter)?,
                wechat: media("微信", m.wechat)?,
                bilibili: media("哔哩哔哩", m.bilibili)?,
                youtube: media("YouTube", m.youtube)?,
                discord: media("Discord", m.discord)?,
            },
            homepage_url: normalize_channel_origin(&self.homepage_url)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{Duration, TimeZone, Utc};
    use ring::{rand::SystemRandom, signature::KeyPair};

    fn key() -> Ed25519KeyPair {
        let doc = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        Ed25519KeyPair::from_pkcs8(doc.as_ref()).unwrap()
    }

    fn public(k: &Ed25519KeyPair) -> String {
        B64.encode(k.public_key().as_ref())
    }

    fn now() -> chrono::DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 23, 8, 0, 0).unwrap()
    }

    fn challenge(ttl: i64) -> ChannelBindChallenge {
        ChannelBindChallenge {
            challenge_id: "cbc_1".into(),
            channel_id: "chn_1".into(),
            instance_id: "oinst_1".into(),
            official_user_id: "usr_1".into(),
            official_email: "a@example.com".into(),
            issued_at: now().to_rfc3339(),
            expires_at: (now() + Duration::seconds(ttl)).to_rfc3339(),
        }
    }

    #[test]
    fn channel_message_round_trip_and_rejections() {
        let k = key();
        let msg = challenge(CHANNEL_BIND_TTL_SECS);
        let signed = SignedChannelMessage::sign(&msg, &k).unwrap();
        assert_eq!(signed.verify::<ChannelBindChallenge>(&public(&k), now()).unwrap(), msg);

        assert_eq!(
            signed.verify::<ChannelBindChallenge>(&public(&key()), now()),
            Err(ChannelMessageError::BadSignature)
        );
        assert_eq!(
            signed.verify::<ChannelBindChallenge>("", now()),
            Err(ChannelMessageError::BadTrustedKey)
        );
        let mut forged = signed.clone();
        forged.payload = forged.payload.replace("usr_1", "usr_2");
        assert_eq!(
            forged.verify::<ChannelBindChallenge>(&public(&k), now()),
            Err(ChannelMessageError::BadSignature)
        );
        assert_eq!(
            signed.verify::<ChannelBindChallenge>(&public(&k), now() + Duration::seconds(CHANNEL_BIND_TTL_SECS)),
            Err(ChannelMessageError::Expired)
        );
        assert_eq!(
            signed.verify::<ChannelBindChallenge>(&public(&k), now() - Duration::seconds(CHANNEL_CLOCK_SKEW_SECS + 1)),
            Err(ChannelMessageError::Expired)
        );
        let long = SignedChannelMessage::sign(&challenge(CHANNEL_BIND_TTL_SECS + 1), &k).unwrap();
        assert_eq!(
            long.verify::<ChannelBindChallenge>(&public(&k), now()),
            Err(ChannelMessageError::Expired)
        );
    }

    #[test]
    fn channel_message_kinds_are_not_interchangeable() {
        #[derive(Serialize, Deserialize, Debug, PartialEq)]
        struct Other(ChannelBindChallenge);
        impl ChannelMessage for Other {
            const DOMAIN: &'static str = "wpmmcc-channel/other/v1";
            const MAX_TTL_SECS: i64 = 600;
            fn window(&self) -> (&str, &str) {
                self.0.window()
            }
        }
        let k = key();
        let signed = SignedChannelMessage::sign(&challenge(60), &k).unwrap();
        assert_eq!(signed.verify::<Other>(&public(&k), now()), Err(ChannelMessageError::BadSignature));
        // A bare JSON signature, as used by licences, is not a channel message either.
        let bare = SignedChannelMessage {
            signature_b64: B64.encode(k.sign(signed.payload.as_bytes()).as_ref()),
            payload: signed.payload,
        };
        assert_eq!(
            bare.verify::<ChannelBindChallenge>(&public(&k), now()),
            Err(ChannelMessageError::BadSignature)
        );
    }

    #[test]
    fn channel_origin_rules() {
        for ok in ["https://c.example.com", "https://c.example.com:8443/", "http://127.0.0.1:9890", "http://localhost:9890", "http://[::1]:9890"] {
            assert_eq!(normalize_channel_origin(ok).unwrap(), ok.trim_end_matches('/'), "{ok}");
        }
        for bad in [
            "", "c.example.com", "ftp://c.example.com", "http://c.example.com", "http://169.254.169.254",
            "https://u:p@c.example.com", "https://c.example.com/x", "https://c.example.com?q=1",
            "https://c.example.com#x", "https://", "https://c.example.com:0", "https://c.example.com:99999",
            "http://127.0.0.1@evil.com", "https://[::1", "https://a b",
            "http://[localhost]:9890", "http://[127.0.0.1]:9890", "https://[evil.com]",
            "https://example..com", "https://-bad.example.com", "https://bad-.example.com",
            "http://[fe80::1]:9890", "https://c.example.com\\x",
        ] {
            assert!(normalize_channel_origin(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn channel_profile_is_validated() {
        let base = ChannelProfile {
            name: " 示例频道 ".into(),
            summary: "一个用于测试的频道".into(),
            category: "open-community".into(),
            tags: vec!["Rust".into(), "rust".into(), " ".into()],
            pricing: ChannelPricing::Free,
            price_label: String::new(),
            media_accounts: ChannelMediaAccounts::default(),
            homepage_url: "https://c.example.com/".into(),
        };
        let ok = base.clone().normalized().unwrap();
        assert_eq!((ok.name.as_str(), ok.tags.len()), ("示例频道", 1));
        assert_eq!(ok.homepage_url, "https://c.example.com");
        let fails = |f: fn(&mut ChannelProfile)| {
            let mut p = base.clone();
            f(&mut p);
            assert!(p.normalized().is_err());
        };
        fails(|p| p.name = "x".into());
        fails(|p| p.summary = "短".into());
        fails(|p| p.category = "other".into());
        fails(|p| p.tags = (0..11).map(|i| format!("t{i}")).collect());
        fails(|p| p.pricing = ChannelPricing::Paid);
        fails(|p| p.media_accounts.website = Some("javascript:alert(1)".into()));
        fails(|p| p.media_accounts.website = Some("https://".into()));
        fails(|p| p.media_accounts.website = Some("http://".into()));
        fails(|p| p.media_accounts.website = Some("https:///only-path".into()));
        fails(|p| p.homepage_url = "http://10.0.0.1".into());
    }

    #[test]
    fn portal_cannot_assign_owner_or_admin() {
        assert!(!channel_role_assignable_from_portal(FadeOrgRole::Owner));
        assert!(!channel_role_assignable_from_portal(FadeOrgRole::Admin));
        assert!(channel_role_assignable_from_portal(FadeOrgRole::Developer));
        assert!(normalize_channel_handle("Ann_1").is_ok());
        assert!(normalize_channel_handle("a b").is_err());
    }

    #[test]
    fn sync_request_and_response_round_trip_dual_signature_and_domain_isolation() {
        let instance_key = key();
        let node_key = key();
        let portal_key = key();
        let nonce = "0123456789abcdef0123456789abcdef";
        assert!(is_valid_channel_nonce(nonce));
        assert!(!is_valid_channel_nonce("short"));
        assert!(!is_valid_channel_nonce("0123456789abcdef0123456789abcdeg"));
        assert_eq!(
            normalize_trace_id("tr_0123456789ABCDEF0123456789abcdef").as_deref(),
            Some("tr_0123456789abcdef0123456789abcdef")
        );
        assert_eq!(normalize_trace_id("bad_trace"), None);

        let req = ChannelSyncRequest {
            instance_id: "oinst_1".into(),
            node_id: Some("node_1".into()),
            nonce: nonce.into(),
            license_id: "flic_1".into(),
            license_issued_at: now().to_rfc3339(),
            server_version: "0.1.0".into(),
            applied_command_ids: vec!["cmd_1".into()],
            failed_commands: vec![ChannelSyncFailedCommand {
                command_id: "cmd_2".into(),
                code: "CHANNEL_HANDLE_TAKEN".into(),
                message: Some("用户名已存在".into()),
            }],
            events: vec![ChannelSyncEvent {
                event_id: "evt_1".into(),
                kind: ChannelSyncEventKind::ApplicationDecided,
                data: serde_json::to_value(ChannelSyncApplicationDecided {
                    application_id: "app_1".into(),
                    version: 1,
                    decision: "approved".into(),
                    review_note: "welcome".into(),
                    member_id: Some("mem_1".into()),
                    login_handle: Some("alice".into()),
                    role_id: Some("developer".into()),
                    decided_via: "channel".into(),
                    decided_at: now().to_rfc3339(),
                })
                .unwrap(),
                created_at: Some(now().to_rfc3339()),
            }],
            node_retire_acked: None,
            trace_id: Some("tr_0123456789abcdef0123456789abcdef".into()),
            issued_at: now().to_rfc3339(),
            expires_at: (now() + Duration::seconds(CHANNEL_SYNC_TTL_SECS)).to_rfc3339(),
        };

        let signed_req = SignedChannelMessage::sign(&req, &instance_key).unwrap();
        let node_sig = signed_req.sign_additional::<ChannelSyncRequest>(&node_key);
        let http_req = ChannelSyncHttpReq {
            instance_id: "oinst_1".into(),
            request: signed_req.clone(),
            node_signature_b64: Some(node_sig.clone()),
        };
        let wire = serde_json::to_string(&http_req).unwrap();
        let decoded_http: ChannelSyncHttpReq = serde_json::from_str(&wire).unwrap();

        let verified_req = decoded_http
            .request
            .verify::<ChannelSyncRequest>(&public(&instance_key), now())
            .unwrap();
        assert_eq!(verified_req, req);
        assert!(
            decoded_http
                .request
                .verify_additional_signature::<ChannelSyncRequest>(
                    decoded_http.node_signature_b64.as_deref().unwrap(),
                    &public(&node_key)
                )
                .is_ok()
        );
        // Wrong node key or cross-domain verification must fail closed.
        assert_eq!(
            decoded_http
                .request
                .verify_additional_signature::<ChannelSyncRequest>(&node_sig, &public(&instance_key)),
            Err(ChannelMessageError::BadSignature)
        );
        assert_eq!(
            decoded_http
                .request
                .verify_additional_signature::<ChannelSyncResponse>(&node_sig, &public(&node_key)),
            Err(ChannelMessageError::BadSignature)
        );
        assert_eq!(
            signed_req.verify::<ChannelSyncResponse>(&public(&instance_key), now()),
            Err(ChannelMessageError::BadSignature)
        );

        let resp = ChannelSyncResponse {
            instance_id: "oinst_1".into(),
            nonce: nonce.into(),
            refunded: false,
            license: None,
            node_status: Some("active".into()),
            accepted_event_ids: vec!["evt_1".into()],
            commands: vec![ChannelSyncCommand {
                command_id: "cmd_3".into(),
                kind: ChannelSyncCommandKind::ApplicationSubmitted,
                data: serde_json::to_value(ChannelSyncApplicationSubmitted {
                    application_id: "app_2".into(),
                    version: 1,
                    official_user_id: "usr_2".into(),
                    official_email: "bob@example.com".into(),
                    requested_handle: "bob".into(),
                    note: "hello".into(),
                    submitted_at: now().to_rfc3339(),
                })
                .unwrap(),
                created_at: Some(now().to_rfc3339()),
                trace_id: Some("tr_fedcba9876543210fedcba9876543210".into()),
            }],
            has_more: false,
            revoked_official_user_ids: vec!["usr_revoked_1".into()],
            suspended_member_ids: vec!["mem_susp_1".into()],
            trace_id: Some("tr_0123456789abcdef0123456789abcdef".into()),
            issued_at: now().to_rfc3339(),
            expires_at: (now() + Duration::seconds(CHANNEL_SYNC_TTL_SECS)).to_rfc3339(),
        };
        let signed_resp = SignedChannelMessage::sign(&resp, &portal_key).unwrap();
        assert_eq!(
            signed_resp.verify::<ChannelSyncResponse>(&public(&portal_key), now()).unwrap(),
            resp
        );
        assert_eq!(
            signed_resp.verify::<ChannelSyncResponse>(&public(&portal_key), now() + Duration::seconds(CHANNEL_SYNC_TTL_SECS)),
            Err(ChannelMessageError::Expired)
        );
    }

    #[test]
    fn sync_unknown_kinds_are_forward_compatible_and_oversized_messages_fail() {
        let unknown_cmd: ChannelSyncCommand = serde_json::from_value(serde_json::json!({
            "command_id": "cmd_future",
            "kind": "brand_new_command_v2",
            "data": {"x": 1}
        }))
        .unwrap();
        assert_eq!(unknown_cmd.kind, ChannelSyncCommandKind::Unknown);
        assert_eq!(unknown_cmd.trace_id, None);

        let unbind_cmd: ChannelSyncCommand = serde_json::from_value(serde_json::json!({
            "command_id": "cmd_unbind_1",
            "kind": "unbind_official_account",
            "data": serde_json::to_value(ChannelSyncUnbindOfficialAccount {
                official_user_id: "usr_1".into(),
                member_id: Some("mem_1".into()),
                unbound_at: now().to_rfc3339(),
            }).unwrap()
        }))
        .unwrap();
        assert_eq!(unbind_cmd.kind, ChannelSyncCommandKind::UnbindOfficialAccount);
        assert_eq!(unbind_cmd.kind.as_str(), "unbind_official_account");

        let unknown_evt: ChannelSyncEvent = serde_json::from_value(serde_json::json!({
            "event_id": "evt_future",
            "kind": "brand_new_event_v2",
            "data": {"y": 2}
        }))
        .unwrap();
        assert_eq!(unknown_evt.kind, ChannelSyncEventKind::Unknown);

        let k = key();
        let huge = ChannelSyncRequest {
            instance_id: "oinst_1".into(),
            node_id: None,
            nonce: "0123456789abcdef0123456789abcdef".into(),
            license_id: "flic_1".into(),
            license_issued_at: now().to_rfc3339(),
            server_version: "x".repeat(MAX_CHANNEL_MESSAGE_BYTES + 64),
            applied_command_ids: vec![],
            failed_commands: vec![],
            events: vec![],
            node_retire_acked: None,
            trace_id: None,
            issued_at: now().to_rfc3339(),
            expires_at: (now() + Duration::seconds(60)).to_rfc3339(),
        };
        assert!(SignedChannelMessage::sign(&huge, &k).is_err());
    }
}
