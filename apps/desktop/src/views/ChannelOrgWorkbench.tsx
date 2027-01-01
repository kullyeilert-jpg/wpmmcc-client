import { useCallback, useEffect, useMemo, useState, type ReactNode } from "react";
import {
  Building2,
  CheckCircle2,
  ClipboardCheck,
  ExternalLink,
  FileText,
  FolderKanban,
  History,
  Loader2,
  Network,
  RefreshCw,
  ShieldCheck,
  Trash2,
  Users,
  XCircle,
} from "lucide-react";
import ChannelProjectAvailability from "../components/ChannelProjectAvailability";
import SnapshotManifestSummary from "../components/SnapshotManifestSummary";
import type { ChannelProjectBrowseDto, FadeWorkspaceDto } from "../controllers/fadeWorkspaceController";
import { useI18n } from "../i18n";
import { isSafeExternalHttpUrl } from "../services/bridge";
import {
  CHANNEL_ROLE_ACTIONS,
  actionMatches,
  changeChannelPassword,
  createChannelRole,
  deleteChannelRole,
  createWorkingCopyWithChannel,
  decideChannelJoinRequest,
  fetchChannelAssets,
  fetchChannelAudit,
  fetchChannelAuthMe,
  fetchChannelContainers,
  fetchChannelJoinDelegation,
  fetchChannelJoinRequests,
  fetchChannelMembers,
  fetchChannelPolicy,
  fetchChannelProjectRevisions,
  fetchChannelPublications,
  fetchChannelRoles,
  fetchRuntimeBindings,
  releaseRuntimeBinding,
  reviewChannelPublication,
  revokeRuntimeBinding,
  rollbackChannelProjectRevision,
  saveChannelPolicy,
  setChannelContainerStatus,
  triggerChannelSync,
  updateChannelJoinDelegation,
  updateChannelMemberRole,
  updateChannelRole,
  withdrawChannelPublication,
  type ChannelAuthMeDto,
  type ChannelContainerAssetDto,
  type ChannelJoinDelegationDto,
  type ChannelJoinRequestDto,
  type ChannelMemberAssignmentDto,
  type ChannelPolicyDto,
  type ChannelProjectPublicationDto,
  type ChannelProjectRevisionDto,
  type ChannelRoleDefinitionDto,
  type LocalRuntimeBindingDto,
} from "../services/channelAdmin";
import { Badge, Button, Field, Panel, PanelHeader } from "../shell/primitives";
import { buildSnapshotManifestViewFromPublication } from "../utils/publicationManifest";
import FadeOrgAdminView, {
  type FadeOrgMemberGrantWithCapsDto,
} from "./FadeOrgAdminView";

export type ChannelOrgTab =
  | "directory"
  | "overview"
  | "assets"
  | "members"
  | "join_requests"
  | "roles"
  | "review"
  | "policy"
  | "templates"
  | "audit"
  | "console";

export const CHANNEL_ORG_TABS: readonly ChannelOrgTab[] = [
  "directory",
  "overview",
  "assets",
  "members",
  "join_requests",
  "roles",
  "review",
  "policy",
  "templates",
  "audit",
  "console",
];

const TAB_LABEL_KEYS: Record<ChannelOrgTab, string> = {
  directory: "channelTabDirectory",
  overview: "channelTabOverview",
  assets: "channelTabAssets",
  members: "channelTabMembers",
  join_requests: "channelTabJoinRequests",
  roles: "channelTabRoles",
  review: "channelTabReview",
  policy: "channelTabPolicy",
  templates: "channelTabTemplates",
  audit: "channelTabAudit",
  console: "channelTabConsole",
};

const TAB_ICONS: Record<ChannelOrgTab, typeof Building2> = {
  directory: Building2,
  overview: Building2,
  assets: FolderKanban,
  members: Users,
  join_requests: Users,
  roles: ShieldCheck,
  review: ClipboardCheck,
  policy: ShieldCheck,
  templates: FileText,
  audit: History,
  console: ExternalLink,
};

function errorCode(err: unknown): string | undefined {
  if (err && typeof err === "object" && "code" in err) {
    const code = (err as { code?: unknown }).code;
    if (typeof code === "string" && code.trim()) return code;
  }
  return undefined;
}

function errorText(err: unknown): string {
  const base = err instanceof Error ? err.message : String(err);
  const code = errorCode(err);
  return code && !base.includes(code) ? `${code}: ${base}` : base;
}

function memberRoleId(member: ChannelMemberAssignmentDto): string {
  return member.role_id ?? member.role ?? "";
}

function memberEffectiveActions(member: ChannelMemberAssignmentDto): string[] {
  if (Array.isArray(member.effective_actions)) return member.effective_actions;
  return [...(member.extra_actions ?? [])];
}

interface Props {
  activeTab: ChannelOrgTab;
  onTabChange: (tab: ChannelOrgTab) => void;
  activeWorkspace: FadeWorkspaceDto;
  memberGrant: FadeOrgMemberGrantWithCapsDto | null;
  channelProjects?: readonly ChannelProjectBrowseDto[];
  onWorkspaceChanged: () => void;
  directoryContent: ReactNode;
  templatesContent: ReactNode;
}

export default function ChannelOrgWorkbench({
  activeTab,
  onTabChange,
  activeWorkspace,
  memberGrant,
  channelProjects = [],
  onWorkspaceChanged,
  directoryContent,
  templatesContent,
}: Props) {
  const { t } = useI18n();
  const baseUrl = (activeWorkspace.org_server_url ?? "").trim().replace(/\/+$/, "");
  const orgBaseUrl = baseUrl;

  const effectiveActions = useMemo(() => {
    if (Array.isArray(memberGrant?.effective_actions)) {
      return memberGrant.effective_actions;
    }
    return null;
  }, [memberGrant]);

  const can = useCallback(
    (action: string): boolean => {
      if (!effectiveActions) return false;
      return actionMatches(effectiveActions, action);
    },
    [effectiveActions]
  );

  const canManageRoles = can("role_manage");
  const canReviewPublications = can("project_publish_approve");
  const canSubmitPublication = can("project_publish_submit");
  const canManagePolicy = can("policy_configure");
  const canReadAudit = can("audit_read");
  const licenseExpired = activeWorkspace.license_state === "expired_restricted";

  const [authMe, setAuthMe] = useState<ChannelAuthMeDto | null>(null);
  const [channelInfo, setChannelInfo] = useState<{
    license_kind?: string | null;
    license_remaining_days?: number | null;
    license_expiry_notice?: string | null;
    node_lifecycle_state?: string | null;
  } | null>(null);
  const [pwBannerDismissed, setPwBannerDismissed] = useState(false);
  const [pwFormOpen, setPwFormOpen] = useState(false);
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [pwBusy, setPwBusy] = useState(false);
  const [pwError, setPwError] = useState<string | null>(null);
  const [pwNotice, setPwNotice] = useState<string | null>(null);

  const loadAuthMe = useCallback(async () => {
    if (!baseUrl) {
      setAuthMe(null);
      return;
    }
    try {
      const me = await fetchChannelAuthMe(baseUrl);
      setAuthMe(me);
    } catch {
      // Offline or browser preview mode without live channel-server.
    }
  }, [baseUrl]);

  useEffect(() => {
    setPwBannerDismissed(false);
    setPwFormOpen(false);
    setPwError(null);
    setPwNotice(null);
    void loadAuthMe();
  }, [loadAuthMe]);

  useEffect(() => {
    if (!baseUrl || typeof fetch !== "function") {
      setChannelInfo(null);
      return;
    }
    let cancelled = false;
    void (async () => {
      try {
        const resp = await fetch(`${baseUrl}/v1/org/info`);
        if (!resp.ok || cancelled) return;
        const data = (await resp.json()) as {
          license_kind?: string | null;
          license_remaining_days?: number | null;
          license_expiry_notice?: string | null;
          node_lifecycle_state?: string | null;
        };
        if (!cancelled && data && typeof data === "object") {
          setChannelInfo(data);
        }
      } catch {
        // Offline or mocked environment
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [baseUrl]);

  const hasChannelPassword = authMe?.has_channel_password !== false;
  const mustChangePassword = Boolean(authMe?.must_change_password);

  const handleChangePassword = async () => {
    setPwError(null);
    setPwNotice(null);
    if (newPassword.length < 8) {
      setPwError(t("channelPasswordTooShort"));
      return;
    }
    if (newPassword !== confirmPassword) {
      setPwError(t("channelPasswordMismatch"));
      return;
    }
    setPwBusy(true);
    try {
      await changeChannelPassword(baseUrl, {
        ...(hasChannelPassword ? { current_password: currentPassword } : {}),
        new_password: newPassword,
      });
      setCurrentPassword("");
      setNewPassword("");
      setConfirmPassword("");
      setPwFormOpen(false);
      setPwNotice(t("channelPasswordSaved"));
      await loadAuthMe();
      onWorkspaceChanged();
    } catch (err) {
      setPwError(errorText(err));
    } finally {
      setPwBusy(false);
    }
  };

  const rawConsoleUrl = orgBaseUrl ? `${orgBaseUrl}/console` : null;
  const consoleUrl =
    rawConsoleUrl && isSafeExternalHttpUrl(rawConsoleUrl) ? rawConsoleUrl : null;

  const tabLabel = (tab: ChannelOrgTab): string => {
    const key = TAB_LABEL_KEYS[tab];
    return t(key as Parameters<typeof t>[0]);
  };

  return (
    <section className="mx-auto max-w-6xl space-y-4" data-testid="channel-org-workbench">
      <header className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <h1 className="text-xl font-semibold text-ink-900">{activeWorkspace.display_name}</h1>
          <Badge tone="accent">{t("channelOrgBadge")}</Badge>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {consoleUrl && (
            <a
              href={consoleUrl}
              target="_blank"
              rel="noreferrer"
              data-testid="channel-console-link"
              className="inline-flex items-center gap-1.5 rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs font-medium text-ink-800 hover:bg-ink-50"
            >
              <ExternalLink className="h-3.5 w-3.5" />
              <span>{t("channelOpenConsole")}</span>
            </a>
          )}
          {baseUrl && authMe && (
            <Button
              size="sm"
              variant="secondary"
              data-testid="channel-password-toggle-btn"
              onClick={() => {
                setPwError(null);
                setPwNotice(null);
                setPwFormOpen((prev) => !prev);
              }}
            >
              <span>
                {hasChannelPassword ? t("channelPasswordChangeBtn") : t("channelPasswordSetBtn")}
              </span>
            </Button>
          )}
          <Button
            size="sm"
            variant="secondary"
            data-testid="channel-org-refresh-btn"
            onClick={() => {
              void loadAuthMe();
              onWorkspaceChanged();
            }}
          >
            <RefreshCw className="h-3.5 w-3.5" />
            <span>{t("channelRefresh")}</span>
          </Button>
        </div>
      </header>

      {pwNotice && (
        <div
          data-testid="channel-password-notice"
          className="rounded-xl border border-emerald-200 bg-emerald-50 px-3 py-2 text-xs text-emerald-800"
        >
          {pwNotice}
        </div>
      )}

      {authMe && !mustChangePassword && !hasChannelPassword && !pwBannerDismissed && (
        <div
          data-testid="channel-password-missing-banner"
          className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-amber-200 bg-amber-50 px-3.5 py-2.5 text-xs text-amber-900"
        >
          <span>{t("channelPasswordMissingBanner")}</span>
          <div className="flex items-center gap-2">
            <Button
              size="sm"
              variant="primary"
              onClick={() => {
                setPwError(null);
                setPwFormOpen(true);
              }}
            >
              {t("channelPasswordSetBtn")}
            </Button>
            <Button
              size="sm"
              variant="secondary"
              onClick={() => setPwBannerDismissed(true)}
            >
              {t("channelPasswordLaterBtn")}
            </Button>
          </div>
        </div>
      )}

      {(mustChangePassword || pwFormOpen) && (
        <Panel>
          <PanelHeader
            title={
              mustChangePassword
                ? t("channelPasswordForcedBanner")
                : hasChannelPassword
                  ? t("channelPasswordChangeBtn")
                  : t("channelPasswordSetBtn")
            }
          />
          <div
            data-testid="channel-password-form"
            className="grid gap-3 px-4 py-4 text-xs md:grid-cols-3"
          >
            {hasChannelPassword && (
              <label className="space-y-1">
                <span className="text-ink-600">{t("channelPasswordCurrentLabel")}</span>
                <input
                  type="password"
                  value={currentPassword}
                  onChange={(e) => setCurrentPassword(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5"
                />
              </label>
            )}
            <label className="space-y-1">
              <span className="text-ink-600">{t("channelPasswordNewLabel")}</span>
              <input
                type="password"
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5"
              />
            </label>
            <label className="space-y-1">
              <span className="text-ink-600">{t("channelPasswordConfirmLabel")}</span>
              <input
                type="password"
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5"
              />
            </label>
            {pwError && (
              <div className="md:col-span-3 rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-rose-800">
                {pwError}
              </div>
            )}
            <div className="md:col-span-3 flex items-center gap-2">
              <Button
                size="sm"
                variant="primary"
                disabled={pwBusy}
                onClick={() => void handleChangePassword()}
              >
                {hasChannelPassword ? t("channelPasswordChangeBtn") : t("channelPasswordSetBtn")}
              </Button>
              {!mustChangePassword && (
                <Button size="sm" variant="secondary" onClick={() => setPwFormOpen(false)}>
                  {t("channelPasswordLaterBtn")}
                </Button>
              )}
            </div>
          </div>
        </Panel>
      )}

      <div
        data-testid="channels-org-tabs"
        role="tablist"
        aria-label={t("channelOrgTabsAria")}
        className="flex flex-wrap gap-1.5"
      >
        {CHANNEL_ORG_TABS.map((tab) => {
          const Icon = TAB_ICONS[tab];
          const selected = activeTab === tab;
          return (
            <Button
              key={tab}
              size="sm"
              role="tab"
              aria-selected={selected}
              data-testid={`channel-org-tab-${tab}`}
              variant={selected ? "primary" : "secondary"}
              onClick={() => onTabChange(tab)}
            >
              <Icon className="h-3.5 w-3.5" />
              <span>{tabLabel(tab)}</span>
            </Button>
          );
        })}
      </div>

      {activeTab === "directory" && <div data-testid="channel-panel-directory">{directoryContent}</div>}
      {activeTab === "templates" && <div data-testid="channel-panel-templates">{templatesContent}</div>}
      {activeTab === "overview" && (
        <div data-testid="channel-panel-overview" className="space-y-4">
          <Panel>
            <PanelHeader
              title={t("channelOverviewTitle")}
              desc={t("channelOverviewDesc")}
            />
            <div className="grid gap-3 px-4 py-4 text-xs md:grid-cols-3">
              <div className="space-y-1 rounded-xl border border-ink-200 bg-ink-50/70 p-3">
                <div className="text-[11px] text-ink-500">{t("channelOrgInstanceLabel")}</div>
                <div className="font-mono font-semibold text-ink-900">
                  {activeWorkspace.org_instance_id ?? "-"}
                </div>
                <div className="font-mono text-[11px] text-ink-500">
                  {`org_id=${activeWorkspace.organization_id ?? "-"}`}
                </div>
              </div>
              <div className="space-y-1 rounded-xl border border-ink-200 bg-ink-50/70 p-3">
                <div className="text-[11px] text-ink-500">{t("channelRoleLabel")}</div>
                <div className="flex items-center gap-2 font-semibold text-ink-900">
                  <span>{activeWorkspace.active_member_login ?? "-"}</span>
                  <Badge tone="accent">
                    {memberGrant?.role_name ?? activeWorkspace.active_role_name ?? activeWorkspace.active_role_id ?? activeWorkspace.active_role ?? "viewer"}
                  </Badge>
                </div>
                {memberGrant?.role_id && (
                  <div className="font-mono text-[11px] text-ink-500">
                    {`role_id=${memberGrant.role_id}`}
                  </div>
                )}
              </div>
              <div className="space-y-1 rounded-xl border border-ink-200 bg-ink-50/70 p-3">
                <div className="text-[11px] text-ink-500">{t("channelPolicyVersionLabel")}</div>
                <div className="font-mono font-semibold text-ink-900">
                  {`v${activeWorkspace.policy_version}`}
                </div>
                <div className="flex flex-wrap gap-1.5">
                  <Badge tone={activeWorkspace.license_state === "active" ? "good" : "warn"}>
                    {activeWorkspace.license_state}
                  </Badge>
                  {channelInfo?.license_kind && (
                    <Badge
                      tone={channelInfo.license_kind === "trial" ? "accent" : "good"}
                      data-testid="channel-workbench-license-kind-badge"
                    >
                      {channelInfo.license_kind === "trial"
                        ? t("licenseKindTrial")
                        : t("licenseKindPaid")}
                    </Badge>
                  )}
                  {typeof channelInfo?.license_remaining_days === "number" && (
                    <Badge tone="neutral" data-testid="channel-workbench-remaining-days">
                      {t("licenseRemainingDays", {
                        days: Math.max(0, channelInfo.license_remaining_days),
                      })}
                    </Badge>
                  )}
                  <Badge
                    tone={
                      activeWorkspace.connection_state === "active_online" ? "good" : "warn"
                    }
                  >
                    {activeWorkspace.connection_state}
                  </Badge>
                </div>
              </div>
            </div>
            {(channelInfo?.license_expiry_notice ||
              (channelInfo?.node_lifecycle_state &&
                channelInfo.node_lifecycle_state !== "active")) && (
              <div
                data-testid="channel-workbench-license-status-alert"
                className="space-y-2 border-t border-ink-100 px-4 py-3 text-xs"
              >
                {channelInfo?.license_expiry_notice && (
                  <div
                    className={`rounded-xl border px-3 py-2 font-medium ${
                      channelInfo.license_expiry_notice === "expired" ||
                      channelInfo.license_expiry_notice === "expiring_1d"
                        ? "border-rose-200 bg-rose-50 text-rose-900"
                        : "border-amber-200 bg-amber-50 text-amber-950"
                    }`}
                  >
                    {channelInfo.license_expiry_notice === "expired"
                      ? t("licenseExpiredNotice")
                      : channelInfo.license_expiry_notice === "expiring_1d"
                        ? t("licenseExpiring1d")
                        : t("licenseExpiring7d", {
                            days: Math.max(0, channelInfo.license_remaining_days ?? 7),
                          })}
                  </div>
                )}
                {channelInfo?.node_lifecycle_state &&
                  channelInfo.node_lifecycle_state !== "active" && (
                    <div className="rounded-xl border border-rose-200 bg-rose-50 px-3 py-2 font-medium text-rose-900">
                      {channelInfo.node_lifecycle_state === "retiring" ||
                      channelInfo.node_lifecycle_state === "retired"
                        ? t("nodeRetiredNotice", { state: channelInfo.node_lifecycle_state })
                        : t("nodeNotActiveNotice", { state: channelInfo.node_lifecycle_state })}
                    </div>
                  )}
              </div>
            )}
          </Panel>
          <ChannelRuntimeBindingsPanel baseUrl={baseUrl} canManage={canManageRoles} />
        </div>
      )}
      {activeTab === "assets" && (
        <ChannelAssetsPanel
          baseUrl={baseUrl}
          workspaceId={activeWorkspace.workspace_id}
          channelProjects={channelProjects}
          canCreateWorkingCopy={can("project_source_read")}
          canManageContainers={
            (can("host_manage") || canManagePolicy || can("member_and_device_manage")) &&
            !licenseExpired
          }
          onWorkspaceChanged={onWorkspaceChanged}
        />
      )}
      {activeTab === "members" && (
        <div data-testid="channel-panel-members" className="space-y-4">
          <ChannelMembersPanel
            baseUrl={baseUrl}
            canManage={
              (canManageRoles || can("member_and_device_manage") || canManagePolicy) &&
              !licenseExpired
            }
            onChanged={onWorkspaceChanged}
          />
          <FadeOrgAdminView
            activeWorkspace={activeWorkspace}
            memberGrant={memberGrant}
            onWorkspaceChanged={onWorkspaceChanged}
          />
        </div>
      )}
      {activeTab === "join_requests" && (
        <ChannelJoinRequestsPanel
          baseUrl={baseUrl}
          canManage={can("member_and_device_manage")}
          isOwner={(memberGrant?.role_id ?? activeWorkspace.active_role_id ?? activeWorkspace.active_role) === "owner"}
          licenseExpired={licenseExpired}
          onChanged={onWorkspaceChanged}
        />
      )}
      {activeTab === "roles" && (
        <ChannelRolesPanel
          baseUrl={baseUrl}
          canManage={canManageRoles && !licenseExpired}
          disabledReason={
            licenseExpired ? t("fadeOrgActionLicenseExpired") : t("fadeOrgActionRequiresCap", { capability: "role_manage" })
          }
          onChanged={onWorkspaceChanged}
        />
      )}
      {activeTab === "review" && (
        <ChannelReviewPanel
          baseUrl={baseUrl}
          workspaceId={activeWorkspace.workspace_id}
          canApprove={canReviewPublications && !licenseExpired}
          canSubmit={canSubmitPublication}
          approveDisabledReason={
            licenseExpired ? t("fadeOrgActionLicenseExpired") : t("fadeOrgActionRequiresCap", { capability: "project_publish_approve" })
          }
          onChanged={onWorkspaceChanged}
        />
      )}
      {activeTab === "policy" && (
        <ChannelPolicyPanel
          baseUrl={baseUrl}
          canConfigure={canManagePolicy && !licenseExpired}
          canConfigureOwnerCap={
            canManagePolicy &&
            !licenseExpired &&
            Boolean(
              memberGrant?.role_id === "owner" ||
                activeWorkspace.active_role_id === "owner" ||
                memberGrant?.role === "owner" ||
                activeWorkspace.active_role === "owner"
            )
          }
          disabledReason={
            licenseExpired ? t("fadeOrgActionLicenseExpired") : t("fadeOrgActionRequiresCap", { capability: "policy_configure" })
          }
          onChanged={onWorkspaceChanged}
        />
      )}
      {activeTab === "audit" && (
        <ChannelAuditPanel baseUrl={baseUrl} canRead={canReadAudit} consoleUrl={consoleUrl} />
      )}
      {activeTab === "console" && (
        <div data-testid="channel-panel-console" className="space-y-4">
          <Panel>
            <PanelHeader
              title={t("channelTabConsole")}
              desc={t("channelConsolePanelDesc")}
            />
            <div className="space-y-2 px-4 py-4 text-xs">
              {consoleUrl ? (
                <a
                  href={consoleUrl}
                  target="_blank"
                  rel="noreferrer"
                  data-testid="channel-console-panel-link"
                  className="inline-flex items-center gap-1.5 rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 font-medium text-ink-800 hover:bg-ink-50"
                >
                  <ExternalLink className="h-3.5 w-3.5" />
                  <span>{consoleUrl}</span>
                </a>
              ) : (
                <div data-testid="channel-console-unavailable" className="text-ink-500">
                  {t("channelConsoleUnavailable")}
                </div>
              )}
            </div>
          </Panel>
        </div>
      )}
    </section>
  );
}

function ChannelAssetsPanel({
  baseUrl,
  workspaceId,
  channelProjects,
  canCreateWorkingCopy,
  canManageContainers = false,
  onWorkspaceChanged,
}: {
  baseUrl: string;
  workspaceId: string;
  channelProjects: readonly ChannelProjectBrowseDto[];
  canCreateWorkingCopy: boolean;
  canManageContainers?: boolean;
  onWorkspaceChanged: () => void;
}) {
  const { t } = useI18n();
  const [items, setItems] = useState<unknown[]>([]);
  const [channelContainers, setChannelContainers] = useState<ChannelContainerAssetDto[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [tick, setTick] = useState(0);
  const [busyAssetId, setBusyAssetId] = useState<string | null>(null);
  const [busyContainerId, setBusyContainerId] = useState<string | null>(null);
  const [actionNotice, setActionNotice] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const approvedById = new Map(channelProjects.map(project => [project.envelope.asset_id, project]));

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError(null);
    void Promise.all([
      fetchChannelAssets(baseUrl),
      fetchChannelContainers(baseUrl, workspaceId).catch(() => [] as ChannelContainerAssetDto[]),
    ])
      .then(([rows, containers]) => {
        if (!cancelled) {
          setItems(rows);
          setChannelContainers(containers);
        }
      })
      .catch((err) => {
        if (!cancelled) {
          setItems([]);
          setError(errorText(err));
        }
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [baseUrl, workspaceId, tick]);

  const toggleChannelContainer = async (
    ctr: ChannelContainerAssetDto,
    enabled: boolean,
    removeFromChannel = false
  ) => {
    if (busyContainerId) return;
    setBusyContainerId(ctr.container_id);
    setActionError(null);
    setActionNotice(null);
    try {
      await setChannelContainerStatus({
        baseUrl,
        workspaceId,
        containerId: ctr.container_id,
        enabled,
        removeFromChannel,
      });
      setActionNotice(t("containersChannelStatusUpdated"));
      onWorkspaceChanged();
      setTick((n) => n + 1);
    } catch (err) {
      setActionError(errorText(err));
    } finally {
      setBusyContainerId(null);
    }
  };

  const createWorkingCopy = async (assetId: string, displayName: string) => {
    if (busyAssetId) return;
    setBusyAssetId(assetId);
    setActionError(null);
    setActionNotice(null);
    try {
      const result = await createWorkingCopyWithChannel({
        channelWorkspaceId: workspaceId,
        projectId: assetId,
        displayName,
      });
      setActionNotice(
        `${t("channelAssetWorkingCopyCreated")} ${result.local_project_id}${
          result.revision != null ? ` (r${result.revision})` : ""
        }`
      );
      onWorkspaceChanged();
      setTick((n) => n + 1);
    } catch (err) {
      setActionError(errorText(err));
    } finally {
      setBusyAssetId(null);
    }
  };

  return (
    <Panel data-testid="channel-panel-assets">
      <PanelHeader
        title={t("channelAssetsTitle")}
        desc={t("channelAssetsDesc")}
        action={
          <Button size="sm" variant="secondary" onClick={() => setTick((n) => n + 1)}>
            <RefreshCw className="h-3.5 w-3.5" />
          </Button>
        }
      />
      <div className="space-y-2 px-4 py-4 text-xs">
        {actionError && (
          <div
            role="alert"
            data-testid="channel-assets-action-error"
            className="rounded-xl border border-rose-200 bg-rose-50 px-3 py-2 text-rose-900"
          >
            {actionError}
          </div>
        )}
        {actionNotice && (
          <div
            role="status"
            data-testid="channel-assets-action-notice"
            className="rounded-xl border border-emerald-200 bg-emerald-50 px-3 py-2 text-emerald-900"
          >
            {actionNotice}
          </div>
        )}
        {loading && <div className="text-ink-500">{t("channelLoading")}</div>}
        {error && (
          <div
            data-testid="channel-assets-error"
            className="rounded-xl border border-amber-200 bg-amber-50 px-3 py-2 text-amber-900"
          >
            {`${t("channelAssetsUnavailable")} (${error})`}
          </div>
        )}
        {!loading && !error && items.length === 0 && (
          <div data-testid="channel-assets-empty" className="text-ink-500">
            {t("channelAssetsEmpty")}
          </div>
        )}
        {items.map((raw, index) => {
          const item = (raw && typeof raw === "object" ? raw : {}) as Record<string, unknown>;
          const id = String(item.asset_id ?? item.id ?? item.project_id ?? index);
          const kind = String(item.asset_type ?? item.kind ?? item.type ?? "asset");
          const name = String(item.display_name ?? item.name ?? item.project_name ?? id);
          const owner = String(item.owner_id ?? item.owner_member_id ?? item.created_by ?? "-");
          const isProject = kind.toLowerCase() === "project" || kind.toLowerCase().endsWith("project");
          const approvedProject = isProject ? approvedById.get(id) : undefined;
          const remoteOnly = item.remote_only === true || approvedProject?.envelope.remote_only === true;
          return (
            <div
              key={`${kind}-${id}`}
              data-testid={`channel-asset-row-${id}`}
              className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-ink-200 bg-white px-3 py-2"
            >
              <div className="space-y-0.5">
                <div className="font-semibold text-ink-900">{name}</div>
                <div className="font-mono text-[11px] text-ink-500">{`${kind} · ${id} · owner=${owner}`}</div>
              </div>
              <div className="flex flex-wrap items-center gap-1.5">
                {remoteOnly && (
                  <Badge tone="warn">{t("projectRemoteOnlyBadge")}</Badge>
                )}
                {!remoteOnly && approvedProject && <ChannelProjectAvailability project={approvedProject} />}
                {item.export_allowed === true && (
                  <Badge tone="good">{t("channelAssetExportAllowed")}</Badge>
                )}
                {isProject && canCreateWorkingCopy && (
                  <Button
                    size="sm"
                    variant="secondary"
                    data-testid={`channel-asset-working-copy-${id}`}
                    disabled={remoteOnly || busyAssetId === id}
                    title={remoteOnly ? t("channelAssetWorkingCopyRemoteOnly") : undefined}
                    onClick={() => void createWorkingCopy(id, name)}
                  >
                    {busyAssetId === id
                      ? t("channelAssetCreatingWorkingCopy")
                      : t("channelAssetCreateWorkingCopy")}
                  </Button>
                )}
              </div>
            </div>
          );
        })}

        <div
          data-testid="channel-assets-containers-section"
          className="mt-4 space-y-2 border-t border-ink-100 pt-3"
        >
          <div>
            <div className="font-semibold text-ink-900">
              {t("channelContainersSectionTitle")}
            </div>
            <div className="text-[11px] text-ink-500">
              {t("channelContainersSectionDesc")}
            </div>
          </div>
          {channelContainers.length === 0 ? (
            <div data-testid="channel-containers-empty" className="text-ink-500">
              {t("channelContainersEmpty")}
            </div>
          ) : (
            channelContainers.map((ctr) => (
              <div
                key={ctr.container_id}
                data-testid={`channel-container-row-${ctr.container_id}`}
                className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-ink-200 bg-white px-3 py-2"
              >
                <div className="space-y-0.5">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="font-semibold text-ink-900">
                      {ctr.display_name || ctr.container_id}
                    </span>
                    <Badge tone={ctr.origin_kind === "joined_local" ? "good" : "accent"}>
                      {ctr.origin_kind === "joined_local"
                        ? t("channelContainerOriginJoined")
                        : t("channelContainerOriginManaged")}
                    </Badge>
                    <Badge tone={ctr.enabled ? "good" : "warn"}>
                      {ctr.enabled
                        ? t("channelContainerStatusEnabled")
                        : t("channelContainerStatusDisabled")}
                    </Badge>
                  </div>
                  <div className="font-mono text-[11px] text-ink-500">
                    {`${ctr.container_id} · host=${ctr.host_id} · ${t("channelContainerOwnerLabel")}=${ctr.owner_member_id}${
                      ctr.disabled_reason ? ` · reason=${ctr.disabled_reason}` : ""
                    }`}
                  </div>
                </div>
                {canManageContainers && (
                  <div className="flex flex-wrap items-center gap-1.5">
                    <Button
                      size="sm"
                      variant="secondary"
                      data-testid={`channel-container-toggle-${ctr.container_id}`}
                      disabled={busyContainerId === ctr.container_id}
                      onClick={() => void toggleChannelContainer(ctr, !ctr.enabled, false)}
                    >
                      <span>
                        {ctr.enabled
                          ? t("containersChannelDisableBtn")
                          : t("containersChannelEnableBtn")}
                      </span>
                    </Button>
                    <Button
                      size="sm"
                      variant="secondary"
                      data-testid={`channel-container-remove-${ctr.container_id}`}
                      disabled={busyContainerId === ctr.container_id}
                      onClick={() => void toggleChannelContainer(ctr, false, true)}
                    >
                      <span>{t("containersChannelRemoveBtn")}</span>
                    </Button>
                  </div>
                )}
              </div>
            ))
          )}
        </div>
      </div>
    </Panel>
  );
}

function ChannelRuntimeBindingsPanel({
  baseUrl,
  canManage,
}: {
  baseUrl: string;
  canManage: boolean;
}) {
  const { t } = useI18n();
  const [bindings, setBindings] = useState<LocalRuntimeBindingDto[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [tick, setTick] = useState(0);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError(null);
    void fetchRuntimeBindings(baseUrl)
      .then((report) => {
        if (!cancelled) setBindings(report.bindings ?? []);
      })
      .catch((err) => {
        if (!cancelled) setError(errorText(err));
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [baseUrl, tick]);

  const act = async (binding: LocalRuntimeBindingDto, kind: "release" | "revoke") => {
    if (!baseUrl) return;
    setBusyId(binding.binding_id);
    setError(null);
    try {
      if (kind === "release") {
        await releaseRuntimeBinding(baseUrl, binding.binding_id);
      } else {
        await revokeRuntimeBinding(baseUrl, binding.binding_id);
      }
      setTick((n) => n + 1);
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusyId(null);
    }
  };

  return (
    <Panel data-testid="channel-runtime-bindings-panel">
      <PanelHeader
        title={t("channelRuntimeBindingsTitle")}
        desc={t("channelRuntimeBindingsDesc")}
        action={
          <Button size="sm" variant="secondary" onClick={() => setTick((n) => n + 1)}>
            <RefreshCw className="h-3.5 w-3.5" />
          </Button>
        }
      />
      <div className="space-y-2 px-4 py-4 text-xs">
        {loading && <div className="text-ink-500">{t("channelLoading")}</div>}
        {error && (
          <div
            data-testid="channel-runtime-bindings-error"
            className="rounded-xl border border-amber-200 bg-amber-50 px-3 py-2 text-amber-900"
          >
            {`${t("channelRuntimeBindingsUnavailable")} (${error})`}
          </div>
        )}
        {!loading && !error && bindings.length === 0 && (
          <div data-testid="channel-runtime-bindings-empty" className="text-ink-500">
            {t("channelRuntimeBindingsEmpty")}
          </div>
        )}
        {bindings.map((binding) => (
          <div
            key={binding.binding_id}
            data-testid={`channel-runtime-binding-${binding.binding_id}`}
            className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-ink-200 bg-white px-3 py-2"
          >
            <div className="space-y-0.5">
              <div className="font-semibold text-ink-900">
                {binding.project_name || binding.project_id || binding.binding_id}
              </div>
              <div className="flex flex-wrap items-center gap-1.5 font-mono text-[11px] text-ink-500">
                <Badge tone={binding.status === "active" ? "good" : "warn"}>
                  {binding.status ?? "-"}
                </Badge>
                <span>{`rev=${binding.revision ?? "-"}`}</span>
                {binding.container_id && <span>{`container=${binding.container_id}`}</span>}
                {binding.device_id && <span>{`device=${binding.device_id}`}</span>}
                {binding.expires_at && (
                  <span>{`${t("containersRuntimeBindingExpires")}: ${binding.expires_at}`}</span>
                )}
                {binding.reason && <span>{`${t("containersRuntimeBindingReason")}: ${binding.reason}`}</span>}
              </div>
            </div>
            {canManage && (
              <div className="flex flex-wrap gap-1.5">
                <Button
                  size="sm"
                  variant="secondary"
                  disabled={busyId === binding.binding_id}
                  data-testid={`channel-runtime-binding-release-${binding.binding_id}`}
                  onClick={() => void act(binding, "release")}
                >
                  {t("channelRuntimeBindingRelease")}
                </Button>
                <Button
                  size="sm"
                  variant="secondary"
                  disabled={busyId === binding.binding_id}
                  data-testid={`channel-runtime-binding-revoke-${binding.binding_id}`}
                  onClick={() => void act(binding, "revoke")}
                >
                  {t("channelRuntimeBindingRevoke")}
                </Button>
              </div>
            )}
          </div>
        ))}
      </div>
    </Panel>
  );
}

function ChannelMembersPanel({
  baseUrl,
  canManage,
  onChanged,
}: {
  baseUrl: string;
  canManage: boolean;
  onChanged: () => void;
}) {
  const { t } = useI18n();
  const [members, setMembers] = useState<ChannelMemberAssignmentDto[]>([]);
  const [roles, setRoles] = useState<ChannelRoleDefinitionDto[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [drafts, setDrafts] = useState<Record<string, string>>({});
  const [containerDrafts, setContainerDrafts] = useState<Record<string, string>>({});
  const [containerDraftDirty, setContainerDraftDirty] = useState<Record<string, boolean>>({});
  const [savingId, setSavingId] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [tick, setTick] = useState(0);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError(null);
    void Promise.all([
      fetchChannelMembers(baseUrl),
      fetchChannelRoles(baseUrl).catch(() => [] as ChannelRoleDefinitionDto[]),
    ])
      .then(([memberRows, roleRows]) => {
        if (cancelled) return;
        setMembers(memberRows);
        setRoles(roleRows);
        setDrafts((prev) => {
          const next: Record<string, string> = {};
          for (const member of memberRows) {
            next[member.member_id] = prev[member.member_id] ?? memberRoleId(member);
          }
          return next;
        });
        setContainerDrafts((prev) => {
          const next: Record<string, string> = {};
          for (const member of memberRows) {
            next[member.member_id] =
              prev[member.member_id] ?? (member.granted_container_ids ?? []).join(", ");
          }
          return next;
        });
      })
      .catch((err) => {
        if (!cancelled) {
          setMembers([]);
          setError(errorText(err));
        }
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [baseUrl, tick]);

  const saveMember = async (member: ChannelMemberAssignmentDto) => {
    const roleId = drafts[member.member_id] ?? memberRoleId(member);
    if (!roleId) return;
    setSavingId(member.member_id);
    setError(null);
    setNotice(null);
    try {
      const parsedContainers = containerDraftDirty[member.member_id]
        ? (containerDrafts[member.member_id] ?? "")
            .split(",")
            .map((s) => s.trim())
            .filter(Boolean)
        : undefined;
      const updated = await updateChannelMemberRole(
        baseUrl,
        member.member_id,
        roleId,
        parsedContainers
      );
      setContainerDraftDirty((prev) => ({ ...prev, [member.member_id]: false }));
      setMembers((prev) =>
        prev.map((row) =>
          row.member_id === member.member_id
            ? {
                ...row,
                ...updated,
                role_id: updated?.role_id ?? roleId,
                granted_container_ids:
                  updated?.granted_container_ids ?? parsedContainers ?? row.granted_container_ids,
              }
            : row
        )
      );
      setNotice(t("channelMemberRoleSaved"));
      onChanged();
    } catch (err) {
      setError(errorText(err));
    } finally {
      setSavingId(null);
    }
  };

  return (
    <Panel data-testid="channel-members-panel">
      <PanelHeader
        title={t("channelMembersTitle")}
        desc={t("channelMembersDesc")}
        action={
          <Button size="sm" variant="secondary" onClick={() => setTick((n) => n + 1)}>
            <RefreshCw className="h-3.5 w-3.5" />
          </Button>
        }
      />
      <div className="space-y-2 px-4 py-4 text-xs">
        {!canManage && (
          <div className="rounded-xl border border-ink-200 bg-ink-50 px-3 py-2 text-ink-700">
            {t("fadeOrgActionRequiresCap", { capability: "member_and_device_manage" })}
          </div>
        )}
        {loading && <div className="text-ink-500">{t("channelLoading")}</div>}
        {error && (
          <div
            data-testid="channel-members-error"
            className="rounded-xl border border-amber-200 bg-amber-50 px-3 py-2 text-amber-900"
          >
            {`${t("channelMembersUnavailable")} (${error})`}
          </div>
        )}
        {notice && (
          <div
            data-testid="channel-members-notice"
            className="rounded-xl border border-emerald-200 bg-emerald-50 px-3 py-2 text-emerald-900"
          >
            {notice}
          </div>
        )}
        {!loading && !error && members.length === 0 && (
          <div data-testid="channel-members-empty" className="text-ink-500">
            {t("channelMembersEmpty")}
          </div>
        )}
        {members.map((member) => {
          const memberId = member.member_id;
          const selectedRole = drafts[memberId] ?? memberRoleId(member);
          const effective = memberEffectiveActions(member);
          const roleOptions = roles.map((r) => ({
            id: r.role_id,
            label: r.name || r.role_id,
          }));
          if (selectedRole && !roleOptions.some((r) => r.id === selectedRole)) {
            roleOptions.push({
              id: selectedRole,
              label: member.role_name ?? selectedRole,
            });
          }
          return (
            <div
              key={memberId}
              data-testid={`channel-member-row-${memberId}`}
              className="space-y-2 rounded-xl border border-ink-200 bg-white px-3 py-2.5"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <div className="font-semibold text-ink-900">
                    {member.display_name || member.login_handle || memberId}
                  </div>
                  <div className="font-mono text-[11px] text-ink-500">
                    {`member_id=${memberId}${member.login_handle ? ` · ${member.login_handle}` : ""}${
                      member.status ? ` · ${member.status}` : ""
                    }`}
                  </div>
                </div>
                <div className="flex flex-wrap items-center gap-1.5">
                  <Badge tone="neutral">{`role_id=${member.role_id ?? memberRoleId(member) ?? "-"}`}</Badge>
                  <Badge tone="accent">{member.role_name ?? member.role ?? "-"}</Badge>
                </div>
              </div>
              <div className="flex flex-wrap items-end gap-2">
                <label className="flex flex-col gap-1 text-[11px] text-ink-600">
                  <span>{t("channelMemberRoleLabel")}</span>
                  <select
                    data-testid={`channel-member-role-select-${memberId}`}
                    aria-label={t("channelMemberRoleLabel")}
                    disabled={!canManage || savingId === memberId}
                    value={selectedRole}
                    onChange={(e) =>
                      setDrafts((prev) => ({ ...prev, [memberId]: e.target.value }))
                    }
                    className="rounded-lg border border-ink-200 bg-white px-2 py-1.5 text-xs"
                  >
                    {roleOptions.map((opt) => (
                      <option key={opt.id} value={opt.id}>
                        {`${opt.label} (${opt.id})`}
                      </option>
                    ))}
                  </select>
                </label>
                <label className="flex flex-col gap-1 text-[11px] text-ink-600">
                  <span>{t("channelMemberGrantedContainersLabel")}</span>
                  <input
                    type="text"
                    data-testid={`channel-member-containers-input-${memberId}`}
                    aria-label={t("channelMemberGrantedContainersLabel")}
                    disabled={!canManage || savingId === memberId}
                    value={containerDrafts[memberId] ?? (member.granted_container_ids ?? []).join(", ")}
                    placeholder={t("channelMemberGrantedContainersPlaceholder")}
                    onChange={(e) => {
                      setContainerDrafts((prev) => ({ ...prev, [memberId]: e.target.value }));
                      setContainerDraftDirty((prev) => ({ ...prev, [memberId]: true }));
                    }}
                    className="w-64 rounded-lg border border-ink-200 bg-white px-2 py-1.5 font-mono text-xs"
                  />
                </label>
                <Button
                  size="sm"
                  data-testid={`channel-member-save-${memberId}`}
                  disabled={!canManage || savingId === memberId || !selectedRole}
                  onClick={() => void saveMember(member)}
                >
                  {savingId === memberId ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <CheckCircle2 className="h-3.5 w-3.5" />
                  )}
                  <span>{t("channelMemberRoleSaveBtn")}</span>
                </Button>
              </div>
              <div
                data-testid={`channel-member-effective-actions-${memberId}`}
                className="rounded-lg border border-ink-200 bg-ink-50/60 px-2.5 py-1.5 font-mono text-[11px] text-ink-600 break-words"
              >
                {`${t("fadeOrgEffectiveCapsLabel")}=[${effective.join(", ")}]`}
              </div>
            </div>
          );
        })}
      </div>
    </Panel>
  );
}

function ChannelRolesPanel({
  baseUrl,
  canManage,
  disabledReason,
  onChanged,
}: {
  baseUrl: string;
  canManage: boolean;
  disabledReason: string;
  onChanged: () => void;
}) {
  const { t } = useI18n();
  const [roles, setRoles] = useState<ChannelRoleDefinitionDto[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [tick, setTick] = useState(0);
  const [newName, setNewName] = useState("");
  const [newDesc, setNewDesc] = useState("");
  const [newActions, setNewActions] = useState<string[]>([]);
  const [saving, setSaving] = useState(false);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [editName, setEditName] = useState("");
  const [editDesc, setEditDesc] = useState("");
  const [editActions, setEditActions] = useState<string[]>([]);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError(null);
    void fetchChannelRoles(baseUrl)
      .then((rows) => {
        if (!cancelled) setRoles(rows);
      })
      .catch((err) => {
        if (!cancelled) {
          setRoles([]);
          setError(errorText(err));
        }
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [baseUrl, tick]);

  const toggleAction = (list: string[], id: string, setter: (next: string[]) => void) => {
    setter(list.includes(id) ? list.filter((a) => a !== id) : [...list, id]);
  };

  const handleCreate = async () => {
    if (!newName.trim()) return;
    setSaving(true);
    setError(null);
    setNotice(null);
    try {
      await createChannelRole(baseUrl, {
        name: newName.trim(),
        description: newDesc.trim() || undefined,
        actions: newActions,
      });
      setNewName("");
      setNewDesc("");
      setNewActions([]);
      setNotice(t("channelRoleCreated"));
      setTick((n) => n + 1);
      onChanged();
    } catch (err) {
      setError(errorText(err));
    } finally {
      setSaving(false);
    }
  };

  const startEdit = (role: ChannelRoleDefinitionDto) => {
    setEditingId(role.role_id);
    setEditName(role.name ?? "");
    setEditDesc(role.description ?? "");
    setEditActions(role.actions ?? []);
  };

  const copyRole = (role: ChannelRoleDefinitionDto) => {
    setEditingId(null);
    setNewName(`${role.name || role.role_id} - ${t("channelRoleCopySuffix")}`);
    setNewDesc(role.description ?? "");
    setNewActions([...(role.actions ?? [])]);
  };

  const handleUpdate = async (roleId: string) => {
    setSaving(true);
    setError(null);
    setNotice(null);
    try {
      await updateChannelRole(baseUrl, roleId, {
        name: editName.trim() || undefined,
        description: editDesc.trim(),
        actions: editActions,
      });
      setEditingId(null);
      setNotice(t("channelRoleUpdated"));
      setTick((n) => n + 1);
      onChanged();
    } catch (err) {
      setError(errorText(err));
    } finally {
      setSaving(false);
    }
  };

  const handleDelete = async (role: ChannelRoleDefinitionDto) => {
    setSaving(true);
    setError(null);
    setNotice(null);
    try {
      await deleteChannelRole(baseUrl, role.role_id);
      setNotice(t("channelRoleDeleted"));
      setTick((n) => n + 1);
      onChanged();
    } catch (err) {
      const code = errorCode(err);
      if (code === "ROLE_IN_USE") {
        setError(t("channelRoleInUse"));
      } else {
        setError(errorText(err));
      }
    } finally {
      setSaving(false);
    }
  };

  const renderActionPicker = (
    selected: string[],
    setter: (next: string[]) => void,
    prefix: string,
    disabled: boolean
  ) => (
    <div className="grid gap-1.5 sm:grid-cols-2 lg:grid-cols-3">
      {CHANNEL_ROLE_ACTIONS.map((action) => {
        const checked = selected.includes(action.id);
        return (
          <label
            key={action.id}
            className="flex items-center gap-1.5 rounded-lg border border-ink-200 bg-white px-2 py-1 text-[11px] text-ink-700"
          >
            <input
              type="checkbox"
              data-testid={`${prefix}-${action.id}`}
              checked={checked}
              disabled={disabled}
              onChange={() => toggleAction(selected, action.id, setter)}
            />
            <span>{t(action.labelKey as Parameters<typeof t>[0])}</span>
            <span className="font-mono text-[10px] text-ink-400">{action.id}</span>
          </label>
        );
      })}
    </div>
  );

  return (
    <div data-testid="channel-roles-panel" className="space-y-4">
      {!canManage && (
        <div
          data-testid="channel-roles-disabled-hint"
          className="rounded-xl border border-amber-200 bg-amber-50 px-3.5 py-2.5 text-xs text-amber-900"
        >
          {disabledReason}
        </div>
      )}
      <Panel>
        <PanelHeader
          title={t("channelRolesTitle")}
          desc={t("channelRolesDesc")}
          action={
            <Button size="sm" variant="secondary" onClick={() => setTick((n) => n + 1)}>
              <RefreshCw className="h-3.5 w-3.5" />
            </Button>
          }
        />
        <div className="space-y-2 px-4 py-4 text-xs">
          {loading && <div className="text-ink-500">{t("channelLoading")}</div>}
          {error && (
            <div
              role="alert"
              data-testid="channel-roles-error"
              className="rounded-xl border border-rose-200 bg-rose-50 px-3 py-2 text-rose-900"
            >
              {error}
            </div>
          )}
          {notice && (
            <div
              role="status"
              data-testid="channel-roles-notice"
              className="rounded-xl border border-emerald-200 bg-emerald-50 px-3 py-2 text-emerald-900"
            >
              {notice}
            </div>
          )}
          {!loading && !error && roles.length === 0 && (
            <div data-testid="channel-roles-empty" className="text-ink-500">
              {t("channelRolesEmpty")}
            </div>
          )}
          {roles.map((role) => {
            const editing = editingId === role.role_id;
            const isBuiltIn = Boolean(role.built_in);
            return (
              <div
                key={role.role_id}
                data-testid={`channel-role-row-${role.role_id}`}
                className="space-y-2 rounded-xl border border-ink-200 bg-white px-3 py-2.5"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="space-y-0.5">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="font-semibold text-ink-900">
                        {role.name || role.role_id}
                      </span>
                      <Badge tone={isBuiltIn ? "neutral" : "accent"}>
                        {isBuiltIn ? t("channelRoleBuiltInBadge") : t("channelRoleCustomBadge")}
                      </Badge>
                      <span className="font-mono text-[11px] text-ink-500">
                        {role.role_id}
                      </span>
                      {typeof role.member_count === "number" && (
                        <Badge>{t("channelRoleMemberCount", { count: role.member_count })}</Badge>
                      )}
                    </div>
                    {role.description && (
                      <div className="text-ink-600">{role.description}</div>
                    )}
                  </div>
                  {canManage && !editing && (
                    <div className="flex flex-wrap gap-1.5">
                      <Button
                        size="sm"
                        variant="secondary"
                        disabled={saving}
                        data-testid={`channel-role-copy-${role.role_id}`}
                        onClick={() => copyRole(role)}
                      >
                        {t("channelRoleCopyBtn")}
                      </Button>
                      {!isBuiltIn && (
                        <Button
                          size="sm"
                          variant="secondary"
                          data-testid={`channel-role-edit-${role.role_id}`}
                          onClick={() => startEdit(role)}
                        >
                          {t("channelRoleEditBtn")}
                        </Button>
                      )}
                      {!isBuiltIn && (
                        <Button
                          size="sm"
                          variant="secondary"
                          disabled={saving}
                          data-testid={`channel-role-delete-${role.role_id}`}
                          onClick={() => void handleDelete(role)}
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                          <span>{t("channelRoleDeleteBtn")}</span>
                        </Button>
                      )}
                    </div>
                  )}
                </div>
                {editing ? (
                  <div className="space-y-2">
                    <Field label={t("channelRoleNameLabel")}>
                      <input
                        type="text"
                        data-testid={`channel-role-edit-name-${role.role_id}`}
                        value={editName}
                        onChange={(e) => setEditName(e.target.value)}
                        className="w-full rounded-lg border border-ink-200 px-2.5 py-1.5 text-xs"
                      />
                    </Field>
                    <Field label={t("channelRoleDescLabel")}>
                      <input
                        type="text"
                        data-testid={`channel-role-edit-desc-${role.role_id}`}
                        value={editDesc}
                        onChange={(e) => setEditDesc(e.target.value)}
                        className="w-full rounded-lg border border-ink-200 px-2.5 py-1.5 text-xs"
                      />
                    </Field>
                    {renderActionPicker(editActions, setEditActions, `channel-role-edit-action-${role.role_id}`, saving)}
                    <div className="flex gap-1.5">
                      <Button
                        size="sm"
                        disabled={saving}
                        data-testid={`channel-role-save-${role.role_id}`}
                        onClick={() => void handleUpdate(role.role_id)}
                      >
                        {t("channelRoleSaveBtn")}
                      </Button>
                      <Button
                        size="sm"
                        variant="secondary"
                        onClick={() => setEditingId(null)}
                      >
                        {t("cancelBtn")}
                      </Button>
                    </div>
                  </div>
                ) : (
                  <div
                    data-testid={`channel-role-actions-${role.role_id}`}
                    className="flex flex-wrap gap-1"
                  >
                    {(role.actions ?? []).map((action) => (
                      <span
                        key={action}
                        className="rounded bg-ink-50 px-1.5 py-0.5 font-mono text-[10px] text-ink-600"
                      >
                        {action}
                      </span>
                    ))}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </Panel>

      <Panel data-testid="channel-role-create-panel">
        <PanelHeader title={t("channelRoleCreateTitle")} desc={t("channelRoleCreateDesc")} />
        <div className="space-y-3 px-4 py-4 text-xs">
          <Field label={t("channelRoleNameLabel")}>
            <input
              type="text"
              data-testid="channel-role-name-input"
              value={newName}
              disabled={!canManage || saving}
              onChange={(e) => setNewName(e.target.value)}
              placeholder={t("channelRoleNamePlaceholder")}
              className="w-full rounded-lg border border-ink-200 px-2.5 py-1.5 text-xs"
            />
          </Field>
          <Field label={t("channelRoleDescLabel")}>
            <input
              type="text"
              data-testid="channel-role-desc-input"
              value={newDesc}
              disabled={!canManage || saving}
              onChange={(e) => setNewDesc(e.target.value)}
              className="w-full rounded-lg border border-ink-200 px-2.5 py-1.5 text-xs"
            />
          </Field>
          {renderActionPicker(newActions, setNewActions, "channel-role-action", !canManage || saving)}
          <div className="flex justify-end">
            <Button
              size="sm"
              data-testid="channel-role-create-btn"
              disabled={!canManage || saving || !newName.trim()}
              onClick={() => void handleCreate()}
            >
              {saving ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <ShieldCheck className="h-3.5 w-3.5" />}
              <span>{t("channelRoleCreateBtn")}</span>
            </Button>
          </div>
        </div>
      </Panel>
    </div>
  );
}

function ChannelReviewPanel({
  baseUrl,
  workspaceId,
  canApprove,
  canSubmit,
  approveDisabledReason,
  onChanged,
}: {
  baseUrl: string;
  workspaceId?: string;
  canApprove: boolean;
  canSubmit: boolean;
  approveDisabledReason: string;
  onChanged: () => void;
}) {
  const { t } = useI18n();
  const [publications, setPublications] = useState<ChannelProjectPublicationDto[]>([]);
  const [statusFilter, setStatusFilter] = useState<string>("all");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [tick, setTick] = useState(0);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [notes, setNotes] = useState<Record<string, string>>({});
  const [remoteOnlyById, setRemoteOnlyById] = useState<Record<string, boolean>>({});
  const [exportAllowedById, setExportAllowedById] = useState<Record<string, boolean>>({});
  const [revisionsByProject, setRevisionsByProject] = useState<
    Record<string, ChannelProjectRevisionDto[]>
  >({});
  const [revisionOpenId, setRevisionOpenId] = useState<string | null>(null);
  const [rollbackNotes, setRollbackNotes] = useState<Record<string, string>>({});

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError(null);
    void fetchChannelPublications(
      baseUrl,
      {
        status: statusFilter === "all" ? undefined : statusFilter,
      },
      workspaceId
    )
      .then((rows) => {
        if (!cancelled) setPublications(rows);
      })
      .catch((err) => {
        if (!cancelled) {
          setPublications([]);
          setError(errorText(err));
        }
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [baseUrl, workspaceId, statusFilter, tick]);

  const review = async (
    pub: ChannelProjectPublicationDto,
    decision: "approve" | "reject"
  ) => {
    setBusyId(pub.publication_id);
    setError(null);
    setNotice(null);
    try {
      await reviewChannelPublication(
        baseUrl,
        pub.publication_id,
        decision,
        notes[pub.publication_id] ?? "",
        {
          remote_only: remoteOnlyById[pub.publication_id] ?? pub.remote_only ?? false,
          export_allowed: exportAllowedById[pub.publication_id] ?? pub.export_allowed ?? false,
        },
        workspaceId
      );
      setNotice(decision === "approve" ? t("channelReviewApproved") : t("channelReviewRejected"));
      setTick((n) => n + 1);
      onChanged();
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusyId(null);
    }
  };

  const withdraw = async (pub: ChannelProjectPublicationDto) => {
    setBusyId(pub.publication_id);
    setError(null);
    setNotice(null);
    try {
      await withdrawChannelPublication(baseUrl, pub.publication_id, undefined, workspaceId);
      setNotice(t("channelReviewWithdrawn"));
      setTick((n) => n + 1);
      onChanged();
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusyId(null);
    }
  };

  const loadRevisions = async (pub: ChannelProjectPublicationDto) => {
    const projectId = pub.channel_project_id ?? pub.project_id ?? pub.source_project_id;
    if (!projectId) return;
    if (revisionOpenId === pub.publication_id) {
      setRevisionOpenId(null);
      return;
    }
    setRevisionOpenId(pub.publication_id);
    setError(null);
    try {
      const rows = await fetchChannelProjectRevisions(baseUrl, projectId, workspaceId);
      setRevisionsByProject((prev) => ({ ...prev, [projectId]: rows }));
    } catch (err) {
      setError(errorText(err));
    }
  };

  const rollback = async (projectId: string, revision: number) => {
    setBusyId(`rollback-${projectId}-${revision}`);
    setError(null);
    setNotice(null);
    try {
      await rollbackChannelProjectRevision(
        baseUrl,
        projectId,
        revision,
        rollbackNotes[projectId] ?? "",
        workspaceId
      );
      setNotice(t("channelRevisionRolledBack"));
      const rows = await fetchChannelProjectRevisions(baseUrl, projectId, workspaceId);
      setRevisionsByProject((prev) => ({ ...prev, [projectId]: rows }));
      onChanged();
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusyId(null);
    }
  };

  const statusBadgeTone = (status: string) => {
    if (status === "approved") return "good" as const;
    if (status === "pending") return "warn" as const;
    if (status === "rejected" || status === "withdrawn") return "danger" as const;
    return "neutral" as const;
  };

  return (
    <div data-testid="channel-review-panel" className="space-y-4">
      {!canApprove && (
        <div
          data-testid="channel-review-disabled-hint"
          className="rounded-xl border border-amber-200 bg-amber-50 px-3.5 py-2.5 text-xs text-amber-900"
        >
          {approveDisabledReason}
        </div>
      )}
      <Panel>
        <PanelHeader
          title={t("channelReviewTitle")}
          desc={t("channelReviewDesc")}
          action={
            <Button size="sm" variant="secondary" onClick={() => setTick((n) => n + 1)}>
              <RefreshCw className="h-3.5 w-3.5" />
            </Button>
          }
        />
        <div className="space-y-2 px-4 py-4 text-xs">
          <div className="flex flex-wrap gap-1.5" data-testid="channel-review-status-filters">
            {(["all", "pending", "approved", "rejected", "withdrawn"] as const).map((status) => (
              <Button
                key={status}
                size="sm"
                variant={statusFilter === status ? "primary" : "secondary"}
                data-testid={`channel-review-filter-${status}`}
                onClick={() => setStatusFilter(status)}
              >
                {t(
                  status === "all"
                    ? "projectStatusFilterAll"
                    : status === "pending"
                      ? "channelPublicationStatusPending"
                      : status === "approved"
                        ? "channelPublicationStatusApproved"
                        : status === "rejected"
                          ? "channelPublicationStatusRejected"
                          : "channelPublicationStatusWithdrawn"
                )}
              </Button>
            ))}
          </div>
          {loading && <div className="text-ink-500">{t("channelLoading")}</div>}
          {error && (
            <div
              role="alert"
              data-testid="channel-review-error"
              className="rounded-xl border border-rose-200 bg-rose-50 px-3 py-2 text-rose-900"
            >
              {error}
            </div>
          )}
          {notice && (
            <div
              role="status"
              data-testid="channel-review-notice"
              className="rounded-xl border border-emerald-200 bg-emerald-50 px-3 py-2 text-emerald-900"
            >
              {notice}
            </div>
          )}
          {!loading && !error && publications.length === 0 && (
            <div data-testid="channel-review-empty" className="text-ink-500">
              {t("channelReviewEmpty")}
            </div>
          )}
          {publications.map((pub) => {
            const status = String(pub.status ?? "pending");
            const projectId = pub.channel_project_id ?? pub.project_id ?? pub.source_project_id ?? "";
            const isBusy = busyId === pub.publication_id;
            const isPending = status === "pending";
            const reviewable = isPending && canApprove;
            const noteValue = notes[pub.publication_id] ?? "";
            const remoteOnly =
              remoteOnlyById[pub.publication_id] ?? Boolean(pub.remote_only);
            const exportAllowed =
              exportAllowedById[pub.publication_id] ?? Boolean(pub.export_allowed);
            const revisions = projectId ? revisionsByProject[projectId] : undefined;
            const manifestView = buildSnapshotManifestViewFromPublication(pub);
            return (
              <div
                key={pub.publication_id}
                data-testid={`channel-publication-row-${pub.publication_id}`}
                className="space-y-2 rounded-xl border border-ink-200 bg-white px-3 py-2.5"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="space-y-0.5">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="font-semibold text-ink-900">
                        {pub.project_name ?? pub.name ?? pub.project_id ?? pub.publication_id}
                      </span>
                      <Badge tone={statusBadgeTone(status)}>{status}</Badge>
                      {pub.source_kind && <Badge tone="neutral">{pub.source_kind}</Badge>}
                      {typeof pub.base_revision === "number" && (
                        <Badge tone="neutral">
                          {`${t("publicationBaseRevision")}: ${pub.base_revision}`}
                        </Badge>
                      )}
                    </div>
                    <div className="font-mono text-[11px] text-ink-500">
                      {`${pub.publication_id}${
                        pub.author_name || pub.submitted_by
                          ? ` · ${pub.author_name ?? pub.submitted_by}`
                          : ""
                      }${projectId ? ` · project=${projectId}` : ""}`}
                    </div>
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5">
                    {projectId && (
                      <Button
                        size="sm"
                        variant="secondary"
                        data-testid={`channel-pub-revisions-${pub.publication_id}`}
                        onClick={() => void loadRevisions(pub)}
                      >
                        <History className="h-3.5 w-3.5" />
                        <span>{t("channelRevisionsBtn")}</span>
                      </Button>
                    )}
                    {isPending && (
                      <Button
                        size="sm"
                        variant="secondary"
                        disabled={!canSubmit || isBusy}
                        data-testid={`channel-pub-withdraw-${pub.publication_id}`}
                        onClick={() => void withdraw(pub)}
                      >
                        {t("channelReviewWithdrawBtn")}
                      </Button>
                    )}
                  </div>
                </div>
                {pub.summary && <div className="text-ink-700">{pub.summary}</div>}
                {pub.submission_note && (
                  <div data-testid={`channel-pub-submission-note-${pub.publication_id}`} className="rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-[11px] text-ink-700">
                    {`${t("channelSubmissionNoteLabel")}: ${pub.submission_note}`}
                  </div>
                )}
                {pub.review_note && (
                  <div
                    data-testid={`channel-pub-review-note-display-${pub.publication_id}`}
                    className="rounded-lg border border-ink-200 bg-ink-50/60 px-2.5 py-1.5 text-[11px] text-ink-700"
                  >
                    {`${t("channelReviewNoteLabel")}: ${pub.review_note}`}
                  </div>
                )}
                {(manifestView.files.length > 0 ||
                  manifestView.excluded.length > 0 ||
                  manifestView.archiveSha256 ||
                  manifestView.verifiedByServer ||
                  manifestView.diff) && (
                  <div data-testid={`channel-pub-manifest-${pub.publication_id}`}>
                    <SnapshotManifestSummary
                      view={manifestView}
                      testIdPrefix={`channel-pub-snapshot-${pub.publication_id}`}
                    />
                  </div>
                )}
                {isPending && (
                  <div className="space-y-2 rounded-lg border border-ink-200 bg-ink-50/40 px-2.5 py-2">
                    <Field label={t("channelReviewNoteLabel")}>
                      <input
                        type="text"
                        data-testid={`channel-pub-review-note-${pub.publication_id}`}
                        value={noteValue}
                        disabled={!canApprove || isBusy}
                        onChange={(e) =>
                          setNotes((prev) => ({
                            ...prev,
                            [pub.publication_id]: e.target.value,
                          }))
                        }
                        className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs"
                      />
                    </Field>
                    <div className="flex flex-wrap items-center gap-3 text-[11px] text-ink-700">
                      <label className="flex items-center gap-1.5">
                        <input
                          type="checkbox"
                          data-testid={`channel-pub-remote-only-${pub.publication_id}`}
                          disabled={!canApprove || isBusy}
                          checked={remoteOnly}
                          onChange={(e) =>
                            setRemoteOnlyById((prev) => ({
                              ...prev,
                              [pub.publication_id]: e.target.checked,
                            }))
                          }
                        />
                        <span>{t("channelReviewRemoteOnly")}</span>
                      </label>
                      <label className="flex items-center gap-1.5">
                        <input
                          type="checkbox"
                          data-testid={`channel-pub-export-allowed-${pub.publication_id}`}
                          disabled={!canApprove || isBusy}
                          checked={exportAllowed}
                          onChange={(e) =>
                            setExportAllowedById((prev) => ({
                              ...prev,
                              [pub.publication_id]: e.target.checked,
                            }))
                          }
                        />
                        <span>{t("channelReviewExportAllowed")}</span>
                      </label>
                    </div>
                    <div className="flex flex-wrap gap-1.5">
                      <Button
                        size="sm"
                        disabled={!reviewable || isBusy}
                        data-testid={`channel-pub-approve-${pub.publication_id}`}
                        onClick={() => void review(pub, "approve")}
                      >
                        <CheckCircle2 className="h-3.5 w-3.5" />
                        <span>{t("channelReviewApproveBtn")}</span>
                      </Button>
                      <Button
                        size="sm"
                        variant="secondary"
                        disabled={!reviewable || isBusy}
                        data-testid={`channel-pub-reject-${pub.publication_id}`}
                        onClick={() => void review(pub, "reject")}
                      >
                        <XCircle className="h-3.5 w-3.5" />
                        <span>{t("channelReviewRejectBtn")}</span>
                      </Button>
                    </div>
                  </div>
                )}
                {revisionOpenId === pub.publication_id && projectId && (
                  <div
                    data-testid={`channel-pub-revisions-list-${pub.publication_id}`}
                    className="space-y-1.5 rounded-lg border border-ink-200 bg-ink-50/40 px-2.5 py-2"
                  >
                    <div className="font-semibold text-ink-800">
                      {t("channelRevisionsTitle")}
                    </div>
                    <div
                      data-testid={`channel-rollback-runtime-note-${projectId}`}
                      className="rounded-md border border-amber-200/80 bg-amber-50/70 px-2 py-1 text-[11px] text-amber-900"
                    >
                      {t("channelRollbackNoAutoAppRollbackNote")}
                    </div>
                    {!revisions || revisions.length === 0 ? (
                      <div className="text-ink-500">{t("channelRevisionsEmpty")}</div>
                    ) : (
                      <>
                        <input
                          type="text"
                          data-testid={`channel-rev-rollback-note-${projectId}`}
                          value={rollbackNotes[projectId] ?? ""}
                          onChange={(e) =>
                            setRollbackNotes((prev) => ({
                              ...prev,
                              [projectId]: e.target.value,
                            }))
                          }
                          placeholder={t("channelRollbackNotePlaceholder")}
                          className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs"
                        />
                        {[...revisions]
                          .sort((a, b) => b.revision - a.revision)
                          .map((rev) => (
                            <div
                              key={rev.revision}
                              data-testid={`channel-rev-row-${projectId}-${rev.revision}`}
                              className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-ink-200 bg-white px-2.5 py-1.5"
                            >
                              <div className="space-y-0.5">
                                <div className="font-mono text-[11px] text-ink-800">
                                  {`rev=${rev.revision}${
                                    rev.restored_from_revision
                                      ? ` · ${t("channelRevisionRestoredFrom")} ${rev.restored_from_revision}`
                                      : ""
                                  }${rev.sha256 ? ` · sha256=${rev.sha256.slice(0, 12)}` : ""}`}
                                </div>
                                {rev.rollback_note && (
                                  <div data-testid={`channel-rev-rollback-note-${projectId}-${rev.revision}`} className="text-[11px] text-ink-700">
                                    {`${t("channelRollbackNoteLabel")}: ${rev.rollback_note}`}
                                  </div>
                                )}
                                <div className="text-[11px] text-ink-500">
                                  {[rev.note, rev.approved_by, rev.created_at]
                                    .filter(Boolean)
                                    .join(" · ") || "-"}
                                </div>
                              </div>
                              <Button
                                size="sm"
                                variant="secondary"
                                disabled={!canApprove || busyId === `rollback-${projectId}-${rev.revision}`}
                                data-testid={`channel-rev-rollback-${projectId}-${rev.revision}`}
                                onClick={() => void rollback(projectId, rev.revision)}
                              >
                                <span>{t("channelRevisionRollbackBtn")}</span>
                              </Button>
                            </div>
                          ))}
                      </>
                    )}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </Panel>
    </div>
  );
}

function ChannelPolicyPanel({
  baseUrl,
  canConfigure,
  canConfigureOwnerCap,
  disabledReason,
  onChanged,
}: {
  baseUrl: string;
  canConfigure: boolean;
  canConfigureOwnerCap: boolean;
  disabledReason: string;
  onChanged: () => void;
}) {
  const { t } = useI18n();
  const [policy, setPolicy] = useState<ChannelPolicyDto | null>(null);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [requiresReview, setRequiresReview] = useState(true);
  const [offlineLeaseAllowed, setOfflineLeaseAllowed] = useState(false);
  const [offlineLeaseMaxHours, setOfflineLeaseMaxHours] = useState("24");
  const [memberBackupEnabled, setMemberBackupEnabled] = useState(false);
  const [memberSoftLimit, setMemberSoftLimit] = useState("");
  const [initialSoftLimit, setInitialSoftLimit] = useState("");
  const [tick, setTick] = useState(0);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError(null);
    void fetchChannelPolicy(baseUrl)
      .then((loaded) => {
        if (cancelled) return;
        setPolicy(loaded);
        setRequiresReview(loaded.project_create_requires_review ?? true);
        setOfflineLeaseAllowed(Boolean(loaded.offline_lease_allowed));
        setOfflineLeaseMaxHours(String(loaded.offline_lease_max_hours ?? 24));
        setMemberBackupEnabled(Boolean(loaded.member_backup_enabled));
        const initialCap =
          loaded.member_soft_limit != null ? String(loaded.member_soft_limit) : "";
        setMemberSoftLimit(initialCap);
        setInitialSoftLimit(initialCap);
      })
      .catch((err) => {
        if (!cancelled) {
          setPolicy(null);
          setError(errorText(err));
        }
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [baseUrl, tick]);

  const save = async () => {
    setSaving(true);
    setError(null);
    setNotice(null);
    try {
      const parsedHours = Number.parseInt(offlineLeaseMaxHours, 10);
      const ttlHours = Number.isFinite(parsedHours) && parsedHours >= 0 ? parsedHours : 24;
      const softCapDirty = canConfigureOwnerCap && memberSoftLimit !== initialSoftLimit;
      const updated = await saveChannelPolicy(baseUrl, {
        project_create_requires_review: requiresReview,
        offline_lease_allowed: offlineLeaseAllowed,
        offline_lease_max_hours: ttlHours,
        member_backup_enabled: memberBackupEnabled,
        ...(softCapDirty
          ? {
              member_soft_limit:
                memberSoftLimit.trim() === "" ? null : Number(memberSoftLimit) || null,
            }
          : {}),
      });
      if (softCapDirty) setInitialSoftLimit(memberSoftLimit);
      setPolicy((prev) => ({ ...(prev ?? { project_create_requires_review: requiresReview }), ...updated }));
      setNotice(t("channelPolicySaved"));
      setTick((n) => n + 1);
      onChanged();
    } catch (err) {
      setError(errorText(err));
    } finally {
      setSaving(false);
    }
  };

  const disabled = !canConfigure || saving;

  return (
    <div data-testid="channel-policy-panel" className="space-y-4">
      {!canConfigure && (
        <div
          data-testid="channel-policy-disabled-hint"
          className="rounded-xl border border-amber-200 bg-amber-50 px-3.5 py-2.5 text-xs text-amber-900"
        >
          {disabledReason}
        </div>
      )}
      <Panel>
        <PanelHeader
          title={t("channelPolicyTitle")}
          desc={t("channelPolicyDesc")}
          action={
            <div className="flex items-center gap-1.5">
              {policy?.policy_version != null && (
                <Badge>{`v${policy.policy_version}`}</Badge>
              )}
              <Button size="sm" variant="secondary" onClick={() => setTick((n) => n + 1)}>
                <RefreshCw className="h-3.5 w-3.5" />
              </Button>
            </div>
          }
        />
        <div className="space-y-3 px-4 py-4 text-xs">
          {loading && <div className="text-ink-500">{t("channelLoading")}</div>}
          {error && (
            <div
              role="alert"
              data-testid="channel-policy-error"
              className="rounded-xl border border-rose-200 bg-rose-50 px-3 py-2 text-rose-900"
            >
              {error}
            </div>
          )}
          {notice && (
            <div
              role="status"
              data-testid="channel-policy-notice"
              className="rounded-xl border border-emerald-200 bg-emerald-50 px-3 py-2 text-emerald-900"
            >
              {notice}
            </div>
          )}
          <label className="flex items-start gap-2 rounded-xl border border-ink-200 bg-ink-50/50 px-3 py-2.5">
            <input
              type="checkbox"
              data-testid="channel-policy-project-create-review-toggle"
              checked={requiresReview}
              disabled={disabled}
              onChange={(e) => setRequiresReview(e.target.checked)}
            />
            <span className="space-y-1">
              <span className="block font-semibold text-ink-900">
                {t("channelPolicyRequiresReviewLabel")}
              </span>
              <span className="block text-[11px] text-ink-600">
                {t("channelPolicyRequiresReviewDesc")}
              </span>
            </span>
          </label>
          <label className="flex items-start gap-2 rounded-xl border border-ink-200 bg-ink-50/50 px-3 py-2.5">
            <input
              type="checkbox"
              data-testid="channel-policy-offline-lease-toggle"
              checked={offlineLeaseAllowed}
              disabled={disabled}
              onChange={(e) => setOfflineLeaseAllowed(e.target.checked)}
            />
            <span className="space-y-1">
              <span className="block font-semibold text-ink-900">
                {t("channelPolicyOfflineLeaseLabel")}
              </span>
              <span className="block text-[11px] text-ink-600">
                {t("channelPolicyOfflineLeaseDesc")}
              </span>
            </span>
          </label>
          <Field label={t("channelPolicyOfflineLeaseHoursLabel")}>
            <input
              type="number"
              min={0}
              data-testid="channel-policy-offline-lease-hours"
              value={offlineLeaseMaxHours}
              disabled={disabled || !offlineLeaseAllowed}
              onChange={(e) => setOfflineLeaseMaxHours(e.target.value)}
              className="w-40 rounded-lg border border-ink-200 px-2.5 py-1.5 text-xs"
            />
          </Field>
          <label className="flex items-start gap-2 rounded-xl border border-ink-200 bg-ink-50/50 px-3 py-2.5">
            <input
              type="checkbox"
              data-testid="channel-policy-member-backup-toggle"
              checked={memberBackupEnabled}
              disabled={disabled}
              onChange={(e) => setMemberBackupEnabled(e.target.checked)}
            />
            <span className="space-y-1">
              <span className="block font-semibold text-ink-900">
                {t("channelPolicyMemberBackupLabel")}
              </span>
              <span className="block text-[11px] text-ink-600">
                {t("channelPolicyMemberBackupDesc")}
              </span>
            </span>
          </label>
          <Field label={t("channelPolicyMemberSoftLimitLabel")}>
            <input
              type="number"
              min={0}
              data-testid="channel-policy-member-soft-limit"
              value={memberSoftLimit}
              disabled={disabled || !canConfigureOwnerCap}
              onChange={(e) => setMemberSoftLimit(e.target.value)}
              className="w-40 rounded-lg border border-ink-200 px-2.5 py-1.5 text-xs"
            />
          </Field>
          <div className="flex justify-end">
            <Button
              size="sm"
              data-testid="channel-policy-save-btn"
              disabled={disabled || loading}
              onClick={() => void save()}
            >
              {saving ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <ShieldCheck className="h-3.5 w-3.5" />}
              <span>{t("channelPolicySaveBtn")}</span>
            </Button>
          </div>
        </div>
      </Panel>
    </div>
  );
}

function ChannelAuditPanel({
  baseUrl,
  canRead,
  consoleUrl,
}: {
  baseUrl: string;
  canRead: boolean;
  consoleUrl: string | null;
}) {
  const { t } = useI18n();
  const [entries, setEntries] = useState<unknown[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [tick, setTick] = useState(0);

  useEffect(() => {
    if (!canRead) {
      setLoading(false);
      return;
    }
    let cancelled = false;
    setLoading(true);
    setError(null);
    void fetchChannelAudit(baseUrl)
      .then((rows) => {
        if (!cancelled) setEntries(rows);
      })
      .catch((err) => {
        if (!cancelled) {
          setEntries([]);
          setError(errorText(err));
        }
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [baseUrl, canRead, tick]);

  return (
    <div data-testid="channel-panel-audit" className="space-y-4">
      {!canRead && (
        <div
          data-testid="channel-audit-disabled-hint"
          className="rounded-xl border border-amber-200 bg-amber-50 px-3.5 py-2.5 text-xs text-amber-900"
        >
          {t("fadeOrgActionRequiresCap", { capability: "audit_read" })}
        </div>
      )}
      <Panel>
        <PanelHeader
          title={t("channelAuditTitle")}
          desc={t("channelAuditDesc")}
          action={
            <div className="flex items-center gap-1.5">
              {consoleUrl && (
                <a
                  href={`${consoleUrl}#audit`}
                  target="_blank"
                  rel="noreferrer"
                  data-testid="channel-audit-console-link"
                  className="inline-flex items-center gap-1.5 rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs font-medium text-ink-800 hover:bg-ink-50"
                >
                  <ExternalLink className="h-3.5 w-3.5" />
                  <span>{t("channelOpenConsole")}</span>
                </a>
              )}
              <Button size="sm" variant="secondary" onClick={() => setTick((n) => n + 1)}>
                <RefreshCw className="h-3.5 w-3.5" />
              </Button>
            </div>
          }
        />
        <div className="space-y-2 px-4 py-4 text-xs">
          {canRead && loading && <div className="text-ink-500">{t("channelLoading")}</div>}
          {canRead && error && (
            <div
              data-testid="channel-audit-error"
              className="rounded-xl border border-amber-200 bg-amber-50 px-3 py-2 text-amber-900"
            >
              {`${t("channelAuditUnavailable")} (${error})`}
            </div>
          )}
          {canRead && !loading && !error && entries.length === 0 && (
            <div data-testid="channel-audit-empty" className="text-ink-500">
              {t("channelAuditEmpty")}
            </div>
          )}
          {canRead &&
            entries.map((raw, index) => {
              const entry = (raw && typeof raw === "object" ? raw : {}) as Record<string, unknown>;
              const id = String(
                entry.audit_id ?? entry.audit_seq ?? entry.seq ?? entry.id ?? index
              );
              const action = String(entry.action ?? entry.kind ?? entry.event ?? "");
              const actor = String(
                entry.actor ??
                  entry.actor_handle ??
                  entry.actor_id ??
                  entry.member_id ??
                  entry.login_handle ??
                  ""
              );
              const created = String(entry.created_at ?? entry.timestamp ?? "");
              return (
                <div
                  key={id}
                  data-testid={`channel-audit-row-${id}`}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-ink-200 bg-white px-3 py-2"
                >
                  <div className="flex flex-wrap items-center gap-1.5">
                    <Network className="h-3.5 w-3.5 text-ink-400" />
                    <span className="font-semibold text-ink-900">{action || "-"}</span>
                    {actor && <span className="font-mono text-[11px] text-ink-500">{actor}</span>}
                  </div>
                  <span className="font-mono text-[11px] text-ink-500">{created}</span>
                </div>
              );
            })}
        </div>
      </Panel>
    </div>
  );
}

function ChannelJoinRequestsPanel({
  baseUrl,
  canManage,
  isOwner,
  licenseExpired,
  onChanged,
}: {
  baseUrl: string;
  canManage: boolean;
  isOwner: boolean;
  licenseExpired: boolean;
  onChanged: () => void;
}) {
  const { t } = useI18n();
  const [statusFilter, setStatusFilter] = useState<"pending" | "all">("pending");
  const [requests, setRequests] = useState<ChannelJoinRequestDto[]>([]);
  const [roles, setRoles] = useState<ChannelRoleDefinitionDto[]>([]);
  const [delegation, setDelegation] = useState<ChannelJoinDelegationDto | null>(null);
  const [delegEnabled, setDelegEnabled] = useState(false);
  const [delegRoles, setDelegRoles] = useState<string[]>(["developer"]);
  const [drafts, setDrafts] = useState<Record<string, { role_id: string; login_handle: string; review_note: string }>>({});
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const assignableRoles = useMemo(
    () => roles.filter((r) => r.role_id !== "owner" && r.role_id !== "admin"),
    [roles]
  );

  const load = useCallback(async () => {
    if (!canManage || !baseUrl) return;
    setLoading(true);
    setError(null);
    try {
      const [jrResp, roleList, delegResp] = await Promise.all([
        fetchChannelJoinRequests(baseUrl, statusFilter),
        fetchChannelRoles(baseUrl).catch(() => [] as ChannelRoleDefinitionDto[]),
        isOwner ? fetchChannelJoinDelegation(baseUrl).catch(() => null) : Promise.resolve(null),
      ]);
      setRequests(jrResp.requests);
      setRoles(roleList);
      setDrafts((prev) => {
        const next = { ...prev };
        for (const item of jrResp.requests) {
          if (!next[item.application_id]) {
            next[item.application_id] = {
              role_id: item.role_id || "developer",
              login_handle: item.login_handle || item.requested_handle,
              review_note: item.review_note || "",
            };
          }
        }
        return next;
      });
      if (delegResp) {
        setDelegation(delegResp);
        setDelegEnabled(Boolean(delegResp.enabled));
        setDelegRoles(delegResp.allowed_role_ids?.length ? delegResp.allowed_role_ids : ["developer"]);
      }
    } catch (err) {
      setError(errorText(err));
    } finally {
      setLoading(false);
    }
  }, [baseUrl, canManage, isOwner, statusFilter]);

  useEffect(() => {
    void load();
  }, [load]);

  const handleDecision = async (item: ChannelJoinRequestDto, action: "approve" | "reject") => {
    const draft = drafts[item.application_id] ?? {
      role_id: "developer",
      login_handle: item.requested_handle,
      review_note: "",
    };
    setBusy(`${action}:${item.application_id}`);
    setError(null);
    setNotice(null);
    try {
      await decideChannelJoinRequest(baseUrl, item.application_id, {
        action,
        role_id: action === "approve" ? draft.role_id : undefined,
        login_handle: action === "approve" ? draft.login_handle.trim() || undefined : undefined,
        review_note: draft.review_note.trim() || undefined,
        expected_version: item.version,
      });
      setNotice(action === "approve" ? t("channelJoinRequestsApprove") : t("channelJoinRequestsReject"));
      await load();
      onChanged();
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(null);
    }
  };

  const handleSync = async () => {
    setBusy("sync");
    setError(null);
    setNotice(null);
    try {
      await triggerChannelSync(baseUrl);
      await load();
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(null);
    }
  };

  const handleSaveDelegation = async () => {
    setBusy("delegation");
    setError(null);
    setNotice(null);
    try {
      const updated = await updateChannelJoinDelegation(baseUrl, {
        enabled: delegEnabled,
        allowed_role_ids: delegEnabled ? delegRoles : [],
      });
      setDelegation(updated);
      setNotice(t("channelJoinDelegationSave"));
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(null);
    }
  };

  return (
    <div data-testid="channel-panel-join-requests" className="space-y-4">
      <Panel>
        <PanelHeader
          title={t("channelJoinRequestsTitle")}
          desc={t("channelJoinRequestsDesc")}
          action={
            canManage ? (
              <div className="flex flex-wrap items-center gap-2">
                <Button
                  size="sm"
                  variant={statusFilter === "pending" ? "primary" : "secondary"}
                  onClick={() => setStatusFilter("pending")}
                >
                  {t("channelJoinRequestsFilterPending")}
                </Button>
                <Button
                  size="sm"
                  variant={statusFilter === "all" ? "primary" : "secondary"}
                  onClick={() => setStatusFilter("all")}
                >
                  {t("channelJoinRequestsFilterAll")}
                </Button>
                <Button size="sm" variant="secondary" disabled={busy === "sync"} onClick={() => void handleSync()}>
                  <RefreshCw className={`h-3.5 w-3.5 ${busy === "sync" ? "animate-spin" : ""}`} />
                  <span>{t("channelJoinRequestsSyncNow")}</span>
                </Button>
              </div>
            ) : undefined
          }
        />
        <div className="space-y-3 px-4 py-4 text-xs">
          {!canManage && (
            <div className="rounded-xl border border-ink-200 bg-ink-50 px-3 py-2 text-ink-600">
              {t("channelJoinRequestsNoPerm")}
            </div>
          )}
          {error && (
            <div role="alert" data-testid="channel-join-requests-error" className="rounded-xl border border-rose-200 bg-rose-50 px-3 py-2 text-rose-800">
              {error}
            </div>
          )}
          {notice && (
            <div role="status" className="rounded-xl border border-emerald-200 bg-emerald-50 px-3 py-2 text-emerald-800">
              {notice}
            </div>
          )}
          {canManage && loading && <div className="text-ink-500">{t("channelLoading")}</div>}
          {canManage && !loading && requests.length === 0 && (
            <div data-testid="channel-join-requests-empty" className="text-ink-500">
              {t("channelJoinRequestsEmpty")}
            </div>
          )}
          {canManage &&
            requests.map((item) => {
              const draft = drafts[item.application_id] ?? {
                role_id: item.role_id || "developer",
                login_handle: item.login_handle || item.requested_handle,
                review_note: item.review_note || "",
              };
              const isPending = item.status === "pending";
              return (
                <article
                  key={item.application_id}
                  data-testid={`channel-join-request-${item.application_id}`}
                  className="space-y-3 rounded-xl border border-ink-200 bg-white p-3"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-semibold text-ink-900">{item.official_email}</span>
                      <span className="font-mono text-[11px] text-ink-500">{item.application_id}</span>
                      <Badge tone={isPending ? "warn" : item.status === "approved" ? "good" : "neutral"}>
                        {item.status}
                      </Badge>
                      {item.was_previously_revoked && (
                        <Badge tone="warn">{t("channelJoinRequestsPreviouslyRevoked")}</Badge>
                      )}
                    </div>
                    <span className="font-mono text-[11px] text-ink-500">{item.received_at}</span>
                  </div>
                  {item.note && <p className="text-ink-700">{item.note}</p>}
                  {isPending && (
                    <div className="grid gap-2 md:grid-cols-3">
                      <Field label={t("channelJoinRequestsHandleLabel")}>
                        <input
                          value={draft.login_handle}
                          onChange={(e) =>
                            setDrafts((cur) => ({
                              ...cur,
                              [item.application_id]: { ...draft, login_handle: e.target.value },
                            }))
                          }
                          className="w-full rounded-lg border border-ink-200 px-2.5 py-1.5 text-xs"
                        />
                      </Field>
                      <Field label={t("channelJoinRequestsRoleLabel")}>
                        <select
                          value={draft.role_id}
                          onChange={(e) =>
                            setDrafts((cur) => ({
                              ...cur,
                              [item.application_id]: { ...draft, role_id: e.target.value },
                            }))
                          }
                          className="w-full rounded-lg border border-ink-200 px-2.5 py-1.5 text-xs"
                        >
                          {(assignableRoles.length > 0
                            ? assignableRoles
                            : [
                                { role_id: "developer", name: "Developer", actions: [] },
                                { role_id: "operator", name: "Operator", actions: [] },
                                { role_id: "tester", name: "Tester", actions: [] },
                                { role_id: "viewer", name: "Viewer", actions: [] },
                              ]
                          ).map((r) => (
                            <option key={r.role_id} value={r.role_id}>
                              {r.name} ({r.role_id})
                            </option>
                          ))}
                        </select>
                      </Field>
                      <Field label={t("channelJoinRequestsNoteLabel")}>
                        <input
                          value={draft.review_note}
                          maxLength={300}
                          onChange={(e) =>
                            setDrafts((cur) => ({
                              ...cur,
                              [item.application_id]: { ...draft, review_note: e.target.value },
                            }))
                          }
                          className="w-full rounded-lg border border-ink-200 px-2.5 py-1.5 text-xs"
                        />
                      </Field>
                    </div>
                  )}
                  {isPending && (
                    <div className="flex flex-wrap gap-2">
                      <Button
                        size="sm"
                        variant="primary"
                        disabled={licenseExpired || busy !== null}
                        data-testid={`channel-join-approve-${item.application_id}`}
                        onClick={() => void handleDecision(item, "approve")}
                      >
                        <CheckCircle2 className="h-3.5 w-3.5" />
                        <span>{t("channelJoinRequestsApprove")}</span>
                      </Button>
                      <Button
                        size="sm"
                        variant="secondary"
                        disabled={licenseExpired || busy !== null}
                        data-testid={`channel-join-reject-${item.application_id}`}
                        onClick={() => void handleDecision(item, "reject")}
                      >
                        <XCircle className="h-3.5 w-3.5" />
                        <span>{t("channelJoinRequestsReject")}</span>
                      </Button>
                    </div>
                  )}
                </article>
              );
            })}
        </div>
      </Panel>

      {isOwner && delegation && (
        <Panel>
          <PanelHeader
            title={t("channelJoinDelegationTitle")}
            desc={t("channelJoinDelegationDesc")}
          />
          <div className="space-y-3 px-4 py-4 text-xs">
            <label className="flex items-center gap-2">
              <input
                type="checkbox"
                checked={delegEnabled}
                disabled={licenseExpired || busy === "delegation"}
                onChange={(e) => setDelegEnabled(e.target.checked)}
              />
              <span>{t("channelJoinDelegationEnable")}</span>
            </label>
            {delegEnabled && (
              <div className="flex flex-wrap gap-2">
                {(assignableRoles.length > 0
                  ? assignableRoles
                  : [
                      { role_id: "developer", name: "Developer", actions: [] },
                      { role_id: "operator", name: "Operator", actions: [] },
                      { role_id: "tester", name: "Tester", actions: [] },
                      { role_id: "viewer", name: "Viewer", actions: [] },
                    ]
                ).map((role) => {
                  const checked = delegRoles.includes(role.role_id);
                  return (
                    <label
                      key={role.role_id}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-ink-200 px-2.5 py-1"
                    >
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={(e) =>
                          setDelegRoles((cur) =>
                            e.target.checked
                              ? [...cur, role.role_id]
                              : cur.filter((id) => id !== role.role_id)
                          )
                        }
                      />
                      <span>{role.name}</span>
                    </label>
                  );
                })}
              </div>
            )}
            <Button
              size="sm"
              variant="primary"
              disabled={licenseExpired || busy === "delegation" || (delegEnabled && delegRoles.length === 0)}
              onClick={() => void handleSaveDelegation()}
            >
              {t("channelJoinDelegationSave")}
            </Button>
          </div>
        </Panel>
      )}
    </div>
  );
}
