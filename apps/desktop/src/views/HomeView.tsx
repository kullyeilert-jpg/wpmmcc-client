import { useEffect, useState } from "react";
import {
  ArrowRight,
  Building2,
  Cpu,
  Download,
  ExternalLink,
  FolderGit2,
  FolderOpen,
  FolderPlus,
  LayoutGrid,
  LayoutTemplate,
  PackageCheck,
  Search,
  ShieldCheck,
  Sparkles,
  X,
} from "lucide-react";
import { ONBOARDING_DEMO_DISMISSED_KEY } from "../components/OnboardingDemoModal";
import type {
  FadeApplicationDto,
  FadeWorkspaceDto,
} from "../controllers/fadeWorkspaceController";
import { useI18n } from "../i18n";
import {
  dispatch,
  hasLocalBridgeRuntime,
  type FadeProjectPublishReleaseReportDto,
  type IndexedProjectDto,
  type SearchHitDto,
  type SetupCheckReportDto,
} from "../services/bridge";
import {
  fetchChannelPublications,
  fetchRuntimeBindings,
  type LocalRuntimeBindingDto,
  type ProjectStatus,
} from "../services/channelAdmin";
import {
  PROJECT_NAV_ITEMS,
  projectModeLabelKey,
  projectProfileLabelKey,
  type GlobalViewId,
} from "../shell/navigation";
import TipBanner from "../shell/TipBanner";
import { Badge, Button, EmptyHint, Panel, PanelHeader } from "../shell/primitives";
import { humanizeError, type HumanizedError } from "../utils/errorHumanizer";

interface Props {
  mode?: "workbench" | "projects";
  activeWorkspace?: FadeWorkspaceDto;
  projects: readonly IndexedProjectDto[];
  hasActiveProject: boolean;
  searchHits: readonly SearchHitDto[];
  searchAttempted: boolean;
  setupCheck?: SetupCheckReportDto | null;
  setupCheckLoading?: boolean;
  mirrorProbing?: boolean;
  onRefreshSetupCheck?: () => void;
  onProbeMirrors?: () => void;
  onNavigateSetupAction?: (action: string) => void;
  onClearSearch: () => void;
  onOpenProject: (dir: string) => void;
  onOpenProjectDelivery?: (dir: string) => void;
  onOpenWizard: () => void;
  onOpenGitImport?: () => void;
  onOpenConnectOrgModal?: () => void;
  onAddExisting: () => void;
  onGoGlobal: (view: GlobalViewId) => void;
  onOpenProjectSafety: () => void;
  onOpenProjectTemplates?: () => void;
  onOpenChannelReview?: () => void;
  onOpenProjectsStatus?: (status: "all" | ProjectStatus) => void;
  canApprovePublications?: boolean;
}

const COMMON_LICENSES = [
  "MIT",
  "Apache-2.0",
  "BSD-3-Clause",
  "MPL-2.0",
  "ISC",
  "UNLICENSED",
] as const;

export default function HomeView({
  mode = "workbench",
  activeWorkspace,
  projects,
  hasActiveProject,
  searchHits,
  searchAttempted,
  setupCheck = null,
  setupCheckLoading: _setupCheckLoading = false,
  mirrorProbing: _mirrorProbing = false,
  onRefreshSetupCheck: _onRefreshSetupCheck,
  onProbeMirrors: _onProbeMirrors,
  onNavigateSetupAction,
  onClearSearch,
  onOpenProject,
  onOpenProjectDelivery,
  onOpenWizard,
  onOpenGitImport,
  onOpenConnectOrgModal,
  onAddExisting,
  onGoGlobal,
  onOpenProjectSafety,
  onOpenProjectTemplates,
  onOpenChannelReview,
  onOpenProjectsStatus,
  canApprovePublications = false,
}: Props) {
  const { locale, t } = useI18n();
  const [selectedProjId, setSelectedProjId] = useState("");
  const [workspaceApps, setWorkspaceApps] = useState<
    Array<FadeApplicationDto & { app_type?: string }>
  >([]);
  const [targetAppId, setTargetAppId] = useState<string>("__new__");
  const [customAppName, setCustomAppName] = useState("");
  const [releaseVersion, setReleaseVersion] = useState("1.0.0");
  const [releasePort, setReleasePort] = useState("18920");
  const [licenseMode, setLicenseMode] = useState<string>("auto");
  const [customLicense, setCustomLicense] = useState("");
  const [publishedReceipt, setPublishedReceipt] =
    useState<FadeProjectPublishReleaseReportDto | null>(null);
  const [actionMsg, setActionMsg] = useState<string | null>(null);
  const [actionErr, setActionErr] = useState<HumanizedError | null>(null);
  const [actionBusy, setActionBusy] = useState(false);
  const [pendingReviewCount, setPendingReviewCount] = useState<number | null>(null);
  const [bindingNotices, setBindingNotices] = useState<LocalRuntimeBindingDto[]>([]);
  const [demoDismissed, setDemoDismissed] = useState<boolean>(() => {
    try {
      return window.localStorage.getItem(ONBOARDING_DEMO_DISMISSED_KEY) === "1";
    } catch {
      return false;
    }
  });

  const dismissDemoBanner = () => {
    setDemoDismissed(true);
    try {
      window.localStorage.setItem(ONBOARDING_DEMO_DISMISSED_KEY, "1");
    } catch {
      // ignore storage errors
    }
  };

  const openOnboardingDemo = () => {
    window.dispatchEvent(new CustomEvent("wpmmcc:open-onboarding-demo"));
  };

  const wsId = activeWorkspace?.workspace_id ?? "personal";
  const projectMenuCount = PROJECT_NAV_ITEMS.length;
  const recentProjects = [...projects]
    .sort((a, b) => (b.updated_at || "").localeCompare(a.updated_at || ""))
    .slice(0, 6);
  const statusCounts: Record<ProjectStatus, number> = {
    pending: 0,
    developing: 0,
    maintaining: 0,
  };
  for (const p of projects) {
    const ext = p as IndexedProjectDto & {
      status?: ProjectStatus;
      status_derived?: ProjectStatus;
      status_override?: ProjectStatus | null;
    };
    const resolved = ext.status_override ?? ext.status_derived ?? ext.status ?? "pending";
    statusCounts[resolved] = (statusCounts[resolved] ?? 0) + 1;
  }
  const effectiveProjId = selectedProjId || projects[0]?.project_id || "";
  const selectedProjectObj = projects.find((p) => p.project_id === effectiveProjId) ?? null;
  const publishableApps = workspaceApps.filter(
    (app) => app.app_type === "project_output" && app.source_project_id === effectiveProjId
  );
  const effectiveTargetAppId =
    targetAppId !== "__new__" && publishableApps.some((app) => app.app_id === targetAppId)
      ? targetAppId
      : "__new__";

  useEffect(() => {
    if (targetAppId !== "__new__" && !publishableApps.some((app) => app.app_id === targetAppId)) {
      setTargetAppId("__new__");
    }
  }, [effectiveProjId, workspaceApps, targetAppId]);

  useEffect(() => {
    const baseUrl = activeWorkspace?.org_server_url ?? "";
    if (activeWorkspace?.workspace_type !== "organization" || !baseUrl) {
      setPendingReviewCount(null);
      setBindingNotices([]);
      return;
    }
    let cancelled = false;
    void fetchChannelPublications(baseUrl, { status: "pending" }, activeWorkspace?.workspace_id)
      .then((rows) => {
        if (!cancelled) setPendingReviewCount(rows.length);
      })
      .catch(() => {
        if (!cancelled) setPendingReviewCount(null);
      });
    void fetchRuntimeBindings(baseUrl)
      .then((report) => {
        if (cancelled) return;
        const stopped = [...(report.bindings ?? []), ...(report.released_bindings ?? [])].filter(
          (b) =>
            Boolean(b.release_reason) ||
            Boolean(b.reason) ||
            ["released", "stopped", "revoked", "expired"].includes(String(b.status ?? "").toLowerCase())
        );
        setBindingNotices(stopped.slice(0, 5));
      })
      .catch(() => {
        if (!cancelled) setBindingNotices([]);
      });
    return () => {
      cancelled = true;
    };
  }, [activeWorkspace?.org_server_url, activeWorkspace?.workspace_type, wsId]);

  useEffect(() => {
    if (mode !== "projects" || !hasLocalBridgeRuntime()) return;
    let cancelled = false;
    void dispatch(null, {
      command: "fade_app_list",
      params: { workspace_id: wsId },
    })
      .then((res) => {
        if (cancelled) return;
        if (res.ok && res.data && typeof res.data === "object" && "applications" in res.data) {
          const apps = (res.data as { applications?: FadeApplicationDto[] }).applications;
          setWorkspaceApps(Array.isArray(apps) ? apps : []);
        }
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [mode, wsId]);

  const resolvedLicense = (() => {
    if (licenseMode === "auto") return null;
    if (licenseMode === "custom") {
      const cleaned = customLicense.trim();
      return cleaned.length > 0 ? cleaned : null;
    }
    return licenseMode;
  })();

  const handlePublishRelease = async () => {
    if (!effectiveProjId) return;
    const targetProj = projects.find((p) => p.project_id === effectiveProjId);
    const portNum = Number(releasePort) || 18920;
    const explicitAppId = effectiveTargetAppId !== "__new__" ? effectiveTargetAppId : null;
    const chosenAppName =
      explicitAppId != null
        ? publishableApps.find((a) => a.app_id === explicitAppId)?.name
        : customAppName.trim() || targetProj?.name || effectiveProjId;
    setActionBusy(true);
    setActionErr(null);
    setActionMsg(null);
    setPublishedReceipt(null);
    try {
      const res = await dispatch(null, {
        command: "fade_project_publish_release",
        params: {
          workspace_id: wsId,
          project_id: effectiveProjId,
          app_id: explicitAppId,
          app_name: chosenAppName,
          version: releaseVersion.trim() || "1.0.0",
          default_port: portNum,
          license_spdx: resolvedLicense,
          license: resolvedLicense,
          notes: null,
        },
      });
      if (!res.ok) {
        setActionErr(
          humanizeError(
            res.error ?? { code: "PUBLISH_DENIED", message: "" },
            locale
          )
        );
      } else {
        const data =
          res.data && typeof res.data === "object"
            ? (res.data as FadeProjectPublishReleaseReportDto)
            : null;
        setPublishedReceipt(data);
        setActionMsg(`${t("fadeProjReleasePublishedMsg")}: ${chosenAppName}@${releaseVersion}`);
      }
    } finally {
      setActionBusy(false);
    }
  };

  const handleExportGuard = async () => {
    if (!effectiveProjId) return;
    setActionBusy(true);
    setActionErr(null);
    setActionMsg(null);
    try {
      const res = await dispatch(null, {
        command: "fade_project_export_guard",
        params: {
          workspace_id: wsId,
          project_id: effectiveProjId,
          output_path: `./export-${effectiveProjId}.tar.gz`,
        },
      });
      if (!res.ok) {
        setActionErr(
          humanizeError(
            res.error ?? { code: "AUTH_SCOPE_VIOLATION", message: "" },
            locale
          )
        );
      } else {
        setActionMsg(`${t("fadeProjExportAllowedMsg")}: ${effectiveProjId}`);
      }
    } finally {
      setActionBusy(false);
    }
  };

  return (
    <div
      data-testid={mode === "projects" ? "fade-projects-dev-view" : "fade-workbench-home-view"}
      className="mx-auto max-w-6xl space-y-4"
    >
      <TipBanner id="home">{t("tipHome", { count: projectMenuCount })}</TipBanner>

      {mode === "workbench" && !demoDismissed && (
        <div
          data-testid="home-onboarding-demo-banner"
          className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-accent/25 bg-accent/5 px-4 py-3"
        >
          <div className="flex min-w-0 items-center gap-2.5">
            <Sparkles className="h-4 w-4 shrink-0 text-accent" />
            <div className="min-w-0">
              <div className="text-xs font-semibold text-ink-900">
                {t("onboardingDemoBannerTitle")}
              </div>
              <div className="text-[11px] text-ink-600">
                {t("onboardingDemoBannerDesc")}
              </div>
            </div>
          </div>
          <div className="flex shrink-0 items-center gap-2">
            <Button
              size="sm"
              data-testid="home-demo-start-btn"
              onClick={openOnboardingDemo}
            >
              <Sparkles className="h-3.5 w-3.5" />
              <span>{t("onboardingDemoStartBtn")}</span>
            </Button>
            <Button
              size="sm"
              variant="ghost"
              data-testid="home-demo-skip-btn"
              onClick={dismissDemoBanner}
            >
              <span>{t("onboardingDemoSkipBtn")}</span>
            </Button>
          </div>
        </div>
      )}

      <Panel>
        <PanelHeader
          title={mode === "projects" ? t("shellGlobalProjects") : t("shellHomeHeroTitle")}
          desc={
            mode === "projects"
              ? t("shellGlobalProjectsDesc")
              : t("shellHomeHeroDesc", { count: projectMenuCount })
          }
          action={
            <>
              {mode === "workbench" && (
                <Button
                  size="sm"
                  variant="ghost"
                  data-testid="home-demo-replay-btn"
                  onClick={openOnboardingDemo}
                >
                  <Sparkles className="h-3.5 w-3.5" />
                  <span>{t("onboardingDemoReplayBtn")}</span>
                </Button>
              )}
              <Button size="sm" variant="secondary" onClick={onAddExisting}>
                <FolderOpen className="h-3.5 w-3.5" />
                <span>{t("shellAddExistingBtn")}</span>
              </Button>
              <Button size="sm" onClick={onOpenWizard}>
                <FolderPlus className="h-3.5 w-3.5" />
                <span>{t("shellNewProjectBtn")}</span>
              </Button>
            </>
          }
        />

        {mode === "workbench" && (
          <div
            data-testid="fade-workbench-quickstart-triad"
            className="grid gap-3 border-t border-ink-100 px-4 py-4 md:grid-cols-2 lg:grid-cols-4"
          >
            <button
              type="button"
              data-testid="fade-quickstart-direct-app"
              onClick={() => onGoGlobal("apps")}
              className="flex flex-col justify-between rounded-xl border border-ink-200 bg-ink-50/50 p-3.5 text-left transition hover:border-accent/50 hover:bg-white"
            >
              <div>
                <div className="flex items-center gap-2 text-xs font-semibold text-ink-900">
                  <LayoutGrid className="h-4 w-4 text-accent" />
                  <span>{t("fadeWbQuickDirectUseTitle")}</span>
                </div>
                <p className="mt-1 text-[11px] leading-relaxed text-ink-600">
                  {t("fadeWbQuickDirectUseDesc")}
                </p>
              </div>
              <div className="mt-2.5">
                <Badge tone="accent">{t("fadeWbOnboardCreatesApp")}</Badge>
              </div>
            </button>

            <button
              type="button"
              data-testid="fade-quickstart-secondary-dev"
              onClick={onOpenWizard}
              className="flex flex-col justify-between rounded-xl border border-ink-200 bg-ink-50/50 p-3.5 text-left transition hover:border-accent/50 hover:bg-white"
            >
              <div>
                <div className="flex items-center gap-2 text-xs font-semibold text-ink-900">
                  <LayoutTemplate className="h-4 w-4 text-emerald-600" />
                  <span>{t("fadeWbQuickDevTitle")}</span>
                </div>
                <p className="mt-1 text-[11px] leading-relaxed text-ink-600">
                  {t("fadeWbQuickDevDesc")}
                </p>
              </div>
              <div className="mt-2.5">
                <Badge tone="good">{t("fadeWbOnboardCreatesProject")}</Badge>
              </div>
            </button>

            <div className="flex flex-col justify-between rounded-xl border border-ink-200 bg-ink-50/50 p-3.5 text-left transition hover:border-accent/50 hover:bg-white">
              <button
                type="button"
                data-testid="fade-quickstart-import-project"
                onClick={onAddExisting}
                className="w-full text-left"
              >
                <div className="flex items-center gap-2 text-xs font-semibold text-ink-900">
                  <FolderOpen className="h-4 w-4 text-indigo-600" />
                  <span>{t("fadeWbQuickImportTitle")}</span>
                </div>
                <p className="mt-1 text-[11px] leading-relaxed text-ink-600">
                  {t("fadeWbQuickImportDesc")}
                </p>
              </button>
              <div className="mt-2.5 flex flex-wrap items-center justify-between gap-1.5">
                <Badge tone="good">{t("fadeWbOnboardCreatesProject")}</Badge>
                {onOpenGitImport && (
                  <button
                    type="button"
                    data-testid="fade-quickstart-import-git"
                    onClick={onOpenGitImport}
                    className="inline-flex items-center gap-1 text-[11px] font-medium text-accent hover:underline"
                  >
                    <FolderGit2 className="h-3 w-3" />
                    <span>{t("fadeWbQuickGitImportBtn")}</span>
                  </button>
                )}
              </div>
            </div>

            <button
              type="button"
              data-testid="fade-quickstart-connect-org"
              onClick={() => onOpenConnectOrgModal?.()}
              className="flex flex-col justify-between rounded-xl border border-ink-200 bg-ink-50/50 p-3.5 text-left transition hover:border-accent/50 hover:bg-white"
            >
              <div>
                <div className="flex items-center gap-2 text-xs font-semibold text-ink-900">
                  <Building2 className="h-4 w-4 text-amber-600" />
                  <span>{t("fadeWbQuickConnectOrgTitle")}</span>
                </div>
                <p className="mt-1 text-[11px] leading-relaxed text-ink-600">
                  {t("fadeWbQuickConnectOrgDesc")}
                </p>
              </div>
              <div className="mt-2.5">
                <Badge tone="warn">{t("fadeWbOnboardCreatesOrgWs")}</Badge>
              </div>
            </button>
          </div>
        )}

        {mode === "projects" && projects.length > 0 && (
          <div
            data-testid="fade-projects-release-export-bar"
            className="space-y-3 border-t border-ink-100 px-4 py-3.5 text-xs"
          >
            <div className="flex flex-wrap items-center gap-2">
              <select
                data-testid="fade-project-publish-project-select"
                value={effectiveProjId}
                onChange={(e) => setSelectedProjId(e.target.value)}
                className="rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs"
              >
                {projects.map((p) => (
                  <option key={p.project_id} value={p.project_id}>
                    {p.name || p.project_id}
                  </option>
                ))}
              </select>

              <select
                data-testid="fade-project-publish-target-app-select"
                aria-label={t("fadeProjPublishTargetAppLabel")}
                value={effectiveTargetAppId}
                onChange={(e) => setTargetAppId(e.target.value)}
                className="rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs"
              >
                <option value="__new__">{t("fadeProjPublishCreateNewApp")}</option>
                {publishableApps.map((app) => (
                  <option key={app.app_id} value={app.app_id}>
                    {app.name} ({app.app_id})
                  </option>
                ))}
              </select>

              {effectiveTargetAppId === "__new__" && (
                <input
                  type="text"
                  data-testid="fade-project-publish-app-name-input"
                  value={customAppName}
                  onChange={(e) => setCustomAppName(e.target.value)}
                  placeholder={selectedProjectObj?.name || t("fadeProjPublishAppNamePlaceholder")}
                  className="w-36 rounded-lg border border-ink-200 px-2.5 py-1.5 text-xs"
                />
              )}

              <input
                type="text"
                data-testid="fade-project-publish-version-input"
                value={releaseVersion}
                onChange={(e) => setReleaseVersion(e.target.value)}
                placeholder="1.0.0"
                className="w-24 rounded-lg border border-ink-200 px-2.5 py-1.5 font-mono text-xs"
              />
              <input
                type="number"
                data-testid="fade-project-publish-port-input"
                value={releasePort}
                onChange={(e) => setReleasePort(e.target.value)}
                placeholder="18920"
                className="w-24 rounded-lg border border-ink-200 px-2.5 py-1.5 font-mono text-xs"
              />

              <select
                data-testid="fade-project-publish-license-select"
                aria-label={t("fadeProjPublishLicenseLabel")}
                value={licenseMode}
                onChange={(e) => setLicenseMode(e.target.value)}
                className="rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs"
              >
                <option value="auto">{t("fadeProjPublishLicenseAuto")}</option>
                {COMMON_LICENSES.map((lic) => (
                  <option key={lic} value={lic}>
                    {lic}
                  </option>
                ))}
                <option value="custom">SPDX...</option>
              </select>

              {licenseMode === "custom" && (
                <input
                  type="text"
                  data-testid="fade-project-publish-license-input"
                  value={customLicense}
                  onChange={(e) => setCustomLicense(e.target.value)}
                  placeholder={t("fadeProjPublishLicenseCustomPlaceholder")}
                  className="w-40 rounded-lg border border-ink-200 px-2.5 py-1.5 font-mono text-xs"
                />
              )}
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <Button
                size="sm"
                variant="secondary"
                data-testid="fade-project-publish-release-btn"
                disabled={actionBusy}
                onClick={() => void handlePublishRelease()}
              >
                <PackageCheck className="h-3.5 w-3.5" />
                <span>{t("fadeProjPublishReleaseBtn")}</span>
              </Button>
              <Button
                size="sm"
                variant="secondary"
                data-testid="fade-project-export-guard-btn"
                disabled={actionBusy}
                onClick={() => void handleExportGuard()}
              >
                <Download className="h-3.5 w-3.5" />
                <span>{t("fadeProjExportGuardBtn")}</span>
              </Button>
              {selectedProjectObj && onOpenProjectDelivery && (
                <Button
                  size="sm"
                  variant="ghost"
                  data-testid="fade-project-go-delivery-btn"
                  onClick={() => onOpenProjectDelivery(selectedProjectObj.root_path)}
                >
                  <ExternalLink className="h-3.5 w-3.5" />
                  <span>{t("fadeProjGoDeliveryBtn")}</span>
                </Button>
              )}
            </div>
          </div>
        )}
      </Panel>

      {actionErr && (
        <div
          data-testid="fade-projects-error-banner"
          className="space-y-1 rounded-xl border border-rose-200 bg-rose-50 px-4 py-3 text-xs text-rose-900"
        >
          <div className="font-semibold">{actionErr.summary}</div>
          <div className="text-[11px] text-rose-800">{actionErr.unchangedNote}</div>
          <div className="text-[11px] text-rose-800">{actionErr.nextStep}</div>
          <details className="pt-1 text-[10px] text-rose-800">
            <summary className="cursor-pointer font-medium">
              {t("errorTechnicalDetailsLabel")}
            </summary>
            <code className="mt-1 block break-all font-mono">{actionErr.technicalDetail}</code>
          </details>
        </div>
      )}

      {actionMsg && (
        <div
          data-testid="fade-projects-notice-banner"
          className="rounded-xl border border-emerald-200 bg-emerald-50 px-4 py-2.5 text-xs text-emerald-900"
        >
          {actionMsg}
        </div>
      )}

      {publishedReceipt && (
        <div
          data-testid="fade-projects-publish-receipt"
          className="space-y-2 rounded-xl border border-emerald-200 bg-white px-4 py-3 text-xs text-ink-800 shadow-sm"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 font-semibold text-emerald-900">
              <PackageCheck className="h-4 w-4 text-emerald-600" />
              <span>{t("fadeProjPublishReceiptTitle")}</span>
              {publishedReceipt.license && <Badge tone="good">{publishedReceipt.license}</Badge>}
            </div>
            <Button
              size="sm"
              data-testid="fade-projects-jump-to-apps-btn"
              onClick={() => onGoGlobal("apps")}
            >
              <LayoutGrid className="h-3.5 w-3.5" />
              <span>{t("fadeProjPublishJumpAppsBtn")}</span>
            </Button>
          </div>
          <dl className="grid gap-1.5 font-mono text-[11px] text-ink-700 md:grid-cols-2">
            {publishedReceipt.artifact_sha256 && (
              <div>
                <dt className="text-[10px] text-ink-400">{t("fadeProjPublishArtifactShaLabel")}</dt>
                <dd className="break-all" data-testid="fade-projects-receipt-sha256">
                  {publishedReceipt.artifact_sha256}
                </dd>
              </div>
            )}
            {publishedReceipt.source_commit_sha && (
              <div>
                <dt className="text-[10px] text-ink-400">{t("fadeProjPublishCommitShaLabel")}</dt>
                <dd className="break-all" data-testid="fade-projects-receipt-commit-sha">
                  {publishedReceipt.source_commit_sha}
                </dd>
              </div>
            )}
            {publishedReceipt.artifact_path && (
              <div className="md:col-span-2">
                <dt className="text-[10px] text-ink-400">{t("fadeProjPublishArtifactPathLabel")}</dt>
                <dd className="break-all" data-testid="fade-projects-receipt-artifact-path">
                  {publishedReceipt.artifact_path}
                </dd>
              </div>
            )}
          </dl>
        </div>
      )}

      {/* T5-8 (UX10): Keep raw setup diagnostics off the first screen; show only a non-intrusive
          shortcut link to Settings -> Environment when an action is needed. */}
      {mode === "workbench" &&
        setupCheck &&
        setupCheck.checks?.some((c) => c.status !== "ready" && c.status !== "ok") &&
        onNavigateSetupAction && (
          <div
            data-testid="home-setup-shortcut-bar"
            className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-amber-200 bg-amber-50/60 px-3.5 py-2 text-xs text-amber-900"
          >
            <span>{t("ux10HomeSetupShortcutNotice")}</span>
            <button
              type="button"
              data-testid="home-open-setup-diagnostics-btn"
              onClick={() => onNavigateSetupAction("machine:hardware")}
              className="rounded-lg border border-amber-300 bg-white px-2.5 py-1 text-[11px] font-medium text-amber-900 hover:bg-amber-100"
            >
              {t("ux10HomeOpenSetupBtn")}
            </button>
          </div>
        )}

      {searchAttempted && (
        <Panel>
          <PanelHeader
            title={`${t("ftsResultsTitle")} (${searchHits.length})`}
            desc={t("shellHomeSearchTitle")}
            action={
              <Button size="sm" variant="ghost" onClick={onClearSearch}>
                <X className="h-3.5 w-3.5" />
                <span>{t("close")}</span>
              </Button>
            }
          />
          <div className="p-4">
            {searchHits.length === 0 ? (
              <EmptyHint>{t("ftsNoHits")}</EmptyHint>
            ) : (
              <div className="divide-y divide-ink-100 rounded-xl border border-ink-100">
                {searchHits.map((hit) => (
                  <div key={`${hit.kind}:${hit.item_id}`} className="px-3 py-2.5 text-xs">
                    <div className="flex items-center gap-2 font-medium text-ink-900">
                      <Search className="h-3.5 w-3.5 text-ink-400" />
                      <Badge>{hit.kind}</Badge>
                      <span>{hit.title}</span>
                    </div>
                    {hit.snippet && (
                      <p className="mt-1 pl-5 text-ink-600">{hit.snippet}</p>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>
        </Panel>
      )}

      {mode === "workbench" && (
        <Panel data-testid="home-project-status-stats">
          <PanelHeader
            title={t("homeProjectStatusTitle")}
            desc={t("homeProjectStatusDesc")}
            action={
              <Button
                size="sm"
                variant="secondary"
                onClick={() => {
                  if (onOpenProjectsStatus) onOpenProjectsStatus("all");
                  else onGoGlobal("projects");
                }}
              >
                <span>{t("shellGlobalProjects")}</span>
                <ArrowRight className="h-3.5 w-3.5" />
              </Button>
            }
          />
          <div className="grid gap-2 p-4 sm:grid-cols-3">
            {(
              [
                ["pending", "projectStatusPending", "accent"],
                ["developing", "projectStatusDeveloping", "good"],
                ["maintaining", "projectStatusMaintaining", "neutral"],
              ] as const
            ).map(([status, labelKey, tone]) => (
              <button
                key={status}
                type="button"
                data-testid={`home-project-status-stat-${status}`}
                onClick={() => {
                  if (onOpenProjectsStatus) onOpenProjectsStatus(status);
                  else onGoGlobal("projects");
                }}
                className="flex items-center justify-between gap-2 rounded-xl border border-ink-200 bg-ink-50/40 px-3 py-2.5 text-left text-xs hover:border-accent/40 hover:bg-white"
              >
                <Badge tone={tone}>{t(labelKey)}</Badge>
                <span className="text-base font-semibold text-ink-900">{statusCounts[status]}</span>
              </button>
            ))}
          </div>
        </Panel>
      )}

      {(activeWorkspace?.workspace_type === "organization" ||
        pendingReviewCount !== null ||
        bindingNotices.length > 0) && (
        <div className="grid gap-3 md:grid-cols-2">
          {activeWorkspace?.workspace_type === "organization" && (
            <Panel data-testid="home-publish-review-todo">
              <PanelHeader
                title={t("homeReviewTodoTitle")}
                desc={t("homeReviewTodoDesc")}
              />
              <div className="flex flex-wrap items-center justify-between gap-2 p-4 text-xs">
                <div className="space-y-1">
                  {canApprovePublications ? (
                    <>
                      <div className="font-semibold text-ink-900">
                        {t("homeReviewTodoPending", { count: pendingReviewCount ?? 0 })}
                      </div>
                      <div className="text-[11px] text-ink-500">
                        {pendingReviewCount === null
                          ? t("homeReviewTodoUnavailable")
                          : t("homeReviewTodoHint")}
                      </div>
                    </>
                  ) : (
                    <div className="text-[11px] text-ink-600">
                      {t("homeReviewTodoNoPermission")}
                    </div>
                  )}
                </div>
                <Button
                  size="sm"
                  data-testid="home-open-review-btn"
                  disabled={!canApprovePublications}
                  onClick={() => {
                    if (onOpenChannelReview) onOpenChannelReview();
                    else onGoGlobal("channels");
                  }}
                >
                  <span>{t("homeReviewTodoOpenBtn")}</span>
                </Button>
              </div>
            </Panel>
          )}
          {bindingNotices.length > 0 && (
            <Panel data-testid="home-runtime-binding-notices">
              <PanelHeader
                title={t("homeRuntimeBindingStoppedTitle")}
                desc={t("homeRuntimeBindingStoppedDesc")}
              />
              <div className="space-y-1.5 p-4 text-xs">
                {bindingNotices.map((b) => (
                  <div
                    key={b.binding_id}
                    data-testid={`home-runtime-binding-${b.binding_id}`}
                    className="rounded-lg border border-amber-200 bg-amber-50/70 px-3 py-2 text-amber-950"
                  >
                    <div className="font-semibold">
                      {b.project_name || b.project_id || b.binding_id}
                    </div>
                    <div className="text-[11px]">
                      {b.status ?? "released"}
                      {b.release_reason || b.reason ? ` · ${b.release_reason ?? b.reason}` : ""}
                      {b.expires_at ? ` · ${t("containersRuntimeBindingExpires")} ${b.expires_at}` : ""}
                    </div>
                  </div>
                ))}
              </div>
            </Panel>
          )}
        </div>
      )}

      <Panel>
        <PanelHeader
          title={t("shellHomeRecentTitle")}
          desc={t("shellGlobalHomeDesc")}
        />
        <div className="p-4">
          {recentProjects.length === 0 ? (
            <EmptyHint>{t("shellQuickJumpEmpty")}</EmptyHint>
          ) : (
            <div className="grid grid-cols-1 gap-3 md:grid-cols-2 lg:grid-cols-3">
              {recentProjects.map((p) => (
                <button
                  key={p.project_id}
                  type="button"
                  onClick={() => onOpenProject(p.root_path)}
                  className="group flex flex-col justify-between rounded-xl border border-ink-200 bg-ink-50/40 p-3.5 text-left transition hover:border-accent/50 hover:bg-white hover:shadow-sm"
                >
                  <div>
                    <div className="flex items-center justify-between gap-2">
                      <span className="truncate text-sm font-semibold text-ink-900">
                        {p.name || p.root_path}
                      </span>
                      <Badge tone={p.exec_trusted_by_human !== false ? "good" : "warn"}>
                        {p.exec_trusted_by_human !== false
                          ? t("shellTrustBadgeTrusted")
                          : t("shellTrustBadgeUntrusted")}
                      </Badge>
                    </div>
                    <div className="mt-1.5 flex flex-wrap gap-1.5">
                      <Badge>{t(projectProfileLabelKey(p.profile))}</Badge>
                      <Badge tone="accent">{t(projectModeLabelKey(p.mode))}</Badge>
                    </div>
                    <div className="mt-2 truncate font-mono text-[11px] text-ink-400">
                      {p.root_path}
                    </div>
                  </div>
                  <div className="mt-3 flex items-center justify-end gap-1 text-xs font-medium text-accent group-hover:text-accent-strong">
                    <span>{t("shellHomeOpenProjectBtn")}</span>
                    <ArrowRight className="h-3.5 w-3.5" />
                  </div>
                </button>
              ))}
            </div>
          )}
        </div>
      </Panel>

      <div className="space-y-2">
        <div className="text-xs font-semibold text-ink-600">{t("shellHomeNextStepsTitle")}</div>
        <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
          <button
            type="button"
            onClick={() => {
              if (onOpenProjectTemplates) onOpenProjectTemplates();
              else onGoGlobal("projects");
            }}
            className="rounded-2xl border border-ink-200 bg-white p-4 text-left shadow-sm transition hover:border-accent/40 hover:bg-ink-50/40"
          >
            <div className="flex items-center gap-2 text-xs font-semibold text-ink-900">
              <LayoutTemplate className="h-4 w-4 text-accent" />
              <span>{t("shellHomeStepTemplatesTitle")}</span>
            </div>
            <p className="mt-1.5 text-xs leading-relaxed text-ink-500">
              {t("shellHomeStepTemplatesDesc")}
            </p>
          </button>

          <button
            type="button"
            onClick={() => {
              if (onNavigateSetupAction) {
                onNavigateSetupAction("machine:hardware");
              } else {
                onGoGlobal("settings");
              }
            }}
            className="rounded-2xl border border-ink-200 bg-white p-4 text-left shadow-sm transition hover:border-accent/40 hover:bg-ink-50/40"
          >
            <div className="flex items-center gap-2 text-xs font-semibold text-ink-900">
              <Cpu className="h-4 w-4 text-emerald-600" />
              <span>{t("shellHomeStepMachineTitle")}</span>
            </div>
            <p className="mt-1.5 text-xs leading-relaxed text-ink-500">
              {t("shellHomeStepMachineDesc")}
            </p>
          </button>

          <button
            type="button"
            onClick={() => {
              if (hasActiveProject) {
                onOpenProjectSafety();
                return;
              }
              if (onOpenProjectTemplates) onOpenProjectTemplates();
              else onGoGlobal("projects");
            }}
            className="rounded-2xl border border-ink-200 bg-white p-4 text-left shadow-sm transition hover:border-accent/40 hover:bg-ink-50/40"
          >
            <div className="flex items-center gap-2 text-xs font-semibold text-ink-900">
              <ShieldCheck className="h-4 w-4 text-indigo-600" />
              <span>{t("shellHomeStepSafetyTitle")}</span>
            </div>
            <p className="mt-1.5 text-xs leading-relaxed text-ink-500">
              {t("shellHomeStepSafetyDesc")}
            </p>
          </button>
        </div>
      </div>
    </div>
  );
}
