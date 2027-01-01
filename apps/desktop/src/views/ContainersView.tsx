import { useCallback, useEffect, useRef, useState } from "react";
import {
  AlertTriangle,
  Bot,
  Container,
  Globe,
  Play,
  Plus,
  RefreshCw,
  RotateCcw,
  Search,
  Server,
  ShieldCheck,
  Square,
  Trash2,
} from "lucide-react";
import type { HardwareReport_Serialize } from "../bindings";
import ExternalTunnelDrawer from "../components/ExternalTunnelDrawer";
import { RiskConfirmModal, type RiskConfirmImpactItem, type RiskLevel } from "../components/RiskConfirmModal";
import {
  PERSONAL_WORKSPACE_ID,
  fetchFadeWorkspaces,
  type FadeWorkspaceDto,
} from "../controllers/fadeWorkspaceController";
import { useI18n } from "../i18n";
import {
  dispatch,
  type IndexedProjectDto,
  type RunningServiceSummaryDto,
} from "../services/bridge";
import TipBanner from "../shell/TipBanner";
import { Badge, Button, EmptyHint, Field, Panel, PanelHeader } from "../shell/primitives";
import { formatHumanErrorText, humanizeError } from "../utils/errorHumanizer";
import { ComposeAddresses, ComposeStatus } from "./ComposeRuntime";
import ServersView from "./ServersView";

export interface BasePresetDto {
  preset_id: string;
  name: string;
  base_image: string;
  default_port: number;
  stack_summary: string;
  sidecars: string[];
}

export interface RemoteServerDto {
  server_id: string;
  name: string;
  host: string;
  port: number;
  ssh_user: string;
  runtime_kind: string;
  status: string;
}

export interface ContainerDeleteImpactDto {
  can_delete_directly?: boolean;
  associated_app_id?: string | null;
  associated_project_id?: string | null;
  retained_volumes?: string[];
  reason?: string | null;
}

export interface ManagedContainerDto {
  container_id: string;
  name: string;
  target_kind: string;
  server_id?: string | null;
  server_name?: string | null;
  base_preset: string;
  image: string;
  binding_kind: string;
  git_url?: string | null;
  project_id?: string | null;
  project_dir?: string | null;
  app_id?: string | null;
  deployment_id?: string | null;
  env_stage?: string | null;
  host_port: number;
  container_port: number;
  status: string;
  runtime_driver: string;
  tunnel_domain?: string | null;
  created_at: string;
  engine_container_id?: string | null;
  delete_impact?: ContainerDeleteImpactDto | null;
  workspace_id?: string | null;
  workspace_type?: string | null;
  origin_workspace_id?: string | null;
  origin_kind?: string | null;
  owner_member_id?: string | null;
  shared_to_workspace_id?: string | null;
  runtime_binding_id?: string | null;
  runtime_binding_status?: string | null;
  runtime_binding_reason?: string | null;
  runtime_binding_expires_at?: string | null;
  runtime_binding_project_id?: string | null;
  runtime_binding_revision?: number | null;
}

interface DetectedAgentChoice {
  id: string;
  label: string;
}

interface ContainerActionErrorState {
  containerId: string;
  action: string;
  summary: string;
  unchangedNote: string;
  nextStep: string;
  technicalDetail: string;
}

interface PendingContainerRisk {
  risk: RiskLevel;
  title: string;
  summary: string;
  impacts: RiskConfirmImpactItem[];
  rollbackNote?: string;
  confirmLabel: string;
  run: () => Promise<void> | void;
}

interface Props {
  projects?: readonly IndexedProjectDto[];
  activeProjectDir?: string;
  activeWorkspace?: FadeWorkspaceDto | null;
  focusId?: string | null;
  refreshToken?: number;
  dockerStatus?: HardwareReport_Serialize["docker_status"] | null;
  initialTab?: "containers" | "servers";
  onCreateProject?: () => void;
  onOpenEngineSettings?: () => void;
  onOpenServers?: () => void;
  onGoServers?: () => void;
  runningServices?: readonly RunningServiceSummaryDto[];
  stoppingServices?: boolean;
  servicesNotice?: string | null;
  servicesError?: string | null;
  onStopAllServices?: () => void;
  onSelectProjectDir?: (dir: string) => void;
}

export default function ContainersView({
  projects = [],
  activeProjectDir = "",
  activeWorkspace = null,
  focusId = null,
  refreshToken = 0,
  dockerStatus = null,
  initialTab = "containers",
  onCreateProject,
  onOpenEngineSettings,
  onOpenServers,
  onGoServers,
  runningServices = [],
  stoppingServices = false,
  servicesNotice = null,
  servicesError = null,
  onStopAllServices = () => {},
  onSelectProjectDir = () => {},
}: Props) {
  const { t, lang } = useI18n();
  const [activeTab, setActiveTab] = useState<"containers" | "servers">(initialTab);
  useEffect(() => {
    setActiveTab(initialTab);
  }, [initialTab]);
  const openServers = () => {
    setActiveTab("servers");
    onOpenServers?.();
    onGoServers?.();
  };
  const availableProjects = projects.filter((project) => project.exists_on_disk);
  const engineStatus = !dockerStatus
    ? "runtimeUnknown"
    : dockerStatus.daemon_reachable
      ? "dockerStatusReadyBadge"
      : dockerStatus.cli_available
        ? "dockerStatusStoppedBadge"
        : "dockerStatusMissingBadge";
  const [presets, setPresets] = useState<BasePresetDto[]>([]);
  const [servers, setServers] = useState<RemoteServerDto[]>([]);
  const [containers, setContainers] = useState<ManagedContainerDto[]>([]);
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [actionInFlight, setActionInFlight] = useState<Record<string, string | null>>({});
  const [lastCheckedAt, setLastCheckedAt] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<string | null>(null);
  const [actionError, setActionError] = useState<ContainerActionErrorState | null>(null);
  const [pendingRisk, setPendingRisk] = useState<PendingContainerRisk | null>(null);
  const [highlightedContainerId, setHighlightedContainerId] = useState<string | null>(focusId);
  const [tunnelTargetContainer, setTunnelTargetContainer] = useState<ManagedContainerDto | null>(null);

  useEffect(() => {
    if (focusId) setHighlightedContainerId(focusId);
  }, [focusId]);

  useEffect(() => {
    if (typeof window === "undefined") return;
    const onFocusObj = (ev: Event) => {
      const detail = (ev as CustomEvent<{ stableId?: string; view?: string }>).detail;
      if (detail?.stableId && (!detail.view || detail.view === "containers")) {
        setHighlightedContainerId(detail.stableId);
      }
    };
    window.addEventListener("wpmmcc:focus-workspace-object", onFocusObj);
    return () => window.removeEventListener("wpmmcc:focus-workspace-object", onFocusObj);
  }, []);

  // C04: Real search + host / status / app filters
  const [searchQuery, setSearchQuery] = useState("");
  const [hostFilter, setHostFilter] = useState("all");
  const [statusFilter, setStatusFilter] = useState("all");
  const [appFilter, setAppFilter] = useState("all");
  const [knownAppIds, setKnownAppIds] = useState<string[]>([]);
  const listSeqRef = useRef(0);

  // U08: Real detected Agent selector (zero hardcoded agent ID)
  const [detectedAgents, setDetectedAgents] = useState<DetectedAgentChoice[]>([]);
  const [opsAgentId, setOpsAgentId] = useState("");
  const [opsTodoOnly, setOpsTodoOnly] = useState(false);
  const [connectedChannels, setConnectedChannels] = useState<FadeWorkspaceDto[]>([]);
  const [joinTargetChannelId, setJoinTargetChannelId] = useState("");

  const [name, setName] = useState("app-dev-ctr");
  const [targetKind, setTargetKind] = useState<"local" | "remote">("local");
  const [serverId, setServerId] = useState("");
  const [basePreset, setBasePreset] = useState("node-ts");
  const [bindingKind, setBindingKind] = useState<"project_env" | "git_repo">("project_env");
  const [selectedProjectId, setSelectedProjectId] = useState("");
  const [envStage, setEnvStage] = useState<"dev" | "test" | "prod">("dev");
  const [gitUrl, setGitUrl] = useState("https://github.com/vercel/next.js");

  const loadMetadata = useCallback(async () => {
    const [pRes, sRes, agRes, wsReport] = await Promise.all([
      dispatch(null, { command: "container_presets_list" }).catch(() => null),
      dispatch(null, { command: "server_list" }).catch(() => null),
      dispatch(null, { command: "agent_scan" }).catch(() => null),
      fetchFadeWorkspaces().catch(() => null),
    ]);
    if (wsReport && Array.isArray(wsReport.workspaces)) {
      const orgs = wsReport.workspaces.filter(
        (w) => w.workspace_type === "organization" && w.connection_state === "active_online"
      );
      setConnectedChannels(orgs);
      setJoinTargetChannelId((prev) => {
        if (prev && orgs.some((o) => o.workspace_id === prev)) return prev;
        if (
          activeWorkspace?.workspace_type === "organization" &&
          orgs.some((o) => o.workspace_id === activeWorkspace.workspace_id)
        ) {
          return activeWorkspace.workspace_id;
        }
        return orgs[0]?.workspace_id ?? "";
      });
    }
    if (pRes?.ok && pRes.data && Array.isArray((pRes.data as Record<string, unknown>).presets)) {
      setPresets((pRes.data as { presets: BasePresetDto[] }).presets);
    }
    if (sRes?.ok && sRes.data && Array.isArray((sRes.data as Record<string, unknown>).servers)) {
      const list = (sRes.data as { servers: RemoteServerDto[] }).servers;
      setServers(list);
      setServerId((prev) => prev || list[0]?.server_id || "");
    }
    if (agRes?.ok && agRes.data) {
      const raw = Array.isArray((agRes.data as { adapters?: unknown[] }).adapters)
        ? ((agRes.data as { adapters: Array<Record<string, unknown>> }).adapters)
        : Array.isArray(agRes.data)
          ? (agRes.data as Array<Record<string, unknown>>)
          : [];
      const found: DetectedAgentChoice[] = [];
      const seen = new Set<string>();
      for (const ag of raw) {
        const id = String(ag.agent_id ?? ag.id ?? "").trim();
        if (!id || id === "wpmmcc-mock-agent" || seen.has(id)) continue;
        const isReady =
          ag.detected === true ||
          ag.status === "connected_healthy" ||
          ag.status === "detected_not_configured";
        if (!isReady) continue;
        seen.add(id);
        found.push({ id, label: String(ag.display_name ?? ag.name ?? id) });
      }
      setDetectedAgents(found);
      setOpsAgentId((prev) => (prev && found.some((a) => a.id === prev) ? prev : found[0]?.id ?? ""));
    }
  }, []);

  const loadContainers = useCallback(async () => {
    const seq = ++listSeqRef.current;
    setLoading(true);
    try {
      const serverParam =
        hostFilter === "all" || hostFilter === "local" ? null : hostFilter;
      const cRes = await dispatch(null, {
        command: "container_list",
        params: {
          server_id: serverParam,
          project_id: null,
          query: searchQuery.trim() || null,
          status: statusFilter === "all" ? null : statusFilter,
          app_id: appFilter === "all" ? null : appFilter,
        },
      });
      if (seq !== listSeqRef.current) return;
      if (cRes.ok && cRes.data && Array.isArray((cRes.data as Record<string, unknown>).containers)) {
        let rows = (cRes.data as { containers: ManagedContainerDto[] }).containers;
        if (hostFilter === "local") {
          rows = rows.filter((r) => r.target_kind === "local");
        }
        setContainers(rows);
        setLastCheckedAt(new Date().toISOString());
        const discoveredApps = Array.from(
          new Set(rows.map((r) => r.app_id).filter((id): id is string => Boolean(id)))
        );
        if (discoveredApps.length > 0) {
          setKnownAppIds((prev) => Array.from(new Set([...prev, ...discoveredApps])));
        }
      } else if (!cRes.ok) {
        const h = humanizeError(cRes.error, lang);
        setActionError({
          containerId: "",
          action: "list",
          summary: h.summary,
          unchangedNote: h.unchangedNote,
          nextStep: h.nextStep,
          technicalDetail: h.technicalDetail,
        });
      }
    } finally {
      if (seq === listSeqRef.current) {
        setLoading(false);
      }
    }
  }, [appFilter, hostFilter, lang, searchQuery, statusFilter]);

  const loadAll = useCallback(async () => {
    await Promise.all([loadMetadata(), loadContainers()]);
  }, [loadContainers, loadMetadata]);

  useEffect(() => {
    void loadMetadata();
  }, [loadMetadata, refreshToken]);

  useEffect(() => {
    const delayMs = searchQuery.trim() ? 280 : 0;
    const timer = window.setTimeout(() => {
      void loadContainers();
    }, delayMs);
    return () => window.clearTimeout(timer);
  }, [loadContainers, refreshToken, searchQuery]);

  useEffect(() => {
    if (!selectedProjectId && projects[0]) {
      setSelectedProjectId(projects[0].project_id);
    }
  }, [projects, selectedProjectId]);

  const handleCreate = async () => {
    if (!name.trim()) return;
    setBusy(true);
    setFeedback(null);
    setActionError(null);
    try {
      const proj = projects.find((p) => p.project_id === selectedProjectId);
      const res = await dispatch(null, {
        command: "container_create",
        params: {
          name: name.trim(),
          target_kind: targetKind,
          server_id: targetKind === "remote" ? serverId || null : null,
          base_preset: basePreset,
          binding_kind: bindingKind,
          git_url: bindingKind === "git_repo" ? gitUrl.trim() : null,
          project_id:
            bindingKind === "project_env"
              ? (proj?.project_id ?? (selectedProjectId || null))
              : null,
          project_dir: bindingKind === "project_env" ? (proj?.root_path ?? null) : null,
          env_stage: bindingKind === "project_env" ? envStage : null,
          host_port: null,
          container_port: null,
          compose_yaml: null,
        },
      });
      if (!res.ok) {
        setFeedback(formatHumanErrorText(res.error, lang));
      } else {
        setFeedback(t("v2ContainerCreatedMsg"));
        await loadContainers();
      }
    } finally {
      setBusy(false);
    }
  };

  const executeContainerAction = async (containerId: string, action: string) => {
    setActionInFlight((prev) => ({ ...prev, [containerId]: action }));
    setFeedback(null);
    setActionError(null);
    try {
      const res = await dispatch(null, {
        command: "container_action",
        params: { container_id: containerId, action },
      });
      if (!res.ok) {
        const h = humanizeError(res.error, lang);
        setActionError({
          containerId,
          action,
          summary: h.summary,
          unchangedNote: h.unchangedNote,
          nextStep: h.nextStep,
          technicalDetail: h.technicalDetail,
        });
        return;
      }
      setFeedback(t("ctrOpsActionSucceeded", { id: containerId, action }));
      await loadContainers();
    } finally {
      setActionInFlight((prev) => ({ ...prev, [containerId]: null }));
    }
  };

  const handleAction = async (c: ManagedContainerDto, action: string) => {
    if (action === "remove") {
      const impact = c.delete_impact;
      const retainedVols = impact?.retained_volumes ?? [];
      setPendingRisk({
        risk: "high",
        title: t("ctrOpsDeleteConfirmTitle"),
        summary:
          impact?.can_delete_directly === false
            ? t("ctrOpsDeleteLinkedSummary", {
                name: c.name,
                appId: impact.associated_app_id ?? c.app_id ?? "-",
              })
            : t("ctrOpsDeleteSingleSummary", { name: c.name }),
        impacts: [
          { label: t("ctrOpsImpactContainerId"), value: c.container_id },
          { label: t("ctrOpsImpactCount"), value: "1" },
          {
            label: t("ctrOpsImpactLinkedAppProject"),
            value: `${impact?.associated_app_id ?? c.app_id ?? "-"} / ${impact?.associated_project_id ?? c.project_id ?? "-"}`,
          },
          {
            label: t("ctrOpsImpactRetainedVolumes"),
            value:
              retainedVols.length > 0
                ? retainedVols.join(", ")
                : t("ctrOpsImpactRetainedVolumesDefault"),
          },
          ...(impact?.reason
            ? [{ label: t("ctrOpsImpactNote"), value: impact.reason }]
            : []),
        ],
        rollbackNote: t("ctrOpsDeleteRollbackNote"),
        confirmLabel: t("ctrOpsDeleteConfirmBtn"),
        run: () => executeContainerAction(c.container_id, "remove"),
      });
      return;
    }
    await executeContainerAction(c.container_id, action);
  };

  const handleContainerAgentOps = async (c: ManagedContainerDto) => {
    const useTodoOnly = opsTodoOnly || detectedAgents.length === 0;
    const chosenAgent = useTodoOnly ? "unassigned" : opsAgentId || detectedAgents[0]?.id || "";
    if (!useTodoOnly && !chosenAgent) {
      setFeedback(t("ctrOpsNoAgentDetectedMsg"));
      return;
    }

    setActionInFlight((prev) => ({ ...prev, [c.container_id]: "agent_ops" }));
    setFeedback(null);
    setActionError(null);
    try {
      const assignRes = await dispatch(null, {
        command: "ade_task_assign",
        params: {
          scope_kind: "container",
          target_project_dir: null,
          app_id: c.app_id ?? null,
          deployment_id: c.deployment_id ?? null,
          lifecycle_mode: "stateless_followup",
          item_kind: "container_ops",
          item_id: `CTR-OPS-${c.container_id}`,
          title: t("ctrOpsInspectTaskTitle", { name: c.name }),
          assigned_agent_id: chosenAgent,
          container_id: c.container_id,
          env_stage: c.env_stage ?? "prod",
          execution_rules: t("ctrOpsInspectTaskRules"),
          status: null,
          follow_up_message: null,
        },
      });
      if (!assignRes.ok || !assignRes.data) {
        setFeedback(formatHumanErrorText(assignRes.error, lang));
        return;
      }
      const aid =
        (
          assignRes.data as {
            assignment?: { assignment_id?: string };
          }
        ).assignment?.assignment_id ?? "";
      if (!aid) return;

      if (useTodoOnly) {
        setFeedback(t("ctrOpsTodoCreatedMsg", { name: c.name }));
        return;
      }

      const execRes = await dispatch(null, {
        command: "ade_task_execute",
        params: {
          assignment_id: aid,
          simulate_quota_failover: false,
          bound_skill_ids: null,
        },
      });
      if (execRes.ok) {
        const round = ((execRes.data ?? {}) as { round?: number }).round ?? 1;
        setFeedback(t("v2ContainerAgentOpsDone", { round }));
      } else {
        setFeedback(formatHumanErrorText(execRes.error, lang));
      }
    } finally {
      setActionInFlight((prev) => ({ ...prev, [c.container_id]: null }));
    }
  };

  const handleJoinChannelUsage = async (c: ManagedContainerDto) => {
    setActionError(null);
    setFeedback(null);
    if (c.target_kind !== "local") {
      setFeedback(t("containersJoinChannelUnsupported"));
      return;
    }
    const targetWsId =
      (activeWorkspace?.workspace_type === "organization"
        ? activeWorkspace.workspace_id
        : "") ||
      joinTargetChannelId ||
      connectedChannels[0]?.workspace_id ||
      "";
    if (!targetWsId) {
      setFeedback(t("containersJoinChannelNoChannelsHint"));
      return;
    }
    setActionInFlight((prev) => ({ ...prev, [c.container_id]: "join_channel" }));
    try {
      const res = await dispatch(null, {
        command: "fade_container_join_channel",
        params: {
          local_workspace_id: PERSONAL_WORKSPACE_ID,
          container_id: c.container_id,
          channel_workspace_id: targetWsId,
        },
      } as unknown as Parameters<typeof dispatch>[1]);
      if (!res.ok) {
        const h = humanizeError(res.error, lang);
        setActionError({
          containerId: c.container_id,
          action: "join_channel",
          summary: h.summary,
          unchangedNote: h.unchangedNote,
          nextStep: h.nextStep,
          technicalDetail: h.technicalDetail,
        });
        return;
      }
      setFeedback(t("containersJoinChannelRequested"));
      await loadContainers();
    } finally {
      setActionInFlight((prev) => ({ ...prev, [c.container_id]: null }));
    }
  };

  const handleLeaveChannelUsage = async (c: ManagedContainerDto) => {
    const targetWsId = c.shared_to_workspace_id ?? "";
    if (!targetWsId) return;
    setActionError(null);
    setFeedback(null);
    setActionInFlight((prev) => ({ ...prev, [c.container_id]: "leave_channel" }));
    try {
      const res = await dispatch(null, {
        command: "fade_container_leave_channel",
        params: {
          local_workspace_id: PERSONAL_WORKSPACE_ID,
          container_id: c.container_id,
          channel_workspace_id: targetWsId,
        },
      } as unknown as Parameters<typeof dispatch>[1]);
      if (!res.ok) {
        const h = humanizeError(res.error, lang);
        setActionError({
          containerId: c.container_id,
          action: "leave_channel",
          summary: h.summary,
          unchangedNote: h.unchangedNote,
          nextStep: h.nextStep,
          technicalDetail: h.technicalDetail,
        });
        return;
      }
      setFeedback(t("containersLeaveChannelDone"));
      await loadContainers();
    } finally {
      setActionInFlight((prev) => ({ ...prev, [c.container_id]: null }));
    }
  };

  const handleStopAll = () => {
    const svcSummary = runningServices
      .slice(0, 6)
      .map((s) => `${s.project_name}/${s.service_id}`)
      .join(", ");
    setPendingRisk({
      risk: "high",
      title: t("ctrOpsStopAllTitle"),
      summary: t("containersStopAllConfirm"),
      impacts: [
        { label: t("ctrOpsStopAllCountLabel"), value: String(runningServices.length) },
        {
          label: t("ctrOpsStopAllTargetsLabel"),
          value:
            runningServices.length > 6
              ? `${svcSummary} ... (+${runningServices.length - 6})`
              : svcSummary || "-",
        },
        {
          label: t("ctrOpsStopAllDataImpactLabel"),
          value: t("ctrOpsStopAllDataImpactVal"),
        },
      ],
      rollbackNote: t("ctrOpsStopAllRollbackNote"),
      confirmLabel: t("ctrOpsStopAllConfirmBtn"),
      run: () => {
        onStopAllServices();
      },
    });
  };

  return (
    <div className="mx-auto max-w-6xl space-y-4" data-testid="containers-workbench">
      <TipBanner id="containers">{t("tipContainers")}</TipBanner>

      <div
        data-testid="containers-tabs"
        role="tablist"
        aria-label={t("containersTabsAria")}
        className="flex flex-wrap gap-2 rounded-xl border border-ink-200 bg-white p-2"
      >
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === "containers"}
          data-testid="containers-tab-containers"
          onClick={() => setActiveTab("containers")}
          className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold transition ${
            activeTab === "containers"
              ? "bg-ink-900 text-white"
              : "bg-ink-50 text-ink-700 hover:bg-ink-100"
          }`}
        >
          <Container className="h-3.5 w-3.5" />
          <span>{t("shellActivityShortContainers")}</span>
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === "servers"}
          data-testid="containers-tab-servers"
          onClick={() => setActiveTab("servers")}
          className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold transition ${
            activeTab === "servers"
              ? "bg-ink-900 text-white"
              : "bg-ink-50 text-ink-700 hover:bg-ink-100"
          }`}
        >
          <Server className="h-3.5 w-3.5" />
          <span>{t("shellActivityShortServers")}</span>
        </button>
      </div>

      {activeTab === "servers" && (
        <div data-testid="containers-servers-tab">
          <ServersView
            projectDir={activeProjectDir}
            refreshToken={refreshToken}
            activeWorkspace={activeWorkspace}
            focusId={focusId}
            onGoContainers={() => setActiveTab("containers")}
          />
        </div>
      )}

      {activeTab === "containers" && (
      <>
      <Panel>
        <PanelHeader
          title={t("containersManageEnvsTitle")}
          desc={t("containersManageEnvsDesc")}
          action={
            <Badge tone={dockerStatus?.daemon_reachable ? "good" : "neutral"}>
              {t(engineStatus)}
            </Badge>
          }
        />
        <div className="flex flex-wrap items-center gap-2 p-4">
          {availableProjects.length > 0 ? (
            <label className="flex items-center gap-2 text-xs">
              {t("containersOpenProjectEnv")}
              <select
                value=""
                onChange={(event) => {
                  if (event.target.value) onSelectProjectDir(event.target.value);
                }}
                className="max-w-64 rounded-md border border-ink-200 px-2 py-1"
              >
                <option value="" disabled>{t("containersChooseProject")}</option>
                {availableProjects.map((project) => (
                  <option key={project.project_id} value={project.root_path}>
                    {project.name}
                  </option>
                ))}
              </select>
            </label>
          ) : (
            <p className="text-xs text-ink-600">{t("containersNoIndexedProject")}</p>
          )}
          {onCreateProject && (
            <Button size="sm" onClick={onCreateProject}>
              {t("containersCreateProject")}
            </Button>
          )}
          {onOpenEngineSettings && (
            <Button size="sm" variant="secondary" onClick={onOpenEngineSettings}>
              {t("machineTabDocker")}
            </Button>
          )}
          <Button size="sm" variant="secondary" onClick={openServers}>
            {t("containersOpenRemoteTargets")}
          </Button>
        </div>
      </Panel>
      <p className="px-1 text-[11px] text-slate-600" data-testid="containers-demo-hint">
        {t("containersStopDemoHint")}
      </p>

      <Panel>
        <PanelHeader
          title={t("v2ContainersTitle")}
          desc={t("v2ContainersDesc")}
          action={
            <div className="flex items-center gap-2">
              <Button size="sm" variant="secondary" onClick={openServers}>
                <Server className="h-3.5 w-3.5" />
                <span>{t("v2ManageRemoteServersBtn")}</span>
              </Button>
              <Button
                size="sm"
                variant="secondary"
                disabled={loading}
                onClick={() => void loadAll()}
              >
                <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
                <span>{t("v2RefreshBtn")}</span>
              </Button>
            </div>
          }
        />
        <div className="grid gap-3 px-4 py-4 md:grid-cols-3">
          <Field label={t("v2ContainerNameLabel")}>
            <input
              type="text"
              value={name}
              onChange={(e) => setName(e.target.value)}
              className="w-full rounded-lg border border-ink-200 px-3 py-1.5 text-xs"
            />
          </Field>

          <Field label={t("v2ContainerHostKindLabel")}>
            <select
              value={targetKind}
              onChange={(e) => setTargetKind(e.target.value === "remote" ? "remote" : "local")}
              className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 text-xs"
            >
              <option value="local">{t("v2ContainerLocalOpt")}</option>
              <option value="remote">{t("v2ContainerRemoteOpt")}</option>
            </select>
          </Field>

          {targetKind === "remote" ? (
            <Field label={t("v2ContainerRemoteServerLabel")}>
              <select
                value={serverId}
                onChange={(e) => setServerId(e.target.value)}
                className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 text-xs"
              >
                {servers.length === 0 && <option value="">{t("v2NoServersConfigured")}</option>}
                {servers.map((s) => (
                  <option key={s.server_id} value={s.server_id}>
                    {s.name} ({s.host}:{s.port})
                  </option>
                ))}
              </select>
            </Field>
          ) : (
            <Field label={t("v2ContainerBasePresetLabel")}>
              <select
                value={basePreset}
                onChange={(e) => setBasePreset(e.target.value)}
                className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 text-xs"
              >
                {presets.map((p) => (
                  <option key={p.preset_id} value={p.preset_id}>
                    {p.name}
                  </option>
                ))}
                {presets.length === 0 && (
                  <>
                    <option value="node-ts">Node.js 22 + TypeScript</option>
                    <option value="python-ai">Python 3.12 + AI</option>
                    <option value="web-fullstack">Web Fullstack + Postgres + Redis</option>
                    <option value="rust-go">Rust + Go Cloud</option>
                    <option value="php-caddy">PHP 8.3 + Caddy</option>
                    <option value="clean-linux">Clean Debian 12 Linux</option>
                  </>
                )}
              </select>
            </Field>
          )}

          {targetKind === "remote" && (
            <Field label={t("v2ContainerBasePresetLabel")}>
              <select
                value={basePreset}
                onChange={(e) => setBasePreset(e.target.value)}
                className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 text-xs"
              >
                {presets.map((p) => (
                  <option key={p.preset_id} value={p.preset_id}>
                    {p.name}
                  </option>
                ))}
              </select>
            </Field>
          )}

          <Field label={t("v2ContainerBindingKindLabel")}>
            <select
              value={bindingKind}
              onChange={(e) =>
                setBindingKind(e.target.value === "git_repo" ? "git_repo" : "project_env")
              }
              className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 text-xs"
            >
              <option value="project_env">{t("v2BindProjectEnvOpt")}</option>
              <option value="git_repo">{t("v2BindGitRepoOpt")}</option>
            </select>
          </Field>

          {bindingKind === "project_env" ? (
            <>
              <Field label={t("v2TargetProjectLabel")}>
                <select
                  value={selectedProjectId}
                  onChange={(e) => setSelectedProjectId(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 text-xs"
                >
                  <option value="proj_default">{t("v2DefaultWorkspaceOpt")}</option>
                  {projects.map((p) => (
                    <option key={p.project_id} value={p.project_id}>
                      {p.name}
                    </option>
                  ))}
                </select>
              </Field>
              <Field label={t("v2EnvStageLabel")}>
                <select
                  value={envStage}
                  onChange={(e) => setEnvStage(e.target.value as "dev" | "test" | "prod")}
                  className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 text-xs"
                >
                  <option value="dev">{t("v2EnvStageDev")}</option>
                  <option value="test">{t("v2EnvStageTest")}</option>
                  <option value="prod">{t("v2EnvStageProd")}</option>
                </select>
              </Field>
            </>
          ) : (
            <Field label={t("v2GitRepoUrlLabel")}>
              <input
                type="text"
                value={gitUrl}
                onChange={(e) => setGitUrl(e.target.value)}
                className="w-full rounded-lg border border-ink-200 px-3 py-1.5 text-xs"
              />
            </Field>
          )}
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-ink-100 px-4 py-3">
          <div className="flex items-center gap-1.5 text-xs text-ink-600">
            <ShieldCheck className="h-4 w-4 text-emerald-600" />
            <span>{t("v2ContainerSecurityHint")}</span>
          </div>
          <Button size="sm" disabled={busy} onClick={() => void handleCreate()}>
            <Plus className="h-3.5 w-3.5" />
            <span>{t("v2CreateContainerBtn")}</span>
          </Button>
        </div>

        {feedback && (
          <div className="mx-4 mb-4 rounded-lg border border-ink-200 bg-ink-50 px-3 py-2 text-xs text-ink-800">
            {feedback}
          </div>
        )}
      </Panel>

      <Panel>
        <PanelHeader
          title={t("v2ContainerListTitle")}
          desc={
            <span>
              {t("v2ContainerListDesc", { count: containers.length })}
              {lastCheckedAt ? ` · ${t("ctrOpsLastCheckedLabel")}: ${lastCheckedAt.slice(11, 19)}` : ""}
            </span>
          }
          action={
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <Bot className="h-3.5 w-3.5 text-accent" />
              {detectedAgents.length > 0 ? (
                <select
                  data-testid="containers-ops-agent-select"
                  value={opsTodoOnly ? "__todo_only__" : opsAgentId}
                  onChange={(e) => {
                    if (e.target.value === "__todo_only__") {
                      setOpsTodoOnly(true);
                    } else {
                      setOpsTodoOnly(false);
                      setOpsAgentId(e.target.value);
                    }
                  }}
                  className="rounded-lg border border-ink-200 bg-white px-2 py-1 text-xs"
                >
                  {detectedAgents.map((ag) => (
                    <option key={ag.id} value={ag.id}>
                      {ag.label}
                    </option>
                  ))}
                  <option value="__todo_only__">
                    {t("ctrOpsCreateTodoOnlyOpt")}
                  </option>
                </select>
              ) : (
                <div className="flex items-center gap-1.5">
                  <Button
                    size="sm"
                    variant="secondary"
                    data-testid="containers-ops-todo-only-btn"
                    onClick={() => setOpsTodoOnly(true)}
                  >
                    <span>{t("ctrOpsTodoOnlyShortBtn")}</span>
                  </Button>
                  <Button
                    size="sm"
                    variant="ghost"
                    data-testid="containers-connect-agent-btn"
                    onClick={() => {
                      if (typeof window !== "undefined") {
                        window.dispatchEvent(
                          new CustomEvent("wpmmcc:navigate-global", { detail: { view: "agents" } })
                        );
                      }
                    }}
                  >
                    <span>{t("ctrOpsConnectAgentBtn")}</span>
                  </Button>
                </div>
              )}
            </div>
          }
        />

        {/* C04: Container Search & Filter Bar */}
        <div
          data-testid="containers-filter-bar"
          className="flex flex-wrap items-center gap-2 border-b border-ink-100 bg-ink-50/40 px-4 py-2.5 text-xs"
        >
          <div className="relative min-w-[200px] flex-1">
            <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-ink-400" />
            <input
              type="text"
              data-testid="containers-search-input"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder={t("ctrOpsSearchPlaceholder")}
              className="w-full rounded-lg border border-ink-200 bg-white py-1.5 pl-8 pr-3 text-xs"
            />
          </div>
          <select
            data-testid="containers-host-filter"
            aria-label={t("ctrOpsAllHostsOpt")}
            value={hostFilter}
            onChange={(e) => setHostFilter(e.target.value)}
            className="rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs"
          >
            <option value="all">{t("ctrOpsAllHostsOpt")}</option>
            <option value="local">{t("v2ContainerLocalBadge")}</option>
            {servers.map((s) => (
              <option key={s.server_id} value={s.server_id}>
                {s.name} ({s.host})
              </option>
            ))}
          </select>
          <select
            data-testid="containers-status-filter"
            aria-label={t("ctrOpsAllStatusesOpt")}
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs"
          >
            <option value="all">{t("ctrOpsAllStatusesOpt")}</option>
            <option value="running">{t("ctrOpsStatusRunningOpt")}</option>
            <option value="stopped">{t("ctrOpsStatusStoppedOpt")}</option>
            <option value="degraded">{t("ctrOpsStatusDegradedOpt")}</option>
            <option value="engine_unavailable">{t("ctrOpsStatusEngineUnavailableOpt")}</option>
            <option value="unreachable">{t("ctrOpsStatusUnreachableOpt")}</option>
          </select>
          <select
            data-testid="containers-app-filter"
            aria-label={t("ctrOpsAllAppsOpt")}
            value={appFilter}
            onChange={(e) => setAppFilter(e.target.value)}
            className="rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 font-mono text-xs"
          >
            <option value="all">{t("ctrOpsAllAppsOpt")}</option>
            {knownAppIds.map((aid) => (
              <option key={aid} value={aid}>
                {aid}
              </option>
            ))}
          </select>
          {connectedChannels.length > 0 && activeWorkspace?.workspace_type !== "organization" && (
            <label className="inline-flex items-center gap-1.5 text-[11px] text-ink-600">
              <span>{t("containersJoinChannelSelectLabel")}</span>
              <select
                data-testid="containers-join-channel-select"
                aria-label={t("containersJoinChannelSelectLabel")}
                value={joinTargetChannelId}
                onChange={(e) => setJoinTargetChannelId(e.target.value)}
                className="rounded-lg border border-ink-200 bg-white px-2 py-1 text-xs text-ink-900"
              >
                {connectedChannels.map((ch) => (
                  <option key={ch.workspace_id} value={ch.workspace_id}>
                    {ch.display_name}
                  </option>
                ))}
              </select>
            </label>
          )}
        </div>

        {actionError && (
          <div
            data-testid="containers-action-error"
            role="alert"
            className="mx-4 mt-3 flex flex-wrap items-start justify-between gap-2 rounded-xl border border-rose-200 bg-rose-50 px-3.5 py-2.5 text-xs text-rose-900"
          >
            <div className="space-y-1">
              <div className="flex items-center gap-1.5 font-semibold">
                <AlertTriangle className="h-4 w-4 shrink-0 text-rose-600" />
                <span>{actionError.summary}</span>
              </div>
              <p className="text-[11px] text-rose-800">
                {`${actionError.unchangedNote} ${actionError.nextStep}`}
              </p>
              <details className="text-[11px] text-rose-700">
                <summary className="cursor-pointer select-none">
                  {t("ctrOpsTechDetailSummary")}
                </summary>
                <div className="mt-1 break-all font-mono text-[10px]">
                  {actionError.technicalDetail}
                </div>
              </details>
            </div>
            <Button
              size="sm"
              variant="secondary"
              data-testid="containers-action-retry-btn"
              onClick={() => {
                if (actionError.containerId && actionError.action !== "list") {
                  void executeContainerAction(actionError.containerId, actionError.action);
                } else {
                  void loadContainers();
                }
              }}
            >
              <RotateCcw className="h-3.5 w-3.5" />
              <span>{t("ctrOpsRetryBtn")}</span>
            </Button>
          </div>
        )}

        <div className="divide-y divide-ink-100">
          {containers.length === 0 ? (
            <div className="px-4 py-6 text-center text-xs text-ink-500">
              {t("v2ContainerEmptyHint")}
            </div>
          ) : (
            containers.map((c) => {
              const rowAction = actionInFlight[c.container_id] ?? null;
              const rowBusy = busy || rowAction !== null;
              return (
              <div
                key={c.container_id}
                data-testid={`container-row-${c.container_id}`}
                className={`flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-xs ${
                  highlightedContainerId === c.container_id ? "bg-accent-soft/30" : ""
                }`}
              >
                <div className="min-w-0 flex-1 space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <Container className="h-4 w-4 text-accent" />
                    <span className="font-semibold text-ink-900">{c.name}</span>
                    <Badge tone={c.status === "running" ? "good" : "neutral"}>
                      {rowAction ? `${rowAction}...` : c.status}
                    </Badge>
                    <Badge tone={c.target_kind === "remote" ? "warn" : "neutral"}>
                      {c.target_kind === "remote"
                        ? `${t("v2ContainerRemoteBadge")}: ${c.server_name ?? c.server_id ?? "-"}`
                        : t("v2ContainerLocalBadge")}
                    </Badge>
                    {c.binding_kind === "app_deployment" && (
                      <Badge tone="accent">{`${t("v2BindAppDeployBadge")}: ${c.app_id ?? "-"}`}</Badge>
                    )}
                    {c.env_stage && (
                      <Badge tone="neutral">{`${t("v2EnvBadgePrefix")}: ${c.env_stage}`}</Badge>
                    )}
                    {c.tunnel_domain && (
                      <Badge tone="good">
                        <Globe className="h-3 w-3" />
                        <span>{`https://${c.tunnel_domain}`}</span>
                      </Badge>
                    )}
                    {(() => {
                      const originKind = (c.origin_kind ?? "").toLowerCase();
                      const isJoined =
                        Boolean(c.shared_to_workspace_id) ||
                        originKind.includes("join") ||
                        originKind.includes("share") ||
                        originKind === "local_shared";
                      const isChannel =
                        !isJoined &&
                        (c.workspace_type === "organization" ||
                          originKind.includes("channel") ||
                          Boolean(c.workspace_id && c.workspace_id === activeWorkspace?.workspace_id && activeWorkspace?.workspace_type === "organization"));
                      const badgeTone = isJoined ? "good" : isChannel ? "accent" : "neutral";
                      const label = isJoined
                        ? t("containersWorkspaceJoined")
                        : isChannel
                          ? t("containersWorkspaceChannel")
                          : t("containersWorkspacePersonal");
                      return (
                        <Badge tone={badgeTone}>
                          <span data-testid={`container-workspace-badge-${c.container_id}`}>
                            {label}
                          </span>
                        </Badge>
                      );
                    })()}
                    {(c.runtime_binding_id || c.runtime_binding_status) && (
                      <Badge
                        tone={
                          c.runtime_binding_status === "active" ||
                          c.runtime_binding_status === "running"
                            ? "good"
                            : "warn"
                        }
                      >
                        <span data-testid={`container-runtime-binding-${c.container_id}`}>
                          {`${t("containersRuntimeBindingLabel")}: ${
                            c.runtime_binding_status ?? "bound"
                          }`}
                          {c.runtime_binding_revision != null
                            ? ` · ${t("containersRuntimeBindingRevision")} ${c.runtime_binding_revision}`
                            : ""}
                          {c.runtime_binding_expires_at
                            ? ` · ${t("containersRuntimeBindingExpires")} ${c.runtime_binding_expires_at}`
                            : ""}
                        </span>
                      </Badge>
                    )}
                  </div>
                  {c.runtime_binding_reason && (
                    <div
                      data-testid={`container-runtime-binding-reason-${c.container_id}`}
                      className="rounded-md bg-amber-50 px-2 py-1 text-[11px] text-amber-900"
                    >
                      {`${t("containersRuntimeBindingReason")}: ${c.runtime_binding_reason}`}
                    </div>
                  )}
                  <div className="font-mono text-[11px] text-ink-500">
                    {`${c.image} · ${c.host_port}:${c.container_port} · ${
                      c.binding_kind === "git_repo"
                        ? c.git_url ?? "-"
                        : c.project_id ?? "-"
                    }`}
                  </div>
                </div>
                <div className="flex flex-wrap items-center gap-1.5">
                  <Button
                    size="sm"
                    variant="secondary"
                    data-testid={`container-tunnel-btn-${c.container_id}`}
                    disabled={rowBusy}
                    onClick={() => setTunnelTargetContainer(c)}
                  >
                    <Globe className="h-3.5 w-3.5" />
                    <span>{t("extTunnelBtn")}</span>
                  </Button>
                  <Button
                    size="sm"
                    variant="secondary"
                    data-testid={`container-agent-ops-btn-${c.container_id}`}
                    disabled={rowBusy}
                    onClick={() => void handleContainerAgentOps(c)}
                  >
                    <ShieldCheck className="h-3.5 w-3.5" />
                    <span>{t("v2ContainerAgentOpsBtn")}</span>
                  </Button>
                  {c.status !== "running" ? (
                    <Button
                      size="sm"
                      variant="secondary"
                      disabled={rowBusy}
                      onClick={() => void handleAction(c, "start")}
                    >
                      <Play className="h-3.5 w-3.5" />
                      <span>{t("v2StartBtn")}</span>
                    </Button>
                  ) : (
                    <Button
                      size="sm"
                      variant="secondary"
                      disabled={rowBusy}
                      onClick={() => void handleAction(c, "stop")}
                    >
                      <Square className="h-3.5 w-3.5" />
                      <span>{t("v2StopBtn")}</span>
                    </Button>
                  )}
                  {c.target_kind === "local" && !c.shared_to_workspace_id && (
                      <Button
                        size="sm"
                        variant="secondary"
                        data-testid={`container-channel-join-btn-${c.container_id}`}
                        disabled={rowBusy}
                        title={
                          connectedChannels.length > 0 ||
                          activeWorkspace?.workspace_type === "organization"
                            ? t("containersJoinChannelBtnHint")
                            : t("containersJoinChannelNoChannelsHint")
                        }
                        onClick={() => void handleJoinChannelUsage(c)}
                      >
                        <span>{t("containersJoinChannelBtn")}</span>
                      </Button>
                    )}
                  {c.target_kind === "local" && Boolean(c.shared_to_workspace_id) && (
                      <Button
                        size="sm"
                        variant="secondary"
                        data-testid={`container-channel-leave-btn-${c.container_id}`}
                        disabled={rowBusy}
                        onClick={() => void handleLeaveChannelUsage(c)}
                      >
                        <span>{t("containersLeaveChannelBtn")}</span>
                      </Button>
                    )}
                  <Button
                    size="sm"
                    variant="secondary"
                    data-testid={`container-remove-btn-${c.container_id}`}
                    disabled={rowBusy}
                    onClick={() => void handleAction(c, "remove")}
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </Button>
                </div>
              </div>
              );
            })
          )}
        </div>
      </Panel>

      <Panel>
        <PanelHeader
          title={
            <span className="inline-flex items-center gap-1.5">
              <Container className="h-3.5 w-3.5" />
              {t("shellRunningServicesTitle")}
            </span>
          }
          desc={t("shellGlobalContainersDesc")}
          action={
            <Button
              data-testid="containers-stop-all-btn"
              size="sm"
              variant="danger"
              disabled={runningServices.length === 0 || stoppingServices}
              onClick={handleStopAll}
            >
              <Square className="h-3.5 w-3.5" />
              <span>
                {stoppingServices
                  ? t("runningServicesStopping")
                  : t("runningServicesStopAllBtn")}
              </span>
            </Button>
          }
        />
        <div data-testid="containers-running-services" className="space-y-2 p-4">
          {servicesError && (
            <div
              role="alert"
              className="rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-xs text-amber-900"
            >
              {servicesError}
            </div>
          )}
          {servicesNotice && (
            <div className="rounded-lg border border-emerald-200 bg-emerald-50 px-3 py-2 text-xs text-emerald-900">
              {servicesNotice}
            </div>
          )}
          {runningServices.length === 0 ? (
            <EmptyHint>
              {t(servicesError ? "runtimeUnknown" : "shellRunningServicesEmpty")}
            </EmptyHint>
          ) : (
            <div className="divide-y divide-ink-100 rounded-xl border border-ink-100">
              {runningServices.map((svc) => {
                const ownership = (svc.ownership_kind ?? "project").toLowerCase();
                const isDemo = ownership === "demo";
                return (
                  <div
                    key={`${svc.project_id}:${svc.worktree_id ?? ""}:${svc.service_id}`}
                    className="flex flex-wrap items-center justify-between gap-2 px-3.5 py-2.5 text-xs"
                    data-testid={`containers-svc-${svc.service_id}`}
                    data-ownership={isDemo ? "demo" : "project"}
                  >
                    <div className="flex flex-wrap items-center gap-2 font-medium text-ink-900">
                      <span
                        className={`rounded-full px-1.5 py-0.5 text-[10px] font-semibold ${
                          isDemo
                            ? "bg-amber-100 text-amber-900"
                            : "bg-sky-100 text-sky-900"
                        }`}
                        data-testid={
                          isDemo ? "containers-badge-demo" : "containers-badge-project"
                        }
                      >
                        {isDemo
                          ? t("containersOwnershipDemo")
                          : t("containersOwnershipProject")}
                      </span>
                      <button
                        type="button"
                        className="truncate text-left hover:underline"
                        onClick={() => {
                          const directDir = (svc as { project_dir?: string }).project_dir?.trim();
                          const matchedRoot = projects.find(
                            (p) =>
                              p.project_id === svc.project_id || p.name === svc.project_name
                          )?.root_path;
                          const dir = directDir || matchedRoot?.trim() || activeProjectDir.trim();
                          if (dir) onSelectProjectDir(dir);
                        }}
                      >
                        {svc.project_name}
                      </button>
                      <span className="text-[10px] font-normal text-ink-500">
                        {t("containersEnvLabel")}:{" "}
                        {svc.environment_label ??
                          svc.worktree_id ??
                          (isDemo ? "demo" : "default")}
                      </span>
                      {svc.worktree_id && <code>{svc.worktree_id}</code>}
                      <span className="text-ink-400">/</span>
                      <code className="text-ink-700">{svc.service_id}</code>
                      {svc.compose && <ComposeStatus runtime={svc.compose} />}
                    </div>
                    <div className="flex flex-wrap items-center gap-3 font-mono text-[11px] text-ink-500">
                      {svc.compose ? (
                        <ComposeAddresses runtime={svc.compose} />
                      ) : (
                        svc.port !== null && <span>:{svc.port}</span>
                      )}
                      {svc.pid !== null && <span>PID {svc.pid}</span>}
                      {svc.preview_proxy_url && <span>{svc.preview_proxy_url}</span>}
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </Panel>
      </>
      )}

      <ExternalTunnelDrawer
        open={tunnelTargetContainer !== null}
        workspaceId={activeWorkspace?.workspace_id ?? PERSONAL_WORKSPACE_ID}
        resourceName={tunnelTargetContainer?.name ?? ""}
        containerId={tunnelTargetContainer?.container_id ?? null}
        projectId={tunnelTargetContainer?.project_id ?? null}
        defaultLocalPort={tunnelTargetContainer?.host_port ?? null}
        defaultDomain={tunnelTargetContainer?.tunnel_domain ?? null}
        onClose={() => setTunnelTargetContainer(null)}
        onChanged={() => void loadContainers()}
      />

      <RiskConfirmModal
        open={pendingRisk !== null}
        risk={pendingRisk?.risk ?? "high"}
        title={pendingRisk?.title ?? ""}
        summary={pendingRisk?.summary ?? ""}
        impacts={pendingRisk?.impacts ?? []}
        rollbackNote={pendingRisk?.rollbackNote}
        confirmLabel={pendingRisk?.confirmLabel ?? t("ctrOpsDefaultConfirmBtn")}
        cancelLabel={t("cancelBtn")}
        busy={busy}
        onCancel={() => setPendingRisk(null)}
        onConfirm={async () => {
          const act = pendingRisk;
          setPendingRisk(null);
          if (act) await act.run();
        }}
      />
    </div>
  );
}
