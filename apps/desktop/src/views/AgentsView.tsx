import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  Bot,
  CheckCircle2,
  FileText,
  FolderOpen,
  Plug,
  Puzzle,
  RefreshCw,
  RotateCcw,
  Save,
  Search,
  Server,
  ShieldCheck,
  Sparkles,
  TerminalSquare,
  Trash2,
  Wrench,
} from "lucide-react";
import type {
  AgentCapabilityMatrixDto,
  AgentInventoryItemDto,
  AgentMcpServerEntryDto,
  AgentPluginEntryDto,
  AgentSessionFileEntryDto,
  AgentSkillEntryDto,
  HardwareReport_Serialize,
  InstalledExtensionRecord,
} from "../bindings";
import ActionErrorBanner from "../components/ActionErrorBanner";
import IssuesAgentsTab from "../components/IssuesAgentsTab";
import { RiskConfirmModal, type RiskConfirmImpactItem } from "../components/RiskConfirmModal";
import { translate, useI18n } from "../i18n";
import { dispatch, extractTraceId } from "../services/bridge";
import TipBanner from "../shell/TipBanner";
import { Badge, Button, Field, Panel, PanelHeader } from "../shell/primitives";
import {
  isAgentAdapterInstalled,
  localizeAgentAdapterName,
  normalizeAgentDetectionState,
  mergeRegisteredAgents,
} from "../utils/agentAdapters";
import { formatHumanErrorText } from "../utils/errorHumanizer";

export { isAgentAdapterInstalled };

interface AgentAdapterItem {
  agent_id?: string;
  id?: string;
  display_name?: string;
  name?: string;
  region?: string;
  detected?: boolean;
  status?: string;
}

interface CliToolItem {
  tool_id: string;
  display_name: string;
  binary_name: string;
  installed: boolean;
  resolved_path?: string | null;
  version?: string | null;
  purpose: string;
  install_hint: string;
}

interface AgentConfigDto {
  agent_id: string;
  mcp_enabled: boolean;
  mcp_extra_servers_json: string;
  acp_enabled: boolean;
  acp_endpoint_or_args: string;
  quota_failover_accounts: string[];
  enabled_plugins: string[];
}

export interface AgentConfigFormSnapshot {
  mcpEnabled: boolean;
  mcpExtraJson: string;
  acpEnabled: boolean;
  acpArgs: string;
  failoverAccounts: string;
  pluginsCsv: string;
}

export const EMPTY_AGENT_CONFIG_FORM: AgentConfigFormSnapshot = {
  mcpEnabled: false,
  mcpExtraJson: "",
  acpEnabled: false,
  acpArgs: "",
  failoverAccounts: "",
  pluginsCsv: "",
};

type AgentDetailTab = "overview" | "mcp" | "plugins" | "skills" | "sessions" | "software";

interface AgentDistributionSpecDto {
  agent_id: string;
  binary_name: string;
  package_manager: string;
  package_id: string;
  source_registry: string;
}

interface AgentSoftwarePlanPayload {
  ok: boolean;
  agent_id: string;
  mcp_configured?: boolean;
  discovery: {
    agent_id: string;
    binary_name: string;
    software_status: string;
    mcp_configured: boolean;
    version_managers: Array<{ manager: string; bin_dir: string; active_version?: string | null }>;
    installations: Array<{
      agent_id: string;
      binary_name: string;
      path: string;
      source_kind: string;
      wsl_distro?: string | null;
      sha256?: string | null;
      detected_version?: string | null;
      installed_by_wpmmcc: boolean;
    }>;
    has_duplicate_installations: boolean;
    requires_user_disambiguation: boolean;
    wsl_installations: Array<{
      distro_name: string;
      binary_path: string;
      isolated_from_windows_host: boolean;
    }>;
  };
  default_distribution?: AgentDistributionSpecDto | null;
  recommended_spec?: AgentDistributionSpecDto | null;
  ownership_record?: {
    installed_by_wpmmcc: boolean;
    binary_path: string;
    binary_sha256: string;
    version: string;
  } | null;
}

interface AgentSoftwareOpPayload {
  ok: boolean;
  status?: string;
  agent_id?: string;
  mcp_status_untouched?: boolean;
  removed_binary?: boolean;
  deregistered_only?: boolean;
  message?: string;
  verification?: {
    verified: boolean;
    binary_path?: string | null;
    binary_sha256?: string | null;
    version_output?: string | null;
  };
  error?: string | null;
}

interface AgentMcpListPayload {
  agent_id: string;
  scope: string;
  config_path: string;
  exists: boolean;
  format: string;
  root_key: string;
  writable: boolean;
  syntax_error?: string | null;
  file_sha256?: string;
  servers: AgentMcpServerEntryDto[];
}

interface AgentPluginListPayload {
  agent_id: string;
  supported: boolean;
  dirs: string[];
  note?: string | null;
  plugins: AgentPluginEntryDto[];
}

interface AgentSkillListPayload {
  agent_id: string;
  supported: boolean;
  skills_root?: string | null;
  skills: AgentSkillEntryDto[];
}

interface AgentSessionListPayload {
  agent_id: string;
  supported: boolean;
  cleanup_supported: boolean;
  layout: string;
  roots: string[];
  unsupported_reason?: string | null;
  total_files: number;
  total_bytes: number;
  sessions: AgentSessionFileEntryDto[];
}

/**
 * C06: Compute human-readable diff items between loaded snapshot and pending save.
 */
export function diffAgentConfigForm(
  baseline: AgentConfigFormSnapshot,
  current: AgentConfigFormSnapshot,
  lang: "zh" | "en"
): RiskConfirmImpactItem[] {
  const emptyVal = translate(lang, "agentsCfgDiffEmptyVal");
  const items: RiskConfirmImpactItem[] = [];
  if (baseline.mcpEnabled !== current.mcpEnabled) {
    items.push({
      label: translate(lang, "agentsCfgDiffStdioMcp"),
      value: `${String(baseline.mcpEnabled)} → ${String(current.mcpEnabled)}`,
    });
  }
  if (baseline.acpEnabled !== current.acpEnabled) {
    items.push({
      label: translate(lang, "agentsCfgDiffAcpEnabled"),
      value: `${String(baseline.acpEnabled)} → ${String(current.acpEnabled)}`,
    });
  }
  if (baseline.acpArgs.trim() !== current.acpArgs.trim()) {
    items.push({
      label: translate(lang, "agentsCfgDiffAcpArgs"),
      value: `${baseline.acpArgs.trim() || emptyVal} → ${current.acpArgs.trim() || emptyVal}`,
    });
  }
  if (baseline.failoverAccounts.trim() !== current.failoverAccounts.trim()) {
    items.push({
      label: translate(lang, "agentsCfgDiffFailover"),
      value: `${baseline.failoverAccounts.trim() || emptyVal} → ${current.failoverAccounts.trim() || emptyVal}`,
    });
  }
  if (baseline.pluginsCsv.trim() !== current.pluginsCsv.trim()) {
    items.push({
      label: translate(lang, "agentsCfgDiffPlugins"),
      value: `${baseline.pluginsCsv.trim() || emptyVal} → ${current.pluginsCsv.trim() || emptyVal}`,
    });
  }
  if ((baseline.mcpExtraJson.trim() || "{}") !== (current.mcpExtraJson.trim() || "{}")) {
    items.push({
      label: translate(lang, "agentsCfgDiffExtraMcpJson"),
      value: translate(lang, "agentsCfgDiffJsonUpdated"),
    });
  }
  return items;
}

function parseKeyValLines(raw: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const eq = trimmed.indexOf("=");
    if (eq <= 0) continue;
    const k = trimmed.slice(0, eq).trim();
    const v = trimmed.slice(eq + 1).trim();
    if (k) out[k] = v;
  }
  return out;
}

function formatKeyValLines(map: Record<string, string> | undefined): string {
  if (!map) return "";
  return Object.entries(map)
    .map(([k, v]) => `${k}=${v}`)
    .join("\n");
}

function defaultCapabilitiesFor(id: string): AgentCapabilityMatrixDto {
  const guiIds = new Set([
    "cursor",
    "vscode",
    "windsurf",
    "claude-desktop",
    "trae",
    "cline",
    "github-copilot",
  ]);
  const isGui = guiIds.has(id);
  return {
    mcp_read: true,
    mcp_write: true,
    plugins: !isGui,
    skills: true,
    sessions_list: !isGui,
    sessions_cleanup: !isGui,
    open_dir: true,
  };
}

interface Props {
  projectDir?: string;
  refreshToken: number;
  tools?: readonly HardwareReport_Serialize["tools"][number][];
  probingTools?: boolean;
  onProbeTools?: () => void;
}

const CLI_TOOL_EN_OVERRIDES: Record<string, { display_name?: string; purpose: string }> = {
  git: {
    display_name: "Git & Worktree",
    purpose: "Version control and multi-agent worktree isolation",
  },
  ripgrep: {
    display_name: "Ripgrep (rg)",
    purpose: "High-speed full-text regex code search for AI agents",
  },
  fd: {
    display_name: "fd-find (fd)",
    purpose: "Fast directory tree and filename discovery for AI agents",
  },
  jq: {
    display_name: "jq JSON Processor",
    purpose: "Structured CLI JSON extraction and validation",
  },
  uv: {
    display_name: "Astral uv",
    purpose: "Fast Python virtual environments and MCP script runner",
  },
  node: {
    display_name: "Node.js Runtime",
    purpose: "Frontend builds and npx MCP server execution",
  },
  pnpm: {
    display_name: "pnpm Package Manager",
    purpose: "Fast workspace dependency management for monorepos",
  },
  python3: {
    display_name: "Python 3",
    purpose: "Automated testing, data processing, and build scripts",
  },
  gh: {
    display_name: "GitHub CLI (gh)",
    purpose: "Pull requests, issue sync, and GitHub Actions inspection",
  },
  tmux: {
    display_name: "tmux Terminal Multiplexer",
    purpose: "Long-running build sessions and multi-agent keepalive",
  },
  curl: {
    display_name: "cURL HTTP Probe",
    purpose: "Local endpoint health checks and webhook debugging",
  },
  podman: {
    display_name: "Podman Rootless Containers",
    purpose: "Rootless OCI container isolation and orchestration",
  },
  docker: {
    display_name: "Docker Engine",
    purpose: "Standard OCI containers and Compose orchestration",
  },
  cloudflared: {
    display_name: "Cloudflare Tunnel",
    purpose: "Secure custom-domain tunnel ingress for local environments",
  },
};

export default function AgentsView({
  projectDir = "",
  refreshToken,
  tools = [],
  probingTools = false,
  onProbeTools,
}: Props) {
  const { t, lang } = useI18n();
  const [adapters, setAdapters] = useState<AgentAdapterItem[]>([]);
  const [inventory, setInventory] = useState<AgentInventoryItemDto[]>([]);
  const [cliTools, setCliTools] = useState<CliToolItem[]>([]);
  const [agentSearch, setAgentSearch] = useState("");
  const [installedOnly, setInstalledOnly] = useState(false);
  const [selectedAgent, setSelectedAgent] = useState("claude-code");
  const [detailTab, setDetailTab] = useState<AgentDetailTab>("overview");

  // Legacy single-Agent control-plane config state (U08 empty defaults, C06 monotonic seq guard)
  const [mcpEnabled, setMcpEnabled] = useState(false);
  const [mcpExtraJson, setMcpExtraJson] = useState("");
  const [acpEnabled, setAcpEnabled] = useState(false);
  const [acpArgs, setAcpArgs] = useState("");
  const [failoverAccounts, setFailoverAccounts] = useState("");
  const [pluginsCsv, setPluginsCsv] = useState("");

  const [configLoading, setConfigLoading] = useState(false);
  const [configState, setConfigState] = useState<
    "loading" | "configured" | "unconfigured" | "error"
  >("unconfigured");
  const [configError, setConfigError] = useState<string | null>(null);
  const [loadedSnapshot, setLoadedSnapshot] =
    useState<AgentConfigFormSnapshot>(EMPTY_AGENT_CONFIG_FORM);
  const [saveConfirmOpen, setSaveConfirmOpen] = useState(false);
  const configReqSeqRef = useRef(0);

  // v1.1 Single-Agent MCP / Plugins / Skills / Sessions state (`T2-7`: lossless structured editor)
  const [mcpScope, setMcpScope] = useState<"global" | "project">("global");
  const [mcpList, setMcpList] = useState<AgentMcpListPayload | null>(null);
  const [mcpServerKey, setMcpServerKey] = useState("");
  const [mcpCommand, setMcpCommand] = useState("");
  const [mcpArgsItems, setMcpArgsItems] = useState<string[]>([]);
  const [mcpUrl, setMcpUrl] = useState("");
  const [mcpEnvText, setMcpEnvText] = useState("");
  const [mcpHeadersText, setMcpHeadersText] = useState("");
  const [mcpEditBaseline, setMcpEditBaseline] = useState<{
    serverKey: string;
    command: string;
    args: string[];
    url: string;
    envText: string;
    headersText: string;
  } | null>(null);
  const [mcpPendingPreview, setMcpPendingPreview] = useState<{
    mode: "upsert" | "delete";
    serverKey: string;
    diff: string;
    fileSha256: string | null;
    inputFingerprint?: string;
  } | null>(null);

  const [pluginList, setPluginList] = useState<AgentPluginListPayload | null>(null);
  const [skillList, setSkillList] = useState<AgentSkillListPayload | null>(null);
  const [newSkillName, setNewSkillName] = useState("");
  const [newSkillMd, setNewSkillMd] = useState("");
  const [skillConflict, setSkillConflict] = useState<{
    skillName: string;
    existingPath?: string | null;
    diffPreview: string;
    renameTo: string;
  } | null>(null);

  const [sessionList, setSessionList] = useState<AgentSessionListPayload | null>(null);
  const [sessionQuery, setSessionQuery] = useState("");
  const [sessionSort, setSessionSort] = useState<"modified_desc" | "size_desc" | "name_asc">(
    "modified_desc"
  );
  const [selectedSessionPaths, setSelectedSessionPaths] = useState<string[]>([]);
  const [sessionCleanupConfirmOpen, setSessionCleanupConfirmOpen] = useState(false);

  // REQ-43: Agent Software Lifecycle state
  const [softwarePlan, setSoftwarePlan] = useState<AgentSoftwarePlanPayload | null>(null);
  const [softwareTargetBinDir, setSoftwareTargetBinDir] = useState("");
  const [softwareSelectedBinaryPath, setSoftwareSelectedBinaryPath] = useState("");
  const [softwareOpResult, setSoftwareOpResult] = useState<AgentSoftwareOpPayload | null>(null);
  const [softwareOpError, setSoftwareOpError] = useState<string | null>(null);

  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [saveError, setSaveError] = useState<string | null>(null);
  const [saveErrorHint, setSaveErrorHint] = useState<string | null>(null);
  const [saveErrorTraceId, setSaveErrorTraceId] = useState<string | null>(null);
  const [installedExtensions, setInstalledExtensions] = useState<InstalledExtensionRecord[]>([]);
  const [confirmUninstallExtKey, setConfirmUninstallExtKey] = useState<string | null>(null);

  const loadInstalledExtensions = useCallback(async () => {
    const res = await dispatch(projectDir.trim() || null, {
      command: "installed_extensions_list",
      params: { workspace_id: null },
    }).catch(() => null);
    if (res?.ok && res.data && typeof res.data === "object") {
      const items = (res.data as { items?: InstalledExtensionRecord[] }).items;
      setInstalledExtensions(Array.isArray(items) ? items : []);
    }
  }, [projectDir]);

  const loadData = useCallback(async () => {
    setBusy(true);
    try {
      const [aRes, tRes, invRes] = await Promise.all([
        dispatch(null, { command: "agent_scan" }),
        dispatch(null, { command: "agent_tools_probe" }),
        dispatch(null, {
          command: "agent_inventory_list",
          params: { project_dir: projectDir.trim() || null },
        } as unknown as Parameters<typeof dispatch>[1]).catch(() => null),
        loadInstalledExtensions(),
      ]);
      if (aRes.ok && aRes.data) {
        const list = Array.isArray((aRes.data as Record<string, unknown>).adapters)
          ? ((aRes.data as { adapters: AgentAdapterItem[] }).adapters)
          : Array.isArray(aRes.data)
            ? (aRes.data as AgentAdapterItem[])
            : [];
        setAdapters(list);
      }
      if (tRes.ok && tRes.data && Array.isArray((tRes.data as Record<string, unknown>).tools)) {
        setCliTools((tRes.data as { tools: CliToolItem[] }).tools);
      }
      if (
        invRes?.ok &&
        invRes.data &&
        Array.isArray((invRes.data as { agents?: unknown[] }).agents)
      ) {
        setInventory((invRes.data as { agents: AgentInventoryItemDto[] }).agents);
      }
    } finally {
      setBusy(false);
    }
  }, [loadInstalledExtensions, projectDir]);

  const loadAgentConfig = useCallback(
    async (agentId: string) => {
      const seq = ++configReqSeqRef.current;
      // C06: Immediately reset/clear form fields and lock Save on agent/workspace switch!
      setConfigLoading(true);
      setConfigState("loading");
      setConfigError(null);
      setSaveError(null);
      setNotice(null);
      setMcpEnabled(EMPTY_AGENT_CONFIG_FORM.mcpEnabled);
      setMcpExtraJson(EMPTY_AGENT_CONFIG_FORM.mcpExtraJson);
      setAcpEnabled(EMPTY_AGENT_CONFIG_FORM.acpEnabled);
      setAcpArgs(EMPTY_AGENT_CONFIG_FORM.acpArgs);
      setFailoverAccounts(EMPTY_AGENT_CONFIG_FORM.failoverAccounts);
      setPluginsCsv(EMPTY_AGENT_CONFIG_FORM.pluginsCsv);
      setLoadedSnapshot(EMPTY_AGENT_CONFIG_FORM);

      try {
        const res = await dispatch(null, {
          command: "agent_config_get",
          params: { agent_id: agentId },
        });
        if (seq !== configReqSeqRef.current) return;

        if (!res.ok) {
          setConfigState("error");
          setConfigError(formatHumanErrorText(res.error, lang));
          return;
        }
        const cfg = (res.data as { config?: AgentConfigDto | null } | null)?.config ?? null;
        if (cfg) {
          const nextSnap: AgentConfigFormSnapshot = {
            mcpEnabled: Boolean(cfg.mcp_enabled),
            mcpExtraJson:
              cfg.mcp_extra_servers_json && cfg.mcp_extra_servers_json.trim() !== "{}"
                ? cfg.mcp_extra_servers_json
                : "",
            acpEnabled: Boolean(cfg.acp_enabled),
            acpArgs: cfg.acp_endpoint_or_args || "",
            failoverAccounts: (cfg.quota_failover_accounts || []).join(","),
            pluginsCsv: (cfg.enabled_plugins || []).join(","),
          };
          setMcpEnabled(nextSnap.mcpEnabled);
          setMcpExtraJson(nextSnap.mcpExtraJson);
          setAcpEnabled(nextSnap.acpEnabled);
          setAcpArgs(nextSnap.acpArgs);
          setFailoverAccounts(nextSnap.failoverAccounts);
          setPluginsCsv(nextSnap.pluginsCsv);
          setLoadedSnapshot(nextSnap);
          setConfigState("configured");
        } else {
          setLoadedSnapshot(EMPTY_AGENT_CONFIG_FORM);
          setConfigState("unconfigured");
        }
      } catch (err) {
        if (seq !== configReqSeqRef.current) return;
        setConfigState("error");
        setConfigError(formatHumanErrorText(String(err), lang));
      } finally {
        if (seq === configReqSeqRef.current) {
          setConfigLoading(false);
        }
      }
    },
    [lang]
  );

  const loadSingleAgentMcp = useCallback(
    async (agentId: string, scope: "global" | "project") => {
      // T2-7: Never silently wipe `mcpPendingPreview` on background reload; preview is closed only
      // when the user explicitly cancels/closes or completes Apply/Delete.
      const res = await dispatch(projectDir.trim() || null, {
        command: "agent_mcp_list",
        params: {
          agent_id: agentId,
          scope,
          project_dir: projectDir.trim() || null,
        },
      } as unknown as Parameters<typeof dispatch>[1]).catch(() => null);
      if (res?.ok && res.data && typeof res.data === "object") {
        setMcpList(res.data as AgentMcpListPayload);
      } else {
        setMcpList(null);
      }
    },
    [projectDir]
  );

  const loadSingleAgentPlugins = useCallback(async (agentId: string) => {
    const res = await dispatch(null, {
      command: "agent_plugin_list",
      params: { agent_id: agentId },
    } as unknown as Parameters<typeof dispatch>[1]).catch(() => null);
    if (res?.ok && res.data && typeof res.data === "object") {
      setPluginList(res.data as AgentPluginListPayload);
    } else {
      setPluginList(null);
    }
  }, []);

  const loadSingleAgentSkills = useCallback(async (agentId: string) => {
    const res = await dispatch(null, {
      command: "agent_skill_list",
      params: { agent_id: agentId },
    } as unknown as Parameters<typeof dispatch>[1]).catch(() => null);
    if (res?.ok && res.data && typeof res.data === "object") {
      setSkillList(res.data as AgentSkillListPayload);
    } else {
      setSkillList(null);
    }
  }, []);

  const loadSingleAgentSessions = useCallback(
    async (agentId: string, query: string, sortBy: string) => {
      const res = await dispatch(null, {
        command: "agent_session_list",
        params: {
          agent_id: agentId,
          query: query.trim() || null,
          sort_by: sortBy,
          limit: 200,
        },
      } as unknown as Parameters<typeof dispatch>[1]).catch(() => null);
      if (res?.ok && res.data && typeof res.data === "object") {
        setSessionList(res.data as AgentSessionListPayload);
      } else {
        setSessionList(null);
      }
    },
    []
  );

  useEffect(() => {
    void loadData();
  }, [loadData, refreshToken]);

  const currentMcpInputFingerprint = useMemo(
    () =>
      JSON.stringify([
        mcpServerKey.trim(),
        mcpCommand.trim(),
        mcpArgsItems,
        mcpUrl.trim(),
        mcpEnvText.trim(),
        mcpHeadersText.trim(),
      ]),
    [mcpServerKey, mcpCommand, mcpArgsItems, mcpUrl, mcpEnvText, mcpHeadersText]
  );

  useEffect(() => {
    if (
      mcpPendingPreview &&
      mcpPendingPreview.mode === "upsert" &&
      mcpPendingPreview.inputFingerprint !== undefined &&
      mcpPendingPreview.inputFingerprint !== currentMcpInputFingerprint
    ) {
      setMcpPendingPreview(null);
    }
  }, [mcpPendingPreview, currentMcpInputFingerprint]);

  // UX02: Reset user-edited transient previews/selections ONLY when selectedAgent changes,
  // never when background refreshToken triggers a reload.
  useEffect(() => {
    setSelectedSessionPaths([]);
    setMcpPendingPreview(null);
    setMcpEditBaseline(null);
    setSkillConflict(null);
    setSoftwareSelectedBinaryPath("");
    setSoftwareOpError(null);
    setSoftwareOpResult(null);
  }, [selectedAgent]);

  useEffect(() => {
    void loadAgentConfig(selectedAgent);
    return () => {
      configReqSeqRef.current += 1;
    };
  }, [loadAgentConfig, selectedAgent, refreshToken]);

  const loadAgentSoftwarePlan = async (agentId: string) => {
    setSoftwareOpError(null);
    const res = await dispatch(null, {
      command: "agent_software_plan",
      params: {
        agent_id: agentId,
        selected_binary_path: softwareSelectedBinaryPath.trim() || null,
      },
    });
    if (res.ok && res.data && typeof res.data === "object") {
      setSoftwarePlan(res.data as AgentSoftwarePlanPayload);
    } else if (!res.ok) {
      setSoftwareOpError(formatHumanErrorText(res.error, lang));
    }
  };

  useEffect(() => {
    if (detailTab === "mcp") {
      void loadSingleAgentMcp(selectedAgent, mcpScope);
    } else if (detailTab === "plugins") {
      void loadSingleAgentPlugins(selectedAgent);
    } else if (detailTab === "skills") {
      void loadSingleAgentSkills(selectedAgent);
    } else if (detailTab === "sessions") {
      void loadSingleAgentSessions(selectedAgent, sessionQuery, sessionSort);
    } else if (detailTab === "software") {
      void loadAgentSoftwarePlan(selectedAgent);
    }
  }, [
    detailTab,
    selectedAgent,
    mcpScope,
    sessionQuery,
    sessionSort,
    refreshToken,
    loadSingleAgentMcp,
    loadSingleAgentPlugins,
    loadSingleAgentSkills,
    loadSingleAgentSessions,
  ]);

  const currentForm: AgentConfigFormSnapshot = useMemo(
    () => ({
      mcpEnabled,
      mcpExtraJson,
      acpEnabled,
      acpArgs,
      failoverAccounts,
      pluginsCsv,
    }),
    [mcpEnabled, mcpExtraJson, acpEnabled, acpArgs, failoverAccounts, pluginsCsv]
  );

  const pendingDiffItems = useMemo(
    () => diffAgentConfigForm(loadedSnapshot, currentForm, lang),
    [loadedSnapshot, currentForm, lang]
  );

  const executeSaveConfig = async () => {
    if (configLoading || configState === "error") return;
    const rawJson = mcpExtraJson.trim();
    if (rawJson) {
      try {
        JSON.parse(rawJson);
      } catch {
        setSaveError(t("agentsCfgInvalidJsonErr"));
        return;
      }
    }

    setBusy(true);
    setNotice(null);
    setSaveError(null);
    try {
      const res = await dispatch(null, {
        command: "agent_config_save",
        params: {
          agent_id: selectedAgent,
          mcp_enabled: mcpEnabled,
          mcp_extra_servers_json: rawJson || "{}",
          acp_enabled: acpEnabled,
          acp_endpoint_or_args: acpArgs.trim(),
          quota_failover_accounts: failoverAccounts
            .split(",")
            .map((s) => s.trim())
            .filter(Boolean),
          enabled_plugins: pluginsCsv
            .split(",")
            .map((s) => s.trim())
            .filter(Boolean),
        },
      });
      if (!res.ok) {
        setSaveError(formatHumanErrorText(res.error, lang));
        setSaveErrorHint(res.error?.hint ?? null);
        setSaveErrorTraceId(extractTraceId(res as unknown as { error?: { trace_id?: string | null }; meta?: { trace_id?: string | null } }));
      } else {
        setLoadedSnapshot(currentForm);
        setConfigState("configured");
        setNotice(
          t("agentsCfgSavedForAgentMsg", {
            agent: selectedAgent,
            detail: t("v2AgentConfigSavedMsg"),
          })
        );
      }
    } finally {
      setBusy(false);
    }
  };

  const handleOpenAgentDir = async (
    targetKind: "config" | "mcp" | "plugins" | "skills" | "sessions"
  ) => {
    setBusy(true);
    setSaveError(null);
    try {
      const res = await dispatch(projectDir.trim() || null, {
        command: "agent_open_path",
        params: {
          agent_id: selectedAgent,
          target_kind: targetKind,
          project_dir: projectDir.trim() || null,
        },
      } as unknown as Parameters<typeof dispatch>[1]);
      if (!res.ok) {
        setSaveError(formatHumanErrorText(res.error, lang));
        setSaveErrorHint(res.error?.hint ?? null);
        setSaveErrorTraceId(extractTraceId(res as unknown as { error?: { trace_id?: string | null }; meta?: { trace_id?: string | null } }));
      } else {
        const resolvedPath = String(
          (res.data as { resolved_path?: string } | null)?.resolved_path ?? ""
        );
        setNotice(t("agentV11OpenDirSuccess", { path: resolvedPath || targetKind }));
      }
    } finally {
      setBusy(false);
    }
  };

  const buildMcpUpsertParams = (previewOnly: boolean, expectedSha256: string | null) => {
    const cleanKey = mcpServerKey.trim();
    const editingSame = mcpEditBaseline && mcpEditBaseline.serverKey === cleanKey;
    const trimmedCmd = mcpCommand.trim();
    const trimmedUrl = mcpUrl.trim();
    const currentArgs = mcpArgsItems.filter((a) => a.length > 0);
    const currentEnv = parseKeyValLines(mcpEnvText);
    const currentHeaders = parseKeyValLines(mcpHeadersText);
    const clearFields: string[] = [];

    if (editingSame && mcpEditBaseline) {
      const cmdChanged = trimmedCmd !== mcpEditBaseline.command.trim();
      const urlChanged = trimmedUrl !== mcpEditBaseline.url.trim();
      const argsChanged =
        JSON.stringify(currentArgs) !== JSON.stringify(mcpEditBaseline.args);
      const envChanged = mcpEnvText.trim() !== mcpEditBaseline.envText.trim();
      const headersChanged = mcpHeadersText.trim() !== mcpEditBaseline.headersText.trim();
      if (cmdChanged && !trimmedCmd) clearFields.push("command");
      if (urlChanged && !trimmedUrl) clearFields.push("url");
      if (argsChanged && currentArgs.length === 0) clearFields.push("args");
      if (envChanged && Object.keys(currentEnv).length === 0) clearFields.push("env");
      if (headersChanged && Object.keys(currentHeaders).length === 0) clearFields.push("headers");
      return {
        agent_id: selectedAgent,
        scope: mcpScope,
        project_dir: projectDir.trim() || null,
        server_key: cleanKey,
        transport: urlChanged || cmdChanged ? (trimmedUrl ? "http" : "stdio") : null,
        command: cmdChanged ? trimmedCmd || null : null,
        args: [],
        url: urlChanged ? trimmedUrl || null : null,
        env: {},
        headers: {},
        enabled: null,
        preview_only: previewOnly,
        patch_mode: true,
        set_args: argsChanged ? currentArgs : null,
        set_env: envChanged ? currentEnv : null,
        set_headers: headersChanged ? currentHeaders : null,
        clear_fields: clearFields,
        expected_sha256: previewOnly ? null : expectedSha256,
      };
    }

    return {
      agent_id: selectedAgent,
      scope: mcpScope,
      project_dir: projectDir.trim() || null,
      server_key: cleanKey,
      transport: trimmedUrl ? "http" : "stdio",
      command: trimmedCmd || null,
      args: currentArgs,
      url: trimmedUrl || null,
      env: currentEnv,
      headers: currentHeaders,
      enabled: true,
      preview_only: previewOnly,
      patch_mode: true,
      set_args: currentArgs.length > 0 ? currentArgs : null,
      set_env: Object.keys(currentEnv).length > 0 ? currentEnv : null,
      set_headers: Object.keys(currentHeaders).length > 0 ? currentHeaders : null,
      clear_fields: [],
      expected_sha256: previewOnly ? null : expectedSha256,
    };
  };

  const handleSingleAgentMcpSubmit = async (previewOnly: boolean) => {
    const cleanKey = mcpServerKey.trim();
    if (!cleanKey) return;
    setBusy(true);
    setSaveError(null);
    setNotice(null);
    try {
      const expectedSha =
        !previewOnly &&
        mcpPendingPreview?.mode === "upsert" &&
        mcpPendingPreview.serverKey === cleanKey
          ? mcpPendingPreview.fileSha256
          : mcpList?.file_sha256 ?? null;
      const res = await dispatch(projectDir.trim() || null, {
        command: "agent_mcp_upsert",
        params: buildMcpUpsertParams(previewOnly, expectedSha),
      } as unknown as Parameters<typeof dispatch>[1]);
      if (!res.ok) {
        setSaveError(formatHumanErrorText(res.error, lang));
        return;
      }
      const data = (res.data ?? {}) as {
        diff_preview?: string;
        backup_created?: boolean;
        file_sha256?: string;
      };
      if (previewOnly) {
        setMcpPendingPreview({
          mode: "upsert",
          serverKey: cleanKey,
          diff: data.diff_preview ?? "(no changes)",
          fileSha256: data.file_sha256 ?? mcpList?.file_sha256 ?? null,
          inputFingerprint: currentMcpInputFingerprint,
        });
      } else {
        setMcpPendingPreview(null);
        setMcpEditBaseline(null);
        setNotice(
          t("agentV11McpSavedMsg", {
            agent: selectedAgent,
            backup: String(Boolean(data.backup_created)),
          })
        );
        await loadSingleAgentMcp(selectedAgent, mcpScope);
      }
    } finally {
      setBusy(false);
    }
  };

  const handleSingleAgentMcpDeletePreview = async (serverKey: string) => {
    setBusy(true);
    setSaveError(null);
    setNotice(null);
    try {
      const res = await dispatch(projectDir.trim() || null, {
        command: "agent_mcp_delete",
        params: {
          agent_id: selectedAgent,
          scope: mcpScope,
          project_dir: projectDir.trim() || null,
          server_key: serverKey,
          preview_only: true,
          expected_sha256: null,
        },
      } as unknown as Parameters<typeof dispatch>[1]);
      if (!res.ok) {
        setSaveError(formatHumanErrorText(res.error, lang));
        return;
      }
      const data = (res.data ?? {}) as { diff_preview?: string; file_sha256?: string };
      setMcpPendingPreview({
        mode: "delete",
        serverKey,
        diff: data.diff_preview ?? "(no changes)",
        fileSha256: data.file_sha256 ?? mcpList?.file_sha256 ?? null,
      });
    } finally {
      setBusy(false);
    }
  };

  const handleSingleAgentMcpDeleteConfirm = async (serverKey: string, expectedSha256: string | null) => {
    setBusy(true);
    setSaveError(null);
    setNotice(null);
    try {
      const res = await dispatch(projectDir.trim() || null, {
        command: "agent_mcp_delete",
        params: {
          agent_id: selectedAgent,
          scope: mcpScope,
          project_dir: projectDir.trim() || null,
          server_key: serverKey,
          preview_only: false,
          expected_sha256: expectedSha256,
        },
      } as unknown as Parameters<typeof dispatch>[1]);
      if (!res.ok) {
        setSaveError(formatHumanErrorText(res.error, lang));
        return;
      }
      setMcpPendingPreview(null);
      setNotice(t("agentV11McpDeletedMsg", { agent: selectedAgent, key: serverKey }));
      await loadSingleAgentMcp(selectedAgent, mcpScope);
    } finally {
      setBusy(false);
    }
  };

  const handleTogglePlugin = async (plugin: AgentPluginEntryDto) => {
    setBusy(true);
    setSaveError(null);
    try {
      const res = await dispatch(null, {
        command: "agent_plugin_toggle",
        params: {
          agent_id: selectedAgent,
          plugin_id: plugin.plugin_id,
          enabled: !plugin.enabled,
        },
      } as unknown as Parameters<typeof dispatch>[1]);
      if (!res.ok) {
        setSaveError(formatHumanErrorText(res.error, lang));
        return;
      }
      await loadSingleAgentPlugins(selectedAgent);
    } finally {
      setBusy(false);
    }
  };

  const handleRemovePlugin = async (plugin: AgentPluginEntryDto) => {
    setBusy(true);
    setSaveError(null);
    try {
      const res = await dispatch(null, {
        command: "agent_plugin_remove",
        params: {
          agent_id: selectedAgent,
          plugin_id: plugin.plugin_id,
        },
      } as unknown as Parameters<typeof dispatch>[1]);
      if (!res.ok) {
        setSaveError(formatHumanErrorText(res.error, lang));
        return;
      }
      const qdir = String((res.data as { quarantine_dir?: string } | null)?.quarantine_dir ?? "");
      setNotice(t("agentV11PluginRemovedMsg", { dir: qdir }));
      await loadSingleAgentPlugins(selectedAgent);
    } finally {
      setBusy(false);
    }
  };

  const handleInstallSingleSkill = async (
    policy: "confirm" | "overwrite" | "rename" = "confirm",
    renameTo?: string
  ) => {
    const cleanName = newSkillName.trim();
    if (!cleanName || !newSkillMd.trim()) return;
    setBusy(true);
    setSaveError(null);
    setNotice(null);
    try {
      const res = await dispatch(null, {
        command: "agent_skill_install",
        params: {
          agent_id: selectedAgent,
          skill_name: cleanName,
          skill_markdown: newSkillMd,
          conflict_policy: policy,
          rename_to: policy === "rename" ? (renameTo ?? "").trim() || null : null,
        },
      } as unknown as Parameters<typeof dispatch>[1]);
      if (!res.ok) {
        setSaveError(formatHumanErrorText(res.error, lang));
        return;
      }
      const outcome = (res.data ?? {}) as {
        conflict?: boolean;
        existing_path?: string | null;
        diff_preview?: string | null;
        skill?: { skill_name?: string };
      };
      if (outcome.conflict) {
        setSkillConflict({
          skillName: cleanName,
          existingPath: outcome.existing_path ?? null,
          diffPreview: outcome.diff_preview ?? "(no changes)",
          renameTo: `${cleanName}-2`,
        });
        return;
      }
      const installedName = outcome.skill?.skill_name ?? (policy === "rename" ? (renameTo ?? cleanName) : cleanName);
      setSkillConflict(null);
      setNotice(
        t("agentV11SkillInstalledMsg", { name: installedName, agent: selectedAgent })
      );
      setNewSkillName("");
      setNewSkillMd("");
      await loadSingleAgentSkills(selectedAgent);
    } finally {
      setBusy(false);
    }
  };

  const handleRemoveSingleSkill = async (skill: AgentSkillEntryDto) => {
    setBusy(true);
    setSaveError(null);
    try {
      const res = await dispatch(null, {
        command: "agent_skill_remove",
        params: {
          agent_id: selectedAgent,
          skill_name: skill.skill_name,
        },
      } as unknown as Parameters<typeof dispatch>[1]);
      if (!res.ok) {
        setSaveError(formatHumanErrorText(res.error, lang));
        return;
      }
      const qdir = String((res.data as { quarantine_dir?: string } | null)?.quarantine_dir ?? "");
      setNotice(t("agentV11SkillRemovedMsg", { name: skill.skill_name, dir: qdir }));
      await loadSingleAgentSkills(selectedAgent);
    } finally {
      setBusy(false);
    }
  };

  const handleConfirmSessionCleanup = async () => {
    if (selectedSessionPaths.length === 0) return;
    setBusy(true);
    setSaveError(null);
    setNotice(null);
    try {
      const res = await dispatch(null, {
        command: "agent_session_cleanup",
        params: {
          agent_id: selectedAgent,
          rel_paths: selectedSessionPaths,
        },
      } as unknown as Parameters<typeof dispatch>[1]);
      setSessionCleanupConfirmOpen(false);
      if (!res.ok) {
        setSaveError(formatHumanErrorText(res.error, lang));
        return;
      }
      const d = (res.data ?? {}) as {
        moved_count?: number;
        freed_bytes?: number;
        quarantine_dir?: string;
      };
      setSelectedSessionPaths([]);
      setNotice(
        t("agentV11SessionsCleanupDoneMsg", {
          count: d.moved_count ?? 0,
          bytes: d.freed_bytes ?? 0,
          dir: d.quarantine_dir ?? "",
        })
      );
      await loadSingleAgentSessions(selectedAgent, sessionQuery, sessionSort);
    } finally {
      setBusy(false);
    }
  };

  const allTargetAgentChoices = useMemo(
    () => mergeRegisteredAgents(adapters, lang),
    [adapters, lang]
  );

  // Unified 17-agent inventory merging `agent_inventory_list` + `agent_scan` + canonical 17 fallback
  const mergedInventory = useMemo(() => {
    const scanById = new Map<string, AgentAdapterItem>();
    for (const a of adapters) {
      const id = (a.agent_id ?? a.id ?? "").trim();
      if (id) scanById.set(id, a);
    }
    const invById = new Map<string, AgentInventoryItemDto>();
    for (const item of inventory) {
      invById.set(item.id, item);
    }
    return allTargetAgentChoices.map((choice) => {
      const inv = invById.get(choice.id);
      const scan = scanById.get(choice.id);
      const canonicalStatus = normalizeAgentDetectionState({
        detected: scan ? isAgentAdapterInstalled(scan) : Boolean(inv?.detected),
        status: scan?.status || inv?.status,
      });
      const detected =
        canonicalStatus === "ready" || canonicalStatus === "installed_unconfigured";
      const rawName = inv?.name || scan?.display_name || scan?.name || choice.name;
      const localizedName = localizeAgentAdapterName(choice.id, rawName, lang);
      return {
        id: choice.id,
        name: localizedName,
        region: inv?.region || choice.region || "global",
        kind: inv?.kind || "cli",
        detected,
        status: canonicalStatus,
        binary_path: inv?.binary_path ?? null,
        desktop_app_path: inv?.desktop_app_path ?? null,
        config_dirs: inv?.config_dirs ?? [],
        mcp_config_path: inv?.mcp_config_path ?? null,
        mcp_format: inv?.mcp_format ?? "json",
        mcp_root_key: inv?.mcp_root_key ?? "mcpServers",
        mcp_scope: inv?.mcp_scope ?? "global_and_project",
        capabilities: inv?.capabilities ?? defaultCapabilitiesFor(choice.id),
        plugin_dirs: inv?.plugin_dirs ?? [],
        plugins_note: inv?.plugins_note ?? null,
        skills_root: inv?.skills_root ?? null,
        session_layout: inv?.session_layout ?? "unsupported",
        session_roots: inv?.session_roots ?? [],
        session_unsupported_reason: inv?.session_unsupported_reason ?? null,
      };
    });
  }, [adapters, inventory, allTargetAgentChoices, lang]);

  // C06: Search filters ONLY adapter/tool names/IDs/purpose — NEVER credentials or config bodies!
  const searchKw = agentSearch.trim().toLowerCase();
  const filteredInventory = useMemo(
    () =>
      mergedInventory.filter((ag) => {
        if (installedOnly && !ag.detected) return false;
        if (!searchKw) return true;
        return (
          ag.id.toLowerCase().includes(searchKw) ||
          ag.name.toLowerCase().includes(searchKw) ||
          ag.kind.toLowerCase().includes(searchKw)
        );
      }),
    [mergedInventory, installedOnly, searchKw]
  );

  const selectedInventoryItem = useMemo(
    () =>
      mergedInventory.find((a) => a.id === selectedAgent) ??
      mergedInventory[0] ??
      null,
    [mergedInventory, selectedAgent]
  );

  const filteredCliTools = cliTools.filter((tool) => {
    if (!searchKw) return true;
    return (
      tool.tool_id.toLowerCase().includes(searchKw) ||
      tool.display_name.toLowerCase().includes(searchKw) ||
      tool.binary_name.toLowerCase().includes(searchKw) ||
      tool.purpose.toLowerCase().includes(searchKw)
    );
  });

  const mountedForSelectedAgent = useMemo(
    () =>
      installedExtensions.filter((ext) =>
        Array.isArray(ext.target_agents) ? ext.target_agents.includes(selectedAgent) : false
      ),
    [installedExtensions, selectedAgent]
  );

  const navigateToMountCatalog = (target: "skills" | "plugins" | "mcp") => {
    if (typeof window === "undefined") return;
    if (target === "mcp") {
      window.dispatchEvent(
        new CustomEvent("wpmmcc:navigate-global", {
          detail: { view: "mcp", subTab: "servers" },
        })
      );
      window.setTimeout(() => {
        const btn = document.querySelector<HTMLButtonElement>('[data-testid="mcp-subtab-servers"]');
        if (btn && btn.getAttribute("aria-pressed") !== "true") btn.click();
      }, 30);
      return;
    }
    const subTestId = target === "skills" ? "agents-subtab-skills" : "agents-subtab-plugins";
    window.dispatchEvent(
      new CustomEvent("wpmmcc:navigate-global", {
        detail: { view: "agents", subTab: target },
      })
    );
    const existing = document.querySelector<HTMLButtonElement>(`[data-testid="${subTestId}"]`);
    if (existing) {
      existing.click();
    } else {
      window.setTimeout(() => {
        const btn = document.querySelector<HTMLButtonElement>(`[data-testid="${subTestId}"]`);
        if (btn && btn.getAttribute("aria-pressed") !== "true") btn.click();
      }, 30);
    }
  };

  const handleUninstallMountedExtension = async (ext: InstalledExtensionRecord) => {
    setBusy(true);
    setNotice(null);
    setSaveError(null);
    try {
      const res = await dispatch(ext.scope === "project" ? projectDir.trim() || null : null, {
        command: "skill_uninstall",
        params: {
          extension_id_or_slug: ext.slug || ext.skill_id,
          target_agents: [selectedAgent],
          project_dir_override: ext.scope === "project" ? projectDir.trim() || null : null,
          scope: ext.scope || "global",
        },
      });
      setConfirmUninstallExtKey(null);
      if (!res.ok) {
        setSaveError(formatHumanErrorText(res.error, lang));
        setSaveErrorHint(res.error?.hint ?? null);
        setSaveErrorTraceId(extractTraceId(res as unknown as { error?: { trace_id?: string | null }; meta?: { trace_id?: string | null } }));
      } else {
        setNotice(t("installedExtUninstallOk", { name: ext.name || ext.slug || ext.skill_id }));
        await loadInstalledExtensions();
      }
    } finally {
      setBusy(false);
    }
  };

  const canSave = !busy && !configLoading && configState !== "error";

  const kindBadgeLabel = (kind: string) => {
    if (kind === "gui") return t("agentV11KindGui");
    if (kind === "hybrid") return t("agentV11KindHybrid");
    return t("agentV11KindCli");
  };

  const selectedSessionsBytes = useMemo(() => {
    if (!sessionList) return 0;
    const set = new Set(selectedSessionPaths);
    return sessionList.sessions
      .filter((s) => set.has(s.rel_path))
      .reduce((acc, s) => acc + Number(s.size_bytes || 0), 0);
  }, [sessionList, selectedSessionPaths]);

  return (
    <div className="mx-auto max-w-6xl space-y-4" data-testid="agents-workbench">
      <TipBanner id="agents-workbench">{t("tipAgentsWorkbench")}</TipBanner>

      {/* Two-pane Single-Agent Workbench (M5-01..M5-06) */}
      <div className="grid gap-4 lg:grid-cols-12">
        {/* Left Rail: 17-Agent Inventory */}
        <div className="lg:col-span-4">
          <Panel data-testid="agent-inventory-rail">
            <PanelHeader
              title={t("v2AgentDetectedTitle")}
              desc={t("v2AgentDetectedDesc")}
              action={
                <Button
                  size="sm"
                  variant="secondary"
                  aria-label={t("agentsToolsRefresh")}
                  title={t("agentsToolsRefresh")}
                  disabled={busy}
                  onClick={() => void loadData()}
                >
                  <RefreshCw className={`h-3.5 w-3.5 ${busy ? "animate-spin" : ""}`} />
                </Button>
              }
            />
            <div className="space-y-2 border-b border-ink-100 px-3 py-2.5 text-xs">
              <div className="relative">
                <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-ink-400" />
                <input
                  type="text"
                  data-testid="agents-search-input"
                  aria-label={t("agentsSearchPlaceholder")}
                  value={agentSearch}
                  onChange={(e) => setAgentSearch(e.target.value)}
                  placeholder={t("agentsSearchPlaceholder")}
                  className="w-full rounded-lg border border-ink-200 bg-white py-1.5 pl-8 pr-2.5 text-xs"
                />
              </div>
              <div className="flex items-center gap-1.5">
                <Button
                  size="sm"
                  data-testid="agents-filter-all"
                  variant={!installedOnly ? "primary" : "secondary"}
                  onClick={() => setInstalledOnly(false)}
                >
                  <span>{t("agentV11FilterAll")}</span>
                </Button>
                <Button
                  size="sm"
                  data-testid="agents-filter-installed"
                  variant={installedOnly ? "primary" : "secondary"}
                  onClick={() => setInstalledOnly(true)}
                >
                  <span>{t("agentV11FilterInstalled")}</span>
                </Button>
              </div>
            </div>

            <div className="max-h-[560px] divide-y divide-ink-100 overflow-y-auto">
              {filteredInventory.map((ag) => (
                <button
                  key={ag.id}
                  type="button"
                  data-testid={`agent-adapter-card-${ag.id}`}
                  onClick={() => setSelectedAgent(ag.id)}
                  className={`flex w-full items-start justify-between gap-2 px-3 py-2.5 text-left text-xs transition ${
                    selectedAgent === ag.id
                      ? "bg-accent-soft/70"
                      : "bg-white hover:bg-ink-50"
                  }`}
                >
                  <div className="min-w-0 space-y-0.5">
                    <div className="flex items-center gap-1.5 font-semibold text-ink-900">
                      <Bot className="h-3.5 w-3.5 shrink-0 text-accent" />
                      <span className="truncate">{ag.name}</span>
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5 font-mono text-[10px] text-ink-500">
                      <span>{ag.id}</span>
                      <Badge tone="neutral">{kindBadgeLabel(ag.kind)}</Badge>
                    </div>
                  </div>
                  <Badge tone={ag.detected ? "good" : "neutral"}>
                    {ag.detected ? t("v2InstalledBadge") : t("v2NotDetectedBadge")}
                  </Badge>
                </button>
              ))}
            </div>
          </Panel>
        </div>

        {/* Right Detail Pane: Single-Agent 5 Tabs */}
        <div className="space-y-4 lg:col-span-8">
          <Panel data-testid="agent-single-detail-header">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-ink-100 px-4 py-3">
              <div className="space-y-0.5">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-sm font-bold text-ink-900">
                    {selectedInventoryItem?.name ?? selectedAgent}
                  </span>
                  <span className="font-mono text-xs text-ink-500">{selectedAgent}</span>
                  {selectedInventoryItem && (
                    <Badge tone={selectedInventoryItem.detected ? "good" : "neutral"}>
                      {selectedInventoryItem.detected
                        ? t("v2InstalledBadge")
                        : t("v2NotDetectedBadge")}
                    </Badge>
                  )}
                </div>
                {selectedInventoryItem?.mcp_config_path && (
                  <div className="font-mono text-[11px] text-ink-500">
                    {`${selectedInventoryItem.mcp_format.toUpperCase()} · ${selectedInventoryItem.mcp_config_path}`}
                  </div>
                )}
              </div>
              <Button
                size="sm"
                variant="secondary"
                data-testid="agent-open-config-dir-btn"
                disabled={busy}
                onClick={() => void handleOpenAgentDir("config")}
              >
                <FolderOpen className="h-3.5 w-3.5" />
                <span>{t("agentV11OpenConfigDirBtn")}</span>
              </Button>
            </div>

            <div
              role="tablist"
              aria-label={t("v2AgentDetectedTitle")}
              data-testid="agent-v11-detail-tabs"
              className="flex flex-wrap gap-1.5 px-4 py-2.5"
            >
              {(
                [
                  ["overview", "agentV11TabOverview"],
                  ["mcp", "agentV11TabMcp"],
                  ["plugins", "agentV11TabPlugins"],
                  ["skills", "agentV11TabSkills"],
                  ["sessions", "agentV11TabSessions"],
                  ["software", "agentV11TabSoftware"],
                ] as const
              ).map(([tabId, labelKey]) => (
                <Button
                  key={tabId}
                  size="sm"
                  role="tab"
                  aria-selected={detailTab === tabId}
                  data-testid={`agent-v11-tab-${tabId}`}
                  variant={detailTab === tabId ? "primary" : "secondary"}
                  onClick={() => setDetailTab(tabId)}
                >
                  <span>{t(labelKey)}</span>
                </Button>
              ))}
            </div>
          </Panel>

          {saveError && (
            <ActionErrorBanner
              testId="agent-mcp-save-error"
              step={t("errStepMcpSave")}
              message={saveError}
              hint={saveErrorHint}
              traceId={saveErrorTraceId}
            />
          )}

          {notice && (
            <div className="rounded-lg border border-emerald-200 bg-emerald-50 px-3 py-2 text-xs text-emerald-900">
              {notice}
            </div>
          )}

          {/* Tab 1: Overview (Capability Matrix + Collapsible wpmmcc Control-Plane Integration) */}
          {detailTab === "overview" && (
            <div className="space-y-4" data-testid="agent-v11-panel-overview">
              {selectedInventoryItem && (
                <Panel>
                  <PanelHeader
                    title={t("agentV11CapabilitiesTitle")}
                    desc={selectedInventoryItem.config_dirs.join(" · ") || selectedInventoryItem.id}
                  />
                  <div className="flex flex-wrap gap-1.5 px-4 py-3 text-xs">
                    <Badge tone={selectedInventoryItem.capabilities.mcp_read ? "good" : "neutral"}>
                      {`MCP Read: ${String(selectedInventoryItem.capabilities.mcp_read)}`}
                    </Badge>
                    <Badge tone={selectedInventoryItem.capabilities.mcp_write ? "good" : "neutral"}>
                      {`MCP Write: ${String(selectedInventoryItem.capabilities.mcp_write)}`}
                    </Badge>
                    <Badge tone={selectedInventoryItem.capabilities.plugins ? "good" : "neutral"}>
                      {`Plugins: ${String(selectedInventoryItem.capabilities.plugins)}`}
                    </Badge>
                    <Badge tone={selectedInventoryItem.capabilities.skills ? "good" : "neutral"}>
                      {`Skills: ${String(selectedInventoryItem.capabilities.skills)}`}
                    </Badge>
                    <Badge
                      tone={selectedInventoryItem.capabilities.sessions_list ? "good" : "warn"}
                    >
                      {`Sessions: ${selectedInventoryItem.session_layout}`}
                    </Badge>
                  </div>
                </Panel>
              )}

              {/* Collapsible wpmmcc Control-Plane Section (open by default for seamless compatibility) */}
              <details
                open
                data-testid="agent-wpmmcc-control-plane-details"
                className="rounded-2xl border border-ink-200 bg-white"
              >
                <summary className="cursor-pointer select-none px-4 py-3 text-xs font-semibold text-ink-800">
                  {t("agentV11WpmmccControlPlaneTitle")}
                </summary>
                <div className="space-y-4 border-t border-ink-100 p-4">
                  <Panel>
                    <PanelHeader
                      title={
                        <div className="flex flex-wrap items-center gap-2">
                          <span>{t("v2AgentMcpAcpTitle", { agent: selectedAgent })}</span>
                          <span
                            data-testid="agent-config-status-badge"
                            data-config-state={configState}
                          >
                            <Badge
                              tone={
                                configState === "configured"
                                  ? "good"
                                  : configState === "error"
                                    ? "danger"
                                    : configState === "loading"
                                      ? "accent"
                                      : "neutral"
                              }
                            >
                              {configState === "loading"
                                ? t("agentsCfgStatusLoading")
                                : configState === "configured"
                                  ? t("agentsCfgStatusConfigured")
                                  : configState === "error"
                                    ? t("agentsCfgStatusError")
                                    : t("agentsCfgStatusUnconfigured")}
                            </Badge>
                          </span>
                        </div>
                      }
                      desc={t("v2AgentMcpAcpDesc")}
                      action={
                        <Button
                          size="sm"
                          data-testid="agent-config-save-btn"
                          disabled={!canSave}
                          onClick={() => setSaveConfirmOpen(true)}
                        >
                          <Save className="h-3.5 w-3.5" />
                          <span>{t("v2SaveConfigBtn")}</span>
                        </Button>
                      }
                    />

                    {configState === "error" && (
                      <div
                        data-testid="agent-config-error-banner"
                        role="alert"
                        className="mx-4 mt-3 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-900"
                      >
                        <div className="flex items-start gap-2">
                          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-rose-600" />
                          <span>{configError ?? t("agentsCfgLoadErrFallback")}</span>
                        </div>
                        <Button
                          size="sm"
                          variant="secondary"
                          data-testid="agent-config-retry-btn"
                          onClick={() => void loadAgentConfig(selectedAgent)}
                        >
                          <RotateCcw className="h-3.5 w-3.5" />
                          <span>{t("agentsCfgRetryLoadBtn")}</span>
                        </Button>
                      </div>
                    )}

                    <div className="grid gap-3 px-4 py-4 md:grid-cols-2">
                      <Field label={t("v2AgentTargetSelectLabel")}>
                        <select
                          data-testid="agent-target-select"
                          value={selectedAgent}
                          onChange={(e) => setSelectedAgent(e.target.value)}
                          className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 text-xs"
                        >
                          {allTargetAgentChoices.map((ag) => (
                            <option key={ag.id} value={ag.id}>
                              {ag.name}
                            </option>
                          ))}
                        </select>
                      </Field>

                      <Field label={t("v2AgentAcpArgsLabel")}>
                        <div className="flex items-center gap-2">
                          <input
                            type="checkbox"
                            disabled={configLoading}
                            checked={acpEnabled}
                            onChange={(e) => setAcpEnabled(e.target.checked)}
                          />
                          <input
                            type="text"
                            data-testid="agent-acp-args-input"
                            disabled={configLoading}
                            value={acpArgs}
                            onChange={(e) => setAcpArgs(e.target.value)}
                            placeholder="--acp"
                            className="flex-1 rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                          />
                        </div>
                      </Field>

                      <Field label={t("v2AgentFailoverAccountsLabel")}>
                        <input
                          type="text"
                          data-testid="agent-failover-accounts-input"
                          disabled={configLoading}
                          value={failoverAccounts}
                          onChange={(e) => setFailoverAccounts(e.target.value)}
                          placeholder="primary,backup-pro"
                          className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                        />
                      </Field>

                      <Field label={t("v2AgentPluginsCsvLabel")}>
                        <div className="flex items-center gap-2">
                          <Plug className="h-4 w-4 text-ink-400" />
                          <input
                            type="text"
                            data-testid="agent-plugins-csv-input"
                            disabled={configLoading}
                            value={pluginsCsv}
                            onChange={(e) => setPluginsCsv(e.target.value)}
                            placeholder="superpowers,code-review"
                            className="flex-1 rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                          />
                        </div>
                      </Field>

                      <div className="md:col-span-2">
                        <Field label={t("v2AgentExtraMcpJsonLabel")}>
                          <div className="space-y-1.5">
                            <label className="inline-flex items-center gap-2 text-xs text-ink-700">
                              <input
                                type="checkbox"
                                disabled={configLoading}
                                checked={mcpEnabled}
                                onChange={(e) => setMcpEnabled(e.target.checked)}
                              />
                              <TerminalSquare className="h-3.5 w-3.5 text-accent" />
                              <span>{t("v2AgentEnableStdioMcpLabel")}</span>
                            </label>
                            <textarea
                              rows={3}
                              data-testid="agent-extra-mcp-json-input"
                              disabled={configLoading}
                              value={mcpExtraJson}
                              onChange={(e) => setMcpExtraJson(e.target.value)}
                              placeholder='{"custom-mcp": {"command": "npx", "args": []}}'
                              className="w-full rounded-lg border border-ink-200 p-2.5 font-mono text-xs"
                            />
                          </div>
                        </Field>
                      </div>
                    </div>

                    <div
                      data-testid="agent-config-diff-summary"
                      className="mx-4 mb-3 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-ink-200 bg-ink-50/70 px-3 py-2 text-[11px] text-ink-700"
                    >
                      <span>
                        {t("agentsCfgSaveTargetLabel")}
                        <code className="font-mono font-semibold text-ink-900">
                          {selectedAgent}
                        </code>
                      </span>
                      <span>
                        {pendingDiffItems.length === 0
                          ? t("agentsCfgNoUnsavedChanges")
                          : t("agentsCfgPendingChangesSummary", {
                              count: pendingDiffItems.length,
                              fields: pendingDiffItems
                                .map((d) => d.label)
                                .join(t("agentsCfgListSep")),
                            })}
                      </span>
                    </div>
                  </Panel>

                  <Panel data-testid="agent-mounted-extensions-panel">
                    <PanelHeader
                      title={t("agentMountedExtTitle")}
                      desc={t("agentMountedExtDescForAgent", { agent: selectedAgent })}
                      action={
                        <div className="flex flex-wrap items-center gap-1.5">
                          <Button
                            size="sm"
                            variant="secondary"
                            data-testid="agent-mount-new-skill-btn"
                            onClick={() => navigateToMountCatalog("skills")}
                          >
                            <Sparkles className="h-3.5 w-3.5" />
                            <span>{t("agentMountNewSkillBtn")}</span>
                          </Button>
                          <Button
                            size="sm"
                            variant="secondary"
                            data-testid="agent-mount-new-plugin-btn"
                            onClick={() => navigateToMountCatalog("plugins")}
                          >
                            <Puzzle className="h-3.5 w-3.5" />
                            <span>{t("agentMountNewPluginBtn")}</span>
                          </Button>
                          <Button
                            size="sm"
                            variant="secondary"
                            data-testid="agent-mount-new-mcp-btn"
                            onClick={() => navigateToMountCatalog("mcp")}
                          >
                            <Server className="h-3.5 w-3.5" />
                            <span>{t("agentMountNewMcpBtn")}</span>
                          </Button>
                        </div>
                      }
                    />
                    <div className="divide-y divide-ink-100">
                      {mountedForSelectedAgent.length === 0 ? (
                        <div className="px-4 py-4 text-xs text-ink-500">
                          {t("agentMountedExtEmptyForAgent", { agent: selectedAgent })}
                        </div>
                      ) : (
                        mountedForSelectedAgent.map((ext) => {
                          const rowKey = `${ext.skill_id}:${ext.scope || "global"}`;
                          const confirming = confirmUninstallExtKey === rowKey;
                          return (
                            <div
                              key={rowKey}
                              data-testid={`agent-mounted-ext-row-${ext.skill_id}`}
                              className="flex flex-wrap items-center justify-between gap-2 px-4 py-3 text-xs"
                            >
                              <div className="min-w-0 space-y-0.5">
                                <div className="flex flex-wrap items-center gap-1.5">
                                  <span className="font-semibold text-ink-900">
                                    {ext.name || ext.slug || ext.skill_id}
                                  </span>
                                  <Badge tone="neutral">{ext.kind}</Badge>
                                  {ext.version && (
                                    <Badge tone="accent">{`v${ext.version}`}</Badge>
                                  )}
                                  <Badge tone="good">{ext.scope || "global"}</Badge>
                                </div>
                                {ext.mounted_paths?.[0] && (
                                  <div className="truncate font-mono text-[10px] text-ink-500">
                                    {ext.mounted_paths[0]}
                                  </div>
                                )}
                              </div>
                              <div className="flex shrink-0 items-center gap-1.5">
                                {confirming ? (
                                  <>
                                    <Button
                                      size="sm"
                                      variant="danger"
                                      data-testid={`agent-mounted-ext-uninstall-confirm-${ext.skill_id}`}
                                      disabled={busy}
                                      onClick={() => void handleUninstallMountedExtension(ext)}
                                    >
                                      <span>{t("installedExtUninstallConfirmBtn")}</span>
                                    </Button>
                                    <Button
                                      size="sm"
                                      variant="secondary"
                                      onClick={() => setConfirmUninstallExtKey(null)}
                                    >
                                      <span>{t("cancelBtn")}</span>
                                    </Button>
                                  </>
                                ) : (
                                  <Button
                                    size="sm"
                                    variant="secondary"
                                    data-testid={`agent-mounted-ext-uninstall-${ext.skill_id}`}
                                    disabled={busy}
                                    onClick={() => setConfirmUninstallExtKey(rowKey)}
                                  >
                                    <Trash2 className="h-3 w-3" />
                                    <span>{t("installedExtUninstallBtn")}</span>
                                  </Button>
                                )}
                              </div>
                            </div>
                          );
                        })
                      )}
                    </div>
                  </Panel>

                  <IssuesAgentsTab
                    projectDir={projectDir}
                    refreshToken={refreshToken}
                    sections={["agents", "runs"]}
                    hideMountedExtensions
                  />
                </div>
              </details>
            </div>
          )}

          {/* Tab 2: Single-Agent Native MCP Configs (M5-03 & M3-03) */}
          {detailTab === "mcp" && (
            <Panel data-testid="agent-v11-panel-mcp">
              <PanelHeader
                title={`${selectedAgent} · ${t("agentV11TabMcp")}`}
                desc={mcpList?.config_path || selectedInventoryItem?.mcp_config_path || "-"}
                action={
                  <div className="flex flex-wrap items-center gap-1.5">
                    <Button
                      size="sm"
                      variant={mcpScope === "global" ? "primary" : "secondary"}
                      data-testid="agent-mcp-scope-global"
                      onClick={() => setMcpScope("global")}
                    >
                      <span>{t("agentV11McpScopeGlobal")}</span>
                    </Button>
                    <Button
                      size="sm"
                      variant={mcpScope === "project" ? "primary" : "secondary"}
                      data-testid="agent-mcp-scope-project"
                      disabled={!projectDir.trim()}
                      onClick={() => setMcpScope("project")}
                    >
                      <span>{t("agentV11McpScopeProject")}</span>
                    </Button>
                    <Button
                      size="sm"
                      variant="secondary"
                      onClick={() => void handleOpenAgentDir("mcp")}
                    >
                      <FolderOpen className="h-3.5 w-3.5" />
                      <span>{t("agentV11OpenDirBtn")}</span>
                    </Button>
                  </div>
                }
              />
              <div className="space-y-3 p-4 text-xs">
                <div
                  data-testid="agent-mcp-three-sources-notice"
                  className="flex items-start gap-2 rounded-xl border border-indigo-200 bg-indigo-50/70 px-3 py-2 text-[11px] text-indigo-950"
                >
                  <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-indigo-700" />
                  <div>
                    <span className="font-semibold">{`${t("mcpThreeSourcesScopeTitle")}: `}</span>
                    {t("mcpThreeSourcesScopeBody")}
                  </div>
                </div>

                {mcpList?.syntax_error && (
                  <div
                    role="alert"
                    data-testid="agent-mcp-syntax-error"
                    className="rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-rose-900"
                  >
                    {mcpList.syntax_error}
                  </div>
                )}

                {mcpList && !mcpList.writable && !mcpList.syntax_error && (
                  <div
                    data-testid="agent-mcp-readonly-hint"
                    className="rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-amber-950"
                  >
                    {t("agentV11McpReadOnlyHint")}
                  </div>
                )}

                {!mcpList || mcpList.servers.length === 0 ? (
                  <div className="text-ink-500">{t("agentV11McpEmpty")}</div>
                ) : (
                  <div className="divide-y divide-ink-100 rounded-xl border border-ink-200">
                    {mcpList.servers.map((srv) => (
                      <div
                        key={srv.server_key}
                        data-testid={`agent-mcp-row-${srv.server_key}`}
                        className="flex flex-wrap items-center justify-between gap-2 px-3 py-2.5"
                      >
                        <div className="min-w-0 space-y-0.5">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span className="font-mono font-semibold text-ink-900">
                              {srv.server_key}
                            </span>
                            <Badge tone="neutral">{srv.transport}</Badge>
                            {(srv.redacted_keys?.length ?? 0) > 0 && (
                              <Badge tone="warn">{t("agentV11McpRedactedBadge")}</Badge>
                            )}
                          </div>
                          <div className="truncate font-mono text-[11px] text-ink-500">
                            {srv.url ||
                              [srv.command, ...(srv.args ?? [])].filter(Boolean).join(" ") ||
                              "-"}
                          </div>
                        </div>
                        <div className="flex flex-wrap items-center gap-1.5">
                          <Button
                            size="sm"
                            variant="secondary"
                            data-testid={`agent-mcp-edit-${srv.server_key}`}
                            onClick={() => {
                              const argsArr = Array.isArray(srv.args) ? [...srv.args] : [];
                              const envFormatted = formatKeyValLines(
                                srv.env as Record<string, string> | undefined
                              );
                              const headersFormatted = formatKeyValLines(
                                (srv as { headers?: Record<string, string> }).headers
                              );
                              setMcpServerKey(srv.server_key);
                              setMcpCommand(srv.command ?? "");
                              setMcpArgsItems(argsArr);
                              setMcpUrl(srv.url ?? "");
                              setMcpEnvText(envFormatted);
                              setMcpHeadersText(headersFormatted);
                              setMcpEditBaseline({
                                serverKey: srv.server_key,
                                command: srv.command ?? "",
                                args: argsArr,
                                url: srv.url ?? "",
                                envText: envFormatted,
                                headersText: headersFormatted,
                              });
                            }}
                          >
                            <span>{t("fadeAppShortcutEditBtn")}</span>
                          </Button>
                          {mcpList.writable && (
                            <Button
                              size="sm"
                              variant="secondary"
                              data-testid={`agent-mcp-delete-${srv.server_key}`}
                              disabled={busy}
                              onClick={() => void handleSingleAgentMcpDeletePreview(srv.server_key)}
                            >
                              <Trash2 className="h-3.5 w-3.5" />
                              <span>{t("agentV11McpDeleteBtn")}</span>
                            </Button>
                          )}
                        </div>
                      </div>
                    ))}
                  </div>
                )}

                {(!mcpList || mcpList.writable) && (
                  <div className="space-y-2.5 rounded-xl border border-ink-200 bg-ink-50/40 p-3">
                    <div className="font-semibold text-ink-900">{t("agentV11McpAddTitle")}</div>
                    <div className="grid gap-2 md:grid-cols-2">
                      <Field label={t("agentV11McpServerKeyLabel")}>
                        <input
                          type="text"
                          data-testid="agent-mcp-key-input"
                          value={mcpServerKey}
                          onChange={(e) => setMcpServerKey(e.target.value)}
                          className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 font-mono text-xs"
                        />
                      </Field>
                      <Field label={t("agentV11McpCommandLabel")}>
                        <input
                          type="text"
                          data-testid="agent-mcp-cmd-input"
                          value={mcpCommand}
                          onChange={(e) => setMcpCommand(e.target.value)}
                          className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 font-mono text-xs"
                        />
                      </Field>
                      <div className="md:col-span-2">
                        <Field label={t("agentV11McpArgsLabel")}>
                          <div className="space-y-1.5" data-testid="agent-mcp-args-list">
                            {mcpArgsItems.length === 0 ? (
                              <div className="text-[11px] text-ink-400">{t("agentV11McpArgsEmpty")}</div>
                            ) : (
                              mcpArgsItems.map((arg, idx) => (
                                <div key={idx} className="flex items-center gap-1.5">
                                  <input
                                    type="text"
                                    data-testid={`agent-mcp-arg-item-${idx}`}
                                    value={arg}
                                    placeholder={t("agentV11McpArgsPlaceholder")}
                                    onChange={(e) => {
                                      const nextVal = e.target.value;
                                      setMcpArgsItems((prev) =>
                                        prev.map((item, i) => (i === idx ? nextVal : item))
                                      );
                                    }}
                                    className="flex-1 rounded-lg border border-ink-200 bg-white px-2.5 py-1 font-mono text-xs"
                                  />
                                  <button
                                    type="button"
                                    data-testid={`agent-mcp-arg-remove-${idx}`}
                                    onClick={() =>
                                      setMcpArgsItems((prev) => prev.filter((_, i) => i !== idx))
                                    }
                                    className="rounded border border-ink-200 bg-white px-2 py-1 text-[11px] text-ink-600 hover:bg-rose-50 hover:text-rose-700"
                                  >
                                    ×
                                  </button>
                                </div>
                              ))
                            )}
                            <button
                              type="button"
                              data-testid="agent-mcp-arg-add-btn"
                              onClick={() => setMcpArgsItems((prev) => [...prev, ""])}
                              className="rounded-lg border border-ink-200 bg-white px-2.5 py-1 text-[11px] font-medium text-ink-700 hover:bg-ink-50"
                            >
                              + {t("agentV11McpArgsAddBtn")}
                            </button>
                          </div>
                        </Field>
                      </div>
                      <Field label={t("agentV11McpUrlLabel")}>
                        <input
                          type="text"
                          data-testid="agent-mcp-url-input"
                          value={mcpUrl}
                          onChange={(e) => setMcpUrl(e.target.value)}
                          className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 font-mono text-xs"
                        />
                      </Field>
                      <Field label={t("agentV11McpHeadersLabel")}>
                        <textarea
                          rows={2}
                          data-testid="agent-mcp-headers-input"
                          value={mcpHeadersText}
                          onChange={(e) => setMcpHeadersText(e.target.value)}
                          className="w-full rounded-lg border border-ink-200 bg-white p-2 font-mono text-xs"
                        />
                      </Field>
                      <div className="md:col-span-2">
                        <Field label={t("agentV11McpEnvLabel")}>
                          <textarea
                            rows={2}
                            data-testid="agent-mcp-env-input"
                            value={mcpEnvText}
                            onChange={(e) => setMcpEnvText(e.target.value)}
                            className="w-full rounded-lg border border-ink-200 bg-white p-2 font-mono text-xs"
                          />
                        </Field>
                      </div>
                    </div>
                    {mcpPendingPreview && (
                      <div
                        data-testid="agent-mcp-preview-panel"
                        className="space-y-2 rounded-lg border border-accent/40 bg-white p-2.5"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-semibold text-ink-900">
                            {mcpPendingPreview.mode === "delete"
                              ? t("agentV11McpDeletePreviewTitle", {
                                  key: mcpPendingPreview.serverKey,
                                })
                              : t("agentV11McpPreviewTitle")}
                          </span>
                          <button
                            type="button"
                            data-testid="agent-mcp-preview-close-btn"
                            onClick={() => setMcpPendingPreview(null)}
                            className="rounded border border-ink-200 px-2 py-0.5 text-[11px] text-ink-600 hover:bg-ink-50"
                          >
                            {t("agentV11McpPreviewCloseBtn")}
                          </button>
                        </div>
                        <pre
                          data-testid="agent-mcp-diff-preview"
                          className="max-h-36 overflow-auto rounded-lg bg-slate-900 p-2.5 font-mono text-[11px] text-slate-100"
                        >
                          {mcpPendingPreview.diff}
                        </pre>
                        <div className="flex flex-wrap gap-2">
                          {mcpPendingPreview.mode === "delete" ? (
                            <Button
                              size="sm"
                              data-testid="agent-mcp-confirm-delete-btn"
                              disabled={busy}
                              onClick={() =>
                                void handleSingleAgentMcpDeleteConfirm(
                                  mcpPendingPreview.serverKey,
                                  mcpPendingPreview.fileSha256
                                )
                              }
                            >
                              <Trash2 className="h-3.5 w-3.5" />
                              <span>{t("agentV11McpConfirmDeleteBtn")}</span>
                            </Button>
                          ) : (
                            <Button
                              size="sm"
                              data-testid="agent-mcp-confirm-apply-btn"
                              disabled={busy}
                              onClick={() => void handleSingleAgentMcpSubmit(false)}
                            >
                              <Save className="h-3.5 w-3.5" />
                              <span>{t("agentV11McpConfirmApplyBtn")}</span>
                            </Button>
                          )}
                        </div>
                      </div>
                    )}
                    <div className="flex flex-wrap gap-2">
                      <Button
                        size="sm"
                        variant="secondary"
                        data-testid="agent-mcp-preview-btn"
                        disabled={busy || !mcpServerKey.trim()}
                        onClick={() => void handleSingleAgentMcpSubmit(true)}
                      >
                        <span>{t("agentV11McpPreviewDiffBtn")}</span>
                      </Button>
                      <Button
                        size="sm"
                        data-testid="agent-mcp-save-btn"
                        disabled={busy || !mcpServerKey.trim()}
                        onClick={() => void handleSingleAgentMcpSubmit(false)}
                      >
                        <Save className="h-3.5 w-3.5" />
                        <span>{t("agentV11McpSaveBtn")}</span>
                      </Button>
                    </div>
                  </div>
                )}
              </div>
            </Panel>
          )}

          {/* Tab 3: Single-Agent Plugins (M5-04) */}
          {detailTab === "plugins" && (
            <Panel data-testid="agent-v11-panel-plugins">
              <PanelHeader
                title={`${selectedAgent} · ${t("agentV11TabPlugins")}`}
                desc={pluginList?.dirs.join(" · ") || "-"}
                action={
                  <Button
                    size="sm"
                    variant="secondary"
                    onClick={() => void handleOpenAgentDir("plugins")}
                  >
                    <FolderOpen className="h-3.5 w-3.5" />
                    <span>{t("agentV11OpenDirBtn")}</span>
                  </Button>
                }
              />
              <div className="space-y-2 p-4 text-xs">
                {pluginList && !pluginList.supported ? (
                  <div
                    data-testid="agent-plugins-unsupported"
                    className="space-y-1 rounded-xl border border-amber-200 bg-amber-50 p-3 text-amber-950"
                  >
                    <div className="font-semibold">{t("agentV11PluginsUnsupportedTitle")}</div>
                    <p className="text-[11px]">{pluginList.note}</p>
                  </div>
                ) : !pluginList || pluginList.plugins.length === 0 ? (
                  <div className="text-ink-500">{t("agentV11PluginsEmpty")}</div>
                ) : (
                  pluginList.plugins.map((pl) => (
                    <div
                      key={pl.plugin_id}
                      data-testid={`agent-plugin-row-${pl.plugin_id}`}
                      className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-ink-200 bg-white px-3 py-2"
                    >
                      <div className="space-y-0.5">
                        <div className="flex items-center gap-2 font-semibold text-ink-900">
                          <span>{pl.name}</span>
                          <Badge tone={pl.enabled ? "good" : "warn"}>
                            {pl.enabled ? "enabled" : "disabled"}
                          </Badge>
                        </div>
                        <div className="font-mono text-[11px] text-ink-500">{pl.path}</div>
                      </div>
                      <div className="flex items-center gap-1.5">
                        <Button
                          size="sm"
                          variant="secondary"
                          data-testid={`agent-plugin-toggle-${pl.plugin_id}`}
                          disabled={busy}
                          onClick={() => void handleTogglePlugin(pl)}
                        >
                          <span>
                            {pl.enabled
                              ? t("agentV11PluginDisableBtn")
                              : t("agentV11PluginEnableBtn")}
                          </span>
                        </Button>
                        <Button
                          size="sm"
                          variant="secondary"
                          data-testid={`agent-plugin-remove-${pl.plugin_id}`}
                          disabled={busy}
                          onClick={() => void handleRemovePlugin(pl)}
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                          <span>{t("agentV11PluginRemoveBtn")}</span>
                        </Button>
                      </div>
                    </div>
                  ))
                )}
              </div>
            </Panel>
          )}

          {/* Tab 4: Single-Agent Skills (M5-04) */}
          {detailTab === "skills" && (
            <Panel data-testid="agent-v11-panel-skills">
              <PanelHeader
                title={`${selectedAgent} · ${t("agentV11TabSkills")}`}
                desc={skillList?.skills_root || selectedInventoryItem?.skills_root || "-"}
                action={
                  <Button
                    size="sm"
                    variant="secondary"
                    onClick={() => void handleOpenAgentDir("skills")}
                  >
                    <FolderOpen className="h-3.5 w-3.5" />
                    <span>{t("agentV11OpenDirBtn")}</span>
                  </Button>
                }
              />
              <div className="space-y-3 p-4 text-xs">
                {!skillList || skillList.skills.length === 0 ? (
                  <div className="text-ink-500">{t("agentV11SkillsEmpty")}</div>
                ) : (
                  <div className="divide-y divide-ink-100 rounded-xl border border-ink-200">
                    {skillList.skills.map((sk) => (
                      <div
                        key={sk.skill_name}
                        data-testid={`agent-skill-row-${sk.skill_name}`}
                        className="flex flex-wrap items-center justify-between gap-2 px-3 py-2"
                      >
                        <div className="space-y-0.5">
                          <div className="font-semibold text-ink-900">{sk.skill_name}</div>
                          <div className="font-mono text-[11px] text-ink-500">{sk.path}</div>
                        </div>
                        <Button
                          size="sm"
                          variant="secondary"
                          data-testid={`agent-skill-remove-${sk.skill_name}`}
                          disabled={busy}
                          onClick={() => void handleRemoveSingleSkill(sk)}
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                          <span>{t("agentV11PluginRemoveBtn")}</span>
                        </Button>
                      </div>
                    ))}
                  </div>
                )}

                <div className="space-y-2 rounded-xl border border-ink-200 bg-ink-50/40 p-3">
                  <div className="font-semibold text-ink-900">
                    {t("agentV11SkillInstallTitle")}
                  </div>
                  <input
                    type="text"
                    data-testid="agent-skill-name-input"
                    value={newSkillName}
                    onChange={(e) => setNewSkillName(e.target.value)}
                    placeholder={t("agentV11SkillNamePlaceholder")}
                    className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 font-mono text-xs"
                  />
                  <textarea
                    rows={3}
                    data-testid="agent-skill-md-input"
                    value={newSkillMd}
                    onChange={(e) => setNewSkillMd(e.target.value)}
                    placeholder={t("agentV11SkillMdPlaceholder")}
                    className="w-full rounded-lg border border-ink-200 bg-white p-2 font-mono text-xs"
                  />
                  <Button
                    size="sm"
                    data-testid="agent-skill-install-btn"
                    disabled={busy || !newSkillName.trim() || !newSkillMd.trim()}
                    onClick={() => void handleInstallSingleSkill("confirm")}
                  >
                    <Sparkles className="h-3.5 w-3.5" />
                    <span>{t("agentV11SkillInstallBtn")}</span>
                  </Button>
                  {skillConflict && (
                    <div
                      data-testid="agent-skill-conflict-dialog"
                      className="space-y-2 rounded-lg border border-amber-300 bg-amber-50 p-3 text-xs text-amber-950"
                    >
                      <div className="font-semibold">
                        {t("agentV11SkillConflictTitle", { name: skillConflict.skillName })}
                      </div>
                      <div className="text-[11px]">{t("agentV11SkillConflictDesc")}</div>
                      <pre
                        data-testid="agent-skill-conflict-diff"
                        className="max-h-32 overflow-auto rounded bg-slate-900 p-2 font-mono text-[11px] text-slate-100"
                      >
                        {skillConflict.diffPreview}
                      </pre>
                      <div className="flex flex-wrap items-center gap-2">
                        <Button
                          size="sm"
                          data-testid="agent-skill-conflict-overwrite-btn"
                          disabled={busy}
                          onClick={() => void handleInstallSingleSkill("overwrite")}
                        >
                          <span>{t("agentV11SkillConflictOverwriteBtn")}</span>
                        </Button>
                        <input
                          type="text"
                          data-testid="agent-skill-conflict-rename-input"
                          value={skillConflict.renameTo}
                          onChange={(e) =>
                            setSkillConflict((prev) =>
                              prev ? { ...prev, renameTo: e.target.value } : null
                            )
                          }
                          placeholder={t("agentV11SkillConflictRenamePlaceholder")}
                          className="rounded-lg border border-amber-300 bg-white px-2 py-1 font-mono text-xs text-ink-900"
                        />
                        <Button
                          size="sm"
                          variant="secondary"
                          data-testid="agent-skill-conflict-rename-btn"
                          disabled={busy || !skillConflict.renameTo.trim()}
                          onClick={() =>
                            void handleInstallSingleSkill("rename", skillConflict.renameTo)
                          }
                        >
                          <span>{t("agentV11SkillConflictRenameBtn")}</span>
                        </Button>
                        <Button
                          size="sm"
                          variant="secondary"
                          data-testid="agent-skill-conflict-cancel-btn"
                          disabled={busy}
                          onClick={() => setSkillConflict(null)}
                        >
                          <span>{t("fadeAppDeployPlanCancelBtn")}</span>
                        </Button>
                      </div>
                    </div>
                  )}
                </div>
              </div>
            </Panel>
          )}

          {/* Tab 5: File-Level Session Files (M5-05, metadata-only, zero content parsing) */}
          {detailTab === "sessions" && (
            <Panel data-testid="agent-v11-panel-sessions">
              <PanelHeader
                title={`${selectedAgent} · ${t("agentV11TabSessions")}`}
                desc={sessionList?.roots.join(" · ") || "-"}
                action={
                  <Button
                    size="sm"
                    variant="secondary"
                    data-testid="agent-sessions-open-dir-btn"
                    onClick={() => void handleOpenAgentDir("sessions")}
                  >
                    <FolderOpen className="h-3.5 w-3.5" />
                    <span>{t("agentV11OpenDirBtn")}</span>
                  </Button>
                }
              />
              <div className="space-y-3 p-4 text-xs">
                <div
                  data-testid="agent-sessions-boundary-notice"
                  className="rounded-xl border border-ink-200 bg-ink-50/70 px-3 py-2 text-[11px] text-ink-700"
                >
                  {t("agentV11SessionsMetadataOnlyNotice")}
                </div>

                {sessionList && !sessionList.supported ? (
                  <div
                    data-testid="agent-sessions-unsupported"
                    className="space-y-1.5 rounded-xl border border-amber-200 bg-amber-50 p-3 text-amber-950"
                  >
                    <div className="font-semibold">{t("agentV11SessionsUnsupportedTitle")}</div>
                    <p className="text-[11px]">{sessionList.unsupported_reason}</p>
                  </div>
                ) : (
                  <>
                    <div className="flex flex-wrap items-center gap-2">
                      <input
                        type="text"
                        data-testid="agent-sessions-search-input"
                        aria-label={t("agentV11SessionsSearchPlaceholder")}
                        value={sessionQuery}
                        onChange={(e) => setSessionQuery(e.target.value)}
                        placeholder={t("agentV11SessionsSearchPlaceholder")}
                        className="min-w-[200px] flex-1 rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs"
                      />
                      <select
                        data-testid="agent-sessions-sort-select"
                        aria-label={t("agentV11SessionsSortModified")}
                        value={sessionSort}
                        onChange={(e) =>
                          setSessionSort(
                            e.target.value as "modified_desc" | "size_desc" | "name_asc"
                          )
                        }
                        className="rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs"
                      >
                        <option value="modified_desc">{t("agentV11SessionsSortModified")}</option>
                        <option value="size_desc">{t("agentV11SessionsSortSize")}</option>
                        <option value="name_asc">{t("agentV11SessionsSortName")}</option>
                      </select>
                      {sessionList?.cleanup_supported && (
                        <Button
                          size="sm"
                          variant="danger"
                          data-testid="agent-sessions-cleanup-btn"
                          disabled={busy || selectedSessionPaths.length === 0}
                          onClick={() => setSessionCleanupConfirmOpen(true)}
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                          <span>
                            {t("agentV11SessionsCleanupBtn", {
                              count: selectedSessionPaths.length,
                            })}
                          </span>
                        </Button>
                      )}
                    </div>

                    {!sessionList || sessionList.sessions.length === 0 ? (
                      <div className="text-ink-500">{t("agentV11SessionsEmpty")}</div>
                    ) : (
                      <div className="divide-y divide-ink-100 rounded-xl border border-ink-200">
                        {sessionList.sessions.map((s) => {
                          const checked = selectedSessionPaths.includes(s.rel_path);
                          return (
                            <label
                              key={s.rel_path}
                              data-testid={`agent-session-row-${s.file_name}`}
                              className="flex cursor-pointer flex-wrap items-center justify-between gap-2 px-3 py-2 hover:bg-ink-50"
                            >
                              <div className="flex min-w-0 items-center gap-2">
                                <input
                                  type="checkbox"
                                  checked={checked}
                                  onChange={(e) => {
                                    setSelectedSessionPaths((prev) =>
                                      e.target.checked
                                        ? [...prev, s.rel_path]
                                        : prev.filter((p) => p !== s.rel_path)
                                    );
                                  }}
                                />
                                <FileText className="h-3.5 w-3.5 shrink-0 text-ink-400" />
                                <div className="min-w-0">
                                  <div className="truncate font-mono font-medium text-ink-900">
                                    {s.file_name}
                                  </div>
                                  <div className="truncate font-mono text-[10px] text-ink-500">
                                    {s.rel_path}
                                  </div>
                                </div>
                              </div>
                              <div className="font-mono text-[11px] text-ink-500">
                                {`${s.size_bytes} B · ${s.modified_at.slice(0, 19)}`}
                              </div>
                            </label>
                          );
                        })}
                      </div>
                    )}
                  </>
                )}
              </div>
            </Panel>
          )}

          {/* Tab 6: Software Lifecycle (REQ-43) */}
          {detailTab === "software" && (
            <Panel data-testid="agent-v11-panel-software">
              <PanelHeader
                title={t("agentSoftwareTitle")}
                desc={t("agentSoftwareDesc")}
                action={
                  <Button
                    size="sm"
                    variant="secondary"
                    data-testid="agent-software-refresh-btn"
                    onClick={() => void loadAgentSoftwarePlan(selectedAgent)}
                  >
                    <RefreshCw className="h-3.5 w-3.5" />
                    <span>{t("agentSoftwareRefreshBtn")}</span>
                  </Button>
                }
              />
              <div className="space-y-3 p-4 text-xs">
                <div className="rounded-lg border border-blue-200 bg-blue-50 px-3 py-2 text-blue-900">
                  {t("agentSoftwareMcpDecoupledHint")}
                </div>
                {softwarePlan && (() => {
                  const planDist = softwarePlan.default_distribution ?? softwarePlan.recommended_spec ?? null;
                  const planMcpConfigured =
                    softwarePlan.mcp_configured ?? softwarePlan.discovery?.mcp_configured ?? false;
                  const vms = softwarePlan.discovery?.version_managers ?? [];
                  const installs = softwarePlan.discovery?.installations ?? [];
                  const wslInstalls = softwarePlan.discovery?.wsl_installations ?? [];
                  return (
                  <>
                    <div className="flex flex-wrap items-center gap-2">
                      <Badge tone={softwarePlan.discovery?.software_status === "installed" ? "good" : "neutral"}>
                        {t("agentSoftwareStatusLabel", {
                          status: softwarePlan.discovery?.software_status ?? "not_installed",
                          mcp: String(planMcpConfigured),
                        })}
                      </Badge>
                      <span data-testid="agent-software-pm-badge">
                        <Badge>
                          {`${t("agentSoftwarePmLabel")}: ${planDist?.package_manager ?? "-"}`}
                        </Badge>
                      </span>
                      <span data-testid="agent-software-pkg-badge">
                        <Badge>
                          {`${t("agentSoftwarePkgLabel")}: ${planDist?.package_id ?? "-"}`}
                        </Badge>
                      </span>
                    </div>

                    <div className="space-y-1">
                      <div className="font-semibold text-ink-800">{t("agentSoftwareVersionManagersTitle")}</div>
                      {vms.length === 0 ? (
                        <div className="text-[11px] text-ink-500">{t("agentSoftwareVersionManagersNone")}</div>
                      ) : (
                        <div className="flex flex-wrap gap-1.5">
                          {vms.map((vm) => (
                            <Badge key={`${vm.manager}-${vm.bin_dir}`}>
                              {`${vm.manager}${vm.active_version ? `@${vm.active_version}` : ""} (${vm.bin_dir})`}
                            </Badge>
                          ))}
                        </div>
                      )}
                    </div>

                    {softwarePlan.discovery?.requires_user_disambiguation && (
                      <div
                        data-testid="agent-software-disambiguation-warn"
                        className="rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-amber-900"
                      >
                        {t("agentSoftwareDisambiguationWarn")}
                      </div>
                    )}

                    <div className="space-y-1.5">
                      <div className="font-semibold text-ink-800">{t("agentSoftwareInstallationsTitle")}</div>
                      {installs.length === 0 ? (
                        <div className="text-[11px] text-ink-500">{t("agentSoftwareInstallationsNone")}</div>
                      ) : (
                        <div className="divide-y divide-ink-100 rounded-xl border border-ink-200">
                          {installs.map((inst) => {
                            const selected = softwareSelectedBinaryPath === inst.path;
                            return (
                              <label
                                key={inst.path}
                                data-testid={`agent-software-inst-${inst.source_kind}`}
                                className="flex cursor-pointer flex-wrap items-center justify-between gap-2 px-3 py-2 hover:bg-ink-50/70"
                              >
                                <div className="flex items-center gap-2 font-mono text-[11px]">
                                  <input
                                    type="radio"
                                    name="agent-software-binary"
                                    checked={selected}
                                    onChange={() => setSoftwareSelectedBinaryPath(inst.path)}
                                  />
                                  <span className="font-semibold text-ink-900">{inst.path}</span>
                                  {inst.detected_version && (
                                    <span className="text-ink-500">{inst.detected_version}</span>
                                  )}
                                </div>
                                <Badge tone={inst.installed_by_wpmmcc ? "good" : "warn"}>
                                  {inst.installed_by_wpmmcc
                                    ? t("agentSoftwareOwnedBadge")
                                    : t("agentSoftwareExternalBadge")}
                                </Badge>
                              </label>
                            );
                          })}
                        </div>
                      )}
                    </div>

                    {wslInstalls.length > 0 && (
                      <div className="space-y-1">
                        <div className="font-semibold text-ink-800">{t("agentSoftwareWslTitle")}</div>
                        {wslInstalls.map((w) => (
                          <div key={`${w.distro_name}-${w.binary_path}`} className="font-mono text-[11px] text-ink-600">
                            {`${w.distro_name}: ${w.binary_path}`}
                          </div>
                        ))}
                      </div>
                    )}
                  </>
                  );
                })()}

                <label className="block space-y-1">
                  <span className="font-medium text-ink-700">{t("agentSoftwareTargetDirLabel")}</span>
                  <input
                    data-testid="agent-software-target-dir-input"
                    value={softwareTargetBinDir}
                    onChange={(e) => setSoftwareTargetBinDir(e.target.value)}
                    placeholder={t("agentSoftwareTargetDirPlaceholder")}
                    className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                  />
                </label>

                {softwarePlan &&
                  (softwarePlan.discovery?.installations ?? []).some((i) => !i.installed_by_wpmmcc) && (
                    <div className="rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-amber-900">
                      {t("agentSoftwareExternalProtectHint")}
                    </div>
                  )}

                <div className="flex flex-wrap items-center gap-2">
                  {(() => {
                    const trimmedSelectedPath = softwareSelectedBinaryPath.trim();
                    const selectedParentDir = /[\\/]/.test(trimmedSelectedPath)
                      ? trimmedSelectedPath.replace(/[\\/][^\\/]+$/, "")
                      : "";
                    const effectiveTargetBinDir =
                      softwareTargetBinDir.trim() || selectedParentDir || null;
                    return (
                  <>
                  <Button
                    size="sm"
                    variant="primary"
                    data-testid="agent-software-install-btn"
                    disabled={busy}
                    onClick={async () => {
                      setBusy(true);
                      setSoftwareOpResult(null);
                      setSoftwareOpError(null);
                      try {
                        const res = await dispatch(null, {
                          command: "agent_software_install",
                          params: {
                            agent_id: selectedAgent,
                            target_bin_dir: softwareTargetBinDir.trim() || null,
                            selected_binary_path: softwareSelectedBinaryPath.trim() || null,
                          },
                        });
                        if (res.ok && res.data) {
                          setSoftwareOpResult(res.data as AgentSoftwareOpPayload);
                          await loadAgentSoftwarePlan(selectedAgent);
                        } else {
                          setSoftwareOpError(formatHumanErrorText(res.error, lang));
                        }
                      } finally {
                        setBusy(false);
                      }
                    }}
                  >
                    <span>{t("agentSoftwareInstallBtn")}</span>
                  </Button>
                  <Button
                    size="sm"
                    variant="secondary"
                    data-testid="agent-software-upgrade-btn"
                    disabled={busy}
                    onClick={async () => {
                      setBusy(true);
                      setSoftwareOpResult(null);
                      setSoftwareOpError(null);
                      try {
                        const res = await dispatch(null, {
                          command: "agent_software_upgrade",
                          params: {
                            agent_id: selectedAgent,
                            target_bin_dir: effectiveTargetBinDir,
                          },
                        });
                        if (res.ok && res.data) {
                          setSoftwareOpResult(res.data as AgentSoftwareOpPayload);
                          await loadAgentSoftwarePlan(selectedAgent);
                        } else {
                          setSoftwareOpError(formatHumanErrorText(res.error, lang));
                        }
                      } finally {
                        setBusy(false);
                      }
                    }}
                  >
                    <span>{t("agentSoftwareUpgradeBtn")}</span>
                  </Button>
                  <Button
                    size="sm"
                    variant="secondary"
                    data-testid="agent-software-uninstall-btn"
                    disabled={
                      busy ||
                      Boolean(
                        softwarePlan &&
                          (softwarePlan.discovery?.installations ?? []).length > 0 &&
                          !(softwarePlan.discovery?.installations ?? []).some((i) => i.installed_by_wpmmcc)
                      )
                    }
                    onClick={async () => {
                      setBusy(true);
                      setSoftwareOpResult(null);
                      setSoftwareOpError(null);
                      try {
                        const res = await dispatch(null, {
                          command: "agent_software_uninstall",
                          params: {
                            agent_id: selectedAgent,
                            target_bin_dir: effectiveTargetBinDir,
                            allow_deregister_only: false,
                          },
                        });
                        if (res.ok && res.data) {
                          setSoftwareOpResult(res.data as AgentSoftwareOpPayload);
                          await loadAgentSoftwarePlan(selectedAgent);
                        } else {
                          setSoftwareOpError(formatHumanErrorText(res.error, lang));
                        }
                      } finally {
                        setBusy(false);
                      }
                    }}
                  >
                    <span>{t("agentSoftwareUninstallBtn")}</span>
                  </Button>
                  <Button
                    size="sm"
                    variant="secondary"
                    data-testid="agent-software-deregister-btn"
                    disabled={busy}
                    onClick={async () => {
                      setBusy(true);
                      setSoftwareOpResult(null);
                      setSoftwareOpError(null);
                      try {
                        const res = await dispatch(null, {
                          command: "agent_software_uninstall",
                          params: {
                            agent_id: selectedAgent,
                            target_bin_dir: effectiveTargetBinDir,
                            allow_deregister_only: true,
                          },
                        });
                        if (res.ok && res.data) {
                          setSoftwareOpResult(res.data as AgentSoftwareOpPayload);
                          await loadAgentSoftwarePlan(selectedAgent);
                        } else {
                          setSoftwareOpError(formatHumanErrorText(res.error, lang));
                        }
                      } finally {
                        setBusy(false);
                      }
                    }}
                  >
                    <span>{t("agentSoftwareDeregisterBtn")}</span>
                  </Button>
                  </>
                    );
                  })()}
                </div>

                {softwareOpResult && (
                  <div
                    data-testid="agent-software-op-result"
                    className="rounded-lg border border-emerald-200 bg-emerald-50 px-3 py-2 font-mono text-emerald-900"
                  >
                    {softwareOpResult.verification?.binary_path
                      ? t("agentSoftwareVerifiedDigest", {
                          path: softwareOpResult.verification.binary_path,
                          sha: softwareOpResult.verification.binary_sha256 ?? "-",
                        })
                      : softwareOpResult.message ||
                        `${softwareOpResult.agent_id ?? selectedAgent}: ${
                          softwareOpResult.status ??
                          (softwareOpResult.deregistered_only ? "deregistered" : "uninstalled")
                        }`}
                  </div>
                )}
                {softwareOpError && (
                  <div
                    data-testid="agent-software-op-error"
                    className="rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-rose-900"
                  >
                    {softwareOpError}
                  </div>
                )}
              </div>
            </Panel>
          )}
        </div>
      </div>

      {/* Host CLI Tools & Diagnostics */}
      <Panel>
        <PanelHeader
          title={t("v2AgentCliToolsTitle")}
          desc={t("v2AgentCliToolsDesc")}
        />
        <div className="grid gap-2.5 px-4 py-4 sm:grid-cols-2 lg:grid-cols-3">
          {filteredCliTools.map((tool) => {
            const enTool = lang === "en" ? CLI_TOOL_EN_OVERRIDES[tool.tool_id] : undefined;
            const displayName = enTool?.display_name ?? tool.display_name;
            const purposeText = enTool?.purpose ?? tool.purpose;
            return (
            <div
              key={tool.tool_id}
              className="space-y-1 rounded-xl border border-ink-200 bg-ink-50/50 p-3 text-xs"
            >
              <div className="flex items-center justify-between gap-2">
                <span className="inline-flex items-center gap-1.5 font-semibold text-ink-900">
                  <Wrench className="h-3.5 w-3.5 text-ink-600" />
                  {displayName}
                </span>
                <Badge tone={tool.installed ? "good" : "warn"}>
                  {tool.installed ? (
                    <>
                      <CheckCircle2 className="h-3 w-3" />
                      <span>{t("v2ReadyBadge")}</span>
                    </>
                  ) : (
                    <span>{t("v2MissingBadge")}</span>
                  )}
                </Badge>
              </div>
              <p className="text-[11px] text-ink-600">{purposeText}</p>
              <div className="truncate font-mono text-[10px] text-ink-500">
                {tool.installed
                  ? `${tool.version ?? tool.binary_name} (${tool.resolved_path ?? ""})`
                  : tool.install_hint}
              </div>
            </div>
            );
          })}
        </div>
      </Panel>

      <Panel>
        <PanelHeader
          title={t("agentsToolsTitle")}
          desc={t("agentsToolsDesc")}
          action={
            onProbeTools ? (
              <Button size="sm" variant="secondary" disabled={probingTools} onClick={onProbeTools}>
                {t("agentsToolsRefresh")}
              </Button>
            ) : undefined
          }
        />
        <div className="p-4 text-xs" aria-live="polite" aria-busy={probingTools}>
          {probingTools ? (
            <p>{t("agentsToolsProbing")}</p>
          ) : tools.length === 0 ? (
            <p data-testid="agents-tools-unavailable">{t("agentsToolsUnavailable")}</p>
          ) : (
            <ul className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
              {tools.map(({ name, installed }) => (
                <li
                  key={name}
                  className="flex items-center justify-between rounded border border-ink-100 px-2 py-1"
                >
                  <code>{name}</code>
                  <Badge tone={installed ? "good" : "neutral"}>
                    {t(installed ? "agentsToolsPresent" : "agentsToolsMissing")}
                  </Badge>
                </li>
              ))}
            </ul>
          )}
        </div>
      </Panel>

      <RiskConfirmModal
        open={saveConfirmOpen}
        risk="low"
        title={t("agentsCfgSaveConfirmTitle", { agent: selectedAgent })}
        summary={t("agentsCfgSaveConfirmSummary", { agent: selectedAgent })}
        impacts={[
          { label: t("agentsCfgSaveConfirmTargetLabel"), value: selectedAgent },
          ...(pendingDiffItems.length > 0
            ? pendingDiffItems
            : [
                {
                  label: t("agentsCfgSaveConfirmChangesLabel"),
                  value: t("agentsCfgSaveConfirmIdempotentVal"),
                },
              ]),
        ]}
        confirmLabel={t("v2SaveConfigBtn")}
        cancelLabel={t("cancelBtn")}
        busy={busy}
        onCancel={() => setSaveConfirmOpen(false)}
        onConfirm={async () => {
          setSaveConfirmOpen(false);
          await executeSaveConfig();
        }}
      />

      <RiskConfirmModal
        open={sessionCleanupConfirmOpen}
        risk="medium"
        title={t("agentV11SessionsCleanupConfirmTitle")}
        summary={t("agentV11SessionsCleanupConfirmSummary", {
          count: selectedSessionPaths.length,
        })}
        impacts={[
          { label: "Agent", value: selectedAgent },
          { label: "Files", value: String(selectedSessionPaths.length) },
          { label: "Size", value: `${selectedSessionsBytes} B` },
        ]}
        confirmLabel={t("agentV11SessionsCleanupBtn", {
          count: selectedSessionPaths.length,
        })}
        cancelLabel={t("cancelBtn")}
        busy={busy}
        onCancel={() => setSessionCleanupConfirmOpen(false)}
        onConfirm={async () => {
          await handleConfirmSessionCleanup();
        }}
      />
    </div>
  );
}
