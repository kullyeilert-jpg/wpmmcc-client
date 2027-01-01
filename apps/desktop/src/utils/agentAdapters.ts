/**
 * Canonical 17 registered AI Agent adapters (mirrors `registry/agent-adapters.json`)
 * and shared installation-detection helpers for `AgentsView`, `TemplatesView`, and `WorkflowsView`.
 */

export interface AgentAdapterChoice {
  id: string;
  name: string;
  region?: string;
}

export const ALL_REGISTERED_AGENTS_FALLBACK: readonly AgentAdapterChoice[] = [
  { id: "codebuddy", name: "CodeBuddy / WorkBuddy", region: "cn" },
  { id: "trae", name: "TRAE", region: "cn" },
  { id: "qoder", name: "Qoder", region: "cn" },
  { id: "kimi-code", name: "Kimi Code", region: "cn" },
  { id: "antigravity", name: "Google Antigravity (agy)", region: "global" },
  { id: "claude-code", name: "Claude Code", region: "global" },
  { id: "codex", name: "OpenAI Codex CLI", region: "global" },
  { id: "factory-droid", name: "Factory Droid", region: "global" },
  { id: "grok", name: "Grok Build CLI", region: "global" },
  { id: "opencode", name: "OpenCode", region: "global" },
  { id: "cursor", name: "Cursor", region: "global" },
  { id: "vscode", name: "VS Code", region: "global" },
  { id: "windsurf", name: "Windsurf", region: "global" },
  { id: "cline", name: "Cline (VS Code Extension)", region: "global" },
  { id: "claude-desktop", name: "Claude Desktop", region: "global" },
  { id: "gemini-cli", name: "Google Gemini CLI", region: "global" },
  { id: "github-copilot", name: "GitHub Copilot", region: "global" },
];

export interface AgentAdapterLike {
  agent_id?: string | null;
  id?: string | null;
  display_name?: string | null;
  name?: string | null;
  region?: string | null;
  detected?: boolean | null;
  status?: string | null;
}

/**
 * T5-7 (REQ-25): Four canonical Agent detection states unified across backend & UI.
 */
export type AgentDetectionState =
  | "not_installed"
  | "installed_unconfigured"
  | "ready"
  | "detect_failed";

export function normalizeAgentDetectionState(
  ag: Pick<AgentAdapterLike, "detected" | "status">
): AgentDetectionState {
  const st = (ag.status ?? "").trim().toLowerCase();
  if (st === "detect_failed" || st === "probe_failed" || st === "error") {
    return "detect_failed";
  }
  if (st === "ready" || st === "connected_healthy" || st === "guided_manual_ready") {
    return "ready";
  }
  if (
    st === "installed_unconfigured" ||
    st === "installed_not_connected" ||
    st === "connected_needs_update" ||
    st === "detected_not_configured"
  ) {
    return "installed_unconfigured";
  }
  if (st === "not_installed" || st === "not_detected" || st === "missing") {
    return ag.detected === true ? "installed_unconfigured" : "not_installed";
  }
  return ag.detected === true ? "installed_unconfigured" : "not_installed";
}

/**
 * Determine whether an Agent adapter is installed/detected locally.
 * Properly recognizes `ready` and `installed_unconfigured` (plus legacy aliases),
 * while `not_installed` / `not_detected` / `missing` / `detect_failed` count as NOT detected.
 */
export function isAgentAdapterInstalled(ag: Pick<AgentAdapterLike, "detected" | "status">): boolean {
  const state = normalizeAgentDetectionState(ag);
  return state === "ready" || state === "installed_unconfigured";
}

const FALLBACK_NAME_BY_ID = new Map(
  ALL_REGISTERED_AGENTS_FALLBACK.map((item) => [item.id, item.name])
);

const CJK_RE = /[\u4e00-\u9fff]/;

/**
 * Localize canonical agent adapter display names so en-US UI controls and
 * `<option>` dropdowns never leak raw CJK labels from `agent-adapters.json`.
 */
export function localizeAgentAdapterName(
  id: string,
  rawName: string,
  lang?: "zh" | "en"
): string {
  const trimmed = rawName.trim() || id;
  if (lang !== "en") return trimmed;
  if (id === "trae") return "TRAE (CN / International)";
  if (id === "qoder") return "Alibaba Qoder";
  if (CJK_RE.test(trimmed)) {
    return FALLBACK_NAME_BY_ID.get(id) ?? id;
  }
  return trimmed;
}

/**
 * Merge live `agent_scan` results with the canonical 17-agent fallback list so
 * selectors never shrink to a hardcoded 4- or 6-agent subset even when offline.
 */
export function mergeRegisteredAgents(
  scanned: readonly AgentAdapterLike[] | null | undefined,
  lang?: "zh" | "en"
): AgentAdapterChoice[] {
  const byId = new Map<string, AgentAdapterChoice>();
  for (const ag of scanned ?? []) {
    const id = String(ag.agent_id ?? ag.id ?? "").trim();
    if (!id || id === "wpmmcc-mock-agent" || byId.has(id)) continue;
    const rawName = String(ag.display_name ?? ag.name ?? id).trim() || id;
    const name = localizeAgentAdapterName(id, rawName, lang);
    byId.set(id, { id, name, region: ag.region ?? undefined });
  }
  for (const fallback of ALL_REGISTERED_AGENTS_FALLBACK) {
    if (!byId.has(fallback.id)) {
      byId.set(fallback.id, {
        ...fallback,
        name: localizeAgentAdapterName(fallback.id, fallback.name, lang),
      });
    }
  }
  return Array.from(byId.values());
}
