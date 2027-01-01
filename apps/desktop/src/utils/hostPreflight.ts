import type { HardwareReport_Serialize } from "../bindings";
import {
  dispatch as bridgeDispatch,
  runHardwareDoctor,
  type AgentAdapterDto,
} from "../services/bridge";
import type { AgentAdapterLike } from "./agentAdapters";

export interface HostCliToolProbe {
  tool_id?: string;
  binary_name?: string;
  name?: string;
  installed: boolean;
}

export interface HostPreflightSnapshot {
  hwReport: HardwareReport_Serialize | null;
  probedAgents: AgentAdapterDto[];
  cliTools: HostCliToolProbe[];
  fetchedAt: number;
}

const SESSION_CACHE_TTL_MS = 30_000;
let sessionSnapshot: HostPreflightSnapshot | null = null;
let inflightPromise: Promise<HostPreflightSnapshot> | null = null;

function isTestEnvironment(): boolean {
  try {
    const proc = (
      globalThis as unknown as { process?: { env?: Record<string, string | undefined> } }
    ).process;
    if (proc?.env && (proc.env.VITEST || proc.env.NODE_ENV === "test")) {
      return true;
    }
  } catch {
    // ignore env access errors
  }
  return false;
}

function canUseSessionCache(dispatchFn: typeof bridgeDispatch): boolean {
  return !isTestEnvironment() && dispatchFn === bridgeDispatch;
}

export function getCachedHostPreflight(
  dispatchFn: typeof bridgeDispatch = bridgeDispatch
): HostPreflightSnapshot | null {
  if (!canUseSessionCache(dispatchFn)) return null;
  return sessionSnapshot;
}

export function extractProbedAgentsFromResponse(raw: unknown): AgentAdapterDto[] {
  if (!raw) return [];
  const list = Array.isArray(raw)
    ? (raw as AgentAdapterDto[])
    : typeof raw === "object" && Array.isArray((raw as { adapters?: unknown[] }).adapters)
      ? ((raw as { adapters: AgentAdapterDto[] }).adapters)
      : [];
  return list.filter((ag) => {
    const id = String((ag as AgentAdapterLike).agent_id ?? ag.id ?? "").trim();
    return Boolean(id) && id !== "wpmmcc-mock-agent";
  });
}

export function extractCliToolsFromResponse(raw: unknown): HostCliToolProbe[] {
  if (!raw || typeof raw !== "object") return [];
  const tools = (raw as { tools?: unknown[] }).tools;
  return Array.isArray(tools) ? (tools as HostCliToolProbe[]) : [];
}

/**
 * Probe local host environment (`agent_scan`, `agent_tools_probe`, `runHardwareDoctor`)
 * with concurrent-call deduplication and in-session caching across view/tab remounts.
 */
export async function loadHostPreflight(
  dispatchFn: typeof bridgeDispatch = bridgeDispatch,
  options?: {
    forceRefresh?: boolean;
    onPartialUpdate?: (partial: Partial<HostPreflightSnapshot>) => void;
  }
): Promise<HostPreflightSnapshot> {
  const useCache = canUseSessionCache(dispatchFn);
  const now = Date.now();
  if (
    useCache &&
    !options?.forceRefresh &&
    sessionSnapshot &&
    now - sessionSnapshot.fetchedAt < SESSION_CACHE_TTL_MS &&
    sessionSnapshot.hwReport !== null &&
    (sessionSnapshot.probedAgents.length > 0 || sessionSnapshot.cliTools.length > 0)
  ) {
    options?.onPartialUpdate?.(sessionSnapshot);
    return sessionSnapshot;
  }

  if (useCache && inflightPromise && !options?.forceRefresh) {
    const resolved = await inflightPromise;
    options?.onPartialUpdate?.(resolved);
    return resolved;
  }

  const runProbe = async (): Promise<HostPreflightSnapshot> => {
    let probedAgents: AgentAdapterDto[] = useCache ? sessionSnapshot?.probedAgents ?? [] : [];
    let cliTools: HostCliToolProbe[] = useCache ? sessionSnapshot?.cliTools ?? [] : [];
    let hwReport: HardwareReport_Serialize | null = useCache ? sessionSnapshot?.hwReport ?? null : null;

    const agTask = dispatchFn(null, { command: "agent_scan" })
      .then((res) => {
        if (res?.ok && res.data) {
          probedAgents = extractProbedAgentsFromResponse(res.data);
          options?.onPartialUpdate?.({ probedAgents });
        }
      })
      .catch(() => {});

    const toolsTask = dispatchFn(null, { command: "agent_tools_probe" })
      .then((res) => {
        if (res?.ok && res.data) {
          cliTools = extractCliToolsFromResponse(res.data);
          options?.onPartialUpdate?.({ cliTools });
        }
      })
      .catch(() => {});

    const hwTask = runHardwareDoctor()
      .then((hw) => {
        if (hw) {
          hwReport = hw;
          options?.onPartialUpdate?.({ hwReport });
        }
      })
      .catch(() => {});

    await Promise.all([agTask, toolsTask, hwTask]);

    const snap: HostPreflightSnapshot = {
      hwReport,
      probedAgents,
      cliTools,
      fetchedAt: Date.now(),
    };
    if (useCache) {
      sessionSnapshot = snap;
    }
    return snap;
  };

  if (useCache) {
    const p = runProbe().finally(() => {
      if (inflightPromise === p) {
        inflightPromise = null;
      }
    });
    inflightPromise = p;
    return p;
  }

  return runProbe();
}
