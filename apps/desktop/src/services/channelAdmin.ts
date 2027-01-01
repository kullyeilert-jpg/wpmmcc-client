import { dispatch, type IndexedProjectDto } from "./bridge";

export type ProjectStatus = "pending" | "developing" | "maintaining";

export interface ChannelAwareProjectDto extends IndexedProjectDto {
  status?: ProjectStatus;
  status_derived?: ProjectStatus;
  status_override?: ProjectStatus | null;
  status_override_reason?: string | null;
  status_updated_at?: string | null;
  derived_reason?: string | null;
  has_active_tasks?: boolean;
  deployment_count?: number;
  current_revision?: number;
  base_revision?: number | null;
  channel_origin?: {
    workspace_id?: string;
    workspace_name?: string;
    project_id?: string;
    base_revision?: number;
    current_revision?: number;
    locked?: boolean;
    lock_reason?: string | null;
    sha256?: string | null;
    working_copy?: boolean;
  } | null;
  remote_only?: boolean;
  export_allowed?: boolean;
  runtime_binding_id?: string | null;
  runtime_binding_status?: string | null;
  runtime_binding_reason?: string | null;
  runtime_binding_expires_at?: string | null;
}

export interface ProjectStatusResolution {
  status: ProjectStatus;
  derived: ProjectStatus;
  override: ProjectStatus | null;
  source: "override" | "derived";
}

export function normalizeProjectStatus(raw: unknown): ProjectStatus | null {
  if (raw === "pending" || raw === "developing" || raw === "maintaining") return raw;
  return null;
}

export function deriveProjectStatus(project: Partial<ChannelAwareProjectDto>): ProjectStatus {
  const explicit = normalizeProjectStatus(project.status_derived) ?? normalizeProjectStatus(project.status);
  if (explicit) return explicit;
  if (project.has_active_tasks) return "developing";
  if ((project.deployment_count ?? 0) > 0) return "maintaining";
  if (project.spec_frozen) return "developing";
  return "pending";
}

export function resolveProjectStatus(
  project: Partial<ChannelAwareProjectDto>
): ProjectStatusResolution {
  const derived = deriveProjectStatus(project);
  const override = normalizeProjectStatus(project.status_override);
  if (override) {
    return { status: override, derived, override, source: "override" };
  }
  return { status: derived, derived, override: null, source: "derived" };
}

async function dispatchUnknownCommand<T>(
  projectDir: string | null,
  command: string,
  params?: Record<string, unknown>
): Promise<T> {
  const result = await dispatch(projectDir, {
    command,
    params,
  } as unknown as Parameters<typeof dispatch>[1]);
  if (!result.ok) {
    const err = new Error(result.error?.message || result.error?.code || "command_failed");
    (err as Error & { code?: string }).code = result.error?.code;
    throw err;
  }
  return result.data as T;
}

export async function setProjectStatusOverride(
  projectDir: string,
  status: ProjectStatus,
  reason?: string | null
): Promise<void> {
  await dispatchUnknownCommand<unknown>(projectDir, "project_status_set", {
    project_dir: projectDir,
    status_override: status,
    reason: reason ?? null,
  });
}

export async function clearProjectStatusOverride(projectDir: string): Promise<void> {
  await dispatchUnknownCommand<unknown>(projectDir, "project_status_clear", {
    project_dir: projectDir,
  });
}

/* ------------------------------------------------------------------ */
/* Channel HTTP API (channel-server /v1/channel/*)                    */
/* ------------------------------------------------------------------ */

export interface ChannelRoleDefinitionDto {
  role_id: string;
  name: string;
  description?: string;
  built_in?: boolean;
  actions: string[];
  core_actions?: string[];
  member_count?: number;
  created_at?: string;
  updated_at?: string;
}

export interface ChannelMemberAssignmentDto {
  member_id: string;
  login_handle: string;
  display_name?: string;
  role_id?: string;
  role_name?: string;
  role?: string;
  status?: string;
  effective_actions?: string[];
  extra_actions?: string[];
  denied_actions?: string[];
  granted_project_ids?: string[];
  export_authorized_project_ids?: string[];
  granted_host_ids?: string[];
  granted_container_ids?: string[];
  granted_app_ids?: string[];
  authorized_device_ids?: string[];
  department_id?: string | null;
  policy_version?: number;
}

export interface ChannelPolicyDto {
  workspace_id?: string;
  project_create_requires_review: boolean;
  offline_lease_allowed?: boolean;
  offline_lease_max_hours?: number;
  offline_allowed?: boolean;
  offline_lease_ttl_hours?: number;
  member_backup_enabled?: boolean;
  member_soft_limit?: number | null;
  internal_member_soft_cap?: number | null;
  policy_version?: number;
  updated_at?: string;
}

export type PublicationStatus =
  | "pending"
  | "approved"
  | "rejected"
  | "withdrawn"
  | "superseded"
  | "rolled_back";

export interface ChannelProjectPublicationDto {
  publication_id: string;
  workspace_id?: string;
  target_project_id?: string | null;
  project_id?: string | null;
  channel_project_id?: string | null;
  source_project_id?: string | null;
  project_name?: string;
  name?: string;
  display_name?: string;
  summary?: string | null;
  source_kind?: string;
  kind?: string;
  status: PublicationStatus | string;
  raw_status?: string;
  base_revision?: number | null;
  revision?: number | null;
  proposed_revision?: number | null;
  target_revision?: number | null;
  current_revision?: number | null;
  author_member_id?: string | null;
  author_name?: string | null;
  submitted_by?: string | null;
  submitted_by_member_id?: string | null;
  submitted_by_login?: string | null;
  submission_note?: string | null;
  review_note?: string | null;
  reviewed_by?: string | null;
  reviewed_by_member_id?: string | null;
  reviewed_at?: string | null;
  remote_only?: boolean;
  export_allowed?: boolean;
  manifest?: Array<{ path?: string; size_bytes?: number; sha256?: string }> | Record<string, unknown> | null;
  manifest_json?: Record<string, unknown> | null;
  changed_files?: string[];
  archive_sha256?: string | null;
  archive_bytes?: number | null;
  archive_size_bytes?: number | null;
  channel_name?: string;
  created_at?: string;
  updated_at?: string;
}

export interface ChannelProjectRevisionDto {
  revision: number;
  project_id?: string;
  publication_id?: string;
  source_publication_id?: string | null;
  restored_from_revision?: number | null;
  rollback_note?: string | null;
  sha256?: string | null;
  archive_sha256?: string | null;
  archive_bytes?: number | null;
  archive_size_bytes?: number | null;
  note?: string | null;
  approved_by?: string | null;
  approved_by_member_id?: string | null;
  created_at?: string;
  approved_at?: string;
  remote_only?: boolean;
  export_allowed?: boolean;
}

export interface LocalRuntimeBindingDto {
  binding_id: string;
  workspace_id?: string;
  channel_workspace_id?: string;
  organization_id?: string;
  project_id?: string;
  channel_project_id?: string;
  project_name?: string;
  revision?: number;
  project_revision?: number;
  container_id?: string;
  device_id?: string;
  member_id?: string;
  status?: string;
  state?: string;
  reason?: string | null;
  expires_at?: string | null;
  grant_expires_at?: string | null;
  lease_expires_at?: string | null;
  released_at?: string | null;
  release_reason?: string | null;
  updated_at?: string;
  created_at?: string;
}

export interface ChannelRuntimeBindingReportDto {
  bindings?: LocalRuntimeBindingDto[];
  released_bindings?: LocalRuntimeBindingDto[];
}

function normalizePublication(raw: unknown): ChannelProjectPublicationDto {
  const rawItem = (raw && typeof raw === "object" ? raw : {}) as Record<string, unknown>;
  const nestedPublication =
    rawItem.publication &&
    typeof rawItem.publication === "object" &&
    !Array.isArray(rawItem.publication)
      ? (rawItem.publication as Record<string, unknown>)
      : null;
  const item: Record<string, unknown> = nestedPublication
    ? {
        ...rawItem,
        ...nestedPublication,
        approved: rawItem.approved ?? nestedPublication.approved,
        manifest_json:
          nestedPublication.manifest_json ?? rawItem.manifest_json,
        snapshot_id: rawItem.snapshot_id ?? nestedPublication.snapshot_id,
      }
    : rawItem;
  const rawStatus =
    typeof item.status === "string"
      ? item.status
      : item.approved === true
        ? "approved"
        : "pending";
  const status = rawStatus === "pending_review" ? "pending" : rawStatus;
  const target = (item.target_project_id ?? item.channel_project_id ?? item.project_id ?? null) as
    | string
    | null;
  const publicationId = String(
    item.publication_id ?? item.id ?? item.request_id ?? target ?? "publication"
  );
  return {
    ...(item as unknown as ChannelProjectPublicationDto),
    publication_id: publicationId,
    project_id: (item.project_id ?? target) as string | null,
    channel_project_id: (item.channel_project_id ?? target) as string | null,
    target_project_id: (item.target_project_id ?? target) as string | null,
    project_name:
      (item.project_name as string | undefined) ??
      (item.name as string | undefined) ??
      (item.display_name as string | undefined) ??
      target ??
      publicationId,
    name:
      (item.name as string | undefined) ??
      (item.display_name as string | undefined) ??
      (item.project_name as string | undefined) ??
      publicationId,
    display_name:
      (item.display_name as string | undefined) ??
      (item.project_name as string | undefined) ??
      (item.name as string | undefined) ??
      "",
    author_member_id:
      (item.author_member_id as string | undefined) ??
      (item.submitted_by_member_id as string | undefined) ??
      null,
    author_name:
      (item.author_name as string | undefined) ??
      (item.submitted_by_login as string | undefined) ??
      (item.submitted_by as string | undefined) ??
      (item.submitted_by_member_id as string | undefined) ??
      null,
    submitted_by:
      (item.submitted_by as string | undefined) ??
      (item.submitted_by_login as string | undefined) ??
      (item.submitted_by_member_id as string | undefined) ??
      null,
    status,
    raw_status: rawStatus,
    revision:
      (item.revision as number | undefined) ??
      (item.proposed_revision as number | undefined) ??
      null,
    target_revision:
      (item.target_revision as number | undefined) ??
      (item.proposed_revision as number | undefined) ??
      null,
    reviewed_by:
      (item.reviewed_by as string | undefined) ??
      (item.reviewed_by_login as string | undefined) ??
      (item.reviewed_by_member_id as string | undefined) ??
      null,
    submission_note: (item.submission_note as string | null | undefined) ?? null,
    review_note: (item.review_note as string | null | undefined) ?? null,
    archive_sha256:
      (item.archive_sha256 as string | null | undefined) ??
      (item.sha256 as string | null | undefined) ??
      null,
    archive_bytes:
      (item.archive_bytes as number | null | undefined) ??
      (item.archive_size_bytes as number | null | undefined) ??
      null,
    manifest_json:
      item.manifest_json && typeof item.manifest_json === "object"
        ? (item.manifest_json as Record<string, unknown>)
        : item.manifest && typeof item.manifest === "object" && !Array.isArray(item.manifest)
          ? (item.manifest as Record<string, unknown>)
          : Array.isArray(item.manifest)
            ? { files: item.manifest }
            : null,
  };
}

function normalizeRevision(raw: unknown): ChannelProjectRevisionDto {
  const item = (raw && typeof raw === "object" ? raw : {}) as Record<string, unknown>;
  return {
    ...(item as unknown as ChannelProjectRevisionDto),
    revision: Number(item.revision ?? 0),
    rollback_note: (item.rollback_note as string | null | undefined) ?? null,
    project_id: item.project_id as string | undefined,
    publication_id: (item.publication_id ?? item.source_publication_id) as string | undefined,
    sha256:
      (item.sha256 as string | undefined) ??
      (item.archive_sha256 as string | undefined) ??
      null,
    archive_sha256:
      (item.archive_sha256 as string | undefined) ??
      (item.sha256 as string | undefined) ??
      null,
    archive_bytes:
      (item.archive_bytes as number | undefined) ??
      (item.archive_size_bytes as number | undefined) ??
      null,
    approved_by:
      (item.approved_by as string | undefined) ??
      (item.approved_by_member_id as string | undefined) ??
      null,
    created_at:
      (item.created_at as string | undefined) ??
      (item.approved_at as string | undefined),
  };
}

function normalizeRuntimeObservation(
  raw: unknown
): ChannelRuntimeObservationDto | undefined {
  if (!raw || typeof raw !== "object") return undefined;
  const item = raw as Record<string, unknown>;
  return {
    container_id: String(item.container_id ?? ""),
    engine_registered:
      typeof item.engine_registered === "boolean" ? item.engine_registered : undefined,
    status: typeof item.status === "string" ? item.status : undefined,
    engine_running: typeof item.engine_running === "boolean" ? item.engine_running : null,
    engine_container_id:
      typeof item.engine_container_id === "string" ? item.engine_container_id : null,
    observed_at: typeof item.observed_at === "string" ? item.observed_at : undefined,
    engine_started: item.engine_started === true,
    already_running: item.already_running === true,
  };
}

function normalizeRuntimeBinding(raw: unknown): LocalRuntimeBindingDto {
  const item = (raw && typeof raw === "object" ? raw : {}) as Record<string, unknown>;
  const status =
    (item.status as string | undefined) ??
    (item.state as string | undefined) ??
    "active";
  return {
    ...(item as unknown as LocalRuntimeBindingDto),
    binding_id: String(item.binding_id ?? item.id ?? ""),
    workspace_id:
      (item.workspace_id as string | undefined) ??
      (item.channel_workspace_id as string | undefined) ??
      (item.organization_id as string | undefined),
    channel_workspace_id:
      (item.channel_workspace_id as string | undefined) ??
      (item.workspace_id as string | undefined),
    project_id:
      (item.project_id as string | undefined) ??
      (item.channel_project_id as string | undefined),
    revision:
      (item.revision as number | undefined) ??
      (item.project_revision as number | undefined),
    status,
    expires_at:
      (item.expires_at as string | null | undefined) ??
      (item.grant_expires_at as string | null | undefined) ??
      (item.lease_expires_at as string | null | undefined) ??
      null,
    reason:
      (item.reason as string | null | undefined) ??
      (item.release_reason as string | null | undefined) ??
      null,
  };
}

function isActiveBindingStatus(status: string | undefined): boolean {
  const s = (status ?? "").toLowerCase();
  return s === "active" || s === "releasing";
}

function normalizePolicy(raw: unknown): ChannelPolicyDto {
  const item = (raw && typeof raw === "object" ? raw : {}) as Record<string, unknown>;
  const nested =
    item.policy && typeof item.policy === "object"
      ? (item.policy as Record<string, unknown>)
      : item;
  const offlineAllowed =
    (nested.offline_lease_allowed as boolean | undefined) ??
    (nested.offline_allowed as boolean | undefined) ??
    false;
  const leaseHours =
    (nested.offline_lease_max_hours as number | undefined) ??
    (nested.offline_lease_ttl_hours as number | undefined) ??
    (nested.ttl_hours as number | undefined);
  const softLimit =
    (nested.member_soft_limit as number | null | undefined) ??
    (nested.internal_member_soft_cap as number | null | undefined) ??
    null;
  return {
    workspace_id: nested.workspace_id as string | undefined,
    project_create_requires_review:
      (nested.project_create_requires_review as boolean | undefined) ??
      (nested.projectCreateRequiresReview as boolean | undefined) ??
      true,
    offline_lease_allowed: offlineAllowed,
    offline_lease_max_hours: leaseHours,
    member_backup_enabled: Boolean(nested.member_backup_enabled),
    member_soft_limit: softLimit,
    internal_member_soft_cap: softLimit,
    policy_version: nested.policy_version as number | undefined,
    updated_at: nested.updated_at as string | undefined,
  };
}

async function dispatchChannelCommand<T>(
  command: string,
  params: Record<string, unknown>
): Promise<{ ok: true; data: T } | { ok: false; fallback: boolean; error: Error }> {
  try {
    const res = await dispatch(null, {
      command,
      params,
    } as unknown as Parameters<typeof dispatch>[1]);
    if (res.ok) {
      return { ok: true, data: res.data as T };
    }
    const code = res.error?.code ?? "";
    const message = res.error?.message ?? "";
    const fallback =
      /ENV_UNAVAILABLE|NOT_IMPLEMENTED|UNKNOWN_COMMAND|UNRECOGNIZED|COMMAND_NOT_FOUND|UNSUPPORTED_COMMAND/i.test(
        code
      ) ||
      /unknown command|unknown variant|unrecognized command|command not found|bridge preview/i.test(
        message
      );
    const err = new Error(message || code || "channel_command_failed") as Error & {
      code?: string;
    };
    err.code = code || undefined;
    return { ok: false, fallback, error: err };
  } catch (err) {
    const error = err instanceof Error ? err : new Error(String(err));
    return { ok: false, fallback: true, error };
  }
}

function normalizedBaseUrl(baseUrl: string): string {
  return (baseUrl ?? "").trim().replace(/\/+$/, "");
}

function errorStatusFromCode(code: string): number | undefined {
  if (!code) return undefined;
  if (code === "AUTH_SCOPE_VIOLATION" || code === "ORG_SESSION_INVALID" || code === "ORG_AUTH_REQUIRED") {
    return 403;
  }
  if (code === "PROJECT_NOT_FOUND" || code === "PUBLICATION_NOT_FOUND" || code === "RUNTIME_BINDING_NOT_FOUND") {
    return 404;
  }
  if (code === "VERSION_CONFLICT" || code === "ROLE_IN_USE") return 409;
  if (code === "VALIDATION_FAILED") return 400;
  return undefined;
}

function annotateChannelError(err: Error): Error & { code?: string; status?: number } {
  const annotated = err as Error & { code?: string; status?: number };
  const embedded = /\[([A-Z][A-Z0-9_]+)\]\s*/.exec(annotated.message ?? "");
  if (embedded) {
    annotated.code = embedded[1];
    annotated.message = annotated.message.replace(/^\[[A-Z][A-Z0-9_]+\]\s*/, "");
  } else if (!annotated.code) {
    const raw = annotated.message ?? "";
    if (/AUTH_SCOPE_VIOLATION|permission|forbidden|unauthorized|权限|未授权|拒绝访问/i.test(raw)) {
      annotated.code = "AUTH_SCOPE_VIOLATION";
    }
  }
  if (annotated.status === undefined) {
    annotated.status = errorStatusFromCode(annotated.code ?? "");
  }
  return annotated;
}

export async function channelApiRequest<T>(
  baseUrl: string,
  path: string,
  init?: RequestInit
): Promise<T> {
  const root = normalizedBaseUrl(baseUrl);
  if (!root) {
    throw new Error("channel_offline");
  }
  const method = String(init?.method ?? "GET").toUpperCase();
  let parsedBody: unknown = null;
  if (init?.body) {
    if (typeof init.body === "string") {
      try {
        parsedBody = JSON.parse(init.body);
      } catch {
        parsedBody = init.body;
      }
    } else {
      parsedBody = init.body;
    }
  }
  // Channel admin APIs require the channel member bearer session, which only core-bus holds.
  const dispatched = await dispatchChannelCommand<unknown>("fade_channel_admin_request", {
    base_url: root,
    method,
    path,
    body: parsedBody,
  });
  if (dispatched.ok) {
    return dispatched.data as T;
  }
  if (!dispatched.fallback) {
    throw annotateChannelError(dispatched.error);
  }
  // Browser preview without owner bridge: unauthenticated fetch may still work against local mocks.
  const url = `${root}${path.startsWith("/") ? path : `/${path}`}`;
  const response = await fetch(url, {
    credentials: "include",
    ...init,
    headers: {
      Accept: "application/json",
      ...(init?.body ? { "Content-Type": "application/json" } : {}),
      ...(init?.headers ?? {}),
    },
  });
  const text = await response.text();
  let parsed: unknown = null;
  if (text) {
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = text;
    }
  }
  if (!response.ok) {
    const payload = parsed && typeof parsed === "object" ? (parsed as Record<string, unknown>) : null;
    const code =
      (typeof payload?.code === "string" && payload.code) ||
      (typeof payload?.error === "string" && payload.error) ||
      `HTTP_${response.status}`;
    const message =
      (typeof payload?.message === "string" && payload.message) ||
      (typeof payload?.error === "string" && payload.error) ||
      (typeof parsed === "string" ? parsed : "") ||
      code;
    const err = Object.assign(new Error(message), { code, status: response.status });
    throw err;
  }
  return parsed as T;
}

function listFromPayload<T>(payload: unknown, keys: string[]): T[] {
  if (Array.isArray(payload)) return payload as T[];
  if (payload && typeof payload === "object") {
    const obj = payload as Record<string, unknown>;
    for (const key of keys) {
      const value = obj[key];
      if (Array.isArray(value)) return value as T[];
    }
  }
  return [];
}

function toSnakeAction(raw: string): string {
  const s = String(raw ?? "").trim();
  if (!s) return "";
  if (/^[A-Z]/.test(s) || /[a-z][A-Z]/.test(s)) {
    return s
      .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
      .replace(/([A-Z]+)([A-Z][a-z])/g, "$1_$2")
      .toLowerCase();
  }
  return s.toLowerCase().replace(/[-\s]/g, "_");
}

function normalizeRoleDefinition(raw: unknown): ChannelRoleDefinitionDto {
  const item = (raw && typeof raw === "object" ? raw : {}) as Record<string, unknown>;
  const actionsRaw = Array.isArray(item.actions) ? item.actions : [];
  return {
    ...(item as unknown as ChannelRoleDefinitionDto),
    role_id: String(item.role_id ?? item.id ?? item.roleId ?? ""),
    name: String(item.name ?? item.display_name ?? item.role_id ?? ""),
    description: typeof item.description === "string" ? item.description : "",
    built_in: Boolean(item.built_in ?? item.builtin ?? item.is_built_in),
    actions: actionsRaw
      .map((a) => toSnakeAction(String(a)))
      .filter((a) => a.length > 0),
    core_actions: Array.isArray(item.core_actions)
      ? item.core_actions.map((a) => toSnakeAction(String(a)))
      : undefined,
    member_count:
      typeof item.member_count === "number" ? item.member_count : undefined,
  };
}

function roleFromPayload(payload: unknown): ChannelRoleDefinitionDto {
  if (payload && typeof payload === "object" && "role" in (payload as Record<string, unknown>)) {
    return normalizeRoleDefinition((payload as { role: unknown }).role);
  }
  return normalizeRoleDefinition(payload);
}

export async function fetchChannelRoles(baseUrl: string): Promise<ChannelRoleDefinitionDto[]> {
  const payload = await channelApiRequest<unknown>(baseUrl, "/v1/channel/roles");
  return listFromPayload<unknown>(payload, ["roles", "items", "data"]).map(normalizeRoleDefinition);
}

export async function createChannelRole(
  baseUrl: string,
  input: { name: string; description?: string; actions: string[] }
): Promise<ChannelRoleDefinitionDto> {
  const payload = await channelApiRequest<unknown>(baseUrl, "/v1/channel/roles", {
    method: "POST",
    body: JSON.stringify({
      name: input.name,
      description: input.description ?? "",
      actions: input.actions.map(toSnakeAction),
    }),
  });
  return roleFromPayload(payload);
}

export async function updateChannelRole(
  baseUrl: string,
  roleId: string,
  input: { name?: string; description?: string; actions?: string[] }
): Promise<ChannelRoleDefinitionDto> {
  const body: Record<string, unknown> = {};
  if (input.name !== undefined) body.name = input.name;
  if (input.description !== undefined) body.description = input.description;
  if (input.actions !== undefined) body.actions = input.actions.map(toSnakeAction);
  const payload = await channelApiRequest<unknown>(
    baseUrl,
    `/v1/channel/roles/${encodeURIComponent(roleId)}`,
    { method: "PUT", body: JSON.stringify(body) }
  );
  return roleFromPayload(payload);
}

export async function deleteChannelRole(baseUrl: string, roleId: string): Promise<void> {
  await channelApiRequest<unknown>(baseUrl, `/v1/channel/roles/${encodeURIComponent(roleId)}`, {
    method: "DELETE",
  });
}

export async function fetchChannelPolicy(baseUrl: string): Promise<ChannelPolicyDto> {
  const payload = await channelApiRequest<unknown>(baseUrl, "/v1/channel/policy");
  return normalizePolicy(payload);
}

export async function saveChannelPolicy(
  baseUrl: string,
  policy: Partial<ChannelPolicyDto>
): Promise<ChannelPolicyDto> {
  const body: Record<string, unknown> = {};
  if (policy.project_create_requires_review !== undefined) {
    body.project_create_requires_review = policy.project_create_requires_review;
  }
  if (policy.member_backup_enabled !== undefined) {
    body.member_backup_enabled = policy.member_backup_enabled;
  }
  const offlineAllowed =
    policy.offline_allowed ?? policy.offline_lease_allowed;
  if (offlineAllowed !== undefined) {
    body.offline_allowed = offlineAllowed;
  }
  const ttlHours =
    policy.offline_lease_ttl_hours ?? policy.offline_lease_max_hours;
  if (ttlHours !== undefined) {
    body.offline_lease_ttl_hours = ttlHours;
  }
  let payload: unknown;
  try {
    payload = await channelApiRequest<unknown>(baseUrl, "/v1/channel/policy", {
      method: "PUT",
      body: JSON.stringify(body),
    });
  } catch (err) {
    const status = (err as Error & { status?: number }).status;
    if (status !== 404 && status !== 405) throw err;
    payload = await channelApiRequest<unknown>(baseUrl, "/v1/channel/policy", {
      method: "POST",
      body: JSON.stringify(body),
    });
  }
  const softCap =
    policy.member_soft_limit !== undefined
      ? policy.member_soft_limit
      : policy.internal_member_soft_cap;
  if (softCap !== undefined) {
    const capValue =
      softCap === null || softCap === 0 ? null : Number(softCap);
    try {
      await channelApiRequest<unknown>(baseUrl, "/v1/channel/policy/member-cap", {
        method: "PUT",
        body: JSON.stringify({ internal_member_soft_cap: capValue }),
      });
    } catch (err) {
      const status = (err as Error & { status?: number }).status;
      if (status !== 404 && status !== 405) throw err;
    }
  }
  const normalized = normalizePolicy(payload);
  return {
    ...normalized,
    ...(policy.project_create_requires_review !== undefined
      ? { project_create_requires_review: policy.project_create_requires_review }
      : {}),
    ...(softCap !== undefined ? { member_soft_limit: softCap, internal_member_soft_cap: softCap } : {}),
  };
}

function statusForBackend(status?: string): string | undefined {
  if (!status) return undefined;
  return status === "pending" ? "pending_review" : status;
}

export async function fetchChannelPublications(
  baseUrl: string,
  query?: { status?: string; project_id?: string },
  workspaceId?: string
): Promise<ChannelProjectPublicationDto[]> {
  const backendStatus = statusForBackend(query?.status);
  if (workspaceId) {
    const dispatched = await dispatchChannelCommand<unknown>(
      "fade_channel_project_publications_list",
      {
        workspace_id: workspaceId,
        status: backendStatus ?? null,
        target_project_id: query?.project_id ?? null,
      }
    );
    if (dispatched.ok) {
      return listFromPayload<unknown>(dispatched.data, [
        "publications",
        "project_publications",
        "items",
        "data",
      ]).map(normalizePublication);
    }
    if (!dispatched.fallback) throw dispatched.error;
  }
  const projectId = query?.project_id;
  const payload =
    backendStatus && projectId
      ? await channelApiRequest<unknown>(
          baseUrl,
          `/v1/channel/project-publications?status=${encodeURIComponent(backendStatus)}&target_project_id=${encodeURIComponent(projectId)}&project_id=${encodeURIComponent(projectId)}`
        )
      : backendStatus
        ? await channelApiRequest<unknown>(
            baseUrl,
            `/v1/channel/project-publications?status=${encodeURIComponent(backendStatus)}`
          )
        : projectId
          ? await channelApiRequest<unknown>(
              baseUrl,
              `/v1/channel/project-publications?target_project_id=${encodeURIComponent(projectId)}&project_id=${encodeURIComponent(projectId)}`
            )
          : await channelApiRequest<unknown>(baseUrl, "/v1/channel/project-publications");
  return listFromPayload<unknown>(payload, [
    "publications",
    "project_publications",
    "items",
    "data",
  ]).map(normalizePublication);
}

function publicationFromPayload(payload: unknown): ChannelProjectPublicationDto {
  if (payload && typeof payload === "object" && "publication" in (payload as Record<string, unknown>)) {
    return normalizePublication((payload as { publication: unknown }).publication);
  }
  return normalizePublication(payload);
}

export async function reviewChannelPublication(
  baseUrl: string,
  publicationId: string,
  decision: "approve" | "reject",
  reviewNote?: string,
  options?: { remote_only?: boolean; export_allowed?: boolean; allow_scope_escalation?: boolean },
  workspaceId?: string
): Promise<ChannelProjectPublicationDto> {
  if (workspaceId) {
    const params: Record<string, unknown> = {
      workspace_id: workspaceId,
      publication_id: publicationId,
      action: decision,
      note: reviewNote ?? null,
    };
    if (options?.remote_only !== undefined) params.remote_only = options.remote_only;
    if (options?.export_allowed !== undefined) params.export_allowed = options.export_allowed;
    const dispatched = await dispatchChannelCommand<unknown>(
      "fade_channel_project_publication_review",
      params
    );
    if (dispatched.ok) {
      return publicationFromPayload(dispatched.data);
    }
    if (!dispatched.fallback) throw dispatched.error;
  }
  const payload = await channelApiRequest<unknown>(
    baseUrl,
    `/v1/channel/project-publications/${encodeURIComponent(publicationId)}/review`,
    {
      method: "POST",
      body: JSON.stringify({
        action: decision,
        note: reviewNote ?? "",
        decision,
        review_note: reviewNote ?? "",
        ...(options ?? {}),
      }),
    }
  );
  return publicationFromPayload(payload);
}

export async function withdrawChannelPublication(
  baseUrl: string,
  publicationId: string,
  note?: string,
  workspaceId?: string
): Promise<ChannelProjectPublicationDto> {
  if (workspaceId) {
    const dispatched = await dispatchChannelCommand<unknown>(
      "fade_channel_project_publication_withdraw",
      {
        workspace_id: workspaceId,
        publication_id: publicationId,
      }
    );
    if (dispatched.ok) {
      return publicationFromPayload(dispatched.data);
    }
    if (!dispatched.fallback) throw dispatched.error;
  }
  const payload = await channelApiRequest<unknown>(
    baseUrl,
    `/v1/channel/project-publications/${encodeURIComponent(publicationId)}/withdraw`,
    {
      method: "POST",
      body: JSON.stringify({ reason: note ?? null, review_note: note ?? null }),
    }
  );
  return publicationFromPayload(payload);
}

export async function fetchChannelProjectRevisions(
  baseUrl: string,
  projectId: string,
  workspaceId?: string
): Promise<ChannelProjectRevisionDto[]> {
  if (workspaceId) {
    const dispatched = await dispatchChannelCommand<unknown>(
      "fade_channel_project_revisions",
      {
        workspace_id: workspaceId,
        project_id: projectId,
      }
    );
    if (dispatched.ok) {
      return listFromPayload<unknown>(dispatched.data, [
        "revisions",
        "items",
        "data",
      ]).map(normalizeRevision);
    }
    if (!dispatched.fallback) throw dispatched.error;
  }
  const payload = await channelApiRequest<unknown>(
    baseUrl,
    `/v1/channel/projects/${encodeURIComponent(projectId)}/revisions`
  );
  return listFromPayload<unknown>(payload, [
    "revisions",
    "items",
    "data",
  ]).map(normalizeRevision);
}

export async function rollbackChannelProjectRevision(
  baseUrl: string,
  projectId: string,
  revision: number,
  note?: string,
  workspaceId?: string
): Promise<unknown> {
  if (workspaceId) {
    const dispatched = await dispatchChannelCommand<unknown>(
      "fade_channel_project_rollback",
      {
        workspace_id: workspaceId,
        project_id: projectId,
        revision,
        note: note ?? null,
      }
    );
    if (dispatched.ok) return dispatched.data;
    if (!dispatched.fallback) throw dispatched.error;
  }
  return channelApiRequest<unknown>(
    baseUrl,
    `/v1/channel/projects/${encodeURIComponent(projectId)}/revisions/${revision}/rollback`,
    {
      method: "POST",
      body: JSON.stringify({ note: note ?? null, reason: note ?? null }),
    }
  );
}

export interface PublishChannelProjectInput {
  source_workspace_id?: string;
  channel_workspace_id: string;
  project_id: string;
  target_project_id?: string | null;
  base_revision?: number | null;
  source_kind?: string;
  display_name?: string | null;
  remote_only?: boolean;
  export_allowed?: boolean;
  note?: string | null;
  snapshot_id?: string | null;
  expected_archive_sha256?: string | null;
}

export interface ChannelProjectPublishPreviewResult {
  ok?: boolean;
  snapshot_id: string;
  source_workspace_id?: string;
  local_project_id?: string;
  display_name?: string;
  archive_sha256: string;
  archive_size_bytes: number;
  total_uncompressed_bytes: number;
  file_count: number;
  files: Array<{ path: string; size_bytes: number; sha256: string }>;
  excluded: string[];
  created_at?: string;
  remote_only?: boolean;
  working_copy_origin?: Record<string, unknown> | null;
  pending_channel_workspace_ids?: string[];
}

function normalizeSnapshotFile(raw: unknown): { path: string; size_bytes: number; sha256: string } {
  const item = (raw && typeof raw === "object" ? raw : {}) as Record<string, unknown>;
  return {
    path: String(item.path ?? ""),
    size_bytes: Number(item.size_bytes ?? 0),
    sha256: String(item.sha256 ?? ""),
  };
}

export async function previewChannelProjectSnapshot(params: {
  sourceWorkspaceId?: string;
  projectId: string;
  displayName?: string | null;
}): Promise<ChannelProjectPublishPreviewResult> {
  const result = unwrapChannelCoreResult(
    await dispatchChannelCommand<Record<string, unknown>>(
      "fade_channel_project_publish_preview",
      {
        source_workspace_id: params.sourceWorkspaceId ?? "personal",
        project_id: params.projectId,
        display_name: params.displayName ?? null,
      }
    )
  );
  const rawFiles = Array.isArray(result.files) ? result.files : [];
  const rawExcluded = Array.isArray(result.excluded)
    ? result.excluded.filter((x): x is string => typeof x === "string")
    : [];
  const files = rawFiles.map(normalizeSnapshotFile).filter((f) => f.path.length > 0);
  return {
    ok: result.ok === true,
    snapshot_id: String(result.snapshot_id ?? ""),
    source_workspace_id:
      typeof result.source_workspace_id === "string" ? result.source_workspace_id : undefined,
    local_project_id:
      typeof result.local_project_id === "string" ? result.local_project_id : undefined,
    display_name: typeof result.display_name === "string" ? result.display_name : undefined,
    archive_sha256: String(result.archive_sha256 ?? ""),
    archive_size_bytes: Number(result.archive_size_bytes ?? 0),
    total_uncompressed_bytes: Number(
      result.total_uncompressed_bytes ??
        files.reduce((sum, f) => sum + f.size_bytes, 0)
    ),
    file_count: Number(result.file_count ?? files.length),
    files,
    excluded: rawExcluded,
    created_at: typeof result.created_at === "string" ? result.created_at : undefined,
    remote_only: result.remote_only === true,
    working_copy_origin:
      result.working_copy_origin && typeof result.working_copy_origin === "object"
        ? (result.working_copy_origin as Record<string, unknown>)
        : null,
    pending_channel_workspace_ids: Array.isArray(result.pending_channel_workspace_ids)
      ? result.pending_channel_workspace_ids.filter((x): x is string => typeof x === "string")
      : [],
  };
}

export async function publishProjectToChannel(
  input: PublishChannelProjectInput
): Promise<ChannelProjectPublicationDto> {
  const dispatched = await dispatchChannelCommand<unknown>(
    "fade_channel_project_publish",
    {
      source_workspace_id: input.source_workspace_id ?? "personal",
      channel_workspace_id: input.channel_workspace_id,
      project_id: input.project_id,
      target_project_id: input.target_project_id ?? null,
      base_revision: input.base_revision ?? null,
      source_kind: input.source_kind ?? "local_publish",
      display_name: input.display_name ?? null,
      remote_only: input.remote_only ?? false,
      export_allowed: input.export_allowed ?? false,
      note: input.note ?? null,
      snapshot_id: input.snapshot_id ?? null,
      expected_archive_sha256: input.expected_archive_sha256 ?? null,
    }
  );
  if (!dispatched.ok) throw dispatched.error;
  return publicationFromPayload(dispatched.data);
}

export async function submitChannelProjectPublication(
  baseUrl: string,
  input: {
    project_name?: string;
    display_name?: string;
    source_project_id?: string | null;
    channel_project_id?: string | null;
    target_project_id?: string | null;
    project_id?: string | null;
    base_revision?: number | null;
    summary?: string | null;
    archive_base64?: string | null;
    archive_sha256?: string | null;
    archive_bytes?: number | null;
    archive_size_bytes?: number | null;
    remote_only?: boolean;
    export_allowed?: boolean;
    manifest?: unknown;
    manifest_json?: unknown;
    source_kind?: string;
    submitted_device_id?: string | null;
  }
): Promise<ChannelProjectPublicationDto> {
  const body: Record<string, unknown> = {
    target_project_id: input.target_project_id ?? input.channel_project_id ?? null,
    base_revision: input.base_revision ?? null,
    source_kind: input.source_kind ?? "local_publish",
    display_name: input.display_name ?? input.project_name ?? "",
    manifest_json: input.manifest_json ?? input.manifest ?? null,
    archive_base64: input.archive_base64 ?? null,
    archive_sha256: input.archive_sha256 ?? null,
    archive_size_bytes: input.archive_size_bytes ?? input.archive_bytes ?? null,
    remote_only: input.remote_only ?? false,
    export_allowed: input.export_allowed ?? false,
    submitted_device_id: input.submitted_device_id ?? null,
    source_project_id: input.source_project_id ?? null,
    project_id: input.project_id ?? null,
  };
  const payload = await channelApiRequest<unknown>(baseUrl, "/v1/channel/project-publications", {
    method: "POST",
    body: JSON.stringify(body),
  });
  return publicationFromPayload(payload);
}

function partitionBindings(
  all: LocalRuntimeBindingDto[],
  explicitReleased?: LocalRuntimeBindingDto[]
): ChannelRuntimeBindingReportDto {
  const released = explicitReleased && explicitReleased.length > 0 ? explicitReleased : [];
  if (released.length > 0) {
    const active = all.filter((b) => !released.some((r) => r.binding_id === b.binding_id));
    return { bindings: active, released_bindings: released };
  }
  const active: LocalRuntimeBindingDto[] = [];
  const stopped: LocalRuntimeBindingDto[] = [];
  for (const binding of all) {
    if (isActiveBindingStatus(binding.status)) active.push(binding);
    else stopped.push(binding);
  }
  return { bindings: active, released_bindings: stopped };
}

export async function fetchRuntimeBindings(
  baseUrl: string,
  workspaceId?: string,
  mode: "server" | "local" = "server"
): Promise<ChannelRuntimeBindingReportDto> {
  if (workspaceId && mode === "local") {
    const dispatched = await dispatchChannelCommand<unknown>(
      "fade_channel_runtime_bindings_list",
      {
        local_workspace_id: "personal",
        channel_workspace_id: workspaceId,
        status: null,
      }
    );
    if (dispatched.ok) {
      const rows = listFromPayload<unknown>(dispatched.data, [
        "bindings",
        "items",
        "data",
      ]).map(normalizeRuntimeBinding);
      return partitionBindings(rows);
    }
    if (!dispatched.fallback) throw dispatched.error;
  }
  const payload = await channelApiRequest<unknown>(baseUrl, "/v1/channel/runtime-bindings");
  if (Array.isArray(payload)) {
    return partitionBindings(payload.map(normalizeRuntimeBinding));
  }
  if (payload && typeof payload === "object") {
    const obj = payload as Record<string, unknown>;
    const rawAll = Array.isArray(obj.bindings)
      ? obj.bindings
      : Array.isArray(obj.items)
        ? obj.items
        : [];
    const all = rawAll.map(normalizeRuntimeBinding);
    const explicitReleased = Array.isArray(obj.released_bindings)
      ? obj.released_bindings.map(normalizeRuntimeBinding)
      : [];
    return partitionBindings(all, explicitReleased);
  }
  return { bindings: [], released_bindings: [] };
}

export async function releaseRuntimeBinding(
  baseUrl: string,
  bindingId: string,
  reason?: string
): Promise<unknown> {
  return channelApiRequest<unknown>(
    baseUrl,
    `/v1/channel/runtime-bindings/${encodeURIComponent(bindingId)}/release`,
    { method: "POST", body: JSON.stringify({ reason: reason ?? "manual_release" }) }
  );
}

export async function revokeRuntimeBinding(
  baseUrl: string,
  bindingId: string,
  reason?: string
): Promise<unknown> {
  return channelApiRequest<unknown>(
    baseUrl,
    `/v1/channel/runtime-bindings/${encodeURIComponent(bindingId)}/revoke`,
    { method: "POST", body: JSON.stringify({ reason: reason ?? "admin_revoke" }) }
  );
}

export interface WorkingCopyCreateResult {
  ok?: boolean;
  local_project_id: string;
  channel_project_id?: string;
  revision?: number;
  archive_sha256?: string;
  files_extracted?: number;
}

export interface ChannelRuntimeSyncResult {
  ok?: boolean;
  project_id?: string;
  revision?: number;
  cache_dir: string;
  archive_sha256?: string;
  files_extracted?: number;
  read_only?: boolean;
}

export interface ChannelProjectExportResult {
  ok?: boolean;
  project_id?: string;
  revision?: number;
  output_path: string;
  archive_sha256?: string;
  archive_size_bytes?: number;
}

export interface ChannelRuntimeObservationDto {
  container_id: string;
  engine_registered?: boolean;
  status?: string;
  engine_running?: boolean | null;
  engine_container_id?: string | null;
  observed_at?: string;
  engine_started?: boolean;
  already_running?: boolean;
}

export interface ChannelRuntimeBindingCreateResult {
  ok?: boolean;
  binding?: LocalRuntimeBindingDto;
  server_binding?: unknown;
  runtime?: ChannelRuntimeObservationDto;
}

export interface ChannelRuntimeContainerContext {
  local_workspace_id?: string;
  channel_workspace_id?: string;
  channel_project_id?: string;
  project_revision?: number;
  project_name?: string;
  remote_only?: boolean;
}

export interface PersonalLocalContainerOption {
  container_id: string;
  name: string;
  status?: string;
  recorded_status?: string;
  workspace_id?: string;
  origin_workspace_id?: string;
  target_kind?: string;
  runtime_driver?: string;
  engine_registered?: boolean;
  engine_running?: boolean | null;
  engine_container_id?: string | null;
  runtime_observed_at?: string;
  runtime_binding_id?: string | null;
  runtime_binding_status?: string | null;
  runtime_binding_reason?: string | null;
  runtime_binding_expires_at?: string | null;
  runtime_binding_project_id?: string | null;
  runtime_binding_revision?: number | null;
  bindable?: boolean;
  bind_block_reason?: string | null;
  bound_to_current_project?: boolean;
}

export interface ChannelRuntimeContainerCandidatesResult {
  ok?: boolean;
  context?: ChannelRuntimeContainerContext;
  containers: PersonalLocalContainerOption[];
}

function unwrapChannelCoreResult<T>(
  dispatched: { ok: true; data: T } | { ok: false; fallback: boolean; error: Error }
): T {
  if (!dispatched.ok) {
    const err = annotateChannelError(dispatched.error);
    if (dispatched.fallback && !err.code) err.code = "ENV_UNAVAILABLE";
    throw err;
  }
  return dispatched.data;
}

export async function createWorkingCopyWithChannel(params: {
  channelWorkspaceId: string;
  projectId: string;
  revision?: number | null;
  displayName?: string | null;
  localProjectId?: string | null;
}): Promise<WorkingCopyCreateResult> {
  const dispatched = await dispatchChannelCommand<WorkingCopyCreateResult>(
    "fade_channel_working_copy_create",
    {
      channel_workspace_id: params.channelWorkspaceId,
      project_id: params.projectId,
      revision: params.revision ?? null,
      local_workspace_id: "personal",
      local_project_id: params.localProjectId ?? null,
      display_name: params.displayName ?? null,
    }
  );
  return unwrapChannelCoreResult(dispatched);
}

export async function rebaseWorkingCopy(params: {
  localProjectId: string;
  revision?: number | null;
}): Promise<{ ok?: boolean; revision?: number; files_overwritten?: boolean }> {
  const dispatched = await dispatchChannelCommand<{
    ok?: boolean;
    revision?: number;
    files_overwritten?: boolean;
  }>("fade_channel_working_copy_rebase", {
    local_workspace_id: "personal",
    local_project_id: params.localProjectId,
    revision: params.revision ?? null,
  });
  return unwrapChannelCoreResult(dispatched);
}

export async function syncChannelProjectRuntime(params: {
  workspaceId: string;
  projectId: string;
  revision?: number | null;
}): Promise<ChannelRuntimeSyncResult> {
  const dispatched = await dispatchChannelCommand<ChannelRuntimeSyncResult>(
    "fade_channel_project_runtime_sync",
    {
      workspace_id: params.workspaceId,
      project_id: params.projectId,
      revision: params.revision ?? null,
    }
  );
  return unwrapChannelCoreResult(dispatched);
}

export async function exportChannelProject(params: {
  workspaceId: string;
  projectId: string;
  outputPath: string;
  note?: string | null;
}): Promise<ChannelProjectExportResult> {
  const dispatched = await dispatchChannelCommand<ChannelProjectExportResult>(
    "fade_channel_project_export",
    {
      workspace_id: params.workspaceId,
      project_id: params.projectId,
      output_path: params.outputPath,
      note: params.note ?? null,
    }
  );
  return unwrapChannelCoreResult(dispatched);
}

export async function createChannelRuntimeBinding(params: {
  containerId: string;
  channelWorkspaceId: string;
  channelProjectId: string;
  projectRevision?: number | null;
}): Promise<ChannelRuntimeBindingCreateResult> {
  const result = unwrapChannelCoreResult(
    await dispatchChannelCommand<ChannelRuntimeBindingCreateResult>(
      "fade_channel_runtime_binding_create",
      {
        local_workspace_id: "personal",
        container_id: params.containerId,
        channel_workspace_id: params.channelWorkspaceId,
        channel_project_id: params.channelProjectId,
        project_revision: params.projectRevision ?? null,
      }
    )
  );
  if (result.binding) {
    result.binding = normalizeRuntimeBinding(result.binding);
  }
  result.runtime = normalizeRuntimeObservation(result.runtime);
  return result;
}

export async function startChannelRuntimeBinding(
  bindingId: string
): Promise<{
  ok?: boolean;
  binding?: LocalRuntimeBindingDto;
  runtime?: ChannelRuntimeObservationDto;
}> {
  const result = unwrapChannelCoreResult(
    await dispatchChannelCommand<{
      ok?: boolean;
      binding?: unknown;
      runtime?: unknown;
    }>("fade_channel_runtime_binding_start", {
      local_workspace_id: "personal",
      binding_id: bindingId,
    })
  );
  return {
    ...result,
    binding: result.binding ? normalizeRuntimeBinding(result.binding) : undefined,
    runtime: normalizeRuntimeObservation(result.runtime),
  };
}

export async function verifyChannelRuntimeBinding(
  bindingId?: string | null
): Promise<{ ok?: boolean; bindings?: LocalRuntimeBindingDto[] }> {
  const result = unwrapChannelCoreResult(
    await dispatchChannelCommand<{
      ok?: boolean;
      bindings?: unknown[];
    }>("fade_channel_runtime_binding_verify", {
      local_workspace_id: "personal",
      binding_id: bindingId ?? null,
    })
  );
  return {
    ...result,
    bindings: Array.isArray(result.bindings)
      ? result.bindings.map(normalizeRuntimeBinding)
      : [],
  };
}

export async function stopChannelRuntimeBinding(
  bindingId: string,
  reason?: string
): Promise<{ ok?: boolean; binding?: LocalRuntimeBindingDto }> {
  const result = unwrapChannelCoreResult(
    await dispatchChannelCommand<{
      ok?: boolean;
      binding?: unknown;
    }>("fade_channel_runtime_binding_stop", {
      local_workspace_id: "personal",
      binding_id: bindingId,
      reason: reason ?? "manual_stop",
    })
  );
  return {
    ...result,
    binding: result.binding ? normalizeRuntimeBinding(result.binding) : undefined,
  };
}

export async function listChannelRuntimeContainerCandidates(params: {
  channelWorkspaceId: string;
  channelProjectId: string;
}): Promise<ChannelRuntimeContainerCandidatesResult> {
  const result = unwrapChannelCoreResult(
    await dispatchChannelCommand<
      ChannelRuntimeContainerCandidatesResult & { containers?: unknown[] }
    >("fade_channel_runtime_container_candidates", {
      local_workspace_id: "personal",
      channel_workspace_id: params.channelWorkspaceId,
      channel_project_id: params.channelProjectId,
    })
  );
  const rawList = Array.isArray(result.containers) ? result.containers : [];
  return {
    ok: result.ok,
    context: result.context,
    containers: rawList
      .map((raw) => (raw && typeof raw === "object" ? raw : {}) as Record<string, unknown>)
      .map((c) => ({
        container_id: String(c.container_id ?? ""),
        name: String(c.name ?? c.container_id ?? ""),
        status: typeof c.status === "string" ? c.status : undefined,
        recorded_status:
          typeof c.recorded_status === "string" ? c.recorded_status : undefined,
        workspace_id: typeof c.workspace_id === "string" ? c.workspace_id : undefined,
        origin_workspace_id:
          typeof c.origin_workspace_id === "string" ? c.origin_workspace_id : undefined,
        target_kind: typeof c.target_kind === "string" ? c.target_kind : undefined,
        runtime_driver:
          typeof c.runtime_driver === "string" ? c.runtime_driver : undefined,
        engine_registered:
          typeof c.engine_registered === "boolean" ? c.engine_registered : undefined,
        engine_running: typeof c.engine_running === "boolean" ? c.engine_running : null,
        engine_container_id:
          typeof c.engine_container_id === "string" ? c.engine_container_id : null,
        runtime_observed_at:
          typeof c.runtime_observed_at === "string" ? c.runtime_observed_at : undefined,
        runtime_binding_id:
          typeof c.runtime_binding_id === "string" ? c.runtime_binding_id : null,
        runtime_binding_status:
          typeof c.runtime_binding_status === "string" ? c.runtime_binding_status : null,
        runtime_binding_reason:
          typeof c.runtime_binding_reason === "string" ? c.runtime_binding_reason : null,
        runtime_binding_expires_at:
          typeof c.runtime_binding_expires_at === "string"
            ? c.runtime_binding_expires_at
            : null,
        runtime_binding_project_id:
          typeof c.runtime_binding_project_id === "string"
            ? c.runtime_binding_project_id
            : null,
        runtime_binding_revision:
          typeof c.runtime_binding_revision === "number"
            ? c.runtime_binding_revision
            : null,
        bindable: typeof c.bindable === "boolean" ? c.bindable : undefined,
        bind_block_reason:
          typeof c.bind_block_reason === "string" ? c.bind_block_reason : null,
        bound_to_current_project: c.bound_to_current_project === true,
      }))
      .filter((c) => c.container_id),
  };
}

function normalizeMember(raw: unknown): ChannelMemberAssignmentDto {
  const item = (raw && typeof raw === "object" ? raw : {}) as Record<string, unknown>;
  const roleId = (item.role_id ?? item.role ?? item.roleId ?? "") as string;
  return {
    ...(item as unknown as ChannelMemberAssignmentDto),
    member_id: String(item.member_id ?? item.id ?? ""),
    login_handle: String(item.login_handle ?? item.login ?? ""),
    display_name:
      (item.display_name as string | undefined) ??
      (item.login_handle as string | undefined) ??
      "",
    role_id: roleId || undefined,
    role: (item.role as string | undefined) ?? (roleId || undefined),
    role_name: (item.role_name as string | undefined) ?? (roleId || undefined),
    effective_actions: Array.isArray(item.effective_actions)
      ? item.effective_actions.map((a) => toSnakeAction(String(a)))
      : undefined,
    extra_actions: Array.isArray(item.extra_actions)
      ? item.extra_actions.map((a) => toSnakeAction(String(a)))
      : undefined,
    denied_actions: Array.isArray(item.denied_actions)
      ? item.denied_actions.map((a) => toSnakeAction(String(a)))
      : undefined,
    granted_container_ids: Array.isArray(item.granted_container_ids)
      ? item.granted_container_ids.map((id) => String(id).trim()).filter(Boolean)
      : undefined,
  };
}

export async function fetchChannelMembers(
  baseUrl: string
): Promise<ChannelMemberAssignmentDto[]> {
  const payload = await channelApiRequest<unknown>(baseUrl, "/v1/channel/members");
  return listFromPayload<unknown>(payload, [
    "members",
    "items",
    "data",
  ]).map(normalizeMember);
}

function memberFromPayload(payload: unknown): ChannelMemberAssignmentDto {
  if (payload && typeof payload === "object" && "member" in (payload as Record<string, unknown>)) {
    return normalizeMember((payload as { member: unknown }).member);
  }
  return normalizeMember(payload);
}

export async function updateChannelMemberRole(
  baseUrl: string,
  memberId: string,
  roleId: string,
  grantedContainerIds?: string[]
): Promise<ChannelMemberAssignmentDto> {
  const body: Record<string, unknown> = { role_id: roleId };
  if (grantedContainerIds !== undefined) {
    body.granted_container_ids = grantedContainerIds;
  }
  const payload = await channelApiRequest<unknown>(
    baseUrl,
    `/v1/channel/members/${encodeURIComponent(memberId)}/grants`,
    { method: "PUT", body: JSON.stringify(body) }
  );
  return memberFromPayload(payload);
}

export interface ChannelContainerAssetDto {
  container_id: string;
  organization_id?: string;
  origin_kind: string;
  local_container_id?: string | null;
  owner_member_id: string;
  owner_device_id?: string | null;
  host_id: string;
  display_name: string;
  image?: string;
  host_port?: number;
  container_port?: number;
  runtime_status?: string;
  enabled: boolean;
  disabled_reason?: string | null;
  created_at?: string;
  updated_at?: string;
}

export async function fetchChannelContainers(
  baseUrl: string,
  workspaceId?: string
): Promise<ChannelContainerAssetDto[]> {
  if (workspaceId) {
    const dispatched = await dispatchChannelCommand<unknown>(
      "fade_channel_containers_list",
      { channel_workspace_id: workspaceId }
    );
    if (dispatched.ok) {
      return listFromPayload<ChannelContainerAssetDto>(dispatched.data, [
        "containers",
        "items",
        "data",
      ]);
    }
    if (!dispatched.fallback) throw dispatched.error;
  }
  const payload = await channelApiRequest<unknown>(baseUrl, "/v1/channel/containers");
  return listFromPayload<ChannelContainerAssetDto>(payload, [
    "containers",
    "items",
    "data",
  ]);
}

export async function setChannelContainerStatus(params: {
  baseUrl: string;
  workspaceId?: string;
  containerId: string;
  enabled: boolean;
  removeFromChannel?: boolean;
}): Promise<unknown> {
  if (params.workspaceId) {
    const dispatched = await dispatchChannelCommand<unknown>(
      "fade_channel_container_set_status",
      {
        channel_workspace_id: params.workspaceId,
        container_id: params.containerId,
        enabled: params.enabled,
        remove_from_channel: params.removeFromChannel ?? false,
      }
    );
    if (dispatched.ok) return dispatched.data;
    if (!dispatched.fallback) throw dispatched.error;
  }
  return channelApiRequest<unknown>(
    params.baseUrl,
    `/v1/channel/containers/${encodeURIComponent(params.containerId)}/status`,
    {
      method: "POST",
      body: JSON.stringify({
        enabled: params.enabled,
        remove_from_channel: params.removeFromChannel ?? false,
      }),
    }
  );
}

export async function joinLocalContainerToChannel(params: {
  containerId: string;
  channelWorkspaceId: string;
}): Promise<unknown> {
  return unwrapChannelCoreResult(
    await dispatchChannelCommand<unknown>("fade_container_join_channel", {
      local_workspace_id: "personal",
      container_id: params.containerId,
      channel_workspace_id: params.channelWorkspaceId,
    })
  );
}

export async function leaveLocalContainerFromChannel(params: {
  containerId: string;
  channelWorkspaceId: string;
}): Promise<unknown> {
  return unwrapChannelCoreResult(
    await dispatchChannelCommand<unknown>("fade_container_leave_channel", {
      local_workspace_id: "personal",
      container_id: params.containerId,
      channel_workspace_id: params.channelWorkspaceId,
    })
  );
}

export async function fetchChannelAssets(
  baseUrl: string
): Promise<unknown[]> {
  const payload = await channelApiRequest<unknown>(baseUrl, "/v1/channel/assets");
  return listFromPayload<unknown>(payload, ["assets", "items", "data"]);
}

export async function fetchChannelAudit(
  baseUrl: string,
  limit = 50
): Promise<unknown[]> {
  const payload = await channelApiRequest<unknown>(
    baseUrl,
    `/v1/channel/audit-logs?limit=${limit}`
  );
  return listFromPayload<unknown>(payload, [
    "logs",
    "audit_logs",
    "audit",
    "entries",
    "events",
    "items",
    "data",
  ]);
}

export const CHANNEL_ROLE_ACTIONS: ReadonlyArray<{
  id: string;
  group: string;
  labelKey: string;
}> = [
  { id: "project_create", group: "projects", labelKey: "channelActionProjectCreate" },
  { id: "project_read_meta", group: "projects", labelKey: "channelActionProjectReadMeta" },
  { id: "project_source_read", group: "projects", labelKey: "channelActionProjectSourceRead" },
  { id: "project_dev_write", group: "projects", labelKey: "channelActionProjectDevWrite" },
  { id: "project_test_preview", group: "projects", labelKey: "channelActionProjectTestPreview" },
  { id: "project_export", group: "projects", labelKey: "channelActionProjectExport" },
  { id: "project_publish_submit", group: "projects", labelKey: "channelActionProjectPublishSubmit" },
  { id: "project_publish_approve", group: "projects", labelKey: "channelActionProjectPublishApprove" },
  { id: "local_runtime_exec", group: "runtime", labelKey: "channelActionLocalRuntimeExec" },
  { id: "workflow_manage", group: "runtime", labelKey: "channelActionWorkflowManage" },
  { id: "workflow_run", group: "runtime", labelKey: "channelActionWorkflowRun" },
  { id: "remote_deploy_staging", group: "infrastructure", labelKey: "channelActionRemoteDeployStaging" },
  { id: "remote_deploy_prod", group: "infrastructure", labelKey: "channelActionRemoteDeployProd" },
  { id: "host_manage", group: "infrastructure", labelKey: "channelActionHostManage" },
  { id: "app_use", group: "infrastructure", labelKey: "channelActionAppUse" },
  { id: "app_configure", group: "infrastructure", labelKey: "channelActionAppConfigure" },
  { id: "app_operate", group: "infrastructure", labelKey: "channelActionAppOperate" },
  { id: "app_uninstall", group: "infrastructure", labelKey: "channelActionAppUninstall" },
  { id: "bastion_use", group: "infrastructure", labelKey: "channelActionBastionUse" },
  { id: "mcp_gateway_use", group: "infrastructure", labelKey: "channelActionMcpGatewayUse" },
  { id: "tunnel_manage", group: "infrastructure", labelKey: "channelActionTunnelManage" },
  { id: "git_manage", group: "infrastructure", labelKey: "channelActionGitManage" },
  { id: "template_use_public", group: "templates", labelKey: "channelActionTemplateUsePublic" },
  { id: "template_use_org_private", group: "templates", labelKey: "channelActionTemplateUseOrgPrivate" },
  { id: "template_author_internal", group: "templates", labelKey: "channelActionTemplateAuthor" },
  { id: "template_approve_internal", group: "templates", labelKey: "channelActionTemplateApprove" },
  { id: "template_submit_public", group: "templates", labelKey: "channelActionTemplateSubmitPublic" },
  { id: "agent_use", group: "agents", labelKey: "channelActionAgentUse" },
  { id: "agent_extension_install", group: "agents", labelKey: "channelActionAgentExtensionInstall" },
  { id: "backup_create", group: "backup", labelKey: "channelActionBackupCreate" },
  { id: "backup_restore", group: "backup", labelKey: "channelActionBackupRestore" },
  { id: "member_and_device_manage", group: "governance", labelKey: "channelActionMemberAndDeviceManage" },
  { id: "role_manage", group: "governance", labelKey: "channelActionRoleManage" },
  { id: "policy_configure", group: "governance", labelKey: "channelActionPolicyConfigure" },
  { id: "revoke_member_or_device", group: "governance", labelKey: "channelActionRevoke" },
  { id: "license_renew", group: "governance", labelKey: "channelActionLicenseRenew" },
  { id: "audit_read", group: "governance", labelKey: "channelActionAuditRead" },
  { id: "node_diagnostics_export", group: "governance", labelKey: "channelActionNodeDiagnosticsExport" },
  { id: "feedback_handle", group: "governance", labelKey: "channelActionFeedbackHandle" },
] as const;

export interface ChannelJobRoleTemplateDto {
  template_id: string;
  name_zh: string;
  name_en: string;
  description_zh: string;
  description_en: string;
  primary_scope_kind: "apps" | "projects" | "hosts" | "governance" | string;
  default_actions: string[];
  opt_in_actions: string[];
}

export interface EffectiveActionPreviewEntryDto {
  action: string;
  allowed: boolean;
  source: string;
  missing_requirements: string[];
}

export interface EffectivePermissionPreviewDto {
  member_id?: string | null;
  display_name: string;
  role_id: string;
  role_name: string;
  effective_actions: string[];
  decisions: EffectiveActionPreviewEntryDto[];
  summary_zh: string;
  summary_en: string;
  approvers: Array<{ member_id: string; display_name: string; role_name: string }>;
}

export async function listChannelJobRoleTemplates(
  baseUrl: string,
  token: string
): Promise<ChannelJobRoleTemplateDto[]> {
  const res = await fetch(`${baseUrl.replace(/\/+$/, "")}/v1/channel/role-templates`, {
    method: "GET",
    headers: { Authorization: `Bearer ${token}` },
  });
  const body = (await res.json().catch(() => ({}))) as {
    ok?: boolean;
    templates?: ChannelJobRoleTemplateDto[];
    error?: string;
  };
  if (!res.ok || body.ok === false) {
    throw new Error(body.error || `HTTP ${res.status}`);
  }
  return Array.isArray(body.templates) ? body.templates : [];
}

export async function previewChannelMemberEffectivePermissions(
  baseUrl: string,
  token: string,
  payload: Record<string, unknown>
): Promise<EffectivePermissionPreviewDto> {
  const res = await fetch(`${baseUrl.replace(/\/+$/, "")}/v1/channel/members/effective-preview`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify(payload),
  });
  const body = (await res.json().catch(() => ({}))) as {
    ok?: boolean;
    preview?: EffectivePermissionPreviewDto;
    error?: string;
  };
  if (!res.ok || body.ok === false || !body.preview) {
    throw new Error(body.error || `HTTP ${res.status}`);
  }
  return body.preview;
}

export function actionMatches(actions: readonly string[] | null | undefined, wanted: string): boolean {
  if (!Array.isArray(actions)) return false;
  const w = wanted.trim().toLowerCase();
  return actions.some((a) => {
    const normalized = String(a).trim().toLowerCase().replace(/[-\s]/g, "_");
    if (normalized === w) return true;
    const compact = normalized.replace(/_/g, "");
    return compact === w.replace(/_/g, "");
  });
}

/* ------------------------------------------------------------------ */
/* Join Requests, Delegation & Portal Sync (T1-4 / T1-5 / T1-7)       */
/* ------------------------------------------------------------------ */

export interface ChannelJoinRequestDto {
  application_id: string;
  version: number;
  official_user_id: string;
  official_email: string;
  requested_handle: string;
  note: string;
  status: "pending" | "approved" | "rejected" | "withdrawn" | "revoked" | string;
  previous_member_id?: string | null;
  was_previously_revoked?: boolean;
  role_id?: string | null;
  member_id?: string | null;
  login_handle?: string | null;
  review_note?: string;
  decided_by?: string | null;
  decided_via?: string | null;
  received_at: string;
  decided_at?: string | null;
}

export interface ChannelJoinRequestsResponseDto {
  ok: boolean;
  pending_count: number;
  requests: ChannelJoinRequestDto[];
  has_more?: boolean;
  next_cursor?: string | null;
}

export interface ChannelJoinDelegationDto {
  ok?: boolean;
  enabled: boolean;
  allowed_role_ids: string[];
  allowed_roles?: Array<{ role_id: string; role_name: string }>;
  version: number;
  updated_by?: string | null;
  updated_at?: string | null;
}

export async function fetchChannelJoinRequests(
  baseUrl: string,
  status?: string
): Promise<ChannelJoinRequestsResponseDto> {
  const qs = status && status !== "all" ? `?status=${encodeURIComponent(status)}` : "";
  const resp = await channelApiRequest<ChannelJoinRequestsResponseDto>(
    baseUrl,
    `/v1/channel/join-requests${qs}`,
    { method: "GET" }
  );
  return {
    ok: Boolean(resp?.ok ?? true),
    pending_count: Number(resp?.pending_count ?? 0),
    requests: Array.isArray(resp?.requests) ? resp.requests : [],
    has_more: Boolean(resp?.has_more),
    next_cursor: resp?.next_cursor ?? null,
  };
}

export async function decideChannelJoinRequest(
  baseUrl: string,
  applicationId: string,
  payload: {
    action: "approve" | "reject";
    role_id?: string;
    login_handle?: string;
    department_id?: string | null;
    project_ids?: string[];
    review_note?: string;
    expected_version: number;
  }
): Promise<{ ok: boolean; request?: ChannelJoinRequestDto; rejoined?: boolean }> {
  return channelApiRequest(
    baseUrl,
    `/v1/channel/join-requests/${encodeURIComponent(applicationId)}/decision`,
    {
      method: "POST",
      body: JSON.stringify(payload),
    }
  );
}

export async function fetchChannelJoinDelegation(
  baseUrl: string
): Promise<ChannelJoinDelegationDto> {
  return channelApiRequest<ChannelJoinDelegationDto>(baseUrl, "/v1/channel/join-delegation", {
    method: "GET",
  });
}

export async function updateChannelJoinDelegation(
  baseUrl: string,
  payload: { enabled: boolean; allowed_role_ids: string[] }
): Promise<ChannelJoinDelegationDto> {
  return channelApiRequest<ChannelJoinDelegationDto>(baseUrl, "/v1/channel/join-delegation", {
    method: "PUT",
    body: JSON.stringify(payload),
  });
}

export async function triggerChannelSync(
  baseUrl: string
): Promise<{ ok: boolean; commands_applied?: number; events_accepted?: number }> {
  return channelApiRequest(baseUrl, "/v1/channel/sync/trigger", { method: "POST" });
}

export interface ChannelAuthMeDto {
  ok: boolean;
  has_channel_password?: boolean;
  must_change_password?: boolean;
  password_notice?: string | null;
  license_state?: string;
}

export async function fetchChannelAuthMe(baseUrl: string): Promise<ChannelAuthMeDto> {
  return channelApiRequest<ChannelAuthMeDto>(baseUrl, "/v1/channel/auth/me", { method: "GET" });
}

export async function changeChannelPassword(
  baseUrl: string,
  payload: { current_password?: string; new_password: string }
): Promise<{ ok: boolean; member_id?: string; has_channel_password?: boolean; must_change_password?: boolean }> {
  return channelApiRequest(baseUrl, "/v1/channel/auth/change-password", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}
