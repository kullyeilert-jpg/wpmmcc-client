import { useEffect, useMemo, useState } from "react";
import {
  CloudDownload,
  GitBranch,
  HardDriveDownload,
  Lock,
  PackageCheck,
  RefreshCw,
  Rocket,
  ShieldCheck,
  UploadCloud,
} from "lucide-react";
import {
  fetchFadeWorkspaces,
  type FadeWorkspaceDto,
} from "../controllers/fadeWorkspaceController";
import { useI18n } from "../i18n";
import {
  clearProjectStatusOverride,
  createChannelRuntimeBinding,
  createWorkingCopyWithChannel,
  exportChannelProject,
  listChannelRuntimeContainerCandidates,
  previewChannelProjectSnapshot,
  publishProjectToChannel,
  rebaseWorkingCopy,
  resolveProjectStatus,
  setProjectStatusOverride,
  startChannelRuntimeBinding,
  stopChannelRuntimeBinding,
  syncChannelProjectRuntime,
  verifyChannelRuntimeBinding,
  type ChannelAwareProjectDto,
  type ChannelProjectPublishPreviewResult,
  type ChannelRuntimeObservationDto,
  type PersonalLocalContainerOption,
  type ProjectStatus,
} from "../services/channelAdmin";
import { Badge, Button, Panel, PanelHeader } from "../shell/primitives";
import SnapshotManifestSummary from "./SnapshotManifestSummary";
import { formatHumanErrorText } from "../utils/errorHumanizer";
import {
  buildSnapshotManifestViewFromPreview,
  shortSha,
} from "../utils/publicationManifest";

const STATUS_KEYS: Record<ProjectStatus, "projectStatusPending" | "projectStatusDeveloping" | "projectStatusMaintaining"> = {
  pending: "projectStatusPending",
  developing: "projectStatusDeveloping",
  maintaining: "projectStatusMaintaining",
};

interface Props {
  projectDir: string;
  project: ChannelAwareProjectDto | null;
  activeWorkspace?: FadeWorkspaceDto | null;
  onProjectsChanged: () => void;
  onOpenDelivery?: () => void;
}

type PublishDestinationStatus =
  | "idle"
  | "submitting"
  | "pending"
  | "approved"
  | "error";

interface PublishDestinationReceipt {
  publicationId?: string | null;
  channelProjectId?: string | null;
  status?: string | null;
  approved?: boolean;
  archiveSha256?: string | null;
  snapshotId?: string | null;
  submissionNote?: string | null;
}

interface PublishDestinationState {
  workspaceId: string;
  workspaceName: string;
  selected: boolean;
  displayName: string;
  note: string;
  remoteOnly: boolean;
  exportAllowed: boolean;
  status: PublishDestinationStatus;
  error: string | null;
  receipt: PublishDestinationReceipt | null;
}

function parseRevisionInput(raw: string): number | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  const parsed = Number.parseInt(trimmed, 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : null;
}

export default function ProjectChannelInfoPanel({
  projectDir,
  project,
  activeWorkspace = null,
  onProjectsChanged,
  onOpenDelivery,
}: Props) {
  const { t, lang } = useI18n();
  const [override, setOverride] = useState<ProjectStatus | null>(project?.status_override ?? null);
  const [busy, setBusy] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const [workspaces, setWorkspaces] = useState<FadeWorkspaceDto[]>([]);
  const [publishDestinations, setPublishDestinations] = useState<
    PublishDestinationState[]
  >([]);
  const [publishPreview, setPublishPreview] =
    useState<ChannelProjectPublishPreviewResult | null>(null);
  const [previewBusy, setPreviewBusy] = useState(false);
  const [publishBusy, setPublishBusy] = useState(false);

  const [rebaseRevision, setRebaseRevision] = useState("");
  const [rebaseBusy, setRebaseBusy] = useState(false);
  const [compareBusy, setCompareBusy] = useState(false);
  const [rebaseConflict, setRebaseConflict] = useState<{ projectId: string; revision: number | null } | null>(null);

  const [syncBusy, setSyncBusy] = useState(false);

  const [exportPath, setExportPath] = useState("");
  const [exportNote, setExportNote] = useState("");
  const [exportBusy, setExportBusy] = useState(false);

  const [containers, setContainers] = useState<PersonalLocalContainerOption[]>([]);
  const [containerId, setContainerId] = useState("");
  const [runtimeRevision, setRuntimeRevision] = useState("");
  const [runtimeBusy, setRuntimeBusy] = useState(false);
  const [createdBindingId, setCreatedBindingId] = useState<string | null>(null);
  const [runtimeObservation, setRuntimeObservation] =
    useState<ChannelRuntimeObservationDto | null>(null);
  const [runtimeRefreshTick, setRuntimeRefreshTick] = useState(0);

  const [actionError, setActionError] = useState<string | null>(null);
  const [actionNotice, setActionNotice] = useState<string | null>(null);

  const channelOrigin = project?.channel_origin ?? null;
  const isOrgWorkspace = activeWorkspace?.workspace_type === "organization";
  const orgWorkspaces = useMemo(
    () =>
      workspaces.filter(
        (ws) =>
          ws.workspace_type === "organization" &&
          Boolean((ws.org_server_url ?? "").trim())
      ),
    [workspaces]
  );

  const publishTargetWorkspaces = useMemo(() => {
    if (channelOrigin?.workspace_id) {
      return orgWorkspaces.filter(
        (ws) => ws.workspace_id === channelOrigin.workspace_id
      );
    }
    return orgWorkspaces;
  }, [channelOrigin?.workspace_id, orgWorkspaces]);

  const channelTarget = useMemo(() => {
    if (channelOrigin?.workspace_id && channelOrigin.project_id) {
      return {
        workspaceId: channelOrigin.workspace_id,
        projectId: channelOrigin.project_id,
      };
    }
    if (isOrgWorkspace && activeWorkspace?.workspace_id && project?.project_id) {
      return {
        workspaceId: activeWorkspace.workspace_id,
        projectId: project.project_id,
      };
    }
    return null;
  }, [
    activeWorkspace?.workspace_id,
    channelOrigin?.project_id,
    channelOrigin?.workspace_id,
    isOrgWorkspace,
    project?.project_id,
  ]);

  useEffect(() => {
    setOverride(project?.status_override ?? null);
  }, [project?.project_id, project?.status_override]);

  useEffect(() => {
    let cancelled = false;
    void fetchFadeWorkspaces()
      .then((report) => {
        if (!cancelled) setWorkspaces(report?.workspaces ?? []);
      })
      .catch(() => {
        if (!cancelled) setWorkspaces([]);
      });
    return () => {
      cancelled = true;
    };
  }, [activeWorkspace?.workspace_id]);

  useEffect(() => {
    if (!project) return;
    setPublishPreview(null);
    setPublishDestinations([]);
    setActionError(null);
    setActionNotice(null);
    setRebaseConflict(null);
    setCreatedBindingId(null);
    setRuntimeObservation(null);
    const baseRev = project.base_revision ?? channelOrigin?.base_revision ?? null;
    const currentRev = project.current_revision ?? channelOrigin?.current_revision ?? null;
    setRebaseRevision(String(currentRev ?? baseRev ?? ""));
    setRuntimeRevision(String(currentRev ?? baseRev ?? ""));
    setExportPath("");
    setExportNote("");
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [project?.project_id]);

  useEffect(() => {
    if (!project) {
      setPublishDestinations([]);
      return;
    }
    setPublishDestinations((prev) => {
      const prevById = new Map(prev.map((dest) => [dest.workspaceId, dest]));
      return publishTargetWorkspaces.map((ws, index) => {
        const existing = prevById.get(ws.workspace_id);
        return {
          workspaceId: ws.workspace_id,
          workspaceName: ws.display_name || ws.workspace_id,
          selected: existing?.selected ?? index === 0,
          displayName:
            existing?.displayName ??
            project.name ??
            project.project_id ??
            "",
          note: existing?.note ?? "",
          remoteOnly: existing?.remoteOnly ?? false,
          exportAllowed: existing?.exportAllowed ?? false,
          status: existing?.status ?? "idle",
          error: existing?.error ?? null,
          receipt: existing?.receipt ?? null,
        };
      });
    });
  }, [project?.project_id, publishTargetWorkspaces]);

  useEffect(() => {
    if (!channelTarget) {
      setContainers([]);
      return;
    }
    let cancelled = false;
    void listChannelRuntimeContainerCandidates({
      channelWorkspaceId: channelTarget.workspaceId,
      channelProjectId: channelTarget.projectId,
    })
      .then((result) => {
        if (cancelled) return;
        const rows = result.containers;
        setContainers(rows);
        if (result.context?.project_revision) {
          setRuntimeRevision((prev) =>
            prev.trim() ? prev : String(result.context?.project_revision)
          );
        }
        setContainerId((prev) => {
          if (prev && rows.some((row) => row.container_id === prev)) return prev;
          const preferred =
            rows.find((row) => row.bound_to_current_project) ??
            rows.find((row) => row.bindable !== false) ??
            rows[0];
          return preferred?.container_id ?? "";
        });
      })
      .catch(() => {
        if (!cancelled) setContainers([]);
      });
    return () => {
      cancelled = true;
    };
  }, [channelTarget?.projectId, channelTarget?.workspaceId, runtimeRefreshTick]);

  if (!project) return null;

  const effective = { ...project, status_override: override };
  const resolution = resolveProjectStatus(effective);
  const currentRevision =
    project.current_revision ?? channelOrigin?.current_revision ?? null;
  const baseRevision = project.base_revision ?? channelOrigin?.base_revision ?? null;
  const isWorkingCopy =
    Boolean(channelOrigin?.working_copy) || baseRevision != null || channelOrigin?.workspace_id != null;
  const currentBoundCandidate =
    containers.find((c) => c.bound_to_current_project) ?? null;
  const selectedCandidate =
    containers.find((c) => c.container_id === containerId) ?? null;
  // T2-6 (REQ-20 / §9.4): Bind actions strictly to the user-selected container's binding
  // when multiple bindings exist; never let `project.runtime_binding_id` shadow a distinct selection.
  const selectedCandidateBindingId =
    selectedCandidate?.bound_to_current_project
      ? selectedCandidate.runtime_binding_id ?? null
      : null;
  const runtimeBindingId =
    selectedCandidateBindingId ??
    (selectedCandidate && !selectedCandidate.bound_to_current_project
      ? createdBindingId &&
        runtimeObservation?.container_id === selectedCandidate.container_id
        ? createdBindingId
        : null
      : createdBindingId ??
        project.runtime_binding_id ??
        currentBoundCandidate?.runtime_binding_id ??
        null);
  const boundCandidate =
    (runtimeBindingId != null
      ? containers.find((c) => c.runtime_binding_id === runtimeBindingId)
      : null) ??
    (selectedCandidate?.bound_to_current_project ? selectedCandidate : null) ??
    currentBoundCandidate;
  const runtimeStatus =
    boundCandidate?.runtime_binding_status ??
    (runtimeBindingId && project.runtime_binding_id === runtimeBindingId
      ? project.runtime_binding_status ?? null
      : null) ??
    (runtimeBindingId && createdBindingId === runtimeBindingId ? "active" : null);
  const hasRuntimeBinding = Boolean(runtimeBindingId) || Boolean(runtimeStatus);
  const bindingContainerId =
    boundCandidate?.container_id ??
    (runtimeObservation && runtimeBindingId ? runtimeObservation.container_id ?? null : null) ??
    (runtimeBindingId ? containerId || null : null);
  const bindingCandidate =
    containers.find((c) => c.container_id === bindingContainerId) ?? null;
  const bindingObservation =
    runtimeObservation &&
    runtimeObservation.container_id &&
    runtimeObservation.container_id === bindingContainerId
      ? runtimeObservation
      : null;
  const bindingEngineStatus =
    bindingObservation?.status ?? bindingCandidate?.status ?? null;
  const bindingEngineRunning =
    bindingObservation?.engine_running ?? bindingCandidate?.engine_running ?? null;
  const bindingEngineRegistered =
    bindingObservation?.engine_registered ?? bindingCandidate?.engine_registered;
  const selectedObservation =
    runtimeObservation &&
    runtimeObservation.container_id &&
    runtimeObservation.container_id === selectedCandidate?.container_id
      ? runtimeObservation
      : null;
  const selectedEngineStatus =
    selectedObservation?.status ?? selectedCandidate?.status ?? null;
  const selectedEngineRunning =
    selectedObservation?.engine_running ?? selectedCandidate?.engine_running ?? null;
  const selectedEngineRegistered =
    selectedObservation?.engine_registered ?? selectedCandidate?.engine_registered;
  const selectedBound = Boolean(
    selectedCandidate?.bound_to_current_project ||
      (runtimeBindingId && selectedCandidate?.container_id === bindingContainerId)
  );
  const runtimeEngineStatusText = (
    status: string | null | undefined,
    registered: boolean | undefined
  ): string => {
    if (status === "running") return t("projectRuntimeEngineRunning");
    if (status === "engine_unavailable") return t("projectRuntimeEngineUnavailable");
    if (status === "unregistered" || registered === false)
      return t("projectRuntimeEngineUnregistered");
    if (status === "degraded") return t("projectRuntimeEngineDegraded");
    if (status === "stopped") return t("projectRuntimeEngineStopped");
    return t("projectRuntimeEngineUnknown");
  };
  const runtimeStartDisabled =
    runtimeBusy ||
    bindingEngineRunning === true ||
    (runtimeStatus != null && runtimeStatus !== "active");
  const locked = Boolean(channelOrigin?.locked);
  const sourceWorkspaceId =
    activeWorkspace && activeWorkspace.workspace_type !== "organization"
      ? activeWorkspace.workspace_id
      : "personal";
  const selectedPublishDestinations = publishDestinations.filter((dest) => dest.selected);
  const retryableSelectedDestinations = selectedPublishDestinations.filter(
    (dest) => dest.status === "idle" || dest.status === "error"
  );
  const publishPreviewView = publishPreview
    ? buildSnapshotManifestViewFromPreview(publishPreview)
    : null;
  const canPublish = !isOrgWorkspace && !locked && publishTargetWorkspaces.length > 0;
  const targetChannel = channelTarget
    ? {
        workspaceId: channelTarget.workspaceId,
        projectId: channelTarget.projectId,
      }
    : null;

  const errorText = (err: unknown): string => {
    const code = (err as Error & { code?: string })?.code;
    const base = formatHumanErrorText(
      err instanceof Error ? err.message : String(err),
      lang
    );
    return code && !base.includes(code) ? `${code}: ${base}` : base;
  };

  const handleOverrideChange = async (value: string) => {
    if (!projectDir.trim() || busy) return;
    setBusy(true);
    setErrorMsg(null);
    try {
      if (value === "auto") {
        await clearProjectStatusOverride(projectDir);
        setOverride(null);
      } else {
        const next = value as ProjectStatus;
        await setProjectStatusOverride(projectDir, next);
        setOverride(next);
      }
      onProjectsChanged();
    } catch (err) {
      setErrorMsg(errorText(err));
    } finally {
      setBusy(false);
    }
  };

  const updatePublishDestination = (
    workspaceId: string,
    patch: Partial<PublishDestinationState>
  ) => {
    setPublishDestinations((prev) =>
      prev.map((dest) =>
        dest.workspaceId === workspaceId ? { ...dest, ...patch } : dest
      )
    );
  };

  const handlePreviewSnapshot = async () => {
    if (previewBusy || publishBusy || !project.project_id) return;
    setPreviewBusy(true);
    setActionError(null);
    setActionNotice(null);
    try {
      const preview = await previewChannelProjectSnapshot({
        sourceWorkspaceId,
        projectId: project.project_id,
        displayName: project.name || project.project_id,
      });
      if (!preview.snapshot_id) throw new Error(t("projectPublishPreviewFailed"));
      setPublishPreview(preview);
      setPublishDestinations((prev) =>
        prev.map((dest) => ({
          ...dest,
          status: "idle",
          error: null,
          receipt: null,
        }))
      );
      setActionNotice(
        t("projectPublishPreviewFrozen", { id: preview.snapshot_id })
      );
    } catch (err) {
      setActionError(errorText(err));
    } finally {
      setPreviewBusy(false);
    }
  };

  const publishOneDestination = async (
    dest: PublishDestinationState,
    preview: ChannelProjectPublishPreviewResult
  ): Promise<{ ok: boolean; approved: boolean; error?: string }> => {
    if (!project.project_id) return { ok: false, approved: false };
    updatePublishDestination(dest.workspaceId, {
      status: "submitting",
      error: null,
    });
    try {
      const pub = await publishProjectToChannel({
        source_workspace_id: sourceWorkspaceId,
        channel_workspace_id: dest.workspaceId,
        project_id: project.project_id,
        target_project_id: channelOrigin?.project_id ?? null,
        base_revision: isWorkingCopy ? (baseRevision ?? null) : null,
        source_kind: "local_publish",
        display_name:
          dest.displayName.trim() || project.name || project.project_id,
        remote_only: dest.remoteOnly,
        export_allowed: dest.exportAllowed && !dest.remoteOnly,
        note: dest.note.trim() || null,
        snapshot_id: preview.snapshot_id,
        expected_archive_sha256: preview.archive_sha256,
      });
      const approved = pub.status === "approved";
      updatePublishDestination(dest.workspaceId, {
        status: approved ? "approved" : "pending",
        error: null,
        receipt: {
          publicationId: pub.publication_id,
          channelProjectId:
            pub.channel_project_id ?? pub.target_project_id ?? pub.project_id ?? null,
          status: pub.status,
          approved,
          archiveSha256: pub.archive_sha256 ?? preview.archive_sha256,
          snapshotId: preview.snapshot_id,
          submissionNote: pub.submission_note ?? (dest.note.trim() || null),
        },
      });
      return { ok: true, approved };
    } catch (err) {
      const message = errorText(err);
      updatePublishDestination(dest.workspaceId, {
        status: "error",
        error: message,
      });
      return { ok: false, approved: false, error: message };
    }
  };

  const handlePublishSelected = async (onlyWorkspaceId?: string) => {
    if (publishBusy || previewBusy || !project.project_id) return;
    if (!publishPreview) {
      setActionError(t("projectPublishPreviewRequired"));
      return;
    }
    const targets = publishDestinations.filter((dest) =>
      onlyWorkspaceId
        ? dest.workspaceId === onlyWorkspaceId
        : dest.selected && (dest.status === "idle" || dest.status === "error")
    );
    if (targets.length === 0) {
      if (!onlyWorkspaceId) setActionError(t("projectPublishNoDestination"));
      return;
    }
    setPublishBusy(true);
    setActionError(null);
    setActionNotice(null);
    let approvedCount = 0;
    let pendingCount = 0;
    let failedCount = 0;
    let firstError: string | null = null;
    for (const dest of targets) {
      const result = await publishOneDestination(dest, publishPreview);
      if (!result.ok) {
        failedCount += 1;
        if (!firstError) firstError = result.error ?? t("projectPublishResultFailed");
      } else if (result.approved) {
        approvedCount += 1;
      } else {
        pendingCount += 1;
      }
    }
    if (failedCount > 0 && firstError) setActionError(firstError);
    if (approvedCount + pendingCount + failedCount > 0) {
      setActionNotice(
        t("projectPublishSelectionResult", {
          approved: approvedCount,
          pending: pendingCount,
          failed: failedCount,
        })
      );
    }
    if (approvedCount + pendingCount > 0) onProjectsChanged();
    setPublishBusy(false);
  };

  const handleRebase = async () => {
    if (rebaseBusy || compareBusy || locked) return;
    const revision = parseRevisionInput(rebaseRevision);
    setRebaseBusy(true);
    setRebaseConflict(null);
    setActionError(null);
    setActionNotice(null);
    try {
      const result = await rebaseWorkingCopy({
        localProjectId: project.project_id,
        revision,
      });
      setActionNotice(t(result.files_overwritten ? "projectWorkingCopyFilesUpdated" : "projectWorkingCopyRebaseSuccess"));
      onProjectsChanged();
    } catch (err) {
      setActionError(errorText(err));
      if ((err as { code?: string } | null)?.code === "VERSION_CONFLICT") {
        setRebaseConflict({ projectId: project.project_id, revision });
      }
    } finally {
      setRebaseBusy(false);
    }
  };

  const handleCreateComparisonCopy = async () => {
    if (locked || compareBusy || rebaseBusy || rebaseConflict?.projectId !== project.project_id
      || !channelOrigin?.workspace_id || !channelOrigin.project_id) return;
    setCompareBusy(true);
    setActionError(null);
    setActionNotice(null);
    try {
      const result = await createWorkingCopyWithChannel({
        channelWorkspaceId: channelOrigin.workspace_id,
        projectId: channelOrigin.project_id,
        revision: rebaseConflict.revision,
        displayName: t("projectWorkingCopyComparisonName", { name: project.name || project.project_id }),
      });
      if (!result.local_project_id) throw new Error(t("projectWorkingCopyComparisonFailed"));
      setRebaseConflict(null);
      setActionNotice(`${t("channelAssetWorkingCopyCreated")} ${result.local_project_id}`);
      onProjectsChanged();
    } catch (err) {
      setActionError(errorText(err));
    } finally {
      setCompareBusy(false);
    }
  };

  const handleRuntimeSync = async () => {
    if (!targetChannel || syncBusy) return;
    setSyncBusy(true);
    setActionError(null);
    setActionNotice(null);
    try {
      const result = await syncChannelProjectRuntime({
        workspaceId: targetChannel.workspaceId,
        projectId: targetChannel.projectId,
      });
      setActionNotice(`${t("projectRuntimeSyncSuccess")} ${result.cache_dir}`);
      onProjectsChanged();
    } catch (err) {
      setActionError(errorText(err));
    } finally {
      setSyncBusy(false);
    }
  };

  const handleExport = async () => {
    if (!targetChannel || exportBusy || !exportPath.trim()) return;
    setExportBusy(true);
    setActionError(null);
    setActionNotice(null);
    try {
      const result = await exportChannelProject({
        workspaceId: targetChannel.workspaceId,
        projectId: targetChannel.projectId,
        outputPath: exportPath.trim(),
        note: exportNote.trim() || null,
      });
      setActionNotice(`${t("projectExportSuccess")} ${result.output_path}`);
      onProjectsChanged();
    } catch (err) {
      setActionError(errorText(err));
    } finally {
      setExportBusy(false);
    }
  };

  const handleRuntimeBindingCreate = async () => {
    if (!targetChannel || !containerId || runtimeBusy) return;
    setRuntimeBusy(true);
    setActionError(null);
    setActionNotice(null);
    try {
      const result = await createChannelRuntimeBinding({
        containerId,
        channelWorkspaceId: targetChannel.workspaceId,
        channelProjectId: targetChannel.projectId,
        projectRevision: parseRevisionInput(runtimeRevision),
      });
      setCreatedBindingId(result.binding?.binding_id ?? null);
      if (result.binding?.container_id) setContainerId(result.binding.container_id);
      setRuntimeObservation(result.runtime ?? null);
      setRuntimeRefreshTick((n) => n + 1);
      setActionNotice(t("projectRuntimeBindingCreated"));
      onProjectsChanged();
    } catch (err) {
      setActionError(errorText(err));
    } finally {
      setRuntimeBusy(false);
    }
  };

  const handleRuntimeStart = async () => {
    if (!runtimeBindingId || runtimeBusy) return;
    setRuntimeBusy(true);
    setActionError(null);
    setActionNotice(null);
    try {
      const result = await startChannelRuntimeBinding(runtimeBindingId);
      setRuntimeObservation(result.runtime ?? null);
      setRuntimeRefreshTick((n) => n + 1);
      setActionNotice(t("projectRuntimeBindingStarted"));
      onProjectsChanged();
    } catch (err) {
      setActionError(errorText(err));
      setRuntimeRefreshTick((n) => n + 1);
    } finally {
      setRuntimeBusy(false);
    }
  };

  const handleRuntimeVerify = async () => {
    if (!runtimeBindingId || runtimeBusy) return;
    setRuntimeBusy(true);
    setActionError(null);
    setActionNotice(null);
    try {
      await verifyChannelRuntimeBinding(runtimeBindingId);
      setRuntimeRefreshTick((n) => n + 1);
      setActionNotice(t("projectRuntimeBindingVerified"));
      onProjectsChanged();
    } catch (err) {
      setActionError(errorText(err));
    } finally {
      setRuntimeBusy(false);
    }
  };

  const handleRuntimeStop = async () => {
    if (!runtimeBindingId || runtimeBusy) return;
    setRuntimeBusy(true);
    setActionError(null);
    setActionNotice(null);
    try {
      await stopChannelRuntimeBinding(runtimeBindingId, "manual_stop");
      setCreatedBindingId(null);
      setRuntimeObservation(null);
      setRuntimeRefreshTick((n) => n + 1);
      setActionNotice(`${t("projectRuntimeBindingStopped")} ${t("projectRuntimeBindingStoppedNote")}`);
      onProjectsChanged();
    } catch (err) {
      setActionError(errorText(err));
    } finally {
      setRuntimeBusy(false);
    }
  };

  return (
    <Panel data-testid="project-channel-info-panel">
      <PanelHeader
        title={t("projectChannelInfoTitle")}
        desc={activeWorkspace?.workspace_type === "organization" ? activeWorkspace.display_name : t("projectChannelInfoPersonalDesc")}
        action={
          <div className="flex flex-wrap items-center gap-1.5">
            <span data-testid="project-status-badge">
              <Badge tone={resolution.status === "developing" ? "good" : resolution.status === "pending" ? "accent" : "neutral"}>
                {t(STATUS_KEYS[resolution.status])}
              </Badge>
            </span>
            <Badge tone={resolution.source === "override" ? "warn" : "neutral"}>
              {resolution.source === "override"
                ? t("projectStatusSourceOverride")
                : t("projectStatusSourceAuto")}
            </Badge>
          </div>
        }
      />
      <div className="grid gap-3 px-4 py-4 text-xs md:grid-cols-2">
        <div className="space-y-2 rounded-xl border border-ink-200 bg-ink-50/60 p-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="font-semibold text-ink-900">{t("projectStatusOverrideLabel")}</span>
            <select
              data-testid="project-status-override-select"
              aria-label={t("projectStatusOverrideLabel")}
              disabled={busy}
              value={override ?? "auto"}
              onChange={(e) => void handleOverrideChange(e.target.value)}
              className="rounded-lg border border-ink-200 bg-white px-2 py-1 text-xs"
            >
              <option value="auto">{t("projectStatusRestoreAuto")}</option>
              <option value="pending">{t("projectStatusPending")}</option>
              <option value="developing">{t("projectStatusDeveloping")}</option>
              <option value="maintaining">{t("projectStatusMaintaining")}</option>
            </select>
          </div>
          {project.status_override_reason && (
            <div className="text-[11px] text-ink-600">
              {`${t("projectStatusOverrideReasonLabel")}: ${project.status_override_reason}`}
            </div>
          )}
          {errorMsg && (
            <div
              role="alert"
              data-testid="project-status-panel-error"
              className="rounded-lg border border-rose-200 bg-rose-50 px-2.5 py-1.5 text-[11px] text-rose-900"
            >
              {errorMsg}
            </div>
          )}
        </div>

        <div
          data-testid="project-revision-info"
          className="space-y-1.5 rounded-xl border border-ink-200 bg-white p-3"
        >
          <div className="flex items-center gap-1.5 font-semibold text-ink-900">
            <GitBranch className="h-3.5 w-3.5 text-ink-400" />
            <span>{t("projectChannelInfoTitle")}</span>
          </div>
          <div className="flex flex-wrap items-center gap-1.5">
            {currentRevision != null ? (
              <Badge tone="accent">{`${t("projectsChannelRevisionBadge")}: r${currentRevision}`}</Badge>
            ) : (
              <span className="text-ink-500">{t("projectChannelInfoNoRevision")}</span>
            )}
            {baseRevision != null && (
              <Badge tone="neutral">{`${t("projectWorkingCopyBaseRevision")}: r${baseRevision}`}</Badge>
            )}
            {project.remote_only && (
              <span data-testid="project-publish-info">
                <Badge tone="warn">{t("projectRemoteOnlyBadge")}</Badge>
              </span>
            )}
            {project.export_allowed === true && (
              <Badge tone="good">{t("channelAssetExportAllowed")}</Badge>
            )}
          </div>
          {channelOrigin?.workspace_name && (
            <div className="font-mono text-[11px] text-ink-500">
              {`${t("projectOriginChannel")}: ${channelOrigin.workspace_name}${
                channelOrigin.project_id ? ` / ${channelOrigin.project_id}` : ""
              }`}
            </div>
          )}
          {isWorkingCopy && (
            <div
              data-testid="project-working-copy-info"
              className="flex flex-wrap items-center gap-1.5 text-[11px] text-ink-600"
            >
              <span>{t("projectWorkingCopyLabel")}</span>
              {channelOrigin?.locked && (
                <span className="inline-flex items-center gap-1 text-amber-800">
                  <Lock className="h-3 w-3" />
                  <span>{t("projectWorkingCopyLocked")}</span>
                </span>
              )}
              {channelOrigin?.sha256 && (
                <span className="font-mono text-ink-400">
                  {channelOrigin.sha256.slice(0, 12)}
                </span>
              )}
            </div>
          )}
          {channelOrigin?.lock_reason && (
            <div className="text-[11px] text-amber-800">
              {`${t("projectWorkingCopyLockReason")}: ${channelOrigin.lock_reason}`}
            </div>
          )}
          <div
            data-testid="project-source-vs-deployed-note"
            className="rounded-lg border border-ink-100 bg-ink-50/70 px-2.5 py-1.5 text-[11px] text-ink-600"
          >
            {t("projectRollbackNoAutoAppRollbackNote")}
          </div>
        </div>

        <div
          data-testid="project-runtime-binding-info"
          className="space-y-1 rounded-xl border border-ink-200 bg-white p-3 md:col-span-2"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-1.5 font-semibold text-ink-900">
              <PackageCheck className="h-3.5 w-3.5 text-ink-400" />
              <span>{t("containersRuntimeBindingLabel")}</span>
            </div>
            {onOpenDelivery && (
              <Button
                size="sm"
                variant="secondary"
                data-testid="project-open-delivery-btn"
                onClick={onOpenDelivery}
              >
                <Rocket className="h-3.5 w-3.5" />
                <span>{t("navDelivery")}</span>
              </Button>
            )}
          </div>
          {hasRuntimeBinding ? (
            <div className="flex flex-wrap items-center gap-1.5 text-[11px] text-ink-700">
              {runtimeStatus && (
                <Badge tone={runtimeStatus === "active" ? "good" : "warn"}>
                  {`${t("projectRuntimeBindingBoundLabel")}: ${runtimeStatus}`}
                </Badge>
              )}
              <span data-testid="project-runtime-binding-info-engine">
                <Badge
                  tone={
                    bindingEngineRunning === true
                      ? "good"
                      : bindingEngineStatus === "stopped" ||
                          bindingEngineStatus === "unregistered"
                        ? "neutral"
                        : "warn"
                  }
                >
                  {`${t("projectRuntimeBindingEngineLabel")}: ${runtimeEngineStatusText(
                    bindingEngineStatus,
                    bindingEngineRegistered
                  )}`}
                </Badge>
              </span>
              {runtimeBindingId && (
                <span className="font-mono text-ink-500">
                  {runtimeBindingId}
                </span>
              )}
              {project.runtime_binding_expires_at && (
                <span className="font-mono text-ink-500">
                  {`${t("containersRuntimeBindingExpires")}: ${project.runtime_binding_expires_at}`}
                </span>
              )}
              {project.runtime_binding_reason && (
                <span className="w-full text-amber-800">
                  {`${t("containersRuntimeBindingReason")}: ${project.runtime_binding_reason}`}
                </span>
              )}
            </div>
          ) : (
            <div className="text-[11px] text-ink-500">
              {t("projectRuntimeBindingNone")}
            </div>
          )}
          {runtimeBindingId && (
            <div className="flex items-center gap-1 text-[11px] text-ink-500">
              <RefreshCw className="h-3 w-3" />
              <span>{t("projectRuntimeBindingSyncHint")}</span>
            </div>
          )}
        </div>
      </div>

      <div
        data-testid="project-channel-actions"
        className="space-y-3 border-t border-ink-100 px-4 py-4 text-xs"
      >
        <div>
          <div className="font-semibold text-ink-900">{t("projectChannelActionsTitle")}</div>
          <div className="text-[11px] text-ink-500">{t("projectChannelActionsDesc")}</div>
        </div>
        {actionError && (
          <div
            role="alert"
            data-testid="project-channel-action-error"
            className="rounded-lg border border-rose-200 bg-rose-50 px-2.5 py-1.5 text-[11px] text-rose-900"
          >
            {actionError}
          </div>
        )}
        {actionNotice && (
          <div
            role="status"
            data-testid="project-channel-action-notice"
            className="rounded-lg border border-emerald-200 bg-emerald-50 px-2.5 py-1.5 text-[11px] text-emerald-900"
          >
            {actionNotice}
          </div>
        )}

        <div className="grid gap-3 lg:grid-cols-2">
          {!isOrgWorkspace && (
            <section
              data-testid="project-publish-section"
              className="space-y-2 rounded-xl border border-ink-200 bg-white p-3"
            >
              <div className="flex items-center gap-1.5 font-semibold text-ink-900">
                <UploadCloud className="h-3.5 w-3.5 text-ink-400" />
                <span>{t("projectPublishTitle")}</span>
              </div>
              {locked && (
                <div className="text-[11px] text-amber-800">{t("projectPublishLocked")}</div>
              )}
              {publishTargetWorkspaces.length === 0 ? (
                <div className="text-[11px] text-ink-500">
                  {channelOrigin?.workspace_id
                    ? `${t("projectPublishNoChannel")} ${t("projectPublishWorkingCopyOnlyOrigin")}`
                    : t("projectPublishNoChannel")}
                </div>
              ) : (
                <>
                  <div
                    data-testid="project-publish-preview-block"
                    className="space-y-2 rounded-lg border border-ink-200 bg-ink-50/40 p-2.5"
                  >
                    <div className="flex flex-wrap items-start justify-between gap-2">
                      <div className="min-w-0 flex-1">
                        <div className="font-medium text-ink-800">
                          {t("projectPublishPreviewTitle")}
                        </div>
                        <div className="text-[11px] text-ink-500">
                          {t("projectPublishPreviewHint")}
                        </div>
                      </div>
                      <Button
                        size="sm"
                        variant="secondary"
                        data-testid="project-publish-preview-btn"
                        disabled={previewBusy || publishBusy || locked || !canPublish}
                        onClick={() => void handlePreviewSnapshot()}
                      >
                        <RefreshCw className="h-3.5 w-3.5" />
                        <span>
                          {previewBusy
                            ? t("projectPublishPreviewing")
                            : publishPreview
                              ? t("projectPublishPreviewRefresh")
                              : t("projectPublishPreviewBtn")}
                        </span>
                      </Button>
                    </div>
                    {publishPreview && publishPreviewView ? (
                      <>
                        <div
                          data-testid="project-publish-preview-frozen"
                          className="font-mono text-[11px] text-ink-600"
                        >
                          {t("projectPublishPreviewFrozen", {
                            id: publishPreview.snapshot_id,
                          })}
                        </div>
                        <SnapshotManifestSummary
                          view={publishPreviewView}
                          testIdPrefix="project-publish-preview"
                        />
                      </>
                    ) : (
                      <div
                        data-testid="project-publish-preview-none"
                        className="text-[11px] text-ink-500"
                      >
                        {t("projectPublishPreviewNone")}
                      </div>
                    )}
                  </div>
                  <div className="space-y-2">
                    <div className="text-[11px] font-medium text-ink-700">
                      {t("projectPublishDestinationsLabel")}
                    </div>
                    {channelOrigin?.workspace_id && (
                      <div className="text-[11px] text-ink-500">
                        {t("projectPublishWorkingCopyOnlyOrigin")}
                      </div>
                    )}
                    {publishDestinations.map((dest) => {
                      const resultKey =
                        dest.status === "approved"
                          ? "projectPublishResultApproved"
                          : dest.status === "pending"
                            ? "projectPublishResultPending"
                            : dest.status === "error"
                              ? "projectPublishResultFailed"
                              : dest.status === "submitting"
                                ? "projectPublishing"
                                : "projectPublishResultIdle";
                      const badgeTone =
                        dest.status === "approved"
                          ? "good"
                          : dest.status === "pending" ||
                              dest.status === "submitting"
                            ? "accent"
                            : dest.status === "error"
                              ? "warn"
                              : "neutral";
                      return (
                        <div
                          key={dest.workspaceId}
                          data-testid={`project-publish-dest-${dest.workspaceId}`}
                          className="space-y-2 rounded-lg border border-ink-200 bg-white p-2.5"
                        >
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <label className="inline-flex items-center gap-1.5 font-medium text-ink-800">
                              <input
                                type="checkbox"
                                data-testid={`project-publish-dest-select-${dest.workspaceId}`}
                                checked={dest.selected}
                                disabled={publishBusy || previewBusy || locked}
                                onChange={(e) =>
                                  updatePublishDestination(dest.workspaceId, {
                                    selected: e.target.checked,
                                  })
                                }
                              />
                              <span>{dest.workspaceName}</span>
                            </label>
                            <Badge tone={badgeTone}>{t(resultKey)}</Badge>
                          </div>
                          {dest.selected && (
                            <div className="space-y-2">
                              <div className="grid gap-2 sm:grid-cols-2">
                                <label className="space-y-1">
                                  <span className="text-[11px] text-ink-600">
                                    {t("projectPublishDisplayName")}
                                  </span>
                                  <input
                                    data-testid={`project-publish-display-name-${dest.workspaceId}`}
                                    value={dest.displayName}
                                    disabled={publishBusy || previewBusy || locked}
                                    onChange={(e) =>
                                      updatePublishDestination(dest.workspaceId, {
                                        displayName: e.target.value,
                                      })
                                    }
                                    className="w-full rounded-lg border border-ink-200 bg-white px-2 py-1 text-xs"
                                  />
                                </label>
                                <label className="space-y-1">
                                  <span className="text-[11px] text-ink-600">
                                    {t("projectPublishTargetNote")}
                                  </span>
                                  <input
                                    data-testid={`project-publish-note-${dest.workspaceId}`}
                                    value={dest.note}
                                    disabled={publishBusy || previewBusy || locked}
                                    onChange={(e) =>
                                      updatePublishDestination(dest.workspaceId, {
                                        note: e.target.value,
                                      })
                                    }
                                    className="w-full rounded-lg border border-ink-200 bg-white px-2 py-1 text-xs"
                                  />
                                </label>
                              </div>
                              <div className="flex flex-wrap gap-3 text-[11px] text-ink-700">
                                <label className="inline-flex items-center gap-1.5">
                                  <input
                                    type="checkbox"
                                    data-testid={`project-publish-remote-only-${dest.workspaceId}`}
                                    checked={dest.remoteOnly}
                                    disabled={publishBusy || previewBusy || locked}
                                    onChange={(e) =>
                                      updatePublishDestination(dest.workspaceId, {
                                        remoteOnly: e.target.checked,
                                      })
                                    }
                                  />
                                  <span>{t("projectPublishRemoteOnly")}</span>
                                </label>
                                <label className="inline-flex items-center gap-1.5">
                                  <input
                                    type="checkbox"
                                    data-testid={`project-publish-export-allowed-${dest.workspaceId}`}
                                    checked={dest.exportAllowed}
                                    disabled={publishBusy || previewBusy || locked}
                                    onChange={(e) =>
                                      updatePublishDestination(dest.workspaceId, {
                                        exportAllowed: e.target.checked,
                                      })
                                    }
                                  />
                                  <span>{t("projectPublishExportAllowed")}</span>
                                </label>
                              </div>
                              <div
                                data-testid={`project-publish-export-policy-hint-${dest.workspaceId}`}
                                className="text-[11px] text-amber-800"
                              >
                                {t("projectPublishExportNotPerformed")}
                              </div>
                              {dest.receipt && (
                                <div
                                  data-testid={`project-publish-receipt-${dest.workspaceId}`}
                                  className="space-y-0.5 rounded-lg border border-ink-200 bg-ink-50/40 px-2.5 py-1.5 text-[11px] text-ink-700"
                                >
                                  <div className="font-medium text-ink-800">
                                    {t("projectPublishReceiptLabel")}:{" "}
                                    {dest.receipt.status ?? (dest.receipt.approved ? "approved" : "pending")}
                                  </div>
                                  {dest.receipt.publicationId && (
                                    <div className="break-all font-mono text-ink-600">
                                      {dest.receipt.publicationId}
                                    </div>
                                  )}
                                  {dest.receipt.channelProjectId && (
                                    <div>
                                      {t("projectPublishReceiptProject", {
                                        id: dest.receipt.channelProjectId,
                                      })}
                                    </div>
                                  )}
                                  {dest.receipt.archiveSha256 && (
                                    <div
                                      className="break-all font-mono text-ink-500"
                                      title={dest.receipt.archiveSha256}
                                    >
                                      {t("projectPublishReceiptArchive", {
                                        sha: shortSha(dest.receipt.archiveSha256, 16),
                                      })}
                                    </div>
                                  )}
                                  {dest.receipt.submissionNote && (
                                    <div>
                                      {t("channelSubmissionNoteLabel")}:{" "}
                                      {dest.receipt.submissionNote}
                                    </div>
                                  )}
                                </div>
                              )}
                              {dest.error && (
                                <div
                                  data-testid={`project-publish-dest-error-${dest.workspaceId}`}
                                  className="text-[11px] text-rose-700"
                                >
                                  {dest.error}
                                </div>
                              )}
                              {dest.status === "error" && (
                                <Button
                                  size="sm"
                                  variant="secondary"
                                  data-testid={`project-publish-dest-retry-${dest.workspaceId}`}
                                  disabled={publishBusy || previewBusy || !publishPreview || locked}
                                  onClick={() => void handlePublishSelected(dest.workspaceId)}
                                >
                                  {t("projectPublishRetryTarget")}
                                </Button>
                              )}
                            </div>
                          )}
                        </div>
                      );
                    })}
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    <Button
                      size="sm"
                      data-testid="project-publish-submit-btn"
                      disabled={
                        !canPublish ||
                        publishBusy ||
                        previewBusy ||
                        !publishPreview ||
                        !publishPreviewView ||
                        retryableSelectedDestinations.length === 0
                      }
                      onClick={() => void handlePublishSelected()}
                    >
                      <UploadCloud className="h-3.5 w-3.5" />
                      <span>
                        {publishBusy
                          ? t("projectPublishSubmittingSelected")
                          : retryableSelectedDestinations.some(
                                (dest) => dest.status === "error"
                              )
                            ? t("projectPublishRetryGlobal")
                            : isWorkingCopy
                              ? t("projectPublishResubmit")
                              : t("projectPublishSubmitSelected")}
                      </span>
                    </Button>
                    {!publishPreview && (
                      <span className="text-[11px] text-ink-500">
                        {t("projectPublishPreviewRequired")}
                      </span>
                    )}
                  </div>
                  <div className="text-[11px] text-ink-500">
                    {t("projectPublishPolicyOnlyHint")}
                  </div>
                </>
              )}

            </section>
          )}

          {isWorkingCopy && (
            <section
              data-testid="project-working-copy-rebase-section"
              className="space-y-2 rounded-xl border border-ink-200 bg-white p-3"
            >
              <div className="flex items-center gap-1.5 font-semibold text-ink-900">
                <GitBranch className="h-3.5 w-3.5 text-ink-400" />
                <span>{t("projectWorkingCopyRebaseTitle")}</span>
              </div>
              <p className="text-[11px] text-ink-600">{t("projectWorkingCopyRebaseHint")}</p>
              <div className="flex flex-wrap items-end gap-2">
                <label className="space-y-1">
                  <span className="text-[11px] text-ink-600">{t("projectWorkingCopyRebaseTo")}</span>
                  <input
                    type="number"
                    min={1}
                    data-testid="project-working-copy-rebase-revision"
                    value={rebaseRevision}
                    disabled={rebaseBusy || compareBusy || locked}
                    onChange={(e) => {
                      setRebaseRevision(e.target.value);
                      setRebaseConflict(null);
                    }}
                    className="w-24 rounded-lg border border-ink-200 bg-white px-2 py-1 text-xs"
                  />
                </label>
                <Button
                  size="sm"
                  variant="secondary"
                  data-testid="project-working-copy-rebase-btn"
                  disabled={rebaseBusy || compareBusy || locked}
                  onClick={() => void handleRebase()}
                >
                  {t("projectWorkingCopyRebaseBtn")}
                </Button>
                {rebaseConflict?.projectId === project.project_id && !locked && channelOrigin?.workspace_id && channelOrigin.project_id && (
                  <Button
                    size="sm"
                    variant="secondary"
                    data-testid="project-working-copy-comparison-btn"
                    disabled={compareBusy || rebaseBusy}
                    onClick={() => void handleCreateComparisonCopy()}
                  >
                    {t(compareBusy ? "channelAssetCreatingWorkingCopy" : "projectWorkingCopyComparisonBtn")}
                  </Button>
                )}
              </div>
            </section>
          )}

          {targetChannel && (
            <section
              data-testid="project-runtime-sync-section"
              className="space-y-2 rounded-xl border border-ink-200 bg-white p-3"
            >
              <div className="flex items-center gap-1.5 font-semibold text-ink-900">
                <CloudDownload className="h-3.5 w-3.5 text-ink-400" />
                <span>{t("projectRuntimeSyncTitle")}</span>
              </div>
              <div className="text-[11px] text-ink-500">{t("projectRuntimeSyncHint")}</div>
              <Button
                size="sm"
                variant="secondary"
                data-testid="project-runtime-sync-btn"
                disabled={syncBusy}
                onClick={() => void handleRuntimeSync()}
              >
                {syncBusy ? t("projectRuntimeSyncing") : t("projectRuntimeSyncBtn")}
              </Button>
            </section>
          )}

          {targetChannel && (
            <section
              data-testid="project-export-section"
              className="space-y-2 rounded-xl border border-ink-200 bg-white p-3"
            >
              <div className="flex items-center gap-1.5 font-semibold text-ink-900">
                <HardDriveDownload className="h-3.5 w-3.5 text-ink-400" />
                <span>{t("projectExportTitle")}</span>
              </div>
              {!project.export_allowed && (
                <div className="text-[11px] text-amber-800">{t("projectExportNotAllowed")}</div>
              )}
              <label className="block space-y-1">
                <span className="text-[11px] text-ink-600">{t("projectExportPathLabel")}</span>
                <input
                  data-testid="project-export-path"
                  value={exportPath}
                  disabled={exportBusy || Boolean(project.remote_only)}
                  placeholder="/path/to/project.tar.gz"
                  onChange={(e) => setExportPath(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 bg-white px-2 py-1 font-mono text-xs"
                />
              </label>
              <label className="block space-y-1">
                <span className="text-[11px] text-ink-600">{t("projectExportNoteLabel")}</span>
                <input
                  data-testid="project-export-note"
                  value={exportNote}
                  disabled={exportBusy || Boolean(project.remote_only)}
                  onChange={(e) => setExportNote(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 bg-white px-2 py-1 text-xs"
                />
              </label>
              <Button
                size="sm"
                variant="secondary"
                data-testid="project-export-btn"
                disabled={
                  exportBusy ||
                  Boolean(project.remote_only) ||
                  !exportPath.trim() ||
                  !project.export_allowed
                }
                onClick={() => void handleExport()}
              >
                {exportBusy ? t("projectExporting") : t("projectExportBtn")}
              </Button>
            </section>
          )}

          <section
            data-testid="project-runtime-binding-section"
            className="space-y-2 rounded-xl border border-ink-200 bg-white p-3"
          >
            <div className="flex items-center gap-1.5 font-semibold text-ink-900">
              <ShieldCheck className="h-3.5 w-3.5 text-ink-400" />
              <span>{t("projectRuntimeBindingTitle")}</span>
            </div>
            <div className="text-[11px] text-ink-500">{t("projectRuntimeBindingHint")}</div>
            {targetChannel ? (
              <>
                <div className="grid gap-2 sm:grid-cols-2">
                  <label className="space-y-1">
                    <span className="text-[11px] text-ink-600">{t("projectRuntimeBindingContainerLabel")}</span>
                    {containers.length === 0 ? (
                      <div className="text-[11px] text-ink-500">{t("projectRuntimeBindingNoContainer")}</div>
                    ) : (
                      <select
                        data-testid="project-runtime-binding-container"
                        value={containerId}
                        disabled={runtimeBusy}
                        onChange={(e) => {
                          const nextCid = e.target.value;
                          setContainerId(nextCid);
                          const picked = containers.find((row) => row.container_id === nextCid);
                          setCreatedBindingId(
                            picked?.bound_to_current_project
                              ? picked.runtime_binding_id ?? null
                              : null
                          );
                        }}
                        className="w-full rounded-lg border border-ink-200 bg-white px-2 py-1 text-xs"
                      >
                        {containers.map((c) => (
                          <option key={c.container_id} value={c.container_id}>
                            {`${c.name || c.container_id} · ${runtimeEngineStatusText(
                              c.status,
                              c.engine_registered
                            )}${
                              c.bound_to_current_project
                                ? ` · ${t("projectRuntimeBindingBoundLabel")}`
                                : ""
                            }`}
                          </option>
                        ))}
                      </select>
                    )}
                  </label>
                  <label className="space-y-1">
                    <span className="text-[11px] text-ink-600">{t("projectRuntimeBindingRevisionLabel")}</span>
                    <input
                      type="number"
                      min={1}
                      data-testid="project-runtime-binding-revision"
                      value={runtimeRevision}
                      disabled={runtimeBusy}
                      onChange={(e) => setRuntimeRevision(e.target.value)}
                      className="w-full rounded-lg border border-ink-200 bg-white px-2 py-1 text-xs"
                    />
                  </label>
                </div>
                <div
                  data-testid="project-runtime-status-row"
                  className="flex flex-wrap items-center gap-1.5 text-[11px]"
                >
                  <Badge tone={selectedBound ? "good" : "neutral"}>
                    <span data-testid="project-runtime-binding-state">
                      {selectedBound
                        ? `${t("projectRuntimeBindingBoundLabel")}: ${runtimeStatus ?? "active"}`
                        : t("projectRuntimeBindingUnboundLabel")}
                    </span>
                  </Badge>
                  <Badge
                    tone={
                      selectedEngineRunning === true
                        ? "good"
                        : selectedEngineStatus === "stopped" ||
                            selectedEngineStatus === "unregistered"
                          ? "neutral"
                          : "warn"
                    }
                  >
                    <span data-testid="project-runtime-engine-state">
                      {`${t("projectRuntimeBindingEngineLabel")}: ${runtimeEngineStatusText(
                        selectedEngineStatus,
                        selectedEngineRegistered
                      )}`}
                    </span>
                  </Badge>
                </div>
                {selectedCandidate?.bindable === false &&
                  !selectedCandidate?.bound_to_current_project && (
                    <div
                      data-testid="project-runtime-binding-blocked"
                      className="text-[11px] text-amber-800"
                    >
                      {t("projectRuntimeBindingBlocked")}
                    </div>
                  )}
                <div className="flex flex-wrap gap-1.5">
                  <Button
                    size="sm"
                    data-testid="project-runtime-binding-create-btn"
                    disabled={
                      runtimeBusy ||
                      !containerId ||
                      Boolean(project.remote_only) ||
                      selectedCandidate?.bindable === false
                    }
                    onClick={() => void handleRuntimeBindingCreate()}
                  >
                    {runtimeBusy
                      ? t("projectRuntimeBindingCreating")
                      : t("projectRuntimeBindingCreateBtn")}
                  </Button>
                  {runtimeBindingId && (
                    <>
                      <Button
                        size="sm"
                        data-testid="project-runtime-binding-start-btn"
                        disabled={runtimeStartDisabled}
                        onClick={() => void handleRuntimeStart()}
                      >
                        {runtimeBusy
                          ? t("projectRuntimeBindingStarting")
                          : t("projectRuntimeBindingStartBtn")}
                      </Button>
                      <Button
                        size="sm"
                        variant="secondary"
                        data-testid="project-runtime-binding-verify-btn"
                        disabled={runtimeBusy}
                        onClick={() => void handleRuntimeVerify()}
                      >
                        {t("projectRuntimeBindingVerifyBtn")}
                      </Button>
                      <Button
                        size="sm"
                        variant="secondary"
                        data-testid="project-runtime-binding-stop-btn"
                        disabled={runtimeBusy}
                        onClick={() => void handleRuntimeStop()}
                      >
                        {t("projectRuntimeBindingStopBtn")}
                      </Button>
                    </>
                  )}
                </div>
              </>
            ) : (
              <div className="text-[11px] text-ink-500">{t("projectRuntimeBindingNeedRevision")}</div>
            )}
          </section>
        </div>
      </div>
    </Panel>
  );
}
