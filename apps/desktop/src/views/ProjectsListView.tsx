import { useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  ArrowRight,
  Clock3,
  FolderGit2,
  FolderPlus,
  LayoutTemplate,
  ListChecks,
  PackageCheck,
  RefreshCw,
  Search,
  UploadCloud,
} from "lucide-react";
import ChannelProjectAvailability from "../components/ChannelProjectAvailability";
import SnapshotManifestSummary from "../components/SnapshotManifestSummary";
import {
  fetchFadeWorkspaces,
  type ChannelProjectBrowseDto,
  type FadeWorkspaceDto,
} from "../controllers/fadeWorkspaceController";
import { useI18n } from "../i18n";
import {
  clearProjectStatusOverride,
  fetchChannelPublications,
  resolveProjectStatus,
  setProjectStatusOverride,
  syncChannelProjectRuntime,
  type ChannelAwareProjectDto,
  type ChannelProjectPublicationDto,
  type ProjectStatus,
} from "../services/channelAdmin";
import type { IndexedProjectDto } from "../services/bridge";
import { Badge, Button, EmptyHint, Panel, PanelHeader } from "../shell/primitives";
import { formatHumanErrorText } from "../utils/errorHumanizer";
import { buildSnapshotManifestViewFromPublication } from "../utils/publicationManifest";

type StatusFilter = "all" | ProjectStatus;
type HistoryPublication = ChannelProjectPublicationDto & {
  channel_name?: string;
};
type OverrideChoice = "auto" | ProjectStatus;

interface Props {
  projects: readonly IndexedProjectDto[];
  channelProjects?: readonly ChannelProjectBrowseDto[];
  activeWorkspace?: FadeWorkspaceDto | null;
  activeProjectDir?: string;
  onOpenProject: (dir: string) => void;
  onOpenProjectDelivery?: (dir: string) => void;
  onProjectsChanged: () => void;
  onOpenWizard?: () => void;
  onOpenTasks?: () => void;
  onOpenTemplates?: () => void;
  onOpenOssImport?: () => void;
  onOpenChannelReview?: () => void;
  initialStatusFilter?: StatusFilter;
}

const STATUS_META: Record<
  ProjectStatus,
  { labelKey: "projectStatusPending" | "projectStatusDeveloping" | "projectStatusMaintaining"; tone: "accent" | "good" | "neutral" }
> = {
  pending: { labelKey: "projectStatusPending", tone: "accent" },
  developing: { labelKey: "projectStatusDeveloping", tone: "good" },
  maintaining: { labelKey: "projectStatusMaintaining", tone: "neutral" },
};

export default function ProjectsListView({
  projects,
  channelProjects = [],
  activeWorkspace = null,
  activeProjectDir = "",
  onOpenProject,
  onOpenProjectDelivery,
  onProjectsChanged,
  onOpenWizard,
  onOpenTasks,
  onOpenTemplates,
  onOpenOssImport,
  onOpenChannelReview,
  initialStatusFilter = "all",
}: Props) {
  const { t, lang } = useI18n();
  const [statusFilter, setStatusFilter] = useState<StatusFilter>(initialStatusFilter);
  const [query, setQuery] = useState("");
  const [localOverrides, setLocalOverrides] = useState<Record<string, ProjectStatus | null>>({});
  const [busyProjectId, setBusyProjectId] = useState<string | null>(null);
  const [syncingProjectId, setSyncingProjectId] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [showPublications, setShowPublications] = useState(false);
  const [publications, setPublications] = useState<HistoryPublication[]>([]);
  const [publicationsLoading, setPublicationsLoading] = useState(false);
  const [publicationsError, setPublicationsError] = useState<string | null>(null);

  useEffect(() => {
    setStatusFilter(initialStatusFilter);
  }, [initialStatusFilter]);

  const baseUrl = activeWorkspace?.org_server_url ?? "";
  const isOrgWorkspace = activeWorkspace?.workspace_type === "organization";
  const channelById = useMemo(() => new Map(channelProjects
    .filter(p => isOrgWorkspace && p.envelope.workspace_id === activeWorkspace?.workspace_id)
    .map(p => [p.envelope.asset_id, p])), [activeWorkspace?.workspace_id, channelProjects, isOrgWorkspace]);
  const localProjects = useMemo(() => projects.filter(project => {
    const channelProject = channelById.get(project.project_id);
    return !channelProject || (!channelProject.envelope.remote_only && channelProject.local_ready);
  }), [channelById, projects]);
  const indexedIds = new Set(localProjects.map(p => p.project_id));
  const metadataProjects = useMemo(
    () => Array.from(channelById.values()).filter(p => !indexedIds.has(p.envelope.asset_id)),
    [channelById, indexedIds]
  );

  // T3-9 (REQ-22 rule 4): Share ONE single status resolution and filter predicate across local
  // projects AND remote-only / read-only / unsynced channel projects so counts & lists always match!
  const metadataRows = useMemo(() => {
    return metadataProjects.map((project) => {
      const parentExt = projects.find((p) => p.project_id === project.envelope.asset_id) as
        | ChannelAwareProjectDto
        | undefined;
      const derived: ProjectStatus =
        project.status_derived ??
        parentExt?.status_derived ??
        (project.current_revision > 0 ? "developing" : "pending");
      const override = project.status_override ?? parentExt?.status_override ?? null;
      const resolution = resolveProjectStatus({
        status: project.status ?? parentExt?.status,
        status_derived: derived,
        status_override: override,
      });
      return { project, resolution };
    });
  }, [metadataProjects, projects]);

  const channelQuery = query.trim().toLowerCase();
  const channelRows = useMemo(() => {
    return metadataRows
      .filter(({ project, resolution }) => {
        if (statusFilter !== "all" && resolution.status !== statusFilter) return false;
        if (!channelQuery) return true;
        return [project.envelope.display_name, project.envelope.asset_id].some((value) =>
          value.toLowerCase().includes(channelQuery)
        );
      })
      .map(({ project }) => project);
  }, [channelQuery, metadataRows, statusFilter]);

  useEffect(() => {
    if (!showPublications) return;
    let cancelled = false;
    setPublicationsLoading(true);
    setPublicationsError(null);
    const load = async (): Promise<HistoryPublication[]> => {
      if (isOrgWorkspace) {
        if (!baseUrl) return [];
        return fetchChannelPublications(
          baseUrl,
          undefined,
          activeWorkspace?.workspace_id
        );
      }
      const report = await fetchFadeWorkspaces();
      const channels = (report?.workspaces ?? []).filter(
        (ws) =>
          ws.workspace_type === "organization" &&
          Boolean((ws.org_server_url ?? "").trim())
      );
      const settled = await Promise.allSettled(
        channels.map(async (ws) => {
          const rows = await fetchChannelPublications(
            (ws.org_server_url ?? "").trim(),
            undefined,
            ws.workspace_id
          );
          const memberId = ws.active_member_id ?? null;
          return rows
            .filter((pub) =>
              memberId ? pub.author_member_id === memberId : true
            )
            .map((pub) => ({
              ...pub,
              workspace_id: ws.workspace_id,
              channel_name: ws.display_name || ws.workspace_id,
            }));
        })
      );
      const combined: HistoryPublication[] = [];
      let firstError: string | null = null;
      for (const result of settled) {
        if (result.status === "fulfilled") {
          combined.push(...result.value);
        } else if (!firstError) {
          firstError =
            result.reason instanceof Error
              ? result.reason.message
              : String(result.reason);
        }
      }
      if (firstError && combined.length === 0) throw new Error(firstError);
      combined.sort((a, b) =>
        String(b.created_at ?? "").localeCompare(String(a.created_at ?? ""))
      );
      return combined;
    };
    void load()
      .then((rows) => {
        if (!cancelled) setPublications(rows);
      })
      .catch((err) => {
        if (!cancelled) {
          setPublications([]);
          setPublicationsError(err instanceof Error ? err.message : String(err));
        }
      })
      .finally(() => {
        if (!cancelled) setPublicationsLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [
    baseUrl,
    isOrgWorkspace,
    showPublications,
    activeWorkspace?.workspace_id,
  ]);

  const rows = useMemo(() => {
    return localProjects.map((project) => {
      const ext = project as ChannelAwareProjectDto;
      const overrideFromParent = ext.status_override ?? null;
      const hasLocalOverride = Object.prototype.hasOwnProperty.call(localOverrides, project.project_id);
      const merged: ChannelAwareProjectDto = {
        ...ext,
        status_override: hasLocalOverride ? localOverrides[project.project_id] : overrideFromParent,
      };
      const resolution = resolveProjectStatus(merged);
      return { project: merged, resolution };
    });
  }, [localOverrides, localProjects]);

  const filteredRows = useMemo(() => {
    const q = query.trim().toLowerCase();
    return rows.filter(({ project, resolution }) => {
      if (statusFilter !== "all" && resolution.status !== statusFilter) return false;
      if (!q) return true;
      return (
        (project.name ?? "").toLowerCase().includes(q) ||
        (project.root_path ?? "").toLowerCase().includes(q) ||
        (project.project_id ?? "").toLowerCase().includes(q)
      );
    });
  }, [query, rows, statusFilter]);

  const statusCounts = useMemo(() => {
    const counts: Record<StatusFilter, number> = {
      all: rows.length + metadataRows.length,
      pending: 0,
      developing: 0,
      maintaining: 0,
    };
    for (const row of rows) {
      counts[row.resolution.status] += 1;
    }
    for (const row of metadataRows) {
      counts[row.resolution.status] += 1;
    }
    return counts;
  }, [metadataRows, rows]);

  const handleOverride = async (
    project: ChannelAwareProjectDto,
    next: OverrideChoice
  ) => {
    const dir = project.root_path;
    if (!dir) return;
    setBusyProjectId(project.project_id);
    setNotice(null);
    setErrorMsg(null);
    try {
      if (next === "auto") {
        await clearProjectStatusOverride(dir);
        setLocalOverrides((prev) => ({ ...prev, [project.project_id]: null }));
        setNotice(t("projectStatusOverrideCleared"));
      } else {
        await setProjectStatusOverride(dir, next);
        setLocalOverrides((prev) => ({ ...prev, [project.project_id]: next }));
        setNotice(t("projectStatusOverrideSaved", { status: t(STATUS_META[next].labelKey) }));
      }
      onProjectsChanged();
    } catch (err) {
      const code = (err as { code?: string } | null)?.code;
      setErrorMsg(
        `${t("projectStatusOverrideFailed")}: ${
          code ?? formatHumanErrorText(err instanceof Error ? err.message : String(err), lang)
        }`
      );
    } finally {
      setBusyProjectId(null);
    }
  };

  const syncChannelProject = async (project: ChannelProjectBrowseDto) => {
    if (syncingProjectId || !project.can_sync || project.envelope.remote_only) return;
    const id = project.envelope.asset_id;
    setSyncingProjectId(id);
    setErrorMsg(null);
    setNotice(null);
    try {
      const result = await syncChannelProjectRuntime({
        workspaceId: project.envelope.workspace_id,
        projectId: id,
      });
      if (result.revision == null || !result.read_only) {
        throw new Error(t("channelAssetsUnavailable"));
      }
      setNotice(`${project.envelope.display_name} · ${t("channelProjectCached", { revision: result.revision })}`);
      onProjectsChanged();
    } catch (err) {
      setErrorMsg(formatHumanErrorText(err instanceof Error ? err.message : String(err), lang));
    } finally {
      setSyncingProjectId(null);
    }
  };

  return (
    <div className="mx-auto max-w-6xl space-y-4" data-testid="projects-list-view">
      <Panel>
        <PanelHeader
          title={t("projectsListTitle")}
          desc={t("projectsListDesc")}
          action={
            <div className="flex flex-wrap items-center gap-2">
              {onOpenTasks && (
                <Button size="sm" variant="secondary" data-testid="projects-open-tasks-btn" onClick={onOpenTasks}>
                  <ListChecks className="h-3.5 w-3.5" />
                  <span>{t("shellGlobalTasks")}</span>
                </Button>
              )}
              <Button
                size="sm"
                variant="secondary"
                data-testid="projects-my-publications-btn"
                onClick={() => setShowPublications((v) => !v)}
              >
                <UploadCloud className="h-3.5 w-3.5" />
                <span>{t("projectsMyPublicationsBtn")}</span>
              </Button>
              {onOpenTemplates && (
                <Button
                  size="sm"
                  variant="secondary"
                  data-testid="projects-open-templates-btn"
                  onClick={onOpenTemplates}
                >
                  <LayoutTemplate className="h-3.5 w-3.5" />
                  <span>{t("projectsSubTabTemplates")}</span>
                </Button>
              )}
              {onOpenOssImport && (
                <Button
                  size="sm"
                  variant="secondary"
                  data-testid="projects-open-oss-btn"
                  onClick={onOpenOssImport}
                >
                  <FolderGit2 className="h-3.5 w-3.5" />
                  <span>{t("projectsSubTabOpenSource")}</span>
                </Button>
              )}
            </div>
          }
        />

        <div
          data-testid="projects-status-filter-bar"
          className="flex flex-wrap items-center gap-2 border-t border-ink-100 px-4 py-3 text-xs"
        >
          {(
            [
              ["all", "projectStatusFilterAll"],
              ["pending", "projectStatusPending"],
              ["developing", "projectStatusDeveloping"],
              ["maintaining", "projectStatusMaintaining"],
            ] as const
          ).map(([id, labelKey]) => (
            <button
              key={id}
              type="button"
              data-testid={`projects-status-filter-${id}`}
              aria-pressed={statusFilter === id}
              onClick={() => setStatusFilter(id)}
              className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 font-medium transition ${
                statusFilter === id
                  ? "border-ink-900 bg-ink-900 text-white"
                  : "border-ink-200 bg-white text-ink-700 hover:bg-ink-50"
              }`}
            >
              <span>{t(labelKey)}</span>
              <span className="rounded bg-black/10 px-1 font-mono text-[10px]">
                {statusCounts[id]}
              </span>
            </button>
          ))}
          <div className="relative ml-auto min-w-[180px] flex-1 sm:max-w-xs">
            <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-ink-400" />
            <input
              type="text"
              data-testid="projects-list-search-input"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder={t("projectsListSearchPlaceholder")}
              className="w-full rounded-lg border border-ink-200 bg-white py-1.5 pl-8 pr-2.5 text-xs"
            />
          </div>
        </div>
        <div className="border-t border-ink-100 px-4 py-2 text-[11px] text-ink-500">
          {t("projectStatusNotBoardColumnHint")}
        </div>
      </Panel>

      {notice && (
        <div
          data-testid="projects-list-notice"
          role="status"
          className="rounded-xl border border-emerald-200 bg-emerald-50 px-4 py-2.5 text-xs text-emerald-900"
        >
          {notice}
        </div>
      )}

      {errorMsg && (
        <div
          data-testid="projects-list-error"
          role="alert"
          className="flex items-start gap-2 rounded-xl border border-rose-200 bg-rose-50 px-4 py-2.5 text-xs text-rose-900"
        >
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
          <span className="break-words">{errorMsg}</span>
        </div>
      )}

      {showPublications && (
        <Panel data-testid="projects-my-publications-panel">
          <PanelHeader
            title={t("projectsMyPublicationsTitle")}
            desc={
              isOrgWorkspace
                ? t("projectsMyPublicationsDesc")
                : t("projectsPublicationsPersonalDesc")
            }
            action={
              onOpenChannelReview ? (
                <Button
                  size="sm"
                  variant="secondary"
                  data-testid="projects-open-channel-review-btn"
                  onClick={onOpenChannelReview}
                >
                  <span>{t("homeReviewTodoOpenBtn")}</span>
                  <ArrowRight className="h-3.5 w-3.5" />
                </Button>
              ) : undefined
            }
          />
          <div className="p-4 text-xs">
            {isOrgWorkspace && !baseUrl ? (
              <EmptyHint>{t("projectsPublicationsChannelOffline")}</EmptyHint>
            ) : publicationsLoading ? (
              <div className="text-ink-500">{t("projectsPublicationsLoading")}</div>
            ) : publicationsError ? (
              <div className="text-rose-700">{publicationsError}</div>
            ) : publications.length === 0 ? (
              <EmptyHint>{t("projectsPublicationsEmpty")}</EmptyHint>
            ) : (
              <div className="space-y-2">
                {publications.map((pub) => {
                  const manifestView = buildSnapshotManifestViewFromPublication(pub);
                  return (
                    <div
                      key={`${pub.workspace_id ?? ""}:${pub.publication_id}`}
                      data-testid={`project-publication-row-${pub.publication_id}`}
                      className="space-y-1.5 rounded-lg border border-ink-200 bg-ink-50/40 px-3 py-2"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="min-w-0">
                          <div className="font-semibold text-ink-900">
                            {pub.project_name || pub.name || pub.publication_id}
                          </div>
                          <div className="text-[11px] text-ink-500">
                            {pub.channel_name
                              ? `${t("projectsPublicationsChannelLabel")}: ${pub.channel_name} · `
                              : ""}
                            {pub.publication_id}
                            {pub.base_revision != null
                              ? ` · ${t("publicationBaseRevision")} ${pub.base_revision}`
                              : ""}
                          </div>
                        </div>
                        <Badge
                          tone={
                            pub.status === "approved"
                              ? "good"
                              : pub.status === "pending"
                                ? "accent"
                                : pub.status === "rejected"
                                  ? "warn"
                                  : "neutral"
                          }
                        >
                          {pub.status}
                        </Badge>
                      </div>
                      {pub.submission_note && (
                        <div
                          data-testid={`project-publication-submission-note-${pub.publication_id}`}
                          className="text-[11px] text-ink-700"
                        >
                          {`${t("channelSubmissionNoteLabel")}: ${pub.submission_note}`}
                        </div>
                      )}
                      {pub.review_note && (
                        <div
                          data-testid={`project-publication-review-note-${pub.publication_id}`}
                          className="text-[11px] text-ink-700"
                        >
                          {`${t("channelReviewNoteLabel")}: ${pub.review_note}`}
                        </div>
                      )}
                      {(manifestView.files.length > 0 ||
                        manifestView.excluded.length > 0 ||
                        manifestView.archiveSha256 ||
                        manifestView.verifiedByServer ||
                        manifestView.diff) && (
                        <SnapshotManifestSummary
                          view={manifestView}
                          testIdPrefix={`project-pub-snapshot-${pub.publication_id}`}
                        />
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </Panel>
      )}

      {channelRows.length > 0 && (
        <Panel>
          <PanelHeader title={t("channelApprovedProjectsTitle")} />
          <div className="divide-y divide-ink-100 border-t border-ink-100">
            {channelRows.map(project => {
              const { envelope } = project;
              return (
                <details key={envelope.asset_id} data-testid={`channel-project-browse-${envelope.asset_id}`}>
                  <summary className="cursor-pointer px-4 py-3 text-sm font-medium text-ink-900">
                    <span className="mr-2">{envelope.display_name}</span>
                    <ChannelProjectAvailability project={project} />
                  </summary>
                  <div className="flex flex-wrap items-center justify-between gap-3 px-4 pb-3 text-xs text-ink-600">
                    <div>
                      <div>{`${t("projectsChannelRevisionBadge")} ${project.current_revision}`}</div>
                      <div className="break-all font-mono">{envelope.asset_id}</div>
                    </div>
                    {project.can_sync && !envelope.remote_only && project.cache_revision !== project.current_revision && (
                      <Button size="sm" variant="secondary" disabled={syncingProjectId !== null}
                        onClick={() => void syncChannelProject(project)}>
                        {t(syncingProjectId === envelope.asset_id ? "projectRuntimeSyncing" : "projectRuntimeSyncBtn")}
                      </Button>
                    )}
                  </div>
                </details>
              );
            })}
          </div>
        </Panel>
      )}

      {filteredRows.length === 0 && channelRows.length > 0 ? null : filteredRows.length === 0 ? (
        <Panel>
          <div className="space-y-4 p-6" data-testid="projects-list-empty">
            <EmptyHint>
              {statusCounts.all === 0 && statusFilter === "all" && !query.trim()
                ? t("shellQuickJumpEmpty")
                : t("projectsListFilterEmpty")}
            </EmptyHint>
            {localProjects.length === 0 && statusFilter === "all" && !query.trim() ? (
              <div
                data-testid="projects-empty-ctas"
                className="flex flex-wrap items-center justify-center gap-2"
              >
                {onOpenWizard && (
                  <Button
                    size="sm"
                    variant="primary"
                    data-testid="projects-empty-new-project-btn"
                    onClick={onOpenWizard}
                  >
                    <FolderPlus className="h-3.5 w-3.5" />
                    <span>{t("shellNewProjectBtn")}</span>
                  </Button>
                )}
                {onOpenTemplates && (
                  <Button
                    size="sm"
                    variant="secondary"
                    data-testid="projects-empty-from-template-btn"
                    onClick={onOpenTemplates}
                  >
                    <LayoutTemplate className="h-3.5 w-3.5" />
                    <span>{t("projectsSubTabTemplates")}</span>
                  </Button>
                )}
                {onOpenOssImport && (
                  <Button
                    size="sm"
                    variant="secondary"
                    data-testid="projects-empty-import-oss-btn"
                    onClick={onOpenOssImport}
                  >
                    <FolderGit2 className="h-3.5 w-3.5" />
                    <span>{t("projectsSubTabOpenSource")}</span>
                  </Button>
                )}
              </div>
            ) : (
              (statusFilter !== "all" || Boolean(query.trim())) && (
                <div className="flex justify-center">
                  <Button
                    size="sm"
                    variant="secondary"
                    data-testid="projects-empty-reset-filter-btn"
                    onClick={() => {
                      setQuery("");
                      setStatusFilter("all");
                    }}
                  >
                    <RefreshCw className="h-3.5 w-3.5" />
                    <span>{t("projectStatusResetFilters")}</span>
                  </Button>
                </div>
              )
            )}
          </div>
        </Panel>
      ) : (
        <div className="grid gap-3 md:grid-cols-2">
          {filteredRows.map(({ project, resolution }) => {
            const meta = STATUS_META[resolution.status];
            const channelProject = isOrgWorkspace ? channelById.get(project.project_id) : undefined;
            const isActive =
              Boolean(activeProjectDir) &&
              project.root_path.trim() === activeProjectDir.trim();
            return (
              <article
                key={project.project_id}
                data-testid={`project-list-card-${project.project_id}`}
                className={`flex flex-col justify-between gap-3 rounded-2xl border bg-white p-4 shadow-sm transition ${
                  isActive ? "border-accent/50 ring-1 ring-accent/20" : "border-ink-200"
                }`}
              >
                <div className="space-y-2">
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div className="min-w-0">
                      <h2 className="truncate text-sm font-semibold text-ink-900">
                        {project.name || project.root_path}
                      </h2>
                      <div className="truncate font-mono text-[11px] text-ink-400">
                        {project.root_path}
                      </div>
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5">
                      <Badge tone={meta.tone}>
                        <span data-testid={`project-status-badge-${project.project_id}`}>
                          {t(meta.labelKey)}
                        </span>
                      </Badge>
                      <Badge tone={resolution.source === "override" ? "warn" : "neutral"}>
                        <span data-testid={`project-status-source-${project.project_id}`}>
                          {resolution.source === "override"
                            ? t("projectStatusSourceOverride")
                            : t("projectStatusSourceAuto")}
                        </span>
                      </Badge>
                    </div>
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
                    {channelProject && <ChannelProjectAvailability project={channelProject} />}
                    <Badge>{project.profile || "-"}</Badge>
                    <Badge tone="accent">{project.mode || "-"}</Badge>
                    {project.origin && <Badge tone="neutral">{project.origin}</Badge>}
                    {project.channel_origin || project.current_revision != null ? (
                      <Badge tone="good">
                        {`${t("projectsChannelRevisionBadge")} ${
                          project.current_revision ??
                          project.channel_origin?.current_revision ??
                          "-"
                        }`}
                      </Badge>
                    ) : null}
                    {project.remote_only && (
                      <Badge tone="warn">{t("projectRemoteOnlyBadge")}</Badge>
                    )}
                  </div>
                  {(project.channel_origin || project.base_revision != null) && (
                    <div className="text-[11px] text-ink-500">
                      {project.channel_origin?.workspace_name
                        ? `${t("projectOriginChannel")}: ${project.channel_origin.workspace_name} · `
                        : ""}
                      {t("projectWorkingCopyBaseRevision")}{" "}
                      {project.channel_origin?.base_revision ?? project.base_revision ?? "-"}
                    </div>
                  )}
                  {project.runtime_binding_status && (
                    <div
                      data-testid={`project-runtime-binding-${project.project_id}`}
                      className="rounded-lg border border-amber-200 bg-amber-50/70 px-2.5 py-1.5 text-[11px] text-amber-950"
                    >
                      {`${t("containersRuntimeBindingLabel")}: ${project.runtime_binding_status}`}
                      {project.runtime_binding_reason ? ` · ${project.runtime_binding_reason}` : ""}
                      {project.runtime_binding_expires_at
                        ? ` · ${t("containersRuntimeBindingExpires")} ${project.runtime_binding_expires_at}`
                        : ""}
                    </div>
                  )}
                </div>

                <div className="flex flex-wrap items-center justify-between gap-2 border-t border-ink-100 pt-3 text-xs">
                  <label className="flex items-center gap-1.5 text-[11px] text-ink-600">
                    <Clock3 className="h-3.5 w-3.5" />
                    <span>{t("projectStatusOverrideLabel")}</span>
                    <select
                      data-testid={`project-status-override-${project.project_id}`}
                      aria-label={t("projectStatusOverrideLabel")}
                      value={resolution.override ?? "auto"}
                      disabled={busyProjectId === project.project_id}
                      onChange={(e) =>
                        void handleOverride(
                          project,
                          e.target.value === "auto"
                            ? "auto"
                            : (e.target.value as ProjectStatus)
                        )
                      }
                      className="rounded-md border border-ink-200 bg-white px-2 py-1 text-[11px]"
                    >
                      <option value="auto">{t("projectStatusRestoreAuto")}</option>
                      <option value="pending">{t("projectStatusPending")}</option>
                      <option value="developing">{t("projectStatusDeveloping")}</option>
                      <option value="maintaining">{t("projectStatusMaintaining")}</option>
                    </select>
                  </label>
                  <div className="flex flex-wrap items-center gap-1.5">
                    {onOpenProjectDelivery && (
                      <Button
                        size="sm"
                        variant="ghost"
                        data-testid={`project-list-delivery-btn-${project.project_id}`}
                        onClick={() => onOpenProjectDelivery(project.root_path)}
                      >
                        <PackageCheck className="h-3.5 w-3.5" />
                        <span>{t("navDelivery")}</span>
                      </Button>
                    )}
                    <Button
                      size="sm"
                      data-testid={`project-list-open-btn-${project.project_id}`}
                      onClick={() => onOpenProject(project.root_path)}
                    >
                      <span>{t("shellHomeOpenProjectBtn")}</span>
                      <ArrowRight className="h-3.5 w-3.5" />
                    </Button>
                  </div>
                </div>
              </article>
            );
          })}
        </div>
      )}

      {(statusFilter !== "all" || Boolean(query.trim())) && (
        <div className="flex justify-end">
          <Button
            size="sm"
            variant="ghost"
            onClick={() => {
              setQuery("");
              setStatusFilter("all");
            }}
          >
            <RefreshCw className="h-3.5 w-3.5" />
            <span>{t("projectStatusResetFilters")}</span>
          </Button>
        </div>
      )}
    </div>
  );
}
