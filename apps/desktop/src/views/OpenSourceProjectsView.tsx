import { useState } from "react";
import { Bot, CheckCircle2, Loader2, Search } from "lucide-react";
import { useI18n } from "../i18n";
import { dispatch } from "../services/bridge";
import { Badge, Button, Field, Panel, PanelHeader } from "../shell/primitives";
import { formatHumanErrorText } from "../utils/errorHumanizer";
import { normalizeGitHubRepository } from "../utils/githubRepository";
import {
  normalizeOssInstallReceipt,
  type NormalizedOssInstallReceipt,
} from "../utils/ossInstallReceipt";

interface OssProbeDto {
  repo_name?: string;
  probe_tier?: string;
  passed_security_preflight?: boolean;
  summary_note?: string;
  recommended_preset?: string;
  default_branch?: string;
  language?: string;
  [key: string]: unknown;
}

interface OpenSourceProjectsViewProps {
  onUseRepository?: (url: string) => void;
  onProjectsChanged?: () => void;
  onOpenProject?: (dir: string) => void;
}

export default function OpenSourceProjectsView({
  onUseRepository,
}: OpenSourceProjectsViewProps) {
  const { t, lang } = useI18n();
  const [repository, setRepository] = useState("");
  const [invalid, setInvalid] = useState(false);
  const [probeResult, setProbeResult] = useState<OssProbeDto | null>(null);
  const [probedUrl, setProbedUrl] = useState<string | null>(null);
  const [probing, setProbing] = useState(false);
  const [activeOperation, setActiveOperation] = useState<"install" | "delegate" | null>(
    null
  );
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [installReceipt, setInstallReceipt] =
    useState<NormalizedOssInstallReceipt | null>(null);

  const normalizedUrl = normalizeGitHubRepository(repository);
  const probedForCurrentUrl =
    normalizedUrl !== null && probedUrl === normalizedUrl && probeResult !== null;
  const preflightBlocked =
    probedForCurrentUrl && probeResult.passed_security_preflight === false;
  const canUseProbe =
    probedForCurrentUrl && !preflightBlocked && !probing && activeOperation === null;
  const canImportProject = canUseProbe && Boolean(onUseRepository);

  const resetProbeAndReceipts = () => {
    setProbeResult(null);
    setProbedUrl(null);
    setInstallReceipt(null);
  };

  const handleProbe = async () => {
    const url = normalizeGitHubRepository(repository);
    if (!url) {
      setInvalid(true);
      return;
    }
    setInvalid(false);
    setProbing(true);
    setErrorMsg(null);
    setNotice(null);
    resetProbeAndReceipts();
    try {
      const res = await dispatch(null, {
        command: "oss_repo_probe",
        params: { git_url_or_path: url },
      });
      if (!res.ok) {
        setErrorMsg(formatHumanErrorText(res.error, lang));
      } else {
        setProbeResult((res.data ?? {}) as OssProbeDto);
        setProbedUrl(url);
      }
    } catch (err) {
      setErrorMsg(formatHumanErrorText(err instanceof Error ? err.message : String(err), lang));
    } finally {
      setProbing(false);
    }
  };

  const handleImportProject = () => {
    const url = normalizeGitHubRepository(repository);
    if (!url) {
      setInvalid(true);
      return;
    }
    setInvalid(false);
    if (!probeResult || probedUrl !== url) {
      setErrorMsg(t("opensourceProbeFirst"));
      return;
    }
    if (probeResult.passed_security_preflight === false) {
      setErrorMsg(t("opensourcePreflightBlocked"));
      return;
    }
    if (!onUseRepository) {
      setErrorMsg(t("opensourceImportUnavailable"));
      return;
    }
    setErrorMsg(null);
    setInstallReceipt(null);
    setNotice(t("opensourceImportOpening"));
    onUseRepository(url);
  };

  const handleInstall = async (delegateToAgent: boolean) => {
    const url = normalizeGitHubRepository(repository);
    if (!url) {
      setInvalid(true);
      return;
    }
    if (!probeResult || probedUrl !== url) {
      setErrorMsg(t("opensourceProbeFirst"));
      return;
    }
    if (probeResult.passed_security_preflight === false) {
      setErrorMsg(t("opensourcePreflightBlocked"));
      return;
    }
    setActiveOperation(delegateToAgent ? "delegate" : "install");
    setErrorMsg(null);
    setNotice(null);
    setInstallReceipt(null);
    try {
      const res = await dispatch(null, {
        command: "oss_repo_install",
        params: {
          repo_name: probeResult.repo_name ?? "",
          git_url: url,
          container_id: null,
          auto_create_container: true,
          target_kind: "local",
          server_id: null,
          base_preset: probeResult.recommended_preset ?? "node-ts",
          fallback_agent_id: null,
          force_agent_assist: delegateToAgent,
        },
      });
      if (!res.ok) {
        setErrorMsg(formatHumanErrorText(res.error, lang));
        return;
      }
      // The install command returns environment/delegation receipts only; project
      // creation stays on the real project wizard path behind onUseRepository.
      setInstallReceipt(normalizeOssInstallReceipt(res.data));
    } catch (err) {
      setErrorMsg(formatHumanErrorText(err instanceof Error ? err.message : String(err), lang));
    } finally {
      setActiveOperation(null);
    }
  };

  const containerLabel = installReceipt?.containerId ?? "—";
  const taskLabel = installReceipt?.delegatedTask?.taskId ?? "—";
  const agentLabel = installReceipt?.delegatedTask?.assignedAgentId ?? "—";
  const taskStatusLabel = installReceipt?.delegatedTask?.status ?? "—";

  return (
    <div className="mx-auto max-w-6xl" data-testid="opensource-projects-view">
      <Panel>
        <PanelHeader title={t("templatesSectionOpenSource")} desc={t("templatesOpenSourceDesc")} />
        <div className="space-y-3 p-4">
          <form
            className="space-y-3"
            onSubmit={(event) => {
              event.preventDefault();
              handleImportProject();
            }}
          >
            <Field label={t("wizardGitUrl")}>
              <input
                aria-label={t("wizardGitUrl")}
                aria-invalid={invalid}
                aria-describedby={invalid ? "opensource-repo-error" : undefined}
                type="text"
                inputMode="url"
                autoComplete="off"
                value={repository}
                onChange={(event) => {
                  setRepository(event.target.value);
                  setInvalid(false);
                  setErrorMsg(null);
                  setNotice(null);
                  resetProbeAndReceipts();
                }}
                placeholder="https://github.com/owner/repo"
                className="w-full rounded-lg border border-ink-200 px-3 py-2 text-sm"
              />
            </Field>
            {invalid && (
              <p id="opensource-repo-error" role="alert" className="text-sm text-red-700">
                {t("templatesOpenSourceInvalid")}
              </p>
            )}
            <div className="flex flex-wrap items-center gap-2">
              <Button
                type="button"
                variant="secondary"
                data-testid="opensource-probe-btn"
                disabled={probing || activeOperation !== null || !repository.trim()}
                onClick={() => void handleProbe()}
              >
                {probing ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <Search className="h-3.5 w-3.5" />
                )}
                <span>{t("opensourceProbeBtn")}</span>
              </Button>
              <Button
                type="submit"
                variant="primary"
                data-testid="opensource-import-project-btn"
                disabled={probing || activeOperation !== null || !canImportProject}
                title={!onUseRepository ? t("opensourceImportUnavailable") : undefined}
              >
                <CheckCircle2 className="h-3.5 w-3.5" />
                <span>{t("opensourceImportProjectBtn")}</span>
              </Button>
              <Button
                type="button"
                variant="secondary"
                data-testid="opensource-install-btn"
                disabled={!canUseProbe}
                onClick={() => void handleInstall(false)}
              >
                {activeOperation === "install" ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <CheckCircle2 className="h-3.5 w-3.5" />
                )}
                <span>
                  {activeOperation === "install"
                    ? t("opensourceInstalling")
                    : t("opensourceInstallEnvBtn")}
                </span>
              </Button>
              <Button
                type="button"
                variant="secondary"
                data-testid="opensource-delegate-btn"
                disabled={!canUseProbe}
                onClick={() => void handleInstall(true)}
              >
                {activeOperation === "delegate" ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <Bot className="h-3.5 w-3.5" />
                )}
                <span>
                  {activeOperation === "delegate"
                    ? t("opensourceDelegating")
                    : t("opensourceDelegateEnvBtn")}
                </span>
              </Button>
            </div>
            {!probedForCurrentUrl && normalizedUrl && (
              <p className="text-[11px] text-ink-500">{t("opensourceProbeFirstHint")}</p>
            )}
          </form>

          {errorMsg && (
            <div
              data-testid="opensource-error-msg"
              role="alert"
              className="rounded-xl border border-rose-200 bg-rose-50 px-3.5 py-2.5 text-xs text-rose-900"
            >
              {errorMsg}
            </div>
          )}
          {notice && (
            <div
              data-testid="opensource-notice-msg"
              role="status"
              className="rounded-xl border border-emerald-200 bg-emerald-50 px-3.5 py-2.5 text-xs text-emerald-900"
            >
              {notice}
            </div>
          )}

          {probeResult && (
            <div
              data-testid="opensource-probe-result"
              className="space-y-1.5 rounded-xl border border-ink-200 bg-ink-50/60 p-3 text-xs"
            >
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-semibold text-ink-900">
                  {probeResult.repo_name || normalizedUrl}
                </span>
                {probeResult.probe_tier && <Badge tone="good">{probeResult.probe_tier}</Badge>}
                {probeResult.passed_security_preflight != null && (
                  <Badge tone={probeResult.passed_security_preflight ? "good" : "warn"}>
                    {probeResult.passed_security_preflight
                      ? t("v2SecPreflightPassBadge")
                      : t("v2SecPreflightWarnBadge")}
                  </Badge>
                )}
                {probeResult.language && <Badge>{probeResult.language}</Badge>}
              </div>
              {probeResult.summary_note && (
                <p className="text-ink-600">{probeResult.summary_note}</p>
              )}
              {probeResult.recommended_preset && (
                <div className="text-[11px] text-ink-500">
                  {`${t("v2ContainerBasePresetLabel")}: ${probeResult.recommended_preset}`}
                </div>
              )}
              {preflightBlocked && (
                <div
                  data-testid="opensource-preflight-blocked"
                  role="alert"
                  className="rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-amber-900"
                >
                  {t("opensourcePreflightBlocked")}
                </div>
              )}
            </div>
          )}

          {installReceipt && (
            <div
              data-testid="opensource-install-result"
              className="space-y-2 rounded-xl border border-ink-200 bg-white p-3 text-xs"
            >
              {installReceipt.installed ? (
                <div
                  data-testid="opensource-env-installed-receipt"
                  role="status"
                  className="space-y-1 rounded-lg border border-emerald-200 bg-emerald-50/70 p-2.5 text-emerald-950"
                >
                  <div className="font-semibold">{t("opensourceInstallReceiptTitle")}</div>
                  <p>{t("opensourceInstalledReceipt", { container: containerLabel })}</p>
                  {installReceipt.deployedImage && (
                    <div className="font-mono text-[11px]">{installReceipt.deployedImage}</div>
                  )}
                  {installReceipt.accessUrl && (
                    <div className="break-all font-mono text-[11px]">
                      {installReceipt.accessUrl}
                    </div>
                  )}
                </div>
              ) : (
                <div
                  data-testid="opensource-env-not-installed-receipt"
                  role="status"
                  className="space-y-1 rounded-lg border border-amber-200 bg-amber-50/70 p-2.5 text-amber-950"
                >
                  <div className="font-semibold">{t("opensourceInstallReceiptTitle")}</div>
                  <p>{t("opensourceNotInstalledReceipt", { container: containerLabel })}</p>
                </div>
              )}
              {installReceipt.delegatedTask && (
                <div
                  data-testid="opensource-delegated-receipt"
                  role="status"
                  className="space-y-1 rounded-lg border border-sky-200 bg-sky-50/70 p-2.5 text-sky-950"
                >
                  <div className="font-semibold">{t("opensourceDelegatedReceiptTitle")}</div>
                  <p>
                    {t("opensourceDelegatedReceipt", {
                      task: taskLabel,
                      agent: agentLabel,
                      status: taskStatusLabel,
                    })}
                  </p>
                </div>
              )}
              <p data-testid="opensource-receipt-no-project" className="text-[11px] text-ink-500">
                {t("opensourceInstallNoProjectNotice")}
              </p>
            </div>
          )}
        </div>
      </Panel>
    </div>
  );
}
