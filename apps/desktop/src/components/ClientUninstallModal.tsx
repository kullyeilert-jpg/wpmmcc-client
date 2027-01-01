import { useEffect, useState } from "react";
import { useI18n } from "../i18n";
import { uninstallExecute, uninstallPreview } from "../services/bridge";

interface UninstallTargetItem {
  step_id: string;
  category: string;
  label: string;
  path_or_id: string;
  size_bytes: number;
  detail: string;
}

interface UninstallPreservedItem {
  category: string;
  label: string;
  path_or_id: string;
  reason: string;
}

interface UninstallFailedItem {
  step_id: string;
  category: string;
  path_or_id: string;
  reason: string;
  manual_action: string;
}

interface UninstallPreviewDto {
  plan_sha256: string;
  owner_running: boolean;
  active_operations_count: number;
  blocked_reason?: string | null;
  total_delete_bytes: number;
  items_to_delete: UninstallTargetItem[];
  items_preserved_by_default: UninstallPreservedItem[];
}

interface UninstallResultDto {
  summary: string;
  deleted: UninstallTargetItem[];
  preserved: UninstallPreservedItem[];
  failed: UninstallFailedItem[];
}

interface Props {
  open: boolean;
  onClose: () => void;
}

export default function ClientUninstallModal({ open, onClose }: Props) {
  const { t } = useI18n();
  const [includeMcp, setIncludeMcp] = useState(true);
  const [includeCache, setIncludeCache] = useState(true);
  const [includeProfile, setIncludeProfile] = useState(false);
  const [includeKeychain, setIncludeKeychain] = useState(false);
  const [confirmStopOwner, setConfirmStopOwner] = useState(false);
  const [preview, setPreview] = useState<UninstallPreviewDto | null>(null);
  const [result, setResult] = useState<UninstallResultDto | null>(null);
  const [busy, setBusy] = useState(false);
  const [errorText, setErrorText] = useState<string | null>(null);

  const loadPreview = async () => {
    setBusy(true);
    setErrorText(null);
    setResult(null);
    try {
      const res = await uninstallPreview({
        includeAgentMcpCleanup: includeMcp,
        includeWebviewCache: includeCache,
        includeProfileData: includeProfile,
        includeKeychainEntries: includeKeychain,
      });
      if (!res.ok) {
        setErrorText(res.error?.message || "Preview failed");
      } else {
        setPreview((res.data ?? null) as UninstallPreviewDto | null);
      }
    } catch (err) {
      setErrorText(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  useEffect(() => {
    if (!open) return;
    void loadPreview();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, includeMcp, includeCache, includeProfile, includeKeychain]);

  if (!open) return null;

  const handleExportManifest = () => {
    if (!preview) return;
    const blob = new Blob([JSON.stringify(preview, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "wpmmcc-uninstall-manifest.json";
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  const handleExecute = async () => {
    if (!preview) return;
    setBusy(true);
    setErrorText(null);
    try {
      const res = await uninstallExecute({
        planSha256: preview.plan_sha256,
        includeAgentMcpCleanup: includeMcp,
        includeWebviewCache: includeCache,
        includeProfileData: includeProfile,
        includeKeychainEntries: includeKeychain,
        confirmStopOwner,
      });
      if (!res.ok) {
        setErrorText(res.error?.message || "Uninstall failed");
      } else {
        setResult((res.data ?? null) as UninstallResultDto | null);
      }
    } catch (err) {
      setErrorText(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 p-4"
      role="dialog"
      aria-modal="true"
      data-testid="client-uninstall-modal"
      onClick={onClose}
    >
      <div
        className="flex max-h-[88vh] w-full max-w-2xl flex-col overflow-hidden rounded-2xl border border-ink-200 bg-white shadow-2xl text-xs"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="border-b border-ink-200 px-5 py-4">
          <h3 className="text-sm font-bold text-ink-900">{t("clientUninstallTitle")}</h3>
          <p className="mt-1 text-[11px] leading-relaxed text-ink-600">
            {t("clientUninstallDesc")}
          </p>
        </div>

        <div className="flex-1 space-y-4 overflow-y-auto p-5">
          {errorText && (
            <div className="rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-rose-800">
              {errorText}
            </div>
          )}

          {result ? (
            <div className="space-y-3" data-testid="client-uninstall-result">
              <div className="rounded-xl border border-ink-200 bg-ink-50 p-3 font-medium text-ink-900">
                {result.summary}
              </div>
              <div className="grid gap-3 sm:grid-cols-3">
                <div className="rounded-xl border border-emerald-200 bg-emerald-50/40 p-3">
                  <div className="font-semibold text-emerald-900">
                    {t("clientUninstallResultDeleted")} ({result.deleted.length})
                  </div>
                  <ul className="mt-1.5 space-y-1 text-[11px] text-emerald-800">
                    {result.deleted.map((d) => (
                      <li key={d.step_id} className="truncate font-mono" title={d.path_or_id}>
                        {d.label}
                      </li>
                    ))}
                  </ul>
                </div>
                <div className="rounded-xl border border-sky-200 bg-sky-50/40 p-3">
                  <div className="font-semibold text-sky-900">
                    {t("clientUninstallResultPreserved")} ({result.preserved.length})
                  </div>
                  <ul className="mt-1.5 space-y-1 text-[11px] text-sky-800">
                    {result.preserved.map((p, i) => (
                      <li key={`${p.category}-${i}`} title={p.reason}>
                        {p.label}
                      </li>
                    ))}
                  </ul>
                </div>
                <div className="rounded-xl border border-amber-200 bg-amber-50/40 p-3">
                  <div className="font-semibold text-amber-900">
                    {t("clientUninstallResultFailed")} ({result.failed.length})
                  </div>
                  <ul className="mt-1.5 space-y-1 text-[11px] text-amber-800">
                    {result.failed.map((f) => (
                      <li key={f.step_id} title={f.manual_action}>
                        {f.path_or_id}: {f.reason}
                      </li>
                    ))}
                  </ul>
                </div>
              </div>
            </div>
          ) : (
            <>
              <div className="space-y-2 rounded-xl border border-ink-200 bg-ink-50/50 p-3">
                <label className="flex items-start gap-2">
                  <input
                    type="checkbox"
                    checked={includeMcp}
                    onChange={(e) => setIncludeMcp(e.target.checked)}
                  />
                  <span>{t("clientUninstallOptMcp")}</span>
                </label>
                <label className="flex items-start gap-2">
                  <input
                    type="checkbox"
                    checked={includeCache}
                    onChange={(e) => setIncludeCache(e.target.checked)}
                  />
                  <span>{t("clientUninstallOptCache")}</span>
                </label>
                <label className="flex items-start gap-2">
                  <input
                    type="checkbox"
                    checked={includeProfile}
                    onChange={(e) => setIncludeProfile(e.target.checked)}
                  />
                  <span>{t("clientUninstallOptProfile")}</span>
                </label>
                <label className="flex items-start gap-2">
                  <input
                    type="checkbox"
                    checked={includeKeychain}
                    onChange={(e) => setIncludeKeychain(e.target.checked)}
                  />
                  <span>{t("clientUninstallOptKeychain")}</span>
                </label>
              </div>

              {preview && (
                <>
                  {preview.blocked_reason && (
                    <div className="rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-amber-900">
                      {preview.blocked_reason}
                    </div>
                  )}

                  <div className="grid gap-3 sm:grid-cols-2">
                    <div className="rounded-xl border border-rose-200 bg-rose-50/30 p-3">
                      <div className="font-semibold text-rose-900">
                        {t("clientUninstallWillDeleteTitle")} ({preview.items_to_delete.length})
                      </div>
                      <ul className="mt-1.5 space-y-1.5 text-[11px] text-rose-800">
                        {preview.items_to_delete.map((item) => (
                          <li key={item.step_id}>
                            <div className="font-medium">{item.label}</div>
                            <div className="truncate font-mono text-[10px] opacity-80">
                              {item.path_or_id}
                            </div>
                          </li>
                        ))}
                      </ul>
                    </div>

                    <div className="rounded-xl border border-emerald-200 bg-emerald-50/30 p-3">
                      <div className="font-semibold text-emerald-900">
                        {t("clientUninstallPreservedTitle")} (
                        {preview.items_preserved_by_default.length})
                      </div>
                      <ul className="mt-1.5 space-y-1.5 text-[11px] text-emerald-900">
                        {preview.items_preserved_by_default.map((item, idx) => (
                          <li key={`${item.category}-${idx}`}>
                            <div className="font-medium">{item.label}</div>
                            <div className="text-[10px] opacity-80">{item.reason}</div>
                          </li>
                        ))}
                      </ul>
                    </div>
                  </div>

                  <label className="flex items-start gap-2 rounded-lg border border-ink-200 bg-white p-2.5 text-[11px]">
                    <input
                      type="checkbox"
                      checked={confirmStopOwner}
                      onChange={(e) => setConfirmStopOwner(e.target.checked)}
                    />
                    <span>{t("clientUninstallConfirmStopOwner")}</span>
                  </label>
                </>
              )}
            </>
          )}
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-ink-200 px-5 py-3">
          <div className="flex items-center gap-2">
            {!result && (
              <>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void loadPreview()}
                  className="rounded-lg border border-ink-200 px-2.5 py-1.5 hover:bg-ink-50"
                >
                  {t("clientUninstallRefreshBtn")}
                </button>
                <button
                  type="button"
                  disabled={!preview}
                  onClick={handleExportManifest}
                  className="rounded-lg border border-ink-200 px-2.5 py-1.5 hover:bg-ink-50 disabled:opacity-50"
                >
                  {t("clientUninstallExportManifestBtn")}
                </button>
              </>
            )}
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={onClose}
              className="rounded-lg border border-ink-200 bg-white px-3 py-1.5 font-medium text-ink-700 hover:bg-ink-50"
            >
              {t("clientUninstallCancelBtn")}
            </button>
            {!result && (
              <button
                type="button"
                data-testid="client-uninstall-confirm-btn"
                disabled={busy || !preview || !confirmStopOwner}
                onClick={() => void handleExecute()}
                className="rounded-lg bg-rose-600 px-3.5 py-1.5 font-semibold text-white hover:bg-rose-700 disabled:opacity-50"
              >
                {busy ? t("clientUninstallExecutingBtn") : t("clientUninstallExecuteBtn")}
              </button>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
