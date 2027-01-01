import { useEffect, useState } from "react";
import { useI18n } from "../i18n";
import {
  productFeedbackSubmit,
  productFeedbackStatus,
  channelFeedbackSubmit,
  channelFeedbackList,
} from "../services/bridge";

export interface FeedbackPrefill {
  step?: string;
  message?: string;
  traceId?: string;
}

interface FeedbackModalProps {
  open: boolean;
  workspaceId: string;
  isChannelWorkspace: boolean;
  prefill?: FeedbackPrefill | null;
  onClose: () => void;
}

interface ChannelFeedbackListItem {
  feedback_id: string;
  title: string;
  status: string;
  product_feedback_id?: string | null;
  updated_at: string;
}

export default function FeedbackModal({
  open,
  workspaceId,
  isChannelWorkspace,
  prefill,
  onClose,
}: FeedbackModalProps) {
  const { t } = useI18n();
  const [tab, setTab] = useState<"submit" | "lookup" | "channelList">("submit");
  const [target, setTarget] = useState<"product" | "channel">(
    isChannelWorkspace ? "channel" : "product"
  );
  const [category, setCategory] = useState("bug");
  const [title, setTitle] = useState("");
  const [body, setBody] = useState("");
  const [traceId, setTraceId] = useState("");
  const [includeDiag, setIncludeDiag] = useState(false);
  const [fallbackToProduct, setFallbackToProduct] = useState(true);
  const [busy, setBusy] = useState(false);
  const [errorText, setErrorText] = useState<string | null>(null);
  const [offlineMsg, setOfflineMsg] = useState<string | null>(null);
  const [receipt, setReceipt] = useState<{
    feedbackId: string;
    lookupCode: string | null;
    fallbackUsed: boolean;
  } | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const [lookupId, setLookupId] = useState("");
  const [lookupCode, setLookupCode] = useState("");
  const [lookupResult, setLookupResult] = useState<{
    feedback?: { title?: string; status?: string; body?: string; fixed_version?: string | null };
    messages?: Array<{ message_id: string; author_kind: string; body: string; created_at: string }>;
  } | null>(null);

  const [channelItems, setChannelItems] = useState<ChannelFeedbackListItem[]>([]);

  useEffect(() => {
    if (!open) return;
    setTarget(isChannelWorkspace ? "channel" : "product");
    setErrorText(null);
    setOfflineMsg(null);
    if (prefill) {
      if (prefill.step && !title) {
        setTitle(prefill.step);
      }
      if (prefill.message && !body) {
        setBody(prefill.message);
      }
      if (prefill.traceId) {
        setTraceId(prefill.traceId);
      }
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, isChannelWorkspace, prefill]);

  if (!open) return null;

  const copyValue = async (key: string, val: string) => {
    try {
      await navigator.clipboard.writeText(val);
      setCopiedKey(key);
      setTimeout(() => setCopiedKey(null), 1500);
    } catch {
      // ignore clipboard unavailability
    }
  };

  const handleSubmitOnline = async () => {
    setBusy(true);
    setErrorText(null);
    setOfflineMsg(null);
    setReceipt(null);
    try {
      if (target === "channel" && isChannelWorkspace) {
        const res = await channelFeedbackSubmit({
          workspaceId,
          category,
          title,
          body,
          traceId: traceId || null,
          fallbackToProductOnUnreachable: fallbackToProduct,
        });
        if (!res.ok) {
          setErrorText(res.error?.message || "Failed");
        } else {
          const data = (res.data ?? {}) as Record<string, unknown>;
          setReceipt({
            feedbackId: String(data.feedback_id || ""),
            lookupCode: data.lookup_code ? String(data.lookup_code) : null,
            fallbackUsed: Boolean(data.fallback_used),
          });
          setTitle("");
          setBody("");
        }
      } else {
        const res = await productFeedbackSubmit({
          category,
          title,
          body,
          traceId: traceId || null,
          includeDiagnostics: includeDiag,
        });
        if (!res.ok) {
          setErrorText(res.error?.message || "Failed");
        } else {
          const data = (res.data ?? {}) as Record<string, unknown>;
          const fid = String(data.feedback_id || "");
          const lcode = data.lookup_code ? String(data.lookup_code) : null;
          setReceipt({
            feedbackId: fid,
            lookupCode: lcode,
            fallbackUsed: false,
          });
          setLookupId(fid);
          if (lcode) setLookupCode(lcode);
          setTitle("");
          setBody("");
        }
      }
    } catch (err) {
      setErrorText(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleExportOffline = async () => {
    setBusy(true);
    setErrorText(null);
    setOfflineMsg(null);
    try {
      const ts = new Date().toISOString().replace(/[:.]/g, "-");
      const outPath = `wpmmcc-feedback-${ts}.tar.gz`;
      const res = await productFeedbackSubmit({
        category,
        title,
        body,
        traceId: traceId || null,
        offlineOutputPath: outPath,
        includeDiagnostics: includeDiag,
      });
      if (!res.ok) {
        setErrorText(res.error?.message || "Failed");
      } else {
        const data = (res.data ?? {}) as Record<string, unknown>;
        setOfflineMsg(
          t("feedbackOfflineSavedMsg", {
            path: String(data.output_path || outPath),
            bytes: Number(data.bytes || 0),
          })
        );
      }
    } catch (err) {
      setErrorText(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleLookup = async () => {
    setBusy(true);
    setErrorText(null);
    try {
      const res = await productFeedbackStatus({
        feedbackId: lookupId,
        lookupCode: lookupCode || null,
      });
      if (!res.ok) {
        setLookupResult(null);
        setErrorText(res.error?.message || "Not found");
      } else {
        setLookupResult((res.data ?? null) as typeof lookupResult);
      }
    } catch (err) {
      setErrorText(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const loadChannelList = async () => {
    if (!isChannelWorkspace) return;
    setBusy(true);
    setErrorText(null);
    try {
      const res = await channelFeedbackList({ workspaceId, mine: true });
      if (!res.ok) {
        setErrorText(res.error?.message || "Failed");
      } else {
        const data = (res.data ?? {}) as { items?: ChannelFeedbackListItem[] };
        setChannelItems(Array.isArray(data.items) ? data.items : []);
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
      data-testid="client-feedback-modal"
      onClick={onClose}
    >
      <div
        className="flex max-h-[88vh] w-full max-w-xl flex-col overflow-hidden rounded-2xl border border-ink-200 bg-white shadow-2xl text-xs"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between border-b border-ink-200 px-5 py-3.5">
          <div className="space-y-0.5">
            <h3 className="text-sm font-bold text-ink-900">{t("feedbackModalTitle")}</h3>
            <p className="text-[11px] text-ink-500">{t("feedbackModalRoutingNote")}</p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg border border-ink-200 px-2.5 py-1 text-[11px] text-ink-700 hover:bg-ink-50"
          >
            {t("feedbackCloseBtn")}
          </button>
        </div>

        <div className="flex gap-1.5 border-b border-ink-100 bg-ink-50/50 px-5 py-2">
          <button
            type="button"
            onClick={() => setTab("submit")}
            className={`rounded-lg px-2.5 py-1 font-medium ${
              tab === "submit" ? "bg-ink-900 text-white" : "text-ink-600 hover:bg-ink-100"
            }`}
          >
            {t("feedbackTabSubmit")}
          </button>
          <button
            type="button"
            onClick={() => setTab("lookup")}
            className={`rounded-lg px-2.5 py-1 font-medium ${
              tab === "lookup" ? "bg-ink-900 text-white" : "text-ink-600 hover:bg-ink-100"
            }`}
          >
            {t("feedbackTabLookup")}
          </button>
          {isChannelWorkspace && (
            <button
              type="button"
              onClick={() => {
                setTab("channelList");
                void loadChannelList();
              }}
              className={`rounded-lg px-2.5 py-1 font-medium ${
                tab === "channelList" ? "bg-ink-900 text-white" : "text-ink-600 hover:bg-ink-100"
              }`}
            >
              {t("feedbackTabChannelList")}
            </button>
          )}
        </div>

        <div className="flex-1 space-y-3 overflow-y-auto p-5">
          {errorText && (
            <div className="rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-rose-800">
              {errorText}
            </div>
          )}
          {offlineMsg && (
            <div className="rounded-lg border border-emerald-200 bg-emerald-50 px-3 py-2 text-emerald-900">
              {offlineMsg}
            </div>
          )}
          {receipt && (
            <div
              className="space-y-1.5 rounded-xl border border-emerald-200 bg-emerald-50 p-3 text-emerald-950"
              data-testid="client-feedback-receipt"
            >
              <div className="font-semibold">{t("feedbackReceiptTitle")}</div>
              {receipt.fallbackUsed && (
                <div className="text-[11px] text-amber-800">{t("feedbackFallbackNotice")}</div>
              )}
              <div className="flex items-center gap-2 font-mono text-[11px]">
                <span>
                  {t("feedbackReceiptIdLabel")}: {receipt.feedbackId}
                </span>
                <button
                  type="button"
                  onClick={() => void copyValue("fid", receipt.feedbackId)}
                  className="rounded border border-emerald-300 bg-white px-2 py-0.5 text-[10px]"
                >
                  {copiedKey === "fid" ? t("feedbackCopiedBtn") : t("feedbackCopyBtn")}
                </button>
              </div>
              {receipt.lookupCode && (
                <div className="flex items-center gap-2 font-mono text-[11px]">
                  <span>
                    {t("feedbackReceiptLookupCodeLabel")}: {receipt.lookupCode}
                  </span>
                  <button
                    type="button"
                    onClick={() => void copyValue("code", receipt.lookupCode || "")}
                    className="rounded border border-emerald-300 bg-white px-2 py-0.5 text-[10px]"
                  >
                    {copiedKey === "code" ? t("feedbackCopiedBtn") : t("feedbackCopyBtn")}
                  </button>
                </div>
              )}
            </div>
          )}

          {tab === "submit" && (
            <div className="space-y-3">
              {isChannelWorkspace && (
                <div className="flex flex-wrap gap-2">
                  <label className="flex items-center gap-1.5 rounded-lg border border-ink-200 px-2.5 py-1.5">
                    <input
                      type="radio"
                      checked={target === "channel"}
                      onChange={() => setTarget("channel")}
                    />
                    <span>{t("feedbackTargetChannel")}</span>
                  </label>
                  <label className="flex items-center gap-1.5 rounded-lg border border-ink-200 px-2.5 py-1.5">
                    <input
                      type="radio"
                      checked={target === "product"}
                      onChange={() => setTarget("product")}
                    />
                    <span>{t("feedbackTargetProduct")}</span>
                  </label>
                </div>
              )}

              <div>
                <label className="mb-1 block font-medium text-ink-700">
                  {t("feedbackCategoryLabel")}
                </label>
                <select
                  value={category}
                  onChange={(e) => setCategory(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 px-2.5 py-1.5"
                >
                  <option value="bug">{t("feedbackCatBug")}</option>
                  <option value="install">{t("feedbackCatInstall")}</option>
                  <option value="feature">{t("feedbackCatFeature")}</option>
                  <option value="general">{t("feedbackCatGeneral")}</option>
                </select>
              </div>

              <div>
                <label className="mb-1 block font-medium text-ink-700">
                  {t("feedbackTitleLabel")}
                </label>
                <input
                  value={title}
                  onChange={(e) => setTitle(e.target.value)}
                  maxLength={200}
                  placeholder={t("feedbackTitlePlaceholder")}
                  className="w-full rounded-lg border border-ink-200 px-2.5 py-1.5"
                />
              </div>

              <div>
                <label className="mb-1 block font-medium text-ink-700">
                  {t("feedbackBodyLabel")}
                </label>
                <textarea
                  value={body}
                  onChange={(e) => setBody(e.target.value)}
                  maxLength={10000}
                  rows={5}
                  placeholder={t("feedbackBodyPlaceholder")}
                  className="w-full rounded-lg border border-ink-200 px-2.5 py-1.5"
                />
              </div>

              <label className="flex items-center gap-2 text-[11px] text-ink-700">
                <input
                  type="checkbox"
                  checked={includeDiag}
                  onChange={(e) => setIncludeDiag(e.target.checked)}
                />
                <span>{t("feedbackIncludeDiagOptIn")}</span>
              </label>

              {isChannelWorkspace && target === "channel" && (
                <label className="flex items-center gap-2 text-[11px] text-ink-700">
                  <input
                    type="checkbox"
                    checked={fallbackToProduct}
                    onChange={(e) => setFallbackToProduct(e.target.checked)}
                  />
                  <span>{t("feedbackFallbackOptIn")}</span>
                </label>
              )}

              <div className="flex flex-wrap justify-end gap-2 pt-1">
                <button
                  type="button"
                  disabled={busy || !title.trim() || !body.trim()}
                  onClick={() => void handleExportOffline()}
                  className="rounded-lg border border-ink-300 bg-white px-3 py-1.5 font-medium text-ink-800 hover:bg-ink-50 disabled:opacity-50"
                >
                  {t("feedbackExportOfflineBtn")}
                </button>
                <button
                  type="button"
                  disabled={busy || !title.trim() || !body.trim()}
                  onClick={() => void handleSubmitOnline()}
                  className="rounded-lg bg-ink-900 px-3.5 py-1.5 font-semibold text-white hover:bg-ink-800 disabled:opacity-50"
                >
                  {t("feedbackSubmitOnlineBtn")}
                </button>
              </div>
            </div>
          )}

          {tab === "lookup" && (
            <div className="space-y-3">
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                <input
                  value={lookupId}
                  onChange={(e) => setLookupId(e.target.value)}
                  placeholder={t("feedbackLookupIdPlaceholder")}
                  className="rounded-lg border border-ink-200 px-2.5 py-1.5 font-mono"
                />
                <input
                  value={lookupCode}
                  onChange={(e) => setLookupCode(e.target.value)}
                  placeholder={t("feedbackLookupCodePlaceholder")}
                  className="rounded-lg border border-ink-200 px-2.5 py-1.5 font-mono"
                />
              </div>
              <div className="flex justify-end">
                <button
                  type="button"
                  disabled={busy || !lookupId.trim()}
                  onClick={() => void handleLookup()}
                  className="rounded-lg bg-ink-900 px-3.5 py-1.5 font-semibold text-white hover:bg-ink-800 disabled:opacity-50"
                >
                  {t("feedbackLookupBtn")}
                </button>
              </div>
              {lookupResult?.feedback && (
                <div className="space-y-2 rounded-xl border border-ink-200 bg-ink-50/40 p-3">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-ink-900">{lookupResult.feedback.title}</span>
                    <span className="rounded bg-ink-900 px-2 py-0.5 font-mono text-[10px] text-white">
                      {lookupResult.feedback.status}
                    </span>
                  </div>
                  <pre className="whitespace-pre-wrap break-words font-sans text-ink-700">
                    {lookupResult.feedback.body}
                  </pre>
                  {(lookupResult.messages ?? []).map((m) => (
                    <div key={m.message_id} className="rounded-lg border border-ink-100 bg-white p-2">
                      <div className="text-[10px] text-ink-400">
                        {m.author_kind} · {m.created_at}
                      </div>
                      <pre className="whitespace-pre-wrap break-words font-sans text-ink-800">
                        {m.body}
                      </pre>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}

          {tab === "channelList" && (
            <div className="space-y-2">
              <div className="flex justify-end">
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void loadChannelList()}
                  className="rounded-lg border border-ink-200 px-2.5 py-1 text-[11px] hover:bg-ink-50"
                >
                  {t("feedbackRefreshBtn")}
                </button>
              </div>
              {channelItems.length === 0 ? (
                <div className="py-6 text-center text-ink-500">{t("feedbackEmptyChannelList")}</div>
              ) : (
                channelItems.map((item) => (
                  <div
                    key={item.feedback_id}
                    className="rounded-xl border border-ink-200 bg-white p-3"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-[10px] text-ink-500">{item.feedback_id}</span>
                      <span className="rounded bg-ink-100 px-2 py-0.5 font-mono text-[10px] text-ink-700">
                        {item.status}
                      </span>
                    </div>
                    <div className="mt-1 font-semibold text-ink-900">{item.title}</div>
                    <div className="mt-0.5 text-[10px] text-ink-400">
                      {item.updated_at}
                      {item.product_feedback_id ? ` · ${item.product_feedback_id}` : ""}
                    </div>
                  </div>
                ))
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
