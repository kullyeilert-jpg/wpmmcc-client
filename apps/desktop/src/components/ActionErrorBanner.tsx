import { useState } from "react";
import { AlertTriangle, Check, Copy, Download, MessageSquareWarning, RefreshCw } from "lucide-react";
import { useI18n } from "../i18n";
import { shortTraceId } from "../services/bridge";

export interface ActionErrorBannerProps {
  /** Which user action / step failed (e.g. Project Creation, App Deploy, Channel Join, MCP Save). */
  step?: string | null;
  /** Human-readable failure reason. */
  message: string;
  /** Suggested next action for recovery. */
  hint?: string | null;
  /** Full cross-end correlation id (`tr_<32 hex chars>`); displays trailing 8 chars, copies full value. */
  traceId?: string | null;
  /** Optional collapsible technical diagnostics detail. */
  technicalDetail?: string | null;
  /** Optional data-testid override for existing surface assertions. */
  testId?: string;
  onRetry?: () => void;
  onExportDiagnostics?: () => void;
  onReportFeedback?: () => void;
}

/**
 * T5-1 (REQ-27): Unified structured error banner displaying:
 * step, reason, next step, trailing-8 short trace id, plus Retry / Copy Trace ID / Export Diagnostics / Feedback.
 */
export default function ActionErrorBanner({
  step,
  message,
  hint,
  traceId,
  technicalDetail,
  testId = "action-error-banner",
  onRetry,
  onExportDiagnostics,
  onReportFeedback,
}: ActionErrorBannerProps) {
  const { t } = useI18n();
  const [copied, setCopied] = useState(false);
  const cleanTrace = traceId?.trim() || "";
  const shortTid = cleanTrace ? shortTraceId(cleanTrace) : "";

  const handleCopyTrace = async () => {
    if (!cleanTrace) return;
    try {
      await navigator.clipboard?.writeText(cleanTrace);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  };

  const handleReportClick = () => {
    if (onReportFeedback) {
      onReportFeedback();
      return;
    }
    if (typeof window !== "undefined") {
      window.dispatchEvent(
        new CustomEvent("wpmmcc:open-feedback", {
          detail: {
            step,
            message,
            traceId: traceId?.trim() || undefined,
          },
        })
      );
    }
  };

  return (
    <div
      role="alert"
      data-testid={testId}
      className="space-y-2 rounded-xl border border-rose-200 bg-rose-50 px-3.5 py-2.5 text-xs text-rose-900"
    >
      <div className="flex items-start gap-2">
        <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-rose-600" />
        <div className="min-w-0 flex-1 space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            {step && (
              <span className="rounded bg-rose-100 px-1.5 py-0.5 text-[10px] font-semibold text-rose-800">
                {step}
              </span>
            )}
            <span className="break-words font-medium">{message}</span>
          </div>
          {hint && (
            <div className="text-[11px] text-rose-800">
              <span className="font-semibold">{t("actionErrNextStepLabel")}: </span>
              <span>{hint}</span>
            </div>
          )}
          {shortTid && (
            <div
              data-testid={`${testId}-trace`}
              className="flex flex-wrap items-center gap-2 font-mono text-[10px] text-rose-700"
            >
              <span>
                {t("actionErrTraceLabel")}: #{shortTid}
              </span>
              <button
                type="button"
                data-testid={`${testId}-copy-trace`}
                onClick={() => void handleCopyTrace()}
                className="inline-flex items-center gap-1 rounded border border-rose-300 bg-white px-1.5 py-0.5 font-sans text-[10px] font-medium text-rose-800 hover:bg-rose-100"
              >
                {copied ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
                <span>{copied ? t("actionErrTraceCopied") : t("actionErrCopyTraceBtn")}</span>
              </button>
            </div>
          )}
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
          {onRetry && (
            <button
              type="button"
              data-testid={`${testId}-retry`}
              onClick={onRetry}
              className="inline-flex items-center gap-1 rounded-lg border border-rose-300 bg-white px-2.5 py-1 text-[11px] font-medium text-rose-900 hover:bg-rose-100"
            >
              <RefreshCw className="h-3 w-3" />
              <span>{t("actionErrRetryBtn")}</span>
            </button>
          )}
          {onExportDiagnostics && (
            <button
              type="button"
              data-testid={`${testId}-export-diag`}
              onClick={onExportDiagnostics}
              className="inline-flex items-center gap-1 rounded-lg border border-rose-200 bg-white/80 px-2.5 py-1 text-[11px] font-medium text-rose-800 hover:bg-rose-100"
            >
              <Download className="h-3 w-3" />
              <span>{t("actionErrExportDiagBtn")}</span>
            </button>
          )}
          <button
            type="button"
            data-testid={`${testId}-feedback`}
            onClick={handleReportClick}
            className="inline-flex items-center gap-1 rounded-lg border border-rose-200 bg-white/80 px-2.5 py-1 text-[11px] font-medium text-rose-800 hover:bg-rose-100"
          >
            <MessageSquareWarning className="h-3 w-3" />
            <span>{t("actionErrFeedbackBtn")}</span>
          </button>
        </div>

      {technicalDetail && (
        <details className="text-[11px] text-rose-700">
          <summary className="cursor-pointer select-none">{t("fadeAppViewTechDiagDetails")}</summary>
          <div className="mt-1 break-all font-mono text-[10px]">{technicalDetail}</div>
        </details>
      )}
    </div>
  );
}
