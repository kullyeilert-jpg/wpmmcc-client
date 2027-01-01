import { useEffect, useState } from "react";
import {
  CheckCircle2,
  FolderGit2,
  FolderOpen,
  FolderPlus,
  GitBranch,
  LayoutTemplate,
  Sparkles,
  X,
} from "lucide-react";
import { type MessageKey, useI18n } from "../i18n";
import { Badge, Button } from "../shell/primitives";

export const ONBOARDING_DEMO_DISMISSED_KEY = "fade_onboarding_demo_dismissed_v1";

interface Props {
  open: boolean;
  onClose: () => void;
  onSkip: () => void;
  onAddExisting: () => void;
  onOpenProjectTemplates: () => void;
  onBrowseReviewedOss: () => void;
  onOpenWizard: () => void;
}

interface SampleNode {
  id: string;
  labelKey: MessageKey;
  stageKey: MessageKey;
  ownerKey: MessageKey;
  statusKey: MessageKey;
  blockerKey: MessageKey;
  nextKey: MessageKey;
}

const SAMPLE_NODES: SampleNode[] = [
  {
    id: "sample",
    labelKey: "boardFlowNodeSampleLabel",
    stageKey: "boardFlowStagePrepare",
    ownerKey: "onboardingDemoNodeSampleOwner",
    statusKey: "onboardingDemoNodeSampleStatus",
    blockerKey: "onboardingDemoNodeSampleBlocker",
    nextKey: "onboardingDemoNodeSampleNext",
  },
  {
    id: "rule",
    labelKey: "boardFlowNodeRuleLabel",
    stageKey: "boardFlowStageBuild",
    ownerKey: "onboardingDemoNodeRuleOwner",
    statusKey: "onboardingDemoNodeRuleStatus",
    blockerKey: "onboardingDemoNodeRuleBlocker",
    nextKey: "onboardingDemoNodeRuleNext",
  },
  {
    id: "detail",
    labelKey: "boardFlowNodeDetailLabel",
    stageKey: "boardFlowStageBuild",
    ownerKey: "onboardingDemoNodeDetailOwner",
    statusKey: "onboardingDemoNodeDetailStatus",
    blockerKey: "onboardingDemoNodeDetailBlocker",
    nextKey: "onboardingDemoNodeDetailNext",
  },
  {
    id: "accept",
    labelKey: "boardFlowNodeAcceptLabel",
    stageKey: "boardFlowStageVerify",
    ownerKey: "onboardingDemoNodeAcceptOwner",
    statusKey: "onboardingDemoNodeAcceptStatus",
    blockerKey: "onboardingDemoNodeAcceptBlocker",
    nextKey: "onboardingDemoNodeAcceptNext",
  },
];

export default function OnboardingDemoModal({
  open,
  onClose,
  onSkip,
  onAddExisting,
  onOpenProjectTemplates,
  onBrowseReviewedOss,
  onOpenWizard,
}: Props) {
  const { t } = useI18n();
  const [step, setStep] = useState(0);
  const [selectedNodeId, setSelectedNodeId] = useState<string>("rule");

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, onClose]);

  if (!open) return null;

  const selectedNode =
    SAMPLE_NODES.find((n) => n.id === selectedNodeId) ?? SAMPLE_NODES[1];

  const stepTitles = [
    t("onboardingDemoStep1Title"),
    t("onboardingDemoStep2Title"),
    t("onboardingDemoStep3Title"),
    t("onboardingDemoStep4Title"),
  ];

  const runRealEntry = (cb: () => void) => {
    onSkip();
    cb();
  };

  return (
    <div
      data-testid="onboarding-demo-modal"
      role="dialog"
      aria-modal="true"
      aria-label={t("onboardingDemoTitle")}
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 p-4 backdrop-blur-xs"
    >
      <div className="flex max-h-[90vh] w-full max-w-3xl flex-col overflow-hidden rounded-2xl border border-ink-200 bg-white shadow-2xl">
        {/* Header */}
        <div className="flex items-start justify-between gap-3 border-b border-ink-100 px-5 py-4">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <Sparkles className="h-4 w-4 shrink-0 text-accent" />
              <h2 className="text-sm font-semibold text-ink-900">
                {t("onboardingDemoTitle")}
              </h2>
              <Badge tone="accent">{t("onboardingDemoSampleBadge")}</Badge>
            </div>
            <p className="mt-1 text-xs text-ink-600">{t("onboardingDemoSubtitle")}</p>
          </div>
          <button
            type="button"
            data-testid="onboarding-demo-close-btn"
            aria-label={t("onboardingDemoCloseBtn")}
            onClick={onClose}
            className="rounded-lg p-1.5 text-ink-500 hover:bg-ink-100 hover:text-ink-900"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Stepper */}
        <div className="flex flex-wrap gap-2 border-b border-ink-100 bg-ink-50/70 px-5 py-2.5">
          {stepTitles.map((label, idx) => (
            <button
              key={idx}
              type="button"
              data-testid={`onboarding-demo-step-btn-${idx + 1}`}
              onClick={() => setStep(idx)}
              className={`rounded-full px-3 py-1 text-xs font-medium transition ${
                step === idx
                  ? "bg-slate-900 text-white"
                  : "border border-ink-200 bg-white text-ink-700 hover:bg-ink-100"
              }`}
            >
              {idx + 1}. {label}
            </button>
          ))}
        </div>

        {/* Body */}
        <div className="flex-1 space-y-4 overflow-y-auto px-5 py-4 text-xs text-ink-700">
          {step === 0 && (
            <div data-testid="onboarding-demo-step-1" className="space-y-3">
              <p className="leading-relaxed text-ink-800">{t("onboardingDemoStep1Desc")}</p>
              <div className="grid gap-3 sm:grid-cols-3">
                <div className="rounded-xl border border-ink-200 bg-ink-50/60 p-3">
                  <div className="font-semibold text-ink-900">
                    {t("onboardingDemoPillarTemplateTitle")}
                  </div>
                  <p className="mt-1 text-[11px] text-ink-600">
                    {t("onboardingDemoPillarTemplateDesc")}
                  </p>
                </div>
                <div className="rounded-xl border border-ink-200 bg-ink-50/60 p-3">
                  <div className="font-semibold text-ink-900">
                    {t("onboardingDemoPillarProjectTitle")}
                  </div>
                  <p className="mt-1 text-[11px] text-ink-600">
                    {t("onboardingDemoPillarProjectDesc")}
                  </p>
                </div>
                <div className="rounded-xl border border-ink-200 bg-ink-50/60 p-3">
                  <div className="font-semibold text-ink-900">
                    {t("onboardingDemoPillarAppTitle")}
                  </div>
                  <p className="mt-1 text-[11px] text-ink-600">
                    {t("onboardingDemoPillarAppDesc")}
                  </p>
                </div>
              </div>
              <div className="rounded-xl border border-emerald-200 bg-emerald-50/60 p-3">
                <div className="font-semibold text-emerald-900">
                  {t("onboardingDemoSampleDataTitle")}
                </div>
                <div className="mt-1.5 grid gap-2 font-mono text-[11px] text-emerald-900 sm:grid-cols-2">
                  <div>O1: receivable=100, received=100 → diff=0 (OK)</div>
                  <div>O2: receivable=80, received=70 → diff=10 (Underpaid)</div>
                </div>
              </div>
            </div>
          )}

          {step === 1 && (
            <div data-testid="onboarding-demo-step-2" className="space-y-3">
              <p className="leading-relaxed text-ink-800">{t("onboardingDemoStep2Desc")}</p>
              <div className="flex flex-wrap gap-2">
                {SAMPLE_NODES.map((n) => (
                  <button
                    key={n.id}
                    type="button"
                    data-testid={`onboarding-demo-node-${n.id}`}
                    onClick={() => setSelectedNodeId(n.id)}
                    className={`rounded-xl border px-3 py-2 text-left transition ${
                      selectedNode.id === n.id
                        ? "border-slate-900 bg-slate-900 text-white"
                        : "border-ink-200 bg-ink-50/60 text-ink-800 hover:bg-white"
                    }`}
                  >
                    <div className="text-[10px] opacity-80">
                      {t(n.stageKey)}
                    </div>
                    <div className="font-semibold">{t(n.labelKey)}</div>
                    <div className="mt-0.5 text-[10px] opacity-85">
                      {t(n.statusKey)}
                    </div>
                  </button>
                ))}
              </div>
              <div
                data-testid="onboarding-demo-node-inspector"
                className="rounded-xl border border-ink-200 bg-ink-50/60 p-3.5 space-y-1.5"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-semibold text-ink-900">
                    {t(selectedNode.labelKey)} ({selectedNode.id})
                  </span>
                  <Badge tone="accent">
                    {t(selectedNode.statusKey)}
                  </Badge>
                </div>
                <div>
                  <span className="font-medium text-ink-900">
                    {t("onboardingDemoFieldOwner")}
                  </span>
                  {t(selectedNode.ownerKey)}
                </div>
                <div>
                  <span className="font-medium text-ink-900">
                    {t("onboardingDemoFieldBlocker")}
                  </span>
                  {t(selectedNode.blockerKey)}
                </div>
                <div>
                  <span className="font-medium text-ink-900">
                    {t("onboardingDemoFieldNext")}
                  </span>
                  {t(selectedNode.nextKey)}
                </div>
              </div>
            </div>
          )}

          {step === 2 && (
            <div data-testid="onboarding-demo-step-3" className="space-y-3">
              <p className="leading-relaxed text-ink-800">{t("onboardingDemoStep3Desc")}</p>
              <div className="rounded-xl border border-amber-200 bg-amber-50/70 p-3.5 space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2 font-semibold text-amber-950">
                    <GitBranch className="h-4 w-4" />
                    <span>{t("onboardingDemoCardTitle")}</span>
                  </div>
                  <Badge tone="warn">{t("onboardingDemoSubmitNeqAccept")}</Badge>
                </div>
                <div className="grid gap-2 text-[11px] text-amber-950 sm:grid-cols-2">
                  <div>
                    <strong>{t("onboardingDemoAgentSubmittedLabel")}</strong>
                    Agent A · Attempt #2 · change-V2
                  </div>
                  <div>
                    <strong>{t("onboardingDemoRunningRevLabel")}</strong>
                    R1 ({t("onboardingDemoRunningRevNote")})
                  </div>
                </div>
                <div className="rounded-lg border border-amber-200 bg-white px-3 py-2 font-mono text-[11px] text-ink-800">
                  O1: 100/100 → diff 0 ✓ · O2: 80/70 → diff 10 ✓ · {t("onboardingDemoHumanSignoffHint")}
                </div>
              </div>
            </div>
          )}

          {step === 3 && (
            <div data-testid="onboarding-demo-step-4" className="space-y-3">
              <p className="leading-relaxed text-ink-800">{t("onboardingDemoStep4Desc")}</p>
              <div className="rounded-xl border border-sky-200 bg-sky-50/60 p-3 text-[11px] text-sky-950">
                <div className="flex items-center gap-1.5 font-semibold">
                  <CheckCircle2 className="h-4 w-4 text-sky-700" />
                  <span>{t("onboardingDemoExitNotice")}</span>
                </div>
              </div>
              <div className="grid gap-2.5 sm:grid-cols-2">
                <Button
                  size="sm"
                  variant="secondary"
                  data-testid="onboarding-demo-exit-existing"
                  onClick={() => runRealEntry(onAddExisting)}
                >
                  <FolderOpen className="h-3.5 w-3.5" />
                  <span>{t("shellAddExistingBtn")}</span>
                </Button>
                <Button
                  size="sm"
                  variant="secondary"
                  data-testid="onboarding-demo-exit-templates"
                  onClick={() => runRealEntry(onOpenProjectTemplates)}
                >
                  <LayoutTemplate className="h-3.5 w-3.5" />
                  <span>{t("onboardingDemoExitTemplatesBtn")}</span>
                </Button>
                <Button
                  size="sm"
                  variant="secondary"
                  data-testid="onboarding-demo-exit-oss"
                  onClick={() => runRealEntry(onBrowseReviewedOss)}
                >
                  <FolderGit2 className="h-3.5 w-3.5" />
                  <span>{t("onboardingDemoExitOssBtn")}</span>
                </Button>
                <Button
                  size="sm"
                  data-testid="onboarding-demo-exit-new"
                  onClick={() => runRealEntry(onOpenWizard)}
                >
                  <FolderPlus className="h-3.5 w-3.5" />
                  <span>{t("shellNewProjectBtn")}</span>
                </Button>
              </div>
            </div>
          )}
        </div>

        {/* Footer */}
        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-ink-100 bg-ink-50/50 px-5 py-3">
          <Button
            size="sm"
            variant="ghost"
            data-testid="onboarding-demo-skip-btn"
            onClick={onSkip}
          >
            <span>{t("onboardingDemoSkipBtn")}</span>
          </Button>
          <div className="flex items-center gap-2">
            {step > 0 && (
              <Button
                size="sm"
                variant="secondary"
                data-testid="onboarding-demo-prev-btn"
                onClick={() => setStep((s) => Math.max(0, s - 1))}
              >
                <span>{t("onboardingDemoPrevBtn")}</span>
              </Button>
            )}
            {step < stepTitles.length - 1 ? (
              <Button
                size="sm"
                data-testid="onboarding-demo-next-btn"
                onClick={() => setStep((s) => Math.min(stepTitles.length - 1, s + 1))}
              >
                <span>{t("onboardingDemoNextBtn")}</span>
              </Button>
            ) : (
              <Button
                size="sm"
                data-testid="onboarding-demo-finish-btn"
                onClick={onSkip}
              >
                <span>{t("onboardingDemoFinishBtn")}</span>
              </Button>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
