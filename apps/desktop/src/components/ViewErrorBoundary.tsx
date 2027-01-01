import React from "react";
import { AlertTriangle, Home, RotateCcw } from "lucide-react";
import { useI18n } from "../i18n";

interface ViewErrorBoundaryInnerProps {
  children: React.ReactNode;
  resetKey?: string;
  onGoHome?: () => void;
  titleText: string;
  subtitleText: string;
  retryText: string;
  goHomeText: string;
  detailLabelText: string;
}

interface ViewErrorBoundaryState {
  hasError: boolean;
  errorMessage: string;
  retryCount: number;
}

class ViewErrorBoundaryClass extends React.Component<
  ViewErrorBoundaryInnerProps,
  ViewErrorBoundaryState
> {
  constructor(props: ViewErrorBoundaryInnerProps) {
    super(props);
    this.state = {
      hasError: false,
      errorMessage: "",
      retryCount: 0,
    };
  }

  static getDerivedStateFromError(error: unknown): Partial<ViewErrorBoundaryState> {
    const msg =
      error instanceof Error
        ? error.message || error.name
        : typeof error === "string"
          ? error
          : "Unknown rendering error";
    return {
      hasError: true,
      errorMessage: msg,
    };
  }

  componentDidUpdate(prevProps: ViewErrorBoundaryInnerProps): void {
    if (this.state.hasError && prevProps.resetKey !== this.props.resetKey) {
      this.setState({ hasError: false, errorMessage: "" });
    }
  }

  componentDidCatch(error: unknown, info: React.ErrorInfo): void {
    if (typeof console !== "undefined" && typeof console.error === "function") {
      console.error("[ViewErrorBoundary] caught view error:", error, info.componentStack);
    }
  }

  handleRetry = (): void => {
    this.setState((prev) => ({
      hasError: false,
      errorMessage: "",
      retryCount: prev.retryCount + 1,
    }));
  };

  render(): React.ReactNode {
    if (this.state.hasError) {
      return (
        <div
          data-testid="view-error-boundary-fallback"
          className="m-4 rounded-xl border border-rose-200 bg-rose-50/90 p-5 text-rose-950 shadow-sm"
        >
          <div className="flex items-start gap-3">
            <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-rose-600" />
            <div className="min-w-0 flex-1 space-y-2">
              <div className="text-sm font-semibold">{this.props.titleText}</div>
              <p className="text-xs text-rose-800">{this.props.subtitleText}</p>
              {this.state.errorMessage && (
                <div className="rounded-lg border border-rose-200 bg-white/80 p-2 font-mono text-[11px] text-rose-900">
                  <span className="font-semibold">{this.props.detailLabelText}: </span>
                  <span data-testid="view-error-boundary-detail">
                    {this.state.errorMessage}
                  </span>
                </div>
              )}
              <div className="flex flex-wrap gap-2 pt-1">
                <button
                  type="button"
                  data-testid="view-error-boundary-retry-btn"
                  onClick={this.handleRetry}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-rose-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-rose-700"
                >
                  <RotateCcw className="h-3.5 w-3.5" />
                  <span>{this.props.retryText}</span>
                </button>
                {this.props.onGoHome && (
                  <button
                    type="button"
                    data-testid="view-error-boundary-home-btn"
                    onClick={() => {
                      this.setState({ hasError: false, errorMessage: "" });
                      this.props.onGoHome?.();
                    }}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-rose-300 bg-white px-3 py-1.5 text-xs font-medium text-rose-900 hover:bg-rose-100"
                  >
                    <Home className="h-3.5 w-3.5" />
                    <span>{this.props.goHomeText}</span>
                  </button>
                )}
              </div>
            </div>
          </div>
        </div>
      );
    }
    return (
      <React.Fragment key={this.state.retryCount}>
        {this.props.children}
      </React.Fragment>
    );
  }
}

export interface ViewErrorBoundaryProps {
  children: React.ReactNode;
  resetKey?: string;
  onGoHome?: () => void;
}

export default function ViewErrorBoundary({
  children,
  resetKey,
  onGoHome,
}: ViewErrorBoundaryProps): React.ReactElement {
  const { t } = useI18n();
  return (
    <ViewErrorBoundaryClass
      resetKey={resetKey}
      onGoHome={onGoHome}
      titleText={t("errorBoundaryTitle")}
      subtitleText={t("errorBoundarySubtitle")}
      retryText={t("errorBoundaryRetryBtn")}
      goHomeText={t("errorBoundaryGoHomeBtn")}
      detailLabelText={t("errorBoundaryDetailLabel")}
    >
      {children}
    </ViewErrorBoundaryClass>
  );
}
