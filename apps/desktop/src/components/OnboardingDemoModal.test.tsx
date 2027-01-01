import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, fireEvent, screen } from "@testing-library/react";
import { I18nProvider } from "../i18n";
import OnboardingDemoModal from "./OnboardingDemoModal";

afterEach(() => {
  cleanup();
});

describe("OnboardingDemoModal (Fade 1.0 local sample guide)", () => {
  it("walks through all 4 steps, inspects custom sample nodes, and invokes real exit entry with zero backend writes", () => {
    const onClose = vi.fn();
    const onSkip = vi.fn();
    const onAddExisting = vi.fn();
    const onOpenProjectTemplates = vi.fn();
    const onBrowseReviewedOss = vi.fn();
    const onOpenWizard = vi.fn();

    render(
      <I18nProvider>
        <OnboardingDemoModal
          open={true}
          onClose={onClose}
          onSkip={onSkip}
          onAddExisting={onAddExisting}
          onOpenProjectTemplates={onOpenProjectTemplates}
          onBrowseReviewedOss={onBrowseReviewedOss}
          onOpenWizard={onOpenWizard}
        />
      </I18nProvider>
    );

    expect(screen.getByTestId("onboarding-demo-modal")).toBeTruthy();
    expect(screen.getByTestId("onboarding-demo-step-1")).toBeTruthy();
    expect(screen.getByTestId("onboarding-demo-step-1").textContent).toContain("O2: receivable=80, received=70");

    // Step 2: inspect custom project nodes
    fireEvent.click(screen.getByTestId("onboarding-demo-next-btn"));
    expect(screen.getByTestId("onboarding-demo-step-2")).toBeTruthy();
    fireEvent.click(screen.getByTestId("onboarding-demo-node-accept"));
    expect(screen.getByTestId("onboarding-demo-node-inspector").textContent).toContain("(accept)");

    // Step 3: separation of agent submission vs human acceptance
    fireEvent.click(screen.getByTestId("onboarding-demo-next-btn"));
    expect(screen.getByTestId("onboarding-demo-step-3")).toBeTruthy();
    expect(screen.getByTestId("onboarding-demo-step-3").textContent).toContain("change-V2");

    // Step 4: real entry points on exit
    fireEvent.click(screen.getByTestId("onboarding-demo-next-btn"));
    expect(screen.getByTestId("onboarding-demo-step-4")).toBeTruthy();
    fireEvent.click(screen.getByTestId("onboarding-demo-exit-templates"));
    expect(onSkip).toHaveBeenCalledTimes(1);
    expect(onOpenProjectTemplates).toHaveBeenCalledTimes(1);
  });

  it("supports immediate skip without mutating anything", () => {
    const onSkip = vi.fn();
    render(
      <I18nProvider>
        <OnboardingDemoModal
          open={true}
          onClose={vi.fn()}
          onSkip={onSkip}
          onAddExisting={vi.fn()}
          onOpenProjectTemplates={vi.fn()}
          onBrowseReviewedOss={vi.fn()}
          onOpenWizard={vi.fn()}
        />
      </I18nProvider>
    );
    fireEvent.click(screen.getByTestId("onboarding-demo-skip-btn"));
    expect(onSkip).toHaveBeenCalledTimes(1);
  });
});
