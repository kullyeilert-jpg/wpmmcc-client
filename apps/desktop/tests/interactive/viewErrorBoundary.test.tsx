import fs from "node:fs";
import path from "node:path";
import React from "react";
import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import ViewErrorBoundary from "../../src/components/ViewErrorBoundary";
import { I18nProvider } from "../../src/i18n";

function FlakyChild({ throwFlag }: { throwFlag: { current: boolean } }) {
  if (throwFlag.current) {
    throw new Error("Simulated chunk or view render crash");
  }
  return <div data-testid="recovered-view-ok">View healthy</div>;
}

describe("T6-6 (REQ-46): ViewErrorBoundary recovery and tightened CSP", () => {
  it("isolates view render failure without white-screening and recovers cleanly on Retry", () => {
    const spy = vi.spyOn(console, "error").mockImplementation(() => {});
    const throwFlag = { current: true };
    function Harness() {
      return (
        <I18nProvider>
          <ViewErrorBoundary>
            <FlakyChild throwFlag={throwFlag} />
          </ViewErrorBoundary>
        </I18nProvider>
      );
    }

    render(<Harness />);
    expect(screen.getByTestId("view-error-boundary-fallback")).toBeTruthy();
    expect(screen.getByTestId("view-error-boundary-detail").textContent).toContain(
      "Simulated chunk or view render crash"
    );

    throwFlag.current = false;
    fireEvent.click(screen.getByTestId("view-error-boundary-retry-btn"));
    expect(screen.getByTestId("recovered-view-ok")).toBeTruthy();
    spy.mockRestore();
  });

  it("enforces tightened CSP in tauri.conf.json forbidding unsafe-eval, inline scripts, objects, and framing", () => {
    const confPath = path.resolve(
      process.cwd(),
      "src-tauri/tauri.conf.json"
    );
    const conf = JSON.parse(fs.readFileSync(confPath, "utf8")) as {
      app?: { security?: { csp?: string } };
    };
    const csp = conf.app?.security?.csp ?? "";
    expect(csp).toContain("script-src 'self'");
    expect(csp).toContain("object-src 'none'");
    expect(csp).toContain("frame-ancestors 'none'");
    expect(csp).toContain("base-uri 'self'");
    expect(csp).not.toContain("unsafe-eval");
    expect(csp).not.toMatch(/script-src[^;]*unsafe-inline/);
  });
});
