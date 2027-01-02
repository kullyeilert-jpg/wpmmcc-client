import { describe, it, expect, vi, afterEach } from "vitest";
import { render, waitFor, cleanup, screen } from "@testing-library/react";
import { I18nProvider } from "../i18n";

const { mockDispatch } = vi.hoisted(() => ({
  mockDispatch: vi.fn(),
}));

vi.mock("../services/bridge", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../services/bridge")>();
  return {
    ...actual,
    dispatch: mockDispatch,
    hasUiBridge: () => false,
    isTauriRuntime: () => false,
  };
});

vi.mock("../utils/hostPreflightCache", () => ({
  getCachedHostPreflight: () => null,
  loadHostPreflight: vi.fn(async () => undefined),
}));

import TemplatesView from "./TemplatesView";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  mockDispatch.mockReset();
});

describe("TemplatesView (R2-PROD-04)", () => {
  it("catches loadContainersAndTasks TypeError: Failed to fetch without unhandled rejection and surfaces error notice", async () => {
    const unhandled: unknown[] = [];
    const onUnhandled = (reason: unknown) => {
      unhandled.push(reason);
    };
    const onWindowUnhandled = (ev: PromiseRejectionEvent) => {
      unhandled.push(ev.reason);
    };
    const proc = (
      globalThis as unknown as {
        process?: {
          on: (event: string, cb: (reason: unknown) => void) => void;
          off: (event: string, cb: (reason: unknown) => void) => void;
        };
      }
    ).process;
    proc?.on("unhandledRejection", onUnhandled);
    window.addEventListener("unhandledrejection", onWindowUnhandled);

    mockDispatch.mockImplementation(async (_projectDir, req: { command: string }) => {
      if (req.command === "container_list" || req.command === "template_task_list") {
        throw new TypeError("Failed to fetch");
      }
      if (req.command === "oss_catalog_search") {
        return {
          ok: true,
          data: { total: 0, items: [], sync_source: "local_verified_cache" },
        };
      }
      return { ok: true, data: {} };
    });

    try {
      render(
        <I18nProvider initialLocale="en">
          <TemplatesView
            projectDir=""
            projects={[]}
            refreshToken={0}
            profileInfo={null}
            initialSubTab="oss"
            onSelectProjectDir={() => {}}
            onProjectsChanged={() => {}}
            onOpenWizard={() => {}}
          />
        </I18nProvider>
      );

      await waitFor(() => {
        expect(screen.getByText(/Failed to fetch/)).toBeTruthy();
      });
      await new Promise((r) => setTimeout(r, 25));
      expect(unhandled).toEqual([]);
    } finally {
      proc?.off("unhandledRejection", onUnhandled);
      window.removeEventListener("unhandledrejection", onWindowUnhandled);
    }
  });
});
