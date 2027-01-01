import React from "react";
import { describe, it, expect, vi, afterEach, beforeEach } from "vitest";
import { render, screen, cleanup, fireEvent, waitFor } from "@testing-library/react";
import { I18nProvider } from "../../src/i18n";
import TemplatesView from "../../src/views/TemplatesView";
import { createDefaultPersonalWorkspace } from "../../src/controllers/fadeWorkspaceController";
import * as bridge from "../../src/services/bridge";

type Call = { command: string; params: Record<string, unknown> };

function ok(data: unknown) {
  return {
    ok: true,
    command_id: "mock",
    project_id: null,
    data,
    advisory_warnings: [],
    error: null,
    meta: { duration_ms: 1 },
  } as never;
}

const solution = {
  solution_id: "sol_ecom_1",
  slug: "ecommerce-suite",
  industry_key: "ecommerce",
  name: "Ecommerce Suite",
  title_en: "Ecommerce Suite",
  summary: "Synthetic industry solution for UI tests",
  oss_project_ids: ["oss_a"],
  skill_ids: ["skill_1"],
  sample_workflow_json: JSON.stringify({
    schema_version: 1,
    workflow_id: "wf_sample",
    workspace_id: "ws_test",
    name: "Sample workflow",
    nodes: [],
    edges: [],
  }),
  min_ram_gb: 4,
  env_specs: [],
  status: "published",
  version: "1.0.0",
};

function installDispatch(installData: Record<string, unknown>) {
  const calls: Call[] = [];
  vi.spyOn(bridge, "dispatch").mockImplementation(async (_dir, req) => {
    const { command, params } = req as unknown as {
      command: string;
      params?: Record<string, unknown>;
    };
    const safeParams = params ?? {};
    calls.push({ command, params: safeParams });
    if (command === "catalog_industry_solutions_list") {
      return ok({
        ok: true,
        catalog_version: "2026.1.0",
        sequence: 1,
        items: [solution],
        sync_source: "local_verified_cache",
      });
    }
    if (command === "catalog_industry_solutions_install") {
      return ok(installData);
    }
    return ok({
      workflows: [],
      items: [],
      servers: [],
      hosts: [],
      targets: [],
      agents: [],
      tools: [],
      containers: [],
      tasks: [],
      releases: [],
      applications: [],
    });
  });
  return calls;
}

function renderTemplates(props: {
  onSelectProjectDir?: (dir: string) => void;
  onProjectsChanged?: () => void;
}) {
  return render(
    <I18nProvider initialLocale="en">
      <TemplatesView
        projectDir="/tmp/project"
        refreshToken={0}
        profileInfo={null}
        initialSubTab="industrySolutions"
        activeWorkspace={createDefaultPersonalWorkspace()}
        initialIndustrySolutions={[solution]}
        onSelectProjectDir={props.onSelectProjectDir ?? vi.fn()}
        onProjectsChanged={props.onProjectsChanged ?? vi.fn()}
        onOpenWizard={vi.fn()}
      />
    </I18nProvider>
  );
}

beforeEach(() => {
  (window as unknown as { __WPMMCC_UI_BRIDGE__?: { token: string } }).__WPMMCC_UI_BRIDGE__ = {
    token: "industry-solution-test",
  };
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  delete (window as unknown as { __WPMMCC_UI_BRIDGE__?: unknown }).__WPMMCC_UI_BRIDGE__;
});

describe("D17 industry solution creates source project, workflow app, and separate dependencies", () => {
  it("shows project -> workflow app receipt with separate dependencies and navigation actions", async () => {
    const calls = installDispatch({
      installed_apps: ["fapp_dep_1", "fapp_wf_new"],
      mounted_skills: ["skill_1"],
      warnings: [],
      imported_workflow_id: "wf_sample",
      imported_workflow_version: "1",
      source_project_id: "proj_ind_source",
      source_project_dir: "/tmp/personal/industry-source",
      workflow_application_id: "fapp_wf_new",
      dependency_app_ids: ["fapp_dep_1"],
    });
    const onSelectProjectDir = vi.fn();
    const onProjectsChanged = vi.fn();
    renderTemplates({ onSelectProjectDir, onProjectsChanged });

    const installBtn = await screen.findByTestId("industry-solution-install-btn-sol_ecom_1");
    fireEvent.click(installBtn);
    expect(await screen.findByTestId("industry-solution-create-project-hint")).toBeTruthy();
    const confirm = screen.getByTestId("industry-solution-modal-confirm-btn");
    fireEvent.click(confirm);

    const receipt = await screen.findByTestId("industry-solution-install-receipt");
    expect(receipt.textContent).toContain("Industry source project");
    expect(screen.getByTestId("industry-solution-receipt-source-project").textContent).toContain(
      "proj_ind_source"
    );
    const wfRow = screen.getByTestId("industry-solution-receipt-workflow-app");
    expect(wfRow.textContent).toContain("fapp_wf_new");
    expect(wfRow.textContent).not.toContain("fapp_dep_1");
    const depRow = screen.getByTestId("industry-solution-dependency-apps");
    expect(depRow.textContent).toContain("fapp_dep_1");
    expect(depRow.textContent).not.toContain("fapp_wf_new");
    expect(onProjectsChanged).toHaveBeenCalledTimes(1);

    const installCall = calls.find((c) => c.command === "catalog_industry_solutions_install");
    expect(installCall).toBeTruthy();
    const req = (installCall?.params.req ?? {}) as Record<string, unknown>;
    expect(req.solution_id).toBe("sol_ecom_1");
    expect(req.install_sample_workflow).toBe(true);

    fireEvent.click(screen.getByTestId("industry-solution-open-source-project-btn"));
    expect(onSelectProjectDir).toHaveBeenCalledWith("/tmp/personal/industry-source");
    expect(onProjectsChanged).toHaveBeenCalledTimes(2);

    const navEvents: Array<Record<string, unknown>> = [];
    const listener = (ev: Event) => {
      navEvents.push((ev as CustomEvent<Record<string, unknown>>).detail);
    };
    window.addEventListener("wpmmcc:navigate-global", listener);
    fireEvent.click(screen.getByTestId("industry-solution-open-workflow-app-btn"));
    window.removeEventListener("wpmmcc:navigate-global", listener);
    await waitFor(() =>
      expect(navEvents.some((e) => e.view === "apps" && e.focusId === "fapp_wf_new")).toBe(true)
    );
  });

  it("does not claim a source project for legacy results and does not fire onProjectsChanged", async () => {
    installDispatch({
      installed_apps: [],
      mounted_skills: [],
      warnings: [],
    });
    const onProjectsChanged = vi.fn();
    renderTemplates({ onProjectsChanged });

    fireEvent.click(await screen.findByTestId("industry-solution-install-btn-sol_ecom_1"));
    fireEvent.click(await screen.findByTestId("industry-solution-modal-confirm-btn"));
    await waitFor(() => {
      expect(screen.getByText(/legacy catalog result/i)).toBeTruthy();
    });
    expect(screen.queryByTestId("industry-solution-install-receipt")).toBeNull();
    expect(onProjectsChanged).not.toHaveBeenCalled();
  });

  it("shows pending review receipt without creating project when channel creation review is enabled", async () => {
    installDispatch({
      ok: true,
      approved: false,
      pending_review: true,
      install_status: "pending_review",
      publication: { publication_id: "pub_ind_review_1" },
      project_id: "proj_ind_pending",
      project_name: "Ecommerce Suite",
      installed_apps: [],
      mounted_skills: [],
      warnings: [],
      source_project_id: null,
      source_project_dir: null,
      workflow_application_id: null,
      dependency_app_ids: [],
    });
    const onProjectsChanged = vi.fn();
    renderTemplates({ onProjectsChanged });

    fireEvent.click(await screen.findByTestId("industry-solution-install-btn-sol_ecom_1"));
    fireEvent.click(await screen.findByTestId("industry-solution-modal-confirm-btn"));

    const pendingBanner = await screen.findByTestId("industry-solution-pending-receipt");
    expect(pendingBanner.textContent).toContain("pub_ind_review_1");
    expect(screen.queryByTestId("industry-solution-install-receipt")).toBeNull();
    expect(onProjectsChanged).not.toHaveBeenCalled();

    const navEvents: Array<Record<string, unknown>> = [];
    const listener = (ev: Event) => {
      navEvents.push((ev as CustomEvent<Record<string, unknown>>).detail);
    };
    window.addEventListener("wpmmcc:navigate-global", listener);
    fireEvent.click(screen.getByTestId("industry-solution-open-review-btn"));
    window.removeEventListener("wpmmcc:navigate-global", listener);
    await waitFor(() =>
      expect(navEvents.some((e) => e.view === "channels" && e.subTab === "review")).toBe(true)
    );
  });
});
