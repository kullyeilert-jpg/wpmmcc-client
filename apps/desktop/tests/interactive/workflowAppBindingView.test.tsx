import React from "react";
import { describe, it, expect, vi, afterEach, beforeEach } from "vitest";
import { render, screen, cleanup, fireEvent, waitFor, within } from "@testing-library/react";
import { I18nProvider } from "../../src/i18n";
import WorkflowsView from "../../src/views/WorkflowsView";
import FadeAppsCenterView from "../../src/views/FadeAppsCenterView";
import { createDefaultPersonalWorkspace } from "../../src/controllers/fadeWorkspaceController";
import * as bridge from "../../src/services/bridge";

if (typeof globalThis.ResizeObserver === "undefined") {
  globalThis.ResizeObserver = class ResizeObserver {
    observe() {}
    unobserve() {}
    disconnect() {}
  };
}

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

function def(workflowId: string, workspaceId: string, label: string) {
  return {
    schema_version: 1,
    workflow_id: workflowId,
    workspace_id: workspaceId,
    name: `Workflow ${workflowId}`,
    description: "",
    nodes: [
      {
        node_id: `${workflowId}_node`,
        kind: "agent",
        label,
        position_x: 100,
        position_y: 100,
        config: { agent_id: "claude-code", prompt: "do work" },
        timeout_secs: 30,
        retry_count: 0,
      },
    ],
    edges: [],
    triggers: [
      {
        trigger_id: "trg_manual",
        kind: "trigger_manual",
        enabled: true,
        cron_expr: null,
        webhook_path: null,
      },
    ],
    updated_at: "2026-01-01T00:00:00Z",
  };
}

function makeRun(runId: string, workflowId: string, revisionId: string) {
  return {
    run_id: runId,
    workflow_id: workflowId,
    workspace_id: "ws_test",
    status: "succeeded",
    trigger_kind: "manual",
    revision_id: revisionId,
    started_at: "2026-01-01T00:00:00Z",
    finished_at: "2026-01-01T00:00:01Z",
    output: { ok: true },
  };
}

function workflowApp(appId: string, name: string, workflowId: string, version: string | null) {
  return {
    app_id: appId,
    name,
    app_type: "workflow_app",
    origin_kind: "workflow_app",
    workspace_id: "ws_test",
    source_project_id: "proj_ind_source",
    source_project_root_path: "/tmp/projects/industry-source",
    workflow_app_spec: {
      workflow_id: workflowId,
      workflow_version: version,
      trigger_mode: "manual",
      target_execution_host: "local",
      entrypoint: `workflow://${workflowId}`,
    },
    envelope: { display_name: name },
  };
}

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  delete (window as unknown as { __WPMMCC_UI_BRIDGE__?: unknown }).__WPMMCC_UI_BRIDGE__;
});

function installDispatch(options: {
  workspaceId: string;
  apps: Array<Record<string, unknown>>;
}) {
  const calls: Call[] = [];
  const defs: Record<string, { latest: ReturnType<typeof def>; v1: ReturnType<typeof def> }> = {
    wf_child_a: {
      latest: { ...def("wf_child_a", options.workspaceId, "A-latest node") },
      v1: { ...def("wf_child_a", options.workspaceId, "A-v1 node") },
    },
    wf_child_b: {
      latest: { ...def("wf_child_b", options.workspaceId, "B-latest node") },
      v1: { ...def("wf_child_b", options.workspaceId, "B-v1 node") },
    },
    wf_other: {
      latest: { ...def("wf_other", options.workspaceId, "OTHER-should-not-mix node") },
      v1: { ...def("wf_other", options.workspaceId, "OTHER-v1 node") },
    },
  };
  vi.spyOn(bridge, "dispatch").mockImplementation(async (_dir, req) => {
    const { command, params } = req as unknown as {
      command: string;
      params?: Record<string, unknown>;
    };
    const safeParams = params ?? {};
    calls.push({ command, params: safeParams });
    if (command === "workflow_list") {
      return ok({
        workflows: [
          defs.wf_child_a.latest,
          defs.wf_child_b.latest,
          defs.wf_other.latest,
        ],
        runs: [makeRun("run_generic_list", "wf_other", "rev_other")],
      });
    }
    if (command === "workflow_get") {
      const wfId = String(safeParams.workflow_id ?? "");
      const entry = defs[wfId];
      if (!entry) {
        return {
          ok: false,
          command_id: "mock",
          data: null,
          error: { code: "WORKFLOW_NOT_FOUND", message: "not found", hint: null, retryable: false },
          meta: { duration_ms: 1 },
        } as never;
      }
      return ok({
        workflow: entry.latest,
        revision_id: wfId === "wf_child_a" ? "rev_a_2" : wfId === "wf_child_b" ? "rev_b_2" : "rev_other_2",
        published_revision_id: wfId === "wf_child_a" ? "rev_a_2" : "rev_b_2",
        revisions: [
          {
            revision_number: 1,
            revision_id: wfId === "wf_child_a" ? "rev_a_1" : wfId === "wf_child_b" ? "rev_b_1" : "rev_other_1",
            definition_sha256: "sha_v1",
            definition: entry.v1,
            created_at: "2026-01-01T00:00:00Z",
          },
          {
            revision_number: 2,
            revision_id: wfId === "wf_child_a" ? "rev_a_2" : wfId === "wf_child_b" ? "rev_b_2" : "rev_other_2",
            definition_sha256: "sha_v2",
            definition: entry.latest,
            created_at: "2026-01-02T00:00:00Z",
          },
        ],
        runs: [
          makeRun(
            wfId === "wf_child_a" ? "run_hist_a" : wfId === "wf_child_b" ? "run_hist_b" : "run_hist_other",
            wfId,
            wfId === "wf_child_a" ? "rev_a_1" : wfId === "wf_child_b" ? "rev_b_1" : "rev_other_1"
          ),
        ],
        has_more: false,
        next_offset: null,
      });
    }
    if (command === "workflow_trigger") {
      return ok({
        run: {
          run_id: `run_new_${String(safeParams.workflow_id)}`,
          workflow_id: safeParams.workflow_id,
          workspace_id: options.workspaceId,
          status: "running",
          trigger_kind: "manual",
        },
      });
    }
    if (command === "fade_app_list") {
      return ok({
        workspace_id: options.workspaceId,
        remote_targets_available: false,
        remote_targets: [],
        applications: options.apps,
        releases: [],
        deployments: [],
        backups: [],
        retained_app_data: [],
      });
    }
    return ok({ workflows: [], runs: [], configs: [], servers: [], agents: [], items: [] });
  });
  return calls;
}

beforeEach(() => {
  (window as unknown as { __WPMMCC_UI_BRIDGE__?: { token: string } }).__WPMMCC_UI_BRIDGE__ = {
    token: "workflow-app-test",
  };
});

describe("D18 workflow app opens bound workflow and version", () => {
  it("loads bound workflow version, pins run revision, shows history, and keeps two apps isolated", async () => {
    const workspace = createDefaultPersonalWorkspace();
    const apps = [
      workflowApp("fapp_wf_a", "App A", "wf_child_a", "1"),
      workflowApp("fapp_wf_b", "App B", "wf_child_b", "1"),
    ];
    const calls = installDispatch({ workspaceId: workspace.workspace_id, apps });

    const first = render(
      <I18nProvider initialLocale="en">
        <WorkflowsView
          activeWorkspace={workspace}
          refreshToken={0}
          workflowApp={{
            app_id: "fapp_wf_a",
            name: "App A",
            workflow_id: "wf_child_a",
            workflow_version: "1",
            source_project_id: "proj_ind_source",
          }}
        />
      </I18nProvider>
    );

    const banner = await screen.findByTestId("wf-bound-workflow-app-banner");
    expect(banner.textContent).toContain("App A");
    expect(banner.textContent).toContain("wf_child_a");
    expect(banner.textContent).toContain("1");
    await waitFor(() =>
      expect(screen.getByTestId("wf-bound-revision-id").textContent).toContain("rev_a_1")
    );
    expect(await screen.findByText("A-v1 node")).toBeTruthy();
    expect(screen.queryByText("A-latest node")).toBeNull();
    expect(screen.queryByText("OTHER-should-not-mix node")).toBeNull();
    expect(
      calls.some(
        (c) =>
          c.command === "workflow_get" &&
          c.params.workflow_id === "wf_child_a" &&
          c.params.workspace_id === workspace.workspace_id
      )
    ).toBe(true);
    expect(await screen.findByTestId("wf-run-history-item-run_hist_a")).toBeTruthy();
    expect(screen.queryByTestId("wf-run-history-item-run_generic_list")).toBeNull();

    fireEvent.click(screen.getByTestId("wf-run-btn"));
    await waitFor(() => {
      const trigger = calls.find((c) => c.command === "workflow_trigger");
      expect(trigger).toBeTruthy();
      expect(trigger?.params.workflow_id).toBe("wf_child_a");
      const inputs = trigger?.params.inputs as Record<string, unknown>;
      expect(inputs.__async).toBe(true);
      expect(inputs.__revision_id).toBe("rev_a_1");
    });
    first.unmount();

    const callsB: Call[] = [];
    vi.restoreAllMocks();
    vi.spyOn(bridge, "dispatch").mockImplementation(async (_dir, req) => {
      const { command, params } = req as unknown as {
        command: string;
        params?: Record<string, unknown>;
      };
      const safeParams = params ?? {};
      callsB.push({ command, params: safeParams });
      if (command === "workflow_list") {
        return ok({
          workflows: [
            def("wf_child_a", workspace.workspace_id, "A-latest node"),
            def("wf_other", workspace.workspace_id, "OTHER-should-not-mix node"),
          ],
          runs: [],
        });
      }
      if (command === "workflow_get") {
        expect(safeParams.workflow_id).toBe("wf_child_b");
        return ok({
          workflow: def("wf_child_b", workspace.workspace_id, "B-latest node"),
          revision_id: "rev_b_2",
          published_revision_id: "rev_b_2",
          revisions: [
            {
              revision_number: 1,
              revision_id: "rev_b_1",
              definition_sha256: "sha_b1",
              definition: def("wf_child_b", workspace.workspace_id, "B-v1 node"),
            },
            {
              revision_number: 2,
              revision_id: "rev_b_2",
              definition_sha256: "sha_b2",
              definition: def("wf_child_b", workspace.workspace_id, "B-latest node"),
            },
          ],
          runs: [makeRun("run_hist_b", "wf_child_b", "rev_b_1")],
        });
      }
      if (command === "workflow_trigger") {
        return ok({
          run: {
            run_id: "run_new_b",
            workflow_id: "wf_child_b",
            workspace_id: workspace.workspace_id,
            status: "running",
            trigger_kind: "manual",
          },
        });
      }
      if (command === "fade_app_list") {
        return ok({
          workspace_id: workspace.workspace_id,
          remote_targets_available: false,
          remote_targets: [],
          applications: apps,
          releases: [],
          deployments: [],
          backups: [],
          retained_app_data: [],
        });
      }
      return ok({ workflows: [], runs: [], configs: [], servers: [], agents: [], items: [] });
    });

    render(
      <I18nProvider initialLocale="en">
        <WorkflowsView
          activeWorkspace={workspace}
          refreshToken={0}
          workflowApp={{
            app_id: "fapp_wf_b",
            name: "App B",
            workflow_id: "wf_child_b",
            workflow_version: "1",
            source_project_id: "proj_ind_source",
          }}
        />
      </I18nProvider>
    );
    expect(await screen.findByText("B-v1 node")).toBeTruthy();
    expect(screen.queryByText("B-latest node")).toBeNull();
    expect(screen.queryByText("A-v1 node")).toBeNull();
    expect(await screen.findByTestId("wf-run-history-item-run_hist_b")).toBeTruthy();
    fireEvent.click(screen.getByTestId("wf-run-btn"));
    await waitFor(() => {
      const trigger = callsB.find((c) => c.command === "workflow_trigger");
      expect(trigger).toBeTruthy();
      expect(trigger?.params.workflow_id).toBe("wf_child_b");
      expect((trigger?.params.inputs as Record<string, unknown>).__revision_id).toBe("rev_b_1");
    });
  });

  it("fails closed when bound version does not exist without falling back to latest or another workflow", async () => {
    const workspace = createDefaultPersonalWorkspace();
    const calls = installDispatch({ workspaceId: workspace.workspace_id, apps: [] });
    render(
      <I18nProvider initialLocale="en">
        <WorkflowsView
          activeWorkspace={workspace}
          refreshToken={0}
          workflowApp={{
            app_id: "fapp_wf_a",
            name: "App A",
            workflow_id: "wf_child_a",
            workflow_version: "99",
          }}
        />
      </I18nProvider>
    );
    const errorBox = await screen.findByTestId("wf-bound-workflow-error");
    expect(errorBox.textContent).toContain("99");
    expect(errorBox.textContent).toContain("wf_child_a");
    expect(screen.queryByText("A-latest node")).toBeNull();
    expect(screen.queryByText("OTHER-should-not-mix node")).toBeNull();
    expect((screen.getByTestId("wf-run-btn") as HTMLButtonElement).disabled).toBe(true);
    expect(calls.some((c) => c.command === "workflow_trigger")).toBe(false);
  });

  it("palette maps workflow apps to app_workflow_app instead of app_container with bound spec config", async () => {
    const workspace = createDefaultPersonalWorkspace();
    const wfApp = workflowApp("fapp_wf_a", "App A", "wf_child_a", "1");
    const calls = installDispatch({ workspaceId: workspace.workspace_id, apps: [wfApp] });
    render(
      <I18nProvider initialLocale="en">
        <WorkflowsView activeWorkspace={workspace} refreshToken={0} />
      </I18nProvider>
    );
    const paletteBtn = await screen.findByTestId("wf-palette-app-fapp_wf_a");
    fireEvent.click(paletteBtn);
    const select = (await screen.findByTestId(
      "wf-inspector-workflow-app-select"
    )) as HTMLSelectElement;
    expect(select.value).toBe("fapp_wf_a");
    const binding = await screen.findByTestId("wf-inspector-workflow-app-binding");
    expect(binding.textContent).toContain("wf_child_a");
    expect(binding.textContent).toContain("1");
    expect(screen.queryByTestId("wf-inspector-container-select")).toBeNull();

    fireEvent.click(screen.getByTestId("wf-save-btn"));
    await waitFor(() => expect(calls.some((c) => c.command === "workflow_save")).toBe(true));
    const saveCall = calls.find((c) => c.command === "workflow_save");
    const definition = saveCall?.params.definition as {
      nodes: Array<{ kind: string; config: Record<string, unknown> }>;
    };
    const node = definition.nodes.find((n) => n.kind === "app_workflow_app");
    expect(node).toBeTruthy();
    expect(node?.config.app_id).toBe("fapp_wf_a");
    expect(node?.config.workflow_id).toBe("wf_child_a");
    expect(node?.config.workflow_version).toBe("1");
  });

  it("FadeAppsCenter opens bound workflow context from the workflow app card and opens its source project", async () => {
    const workspace = createDefaultPersonalWorkspace();
    const wfApp = workflowApp("fapp_wf_a", "App A", "wf_child_a", "1");
    installDispatch({ workspaceId: workspace.workspace_id, apps: [wfApp] });
    const onOpenProjectDir = vi.fn();
    render(
      <I18nProvider initialLocale="en">
        <FadeAppsCenterView
          activeWorkspace={workspace}
          refreshToken={0}
          onOpenProjectDir={onOpenProjectDir}
          projects={[]}
        />
      </I18nProvider>
    );
    const openWorkflowBtn = await screen.findByTestId("fade-app-open-workflow-btn-fapp_wf_a");
    fireEvent.click(openWorkflowBtn);
    expect(await screen.findByTestId("fade-apps-workflows-section")).toBeTruthy();
    expect(await screen.findByTestId("wf-bound-workflow-app-banner")).toBeTruthy();
    expect(await screen.findByText("A-v1 node")).toBeTruthy();

    const openSourceBtn = screen.getByTestId("fade-app-open-source-btn-fapp_wf_a");
    fireEvent.click(openSourceBtn);
    expect(onOpenProjectDir).toHaveBeenCalledWith("/tmp/projects/industry-source");
  });

  it("FadeAppsCenter focusId from receipt navigation opens the focused workflow app bound workflow automatically", async () => {
    const workspace = createDefaultPersonalWorkspace();
    const apps = [
      workflowApp("fapp_wf_other", "Other App", "wf_other", "1"),
      workflowApp("fapp_wf_a", "App A", "wf_child_a", "1"),
    ];
    installDispatch({ workspaceId: workspace.workspace_id, apps });
    render(
      <I18nProvider initialLocale="en">
        <FadeAppsCenterView
          activeWorkspace={workspace}
          refreshToken={0}
          focusId="fapp_wf_a"
          onOpenProjectDir={vi.fn()}
          projects={[]}
        />
      </I18nProvider>
    );
    expect(await screen.findByTestId("fade-apps-workflows-section")).toBeTruthy();
    expect(await screen.findByTestId("wf-bound-workflow-app-banner")).toBeTruthy();
    expect(await screen.findByText("A-v1 node")).toBeTruthy();
    expect(screen.queryByText("OTHER-should-not-mix node")).toBeNull();
  });

  it("T3-6 (REQ-16): multi-workflow apps require explicit selection (never auto-select index 0) and honor manage/run button split", async () => {
    const workspace = createDefaultPersonalWorkspace();
    const apps = [
      workflowApp("fapp_wf_a", "App A", "wf_child_a", "1"),
      workflowApp("fapp_wf_b", "App B", "wf_child_b", "1"),
    ];
    installDispatch({ workspaceId: workspace.workspace_id, apps });

    // 1. Multiple workflow apps -> clicking workflow_app filter MUST show multi-picker, NOT auto-open App A!
    const multi = render(
      <I18nProvider initialLocale="en">
        <FadeAppsCenterView
          activeWorkspace={workspace}
          refreshToken={0}
          onOpenProjectDir={vi.fn()}
          projects={[]}
        />
      </I18nProvider>
    );
    await screen.findByTestId("fade-app-open-workflow-btn-fapp_wf_a");
    fireEvent.click(screen.getByTestId("fade-apps-filter-workflow_app"));
    expect(await screen.findByTestId("fade-apps-workflow-app-multi-picker")).toBeTruthy();
    expect(screen.queryByTestId("wf-bound-workflow-app-banner")).toBeNull();

    // User explicitly picks App B -> now opens App B, and Back-to-Source-Workflow unbinds back to wf_child_b!
    fireEvent.click(screen.getByTestId("fade-apps-workflow-app-pick-fapp_wf_b"));
    expect(await screen.findByTestId("wf-bound-workflow-app-banner")).toBeTruthy();
    expect(await screen.findByText("B-v1 node")).toBeTruthy();
    fireEvent.click(screen.getByTestId("wf-bound-open-source-workflow-btn"));
    await waitFor(() =>
      expect(screen.queryByTestId("wf-bound-workflow-app-banner")).toBeNull()
    );
    multi.unmount();

    // 2. Run-only member in Org workspace sees Run button and NEVER sees Save/Create/Publish buttons.
    const orgWs = {
      ...workspace,
      workspace_id: "org_ws_t36",
      workspace_type: "organization" as const,
      display_name: "Org T36",
    };
    const runOnly = render(
      <I18nProvider initialLocale="en">
        <WorkflowsView
          activeWorkspace={orgWs}
          refreshToken={0}
          memberGrant={{ effective_actions: ["workflow_run"] }}
        />
      </I18nProvider>
    );
    expect(await screen.findByTestId("wf-run-btn")).toBeTruthy();
    expect(screen.queryByTestId("wf-save-btn")).toBeNull();
    expect(screen.queryByTestId("wf-create-btn")).toBeNull();
    expect(screen.queryByTestId("wf-publish-app-btn")).toBeNull();
    runOnly.unmount();

    // 3. Manage-only member in Org workspace sees Save/Publish buttons and NEVER sees Run button.
    render(
      <I18nProvider initialLocale="en">
        <WorkflowsView
          activeWorkspace={orgWs}
          refreshToken={0}
          memberGrant={{ effective_actions: ["workflow_manage"] }}
        />
      </I18nProvider>
    );
    expect(await screen.findByTestId("wf-save-btn")).toBeTruthy();
    expect(screen.queryByTestId("wf-run-btn")).toBeNull();
  });
});
