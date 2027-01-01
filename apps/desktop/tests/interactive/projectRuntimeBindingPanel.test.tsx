import React from "react";
import { describe, it, expect, vi, afterEach, beforeEach } from "vitest";
import { render, screen, waitFor, cleanup, fireEvent } from "@testing-library/react";
import { I18nProvider } from "../../src/i18n";
import ProjectChannelInfoPanel from "../../src/components/ProjectChannelInfoPanel";
import type { ChannelAwareProjectDto } from "../../src/services/channelAdmin";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  delete (window as unknown as { __WPMMCC_UI_BRIDGE__?: unknown }).__WPMMCC_UI_BRIDGE__;
});

const project = {
  project_id: "proj_local_1",
  name: "Runtime Panel",
  path: "/tmp/runtime-panel",
  status: "developing",
  current_revision: 2,
  base_revision: 2,
  remote_only: false,
  export_allowed: false,
  channel_origin: {
    workspace_id: "org_ws_rt",
    project_id: "proj_channel_rt",
    working_copy: true,
    current_revision: 2,
    base_revision: 2,
  },
} as unknown as ChannelAwareProjectDto;

interface CommandLogEntry {
  command: string;
  params: Record<string, unknown>;
}

function envelope(data: unknown) {
  return {
    ok: true,
    json: async () => ({
      protocol_version: "1.0",
      ok: true,
      command_id: "test",
      project_id: null,
      advisory_warnings: [],
      data,
      error: null,
      meta: {
        duration_ms: 0,
        truncated: false,
        untrusted_log_excerpt: null,
        full_log_path: null,
      },
    }),
  };
}

describe("ProjectChannelInfoPanel runtime candidates and startup", () => {
  beforeEach(() => {
    (window as unknown as { __WPMMCC_UI_BRIDGE__?: { token: string } }).__WPMMCC_UI_BRIDGE__ = {
      token: "runtime-ui-test",
    };
  });

  it("binds an unshared personal container, starts the engine, and reports bound state separately from actual running", async () => {
    let bound = false;
    let running = false;
    const calls: CommandLogEntry[] = [];

    const candidatesData = () => ({
      ok: true,
      context: {
        local_workspace_id: "personal",
        channel_workspace_id: "org_ws_rt",
        channel_project_id: "proj_channel_rt",
        project_revision: 2,
        project_name: "Runtime Panel",
        remote_only: false,
      },
      containers: [
        {
          container_id: "ctr_unshared",
          name: "Personal Engine",
          status: running ? "running" : "stopped",
          recorded_status: running ? "running" : "stopped",
          workspace_id: "personal",
          target_kind: "local",
          runtime_driver: "docker",
          engine_registered: true,
          engine_running: running,
          engine_container_id: "eng_rt_ui",
          runtime_binding_id: bound ? "rb_ui_1" : null,
          runtime_binding_status: bound ? "active" : null,
          runtime_binding_project_id: bound ? "proj_channel_rt" : null,
          runtime_binding_revision: bound ? 2 : null,
          bindable: !bound,
          bind_block_reason: bound ? "runtime_binding_active" : null,
          bound_to_current_project: bound,
        },
      ],
    });

    vi.stubGlobal(
      "fetch",
      vi.fn(async (_url: string, init?: RequestInit) => {
        const body = JSON.parse(String(init?.body ?? "{}")) as {
          request: { command: string; params: Record<string, unknown> };
        };
        const { command, params } = body.request;
        calls.push({ command, params });
        if (command === "fade_workspace_list") {
          return envelope({ workspaces: [] });
        }
        if (command === "fade_channel_runtime_container_candidates") {
          return envelope(candidatesData());
        }
        if (command === "fade_channel_runtime_binding_create") {
          bound = true;
          return envelope({
            ok: true,
            binding: {
              binding_id: "rb_ui_1",
              workspace_id: "org_ws_rt",
              project_id: "proj_channel_rt",
              revision: 2,
              status: "active",
              container_id: "ctr_unshared",
            },
            runtime: {
              container_id: "ctr_unshared",
              engine_registered: true,
              status: "stopped",
              engine_running: false,
              engine_container_id: "eng_rt_ui",
              observed_at: "2026-12-28T00:00:00Z",
              engine_started: false,
              already_running: false,
            },
          });
        }
        if (command === "fade_channel_runtime_binding_start") {
          running = true;
          return envelope({
            ok: true,
            binding: {
              binding_id: "rb_ui_1",
              workspace_id: "org_ws_rt",
              project_id: "proj_channel_rt",
              revision: 2,
              status: "active",
              container_id: "ctr_unshared",
            },
            runtime: {
              container_id: "ctr_unshared",
              engine_registered: true,
              status: "running",
              engine_running: true,
              engine_container_id: "eng_rt_ui",
              observed_at: "2026-12-28T00:00:01Z",
              engine_started: true,
              already_running: false,
            },
          });
        }
        if (command === "fade_channel_runtime_binding_stop") {
          bound = false;
          running = false;
          return envelope({
            ok: true,
            binding: {
              binding_id: "rb_ui_1",
              workspace_id: "org_ws_rt",
              project_id: "proj_channel_rt",
              revision: 2,
              status: "stopped_released",
              container_id: "ctr_unshared",
            },
          });
        }
        throw new Error("unexpected command " + command);
      })
    );

    render(
      <I18nProvider initialLocale="en">
        <ProjectChannelInfoPanel
          projectDir="/tmp/runtime-panel"
          project={project}
          onProjectsChanged={() => undefined}
        />
      </I18nProvider>
    );

    await waitFor(() => {
      expect(screen.getByTestId("project-runtime-binding-state").textContent).toContain("Not bound");
    });
    expect(screen.getByTestId("project-runtime-engine-state").textContent).toContain("Stopped");

    fireEvent.click(screen.getByTestId("project-runtime-binding-create-btn"));
    await waitFor(() => {
      expect(screen.getByTestId("project-runtime-binding-state").textContent).toContain("Bound");
    });
    expect(screen.getByTestId("project-runtime-binding-state").textContent).toContain("active");
    expect(screen.getByTestId("project-runtime-engine-state").textContent).toContain("Stopped");
    expect(screen.getByTestId("project-runtime-binding-info-engine").textContent).toContain("Stopped");

    const createCall = calls.find((c) => c.command === "fade_channel_runtime_binding_create");
    expect(createCall?.params).toMatchObject({
      local_workspace_id: "personal",
      container_id: "ctr_unshared",
      channel_workspace_id: "org_ws_rt",
      channel_project_id: "proj_channel_rt",
    });

    fireEvent.click(screen.getByTestId("project-runtime-binding-start-btn"));
    await waitFor(() => {
      expect(screen.getByTestId("project-runtime-engine-state").textContent).toContain("Running");
    });
    expect(screen.getByTestId("project-runtime-binding-state").textContent).toContain("Bound");
    expect(screen.getByTestId("project-runtime-binding-info-engine").textContent).toContain("Running");
    const startCall = calls.find((c) => c.command === "fade_channel_runtime_binding_start");
    expect(startCall?.params).toEqual({
      local_workspace_id: "personal",
      binding_id: "rb_ui_1",
    });

    fireEvent.click(screen.getByTestId("project-runtime-binding-stop-btn"));
    await waitFor(() => {
      expect(screen.getByTestId("project-runtime-binding-state").textContent).toContain("Not bound");
    });
    await waitFor(() => {
      expect(screen.getByTestId("project-runtime-engine-state").textContent).toContain("Stopped");
    });
  });
});
