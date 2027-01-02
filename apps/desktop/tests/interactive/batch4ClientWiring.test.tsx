import React from "react";
import { describe, it, expect, vi, afterEach, beforeEach } from "vitest";
import { render, screen, cleanup, fireEvent, waitFor } from "@testing-library/react";
import { I18nProvider } from "../../src/i18n";
import AgentsView from "../../src/views/AgentsView";
import FadeAppsCenterView from "../../src/views/FadeAppsCenterView";
import MachineView from "../../src/views/MachineView";
import WorkflowsView from "../../src/views/WorkflowsView";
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

beforeEach(() => {
  (window as unknown as { __WPMMCC_UI_BRIDGE__?: { token: string } }).__WPMMCC_UI_BRIDGE__ = {
    token: "batch4-ui-test",
  };
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  delete (window as unknown as { __WPMMCC_UI_BRIDGE__?: unknown }).__WPMMCC_UI_BRIDGE__;
});

describe("Batch 4 Client Wiring & UX02", () => {
  it("UX02: preserves MCP diff preview across refreshToken bumps and clears only on selectedAgent change", async () => {
    vi.spyOn(bridge, "listAgentRuns").mockResolvedValue([]);
    vi.spyOn(bridge, "dispatch").mockImplementation(async (_dir, req) => {
      const { command, params } = req as unknown as {
        command: string;
        params?: Record<string, unknown>;
      };
      if (command === "agent_inventory_list") {
        return ok({
          ok: true,
          schema_version: "1.1",
          agents: [
            {
              id: "claude-code",
              name: "Claude Code",
              region: "global",
              kind: "cli",
              detected: true,
              status: "connected_healthy",
              config_dirs: ["/home/demo/.claude"],
              mcp_config_path: "/home/demo/.claude.json",
              mcp_format: "json",
              mcp_root_key: "mcpServers",
              mcp_scope: "global_and_project",
              capabilities: {
                mcp_read: true,
                mcp_write: true,
                plugins: true,
                skills: true,
                sessions_list: true,
                sessions_cleanup: true,
                open_dir: true,
              },
              plugin_dirs: ["/home/demo/.claude/plugins"],
              skills_root: "/home/demo/.claude/skills",
              session_layout: "jsonl_files",
              session_roots: ["/home/demo/.claude/projects"],
            },
            {
              id: "codex",
              name: "Codex",
              region: "global",
              kind: "cli",
              detected: true,
              status: "installed_not_connected",
              config_dirs: ["/home/demo/.codex"],
              mcp_config_path: "/home/demo/.codex/config.toml",
              mcp_format: "toml",
              mcp_root_key: "mcp_servers",
              mcp_scope: "global_and_project",
              capabilities: {
                mcp_read: true,
                mcp_write: true,
                plugins: false,
                skills: true,
                sessions_list: false,
                sessions_cleanup: false,
                open_dir: true,
              },
              plugin_dirs: [],
              skills_root: "/home/demo/.codex/skills",
              session_layout: "unsupported",
              session_roots: [],
            },
          ],
        });
      }
      if (command === "agent_mcp_list") {
        return ok({
          agent_id: params?.agent_id ?? "claude-code",
          scope: "global",
          config_path: "/home/demo/.claude.json",
          exists: true,
          format: "json",
          root_key: "mcpServers",
          writable: true,
          servers: [],
        });
      }
      if (command === "agent_mcp_upsert") {
        return ok({
          agent_id: params?.agent_id ?? "claude-code",
          scope: "global",
          config_path: "/home/demo/.claude.json",
          server_key: params?.server_key ?? "linear",
          preview_only: Boolean(params?.preview_only),
          applied: !params?.preview_only,
          backup_created: false,
          diff_preview: '+ "linear": { "url": "https://mcp.linear.app/sse" }',
        });
      }
      return ok({ ok: true, items: [], plugins: [], skills: [], sessions: [] });
    });

    const { rerender } = render(
      <I18nProvider initialLocale="en">
        <AgentsView projectDir="" refreshToken={0} />
      </I18nProvider>
    );

    fireEvent.click(await screen.findByTestId("agent-v11-tab-mcp"));
    fireEvent.change(await screen.findByTestId("agent-mcp-key-input"), {
      target: { value: "linear" },
    });
    fireEvent.change(screen.getByTestId("agent-mcp-url-input"), {
      target: { value: "https://mcp.linear.app/sse" },
    });
    fireEvent.click(screen.getByTestId("agent-mcp-preview-btn"));
    expect(await screen.findByTestId("agent-mcp-diff-preview")).toBeTruthy();

    rerender(
      <I18nProvider initialLocale="en">
        <AgentsView projectDir="" refreshToken={1} />
      </I18nProvider>
    );

    await waitFor(() => {
      expect(screen.queryByTestId("agent-mcp-diff-preview")).not.toBeNull();
    });

    fireEvent.click(screen.getByTestId("agent-adapter-card-codex"));
    await waitFor(() => {
      expect(screen.queryByTestId("agent-mcp-diff-preview")).toBeNull();
    });
  });

  it("AgentsView: invalidates MCP diff preview on post-preview field edits and completes confirm-apply lossless reload", async () => {
    const calls: Call[] = [];
    let currentUrl = "https://initial.example/mcp";
    vi.spyOn(bridge, "listAgentRuns").mockResolvedValue([]);
    vi.spyOn(bridge, "dispatch").mockImplementation(async (_dir, req) => {
      const { command, params } = req as unknown as {
        command: string;
        params?: Record<string, unknown>;
      };
      calls.push({ command, params: params ?? {} });
      if (command === "agent_inventory_list") {
        return ok({
          ok: true,
          schema_version: "1.1",
          agents: [
            {
              id: "claude-code",
              name: "Claude Code",
              region: "global",
              kind: "cli",
              detected: true,
              status: "ready",
              config_dirs: ["/home/demo/.claude"],
              mcp_config_path: "/home/demo/.claude.json",
              mcp_format: "jsonc",
              mcp_root_key: "mcpServers",
              mcp_scope: "global_and_project",
              capabilities: {
                mcp_read: true,
                mcp_write: true,
                plugins: true,
                skills: true,
                sessions_list: true,
                sessions_cleanup: true,
                open_dir: true,
              },
              plugin_dirs: [],
              skills_root: "/home/demo/.claude/skills",
              session_layout: "jsonl_files",
              session_roots: [],
            },
          ],
        });
      }
      if (command === "agent_mcp_list") {
        return ok({
          agent_id: "claude-code",
          scope: "global",
          config_path: "/home/demo/.claude.json",
          exists: true,
          format: "jsonc",
          root_key: "mcpServers",
          writable: true,
          file_sha256: "sha_lossless_1",
          servers: [
            {
              server_key: "existing",
              transport: "http",
              command: null,
              args: [],
              url: currentUrl,
              env: { TOKEN: "******" },
              headers: { "X-Extra": "keep" },
              enabled: true,
              redacted_keys: ["env.TOKEN"],
              is_wpmmcc_managed: true,
            },
          ],
        });
      }
      if (command === "agent_mcp_upsert") {
        if (!params?.preview_only && typeof params?.url === "string") {
          currentUrl = params.url;
        }
        return ok({
          agent_id: "claude-code",
          scope: "global",
          config_path: "/home/demo/.claude.json",
          server_key: params?.server_key ?? "existing",
          preview_only: Boolean(params?.preview_only),
          applied: !params?.preview_only,
          backup_created: !params?.preview_only,
          file_sha256: "sha_lossless_1",
          diff_preview: `+ url = ${String(params?.url ?? currentUrl)}`,
        });
      }
      return ok({ ok: true, items: [] });
    });

    render(
      <I18nProvider initialLocale="en">
        <AgentsView projectDir="" refreshToken={0} />
      </I18nProvider>
    );

    fireEvent.click(await screen.findByTestId("agent-v11-tab-mcp"));
    fireEvent.click(await screen.findByTestId("agent-mcp-edit-existing"));
    fireEvent.change(screen.getByTestId("agent-mcp-url-input"), {
      target: { value: "https://edited-1.example/mcp" },
    });
    fireEvent.click(screen.getByTestId("agent-mcp-preview-btn"));
    expect(await screen.findByTestId("agent-mcp-diff-preview")).toBeTruthy();

    // Post-preview edit MUST invalidate stale diff preview
    fireEvent.change(screen.getByTestId("agent-mcp-url-input"), {
      target: { value: "https://edited-2.example/mcp" },
    });
    await waitFor(() => {
      expect(screen.queryByTestId("agent-mcp-diff-preview")).toBeNull();
      expect(screen.queryByTestId("agent-mcp-confirm-apply-btn")).toBeNull();
    });

    // Re-preview & confirm-apply -> lossless reload preserves headers & updates URL
    fireEvent.click(screen.getByTestId("agent-mcp-preview-btn"));
    const confirmBtn = await screen.findByTestId("agent-mcp-confirm-apply-btn");
    fireEvent.click(confirmBtn);

    await waitFor(() => {
      expect(
        calls.some(
          (c) =>
            c.command === "agent_mcp_upsert" &&
            c.params.preview_only === false &&
            c.params.url === "https://edited-2.example/mcp" &&
            c.params.expected_sha256 === "sha_lossless_1"
        )
      ).toBe(true);
    });
    expect(await screen.findByTestId("agent-mcp-row-existing")).toBeTruthy();
  });

  it("WorkflowsView (ta2_failed_wf_race): decouples workflow_list from slow host probes and preserves newly created blank draft across slow probe completion", async () => {
    const calls: Call[] = [];
    const ws = createDefaultPersonalWorkspace();
    let resolveSlowTools: ((v: unknown) => void) | null = null;
    let resolveSlowHw: ((v: unknown) => void) | null = null;
    let resolveSlowWfList: ((v: unknown) => void) | null = null;

    vi.spyOn(bridge, "runHardwareDoctor").mockImplementation(
      () =>
        new Promise((resolve) => {
          resolveSlowHw = resolve;
        }) as never
    );

    vi.spyOn(bridge, "dispatch").mockImplementation(async (_dir, req) => {
      const { command, params } = req as unknown as {
        command: string;
        params?: Record<string, unknown>;
      };
      calls.push({ command, params: params ?? {} });
      if (command === "workflow_list") {
        return (await new Promise((resolve) => {
          resolveSlowWfList = resolve;
        })) as never;
      }
      if (command === "agent_tools_probe") {
        return (await new Promise((resolve) => {
          resolveSlowTools = resolve;
        })) as never;
      }
      if (command === "workflow_save") {
        const def = (params?.definition ?? {}) as Record<string, unknown>;
        return ok({ definition: def });
      }
      return ok({
        applications: [],
        releases: [],
        deployments: [],
        backups: [],
        retained_app_data: [],
        connections: [],
        servers: [],
        adapters: [],
        items: [],
        org_templates: [],
        configs: [],
      });
    });

    render(
      <I18nProvider initialLocale="en">
        <WorkflowsView activeWorkspace={ws} refreshToken={0} />
      </I18nProvider>
    );

    // Immediately create blank workflow BEFORE slow workflow_list, agent_tools_probe, and runHardwareDoctor resolve!
    const createBtn = await screen.findByTestId("wf-create-btn");
    fireEvent.click(createBtn);

    const saveBtn = await screen.findByTestId("wf-save-btn");
    expect((saveBtn as HTMLButtonElement).disabled).toBe(false);

    // Now resolve slow workflow_list with stale/empty list + resolve slow host probes -> must NOT clobber draft!
    resolveSlowWfList?.(
      ok({
        workflows: [
          {
            schema_version: 1,
            workflow_id: "wf_existing_1",
            workspace_id: ws.workspace_id,
            name: "Existing Stale",
            description: "",
            nodes: [],
            edges: [],
            triggers: [],
            created_at: "2026-01-01T00:00:00Z",
            updated_at: "2026-01-01T00:00:00Z",
          },
        ],
        runs: [],
        capabilities: { can_manage: true, can_run: true },
      })
    );
    resolveSlowTools?.(ok({ tools: [] }));
    resolveSlowHw?.({ cpu_cores: 8, ram_total_mb: 16384, tools: [] });

    // Trigger save on the newly created blank draft -> workflow_save MUST dispatch cleanly!
    fireEvent.click(saveBtn);
    await waitFor(() => {
      const saveCall = calls.find((c) => c.command === "workflow_save");
      expect(saveCall).toBeTruthy();
      const savedDef = saveCall?.params.definition as { workflow_id?: string } | undefined;
      expect(savedDef?.workflow_id).not.toBe("wf_existing_1");
    });
  });

  it("WorkflowsView (b12_wf_save_run_race): stale workflow_list from mount or refreshToken never disables wf-publish-app-btn after save nor wipes wf-run-history-item-* after Save & Run", async () => {
    const ws = createDefaultPersonalWorkspace();
    const listResolvers: Array<(v: unknown) => void> = [];
    let savedWorkflowId = "";
    let triggeredRunId = "";

    vi.spyOn(bridge, "runHardwareDoctor").mockResolvedValue({
      cpu_cores: 8,
      ram_total_mb: 16384,
      tools: [],
    } as never);

    vi.spyOn(bridge, "dispatch").mockImplementation(async (_dir, req) => {
      const { command, params } = req as unknown as {
        command: string;
        params?: Record<string, unknown>;
      };
      if (command === "workflow_list") {
        return (await new Promise((resolve) => {
          listResolvers.push(resolve);
        })) as never;
      }
      if (command === "workflow_save") {
        const def = (params?.definition ?? {}) as Record<string, unknown>;
        savedWorkflowId = String(def.workflow_id ?? "wf_saved");
        return ok({
          workflow: def,
          revision_id: "rev_1",
          published_revision_id: "rev_1",
          definition_sha256: "sha_1",
        });
      }
      if (command === "workflow_trigger") {
        triggeredRunId = "wfrun_b12_race_1";
        return ok({
          run: {
            run_id: triggeredRunId,
            workflow_id: savedWorkflowId,
            workspace_id: ws.workspace_id,
            status: "succeeded",
            trigger_kind: "manual",
            started_at: "2027-01-02T00:00:00Z",
            finished_at: "2027-01-02T00:00:01Z",
            node_logs: [],
          },
          revision_id: "rev_1",
        });
      }
      return ok({
        applications: [],
        releases: [],
        deployments: [],
        backups: [],
        retained_app_data: [],
        connections: [],
        servers: [],
        adapters: [],
        items: [],
        org_templates: [],
        configs: [],
        tools: [],
      });
    });

    const { rerender } = render(
      <I18nProvider initialLocale="en">
        <WorkflowsView activeWorkspace={ws} refreshToken={0} />
      </I18nProvider>
    );

    // 1. Mount launched workflow_list #0 (still pending). Create blank draft, fill name, click Save!
    fireEvent.click(await screen.findByTestId("wf-create-btn"));
    const nameInput = await screen.findByTestId("wf-name-input");
    fireEvent.change(nameInput, { target: { value: "QA Closure Workflow" } });
    fireEvent.click(await screen.findByTestId("wf-save-btn"));

    const publishBtn = (await screen.findByTestId("wf-publish-app-btn")) as HTMLButtonElement;
    await waitFor(() => {
      expect(publishBtn.disabled).toBe(false);
    });

    // Resolve stale workflow_list #0 AFTER save completed -> wf-publish-app-btn MUST remain enabled!
    expect(listResolvers.length).toBeGreaterThanOrEqual(1);
    listResolvers[0]?.(
      ok({
        workflows: [],
        runs: [],
        capabilities: { can_manage: true, can_run: true },
      })
    );
    await waitFor(() => {
      expect((screen.getByTestId("wf-publish-app-btn") as HTMLButtonElement).disabled).toBe(false);
    });

    // 2. Edit name -> dirty -> click Run -> Save & Run while refreshToken bumps workflow_list #1 before trigger finishes!
    fireEvent.change(screen.getByTestId("wf-name-input"), {
      target: { value: "QA Closure Workflow Edited" },
    });
    rerender(
      <I18nProvider initialLocale="en">
        <WorkflowsView activeWorkspace={ws} refreshToken={1} />
      </I18nProvider>
    );
    await waitFor(() => {
      expect(listResolvers.length).toBeGreaterThanOrEqual(2);
    });

    fireEvent.click(screen.getByTestId("wf-run-btn"));
    fireEvent.click(await screen.findByTestId("wf-run-save-and-run-btn"));

    await waitFor(() => {
      expect(screen.queryByTestId("wf-run-unsaved-modal")).toBeNull();
      expect(screen.getByTestId(`wf-run-history-item-${triggeredRunId}`)).toBeTruthy();
    });

    // Now resolve stale workflow_list #1 (which saw runs: [] before trigger!) -> MUST NOT wipe wf-run-history-item-*!
    listResolvers[1]?.(
      ok({
        workflows: [],
        runs: [],
        capabilities: { can_manage: true, can_run: true },
      })
    );
    await waitFor(() => {
      expect(screen.getByTestId(`wf-run-history-item-${triggeredRunId}`)).toBeTruthy();
      expect((screen.getByTestId("wf-publish-app-btn") as HTMLButtonElement).disabled).toBe(false);
    });
  });

  it("REQ-38: MachineView wires image preflight, pull progress/digest verify, and cooperative cancel", async () => {
    const calls: Call[] = [];
    let releaseSlowPull: (() => void) | null = null;
    let pullAttempt = 0;
    let cancelAttempt = 0;

    vi.spyOn(bridge, "dispatch").mockImplementation(async (_dir, req) => {
      const { command, params } = req as unknown as {
        command: string;
        params?: Record<string, unknown>;
      };
      calls.push({ command, params: params ?? {} });

      if (command === "container_capabilities_list") {
        return ok({ ok: true, schema_version: "1.0", capabilities: [] });
      }
      if (command === "container_images_list") {
        return ok({
          engine: "docker",
          engine_available: true,
          images: [],
          total_images: 0,
          dangling_count: 0,
          dangling_size_bytes: 0,
        });
      }
      if (command === "project_orphan_volumes_list") {
        return ok({ tombstones: [] });
      }
      if (command === "container_image_preflight") {
        return ok({
          ok: true,
          resolved_platform: "linux/amd64",
          available_platforms: ["linux/amd64", "linux/arm64"],
          available_disk_bytes: 10_737_418_240,
          resolved_digest: "sha256:abcdef0123456789",
        });
      }
      if (command === "container_image_pull") {
        pullAttempt += 1;
        if (pullAttempt === 1) {
          await new Promise<void>((resolve) => {
            releaseSlowPull = resolve;
          });
          return {
            ok: false,
            command_id: "container_image_pull",
            project_id: null,
            data: null,
            advisory_warnings: [],
            error: { code: "INTERNAL_ERROR", message: "Cancelled", hint: "", retryable: false },
            meta: { duration_ms: 5 },
          } as never;
        }
        return ok({
          ok: true,
          status: "completed",
          image: params?.image_ref,
          verified_digest: "sha256:abcdef0123456789",
        });
      }
      if (command === "container_image_pull_cancel") {
        cancelAttempt += 1;
        if (cancelAttempt === 1) {
          return ok({ ok: true, operation_id: params?.operation_id, cancelled: false });
        }
        releaseSlowPull?.();
        return ok({ ok: true, operation_id: params?.operation_id, cancelled: true });
      }
      return ok({});
    });

    render(
      <I18nProvider initialLocale="en">
        <MachineView
          refreshToken={0}
          profileInfo={null}
          hwReport={null}
          activeTab="catalog"
          runningServices={[]}
          stoppingServices={false}
          servicesNotice={null}
          servicesError={null}
          onStopAllServices={() => {}}
          onSelectProjectDir={() => {}}
          onProjectsChanged={() => {}}
          onProfileChanged={() => {}}
        />
      </I18nProvider>
    );

    const imgInput = await screen.findByTestId("machine-pull-image-input");
    fireEvent.change(imgInput, { target: { value: "registry.example.com/team/app:1.0" } });
    fireEvent.change(screen.getByTestId("machine-pull-secret-input"), {
      target: { value: "tok-123" },
    });
    fireEvent.click(screen.getByTestId("machine-pull-preflight-btn"));

    expect(await screen.findByTestId("machine-pull-preflight-result")).toBeTruthy();

    // First pull -> cancel returning cancelled=false MUST NOT mark status as cancelled
    fireEvent.click(screen.getByTestId("machine-pull-start-btn"));
    const cancelBtn = await screen.findByTestId("machine-pull-cancel-btn");
    fireEvent.click(cancelBtn);

    await waitFor(() => {
      expect(
        calls.filter((c) => c.command === "container_image_pull_cancel").length
      ).toBe(1);
    });
    expect(screen.getByTestId("machine-image-pull-panel").textContent).toContain("Pull status: pulling");
    expect(screen.getByTestId("machine-image-pull-panel").textContent).not.toContain("Pull status: cancelled");

    // Second cancel returning cancelled=true transitions status to cancelled
    fireEvent.click(cancelBtn);

    await waitFor(() => {
      expect(
        calls.filter(
          (c) =>
            c.command === "container_image_pull_cancel" &&
            c.params.operation_id === "registry.example.com/team/app:1.0"
        ).length
      ).toBe(2);
    });
    await waitFor(() => {
      expect(screen.getByTestId("machine-image-pull-panel").textContent).toContain("Pull status: cancelled");
    });

    // Second pull -> completes & clears secret field
    fireEvent.click(screen.getByTestId("machine-pull-start-btn"));
    const banner = await screen.findByTestId("machine-pull-verified-banner");
    expect(banner.textContent).toContain("sha256:abcdef0123456789");
    expect((screen.getByTestId("machine-pull-secret-input") as HTMLInputElement).value).toBe("");
  });

  it("REQ-43: AgentsView software tab discovers external vs owned binaries, guards external uninstall, and dispatches install/upgrade/uninstall", async () => {
    const calls: Call[] = [];
    let managedInstalled = false;
    let releaseUpgrade: (() => void) | null = null;

    vi.spyOn(bridge, "listAgentRuns").mockResolvedValue([]);
    vi.spyOn(bridge, "dispatch").mockImplementation(async (_dir, req) => {
      const { command, params } = req as unknown as {
        command: string;
        params?: Record<string, unknown>;
      };
      calls.push({ command, params: params ?? {} });

      if (command === "agent_inventory_list") {
        return ok({
          ok: true,
          schema_version: "1.1",
          agents: [
            {
              id: "claude-code",
              name: "Claude Code",
              region: "global",
              kind: "cli",
              detected: true,
              status: "ready",
              config_dirs: ["/home/demo/.claude"],
              mcp_config_path: "/home/demo/.claude.json",
              mcp_format: "json",
              mcp_root_key: "mcpServers",
              mcp_scope: "global_and_project",
              capabilities: {
                mcp_read: true,
                mcp_write: true,
                plugins: true,
                skills: true,
                sessions_list: true,
                sessions_cleanup: true,
                open_dir: true,
              },
              plugin_dirs: [],
              skills_root: "/home/demo/.claude/skills",
              session_layout: "jsonl_files",
              session_roots: [],
            },
          ],
        });
      }
      if (command === "agent_software_plan") {
        const installs = [
          {
            agent_id: "claude-code",
            binary_name: "claude",
            path: "/home/demo/.local/bin/claude",
            source_kind: "user_local",
            sha256: "extsha",
            detected_version: "1.0.0",
            installed_by_wpmmcc: false,
          },
        ];
        if (managedInstalled) {
          installs.push({
            agent_id: "claude-code",
            binary_name: "claude",
            path: "/home/demo/.managed/bin/claude",
            source_kind: "nvm",
            sha256: "managedsha",
            detected_version: "2.1.0",
            installed_by_wpmmcc: true,
          });
        }
        return ok({
          ok: true,
          agent_id: "claude-code",
          mcp_configured: true,
          discovery: {
            agent_id: "claude-code",
            binary_name: "claude",
            software_status: "installed",
            mcp_configured: true,
            version_managers: [{ manager: "nvm", bin_dir: "/home/demo/.nvm/bin", active_version: "v20" }],
            installations: installs,
            has_duplicate_installations: installs.length > 1,
            requires_user_disambiguation: installs.length > 1,
            wsl_installations: [],
          },
          default_distribution: {
            agent_id: "claude-code",
            binary_name: "claude",
            package_manager: "npm",
            package_id: "@anthropic-ai/claude-code",
            source_registry: "https://registry.npmjs.org",
          },
        });
      }
      if (command === "agent_software_install") {
        managedInstalled = true;
        return ok({
          ok: true,
          status: "installed",
          agent_id: "claude-code",
          mcp_status_untouched: true,
          verification: {
            verified: true,
            binary_path: "/home/demo/.managed/bin/claude",
            binary_sha256: "managedsha",
            version_output: "2.1.0",
          },
        });
      }
      if (command === "agent_software_upgrade") {
        await new Promise<void>((resolve) => {
          releaseUpgrade = resolve;
        });
        return ok({
          ok: true,
          status: "upgraded",
          agent_id: "claude-code",
          mcp_status_untouched: true,
          verification: {
            verified: true,
            binary_path: "/home/demo/.managed/bin/claude",
            binary_sha256: "managedsha2",
            version_output: "2.2.0",
          },
        });
      }
      if (command === "agent_software_uninstall") {
        if (!params?.allow_deregister_only) managedInstalled = false;
        return ok({
          ok: true,
          status: params?.allow_deregister_only ? "deregistered" : "uninstalled",
          agent_id: "claude-code",
          mcp_status_untouched: true,
          verification: { verified: true, binary_path: null },
        });
      }
      return ok({ ok: true, items: [] });
    });

    render(
      <I18nProvider initialLocale="en">
        <AgentsView projectDir="" refreshToken={0} />
      </I18nProvider>
    );

    fireEvent.click(await screen.findByTestId("agent-v11-tab-software"));
    await screen.findByTestId("agent-software-inst-user_local");

    // External-only install disables uninstall button (REQ-43 preservation)
    const uninstallBtn = screen.getByTestId("agent-software-uninstall-btn") as HTMLButtonElement;
    expect(uninstallBtn.disabled).toBe(true);

    // Install managed copy -> enables upgrade & uninstall, shows disambiguation banner when 2 paths exist
    fireEvent.change(screen.getByTestId("agent-software-target-dir-input"), {
      target: { value: "/home/demo/.managed/bin" },
    });
    fireEvent.click(screen.getByTestId("agent-software-install-btn"));

    await screen.findByTestId("agent-software-op-result");
    expect(await screen.findByTestId("agent-software-disambiguation-warn")).toBeTruthy();
    expect((screen.getByTestId("agent-software-uninstall-btn") as HTMLButtonElement).disabled).toBe(
      false
    );

    // Starting a new upgrade MUST immediately clear prior op-result until it resolves
    fireEvent.click(screen.getByTestId("agent-software-upgrade-btn"));
    await waitFor(() => {
      expect(calls.some((c) => c.command === "agent_software_upgrade")).toBe(true);
      expect(screen.queryByTestId("agent-software-op-result")).toBeNull();
    });
    releaseUpgrade?.();
    const upgradeBanner = await screen.findByTestId("agent-software-op-result");
    expect(upgradeBanner.textContent).toContain("managedsha2");

    // Uninstall with binary_path=null MUST render deterministic confirmation banner
    fireEvent.click(screen.getByTestId("agent-software-uninstall-btn"));
    await waitFor(() => {
      expect(
        calls.some(
          (c) =>
            c.command === "agent_software_uninstall" && c.params.allow_deregister_only === false
        )
      ).toBe(true);
    });
    const uninstallBanner = await screen.findByTestId("agent-software-op-result");
    expect(uninstallBanner.textContent).toContain("claude-code: uninstalled");
  });

  it("REQ-43 (Defect B): AgentsView software tab safely handles recommended_spec fallback without default_distribution or top-level mcp_configured", async () => {
    vi.spyOn(bridge, "listAgentRuns").mockResolvedValue([]);
    vi.spyOn(bridge, "dispatch").mockImplementation(async (_dir, req) => {
      const { command } = req as unknown as { command: string };
      if (command === "agent_inventory_list") {
        return ok({
          ok: true,
          schema_version: "1.1",
          agents: [
            {
              id: "claude-code",
              name: "Claude Code",
              region: "global",
              kind: "cli",
              detected: false,
              status: "not_installed",
              config_dirs: ["/home/demo/.claude"],
              mcp_config_path: "/home/demo/.claude.json",
              mcp_format: "json",
              mcp_root_key: "mcpServers",
              mcp_scope: "global_and_project",
              capabilities: {
                mcp_read: true,
                mcp_write: true,
                plugins: true,
                skills: true,
                sessions_list: true,
                sessions_cleanup: true,
                open_dir: true,
              },
              plugin_dirs: [],
              skills_root: "/home/demo/.claude/skills",
              session_layout: "jsonl_files",
              session_roots: [],
            },
          ],
        });
      }
      if (command === "agent_software_plan") {
        return ok({
          ok: true,
          agent_id: "claude-code",
          discovery: {
            agent_id: "claude-code",
            binary_name: "claude",
            software_status: "not_installed",
            mcp_configured: false,
            version_managers: [],
            installations: [],
            has_duplicate_installations: false,
            requires_user_disambiguation: false,
            wsl_installations: [],
          },
          recommended_spec: {
            agent_id: "claude-code",
            binary_name: "claude",
            package_manager: "npm",
            package_id: "@anthropic-ai/claude-code",
            source_registry: "https://registry.npmjs.org",
          },
        });
      }
      return ok({ ok: true, items: [] });
    });

    render(
      <I18nProvider initialLocale="en">
        <AgentsView projectDir="" refreshToken={0} />
      </I18nProvider>
    );

    fireEvent.click(await screen.findByTestId("agent-v11-tab-software"));
    const pmBadge = await screen.findByTestId("agent-software-pm-badge");
    expect(pmBadge.textContent).toContain("npm");
    expect(screen.getByTestId("agent-software-pkg-badge").textContent).toContain(
      "@anthropic-ai/claude-code"
    );
  });

  it("REQ-41: FadeAppsCenterView renders per-deployment redacted logs and validated .env editor", async () => {
    const calls: Call[] = [];
    vi.spyOn(bridge, "dispatch").mockImplementation(async (_dir, req) => {
      const { command, params } = req as unknown as {
        command: string;
        params?: Record<string, unknown>;
      };
      calls.push({ command, params: params ?? {} });
      if (command === "fade_app_list") {
        return ok({
          workspace_id: "personal",
          applications: [
            {
              app_id: "fapp_demo",
              name: "Demo App",
              app_type: "direct_app",
              origin_kind: "official_template",
              active_release_id: "rel_1",
              has_source_code: false,
              license_spdx: "MIT",
              license_allows_modification: false,
              envelope: {
                asset_id: "fapp_demo",
                display_name: "Demo App",
              },
            },
          ],
          releases: [
            {
              release_id: "rel_1",
              app_id: "fapp_demo",
              version: "1.0.0",
              default_port: 18080,
            },
          ],
          deployments: [
            {
              deployment_id: "dep_demo_1",
              app_id: "fapp_demo",
              release_id: "rel_1",
              target_host_id: "local",
              host_port: 18080,
              driver_kind: "docker_compose",
              runtime_state: "runtime_running",
              business_health_state: "business_healthy",
              attached_volume_ids: [],
            },
          ],
          backups: [],
          retained_app_data: [],
        });
      }
      if (command === "fade_app_deploy_manage") {
        const act = params?.action;
        if (act === "logs") {
          return ok({
            ok: true,
            deployment_id: "dep_demo_1",
            source: "container_logs",
            logs: "[started] API_KEY=[REDACTED] ready",
            fetched_at: "2027-01-02T09:00:00Z",
          });
        }
        if (act === "env_config") {
          return ok({
            ok: true,
            deployment_id: "dep_demo_1",
            env_file_present: true,
            entries: [
              { key: "APP_MODE", value: "staging", is_secret: false, is_set: true },
              { key: "DB_PASSWORD", value: "[REDACTED]", is_secret: true, is_set: true },
              { key: "OLD_KEY", value: "legacy", is_secret: false, is_set: true },
            ],
          });
        }
        if (act === "update_env") {
          return ok({
            ok: true,
            deployment_id: "dep_demo_1",
            restarted: true,
            diff: [
              { key: "APP_MODE", change: "updated", is_secret: false, display_value: "production" },
              { key: "API_TOKEN", change: "added", is_secret: true, display_value: "[REDACTED]" },
              { key: "OLD_KEY", change: "removed", is_secret: false },
            ],
            entries: [
              { key: "APP_MODE", value: "production", is_secret: false, is_set: true },
              { key: "API_TOKEN", value: "[REDACTED]", is_secret: true, is_set: true },
              { key: "DB_PASSWORD", value: "[REDACTED]", is_secret: true, is_set: true },
            ],
          });
        }
      }
      return ok({ containers: [], templates: [], items: [], adapters: [], tools: [], grants: [] });
    });

    render(
      <I18nProvider initialLocale="en">
        <FadeAppsCenterView
          activeWorkspace={createDefaultPersonalWorkspace() as never}
          refreshToken={0}
          onProjectsChanged={vi.fn()}
          onOpenProjectDir={vi.fn()}
        />
      </I18nProvider>
    );

    const logsBtn = await screen.findByTestId("fade-app-logs-btn-dep_demo_1");
    fireEvent.click(logsBtn);
    const logsPanel = await screen.findByTestId("fade-app-logs-panel");
    expect(logsPanel.textContent).toContain("[REDACTED]");

    fireEvent.click(screen.getByTestId("fade-app-env-btn-dep_demo_1"));
    const envPanel = await screen.findByTestId("fade-app-env-panel");
    expect(envPanel.textContent).toContain("DB_PASSWORD");
    expect(envPanel.textContent).toContain("[REDACTED]");

    fireEvent.click(screen.getByTestId("fade-app-env-del-OLD_KEY"));
    fireEvent.change(screen.getByTestId("fade-app-env-key-input"), {
      target: { value: "APP_MODE" },
    });
    fireEvent.change(screen.getByTestId("fade-app-env-val-input"), {
      target: { value: "production" },
    });
    fireEvent.click(screen.getByTestId("fade-app-env-stage-btn"));

    fireEvent.change(screen.getByTestId("fade-app-env-key-input"), {
      target: { value: "API_TOKEN" },
    });
    fireEvent.change(screen.getByTestId("fade-app-env-val-input"), {
      target: { value: "secret_tok_value_999" },
    });
    fireEvent.click(screen.getByTestId("fade-app-env-restart-checkbox"));
    fireEvent.click(screen.getByTestId("fade-app-env-save-btn"));

    const diffBanner = await screen.findByTestId("fade-app-env-diff-banner");
    expect(diffBanner.textContent).toContain("APP_MODE:updated=production");
    expect(diffBanner.textContent).toContain("API_TOKEN:added=[REDACTED]");
    expect(diffBanner.textContent).not.toContain("secret_tok_value_999");

    const updCall = calls.find(
      (c) => c.command === "fade_app_deploy_manage" && c.params.action === "update_env"
    );
    expect(updCall).toBeTruthy();
    expect(updCall?.params.env_updates).toEqual({
      APP_MODE: "production",
      API_TOKEN: "secret_tok_value_999",
    });
    expect(updCall?.params.env_delete_keys).toEqual(["OLD_KEY"]);
    expect(updCall?.params.restart_after_env).toBe(true);
  });
});
