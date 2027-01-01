// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { I18nProvider } from "../../src/i18n";
import * as bridge from "../../src/services/bridge";
import TopBar from "../../src/shell/TopBar";
import ProjectChannelInfoPanel from "../../src/components/ProjectChannelInfoPanel";
import AgentsView from "../../src/views/AgentsView";
import FadeAppsCenterView from "../../src/views/FadeAppsCenterView";
import OverviewTab from "../../src/components/OverviewTab";
import {
  createDefaultPersonalWorkspace,
  type FadeOrgMemberGrantDto,
  type FadeWorkspaceDto,
} from "../../src/controllers/fadeWorkspaceController";

type Call = { command: string; params: Record<string, unknown> };

function ok(data: unknown) {
  return {
    ok: true as const,
    data,
    error: null,
    meta: { request_id: "req-b2a", duration_ms: 1 },
  };
}

function makeOrgWorkspace(): FadeWorkspaceDto {
  return {
    ...createDefaultPersonalWorkspace(),
    workspace_id: "org::inst_t2::org_t2",
    workspace_type: "organization",
    display_name: "Enterprise Production Engineering Channel With Very Long Display Name",
    organization_id: "org_t2",
    org_instance_id: "inst_t2",
    connection_state: "active_online",
    license_state: "active",
    active_member_id: "mem_1",
    active_member_login: "alice@corp.local",
  };
}

function makeGrant(actions: string[]): FadeOrgMemberGrantDto {
  return {
    member_id: "mem_1",
    org_instance_id: "inst_t2",
    organization_id: "org_t2",
    login_handle: "alice@corp.local",
    display_name: "Alice",
    role_id: "custom_role",
    role_name: "Custom",
    effective_actions: actions,
    status: "active",
    extra_actions: [],
    denied_actions: [],
    granted_project_ids: [],
    export_authorized_project_ids: [],
    granted_host_ids: [],
    granted_app_ids: [],
    authorized_device_ids: ["dev_1"],
    policy_version: 1,
    updated_at: "2026-06-01T00:00:00Z",
  };
}

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("Batch 2A UI closure flows (T2-3, T2-4, T2-6, T2-7, T2-8)", () => {
  it("T2-8: TopBar collapses inline search on narrow widths and keeps primary CTA clickable", async () => {
    const originalWidth = window.innerWidth;
    Object.defineProperty(window, "innerWidth", { configurable: true, value: 1280 });
    const onOpenWizard = vi.fn();

    render(
      <I18nProvider initialLocale="en">
        <TopBar
          location={{ kind: "global", view: "projects" }}
          activeProject={null}
          projectDir=""
          searchQuery=""
          onSearchQueryChange={vi.fn()}
          onSearch={vi.fn()}
          onOpenTimeMachine={vi.fn()}
          onNavigateProjectView={vi.fn()}
          onOpenWizard={onOpenWizard}
          onRefreshDoctor={vi.fn()}
          onOpenPalette={vi.fn()}
          workspaces={[createDefaultPersonalWorkspace(), makeOrgWorkspace()]}
          activeWorkspace={makeOrgWorkspace()}
          workspaceAlerts={[
            {
              alert_id: "a1",
              workspace_id: "org::inst_t2::org_t2",
              severity: "warn",
              message: "Notice",
              created_at: "2026-06-01T00:00:00Z",
            },
          ]}
          workspaceTaskCount={5}
          simulationMode={{ enabled: true, mock_service_url: "http://127.0.0.1:9999" }}
          onOpenTasksCenter={vi.fn()}
          onOpenAccountView={vi.fn()}
          onOpenConnectOrgModal={vi.fn()}
        />
      </I18nProvider>
    );

    const searchContainer = screen.getByTestId("topbar-search-container");
    expect(searchContainer.getAttribute("data-search-mode")).toBe("compact");
    const toggleBtn = screen.getByTestId("topbar-search-toggle-btn");
    fireEvent.click(toggleBtn);
    expect(screen.getByTestId("topbar-search-popover")).toBeTruthy();

    const ctaBtn = screen.getByTestId("topbar-primary-cta-btn");
    fireEvent.click(ctaBtn);
    expect(onOpenWizard).toHaveBeenCalledTimes(1);

    Object.defineProperty(window, "innerWidth", { configurable: true, value: originalWidth });
  });

  it("T2-6: ProjectChannelInfoPanel targets the selected container binding when multiple bindings exist", async () => {
    const calls: Call[] = [];
    vi.spyOn(bridge, "dispatch").mockImplementation(async (_dir, req) => {
      const { command, params } = req as unknown as {
        command: string;
        params?: Record<string, unknown>;
      };
      calls.push({ command, params: params ?? {} });
      if (command === "fade_channel_runtime_container_candidates") {
        return ok({
          ok: true,
          context: { project_revision: 3 },
          containers: [
            {
              container_id: "ctr_a",
              name: "Container A",
              status: "running",
              engine_running: true,
              engine_registered: true,
              bound_to_current_project: true,
              runtime_binding_id: "bind_a",
              runtime_binding_status: "active",
            },
            {
              container_id: "ctr_b",
              name: "Container B",
              status: "running",
              engine_running: true,
              engine_registered: true,
              bound_to_current_project: true,
              runtime_binding_id: "bind_b",
              runtime_binding_status: "active",
            },
          ],
        });
      }
      if (command === "fade_channel_runtime_binding_stop") {
        return ok({ ok: true });
      }
      return ok({ ok: true });
    });

    const orgWs = makeOrgWorkspace();
    render(
      <I18nProvider initialLocale="en">
        <ProjectChannelInfoPanel
          projectDir="/tmp/proj-multi"
          project={{
            project_id: "proj_multi",
            name: "Multi Binding Project",
            root_path: "/tmp/proj-multi",
            profile: "web",
            mode: "workspace",
            current_revision: 3,
            runtime_binding_id: "bind_a",
            runtime_binding_status: "active",
          }}
          activeWorkspace={orgWs}
          workspaces={[createDefaultPersonalWorkspace(), orgWs]}
          onProjectsChanged={vi.fn()}
        />
      </I18nProvider>
    );

    const select = (await screen.findByTestId(
      "project-runtime-binding-container"
    )) as HTMLSelectElement;
    fireEvent.change(select, { target: { value: "ctr_b" } });
    fireEvent.click(screen.getByTestId("project-runtime-binding-stop-btn"));

    await waitFor(() => {
      expect(
        calls.some(
          (c) =>
            c.command === "fade_channel_runtime_binding_stop" &&
            c.params.binding_id === "bind_b"
        )
      ).toBe(true);
    });
    expect(
      calls.some(
        (c) =>
          c.command === "fade_channel_runtime_binding_stop" &&
          c.params.binding_id === "bind_a"
      )
    ).toBe(false);
  });

  it("T2-7: AgentsView uses lossless patch_mode with structured args/headers, 2-step delete confirm, and skill conflict dialog", async () => {
    const calls: Call[] = [];
    vi.spyOn(bridge, "dispatch").mockImplementation(async (_dir, req) => {
      const { command, params } = req as unknown as {
        command: string;
        params?: Record<string, unknown>;
      };
      calls.push({ command, params: params ?? {} });
      if (command === "agent_inventory_list") {
        return ok({
          schema_version: "1.1",
          agents: [
            {
              id: "claude-code",
              name: "Claude Code",
              kind: "cli",
              installed: true,
              capabilities: {
                mcp_read: true,
                mcp_write: true,
                plugins: true,
                skills: true,
                sessions_list: true,
                sessions_cleanup: true,
              },
            },
          ],
        });
      }
      if (command === "agent_mcp_list") {
        return ok({
          agent_id: "claude-code",
          scope: "global",
          config_path: "/tmp/.claude.json",
          exists: true,
          format: "json",
          root_key: "mcpServers",
          writable: true,
          file_sha256: "sha_before_1",
          servers: [
            {
              server_key: "existing",
              transport: "stdio",
              command: "synthetic-server",
              args: ["--label", "value with spaces"],
              url: null,
              env: { KEEP: "synthetic" },
              headers: { "X-Test": "synthetic" },
              enabled: true,
              redacted_keys: [],
              is_wpmmcc_managed: false,
            },
          ],
        });
      }
      if (command === "agent_mcp_upsert") {
        return ok({
          agent_id: "claude-code",
          scope: "global",
          config_path: "/tmp/.claude.json",
          server_key: "existing",
          preview_only: Boolean(params?.preview_only),
          applied: !params?.preview_only,
          backup_created: !params?.preview_only,
          file_sha256: "sha_before_1",
          diff_preview: "+ ADDED=yes",
        });
      }
      if (command === "agent_mcp_delete") {
        return ok({
          agent_id: "claude-code",
          scope: "global",
          config_path: "/tmp/.claude.json",
          server_key: "existing",
          preview_only: Boolean(params?.preview_only),
          applied: !params?.preview_only,
          backup_created: !params?.preview_only,
          file_sha256: "sha_before_1",
          diff_preview: "- existing",
        });
      }
      if (command === "agent_skill_list") {
        return ok({ agent_id: "claude-code", supported: true, skills_root: "/tmp/skills", skills: [] });
      }
      if (command === "agent_skill_install") {
        if (params?.conflict_policy === "confirm") {
          return ok({
            ok: false,
            conflict: true,
            cancelled: false,
            backup_created: false,
            existing_path: "/tmp/skills/audit/SKILL.md",
            diff_preview: "- old\n+ new",
          });
        }
        return ok({
          ok: true,
          conflict: false,
          cancelled: false,
          backup_created: params?.conflict_policy === "overwrite",
          skill: { skill_name: params?.rename_to || params?.skill_name, path: "/tmp/skills/x" },
        });
      }
      return ok({ adapters: [], tools: [], items: [] });
    });

    render(
      <I18nProvider initialLocale="en">
        <AgentsView projectDir="" refreshToken={0} />
      </I18nProvider>
    );

    // Open MCP tab, click Edit on `existing`, verify structured args with spaces & headers preserved
    const mcpTab = await screen.findByTestId("agent-v11-tab-mcp");
    fireEvent.click(mcpTab);
    const editBtn = await screen.findByTestId("agent-mcp-edit-existing");
    fireEvent.click(editBtn);

    expect((screen.getByTestId("agent-mcp-arg-item-1") as HTMLInputElement).value).toBe(
      "value with spaces"
    );
    expect((screen.getByTestId("agent-mcp-headers-input") as HTMLTextAreaElement).value).toContain(
      "X-Test=synthetic"
    );

    // Edit ONLY env, click Preview -> sends patch_mode: true with set_args=null and set_headers=null
    fireEvent.change(screen.getByTestId("agent-mcp-env-input"), {
      target: { value: "KEEP=synthetic\nADDED=yes" },
    });
    fireEvent.click(screen.getByTestId("agent-mcp-preview-btn"));
    await screen.findByTestId("agent-mcp-preview-panel");

    const previewCall = calls.find(
      (c) => c.command === "agent_mcp_upsert" && c.params.preview_only === true
    );
    expect(previewCall).toBeTruthy();
    expect(previewCall?.params.patch_mode).toBe(true);
    expect(previewCall?.params.set_args).toBeNull();
    expect(previewCall?.params.set_headers).toBeNull();

    // Confirm Apply sends expected_sha256 from preview
    fireEvent.click(screen.getByTestId("agent-mcp-confirm-apply-btn"));
    await waitFor(() => {
      expect(
        calls.some(
          (c) =>
            c.command === "agent_mcp_upsert" &&
            c.params.preview_only === false &&
            c.params.expected_sha256 === "sha_before_1"
        )
      ).toBe(true);
    });

    // Delete triggers 2-step preview first, then confirm delete with expected_sha256
    fireEvent.click(await screen.findByTestId("agent-mcp-delete-existing"));
    await screen.findByTestId("agent-mcp-confirm-delete-btn");
    expect(
      calls.some((c) => c.command === "agent_mcp_delete" && c.params.preview_only === false)
    ).toBe(false);
    fireEvent.click(screen.getByTestId("agent-mcp-confirm-delete-btn"));
    await waitFor(() => {
      expect(
        calls.some(
          (c) =>
            c.command === "agent_mcp_delete" &&
            c.params.preview_only === false &&
            c.params.expected_sha256 === "sha_before_1"
        )
      ).toBe(true);
    });

    // Skills tab: duplicate skill opens conflict dialog with Overwrite / Rename / Cancel
    fireEvent.click(screen.getByTestId("agent-v11-tab-skills"));
    fireEvent.change(await screen.findByTestId("agent-skill-name-input"), {
      target: { value: "audit" },
    });
    fireEvent.change(screen.getByTestId("agent-skill-md-input"), {
      target: { value: "# Updated\n" },
    });
    fireEvent.click(screen.getByTestId("agent-skill-install-btn"));
    await screen.findByTestId("agent-skill-conflict-dialog");
    fireEvent.click(screen.getByTestId("agent-skill-conflict-overwrite-btn"));
    await waitFor(() => {
      expect(
        calls.some(
          (c) =>
            c.command === "agent_skill_install" &&
            c.params.conflict_policy === "overwrite"
        )
      ).toBe(true);
    });
  });

  it("T2-4: FadeAppsCenterView hides unauthorized source project instead of showing Open Source button", async () => {
    vi.spyOn(bridge, "dispatch").mockImplementation(async (_dir, req) => {
      const { command } = req as unknown as { command: string };
      if (command === "fade_app_list") {
        return ok({
          workspace_id: "org::inst_t2::org_t2",
          applications: [
            {
              app_id: "fapp_hidden_src",
              name: "Hidden Source App",
              app_type: "project_output",
              origin_kind: "project_release",
              source_project_id: "proj_secret",
              source_project_hidden: true,
              has_source_code: false,
              license_spdx: "MIT",
              license_allows_modification: false,
              envelope: {
                asset_id: "fapp_hidden_src",
                display_name: "Hidden Source App",
              },
            },
          ],
          releases: [],
          deployments: [],
          backups: [],
          retained_app_data: [],
          app_capabilities: {
            fapp_hidden_src: {
              can_open_source_project: true,
              can_derive_project: false,
              can_deploy: false,
              can_upgrade: false,
              can_rollback: false,
              can_backup: false,
              can_restore: false,
            },
          },
        });
      }
      return ok({ containers: [], templates: [], items: [], adapters: [], tools: [], grants: [] });
    });

    render(
      <I18nProvider initialLocale="en">
        <FadeAppsCenterView
          activeWorkspace={makeOrgWorkspace()}
          refreshToken={0}
          onProjectsChanged={vi.fn()}
          onOpenProjectDir={vi.fn()}
        />
      </I18nProvider>
    );

    expect(await screen.findByTestId("fade-app-source-hidden-fapp_hidden_src")).toBeTruthy();
    expect(screen.queryByTestId("fade-app-open-source-btn-fapp_hidden_src")).toBeNull();
  });

  it("T2-3: OverviewTab channel create blocks without project_create and dispatches fade_channel_project_create with 4-state receipt", async () => {
    const calls: Call[] = [];
    const onSelectProjectDir = vi.fn();
    vi.spyOn(bridge, "dispatch").mockImplementation(async (_dir, req) => {
      const { command, params } = req as unknown as {
        command: string;
        params?: Record<string, unknown>;
      };
      calls.push({ command, params: params ?? {} });
      if (command === "fade_channel_project_publications_list") {
        return ok({ publications: [], pending_creations: [] });
      }
      if (command === "fade_channel_admin_request") {
        return ok({ policy: { project_create_requires_review: false } });
      }
      if (command === "fade_channel_project_create") {
        return ok({
          ok: true,
          project_id: "proj_ch_1",
          display_name: "Channel Demo",
          pending_review: false,
          approved: true,
          source_readable: false,
          local_synced: false,
          local_runnable: false,
          project_dir: null,
        });
      }
      return ok({ templates: [], capabilities: [], archetypes: [] });
    });

    // Case 1: member WITHOUT project_create cannot create in channel
    const { rerender } = render(
      <I18nProvider initialLocale="en">
        <OverviewTab
          sections={["wizard"]}
          projectDir=""
          refreshToken={0}
          profileInfo={null}
          hwReport={null}
          activeWorkspace={makeOrgWorkspace()}
          memberGrant={makeGrant(["project_read_meta"])}
          onSelectProjectDir={onSelectProjectDir}
          onProjectsChanged={vi.fn()}
        />
      </I18nProvider>
    );

    // Jump through wizard steps to Blank create (Step 1 Blank card -> Step 3)
    fireEvent.click(screen.getByTestId("wizard-source-none"));
    fireEvent.click(screen.getByTestId("wizard-step-tab-3"));

    expect(await screen.findByTestId("wizard-channel-no-create-perm")).toBeTruthy();
    expect(
      (screen.getByTestId("wizard-create-blank-btn") as HTMLButtonElement).disabled
    ).toBe(true);

    // Case 2: member WITH project_create (without project_source_read) creates -> 4-state pills shown, never opens local dir
    rerender(
      <I18nProvider initialLocale="en">
        <OverviewTab
          sections={["wizard"]}
          projectDir=""
          refreshToken={0}
          profileInfo={null}
          hwReport={null}
          activeWorkspace={makeOrgWorkspace()}
          memberGrant={makeGrant(["project_create"])}
          onSelectProjectDir={onSelectProjectDir}
          onProjectsChanged={vi.fn()}
        />
      </I18nProvider>
    );

    fireEvent.click(screen.getByTestId("wizard-create-blank-btn"));
    expect(await screen.findByTestId("wizard-channel-create-receipt")).toBeTruthy();
    expect(screen.getByTestId("wizard-channel-state-approved").textContent).toContain("Approved");
    expect(screen.getByTestId("wizard-channel-state-source-readable").textContent).toContain(
      "Source Restricted"
    );
    expect(screen.getByTestId("wizard-channel-state-local-synced").textContent).toContain(
      "Not Synced Locally"
    );
    expect(onSelectProjectDir).not.toHaveBeenCalled();
    expect(calls.some((c) => c.command === "project_init")).toBe(false);
    expect(calls.some((c) => c.command === "fade_channel_project_create")).toBe(true);
  });
});
