import React from "react";
import { describe, it, expect, vi, afterEach, beforeEach } from "vitest";
import { render, screen, cleanup, fireEvent, waitFor } from "@testing-library/react";
import { I18nProvider } from "../../src/i18n";
import ContainersView from "../../src/views/ContainersView";
import FadeAppsCenterView from "../../src/views/FadeAppsCenterView";
import WorkspaceSafetyTab from "../../src/components/WorkspaceSafetyTab";
import ChannelOrgWorkbench from "../../src/views/ChannelOrgWorkbench";
import {
  createDefaultPersonalWorkspace,
  type FadeWorkspaceDto,
} from "../../src/controllers/fadeWorkspaceController";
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

const ORG_WS: FadeWorkspaceDto = {
  workspace_id: "org_ws_m2",
  workspace_type: "organization",
  display_name: "Acme Channel",
  org_instance_id: "inst_m2",
  organization_id: "org_m2",
  org_server_url: "http://127.0.0.1:19999",
  active_member_id: "mem_owner",
  active_member_login: "owner@acme.invalid",
  active_role: "owner",
  active_role_id: "owner",
  active_role_name: "Owner",
  license_state: "active",
  connection_state: "active_online",
  policy_version: 1,
};

beforeEach(() => {
  (window as unknown as { __WPMMCC_UI_BRIDGE__?: { token: string } }).__WPMMCC_UI_BRIDGE__ = {
    token: "m2-test",
  };
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  delete (window as unknown as { __WPMMCC_UI_BRIDGE__?: unknown }).__WPMMCC_UI_BRIDGE__;
});

describe("Milestone 2: channel containers join/leave, deploy container selector, MCP 3-source & backup links", () => {
  it("allows personal local container to join & leave a connected channel without admin approval", async () => {
    const calls: Call[] = [];
    let joined = false;
    vi.spyOn(bridge, "dispatch").mockImplementation(async (_dir, req) => {
      const { command, params } = req as unknown as {
        command: string;
        params?: Record<string, unknown>;
      };
      calls.push({ command, params: params ?? {} });
      if (command === "fade_workspace_list") {
        return ok({
          active_workspace_id: "personal",
          workspaces: [createDefaultPersonalWorkspace(), ORG_WS],
        });
      }
      if (command === "container_list") {
        return ok({
          containers: [
            {
              container_id: "ctr_local_1",
              name: "Local Node Box",
              target_kind: "local",
              base_preset: "node-ts",
              image: "node:22-alpine",
              binding_kind: "project_env",
              host_port: 18300,
              container_port: 3000,
              status: "running",
              runtime_driver: "local_docker",
              created_at: "2026-12-29T00:00:00Z",
              workspace_id: "personal",
              workspace_type: "personal",
              shared_to_workspace_id: joined ? ORG_WS.workspace_id : null,
            },
          ],
        });
      }
      if (command === "fade_container_join_channel") {
        joined = true;
        return ok({ ok: true });
      }
      if (command === "fade_container_leave_channel") {
        joined = false;
        return ok({ ok: true, left: true });
      }
      return ok({ presets: [], servers: [], adapters: [] });
    });

    render(
      <I18nProvider initialLocale="en">
        <ContainersView activeWorkspace={createDefaultPersonalWorkspace()} />
      </I18nProvider>
    );

    const joinBtn = await screen.findByTestId("container-channel-join-btn-ctr_local_1");
    fireEvent.click(joinBtn);

    await waitFor(() => {
      expect(
        calls.some(
          (c) =>
            c.command === "fade_container_join_channel" &&
            c.params.container_id === "ctr_local_1" &&
            c.params.channel_workspace_id === "org_ws_m2"
        )
      ).toBe(true);
    });

    const leaveBtn = await screen.findByTestId("container-channel-leave-btn-ctr_local_1");
    fireEvent.click(leaveBtn);

    await waitFor(() => {
      expect(
        calls.some(
          (c) =>
            c.command === "fade_container_leave_channel" &&
            c.params.container_id === "ctr_local_1" &&
            c.params.channel_workspace_id === "org_ws_m2"
        )
      ).toBe(true);
    });
  });

  it("shows deploy container selector on ProjectOutput apps and passes selected container_id", async () => {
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
          remote_targets_available: true,
          remote_targets: [],
          applications: [
            {
              app_id: "fapp_out_1",
              workspace_id: "personal",
              name: "Shop API Output",
              app_type: "project_output",
              origin_kind: "project_release",
              has_source_code: true,
              license_spdx: "MIT",
              license_allows_modification: true,
              active_release_id: "rel_1",
              envelope: {
                asset_id: "fapp_out_1",
                display_name: "Shop API Output",
              },
            },
          ],
          releases: [
            {
              release_id: "rel_1",
              app_id: "fapp_out_1",
              version: "1.0.0",
              default_port: 18080,
            },
          ],
          deployments: [],
          backups: [],
          retained_app_data: [],
          app_capabilities: {},
        });
      }
      if (command === "container_list") {
        return ok({
          containers: [
            {
              container_id: "ctr_reusable_1",
              name: "Shared Dev Container",
              status: "running",
              binding_kind: "project_env",
              workspace_id: "personal",
              target_kind: "local",
            },
          ],
        });
      }
      if (command === "fade_app_deploy_manage") {
        if (params?.action === "deploy_plan") {
          return ok({
            ok: true,
            plan_digest: "plan_digest_ctr_1",
            release_id: "rel_1",
            release_version: "1.0.0",
            target: {
              host_id: "local",
              container_id: params.container_id ?? null,
              container_name: params.container_id ? "Shared Dev Container" : null,
              host_port: params.host_port ?? 18080,
              auto_create_container: !params.container_id,
            },
          });
        }
        return ok({ deployment: { deployment_id: "dep_1" } });
      }
      return ok({ templates: [], items: [], adapters: [], tools: [], grants: [] });
    });

    render(
      <I18nProvider initialLocale="en">
        <FadeAppsCenterView
          activeWorkspace={createDefaultPersonalWorkspace()}
          refreshToken={0}
          onProjectsChanged={vi.fn()}
          onOpenProjectDir={vi.fn()}
        />
      </I18nProvider>
    );

    const ctrSelect = await screen.findByTestId("fade-app-deploy-container-select-fapp_out_1");
    fireEvent.change(ctrSelect, { target: { value: "ctr_reusable_1" } });
    fireEvent.click(screen.getByTestId("fade-app-deploy-btn-fapp_out_1"));

    // T2-5: Must show deployment target confirmation plan before executing deploy.
    const confirmBtn = await screen.findByTestId("fade-app-deploy-confirm-btn-fapp_out_1");
    expect(screen.getByTestId("fade-app-deploy-plan-confirm-fapp_out_1").textContent).toContain(
      "ctr_reusable_1"
    );
    fireEvent.click(confirmBtn);

    await waitFor(() => {
      expect(
        calls.some(
          (c) =>
            c.command === "fade_app_deploy_manage" &&
            c.params.action === "deploy" &&
            c.params.app_id === "fapp_out_1" &&
            c.params.container_id === "ctr_reusable_1" &&
            c.params.expected_plan_digest === "plan_digest_ctr_1"
        )
      ).toBe(true);
    });
  });

  it("renders ChannelAssetsPanel containers toggle & ChannelMembersPanel granted_container_ids editor", async () => {
    const calls: Call[] = [];
    vi.spyOn(bridge, "dispatch").mockImplementation(async (_dir, req) => {
      const { command, params } = req as unknown as {
        command: string;
        params?: Record<string, unknown>;
      };
      calls.push({ command, params: params ?? {} });
      if (command === "fade_channel_containers_list") {
        return ok({
          ok: true,
          containers: [
            {
              container_id: "cctr_joined_1",
              origin_kind: "joined_local",
              owner_member_id: "mem_dev",
              host_id: "device:dev_1",
              display_name: "Dev Joined Box",
              enabled: true,
            },
          ],
        });
      }
      if (command === "fade_channel_container_set_status") {
        return ok({ ok: true, enabled: false });
      }
      if (command === "fade_channel_admin_request") {
        const path = String(params?.path ?? "");
        if (path.includes("/v1/channel/assets")) {
          return ok({ assets: [] });
        }
        if (path.includes("/v1/channel/members") && params?.method === "PUT") {
          return ok({
            member: {
              member_id: "mem_dev",
              login_handle: "dev@acme.invalid",
              role_id: "developer",
              granted_container_ids: ["cctr_joined_1"],
            },
          });
        }
        if (path.includes("/v1/channel/members")) {
          return ok({
            members: [
              {
                member_id: "mem_dev",
                login_handle: "dev@acme.invalid",
                display_name: "Dev",
                role_id: "developer",
                granted_container_ids: [],
              },
            ],
          });
        }
        if (path.includes("/v1/channel/roles")) {
          return ok({
            roles: [{ role_id: "developer", name: "Developer", actions: [] }],
          });
        }
      }
      return ok({ ok: true, items: [], org_templates: [] });
    });

    const memberGrant = {
      member_id: "mem_owner",
      org_instance_id: "inst_m2",
      organization_id: "org_m2",
      login_handle: "owner@acme.invalid",
      display_name: "Owner",
      role: "owner" as const,
      role_id: "owner",
      role_name: "Owner",
      status: "active" as const,
      effective_actions: [
        "role_manage",
        "member_and_device_manage",
        "host_manage",
        "policy_configure",
        "project_source_read",
      ],
      extra_actions: [],
      denied_actions: [],
      granted_project_ids: [],
      export_authorized_project_ids: [],
      granted_host_ids: [],
      granted_app_ids: [],
      authorized_device_ids: [],
      policy_version: 1,
      updated_at: "2026-12-29T00:00:00Z",
    };

    const { rerender } = render(
      <I18nProvider initialLocale="en">
        <ChannelOrgWorkbench
          activeTab="assets"
          onTabChange={vi.fn()}
          activeWorkspace={ORG_WS}
          memberGrant={memberGrant}
          onWorkspaceChanged={vi.fn()}
          directoryContent={<div />}
          templatesContent={<div />}
        />
      </I18nProvider>
    );

    const toggleBtn = await screen.findByTestId("channel-container-toggle-cctr_joined_1");
    fireEvent.click(toggleBtn);
    await waitFor(() => {
      expect(
        calls.some(
          (c) =>
            c.command === "fade_channel_container_set_status" &&
            c.params.container_id === "cctr_joined_1" &&
            c.params.enabled === false
        )
      ).toBe(true);
    });

    rerender(
      <I18nProvider initialLocale="en">
        <ChannelOrgWorkbench
          activeTab="members"
          onTabChange={vi.fn()}
          activeWorkspace={ORG_WS}
          memberGrant={memberGrant}
          onWorkspaceChanged={vi.fn()}
          directoryContent={<div />}
          templatesContent={<div />}
        />
      </I18nProvider>
    );

    const input = await screen.findByTestId("channel-member-containers-input-mem_dev");
    fireEvent.change(input, { target: { value: "cctr_joined_1" } });
    fireEvent.click(screen.getByTestId("channel-member-save-mem_dev"));

    await waitFor(() => {
      expect(
        calls.some(
          (c) =>
            c.command === "fade_channel_admin_request" &&
            c.params.method === "PUT" &&
            String(c.params.path).includes("/v1/channel/members/mem_dev/grants") &&
            Array.isArray((c.params.body as Record<string, unknown>)?.granted_container_ids) &&
            ((c.params.body as Record<string, unknown>).granted_container_ids as string[])[0] ===
              "cctr_joined_1"
        )
      ).toBe(true);
    });
  });

  it("emits global backup navigation from WorkspaceSafetyTab", async () => {
    vi.spyOn(bridge, "dispatch").mockResolvedValue(ok({ checkpoints: [], keys: [] }));
    const navEvents: unknown[] = [];
    const listener = (ev: Event) => navEvents.push((ev as CustomEvent).detail);
    window.addEventListener("wpmmcc:navigate-global", listener);

    render(
      <I18nProvider initialLocale="en">
        <WorkspaceSafetyTab
          sections={["checkpoints"]}
          projectDir="/tmp/demo-project"
          refreshToken={0}
          profileInfo={null}
          onSelectProjectDir={vi.fn()}
          onProjectsChanged={vi.fn()}
        />
      </I18nProvider>
    );

    fireEvent.click(screen.getByTestId("safety-open-global-backup-btn"));
    window.removeEventListener("wpmmcc:navigate-global", listener);

    expect(navEvents).toContainEqual({
      view: "settings",
      tab: "backup",
      subTab: "localBackup",
    });
  });
});
