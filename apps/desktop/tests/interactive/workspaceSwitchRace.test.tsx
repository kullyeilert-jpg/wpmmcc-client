// @vitest-environment jsdom
import React from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import App from "../../src/App";
import { I18nProvider } from "../../src/i18n";
import * as bridge from "../../src/services/bridge";
import {
  PERSONAL_WORKSPACE_ID,
  createDefaultPersonalWorkspace,
  type FadeWorkspaceDto,
  type FadeWorkspaceListReportDto,
} from "../../src/controllers/fadeWorkspaceController";

if (typeof globalThis.ResizeObserver === "undefined") {
  globalThis.ResizeObserver = class ResizeObserver {
    observe() {}
    unobserve() {}
    disconnect() {}
  };
}

if (typeof window !== "undefined" && typeof window.matchMedia !== "function") {
  window.matchMedia = (() => ({
    matches: false,
    media: "",
    onchange: null,
    addListener: () => {},
    removeListener: () => {},
    addEventListener: () => {},
    removeEventListener: () => {},
    dispatchEvent: () => false,
  })) as unknown as typeof window.matchMedia;
}

function ok(data: unknown) {
  return {
    ok: true as const,
    data,
    error: null,
    meta: { request_id: "req-ws-race", duration_ms: 1 },
  };
}

type Deferred<T> = {
  promise: Promise<T>;
  resolve: (v: T) => void;
};

function makeDeferred<T>(): Deferred<T> {
  let resolve!: (v: T) => void;
  const promise = new Promise<T>((res) => {
    resolve = res;
  });
  return { promise, resolve };
}

const WS_A = "org::inst_a::org_a";
const WS_B = "org::inst_b::org_b";

function makeOrgWs(id: string, name: string): FadeWorkspaceDto {
  return {
    ...createDefaultPersonalWorkspace(),
    workspace_id: id,
    workspace_type: "organization",
    display_name: name,
    organization_id: id,
    org_instance_id: id,
    connection_state: "active_online",
    license_state: "active",
    active_member_id: "mem_1",
    active_member_login: "alice@corp.local",
  };
}

function makeWorkspaceReport(activeId: string): FadeWorkspaceListReportDto {
  const personal = createDefaultPersonalWorkspace();
  const orgA = makeOrgWs(WS_A, "Channel Alpha");
  const orgB = makeOrgWs(WS_B, "Channel Beta");
  return {
    active_workspace_id: activeId,
    workspaces: [personal, orgA, orgB],
    assets: [
      {
        workspace_id: PERSONAL_WORKSPACE_ID,
        asset_type: "project",
        asset_id: "proj_personal_canary",
        display_name: "Personal Canary P1",
        owner_scope: "personal",
        remote_only: false,
        export_allowed: true,
        local_working_copy_dir: "/tmp/ws/personal/proj_personal_canary",
      },
      {
        workspace_id: WS_A,
        asset_type: "project",
        asset_id: "proj_chan_a",
        display_name: "Channel A Secret",
        owner_scope: "organization",
        remote_only: false,
        export_allowed: false,
        local_working_copy_dir: "/tmp/ws/org_a/proj_chan_a",
      },
      {
        workspace_id: WS_B,
        asset_type: "project",
        asset_id: "proj_chan_b",
        display_name: "Channel B Vault",
        owner_scope: "organization",
        remote_only: false,
        export_allowed: false,
        local_working_copy_dir: "/tmp/ws/org_b/proj_chan_b",
      },
    ],
    member_grants: {},
    channel_projects: [],
  };
}

function projectsForWorkspace(wsId: string) {
  if (wsId === PERSONAL_WORKSPACE_ID) {
    return [
      {
        project_id: "proj_personal_canary",
        name: "Personal Canary P1",
        root_path: "/tmp/ws/personal/proj_personal_canary",
      },
    ];
  }
  if (wsId === WS_A) {
    return [
      {
        project_id: "proj_chan_a",
        name: "Channel A Secret",
        root_path: "/tmp/ws/org_a/proj_chan_a",
      },
    ];
  }
  return [
    {
      project_id: "proj_chan_b",
      name: "Channel B Vault",
      root_path: "/tmp/ws/org_b/proj_chan_b",
    },
  ];
}

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("Desktop topbar-workspace-switcher async switch race (Defect 4)", () => {
  function setupAppMock(onSwitch: (target: string) => Promise<ReturnType<typeof ok>>) {
    let backendActiveWorkspace = WS_A;

    vi.spyOn(bridge, "hasLocalBridgeRuntime").mockReturnValue(true);
    vi.spyOn(bridge, "syncMirrorPresetFromBackend").mockResolvedValue("official" as never);
    vi.spyOn(bridge, "getProfileInfo").mockResolvedValue({
      profile_name: "default",
      instance_id: "inst_local",
      data_dir: "/tmp/wpmmcc-test",
      bin_dir: "/tmp/wpmmcc-test/bin",
      runtimes_dir: "/tmp/wpmmcc-test/runtimes",
      logs_dir: "/tmp/wpmmcc-test/logs",
      daemon_file: "/tmp/wpmmcc-test/daemon.json",
      app_version: "0.1.0",
      default_projects_dir: "/tmp/wpmmcc-projects",
      membership_key: "local",
      membership_dir: "/tmp/wpmmcc-test/memberships/local",
      plugins_dir: "/tmp/wpmmcc-test/memberships/local/plugins",
    } as never);
    vi.spyOn(bridge, "getOwnerStatus").mockResolvedValue({ running: true } as never);
    vi.spyOn(bridge, "runHardwareDoctor").mockResolvedValue(null);
    vi.spyOn(bridge, "getOwnerHandshake").mockResolvedValue({ protocol_version: "1" } as never);
    vi.spyOn(bridge, "listPendingL3CliRequests").mockResolvedValue([]);
    vi.spyOn(bridge, "subscribeBusEvents").mockResolvedValue(() => {});
    vi.spyOn(bridge, "subscribeDeeplinkAuth").mockResolvedValue(() => {});
    vi.spyOn(bridge, "subscribeCloudAuthCallback").mockResolvedValue(() => {});
    vi.spyOn(bridge, "subscribeOwnerStatus").mockResolvedValue(() => {});

    vi.spyOn(bridge, "dispatch").mockImplementation(async (_dir, req) => {
      const cmd = (req as { command: string }).command;
      const params = ((req as { params?: Record<string, unknown> }).params ?? {}) as Record<
        string,
        unknown
      >;
      if (cmd === "fade_workspace_list") {
        return ok(makeWorkspaceReport(backendActiveWorkspace));
      }
      if (cmd === "fade_workspace_switch") {
        const target = String(params.workspace_id || PERSONAL_WORKSPACE_ID);
        return onSwitch(target);
      }
      if (cmd === "project_list") {
        return ok({ projects: projectsForWorkspace(backendActiveWorkspace) });
      }
      if (cmd === "fade_task_list") {
        return ok({ tasks: [] });
      }
      if (cmd === "running_services_list") {
        return ok({ services: [] });
      }
      if (cmd === "vault_status") {
        return ok({ backend: "keyring", unlocked: true, master_password_configured: false });
      }
      if (cmd === "setup_check_report") {
        return ok({ checks: [], summary: { ready: true } });
      }
      if (cmd === "cloud_session_status") {
        return ok({ logged_in: false });
      }
      if (cmd === "integrations_get") {
        return ok({});
      }
      return ok({});
    });

    return {
      setBackendActive(wsId: string) {
        backendActiveWorkspace = wsId;
      },
      getBackendActive() {
        return backendActiveWorkspace;
      },
    };
  }

  it("does not expose optimistic <select>.value or stale projects before fade_workspace_switch IPC commits", async () => {
    const switchGate = makeDeferred<ReturnType<typeof ok>>();
    const mock = setupAppMock(async (target) => {
      const res = await switchGate.promise;
      if (res.ok) {
        mock.setBackendActive(target);
      }
      return res;
    });

    render(
      <I18nProvider initialLocale="en">
        <App />
      </I18nProvider>
    );

    const switcher = (await screen.findByTestId(
      "topbar-workspace-switcher"
    )) as HTMLSelectElement;
    await waitFor(() => expect(switcher.value).toBe(WS_A));

    // Switch to Personal while fade_workspace_switch IPC is still pending.
    fireEvent.change(switcher, { target: { value: PERSONAL_WORKSPACE_ID } });

    // Must NOT optimistically display "personal" before IPC commits!
    expect(switcher.value).toBe(WS_A);
    expect(switcher.getAttribute("data-switching")).toBe("true");
    expect(screen.queryByText("Channel A Secret")).toBeNull();

    // Commit IPC on Owner side -> switcher and Personal projects update together.
    await act(async () => {
      switchGate.resolve(ok({ active_workspace_id: PERSONAL_WORKSPACE_ID }));
    });

    await waitFor(() => expect(switcher.value).toBe(PERSONAL_WORKSPACE_ID));
    expect(mock.getBackendActive()).toBe(PERSONAL_WORKSPACE_ID);
    await waitFor(() => expect(switcher.getAttribute("data-switching")).toBe("false"));
    expect(screen.queryByText("Channel A Secret")).toBeNull();
  });

  it("drops delayed out-of-order responses across rapid A -> B -> P -> A workspace switches", async () => {
    const pendingByTarget = new Map<string, Deferred<ReturnType<typeof ok>>>();
    const mock = setupAppMock((target) => {
      const def = makeDeferred<ReturnType<typeof ok>>();
      pendingByTarget.set(target, def);
      return def.promise;
    });

    render(
      <I18nProvider initialLocale="en">
        <App />
      </I18nProvider>
    );

    const switcher = (await screen.findByTestId(
      "topbar-workspace-switcher"
    )) as HTMLSelectElement;
    await waitFor(() => expect(switcher.value).toBe(WS_A));

    // Rapid sequence: A -> B -> P -> A
    fireEvent.change(switcher, { target: { value: WS_B } });
    fireEvent.change(switcher, { target: { value: PERSONAL_WORKSPACE_ID } });
    fireEvent.change(switcher, { target: { value: WS_A } });

    expect(pendingByTarget.has(WS_B)).toBe(true);
    expect(pendingByTarget.has(PERSONAL_WORKSPACE_ID)).toBe(true);
    expect(pendingByTarget.has(WS_A)).toBe(true);

    // Out-of-order resolution: P finishes first, then B, then A last.
    await act(async () => {
      mock.setBackendActive(PERSONAL_WORKSPACE_ID);
      pendingByTarget.get(PERSONAL_WORKSPACE_ID)!.resolve(ok({ active_workspace_id: PERSONAL_WORKSPACE_ID }));
      await Promise.resolve();
    });
    expect(switcher.value).toBe(WS_A);

    await act(async () => {
      mock.setBackendActive(WS_B);
      pendingByTarget.get(WS_B)!.resolve(ok({ active_workspace_id: WS_B }));
      await Promise.resolve();
    });
    expect(switcher.value).toBe(WS_A);

    await act(async () => {
      mock.setBackendActive(WS_A);
      pendingByTarget.get(WS_A)!.resolve(ok({ active_workspace_id: WS_A }));
    });

    await waitFor(() => expect(switcher.getAttribute("data-switching")).toBe("false"));
    expect(switcher.value).toBe(WS_A);
  });
});
