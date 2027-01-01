import React from "react";
import { describe, it, expect, vi, afterEach, beforeEach } from "vitest";
import { render, screen, waitFor, cleanup, fireEvent } from "@testing-library/react";
import { I18nProvider } from "../../src/i18n";
import OpenSourceProjectsView from "../../src/views/OpenSourceProjectsView";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  delete (window as unknown as { __WPMMCC_UI_BRIDGE__?: unknown }).__WPMMCC_UI_BRIDGE__;
});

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

function errorEnvelope(code: string, message: string) {
  return {
    ok: true,
    json: async () => ({
      protocol_version: "1.0",
      ok: false,
      command_id: "test",
      project_id: null,
      advisory_warnings: [],
      data: null,
      error: { code, message, hint: null, retryable: true },
      meta: {
        duration_ms: 0,
        truncated: false,
        untrusted_log_excerpt: null,
        full_log_path: null,
      },
    }),
  };
}

const URL = "https://github.com/acme/custom-repo";
const NORMALIZED_URL = "https://github.com/acme/custom-repo.git";

function installFetch(
  probeReport: Record<string, unknown>,
  installResult: { ok: boolean; data?: unknown; error?: { code: string; message: string } }
) {
  const calls: Array<{ command: string; params: Record<string, unknown> }> = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (_url: string, init?: RequestInit) => {
      const body = JSON.parse(String(init?.body ?? "{}")) as {
        request: { command: string; params: Record<string, unknown> };
      };
      const { command, params } = body.request;
      calls.push({ command, params });
      if (command === "oss_repo_probe") {
        return envelope(probeReport);
      }
      if (command === "oss_repo_install") {
        if (!installResult.ok) {
          return errorEnvelope(
            installResult.error?.code ?? "FAILED",
            installResult.error?.message ?? "install failed"
          );
        }
        return envelope(installResult.data);
      }
      throw new Error("unexpected command " + command);
    })
  );
  return calls;
}

describe("OpenSourceProjectsView project import vs environment installation", () => {
  beforeEach(() => {
    (window as unknown as { __WPMMCC_UI_BRIDGE__?: { token: string } }).__WPMMCC_UI_BRIDGE__ = {
      token: "oss-ui-test",
    };
  });

  it("routes import through probing and the real project wizard without calling environment install", async () => {
    const calls = installFetch(
      {
        repo_name: "acme/custom-repo",
        probe_tier: "L2_dockerfile",
        passed_security_preflight: true,
        recommended_preset: "node-ts",
      },
      { ok: true, data: {} }
    );
    const onUseRepository = vi.fn();
    const onProjectsChanged = vi.fn();
    const onOpenProject = vi.fn();

    render(
      <I18nProvider initialLocale="en">
        <OpenSourceProjectsView
          onUseRepository={onUseRepository}
          onProjectsChanged={onProjectsChanged}
          onOpenProject={onOpenProject}
        />
      </I18nProvider>
    );

    const input = screen.getByLabelText("Public repository URL");
    fireEvent.change(input, { target: { value: URL } });
    const importBtn = screen.getByTestId("opensource-import-project-btn") as HTMLButtonElement;
    expect(importBtn.disabled).toBe(true);
    expect(onUseRepository).not.toHaveBeenCalled();

    fireEvent.click(screen.getByTestId("opensource-probe-btn"));
    await screen.findByTestId("opensource-probe-result");
    expect(calls.filter((c) => c.command === "oss_repo_probe")).toHaveLength(1);
    expect(importBtn.disabled).toBe(false);

    fireEvent.click(importBtn);
    await waitFor(() => expect(onUseRepository).toHaveBeenCalledWith(NORMALIZED_URL));
    expect(calls.some((c) => c.command === "oss_repo_install")).toBe(false);
    expect(onProjectsChanged).not.toHaveBeenCalled();
    expect(onOpenProject).not.toHaveBeenCalled();
    expect(screen.getByTestId("opensource-notice-msg").textContent).toContain(
      "Opening the project creation wizard"
    );
  });

  it("blocks import, environment installation, and delegation when preflight fails", async () => {
    const calls = installFetch(
      {
        repo_name: "acme/custom-repo",
        probe_tier: "L2_dockerfile",
        passed_security_preflight: false,
      },
      { ok: true, data: {} }
    );
    const onUseRepository = vi.fn();
    render(
      <I18nProvider initialLocale="en">
        <OpenSourceProjectsView onUseRepository={onUseRepository} />
      </I18nProvider>
    );

    fireEvent.change(screen.getByLabelText("Public repository URL"), { target: { value: URL } });
    fireEvent.click(screen.getByTestId("opensource-probe-btn"));
    await screen.findByTestId("opensource-preflight-blocked");
    expect((screen.getByTestId("opensource-import-project-btn") as HTMLButtonElement).disabled).toBe(
      true
    );
    expect((screen.getByTestId("opensource-install-btn") as HTMLButtonElement).disabled).toBe(true);
    expect((screen.getByTestId("opensource-delegate-btn") as HTMLButtonElement).disabled).toBe(true);

    fireEvent.click(screen.getByTestId("opensource-import-project-btn"));
    expect(onUseRepository).not.toHaveBeenCalled();
    expect(calls.filter((c) => c.command === "oss_repo_install")).toHaveLength(0);
    expect(screen.queryByTestId("opensource-install-result")).toBeNull();
  });

  it("shows negative binding, delegation, and installed receipts separately without announcing a project", async () => {
    let installResponse: { ok: boolean; data?: unknown; error?: { code: string; message: string } } = {
      ok: true,
      data: {
        installed: false,
        receipt_kind: "container_bound_only",
        project_created: false,
        repo_name: "acme/custom-repo",
        container_id: "ctr_bound_only",
        delegated_task: null,
      },
    };
    const calls: Array<{ command: string; params: Record<string, unknown> }> = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (_url: string, init?: RequestInit) => {
        const body = JSON.parse(String(init?.body ?? "{}")) as {
          request: { command: string; params: Record<string, unknown> };
        };
        const { command, params } = body.request;
        calls.push({ command, params });
        if (command === "oss_repo_probe") {
          return envelope({
            repo_name: "acme/custom-repo",
            probe_tier: "L2_dockerfile",
            passed_security_preflight: true,
            recommended_preset: "node-ts",
          });
        }
        if (command === "oss_repo_install") {
          if (!installResponse.ok) {
            return errorEnvelope(
              installResponse.error?.code ?? "FAILED",
              installResponse.error?.message ?? "install failed"
            );
          }
          return envelope(installResponse.data);
        }
        throw new Error("unexpected command " + command);
      })
    );
    const onProjectsChanged = vi.fn();
    const onOpenProject = vi.fn();
    render(
      <I18nProvider initialLocale="en">
        <OpenSourceProjectsView
          onUseRepository={vi.fn()}
          onProjectsChanged={onProjectsChanged}
          onOpenProject={onOpenProject}
        />
      </I18nProvider>
    );

    fireEvent.change(screen.getByLabelText("Public repository URL"), { target: { value: URL } });
    fireEvent.click(screen.getByTestId("opensource-probe-btn"));
    await screen.findByTestId("opensource-probe-result");

    fireEvent.click(screen.getByTestId("opensource-install-btn"));
    await screen.findByTestId("opensource-env-not-installed-receipt");
    expect(screen.getByTestId("opensource-env-not-installed-receipt").textContent).toContain(
      "ctr_bound_only"
    );
    expect(screen.queryByTestId("opensource-env-installed-receipt")).toBeNull();
    expect(screen.queryByTestId("opensource-delegated-receipt")).toBeNull();
    expect(screen.queryByText(/Open-source repository installed/i)).toBeNull();
    expect(onProjectsChanged).not.toHaveBeenCalled();
    expect(onOpenProject).not.toHaveBeenCalled();

    installResponse = {
      ok: true,
      data: {
        installed: false,
        receipt_kind: "agent_delegation",
        project_created: false,
        repo_name: "acme/custom-repo",
        container_id: "ctr_bound_only",
        delegated_task: {
          task_id: "tpl_task_42",
          assigned_agent_id: "claude-code",
          status: "in_progress",
        },
      },
    };
    fireEvent.click(screen.getByTestId("opensource-delegate-btn"));
    await screen.findByTestId("opensource-delegated-receipt");
    expect(screen.getByTestId("opensource-delegated-receipt").textContent).toContain("tpl_task_42");
    expect(screen.getByTestId("opensource-delegated-receipt").textContent).toContain("claude-code");
    expect(screen.getByTestId("opensource-env-not-installed-receipt")).toBeTruthy();
    expect(calls.filter((c) => c.command === "oss_repo_install").at(-1)?.params.force_agent_assist).toBe(
      true
    );
    expect(onProjectsChanged).not.toHaveBeenCalled();
    expect(onOpenProject).not.toHaveBeenCalled();

    installResponse = {
      ok: true,
      data: {
        installed: true,
        receipt_kind: "environment_installed",
        project_created: false,
        repo_name: "acme/custom-repo",
        container_id: "ctr_env_ready",
        deployed_image: "docker.io/example/custom:1.0",
        access_url: "http://127.0.0.1:18123",
        delegated_task: null,
      },
    };
    fireEvent.click(screen.getByTestId("opensource-install-btn"));
    await screen.findByTestId("opensource-env-installed-receipt");
    expect(screen.getByTestId("opensource-env-installed-receipt").textContent).toContain(
      "ctr_env_ready"
    );
    expect(screen.getByTestId("opensource-env-installed-receipt").textContent).toContain(
      "http://127.0.0.1:18123"
    );
    expect(screen.getByTestId("opensource-receipt-no-project").textContent).toContain(
      "do not create or register a project"
    );
    expect(onProjectsChanged).not.toHaveBeenCalled();
    expect(onOpenProject).not.toHaveBeenCalled();

    installResponse = {
      ok: false,
      error: { code: "ENV_UNAVAILABLE", message: "runtime engine unavailable" },
    };
    fireEvent.click(screen.getByTestId("opensource-install-btn"));
    await screen.findByTestId("opensource-error-msg");
    expect(screen.queryByTestId("opensource-install-result")).toBeNull();
    expect(onProjectsChanged).not.toHaveBeenCalled();
    expect(onOpenProject).not.toHaveBeenCalled();
  });
});
