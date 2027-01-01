import React from "react";
import { describe, it, expect, vi, afterEach, beforeEach } from "vitest";
import { render, screen, cleanup, fireEvent, waitFor } from "@testing-library/react";
import { I18nProvider } from "../../src/i18n";
import AgentsView from "../../src/views/AgentsView";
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

beforeEach(() => {
  (window as unknown as { __WPMMCC_UI_BRIDGE__?: { token: string } }).__WPMMCC_UI_BRIDGE__ = {
    token: "agent-v11-test",
  };
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  delete (window as unknown as { __WPMMCC_UI_BRIDGE__?: unknown }).__WPMMCC_UI_BRIDGE__;
});

describe("Milestone 3: Single-Agent Management v1.1 (MCP, Plugins, Skills, Session Files & Graceful Degradation)", () => {
  it("lists single-Agent MCP with redacted secrets, previews diff, saves, and runs recoverable session cleanup", async () => {
    const calls: Call[] = [];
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
              id: "cursor",
              name: "Cursor",
              region: "global",
              kind: "gui",
              detected: true,
              status: "installed_not_connected",
              config_dirs: ["/home/demo/.cursor"],
              mcp_config_path: "/home/demo/.cursor/mcp.json",
              mcp_format: "json",
              mcp_root_key: "mcpServers",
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
              plugin_dirs: ["/home/demo/.cursor/extensions"],
              plugins_note: "Managed inside Cursor IDE.",
              skills_root: "/home/demo/.cursor/rules",
              session_layout: "unsupported",
              session_roots: ["/home/demo/.cursor"],
              session_unsupported_reason: "Cursor uses private SQLite storage.",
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
          format: "json",
          root_key: "mcpServers",
          writable: true,
          servers: [
            {
              server_key: "github",
              transport: "stdio",
              command: "npx",
              args: ["-y", "@modelcontextprotocol/server-github"],
              url: null,
              env: { GITHUB_TOKEN: "******" },
              headers: {},
              enabled: true,
              redacted_keys: ["env.GITHUB_TOKEN"],
              is_wpmmcc_managed: false,
            },
          ],
        });
      }
      if (command === "agent_mcp_upsert") {
        return ok({
          agent_id: "claude-code",
          scope: "global",
          config_path: "/home/demo/.claude.json",
          server_key: params?.server_key,
          preview_only: Boolean(params?.preview_only),
          applied: !params?.preview_only,
          backup_created: !params?.preview_only,
          diff_preview: "+ \"linear\": { \"url\": \"https://mcp.linear.app/sse\" }",
        });
      }
      if (command === "agent_session_list") {
        if (params?.agent_id === "cursor") {
          return ok({
            agent_id: "cursor",
            supported: false,
            cleanup_supported: false,
            layout: "unsupported",
            roots: ["/home/demo/.cursor"],
            unsupported_reason: "Cursor uses private SQLite storage.",
            total_files: 0,
            total_bytes: 0,
            sessions: [],
          });
        }
        return ok({
          agent_id: "claude-code",
          supported: true,
          cleanup_supported: true,
          layout: "jsonl_files",
          roots: ["/home/demo/.claude/projects"],
          total_files: 1,
          total_bytes: 1024,
          sessions: [
            {
              rel_path: "proj-a/session-01.jsonl",
              file_name: "session-01.jsonl",
              root_path: "/home/demo/.claude/projects",
              size_bytes: 1024,
              modified_at: "2026-12-29T01:00:00Z",
            },
          ],
        });
      }
      if (command === "agent_session_cleanup") {
        return ok({
          ok: true,
          agent_id: "claude-code",
          moved_count: 1,
          freed_bytes: 1024,
          quarantine_dir: "/tmp/quarantine/agent-sessions/claude-code/20261229",
        });
      }
      return ok({ adapters: [], tools: [], config: null, items: [] });
    });

    render(
      <I18nProvider initialLocale="en">
        <AgentsView projectDir="" refreshToken={0} />
      </I18nProvider>
    );

    // 1. Switch to MCP tab -> verify redacted entry + preview diff + save
    fireEvent.click(await screen.findByTestId("agent-v11-tab-mcp"));
    expect(await screen.findByTestId("agent-mcp-row-github")).toBeTruthy();
    expect(screen.getByTestId("agent-mcp-three-sources-notice")).toBeTruthy();

    fireEvent.change(screen.getByTestId("agent-mcp-key-input"), { target: { value: "linear" } });
    fireEvent.change(screen.getByTestId("agent-mcp-url-input"), {
      target: { value: "https://mcp.linear.app/sse" },
    });
    fireEvent.click(screen.getByTestId("agent-mcp-preview-btn"));
    expect(await screen.findByTestId("agent-mcp-diff-preview")).toBeTruthy();

    fireEvent.click(screen.getByTestId("agent-mcp-save-btn"));
    await waitFor(() => {
      expect(
        calls.some(
          (c) =>
            c.command === "agent_mcp_upsert" &&
            c.params.agent_id === "claude-code" &&
            c.params.server_key === "linear" &&
            c.params.preview_only === false
        )
      ).toBe(true);
    });

    // 2. Switch to Session Files tab -> select file -> confirm quarantine cleanup
    fireEvent.click(screen.getByTestId("agent-v11-tab-sessions"));
    const row = await screen.findByTestId("agent-session-row-session-01.jsonl");
    const checkbox = row.querySelector('input[type="checkbox"]') as HTMLInputElement;
    fireEvent.click(checkbox);
    fireEvent.click(screen.getByTestId("agent-sessions-cleanup-btn"));

    const confirmBtn = await screen.findByTestId("risk-confirm-submit-btn");
    fireEvent.click(confirmBtn);

    await waitFor(() => {
      expect(
        calls.some(
          (c) =>
            c.command === "agent_session_cleanup" &&
            c.params.agent_id === "claude-code" &&
            Array.isArray(c.params.rel_paths) &&
            (c.params.rel_paths as string[])[0] === "proj-a/session-01.jsonl"
        )
      ).toBe(true);
    });

    // 3. Select SQLite/GUI Agent (`cursor`) -> graceful unsupported session notice!
    fireEvent.click(screen.getByTestId("agent-adapter-card-cursor"));
    expect(await screen.findByTestId("agent-sessions-unsupported")).toBeTruthy();
  });
});
