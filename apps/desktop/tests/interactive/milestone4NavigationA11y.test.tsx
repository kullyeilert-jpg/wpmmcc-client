import React from "react";
import { describe, it, expect, vi, afterEach } from "vitest";
import { render, screen, cleanup, fireEvent } from "@testing-library/react";
import { I18nProvider } from "../../src/i18n";
import {
  normalizeChannelOrgTab,
  shouldShowPersonalChannelFallbackNotice,
} from "../../src/App";
import AgentsView from "../../src/views/AgentsView";
import * as bridge from "../../src/services/bridge";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("Milestone 4: Personal-Workspace Channel Fallback & Search Input Accessibility", () => {
  it("triggers personal-workspace channel fallback notice for channel-only subtabs and suppresses it in channel workspace", () => {
    for (const subtab of [
      "admin",
      "org_admin",
      "members",
      "roles",
      "policy",
      "review",
      "templates",
      "channelTemplates",
      "assets",
      "audit",
      "overview",
      "console",
    ]) {
      expect(shouldShowPersonalChannelFallbackNotice(false, subtab)).toBe(true);
      expect(shouldShowPersonalChannelFallbackNotice(true, subtab)).toBe(false);
    }
    expect(shouldShowPersonalChannelFallbackNotice(false, "directory")).toBe(false);
    expect(shouldShowPersonalChannelFallbackNotice(false, "")).toBe(false);
    expect(shouldShowPersonalChannelFallbackNotice(false, null)).toBe(false);
    expect(normalizeChannelOrgTab("channelTemplates", "directory")).toBe("templates");
  });

  it("exposes localized aria-label attributes on AgentsView search inputs in both zh and en", async () => {
    vi.spyOn(bridge, "listAgentRuns").mockResolvedValue([]);
    vi.spyOn(bridge, "dispatch").mockImplementation(async (_dir, req) => {
      const { command } = req as unknown as { command: string };
      if (command === "agent_inventory_list") {
        return {
          ok: true,
          data: {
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
                config_dirs: ["/tmp/demo/.claude"],
                mcp_config_path: "/tmp/demo/.claude.json",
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
                skills_root: "/tmp/demo/.claude/skills",
                session_layout: "jsonl_files",
                session_roots: ["/tmp/demo/.claude/projects"],
              },
            ],
          },
        } as never;
      }
      if (command === "agent_session_list") {
        return {
          ok: true,
          data: {
            supported: true,
            layout: "jsonl_files",
            roots: ["/tmp/demo/.claude/projects"],
            total_count: 0,
            total_bytes: 0,
            sessions: [],
          },
        } as never;
      }
      return { ok: true, data: { adapters: [], tools: [], config: null, items: [], servers: [] } } as never;
    });

    for (const locale of ["zh", "en"] as const) {
      cleanup();
      render(
        <I18nProvider initialLocale={locale}>
          <AgentsView projectDir="" refreshToken={0} />
        </I18nProvider>
      );
      const searchInput = await screen.findByTestId("agents-search-input");
      expect((searchInput.getAttribute("aria-label") ?? "").trim().length).toBeGreaterThan(0);

      fireEvent.click(await screen.findByTestId("agent-v11-tab-sessions"));
      const sessionSearch = await screen.findByTestId("agent-sessions-search-input");
      expect((sessionSearch.getAttribute("aria-label") ?? "").trim().length).toBeGreaterThan(0);
    }
  });
});
