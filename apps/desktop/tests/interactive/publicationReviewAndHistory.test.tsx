import React from "react";
import { describe, it, expect, vi, afterEach, beforeEach } from "vitest";
import { render, screen, waitFor, cleanup, fireEvent } from "@testing-library/react";
import { I18nProvider } from "../../src/i18n";
import ChannelOrgWorkbench from "../../src/views/ChannelOrgWorkbench";
import ProjectsListView from "../../src/views/ProjectsListView";
import type { FadeWorkspaceDto } from "../../src/controllers/fadeWorkspaceController";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  delete (window as unknown as { __WPMMCC_UI_BRIDGE__?: unknown }).__WPMMCC_UI_BRIDGE__;
});

const MANIFEST_SHA = "d".repeat(64);
const B_OLD = "1".repeat(64);
const B_NEW = "2".repeat(64);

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

const serverManifest = {
  schema_version: 1,
  display_name: "Reviewed Project",
  archive_sha256: MANIFEST_SHA,
  archive_size_bytes: 2048,
  verified_by_server: true,
  verified_at: "2026-12-28T01:00:00Z",
  files: [
    { path: "src/main.rs", size_bytes: 1024, sha256: "a".repeat(64) },
    { path: "README.md", size_bytes: 1024, sha256: "b".repeat(64) },
  ],
  excluded: [".env"],
  diff: {
    base_revision: 1,
    is_initial: false,
    previous_manifest_available: true,
    added_count: 1,
    removed_count: 1,
    modified_count: 1,
    unchanged_count: 1,
    added_files: [
      { path: "docs/new.md", size_bytes: 10, sha256: "c".repeat(64) },
    ],
    removed_files: [
      { path: "src/old.rs", size_bytes: 12, sha256: "e".repeat(64) },
    ],
    modified_files: [
      {
        path: "src/main.rs",
        before_sha256: B_OLD,
        after_sha256: B_NEW,
        before_size_bytes: 100,
        after_size_bytes: 120,
      },
    ],
  },
};

const publishedRow = {
  publication_id: "pub_review_1",
  target_project_id: "proj_review",
  submitted_by_member_id: "m_me",
  author_member_id: "m_me",
  author_name: "Me",
  submitted_at: "2026-12-28T00:00:00Z",
  created_at: "2026-12-28T00:00:00Z",
  updated_at: "2026-12-28T00:00:00Z",
  status: "approved",
  display_name: "Reviewed Project",
  project_name: "Reviewed Project",
  archive_sha256: MANIFEST_SHA,
  archive_size_bytes: 2048,
  remote_only: false,
  export_allowed: true,
  submission_note: "Submission note original",
  review_note: "Review note passes with manifest",
  manifest_json: serverManifest,
};

const orgWorkspace = {
  workspace_id: "org_ws_review",
  workspace_type: "organization",
  display_name: "Review Channel",
  organization_id: "org_review",
  org_instance_id: "inst_review",
  org_server_url: "http://channel-review.invalid",
  active_member_id: "m_me",
  active_member_login: "me",
  active_role_id: "owner",
  active_role_name: "Owner",
  device_id: "dev_1",
  connection_state: "active_online",
  license_state: "active",
  offline_allowed: false,
  policy_version: 1,
  updated_at: "2026-12-28T00:00:00Z",
} as unknown as FadeWorkspaceDto;

const memberGrant = {
  member_id: "m_me",
  org_instance_id: "inst_review",
  organization_id: "org_review",
  login_handle: "me",
  display_name: "Me",
  role_id: "owner",
  role_name: "Owner",
  status: "active",
  extra_actions: [],
  denied_actions: [],
  effective_actions: ["project_publish_approve", "project_publish_submit"],
  granted_project_ids: ["proj_review"],
  export_authorized_project_ids: [],
  granted_host_ids: [],
  granted_app_ids: [],
  authorized_device_ids: ["dev_1"],
  policy_version: 1,
  updated_at: "2026-12-28T00:00:00Z",
} as unknown as React.ComponentProps<typeof ChannelOrgWorkbench>["memberGrant"];

describe("D10 review manifest and publication notes", () => {
  beforeEach(() => {
    (window as unknown as { __WPMMCC_UI_BRIDGE__?: { token: string } }).__WPMMCC_UI_BRIDGE__ = {
      token: "review-ui-test",
    };
  });

  it("renders the server-verified manifest, diff and separate submission/review notes in the review queue", async () => {
    const calls: Array<{ command: string; params: Record<string, unknown> }> = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (_url: string, init?: RequestInit) => {
        const body = JSON.parse(String(init?.body ?? "{}")) as {
          request: { command: string; params: Record<string, unknown> };
        };
        const { command, params } = body.request;
        if (command === "fade_channel_admin_request" && params?.path === "/v1/channel/auth/me") {
          return envelope({ ok: true, has_channel_password: true, must_change_password: false });
        }
        calls.push({ command, params });
        if (command === "fade_channel_project_publications_list") {
          expect(params).toEqual({
            workspace_id: "org_ws_review",
            status: null,
            target_project_id: null,
          });
          return envelope({ publications: [publishedRow] });
        }
        throw new Error("unexpected command " + command);
      })
    );

    render(
      <I18nProvider initialLocale="en">
        <ChannelOrgWorkbench
          activeTab="review"
          onTabChange={() => undefined}
          activeWorkspace={orgWorkspace}
          memberGrant={memberGrant}
          onWorkspaceChanged={() => undefined}
          directoryContent={null}
          templatesContent={null}
        />
      </I18nProvider>
    );

    await waitFor(() => {
      expect(screen.getByTestId("channel-publication-row-pub_review_1")).toBeTruthy();
    });
    const row = screen.getByTestId("channel-publication-row-pub_review_1");
    expect(screen.getByTestId("channel-pub-submission-note-pub_review_1").textContent).toContain(
      "Submission note original"
    );
    expect(
      screen.getByTestId("channel-pub-review-note-display-pub_review_1").textContent
    ).toContain("Review note passes with manifest");
    expect(screen.getByTestId("channel-pub-manifest-pub_review_1")).toBeTruthy();
    const summary = screen.getByTestId("channel-pub-snapshot-pub_review_1-summary");
    expect(summary.textContent).toContain("Server-verified manifest");
    expect(summary.textContent).toContain("2 files");
    expect(summary.textContent).toContain("2.0 KiB");
    expect(screen.getByTestId("channel-pub-snapshot-pub_review_1-digest").textContent).toContain(
      MANIFEST_SHA
    );
    expect(
      screen.getByTestId("channel-pub-snapshot-pub_review_1-diff-summary").textContent
    ).toContain("Added 1 · Modified 1 · Removed 1 · Unchanged 1");
    const details = screen.getByTestId("channel-pub-snapshot-pub_review_1-details");
    expect(details.textContent).toContain("docs/new.md");
    expect(details.textContent).toContain("src/old.rs");
    expect(details.textContent).toContain("src/main.rs");
    expect(details.textContent).toContain(".env");
    expect(details.textContent).toContain("111111111111…");
    expect(details.textContent).toContain("222222222222…");
    expect(row.textContent).toContain("Reviewed Project");
    expect(calls).toHaveLength(1);
  });
});

describe("D10 personal history across connected channels", () => {
  beforeEach(() => {
    (window as unknown as { __WPMMCC_UI_BRIDGE__?: { token: string } }).__WPMMCC_UI_BRIDGE__ = {
      token: "history-ui-test",
    };
  });

  it("loads own submissions from connected channels, filters other members, and tolerates one channel failure", async () => {
    const personalWorkspace = {
      workspace_id: "personal",
      workspace_type: "personal",
      display_name: "Personal",
      org_server_url: null,
      device_id: "dev_1",
      connection_state: "active_online",
      license_state: "active",
      offline_allowed: false,
      policy_version: 1,
      updated_at: "2026-12-28T00:00:00Z",
    } as unknown as FadeWorkspaceDto;
    const channels = [
      {
        ...personalWorkspace,
        workspace_id: "org_ws_a",
        workspace_type: "organization",
        display_name: "Channel A",
        org_server_url: "http://channel-a.invalid",
        active_member_id: "m_me",
      },
      {
        ...personalWorkspace,
        workspace_id: "org_ws_b",
        workspace_type: "organization",
        display_name: "Channel B",
        org_server_url: "http://channel-b.invalid",
        active_member_id: "m_me",
      },
      {
        ...personalWorkspace,
        workspace_id: "org_ws_broken",
        workspace_type: "organization",
        display_name: "Channel Broken",
        org_server_url: "http://channel-broken.invalid",
        active_member_id: "m_me",
      },
    ] as unknown as FadeWorkspaceDto[];
    const calls: Array<{ command: string; params: Record<string, unknown> }> = [];
    const rowMineA = {
      ...publishedRow,
      publication_id: "pub_mine_a",
      target_project_id: "proj_a",
      display_name: "Personal submission A",
      project_name: "Personal submission A",
      created_at: "2026-12-28T01:00:00Z",
      status: "pending_review",
      review_note: null,
    };
    const rowOtherA = {
      ...publishedRow,
      publication_id: "pub_other_a",
      submitted_by_member_id: "m_other",
      author_member_id: "m_other",
      submission_note: "Other member note",
    };
    const rowMineB = {
      ...publishedRow,
      publication_id: "pub_mine_b",
      target_project_id: "proj_b",
      display_name: "Personal submission B",
      project_name: "Personal submission B",
      created_at: "2026-12-28T02:00:00Z",
      status: "rejected",
      review_note: "Rejected on B",
    };

    vi.stubGlobal(
      "fetch",
      vi.fn(async (_url: string, init?: RequestInit) => {
        const body = JSON.parse(String(init?.body ?? "{}")) as {
          request: { command: string; params: Record<string, unknown> };
        };
        const { command, params } = body.request;
        calls.push({ command, params });
        if (command === "fade_workspace_list") {
          return envelope({ workspaces: channels });
        }
        if (command === "fade_channel_project_publications_list") {
          if (params.workspace_id === "org_ws_a") {
            return envelope({ publications: [rowMineA, rowOtherA] });
          }
          if (params.workspace_id === "org_ws_b") {
            return envelope({ publications: [rowMineB] });
          }
          if (params.workspace_id === "org_ws_broken") {
            return errorEnvelope("CHANNEL_OFFLINE", "Channel C unavailable");
          }
        }
        throw new Error("unexpected command " + command);
      })
    );

    render(
      <I18nProvider initialLocale="en">
        <ProjectsListView
          projects={[]}
          channelProjects={[]}
          activeWorkspace={personalWorkspace}
          onOpenProject={() => undefined}
          onProjectsChanged={() => undefined}
        />
      </I18nProvider>
    );

    fireEvent.click(screen.getByTestId("projects-my-publications-btn"));
    await waitFor(() => {
      expect(screen.getByTestId("project-publication-row-pub_mine_a")).toBeTruthy();
      expect(screen.getByTestId("project-publication-row-pub_mine_b")).toBeTruthy();
    });
    expect(screen.queryByTestId("project-publication-row-pub_other_a")).toBeNull();
    expect(
      screen.queryByTestId("project-publication-row-pub_mine_b")
        ?.compareDocumentPosition(screen.getByTestId("project-publication-row-pub_mine_a")) ?? 0
    ).toBe(Node.DOCUMENT_POSITION_FOLLOWING);
    expect(screen.getByTestId("projects-my-publications-panel").textContent).toContain(
      "Channel B"
    );
    expect(screen.getByTestId("projects-my-publications-panel").textContent).toContain(
      "Channel A"
    );
    expect(screen.getByTestId("projects-my-publications-panel").textContent).not.toContain(
      "Channel C unavailable"
    );
    expect(
      screen.getByTestId("project-publication-submission-note-pub_mine_a").textContent
    ).toContain("Submission note original");
    expect(
      screen.getByTestId("project-publication-review-note-pub_mine_b").textContent
    ).toContain("Rejected on B");
    expect(
      screen.queryByTestId("project-publication-review-note-pub_mine_a")
    ).toBeNull();
    const manifestA = screen.getByTestId("project-pub-snapshot-pub_mine_a-summary");
    expect(manifestA.textContent).toContain("Server-verified manifest");
    expect(screen.getByTestId("project-pub-snapshot-pub_mine_a-digest").textContent).toContain(
      MANIFEST_SHA
    );
    const historyCalls = calls.filter(
      (c) => c.command === "fade_channel_project_publications_list"
    );
    expect(historyCalls.map((c) => c.params.workspace_id).sort()).toEqual([
      "org_ws_a",
      "org_ws_b",
      "org_ws_broken",
    ]);
  });

  it("D09 & A5: enables review/rollback buttons by effective_actions across built-in and custom roles and displays no-auto-app-rollback note", async () => {
    const stubWorkbenchFetch = () =>
      vi.stubGlobal(
        "fetch",
        vi.fn(async (_url: string, init?: RequestInit) => {
          const body = JSON.parse(String(init?.body ?? "{}")) as {
            request: { command: string; params: Record<string, unknown> };
          };
          const { command } = body.request;
          if (command === "fade_channel_project_publications_list") {
            return envelope({
              ok: true,
              can_review: true,
              publications: [
                publishedRow,
                {
                  ...publishedRow,
                  publication_id: "pub_pending_d09",
                  status: "pending_review",
                  review_note: null,
                },
              ],
            });
          }
          if (command === "fade_channel_project_revisions") {
            return envelope({
              ok: true,
              revisions: [
                {
                  project_id: "proj_review",
                  revision: 1,
                  sha256: MANIFEST_SHA,
                  approved_by: "m_owner",
                  created_at: "2026-12-28T01:00:00Z",
                },
              ],
            });
          }
          return envelope({ ok: true, roles: [], members: [], projects: [], assets: [] });
        })
      );

    // 1. Developer without approve action sees disabled review & rollback buttons.
    stubWorkbenchFetch();
    const devGrant = {
      ...memberGrant,
      role_id: "developer",
      role_name: "Developer",
      effective_actions: ["project_read_meta", "project_publish_submit"],
    } as unknown as React.ComponentProps<typeof ChannelOrgWorkbench>["memberGrant"];
    render(
      <I18nProvider initialLocale="en">
        <ChannelOrgWorkbench
          activeTab="review"
          onTabChange={() => undefined}
          activeWorkspace={{ ...orgWorkspace, active_role_id: "developer", active_role_name: "Developer" }}
          memberGrant={devGrant}
          onWorkspaceChanged={() => undefined}
          directoryContent={null}
          templatesContent={null}
        />
      </I18nProvider>
    );
    const devApproveBtn = (await screen.findByTestId(
      "channel-pub-approve-pub_pending_d09"
    )) as HTMLButtonElement;
    expect(devApproveBtn.disabled).toBe(true);
    cleanup();

    // 2. Custom role with ProjectPublishApprove sees enabled review & rollback buttons and rollback note.
    stubWorkbenchFetch();
    const customGrant = {
      ...memberGrant,
      role_id: "role_release_mgr",
      role_name: "Release Manager",
      effective_actions: ["project_read_meta", "project_publish_approve", "role_manage"],
    } as unknown as React.ComponentProps<typeof ChannelOrgWorkbench>["memberGrant"];
    render(
      <I18nProvider initialLocale="en">
        <ChannelOrgWorkbench
          activeTab="review"
          onTabChange={() => undefined}
          activeWorkspace={{
            ...orgWorkspace,
            active_role_id: "role_release_mgr",
            active_role_name: "Release Manager",
          }}
          memberGrant={customGrant}
          onWorkspaceChanged={() => undefined}
          directoryContent={null}
          templatesContent={null}
        />
      </I18nProvider>
    );
    const customApproveBtn = (await screen.findByTestId(
      "channel-pub-approve-pub_pending_d09"
    )) as HTMLButtonElement;
    expect(customApproveBtn.disabled).toBe(false);
    fireEvent.click(await screen.findByTestId("channel-pub-revisions-pub_review_1"));
    const rollbackNoteBanner = await screen.findByTestId("channel-rollback-runtime-note-proj_review");
    expect(rollbackNoteBanner.textContent).toMatch(/does NOT automatically roll back/i);
    const customRollbackBtn = (await screen.findByTestId(
      "channel-rev-rollback-proj_review-1"
    )) as HTMLButtonElement;
    expect(customRollbackBtn.disabled).toBe(false);
  });
});
