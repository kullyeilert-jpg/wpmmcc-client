import React from "react";
import { describe, it, expect, vi, afterEach, beforeEach } from "vitest";
import { render, screen, waitFor, cleanup, fireEvent } from "@testing-library/react";
import { I18nProvider } from "../../src/i18n";
import ProjectChannelInfoPanel from "../../src/components/ProjectChannelInfoPanel";
import type { FadeWorkspaceDto } from "../../src/controllers/fadeWorkspaceController";
import type { ChannelAwareProjectDto } from "../../src/services/channelAdmin";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  delete (window as unknown as { __WPMMCC_UI_BRIDGE__?: unknown }).__WPMMCC_UI_BRIDGE__;
});

interface CommandLogEntry {
  command: string;
  params: Record<string, unknown>;
}

const PREVIEW_ID = "snap_0123456789abcdef0123456789abcdef";
const PREVIEW_SHA = "a".repeat(64);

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
      error: {
        code,
        message,
        hint: null,
        retryable: true,
      },
      meta: {
        duration_ms: 0,
        truncated: false,
        untrusted_log_excerpt: null,
        full_log_path: null,
      },
    }),
  };
}

const workspaces = [
  {
    workspace_id: "personal",
    workspace_type: "personal",
    display_name: "Personal",
    org_server_url: null,
  },
  {
    workspace_id: "org_ws_a",
    workspace_type: "organization",
    display_name: "Channel A",
    org_server_url: "http://channel-a.invalid",
  },
  {
    workspace_id: "org_ws_b",
    workspace_type: "organization",
    display_name: "Channel B",
    org_server_url: "http://channel-b.invalid",
  },
] as unknown as FadeWorkspaceDto[];

const personalWorkspace = workspaces[0];

const localProject = {
  project_id: "local_pub",
  name: "Local Publish Project",
  path: "/tmp/local-pub",
  status: "developing",
  current_revision: null,
  base_revision: null,
  remote_only: false,
  export_allowed: true,
  channel_origin: null,
} as unknown as ChannelAwareProjectDto;

const previewData = {
  ok: true,
  snapshot_id: PREVIEW_ID,
  source_workspace_id: "personal",
  local_project_id: "local_pub",
  display_name: "Local Publish Project",
  archive_sha256: PREVIEW_SHA,
  archive_size_bytes: 1234,
  total_uncompressed_bytes: 4096,
  file_count: 2,
  files: [
    { path: "src/main.rs", size_bytes: 1024, sha256: "b".repeat(64) },
    { path: "README.md", size_bytes: 3072, sha256: "c".repeat(64) },
  ],
  excluded: [".env", "node_modules/"],
  created_at: "2026-12-28T00:00:00Z",
  remote_only: false,
  working_copy_origin: null,
  pending_channel_workspace_ids: [],
};

const serverManifest = {
  schema_version: 1,
  display_name: "Local Publish Project",
  archive_sha256: PREVIEW_SHA,
  archive_size_bytes: 1234,
  verified_by_server: true,
  verified_at: "2026-12-28T00:00:01Z",
  files: previewData.files,
  excluded: previewData.excluded,
  diff: {
    base_revision: null,
    is_initial: true,
    previous_manifest_available: true,
    added_count: 2,
    removed_count: 0,
    modified_count: 0,
    unchanged_count: 0,
    added_files: previewData.files,
    removed_files: [],
    modified_files: [],
  },
};

function publicationPayload(input: {
  id: string;
  status: string;
  target: string;
  note: string;
  approved: boolean;
}) {
  return {
    ok: true,
    approved: input.approved,
    publication: {
      publication_id: input.id,
      source_kind: "local_publish",
      target_project_id: input.target,
      submitted_by_member_id: "m_1",
      status: input.status,
      display_name: "Local Publish Project",
      archive_sha256: PREVIEW_SHA,
      archive_size_bytes: 1234,
      submission_note: input.note,
      manifest_json: serverManifest,
    },
    project: { asset_id: input.target },
    revision: { revision: 1 },
    channel_project_id: input.target,
    local_project_id: "local_pub",
    archive_sha256: PREVIEW_SHA,
    archive_size_bytes: 1234,
    snapshot_id: PREVIEW_ID,
    manifest_json: serverManifest,
  };
}

describe("ProjectChannelInfoPanel snapshot preview and independent channel publication", () => {
  beforeEach(() => {
    (window as unknown as { __WPMMCC_UI_BRIDGE__?: { token: string } }).__WPMMCC_UI_BRIDGE__ = {
      token: "publish-ui-test",
    };
  });

  it("freezes preview, keeps per-channel policy and receipts independent, and retries only the failed channel", async () => {
    let bFailedOnce = false;
    let publishACalls = 0;
    let publishBCalls = 0;
    const calls: CommandLogEntry[] = [];

    vi.stubGlobal(
      "fetch",
      vi.fn(async (_url: string, init?: RequestInit) => {
        const body = JSON.parse(String(init?.body ?? "{}")) as {
          request: { command: string; params: Record<string, unknown> };
        };
        const { command, params } = body.request;
        calls.push({ command, params });
        if (command === "fade_workspace_list") {
          return envelope({ workspaces });
        }
        if (command === "fade_channel_project_publish_preview") {
          return envelope(previewData);
        }
        if (command === "fade_channel_project_publish") {
          if (params.channel_workspace_id === "org_ws_a") {
            publishACalls += 1;
            return envelope(
              publicationPayload({
                id: "pub_a",
                status: "approved",
                target: "proj_a",
                note: String(params.note ?? ""),
                approved: true,
              })
            );
          }
          if (params.channel_workspace_id === "org_ws_b") {
            publishBCalls += 1;
            if (!bFailedOnce) {
              bFailedOnce = true;
              return errorEnvelope(
                "CHANNEL_REJECTED",
                "Channel B rejected the publication"
              );
            }
            return envelope(
              publicationPayload({
                id: "pub_b",
                status: "pending_review",
                target: "proj_b",
                note: String(params.note ?? ""),
                approved: false,
              })
            );
          }
        }
        throw new Error("unexpected command " + command);
      })
    );

    render(
      <I18nProvider initialLocale="en">
        <ProjectChannelInfoPanel
          projectDir="/tmp/local-pub"
          project={localProject}
          activeWorkspace={personalWorkspace}
          onProjectsChanged={() => undefined}
        />
      </I18nProvider>
    );

    await waitFor(() => {
      expect(screen.getByTestId("project-publish-dest-org_ws_a")).toBeTruthy();
      expect(screen.getByTestId("project-publish-dest-org_ws_b")).toBeTruthy();
    });
    expect(
      (screen.getByTestId("project-publish-dest-select-org_ws_a") as HTMLInputElement).checked
    ).toBe(true);
    expect(
      (screen.getByTestId("project-publish-dest-select-org_ws_b") as HTMLInputElement).checked
    ).toBe(false);
    expect(
      (screen.getByTestId("project-publish-export-allowed-org_ws_a") as HTMLInputElement).checked
    ).toBe(false);
    expect(
      (screen.getByTestId("project-publish-remote-only-org_ws_a") as HTMLInputElement).checked
    ).toBe(false);
    expect(
      (screen.getByTestId("project-publish-submit-btn") as HTMLButtonElement).disabled
    ).toBe(true);
    expect(screen.getByTestId("project-publish-preview-none").textContent).toContain(
      "No frozen snapshot"
    );
    expect(screen.getByTestId("project-publish-section").textContent).toContain(
      "Export policy does not mean an export was performed"
    );
    expect(calls.filter((c) => c.command === "fade_channel_project_publish")).toHaveLength(0);

    fireEvent.click(screen.getByTestId("project-publish-preview-btn"));
    await waitFor(() => {
      expect(screen.getByTestId("project-publish-preview-frozen").textContent).toContain(
        PREVIEW_ID
      );
    });
    const previewCall = calls.find(
      (c) => c.command === "fade_channel_project_publish_preview"
    );
    expect(previewCall?.params).toEqual({
      source_workspace_id: "personal",
      project_id: "local_pub",
      display_name: "Local Publish Project",
    });
    expect(screen.getByTestId("project-publish-preview-summary").textContent).toContain(
      "2 files"
    );
    expect(screen.getByTestId("project-publish-preview-summary").textContent).toContain(
      "Pending server verification"
    );
    expect(screen.getByTestId("project-publish-preview-digest").textContent).toContain(
      PREVIEW_SHA
    );
    expect(
      screen.getByTestId("project-publish-preview-file-src/main.rs").textContent
    ).toContain("src/main.rs");
    expect(screen.getByTestId("project-publish-preview-excluded").textContent).toContain(".env");
    expect(screen.getByTestId("project-publish-preview-excluded").textContent).toContain(
      "node_modules/"
    );
    expect(screen.getByTestId("project-publish-preview-diff-summary").textContent).toContain(
      "2 added"
    );
    expect(
      (screen.getByTestId("project-publish-submit-btn") as HTMLButtonElement).disabled
    ).toBe(false);

    fireEvent.change(screen.getByTestId("project-publish-display-name-org_ws_a"), {
      target: { value: "Project A" },
    });
    fireEvent.change(screen.getByTestId("project-publish-note-org_ws_a"), {
      target: { value: "Release note A" },
    });
    fireEvent.click(screen.getByTestId("project-publish-export-allowed-org_ws_a"));

    fireEvent.click(screen.getByTestId("project-publish-dest-select-org_ws_b"));
    await waitFor(() => {
      expect(screen.getByTestId("project-publish-note-org_ws_b")).toBeTruthy();
    });
    expect(
      (screen.getByTestId("project-publish-export-allowed-org_ws_b") as HTMLInputElement).checked
    ).toBe(false);
    expect(
      (screen.getByTestId("project-publish-remote-only-org_ws_b") as HTMLInputElement).checked
    ).toBe(false);
    fireEvent.change(screen.getByTestId("project-publish-display-name-org_ws_b"), {
      target: { value: "Project on B" },
    });
    fireEvent.change(screen.getByTestId("project-publish-note-org_ws_b"), {
      target: { value: "Release note B" },
    });
    fireEvent.click(screen.getByTestId("project-publish-export-allowed-org_ws_b"));
    fireEvent.click(screen.getByTestId("project-publish-remote-only-org_ws_b"));
    expect(
      screen.getByTestId("project-publish-export-policy-hint-org_ws_a").textContent
    ).toContain("only sets export policy");
    expect(
      screen.getByTestId("project-publish-export-policy-hint-org_ws_b").textContent
    ).toContain("only sets export policy");

    fireEvent.click(screen.getByTestId("project-publish-submit-btn"));
    await waitFor(() => {
      expect(screen.getByTestId("project-publish-receipt-org_ws_a")).toBeTruthy();
      expect(screen.getByTestId("project-publish-dest-error-org_ws_b")).toBeTruthy();
    });

    const publishCalls = calls.filter((c) => c.command === "fade_channel_project_publish");
    expect(publishCalls).toHaveLength(2);
    expect(publishCalls[0].params).toEqual({
      source_workspace_id: "personal",
      channel_workspace_id: "org_ws_a",
      project_id: "local_pub",
      target_project_id: null,
      base_revision: null,
      source_kind: "local_publish",
      display_name: "Project A",
      remote_only: false,
      export_allowed: true,
      note: "Release note A",
      snapshot_id: PREVIEW_ID,
      expected_archive_sha256: PREVIEW_SHA,
    });
    expect(publishCalls[1].params).toEqual({
      source_workspace_id: "personal",
      channel_workspace_id: "org_ws_b",
      project_id: "local_pub",
      target_project_id: null,
      base_revision: null,
      source_kind: "local_publish",
      display_name: "Project on B",
      remote_only: true,
      export_allowed: false,
      note: "Release note B",
      snapshot_id: PREVIEW_ID,
      expected_archive_sha256: PREVIEW_SHA,
    });
    expect(
      screen.getByTestId("project-publish-dest-org_ws_a").textContent
    ).toContain("Approved and active");
    expect(
      screen.getByTestId("project-publish-receipt-org_ws_a").textContent
    ).toContain("pub_a");
    expect(
      screen.getByTestId("project-publish-receipt-org_ws_a").textContent
    ).toContain("proj_a");
    expect(
      screen.getByTestId("project-publish-receipt-org_ws_a").textContent
    ).toContain("Release note A");
    expect(
      screen.getByTestId("project-publish-dest-org_ws_b").textContent
    ).toContain("Submission failed");
    expect(
      screen.getByTestId("project-publish-dest-error-org_ws_b").textContent
    ).toContain("Channel B rejected the publication");
    expect(
      screen.queryByTestId("project-publish-dest-retry-org_ws_a")
    ).toBeNull();
    expect(
      screen.getByTestId("project-publish-dest-retry-org_ws_b")
    ).toBeTruthy();
    expect(screen.getByTestId("project-channel-action-error").textContent).toContain(
      "Channel B rejected the publication"
    );
    expect(screen.getByTestId("project-channel-action-notice").textContent).toContain(
      "1 approved, 0 pending review, 1 failed"
    );

    fireEvent.click(screen.getByTestId("project-publish-dest-retry-org_ws_b"));
    await waitFor(() => {
      expect(screen.getByTestId("project-publish-receipt-org_ws_b")).toBeTruthy();
    });
    expect(publishACalls).toBe(1);
    expect(publishBCalls).toBe(2);
    const afterRetryPublishCalls = calls.filter(
      (c) => c.command === "fade_channel_project_publish"
    );
    expect(afterRetryPublishCalls).toHaveLength(3);
    expect(afterRetryPublishCalls[2].params).toMatchObject({
      channel_workspace_id: "org_ws_b",
      note: "Release note B",
      remote_only: true,
      export_allowed: false,
      snapshot_id: PREVIEW_ID,
      expected_archive_sha256: PREVIEW_SHA,
    });
    expect(
      screen.getByTestId("project-publish-dest-org_ws_a").textContent
    ).toContain("Approved and active");
    expect(
      screen.getByTestId("project-publish-receipt-org_ws_a").textContent
    ).toContain("pub_a");
    expect(
      screen.getByTestId("project-publish-dest-org_ws_b").textContent
    ).toContain("Pending review");
    expect(
      screen.getByTestId("project-publish-receipt-org_ws_b").textContent
    ).toContain("pub_b");
    expect(
      screen.getByTestId("project-publish-receipt-org_ws_b").textContent
    ).toContain("proj_b");
    expect(
      screen.getByTestId("project-publish-receipt-org_ws_b").textContent
    ).toContain("Release note B");
    expect(screen.queryByTestId("project-publish-dest-error-org_ws_b")).toBeNull();
    expect(screen.getByTestId("project-channel-action-notice").textContent).toContain(
      "0 approved, 1 pending review, 0 failed"
    );
    expect(calls.some((c) => c.command === "fade_channel_project_export")).toBe(false);
  });

  it("limits a working copy to its origin channel and keeps target revision context", async () => {
    const calls: CommandLogEntry[] = [];
    const workingCopy = {
      ...localProject,
      project_id: "local_wc",
      name: "Working Copy",
      current_revision: 2,
      base_revision: 2,
      channel_origin: {
        workspace_id: "org_ws_a",
        workspace_name: "Channel A",
        project_id: "proj_a",
        base_revision: 2,
        current_revision: 2,
        working_copy: true,
      },
    } as unknown as ChannelAwareProjectDto;

    vi.stubGlobal(
      "fetch",
      vi.fn(async (_url: string, init?: RequestInit) => {
        const body = JSON.parse(String(init?.body ?? "{}")) as {
          request: { command: string; params: Record<string, unknown> };
        };
        const { command, params } = body.request;
        calls.push({ command, params });
        if (command === "fade_workspace_list") {
          return envelope({ workspaces });
        }
        if (command === "fade_channel_runtime_container_candidates") {
          return envelope({
            ok: true,
            context: {
              local_workspace_id: "personal",
              channel_workspace_id: "org_ws_a",
              channel_project_id: "proj_a",
              project_revision: 2,
              project_name: "Working Copy",
              remote_only: false,
            },
            containers: [],
          });
        }
        if (command === "fade_channel_project_publish_preview") {
          return envelope({
            ...previewData,
            snapshot_id: "snap_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            local_project_id: "local_wc",
            display_name: "Working Copy",
            working_copy_origin: workingCopy.channel_origin,
          });
        }
        if (command === "fade_channel_project_publish") {
          return envelope(
            publicationPayload({
              id: "pub_wc",
              status: "approved",
              target: "proj_a",
              note: "Working copy fix",
              approved: true,
            })
          );
        }
        throw new Error("unexpected command " + command);
      })
    );

    render(
      <I18nProvider initialLocale="en">
        <ProjectChannelInfoPanel
          projectDir="/tmp/local-wc"
          project={workingCopy}
          activeWorkspace={personalWorkspace}
          onProjectsChanged={() => undefined}
        />
      </I18nProvider>
    );

    await waitFor(() => {
      expect(screen.getByTestId("project-publish-dest-org_ws_a")).toBeTruthy();
    });
    expect(screen.queryByTestId("project-publish-dest-org_ws_b")).toBeNull();
    expect(screen.getByTestId("project-publish-section").textContent).toContain(
      "A working copy can only submit back to its origin channel."
    );
    fireEvent.click(screen.getByTestId("project-publish-preview-btn"));
    await waitFor(() => {
      expect(screen.getByTestId("project-publish-preview-frozen")).toBeTruthy();
    });
    fireEvent.change(screen.getByTestId("project-publish-note-org_ws_a"), {
      target: { value: "Working copy fix" },
    });
    fireEvent.click(screen.getByTestId("project-publish-submit-btn"));
    await waitFor(() => {
      expect(screen.getByTestId("project-publish-receipt-org_ws_a")).toBeTruthy();
    });
    const publishCalls = calls.filter((c) => c.command === "fade_channel_project_publish");
    expect(publishCalls).toHaveLength(1);
    expect(publishCalls[0].params).toMatchObject({
      source_workspace_id: "personal",
      channel_workspace_id: "org_ws_a",
      project_id: "local_wc",
      target_project_id: "proj_a",
      base_revision: 2,
      source_kind: "local_publish",
      note: "Working copy fix",
      snapshot_id: "snap_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      expected_archive_sha256: PREVIEW_SHA,
    });
  });
});
