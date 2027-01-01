import "./ts-loader.mjs";

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const { createElement } = await import("react");
const { renderToStaticMarkup } = await import("react-dom/server");
const { I18nProvider } = await import("../src/i18n.tsx");
const { createDefaultPersonalWorkspace } = await import(
  "../src/controllers/fadeWorkspaceController.ts"
);
const { default: AccountView } = await import("../src/views/AccountView.tsx");
const { default: OrgSeatPanel } = await import("../src/components/OrgSeatPanel.tsx");
const { default: SkillsView } = await import("../src/views/SkillsView.tsx");
const {
  default: FadeOrgAdminView,
  buildOrgTemplateReviewPayload,
  buildRowReviewDraft,
  isAudienceScopeWidening,
  resolveMemberEffectiveActions,
} = await import("../src/views/FadeOrgAdminView.tsx");
const bridge = await import("../src/services/bridge.ts");

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const DESKTOP_SRC = path.resolve(__dirname, "../src");
const CJK_RE = /[\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff]/;

function renderWithLocale(locale, element) {
  return renderToStaticMarkup(createElement(I18nProvider, { initialLocale: locale }, element));
}

function makeOrgWorkspace(overrides = {}) {
  const personal = createDefaultPersonalWorkspace();
  return {
    ...personal,
    workspace_id: "org_ws_instB3_orgB3",
    workspace_type: "organization",
    display_name: "Acme Independent Org",
    organization_id: "orgB3",
    org_instance_id: "instB3",
    org_server_url: "https://org.example.com",
    department_id: "dept_eng",
    active_member_id: "mem_b3_1",
    active_member_login: "alice@org.example.com",
    active_role: "developer",
    license_state: "active",
    connection_state: "active_online",
    policy_version: 5,
    ...overrides,
  };
}

test("O02: AccountView shows 3 clean sections (Free Personal / Connect Org / Collapsed Read-Only Legacy) without conflicting billing panels", () => {
  const accountSrc = fs.readFileSync(path.join(DESKTOP_SRC, "views/AccountView.tsx"), "utf8");
  const orgSeatSrc = fs.readFileSync(path.join(DESKTOP_SRC, "components/OrgSeatPanel.tsx"), "utf8");

  // No conflicting 5-modules / $15-membership / legacy org creation UI
  assert.equal(accountSrc.includes("5 Modules"), false);
  assert.equal(accountSrc.includes("v2AccountModularTitle"), false);
  assert.equal(accountSrc.includes("shellAccountCompareTitle"), false);
  assert.equal(orgSeatSrc.includes("cloud_org_create"), false);

  for (const locale of ["zh", "en"]) {
    const html = renderWithLocale(
      locale,
      createElement(AccountView, {
        refreshToken: 0,
        profileInfo: {
          profile_name: "default",
          instance_id: "inst_local",
          data_dir: "/home/dev/.wpmmcc-dev",
          bin_dir: "/home/dev/.wpmmcc-dev/bin",
          runtimes_dir: "/home/dev/.wpmmcc-dev/runtimes",
          logs_dir: "/home/dev/.wpmmcc-dev/logs",
          daemon_file: "/home/dev/.wpmmcc-dev/daemon.json",
          app_version: "0.1.0",
          default_projects_dir: "/home/dev/projects",
          membership_key: "local",
          membership_dir: "/home/dev/.wpmmcc-dev/memberships/local",
          plugins_dir: "/home/dev/.wpmmcc-dev/memberships/local/plugins",
        },
        onProjectsChanged: () => {},
        onOpenConnectOrgModal: () => {},
      })
    );

    assert.ok(html.includes('data-testid="account-personal-free-section"'));
    assert.ok(html.includes('data-testid="account-connect-org-section"'));
    assert.ok(html.includes('data-testid="account-connect-org-btn"'));
    assert.ok(html.includes('data-testid="account-legacy-migration-section"'));
    assert.match(
      html,
      /<details[^>]*data-testid="account-legacy-migration-details"[^>]*>/,
      "Legacy migration section must be rendered inside a collapsed <details>"
    );
    assert.equal(
      /<details[^>]*data-testid="account-legacy-migration-details"[^>]*\bopen\b/.test(html),
      false,
      "Legacy migration <details> must be collapsed by default"
    );

    // Must NOT render conflicting 5 Modules / $15 membership comparison / seat purchase
    assert.equal(html.includes("5 Modules"), false);
    assert.equal(html.includes("$15"), false);

    if (locale === "en") {
      assert.equal(CJK_RE.test(html), false, "EN AccountView must not leak CJK");
    }
  }

  const orgSeatEn = renderWithLocale("en", createElement(OrgSeatPanel, { refreshToken: 0 }));
  assert.ok(orgSeatEn.includes('data-testid="org-seat-panel"'));
  assert.equal(orgSeatEn.includes("Create organization"), false);
  assert.equal(CJK_RE.test(orgSeatEn), false, "EN OrgSeatPanel must not leak CJK");
});

test("O04: SkillsView never calls legacy cloud_org_skill_catalog or passes independent org IDs to cloud endpoints", () => {
  const src = fs.readFileSync(path.join(DESKTOP_SRC, "views/SkillsView.tsx"), "utf8");
  assert.equal(src.includes("cloud_org_skill_catalog"), false, "Must never call cloud_org_skill_catalog");
  assert.equal(src.includes("cloud_org_skill_import"), false, "Must never call cloud_org_skill_import");
  assert.equal(src.includes("readCurrentOrgId"), false, "Must not read legacy cloud org ID");
  assert.equal(src.includes("/v1/organizations/"), false, "Must not query legacy cloud org path");
  assert.ok(src.includes('command: "skill_catalog"'), "Official skills fetched cleanly via skill_catalog");
  assert.ok(
    src.includes('command: "fade_template_catalog_query"'),
    "Independent org skills fetched strictly via connected org-server catalog query"
  );

  const personal = createDefaultPersonalWorkspace();
  const orgWs = makeOrgWorkspace();

  for (const locale of ["zh", "en"]) {
    const personalHtml = renderWithLocale(
      locale,
      createElement(SkillsView, {
        projectDir: "",
        refreshToken: 0,
        activeWorkspace: personal,
      })
    );
    assert.ok(personalHtml.includes('data-testid="skills-scope-official-section"'));
    assert.ok(personalHtml.includes('data-testid="org-skills-personal-hint"'));
    assert.equal(personalHtml.includes('data-testid="skills-org-submit-panel"'), false);

    const orgHtml = renderWithLocale(
      locale,
      createElement(SkillsView, {
        projectDir: "",
        refreshToken: 0,
        activeWorkspace: orgWs,
      })
    );
    assert.ok(orgHtml.includes('data-testid="skills-scope-official-section"'));
    assert.ok(orgHtml.includes('data-testid="skills-scope-this-org-section"'));
    assert.ok(orgHtml.includes('data-testid="org-skills-reload-btn"'));
    assert.ok(orgHtml.includes('data-testid="skills-org-submit-panel"'));
    assert.equal(orgHtml.includes('data-testid="org-skills-org-id"'), false);

    if (locale === "en") {
      assert.equal(CJK_RE.test(personalHtml), false, "EN SkillsView(personal) leaked CJK");
      assert.equal(CJK_RE.test(orgHtml), false, "EN SkillsView(org) leaked CJK");
    }
  }
});

test("U14: App.tsx Connect Org modal supports dual-mode invite/login, zero 127.0.0.1:9890 default, and probes org identity before invite accept", () => {
  const appSrc = fs.readFileSync(path.join(DESKTOP_SRC, "App.tsx"), "utf8");
  const bridgeSrc = fs.readFileSync(path.join(DESKTOP_SRC, "services/bridge.ts"), "utf8");

  assert.equal(
    appSrc.includes("127.0.0.1:9890"),
    false,
    "App.tsx must never hardcode 127.0.0.1:9890 as default org server URL"
  );
  assert.match(appSrc, /useState\(""\);\s*\/\/|const \[connectOrgUrl, setConnectOrgUrl\] = useState\(""\)/);

  for (const sym of [
    'data-testid="connect-org-mode-invite"',
    'data-testid="connect-org-mode-login"',
    'data-testid="connect-org-probe-btn"',
    'data-testid="connect-org-verified-identity"',
    'data-testid="connect-org-invite-code-input"',
    'data-testid="connect-org-submit-btn"',
    "probeFadeOrgInfo",
    "acceptFadeOrgInviteAndConnect",
    "verifiedOrgForCurrentUrl",
    "humanizeError(",
  ]) {
    assert.ok(appSrc.includes(sym), `App.tsx missing U14 symbol: ${sym}`);
  }

  // Must not construct raw "INVALID_PARAMS:" UI strings
  assert.equal(appSrc.includes("INVALID_PARAMS:"), false);

  // Bridge helpers and PURE_READ classification
  assert.equal(typeof bridge.probeFadeOrgInfo, "function");
  assert.equal(typeof bridge.acceptFadeOrgInviteAndConnect, "function");
  const pureReadMatch = bridgeSrc.match(
    /PURE_READ_REQUEST_COMMANDS\s*=\s*new Set<string>\(\[([\s\S]*?)\]\)/
  );
  assert.ok(pureReadMatch, "Expected PURE_READ_REQUEST_COMMANDS in bridge.ts");
  assert.match(pureReadMatch[1], /"fade_workspace_probe_org_info"/);
  assert.doesNotMatch(pureReadMatch[1], /"fade_workspace_accept_invite_and_connect"/);
});

test("O01/O03/T02/T03/T09: FadeOrgAdminView removes seat-addon & public submission, locks review version/sha256, preserves row audience, and gates actions by effective_actions", () => {
  const src = fs.readFileSync(path.join(DESKTOP_SRC, "views/FadeOrgAdminView.tsx"), "utf8");

  // O01 & T09 (User Decision D3) removals
  assert.equal(src.includes("fade-org-add-seats-btn"), false, "Must remove seat add-on purchase button (O01)");
  assert.equal(src.includes("commercialAddSeatsBtn"), false, "Must remove seat add-on label (O01)");
  assert.equal(
    src.includes("fade-org-tpl-submit-public-btn"),
    false,
    "Must remove org-to-official public template submission button (T09/D3)"
  );
  assert.equal(
    src.includes("submit_public_package"),
    false,
    "Must remove submit_public_package handler (T09/D3)"
  );

  // T02/T03: no shared global all_members selector; passes explicit decision/expected_version/expected_sha256
  assert.equal(src.includes("const [reviewVisibility, setReviewVisibility]"), false);
  assert.ok(src.includes("expected_version:"));
  assert.ok(src.includes("expected_sha256:"));
  assert.ok(src.includes("allow_scope_escalation:"));
  assert.ok(src.includes("decision:"));

  // T02/T03 payload builder preserves original row audience by default (NEVER defaults to all_members!)
  const deptTemplate = {
    template_id: "otpl_dept_only",
    name: "Finance Internal Stack",
    resource_kind: "app_template",
    visibility: "departments",
    latest_version: "2.3.1",
    archive_sha256: "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef",
    review_status: "pending_review",
    approved_internal: false,
    visible_department_ids: ["dept_fin"],
    visible_member_ids: [],
    size_bytes: 4096,
    storage_backend: "org_server_disk",
  };
  const defaultDraft = buildRowReviewDraft(deptTemplate);
  assert.equal(defaultDraft.overrideAudience, false);
  assert.equal(defaultDraft.visibility_mode, "departments");

  const preservedPayload = buildOrgTemplateReviewPayload({
    workspaceId: "org_ws_instB3_orgB3",
    tpl: deptTemplate,
    draft: defaultDraft,
    approved: true,
  });
  assert.equal(preservedPayload.decision, "approve");
  assert.equal(preservedPayload.expected_version, "2.3.1");
  assert.equal(
    preservedPayload.expected_sha256,
    "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef"
  );
  assert.equal(preservedPayload.req.visibility_mode, null, "Must preserve original audience without forcing all_members");
  assert.deepEqual(preservedPayload.req.visible_department_ids, []);
  assert.equal(preservedPayload.allow_scope_escalation, false);

  // T03 scope widening detection
  assert.equal(
    isAudienceScopeWidening("departments", ["dept_fin"], [], "all_members", [], []),
    true,
    "departments -> all_members is scope widening"
  );
  assert.equal(
    isAudienceScopeWidening("members", [], ["mem_1"], "departments", ["dept_fin"], []),
    true,
    "members -> departments is scope widening"
  );
  assert.equal(
    isAudienceScopeWidening("departments", ["dept_fin"], [], "departments", ["dept_fin", "dept_hr"], []),
    true,
    "Adding another department is scope widening"
  );
  assert.equal(
    isAudienceScopeWidening("departments", ["dept_fin", "dept_hr"], [], "departments", ["dept_fin"], []),
    false,
    "Narrowing departments is not scope widening"
  );

  // O03 effective_actions capability gating: Developer vs Owner
  const devGrant = {
    member_id: "mem_dev",
    org_instance_id: "instB3",
    organization_id: "orgB3",
    login_handle: "dev@org.example.com",
    display_name: "Dev",
    role: "developer",
    status: "active",
    extra_actions: [],
    denied_actions: [],
    granted_project_ids: ["p1"],
    export_authorized_project_ids: [],
    granted_host_ids: ["local"],
    granted_app_ids: [],
    authorized_device_ids: ["dev-1"],
    policy_version: 5,
    updated_at: "2026-12-19T00:00:00Z",
  };
  const devCaps = resolveMemberEffectiveActions(devGrant);
  assert.equal(devCaps.has("template_author_internal"), false);
  assert.equal(devCaps.has("template_approve_internal"), false);
  assert.equal(devCaps.has("policy_configure"), false);
  assert.equal(devCaps.has("member_and_device_manage"), false);
  assert.equal(devCaps.has("git_manage"), true);

  const orgWs = makeOrgWorkspace();
  const devHtmlEn = renderWithLocale(
    "en",
    createElement(FadeOrgAdminView, {
      activeWorkspace: orgWs,
      memberGrant: devGrant,
      onWorkspaceChanged: () => {},
      initialOrgTemplates: [deptTemplate],
    })
  );
  assert.equal(devHtmlEn.includes('data-testid="fade-org-add-seats-btn"'), false);
  assert.equal(devHtmlEn.includes('data-testid="fade-org-tpl-submit-public-btn"'), false);
  assert.ok(devHtmlEn.includes('data-testid="fade-org-node-license-panel"'));
  assert.ok(devHtmlEn.includes('data-testid="org-tpl-review-lock-otpl_dept_only"'));
  assert.ok(devHtmlEn.includes("v2.3.1"));
  assert.ok(devHtmlEn.includes("1234567890ab"));
  assert.ok(devHtmlEn.includes("departments [dept_fin]"));
  assert.ok(devHtmlEn.includes('data-testid="fade-org-tpl-create-cap-hint"'));
  assert.ok(devHtmlEn.includes('data-testid="fade-org-review-cap-hint"'));
  assert.ok(devHtmlEn.includes('data-testid="fade-org-policy-cap-hint"'));
  assert.ok(devHtmlEn.includes('data-testid="fade-org-gov-members-link-disabled"'));
  assert.ok(devHtmlEn.includes('data-testid="fade-org-gov-audit-link-disabled"'));
  assert.ok(devHtmlEn.includes('href="https://org.example.com/console#git"'));
  assert.equal(CJK_RE.test(devHtmlEn), false, "EN FadeOrgAdminView(dev) leaked CJK");

  // Owner with explicit effective_actions gets all 6 deep-link hash routes enabled
  const ownerGrant = {
    ...devGrant,
    member_id: "mem_owner",
    role: "owner",
    effective_actions: [
      "member_and_device_manage",
      "git_manage",
      "tunnel_manage",
      "backup_create",
      "audit_read",
      "template_author_internal",
      "template_approve_internal",
      "policy_configure",
    ],
  };
  for (const locale of ["zh", "en"]) {
    const ownerHtml = renderWithLocale(
      locale,
      createElement(FadeOrgAdminView, {
        activeWorkspace: makeOrgWorkspace({ active_role: "owner" }),
        memberGrant: ownerGrant,
        onWorkspaceChanged: () => {},
        initialOrgTemplates: [deptTemplate],
      })
    );
    for (const hash of ["#members", "#git", "#tunnels", "#backups", "#audit", "#templates"]) {
      assert.ok(
        ownerHtml.includes(`href="https://org.example.com/console${hash}"`),
        `Owner FadeOrgAdminView(${locale}) missing deep-link ${hash}`
      );
    }
    assert.equal(ownerHtml.includes('data-testid="fade-org-review-cap-hint"'), false);
    assert.equal(ownerHtml.includes('data-testid="fade-org-policy-cap-hint"'), false);
    if (locale === "en") {
      assert.equal(CJK_RE.test(ownerHtml), false, "EN FadeOrgAdminView(owner) leaked CJK");
    }
  }
});

test("T3-1/T3-2/T3-3: 39-action RBAC contract and shortcut AppUse fail-closed UI guard", async () => {
  const channelAdmin = await import("../src/services/channelAdmin.ts");
  const actionIds = channelAdmin.CHANNEL_ROLE_ACTIONS.map((item) => item.id);
  assert.equal(actionIds.length, 39);
  for (const required of [
    "app_use",
    "app_configure",
    "app_uninstall",
    "node_diagnostics_export",
    "feedback_handle",
  ]) {
    assert.ok(
      actionIds.includes(required),
      `CHANNEL_ROLE_ACTIONS missing ${required}`
    );
  }
  assert.equal(typeof channelAdmin.listChannelJobRoleTemplates, "function");
  assert.equal(typeof channelAdmin.previewChannelMemberEffectivePermissions, "function");

  const appsSrc = fs.readFileSync(path.join(DESKTOP_SRC, "views/FadeAppsCenterView.tsx"), "utf8");
  const launchIdx = appsSrc.indexOf("const handleLaunchShortcut");
  const launchEnd = appsSrc.indexOf("const handleTestDataConnection", launchIdx);
  assert.ok(launchIdx > 0 && launchEnd > launchIdx);
  const launchBody = appsSrc.slice(launchIdx, launchEnd);
  assert.equal(
    launchBody.includes("window.open"),
    false,
    "handleLaunchShortcut MUST NEVER bypass backend AppUse denial via window.open"
  );
  assert.ok(appsSrc.includes("appCapabilities[app.app_id]?.can_use === false"));
  assert.ok(appsSrc.includes("appCapabilities[app.app_id]?.can_configure === false"));
});

test("T3-9 (REQ-22 rule 4): ProjectsListView filters remote-only and unsynced channel projects with consistent tab counts", async () => {
  const { default: ProjectsListView } = await import("../src/views/ProjectsListView.tsx");
  const orgWs = makeOrgWorkspace();
  const localProj = {
    project_id: "proj_local_dev",
    name: "Local Dev Project",
    root_path: "/tmp/local-dev",
    status_derived: "developing",
    updated_at: "2026-12-30T00:00:00Z",
  };
  const channelProjects = [
    {
      envelope: {
        workspace_id: orgWs.workspace_id,
        workspace_type: "organization",
        organization_id: orgWs.organization_id,
        asset_type: "project",
        asset_id: "proj_remote_maint",
        display_name: "Remote Only Production",
        owner_id: orgWs.organization_id,
        created_by: "mem_owner",
        policy_version: 1,
        remote_only: true,
        export_allowed: false,
        created_at: "2026-12-30T00:00:00Z",
        updated_at: "2026-12-30T00:00:00Z",
      },
      current_revision: 3,
      cache_revision: null,
      local_ready: false,
      can_sync: false,
      status: "maintaining",
      status_derived: "developing",
      status_override: "maintaining",
    },
    {
      envelope: {
        workspace_id: orgWs.workspace_id,
        workspace_type: "organization",
        organization_id: orgWs.organization_id,
        asset_type: "project",
        asset_id: "proj_unsynced_dev",
        display_name: "Unsynced Channel App",
        owner_id: orgWs.organization_id,
        created_by: "mem_owner",
        policy_version: 1,
        remote_only: false,
        export_allowed: false,
        created_at: "2026-12-30T00:00:00Z",
        updated_at: "2026-12-30T00:00:00Z",
      },
      current_revision: 1,
      cache_revision: null,
      local_ready: false,
      can_sync: true,
      status: "developing",
      status_derived: "developing",
      status_override: null,
    },
  ];

  // Filtering by "maintaining" MUST show the remote-only channel project and counts MUST sum evenly (all=3, dev=2, maint=1)!
  const htmlMaint = renderWithLocale(
    "en",
    createElement(ProjectsListView, {
      projects: [localProj],
      channelProjects,
      activeWorkspace: orgWs,
      onOpenProject: () => {},
      onProjectsChanged: () => {},
      initialStatusFilter: "maintaining",
    })
  );
  assert.ok(
    htmlMaint.includes('data-testid="channel-project-browse-proj_remote_maint"'),
    "maintaining filter MUST display remote-only maintaining channel project"
  );
  assert.equal(
    htmlMaint.includes('data-testid="channel-project-browse-proj_unsynced_dev"'),
    false,
    "maintaining filter MUST exclude developing channel project"
  );
  assert.match(htmlMaint, /data-testid="projects-status-filter-all"[\s\S]*?>All<[\s\S]*?>3</);
  assert.match(htmlMaint, /data-testid="projects-status-filter-pending"[\s\S]*?>Pending<[\s\S]*?>0</);
  assert.match(htmlMaint, /data-testid="projects-status-filter-developing"[\s\S]*?>Developing<[\s\S]*?>2</);
  assert.match(htmlMaint, /data-testid="projects-status-filter-maintaining"[\s\S]*?>Maintaining<[\s\S]*?>1</);
});
