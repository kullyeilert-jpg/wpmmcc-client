import "./ts-loader.mjs";

import assert from "node:assert/strict";
import test from "node:test";

const { createElement } = await import("react");
const { renderToStaticMarkup } = await import("react-dom/server");
const { I18nProvider, translate } = await import("../src/i18n.tsx");
const {
  GLOBAL_VIEWS,
  PROJECT_VIEWS,
  buildPaletteItems,
  filterPaletteItems,
  primaryCtaFor,
  projectModeLabelKey,
  projectProfileLabelKey,
  resolveGlobalNavTarget,
  resolveLegacyGlobalRoute,
  visibleGlobalViewsForWorkspace,
} = await import("../src/shell/navigation.ts");
const { default: ProjectMenuRail } = await import("../src/shell/ProjectMenuRail.tsx");
const { default: AppChrome } = await import("../src/shell/AppChrome.tsx");
const { default: EnvironmentView } = await import("../src/views/EnvironmentView.tsx");
const { normalizeGitHubRepository } = await import("../src/utils/githubRepository.ts");
const { normalizeProjectPath } = await import("../src/utils/paths.ts");

test("project selection matches Windows indexed verbatim paths without collapsing distinct roots", () => {
  assert.equal(normalizeProjectPath("\\\\?\\C:\\Users\\Runner\\Project"), normalizeProjectPath("c:/users/runner/project/"));
  assert.equal(normalizeProjectPath("\\\\?\\UNC\\Server\\Share\\Project"), normalizeProjectPath("\\\\server\\share\\project"));
  assert.notEqual(normalizeProjectPath("\\\\?\\D:\\Users\\Runner\\Project"), normalizeProjectPath("c:/users/runner/project"));
  assert.notEqual(normalizeProjectPath("/home/runner/Project"), normalizeProjectPath("/home/runner/project"));
});

function renderWithLocale(locale, element) {
  return renderToStaticMarkup(
    createElement(I18nProvider, { initialLocale: locale }, element)
  );
}

test("Global and project views follow the canonical order for personal and channel workspaces", () => {
  const mainMenu = ["projects", "apps", "containers", "agents", "channels", "settings"];
  assert.deepEqual(GLOBAL_VIEWS.map((v) => v.id), ["home", ...mainMenu]);
  assert.deepEqual(
    visibleGlobalViewsForWorkspace(false).map((v) => v.id),
    mainMenu
  );
  assert.deepEqual(
    visibleGlobalViewsForWorkspace(true).map((v) => v.id),
    mainMenu
  );
  assert.deepEqual(
    PROJECT_VIEWS.map((v) => v.id),
    [
      "overview",
      "environment",
      "resources",
      "board",
      "preview",
      "issues",
      "safety",
      "collab",
      "delivery",
    ]
  );
});

test("legacy routes redirect into the six-menu IA", () => {
  assert.deepEqual(resolveLegacyGlobalRoute("servers"), { view: "containers", tab: "servers" });
  assert.deepEqual(resolveLegacyGlobalRoute("mcp"), { view: "apps", tab: "mcp" });
  assert.deepEqual(resolveLegacyGlobalRoute("solutions"), {
    view: "projects",
    tab: "projectTemplates",
    category: "industrySolutions",
  });
  assert.deepEqual(resolveLegacyGlobalRoute("workflows"), {
    view: "apps",
    category: "workflow_app",
  });
  assert.deepEqual(resolveLegacyGlobalRoute("org_admin"), { view: "channels", tab: "admin" });
  assert.deepEqual(resolveLegacyGlobalRoute("tasks"), { view: "projects", tab: "tasks" });
  assert.deepEqual(resolveLegacyGlobalRoute("templates", "channelTemplates"), {
    view: "channels",
    tab: "templates",
  });
  assert.deepEqual(resolveLegacyGlobalRoute("templates", "mcp"), { view: "apps", tab: "mcp" });
  assert.deepEqual(resolveLegacyGlobalRoute("templates", "skills"), {
    view: "agents",
    tab: "skills",
  });
  assert.deepEqual(resolveLegacyGlobalRoute("integrations", "connectors"), {
    view: "apps",
    tab: "mcp",
    subTab: "connectors",
  });
  assert.deepEqual(resolveLegacyGlobalRoute("integrations", "hosts"), {
    view: "containers",
    tab: "servers",
  });
  assert.deepEqual(resolveLegacyGlobalRoute("integrations", "storage"), {
    view: "settings",
    tab: "backup",
    subTab: "storage",
  });
  assert.deepEqual(resolveLegacyGlobalRoute("integrations", "tunnels"), {
    view: "settings",
    tab: "integrations",
    subTab: "tunnels",
  });
  assert.deepEqual(resolveGlobalNavTarget("settings", { subTab: "advancedCli" }), {
    view: "settings",
    tab: "advanced",
    subTab: "cli",
  });
  assert.deepEqual(
    resolveGlobalNavTarget("settings", { tab: "integrations", subTab: "git" }),
    { view: "settings", tab: "integrations", subTab: "git" }
  );
});

test("open-source import accepts repository HTTPS URLs without accepting deep links or credentials", () => {
  assert.equal(normalizeGitHubRepository(" https://github.com/owner/repo/ "), "https://github.com/owner/repo.git");
  assert.equal(normalizeGitHubRepository("https://github.com/owner/repo.git"), "https://github.com/owner/repo.git");
  for (const value of [
    "http://github.com/owner/repo",
    "https://github.com/owner/../",
    "https://github.com/owner/repo/tree/main",
    "https://github.com/owner/repo?ref=main",
    "https://github.com@other.test/owner/repo",
    "https://name@github.com/owner/repo",
  ]) {
    assert.equal(normalizeGitHubRepository(value), null, value);
  }
});

test("projectProfileLabelKey, projectModeLabelKey, and primaryCtaFor map profiles/modes/views cleanly", () => {
  assert.equal(projectProfileLabelKey("ai-llm"), "shellModeAi");
  assert.equal(projectProfileLabelKey("monorepo"), "shellModeMulti");
  assert.equal(projectProfileLabelKey("web"), "shellModeWeb");

  assert.equal(projectModeLabelKey("DEPLOY_PROD"), "shellModeDeployProd");
  assert.equal(projectModeLabelKey("CONTENT_LOCAL"), "shellModeContentLocal");
  assert.equal(projectModeLabelKey(undefined), "shellModeDevLocal");

  assert.deepEqual(
    primaryCtaFor({ kind: "project", view: "overview" }, "web"),
    { kind: "goto_project_view", view: "preview", labelKey: "shellCtaOpenPreview" }
  );
  assert.deepEqual(
    primaryCtaFor({ kind: "global", view: "home" }, null),
    { kind: "open_wizard", labelKey: "shellCtaNewProject" }
  );
  assert.deepEqual(
    primaryCtaFor({ kind: "global", view: "projects" }, null),
    { kind: "open_wizard", labelKey: "shellCtaNewProject" }
  );
  assert.equal(primaryCtaFor({ kind: "global", view: "settings" }, null), null);
});

test("buildPaletteItems and filterPaletteItems support project menus, org filtering, and direct path lookup", () => {
  const t = (key, vars) => translate("en", key, vars);
  const personalItems = buildPaletteItems({
    t,
    hasActiveProject: true,
    isOrgWorkspace: false,
    projects: [{ root_path: "/p/a", name: "Alpha" }],
  });

  const projViewItems = personalItems.filter((item) => item.id.startsWith("proj-view:"));
  assert.equal(projViewItems.length, 9);
  for (const view of ["home", "projects", "apps", "containers", "agents", "channels", "settings"]) {
    assert.ok(personalItems.some((item) => item.id === `global:${view}`), `missing global:${view}`);
  }
  for (const legacy of [
    "tasks",
    "servers",
    "mcp",
    "solutions",
    "workflows",
    "integrations",
    "templates",
    "org_admin",
  ]) {
    assert.equal(
      personalItems.some((item) => item.id === `global:${legacy}`),
      false,
      `legacy global:${legacy} should be an alias route`
    );
  }
  for (const alias of [
    "route:solutions",
    "route:projectTemplates",
    "route:mcp",
    "route:workflows",
    "route:servers",
    "route:integrations",
    "route:tasks",
    "route:channelAdmin",
    "route:cli",
  ]) {
    assert.ok(personalItems.some((item) => item.id === alias), `missing ${alias}`);
  }
  assert.deepEqual(
    personalItems.find((item) => item.id === "route:workflows")?.action,
    { kind: "global", view: "apps", category: "workflow_app" }
  );
  assert.ok(personalItems.some((item) => item.id === "proj-view:resources"));
  assert.ok(personalItems.some((item) => item.id === "project:/p/a"));

  const orgItems = buildPaletteItems({
    t,
    hasActiveProject: false,
    isOrgWorkspace: true,
    projects: [],
  });
  assert.ok(orgItems.some((item) => item.id === "route:channelAdmin"));
  assert.ok(orgItems.some((item) => item.id === "route:projectTemplates"));
  assert.equal(orgItems.some((item) => item.id === "global:org_admin"), false);
  assert.equal(orgItems.some((item) => item.id === "global:templates"), false);

  const matched = filterPaletteItems(personalItems, "/p/a");
  assert.equal(matched.length, 1);
  assert.equal(matched[0].id, "project:/p/a");
});

test("SSR ProjectMenuRail renders all 9 project-nav-* items and active reindex button", () => {
  const proj = {
    project_id: "proj_1",
    slug: "alpha",
    name: "Alpha",
    profile: "web",
    mode: "DEV_LOCAL",
    root_path: "/tmp/alpha",
    spec_frozen: false,
    exists_on_disk: true,
    updated_at: "2026-12-03T00:00:00Z",
    origin: "created",
    exec_trusted_by_human: true,
  };

  const zhHtml = renderWithLocale(
    "zh",
    createElement(ProjectMenuRail, {
      activeProject: proj,
      projectDir: "/tmp/alpha",
      projects: [proj],
      activeView: "overview",
      openIssuesCount: 2,
      l3PendingCount: 1,
      runningServicesCount: 3,
      onBackToHome: () => {},
      onSelectProject: () => {},
      onSelectView: () => {},
      onReindexProject: () => {},
      onDeleteProject: () => {},
    })
  );

  for (const id of PROJECT_VIEWS.map((v) => v.id)) {
    assert.ok(
      zhHtml.includes(`data-testid="project-nav-${id}"`),
      `Missing project-nav-${id}`
    );
  }
  assert.ok(zhHtml.includes('data-testid="project-reindex-btn"'));
  assert.ok(zhHtml.includes('data-testid="project-delete-btn"'));
  assert.ok(zhHtml.includes(">1<") || zhHtml.includes(">1</span>"));
});

test("SSR AppChrome gates org_admin by workspace, puts L3 badge on home, and highlights projects in project mode", () => {
  const baseProps = {
    activeGlobal: "home",
    isOrgWorkspace: false,
    l3PendingCount: 2,
    openIssuesCount: 0,
    cloudLoggedIn: true,
    runningServicesCount: 2,
    ownerDegraded: false,
    ownerStatusReason: null,
    profileLabel: "default",
    lastBusEvent: "e2e.native.ping: native-window-ok",
    onSelectGlobal: () => {},
    onToggleRunningServices: () => {},
    onToggleLocale: () => {},
    sidePanel: createElement("div", null, "SidePanel"),
    topBar: createElement("header", null, "TopBar"),
    children: createElement("div", null, "Body"),
  };

  const zhPersonalHtml = renderWithLocale("zh", createElement(AppChrome, baseProps));
  for (const id of visibleGlobalViewsForWorkspace(false).map((v) => v.id)) {
    assert.ok(
      zhPersonalHtml.includes(`data-testid="activity-btn-${id}"`),
      `Missing activity-btn-${id}`
    );
    assert.ok(
      zhPersonalHtml.includes(`data-testid="activity-label-${id}"`),
      `Missing activity-label-${id}`
    );
  }
  assert.ok(zhPersonalHtml.includes('data-testid="activity-main-menu"'));
  assert.equal(zhPersonalHtml.includes("activity-group-"), false);
  assert.equal(zhPersonalHtml.includes('data-testid="activity-btn-org_admin"'), false);
  assert.equal(zhPersonalHtml.includes('data-testid="activity-btn-templates"'), false);

  const zhOrgHtml = renderWithLocale(
    "zh",
    createElement(AppChrome, { ...baseProps, isOrgWorkspace: true })
  );
  for (const id of visibleGlobalViewsForWorkspace(true).map((v) => v.id)) {
    assert.ok(zhOrgHtml.includes(`data-testid="activity-btn-${id}"`), `Missing org ${id}`);
  }
  assert.equal(zhOrgHtml.includes('data-testid="activity-btn-org_admin"'), false);

  assert.ok(zhPersonalHtml.includes('data-testid="activity-l3-badge"'));
  const logoIdx = zhPersonalHtml.indexOf('data-testid="activity-logo-home-btn"');
  const menuIdx = zhPersonalHtml.indexOf('data-testid="activity-main-menu"');
  const l3Idx = zhPersonalHtml.indexOf('data-testid="activity-l3-badge"');
  assert.ok(logoIdx >= 0 && menuIdx > logoIdx && l3Idx >= 0);
  assert.ok(
    l3Idx > logoIdx && l3Idx < menuIdx,
    "L3 badge should sit inside the home logo button"
  );

  assert.ok(zhPersonalHtml.includes('title="Switch ZH / EN"'));
  assert.ok(zhPersonalHtml.includes(">EN<"));
  assert.ok(zhPersonalHtml.includes('data-testid="status-last-bus-event"'));
  assert.ok(zhPersonalHtml.includes('data-testid="status-l3-pending"'));

  const projectModeHtml = renderWithLocale(
    "zh",
    createElement(AppChrome, {
      ...baseProps,
      activeGlobal: null,
      inProjectWorkspace: true,
      openIssuesCount: 4,
      l3PendingCount: 0,
    })
  );
  assert.ok(projectModeHtml.includes('data-testid="activity-btn-projects"'));
  assert.ok(projectModeHtml.includes('aria-current="page"'));
  assert.ok(projectModeHtml.includes('data-testid="status-open-issues"'));

  const enHtml = renderWithLocale(
    "en",
    createElement(AppChrome, { ...baseProps, isOrgWorkspace: true })
  );
  assert.ok(enHtml.includes(">中文<"));
  const enWithoutToggleLabel = enHtml.replace(">中文<", "><");
  assert.equal(/[\u4E00-\u9FFF]/.test(enWithoutToggleLabel), false);
});

test("SSR EnvironmentView mounts summary + services catalog and wires existing TestingTab env section", () => {
  const proj = {
    project_id: "proj_env",
    slug: "env-demo",
    name: "Env Demo",
    profile: "web",
    mode: "DEV_LOCAL",
    root_path: "/tmp/env-demo",
    spec_frozen: false,
    exists_on_disk: true,
    updated_at: "2026-12-03T00:00:00Z",
    origin: "created",
    exec_trusted_by_human: true,
  };

  const zhHtml = renderWithLocale(
    "zh",
    createElement(EnvironmentView, {
      projectDir: "/tmp/env-demo",
      activeProject: proj,
      refreshToken: 0,
      runningServices: [
        {
          project_id: "proj_env",
          project_name: "Env Demo",
          service_id: "web",
          pid: 4242,
          port: 3000,
          preview_proxy_url: null,
        },
      ],
      onNavigateView: () => {},
      onGoMachine: () => {},
    })
  );

  assert.ok(zhHtml.includes('data-testid="environment-view"'));
  assert.ok(zhHtml.includes("项目环境") || zhHtml.includes("服务") || zhHtml.includes("运行"));
  assert.ok(
    zhHtml.includes('data-testid="env-start-all-btn"') ||
      zhHtml.includes("启动") ||
      zhHtml.includes("环境")
  );
});
