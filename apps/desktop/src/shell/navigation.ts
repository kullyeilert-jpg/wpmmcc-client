import {
  Bot,
  Boxes,
  Cloud,
  Code2,
  Container,
  FileText,
  KanbanSquare,
  LayoutGrid,
  Link2,
  PackageCheck,
  Radio,
  Settings,
  Shield,
  TestTube2,
  TriangleAlert,
  type LucideIcon,
} from "lucide-react";
import type { MessageKey, TranslateFn } from "../i18n";

export type MainMenuViewId =
  | "projects"
  | "apps"
  | "containers"
  | "agents"
  | "channels"
  | "settings";

export type GlobalViewId = "home" | MainMenuViewId;

export type LegacyGlobalViewId =
  | "home"
  | "projects"
  | "apps"
  | "containers"
  | "servers"
  | "agents"
  | "mcp"
  | "solutions"
  | "workflows"
  | "channels"
  | "org_admin"
  | "templates"
  | "tasks"
  | "integrations"
  | "settings"
  | "account"
  | "cli";

export type ShellUtilityViewId = "account" | "cli";

export type ProjectViewId =
  | "overview"
  | "environment"
  | "resources"
  | "board"
  | "preview"
  | "issues"
  | "safety"
  | "collab"
  | "delivery";

export type ShellLocation =
  | { kind: "global"; view: GlobalViewId }
  | { kind: "project"; view: ProjectViewId };

export interface GlobalViewDef {
  id: GlobalViewId;
  labelKey: MessageKey;
  descKey: MessageKey;
  icon: LucideIcon;
}

export const MAIN_MENU_VIEW_IDS: readonly MainMenuViewId[] = [
  "projects",
  "apps",
  "containers",
  "agents",
  "channels",
  "settings",
];

export const MAIN_MENU_VIEWS: readonly GlobalViewDef[] = [
  { id: "projects", labelKey: "shellGlobalProjects", descKey: "shellGlobalProjectsDesc", icon: Code2 },
  { id: "apps", labelKey: "shellGlobalApps", descKey: "shellGlobalAppsDesc", icon: LayoutGrid },
  { id: "containers", labelKey: "shellGlobalContainers", descKey: "shellGlobalContainersDesc", icon: Container },
  { id: "agents", labelKey: "shellGlobalAgents", descKey: "shellGlobalAgentsDesc", icon: Bot },
  { id: "channels", labelKey: "shellGlobalChannels", descKey: "shellGlobalChannelsDesc", icon: Radio },
  { id: "settings", labelKey: "shellGlobalSettings", descKey: "shellGlobalSettingsDesc", icon: Settings },
];

export const GLOBAL_VIEWS: readonly GlobalViewDef[] = [
  { id: "home", labelKey: "shellGlobalWorkbench", descKey: "shellGlobalWorkbenchDesc", icon: Boxes },
  ...MAIN_MENU_VIEWS,
];

export const TOPBAR_UTILITY_VIEW_DEFS: Record<
  ShellUtilityViewId,
  { id: ShellUtilityViewId; labelKey: MessageKey; descKey: MessageKey; icon: LucideIcon }
> = {
  account: {
    id: "account",
    labelKey: "shellGlobalAccount",
    descKey: "shellGlobalAccountDesc",
    icon: Cloud,
  },
  cli: {
    id: "cli",
    labelKey: "shellGlobalCli",
    descKey: "shellGlobalCliDesc",
    icon: FileText,
  },
};

export function resolveGlobalViewDef(view: GlobalViewId): GlobalViewDef {
  return GLOBAL_VIEWS.find((g) => g.id === view) ?? GLOBAL_VIEWS[0];
}

/** Main navigation always renders exactly the six menus in canonical order. */
export function visibleGlobalViewsForWorkspace(
  _isOrgWorkspace: boolean
): readonly GlobalViewDef[] {
  return MAIN_MENU_VIEWS;
}

export interface GlobalNavGroupDef {
  id: "main";
  shortLabelKey: MessageKey;
  labelKey: MessageKey;
  items: readonly GlobalViewDef[];
}

/** @deprecated Main navigation is a flat list; kept for older imports. */
export function groupedGlobalViewsForWorkspace(
  _isOrgWorkspace: boolean
): readonly GlobalNavGroupDef[] {
  return [
    {
      id: "main",
      shortLabelKey: "shellNavMain",
      labelKey: "shellNavMainFull",
      items: MAIN_MENU_VIEWS,
    },
  ];
}

export interface GlobalRouteTarget {
  view: GlobalViewId;
  tab?: string;
  subTab?: string;
  category?: string;
}

export type LegacyViewRedirectMap = Record<LegacyGlobalViewId, GlobalRouteTarget>;

export const LEGACY_VIEW_REDIRECTS: LegacyViewRedirectMap = {
  home: { view: "home" },
  projects: { view: "projects" },
  apps: { view: "apps" },
  containers: { view: "containers" },
  servers: { view: "containers", tab: "servers" },
  agents: { view: "agents" },
  mcp: { view: "apps", tab: "mcp" },
  solutions: {
    view: "projects",
    tab: "projectTemplates",
    category: "industrySolutions",
  },
  workflows: { view: "apps", category: "workflow_app" },
  channels: { view: "channels" },
  org_admin: { view: "channels", tab: "admin" },
  templates: { view: "projects", tab: "projectTemplates" },
  tasks: { view: "projects", tab: "tasks" },
  integrations: { view: "settings", tab: "integrations", subTab: "git" },
  settings: { view: "settings" },
  account: { view: "settings", tab: "general", subTab: "account" },
  cli: { view: "settings", tab: "advanced", subTab: "cli" },
};

export function resolveLegacyGlobalRoute(
  view: string | null | undefined,
  subTab?: string | null
): GlobalRouteTarget {
  const raw = (view ?? "").trim();
  if (!raw) return { view: "home" };
  if (raw === "templates") {
    return resolveLegacyTemplateRoute(subTab);
  }
  if (raw === "integrations") {
    return resolveLegacyIntegrationsRoute(subTab);
  }
  if (raw === "settings" && subTab) {
    const mapped = mapLegacySettingsTab(subTab);
    return { view: "settings", ...mapped };
  }
  if (raw in LEGACY_VIEW_REDIRECTS) {
    return { ...LEGACY_VIEW_REDIRECTS[raw as LegacyGlobalViewId] };
  }
  return { view: "home" };
}

export interface GlobalNavDetail {
  tab?: string | null;
  subTab?: string | null;
  category?: string | null;
}

const PRIMARY_GLOBAL_VIEWS = new Set<string>([
  "home",
  "projects",
  "apps",
  "containers",
  "agents",
  "channels",
  "settings",
]);

export function resolveGlobalNavTarget(
  view: string | null | undefined,
  detail?: GlobalNavDetail | null
): GlobalRouteTarget {
  const raw = (view ?? "").trim();
  const tab = detail?.tab?.trim() || undefined;
  const subTab = detail?.subTab?.trim() || undefined;
  const category = detail?.category?.trim() || undefined;
  if (PRIMARY_GLOBAL_VIEWS.has(raw)) {
    const normalizedSubTab =
      raw === "settings" && subTab ? mapLegacySettingsTab(subTab).subTab ?? subTab : subTab;
    const base: GlobalRouteTarget =
      raw === "settings"
        ? resolveLegacyGlobalRoute("settings", normalizedSubTab)
        : { view: raw as GlobalViewId };
    return {
      ...base,
      ...(tab ? { tab } : {}),
      ...(normalizedSubTab ? { subTab: normalizedSubTab } : {}),
      ...(category ? { category } : {}),
    };
  }
  if (raw === "templates") return resolveLegacyTemplateRoute(subTab);
  if (raw === "integrations") return resolveLegacyIntegrationsRoute(subTab);
  return resolveLegacyGlobalRoute(raw, subTab);
}

export function resolveLegacyTemplateRoute(subTab?: string | null): GlobalRouteTarget {
  const sub = (subTab ?? "").trim();
  switch (sub) {
    case "channelTemplates":
      return { view: "channels", tab: "templates" };
    case "mcp":
      return { view: "apps", tab: "mcp" };
    case "oss":
      return { view: "projects", tab: "oss" };
    case "skills":
      return { view: "agents", tab: "skills" };
    case "plugins":
      return { view: "agents", tab: "plugins" };
    case "industrySolutions":
      return {
        view: "projects",
        tab: "projectTemplates",
        category: "industrySolutions",
      };
    case "projectTemplates":
    default:
      return { view: "projects", tab: "projectTemplates" };
  }
}

export function resolveLegacyIntegrationsRoute(subTab?: string | null): GlobalRouteTarget {
  const sub = (subTab ?? "").trim();
  switch (sub) {
    case "connectors":
      return { view: "apps", tab: "mcp", subTab: "connectors" };
    case "hosts":
      return { view: "containers", tab: "servers" };
    case "storage":
      return { view: "settings", tab: "backup", subTab: "storage" };
    case "tunnels":
      return { view: "settings", tab: "integrations", subTab: "tunnels" };
    case "models":
      return { view: "settings", tab: "integrations", subTab: "models" };
    case "git":
    default:
      return { view: "settings", tab: "integrations", subTab: "git" };
  }
}

export function mapLegacySettingsTab(tab: string): { tab: string; subTab?: string } {
  switch (tab) {
    case "preferences":
      return { tab: "general" };
    case "system":
      return { tab: "general", subTab: "system" };
    case "account":
      return { tab: "general", subTab: "account" };
    case "localEnv":
      return { tab: "dataStorage", subTab: "localEnv" };
    case "localBackup":
      return { tab: "backup", subTab: "localBackup" };
    case "storageBackup":
      return { tab: "backup", subTab: "storageBackup" };
    case "tunnel":
      return { tab: "integrations", subTab: "tunnels" };
    case "gitAuth":
      return { tab: "integrations", subTab: "git" };
    case "advancedCli":
    case "cli":
      return { tab: "advanced", subTab: "cli" };
    case "advancedDiag":
    case "diagnostics":
      return { tab: "advanced", subTab: "diagnostics" };
    case "storage":
      return { tab: "backup", subTab: "storage" };
    case "tunnels":
      return { tab: "integrations", subTab: "tunnels" };
    case "models":
      return { tab: "integrations", subTab: "models" };
    case "git":
      return { tab: "integrations", subTab: "git" };
    case "general":
    case "dataStorage":
    case "backup":
    case "integrations":
    case "advanced":
      return { tab };
    default:
      return { tab: "general" };
  }
}

export const PROJECT_VIEWS: readonly ProjectViewDef[] = [
  { id: "overview", labelKey: "navCharter", icon: FileText },
  { id: "environment", labelKey: "navEnvironment", icon: Container },
  { id: "resources", labelKey: "navResources", icon: Link2 },
  { id: "board", labelKey: "navBoard", icon: KanbanSquare },
  { id: "preview", labelKey: "navPreview", icon: TestTube2 },
  { id: "issues", labelKey: "navIssues", icon: TriangleAlert },
  { id: "safety", labelKey: "navSafety", icon: Shield },
  { id: "collab", labelKey: "navCollab", icon: Cloud },
  { id: "delivery", labelKey: "navDelivery", icon: PackageCheck },
];

export interface ProjectViewDef {
  id: ProjectViewId;
  labelKey: MessageKey;
  icon: LucideIcon;
}

export const PROJECT_NAV_ITEMS: readonly ProjectViewDef[] = PROJECT_VIEWS;

export function projectProfileLabelKey(profile: string | null | undefined): MessageKey {
  switch (profile) {
    case "web":
      return "shellModeWeb";
    case "script":
      return "shellModeScript";
    case "ai-llm":
      return "shellModeAi";
    case "monorepo":
      return "shellModeMulti";
    case "app":
      return "shellModeApp";
    case "hardware":
      return "shellModeHardware";
    default:
      return "shellModeWeb";
  }
}

export function projectModeLabelKey(mode: string | null | undefined): MessageKey {
  switch (mode) {
    case "CONTENT_LOCAL":
      return "shellModeContentLocal";
    case "DEPLOY_PROD":
      return "shellModeDeployProd";
    case "DEV_LOCAL":
    default:
      return "shellModeDevLocal";
  }
}

export type PrimaryCtaSpec =
  | { kind: "goto_project_view"; view: ProjectViewId; labelKey: MessageKey }
  | { kind: "open_wizard"; labelKey: MessageKey }
  | { kind: "refresh_doctor"; labelKey: MessageKey };

export function primaryCtaFor(
  location: ShellLocation,
  profile: string | null | undefined
): PrimaryCtaSpec | null {
  if (location.kind === "project") {
    switch (profile) {
      case "web":
        return { kind: "goto_project_view", view: "preview", labelKey: "shellCtaOpenPreview" };
      case "script":
        return { kind: "goto_project_view", view: "preview", labelKey: "shellCtaRunTask" };
      case "ai-llm":
        return { kind: "goto_project_view", view: "preview", labelKey: "shellCtaOpenEval" };
      default:
        return { kind: "goto_project_view", view: "environment", labelKey: "shellCtaManageServices" };
    }
  }

  switch (location.view) {
    case "home":
    case "projects":
      return { kind: "open_wizard", labelKey: "shellCtaNewProject" };
    default:
      return null;
  }
}

export interface PaletteProjectBrief {
  root_path: string;
  name: string;
}

export interface PaletteItem {
  id: string;
  groupKey: MessageKey;
  label: string;
  keywords: string;
  action:
    | {
        kind: "global";
        view: GlobalViewId;
        tab?: string;
        subTab?: string;
        category?: string;
      }
    | { kind: "project_view"; view: ProjectViewId }
    | { kind: "select_project"; projectDir: string }
    | { kind: "open_wizard" }
    | { kind: "refresh_doctor" }
    | { kind: "toggle_locale" };
}

export function buildPaletteItems(params: {
  t: TranslateFn;
  hasActiveProject: boolean;
  projects: readonly PaletteProjectBrief[];
  isOrgWorkspace?: boolean;
}): PaletteItem[] {
  const { t, hasActiveProject, projects } = params;
  const items: PaletteItem[] = [];

  items.push({
    id: "global:home",
    groupKey: "shellCommandGroupGlobal",
    label: t("shellGlobalWorkbench"),
    keywords: t("paletteKeywordsHome"),
    action: { kind: "global", view: "home" },
  });

  const routeKeywords: Record<MainMenuViewId, string> = {
    projects: `${t("shellGlobalProjects")} ${t("paletteKeywordsProjects")}`,
    apps: `${t("shellGlobalApps")} ${t("paletteKeywordsApps")}`,
    containers: `${t("shellGlobalContainers")} ${t("paletteKeywordsContainers")}`,
    agents: `${t("shellGlobalAgents")} ${t("paletteKeywordsAgents")}`,
    channels: `${t("shellGlobalChannels")} ${t("paletteKeywordsChannels")}`,
    settings: `${t("shellGlobalSettings")} ${t("paletteKeywordsSettings")}`,
  };

  for (const g of MAIN_MENU_VIEWS) {
    items.push({
      id: `global:${g.id}`,
      groupKey: "shellCommandGroupGlobal",
      label: t(g.labelKey),
      keywords: `${g.id} ${t(g.labelKey)} ${t(g.descKey)} ${routeKeywords[g.id as MainMenuViewId] ?? ""}`,
      action: { kind: "global", view: g.id },
    });
  }

  const aliasDefs: Array<{
    id: string;
    labelKey: MessageKey;
    keywords: string;
    target: GlobalRouteTarget;
  }> = [
    {
      id: "route:solutions",
      labelKey: "shellGlobalSolutions",
      keywords: t("paletteKeywordsSolutions"),
      target: {
        view: "projects",
        tab: "projectTemplates",
        category: "industrySolutions",
      },
    },
    {
      id: "route:projectTemplates",
      labelKey: "projectsSubTabTemplates",
      keywords: t("paletteKeywordsProjectTemplates"),
      target: { view: "projects", tab: "projectTemplates" },
    },
    {
      id: "route:mcp",
      labelKey: "shellGlobalMcp",
      keywords: t("paletteKeywordsMcp"),
      target: { view: "apps", tab: "mcp", category: "data_connection" },
    },
    {
      id: "route:workflows",
      labelKey: "shellGlobalWorkflows",
      keywords: t("paletteKeywordsWorkflows"),
      target: { view: "apps", category: "workflow_app" },
    },
    {
      id: "route:servers",
      labelKey: "shellGlobalServers",
      keywords: t("paletteKeywordsServers"),
      target: { view: "containers", tab: "servers" },
    },
    {
      id: "route:integrations",
      labelKey: "shellGlobalIntegrations",
      keywords: t("paletteKeywordsIntegrations"),
      target: { view: "settings", tab: "integrations", subTab: "git" },
    },
    {
      id: "route:tasks",
      labelKey: "shellGlobalTasks",
      keywords: t("paletteKeywordsTasks"),
      target: { view: "projects", tab: "tasks" },
    },
    {
      id: "route:channelAdmin",
      labelKey: "shellGlobalOrgAdmin",
      keywords: t("paletteKeywordsChannelAdmin"),
      target: { view: "channels", tab: "admin" },
    },
    {
      id: "route:cli",
      labelKey: "shellGlobalCli",
      keywords: t("paletteKeywordsCli"),
      target: { view: "settings", tab: "advanced", subTab: "cli" },
    },
  ];

  for (const alias of aliasDefs) {
    items.push({
      id: alias.id,
      groupKey: "shellCommandGroupGlobal",
      label: t(alias.labelKey),
      keywords: `${alias.keywords} ${t(alias.labelKey)}`,
      action: { kind: "global", ...alias.target },
    });
  }

  if (hasActiveProject) {
    for (const p of PROJECT_VIEWS) {
      items.push({
        id: `proj-view:${p.id}`,
        groupKey: "shellCommandGroupProject",
        label: t(p.labelKey),
        keywords: `${p.id} ${t(p.labelKey)}`,
        action: { kind: "project_view", view: p.id },
      });
    }
  }

  for (const proj of projects) {
    items.push({
      id: `project:${proj.root_path}`,
      groupKey: "shellCommandGroupProjects",
      label: proj.name || proj.root_path,
      keywords: `${proj.name} ${proj.root_path}`,
      action: { kind: "select_project", projectDir: proj.root_path },
    });
  }

  items.push(
    {
      id: "action:wizard",
      groupKey: "shellCommandGroupActions",
      label: t("shellNewProjectBtn"),
      keywords: `wizard new create project ${t("shellNewProjectBtn")}`,
      action: { kind: "open_wizard" },
    },
    {
      id: "action:doctor",
      groupKey: "shellCommandGroupActions",
      label: t("shellCtaRefreshDoctor"),
      keywords: `doctor hardware refresh ${t("shellCtaRefreshDoctor")}`,
      action: { kind: "refresh_doctor" },
    },
    {
      id: "action:locale",
      groupKey: "shellCommandGroupActions",
      label: "Switch ZH / EN",
      keywords: "language locale switch zh en",
      action: { kind: "toggle_locale" },
    }
  );

  return items;
}

export function filterPaletteItems(items: readonly PaletteItem[], query: string): PaletteItem[] {
  const trimmed = query.trim().toLowerCase();
  if (!trimmed) return [...items];
  return items.filter(
    (item) =>
      item.label.toLowerCase().includes(trimmed) ||
      item.keywords.toLowerCase().includes(trimmed)
  );
}
