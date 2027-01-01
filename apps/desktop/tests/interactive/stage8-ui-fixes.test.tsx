import fs from "node:fs";
import path from "node:path";
import React from "react";
import { describe, it, expect, vi, afterEach } from "vitest";
import { render, screen, waitFor, cleanup, fireEvent } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { I18nProvider, MESSAGES } from "../../src/i18n";
import * as bridge from "../../src/services/bridge";
import { createDefaultPersonalWorkspace, type FadeWorkspaceDto } from "../../src/controllers/fadeWorkspaceController";
import FadeOrgAdminView, {
  parseOrgFeedbackListResponse,
  type FadeOrgMemberGrantWithCapsDto,
} from "../../src/views/FadeOrgAdminView";
import FadeAppsCenterView from "../../src/views/FadeAppsCenterView";
import WorkflowsView from "../../src/views/WorkflowsView";
import TemplatesView, {
  matchesOssComposedFilters,
  matchesSkillComposedFilters,
} from "../../src/views/TemplatesView";
import TemplateDetailDrawer from "../../src/components/TemplateDetailDrawer";

if (typeof globalThis.ResizeObserver === "undefined") {
  globalThis.ResizeObserver = class ResizeObserver {
    observe() {}
    unobserve() {}
    disconnect() {}
  };
}

if (!Element.prototype.scrollIntoView) {
  Element.prototype.scrollIntoView = () => {};
}

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

function wrap(ui: React.ReactElement, locale: "zh" | "en" = "en") {
  return <I18nProvider initialLocale={locale}>{ui}</I18nProvider>;
}

const CJK_RE = /[\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff]/;

function makeOrgWorkspace(): FadeWorkspaceDto {
  return {
    workspace_id: "org_ws_stage8",
    workspace_type: "organization",
    display_name: "Acme Stage8 Channel",
    org_instance_id: "inst_stage8",
    organization_id: "org_stage8",
    org_server_url: "https://channel.acme.example",
    active_member_id: "mem_owner",
    active_member_login: "owner@acme.example",
    active_role: "owner",
    department_id: "dept_core",
    device_id: "dev_mac_01",
    connection_state: "active_online",
    license_state: "active",
    policy_version: 3,
    offline_allowed: true,
    offline_lease_expires_at: null,
  };
}

const OWNER_GRANT: FadeOrgMemberGrantWithCapsDto = {
  member_id: "mem_owner",
  org_instance_id: "inst_stage8",
  organization_id: "org_stage8",
  login_handle: "owner@acme.example",
  display_name: "Owner",
  role: "owner",
  status: "active",
  extra_actions: [],
  denied_actions: [],
  granted_project_ids: [],
  export_authorized_project_ids: [],
  granted_host_ids: ["local"],
  granted_app_ids: [],
  authorized_device_ids: ["dev_mac_01"],
  policy_version: 3,
  updated_at: "2026-12-26T00:00:00Z",
  effective_actions: [
    "template_approve_internal",
    "template_author_internal",
    "template_use_org_private",
    "policy_configure",
    "audit_read",
  ],
};

describe("Stage 8 Desktop UI Defect Fixes", () => {
  it("enforces strict http:/https: protocol allowlist in isSafeExternalHttpUrl, openExternalUrl, FadeAppsCenterView & TemplateDetailDrawer", async () => {
    expect(bridge.isSafeExternalHttpUrl("https://docs.wpmmcc.dev/guide")).toBe(true);
    expect(bridge.isSafeExternalHttpUrl("http://127.0.0.1:8080/health")).toBe(true);
    expect(bridge.isSafeExternalHttpUrl("  https://github.com/org/repo  ")).toBe(true);

    expect(bridge.isSafeExternalHttpUrl("")).toBe(false);
    expect(bridge.isSafeExternalHttpUrl("javascript:alert(1)")).toBe(false);
    expect(bridge.isSafeExternalHttpUrl("JAVASCRIPT:alert(document.domain)")).toBe(false);
    expect(bridge.isSafeExternalHttpUrl("data:text/html,<script>alert(1)</script>")).toBe(false);
    expect(bridge.isSafeExternalHttpUrl("file:///etc/passwd")).toBe(false);
    expect(bridge.isSafeExternalHttpUrl("vbscript:msgbox(1)")).toBe(false);
    expect(bridge.isSafeExternalHttpUrl("wpmmcc://auth/callback?token=abc")).toBe(false);
    expect(bridge.isSafeExternalHttpUrl("/relative/path")).toBe(false);
    expect(bridge.isSafeExternalHttpUrl("not a url")).toBe(false);

    const openSpy = vi.spyOn(window, "open").mockImplementation(() => null);
    await bridge.openExternalUrl("javascript:alert(1)");
    await bridge.openExternalUrl("file:///etc/hosts");
    await bridge.openExternalUrl("data:text/plain,hello");
    expect(openSpy).not.toHaveBeenCalled();

    await bridge.openExternalUrl("https://example.com/safe");
    expect(openSpy).toHaveBeenCalledTimes(1);
    expect(openSpy).toHaveBeenCalledWith(
      "https://example.com/safe",
      "_blank",
      "noopener,noreferrer"
    );

    // TemplateDetailDrawer suppresses unsafe external links
    render(
      wrap(
        <TemplateDetailDrawer
          open={true}
          onClose={vi.fn()}
          payload={{
            kind: "oss",
            data: {
              id: 501,
              name: "Safe Link Check",
              url: "javascript:alert(1)",
              homepage: "file:///tmp/evil.html",
              docs_url: "https://example.com/docs",
              delivery_form: "cli_desktop_tool",
            },
          }}
        />,
        "en"
      )
    );
    expect(screen.queryByText(MESSAGES.en.drawerLinkHomepage)).toBeNull();
    expect(screen.queryByText(MESSAGES.en.drawerLinkRepo)).toBeNull();
    expect(screen.queryByText(MESSAGES.en.drawerOssOpenRepoBtn)).toBeNull();
    expect(screen.getByText(MESSAGES.en.drawerLinkDocs)).toBeTruthy();
  });

  it("sanitizes deployment <a href> in FadeAppsCenterView when access_url has a non-http(s) scheme", async () => {
    vi.spyOn(bridge, "dispatch").mockImplementation(async (_dir, req) => {
      if (req.command === "fade_app_list") {
        return {
          ok: true,
          data: {
            workspace_id: "personal",
            remote_targets_available: true,
            remote_targets: [],
            applications: [
              {
                app_id: "app_unsafe",
                workspace_id: "personal",
                name: "Unsafe Scheme App",
                app_type: "managed_service",
                license_spdx: "MIT",
                active_release_id: "rel_1",
                envelope: {
                  display_name: "Unsafe Scheme App",
                  source_kind: "official_template",
                },
              },
              {
                app_id: "app_safe",
                workspace_id: "personal",
                name: "Safe HTTP App",
                app_type: "managed_service",
                license_spdx: "MIT",
                active_release_id: "rel_2",
                envelope: {
                  display_name: "Safe HTTP App",
                  source_kind: "official_template",
                },
              },
            ],
            releases: [],
            deployments: [
              {
                deployment_id: "dep_evil",
                app_id: "app_unsafe",
                release_id: "rel_1",
                target_host_id: "local",
                driver_kind: "docker",
                host_port: 8081,
                access_url: "javascript:alert(1)",
                runtime_state: "runtime_running",
                business_health_state: "business_healthy",
                attached_volume_ids: [],
              },
              {
                deployment_id: "dep_good",
                app_id: "app_safe",
                release_id: "rel_2",
                target_host_id: "local",
                driver_kind: "docker",
                host_port: 8082,
                access_url: "http://127.0.0.1:8082",
                runtime_state: "runtime_running",
                business_health_state: "business_healthy",
                attached_volume_ids: [],
              },
            ],
            backups: [],
            retained_app_data: [],
          },
        } as never;
      }
      return { ok: true, data: {} } as never;
    });

    render(
      wrap(
        <FadeAppsCenterView
          activeWorkspace={createDefaultPersonalWorkspace()}
          refreshToken={0}
          onProjectsChanged={vi.fn()}
          onOpenProjectDir={vi.fn()}
        />,
        "en"
      )
    );

    const evilRow = await screen.findByTestId("fade-deployment-dep_evil");
    expect(evilRow.querySelector("a")).toBeNull();

    const goodRow = await screen.findByTestId("fade-deployment-dep_good");
    const safeAnchor = goodRow.querySelector("a");
    expect(safeAnchor).not.toBeNull();
    expect(safeAnchor?.getAttribute("href")).toBe("http://127.0.0.1:8082");
  });

  it("parses data.feedback, flagged_templates, and stats in FadeOrgAdminView feedback governance queue", async () => {
    const user = userEvent.setup();
    const channelServerPayload = {
      ok: true,
      is_admin_view: true,
      total: 2,
      feedback: [
        {
          feedback_id: "ofb_1001",
          template_id: "otpl_alpha",
          template_name: "Channel Billing Starter",
          issue_type: "wrong_category",
          vote_snapshot: "inaccurate",
          suggested_primary_category: "data-bi",
          suggested_subcategory: "bi",
          summary: "Should be classified under Data & BI",
          details: "Contains Metabase dashboards",
          status: "open",
        },
        {
          feedback_id: "ofb_1002",
          template_id: "otpl_beta",
          template_title: "Internal Gateway",
          issue_type: "broken_deploy",
          vote: "not_helpful",
          summary: "Missing healthcheck port",
          status: "triaged",
        },
      ],
      stats: {
        total_votes: 14,
        helpful_votes: 10,
        not_helpful_votes: 1,
        inaccurate_votes: 3,
        open_feedback: 2,
        total_feedback: 2,
      },
      flagged_templates: [
        {
          template_id: "otpl_alpha",
          name: "Channel Billing Starter",
          primary_category: "app-backend",
          subcategory: "api",
          inaccurate_count: 3,
          open_feedback_count: 2,
        },
      ],
    };

    const parsed = parseOrgFeedbackListResponse(channelServerPayload);
    expect(parsed.items).toHaveLength(2);
    expect(parsed.items[0].template_title).toBe("Channel Billing Starter");
    expect(parsed.items[0].vote).toBe("inaccurate");
    expect(parsed.flaggedTemplates).toHaveLength(1);
    expect(parsed.stats?.inaccurate_votes).toBe(3);

    vi.spyOn(bridge, "dispatch").mockImplementation(async (_dir, req) => {
      if (req.command === "fade_template_catalog_query") {
        return {
          ok: true,
          data: {
            org_templates: [
              {
                template_id: "otpl_beta",
                name: "Internal Gateway",
                resource_kind: "app_template",
                primary_category: "automation-ops",
                subcategory: "gateway-proxy",
              },
              {
                template_id: "otpl_alpha",
                name: "Channel Billing Starter",
                resource_kind: "app_template",
                primary_category: "app-backend",
                subcategory: "api",
              },
            ],
          },
        } as never;
      }
      if (req.command === "org_template_feedback_list") {
        return { ok: true, data: channelServerPayload } as never;
      }
      return { ok: true, data: {} } as never;
    });

    const { container } = render(
      wrap(
        <FadeOrgAdminView
          activeWorkspace={makeOrgWorkspace()}
          memberGrant={OWNER_GRANT}
          onWorkspaceChanged={vi.fn()}
        />,
        "en"
      )
    );

    await user.click(screen.getByTestId("org-fb-gov-toggle-btn"));
    expect(await screen.findByTestId("org-fb-row-ofb_1001")).toBeTruthy();
    expect(screen.getByTestId("org-fb-row-ofb_1002")).toBeTruthy();
    expect(screen.getByTestId("org-fb-gov-stats-badge").textContent).toContain("Open feedback 2");
    expect(screen.getByTestId("org-fb-flagged-templates")).toBeTruthy();

    await user.click(screen.getByTestId("org-fb-flagged-chip-otpl_alpha"));
    expect(
      (screen.getByTestId("org-fb-reclass-template-select") as HTMLSelectElement).value
    ).toBe("otpl_alpha");
    expect(CJK_RE.test(container.textContent || "")).toBe(false);
  });

  it("wires live oss-tag-filter and ext-tag-filter inputs and composes L1/L2 + tag + compatAgent with AND semantics", async () => {
    const user = userEvent.setup();

    expect(
      matchesOssComposedFilters(
        {
          cat: "ai-agents",
          sub: "rag-knowledge",
          delivery_form: "deployable_service",
          tags: "rag, vector, python",
        },
        { domain: "ai-agents", subCat: "rag-knowledge", tag: "vector", form: "all" }
      )
    ).toBe(true);
    expect(
      matchesOssComposedFilters(
        {
          cat: "web-content",
          sub: "cms-portal",
          delivery_form: "deployable_service",
          tags: "cms, vector",
        },
        { domain: "ai-agents", subCat: "all", tag: "vector", form: "all" }
      )
    ).toBe(false);

    expect(
      matchesSkillComposedFilters(
        {
          kind: "skill_md",
          primary_category: "ai-agents",
          subcategory: "coding-assistant",
          category_name: "Coding",
          tags: ["review", "rust"],
          compatible_agents: ["claude-code", "cursor"],
        },
        {
          domain: "ai-agents",
          subCat: "all",
          tag: "rust",
          compatAgent: "cursor",
          kind: "skill_md",
        }
      )
    ).toBe(true);
    expect(
      matchesSkillComposedFilters(
        {
          kind: "skill_md",
          primary_category: "ai-agents",
          subcategory: "coding-assistant",
          category_name: "Coding",
          tags: ["review", "rust"],
          compatible_agents: ["claude-code"],
        },
        {
          domain: "ai-agents",
          subCat: "all",
          tag: "rust",
          compatAgent: "codebuddy",
          kind: "skill_md",
        }
      )
    ).toBe(false);

    const sampleOss = [
      {
        id: 1,
        slug: "dify-rag",
        cat: "ai-agents",
        sub: "rag-knowledge",
        primary_category: "ai-agents",
        subcategory: "rag-knowledge",
        name: "Dify RAG Engine",
        title: "Dify 智能体引擎",
        title_en: "Dify Agentic RAG Engine",
        url: "https://github.com/langgenius/dify",
        lang: "Python",
        stars: 50000,
        tags: "rag,agent",
        desc: "开源大模型应用开发平台",
        tier: "verified",
      },
      {
        id: 2,
        slug: "ollama-runtime",
        cat: "ai-agents",
        sub: "llm-runtime",
        primary_category: "ai-agents",
        subcategory: "llm-runtime",
        name: "Ollama Runtime",
        title: "Ollama 本地模型运行时",
        title_en: "Ollama Local LLM Runtime",
        url: "https://github.com/ollama/ollama",
        lang: "Go",
        stars: 90000,
        tags: "llm,inference",
        desc: "本地运行大语言模型",
        tier: "verified",
      },
    ];

    const sampleSkills = [
      {
        id: "sk_claude_only",
        slug: "claude-reviewer",
        name: "Claude Code Reviewer",
        title: "Claude 代码审查",
        title_en: "Claude Code Reviewer",
        kind: "skill_md",
        primary_category: "ai-agents",
        subcategory: "coding-assistant",
        category_name: "AI",
        publisher: "Official",
        description: "提供代码审查检查清单",
        install_cmd: "",
        tags: ["audit", "review"],
        compatible_agents: ["claude-code"],
      },
      {
        id: "sk_codebuddy",
        slug: "codebuddy-helper",
        name: "CodeBuddy Helper",
        title: "CodeBuddy 助手",
        title_en: "CodeBuddy Helper",
        kind: "skill_md",
        primary_category: "ai-agents",
        subcategory: "coding-assistant",
        category_name: "AI",
        publisher: "Official",
        description: "提供 CodeBuddy 协作规范",
        install_cmd: "",
        tags: ["buddy", "pair"],
        compatible_agents: ["codebuddy"],
      },
    ];

    vi.spyOn(bridge, "dispatch").mockImplementation(async (_dir, req) => {
      if (req.command === "oss_catalog_search") {
        const cat = String((req.params as { category?: string | null })?.category ?? "");
        const filtered = sampleOss.filter((it) => {
          if (!cat) return true;
          if (cat.startsWith("tag:")) {
            const tv = cat.slice(4).toLowerCase();
            return it.tags.split(",").some((t) => t.trim().toLowerCase() === tv);
          }
          return it.primary_category === cat;
        });
        return {
          ok: true,
          data: {
            total: filtered.length,
            items: filtered,
            catalog_version: "2026.12.26",
            sequence: 10,
            sync_source: "local_verified_cache",
          },
        } as never;
      }
      if (req.command === "skill_catalog_search") {
        const cid = String((req.params as { category_id?: string | null })?.category_id ?? "");
        const filtered = sampleSkills.filter((sk) => {
          if (!cid) return true;
          if (cid.startsWith("tag:")) {
            const tv = cid.slice(4).toLowerCase();
            return sk.tags.some((t) => t.toLowerCase() === tv);
          }
          if (cid.startsWith("agent:")) {
            const av = cid.slice(6).toLowerCase();
            return sk.compatible_agents.some((a) => a.toLowerCase() === av);
          }
          return sk.primary_category === cid;
        });
        return {
          ok: true,
          data: {
            total: filtered.length,
            items: filtered,
            catalog_version: "2026.12.26",
            sequence: 10,
            sync_source: "local_verified_cache",
          },
        } as never;
      }
      return { ok: true, data: { items: [], containers: [], tasks: [] } } as never;
    });

    // 1) OSS tab: typing tag filters immediately without clicking Search, and composes with L1 domain + en-US zero-CJK!
    const { container: ossContainer, unmount: unmountOss } = render(
      wrap(
        <TemplatesView
          projectDir=""
          refreshToken={0}
          profileInfo={null}
          initialSubTab="oss"
          onSelectProjectDir={vi.fn()}
          onProjectsChanged={vi.fn()}
          onOpenWizard={vi.fn()}
        />,
        "en"
      )
    );

    expect(await screen.findByTestId("oss-card-1")).toBeTruthy();
    expect(screen.getByTestId("oss-card-2")).toBeTruthy();
    expect(CJK_RE.test(ossContainer.textContent || "")).toBe(false);

    await user.selectOptions(screen.getByTestId("oss-domain-filter"), "ai-agents");
    await user.type(screen.getByTestId("oss-tag-filter"), "rag");
    await waitFor(() => {
      expect(screen.getByTestId("oss-card-1")).toBeTruthy();
      expect(screen.queryByTestId("oss-card-2")).toBeNull();
    });
    unmountOss();

    // 2) Skills tab: typing in ext-tag-filter filters immediately, and L1 + ext-compat-agent-filter compose with AND semantics + en-US zero-CJK!
    const { container: skContainer } = render(
      wrap(
        <TemplatesView
          projectDir=""
          refreshToken={0}
          profileInfo={null}
          initialSubTab="skills"
          onSelectProjectDir={vi.fn()}
          onProjectsChanged={vi.fn()}
          onOpenWizard={vi.fn()}
        />,
        "en"
      )
    );

    expect(await screen.findByTestId("ext-catalog-card-sk_claude_only")).toBeTruthy();
    expect(screen.getByTestId("ext-catalog-card-sk_codebuddy")).toBeTruthy();
    expect(CJK_RE.test(skContainer.textContent || "")).toBe(false);

    await user.type(screen.getByTestId("ext-tag-filter"), "zz_no_such_tag");
    await waitFor(() => {
      expect(screen.queryByTestId("ext-catalog-card-sk_claude_only")).toBeNull();
      expect(screen.queryByTestId("ext-catalog-card-sk_codebuddy")).toBeNull();
    });

    await user.clear(screen.getByTestId("ext-tag-filter"));
    await user.selectOptions(screen.getByTestId("skill-domain-filter"), "ai-agents");
    await waitFor(() => {
      expect(screen.getByTestId("ext-catalog-card-sk_claude_only")).toBeTruthy();
      expect(screen.getByTestId("ext-catalog-card-sk_codebuddy")).toBeTruthy();
    });

    await user.selectOptions(screen.getByTestId("ext-compat-agent-filter"), "codebuddy");
    await waitFor(() => {
      expect(screen.queryByTestId("ext-catalog-card-sk_claude_only")).toBeNull();
      expect(screen.getByTestId("ext-catalog-card-sk_codebuddy")).toBeTruthy();
    });
  });

  it("supports Project Templates L2 All chip, click-again deselection, 0-hit empty-state reset, maturity panel L1/L2 sync, WCAG aria-label, and en-US localization", async () => {
    const user = userEvent.setup();

    vi.spyOn(bridge, "dispatch").mockImplementation(async (_dir, req) => {
      if (req.command === "template_catalog_official") {
        return {
          ok: true,
          data: {
            templates: [
              {
                template_id: "official-web-vite-api",
                name: "现代前后端全栈 Web 起步包",
                version: "1.0.0",
                profile: "web",
                primary_category: "app-backend",
                category: "fullstack",
                description: "内置零依赖本地 Web 前端 + Python HTTP API 服务与 Caddy 反代配方。",
                tags: ["web", "demo"],
                requires_login: false,
                requires_docker: false,
                runtimes: ["python 3.12", "caddy"],
                default_ports: [8080],
                services_summary: ["前端页面 (Web)", "后端接口 (API)", "Caddy 统一网关"],
              },
              {
                template_id: "official-web-admin-saas",
                name: "企业管理后台与 SaaS 控制台模板",
                version: "1.0.0",
                profile: "web",
                primary_category: "app-backend",
                category: "admin-saas",
                description: "开箱即用的 SaaS 管理台前端页面 + Python 业务统计 API 起步包。",
                tags: ["saas"],
                requires_login: false,
                requires_docker: false,
                runtimes: ["python 3.12"],
                default_ports: [8090],
                services_summary: ["管理后台前端", "SaaS 后台 API"],
              },
            ],
          },
        } as never;
      }
      if (req.command === "cloud_templates_list") {
        return {
          ok: true,
          data: { templates: [], next_cursor: null, has_more: false, total_visible: 0 },
        } as never;
      }
      if (req.command === "fade_template_catalog_query") {
        return {
          ok: true,
          data: {
            templates: [
              {
                entry: {
                  template_id: "tpl_official_dev_starter_t1",
                  catalog_scope: "public_official",
                  resource_kind: "dev_template",
                  name: "Rust + Web Fullstack Dev Starter (T1 Dev Import)",
                  version: "1.0.0",
                  license_spdx: "Apache-2.0",
                  official_maintained: true,
                  summary: "已识别技术栈的开发模板（T1：仅支持导入开发，禁止伪装一键直装应用）",
                },
                target_platform: "darwin-aarch64",
                effective_maturity: "T1",
                allows_verified_one_click: false,
                installable: false,
                unavailable_reason: "T1 开发模板不支持直接安装为应用",
              },
              {
                entry: {
                  template_id: "tpl_official_wikijs_t3",
                  catalog_scope: "public_official",
                  resource_kind: "app_template",
                  name: "Official Wiki.js Knowledge Base (T3 Verified Compose)",
                  version: "0.3.0",
                  license_spdx: "MIT",
                  official_maintained: true,
                  summary: "Wiki.js 官方验证通用 Compose 配方模板（T3：开箱一键安装）",
                },
                target_platform: "darwin-aarch64",
                effective_maturity: "T3",
                allows_verified_one_click: true,
                installable: true,
              },
            ],
          },
        } as never;
      }
      if (req.command === "template_demo_list") {
        return { ok: true, data: { demos: [] } } as never;
      }
      return { ok: true, data: {} } as never;
    });

    const { container } = render(
      wrap(
        <TemplatesView
          projectDir=""
          refreshToken={0}
          profileInfo={null}
          initialSubTab="projectTemplates"
          onSelectProjectDir={vi.fn()}
          onProjectsChanged={vi.fn()}
          onOpenWizard={vi.fn()}
        />,
        "en"
      )
    );

    expect(await screen.findByTestId("tpl-official-detail-official-web-vite-api")).toBeTruthy();
    expect(screen.getByTestId("tpl-official-detail-official-web-admin-saas")).toBeTruthy();

    // WCAG aria-label on templates-source-filter
    const sourceSelect = screen.getByTestId("templates-source-filter");
    expect(sourceSelect.getAttribute("aria-label")).toBe(
      MESSAGES.en.tplSourceOriginFilterAriaLabel
    );

    // Zero CJK on en-US Project Templates view (including Official Templates & Maturity Panel!)
    expect(CJK_RE.test(container.textContent || "")).toBe(false);
    expect(container.textContent).toContain("Modern Fullstack Web Starter");

    // Select L1 app-backend -> verifies tpl-l2-filter-all chip appears and maturity panel filters to app-backend
    await user.click(screen.getByTestId("tpl-l1-filter-app-backend"));
    expect(screen.getByTestId("tpl-l2-filter-all")).toBeTruthy();
    expect(screen.getByTestId("fade-tpl-card-tpl_official_dev_starter_t1")).toBeTruthy();
    expect(screen.queryByTestId("fade-tpl-card-tpl_official_wikijs_t3")).toBeNull();

    // Click fullstack L2 chip -> selects it; click AGAIN -> deselects back to all subcategories in app-backend!
    const fullstackChip = screen.getByTestId("tpl-l2-filter-fullstack");
    await user.click(fullstackChip);
    expect(fullstackChip.className).toContain("border-accent");
    expect(screen.getByTestId("tpl-official-detail-official-web-vite-api")).toBeTruthy();
    expect(screen.queryByTestId("tpl-official-detail-official-web-admin-saas")).toBeNull();

    await user.click(fullstackChip);
    expect(fullstackChip.className).not.toContain("border-accent");
    expect(screen.getByTestId("tpl-official-detail-official-web-admin-saas")).toBeTruthy();

    // Click 0-hit L2 chip (healthcare) -> renders empty-state + one-click reset button AND filters maturity panel
    await user.click(screen.getByTestId("tpl-l2-filter-healthcare"));
    expect(screen.queryByTestId("tpl-official-detail-official-web-vite-api")).toBeNull();
    expect(screen.queryByTestId("fade-tpl-card-tpl_official_dev_starter_t1")).toBeNull();
    expect(screen.getByTestId("tpl-filter-empty-state")).toBeTruthy();

    await user.click(screen.getByTestId("tpl-filter-empty-reset"));
    expect(screen.getByTestId("tpl-official-detail-official-web-vite-api")).toBeTruthy();
    expect(screen.getByTestId("tpl-official-detail-official-web-admin-saas")).toBeTruthy();
    expect(screen.getByTestId("fade-tpl-card-tpl_official_wikijs_t3")).toBeTruthy();
  });

  it("self-hydrates green preflight lamps in TemplateDetailDrawer across channel_tpl, connector, and workflow_tpl and preserves Escape modal stack order in WorkflowsView", async () => {
    const user = userEvent.setup();

    vi.spyOn(bridge, "runHardwareDoctor").mockResolvedValue({
      os: "macos",
      arch: "aarch64",
      os_version: "15.0",
      hostname: "dev-mac",
      cpu_brand: "Apple M3",
      cpu_physical_cores: 8,
      cpu_logical_cores: 8,
      ram_total_mb: 16384,
      ram_available_mb: 8192,
      disks: [],
      tools: [
        { name: "node", installed: true, version: "22.0.0", path: "/usr/local/bin/node" },
        { name: "python3", installed: true, version: "3.12.0", path: "/usr/bin/python3" },
      ],
      proxy: { http_proxy: null, https_proxy: null, no_proxy: null },
      gpus: [],
      wsl2_status: null,
      docker_status: { cli_available: true, daemon_reachable: true, detail: "Docker ready" },
      recommendations: [],
    } as never);

    vi.spyOn(bridge, "dispatch").mockImplementation(async (_dir, req) => {
      if (req.command === "agent_scan") {
        return {
          ok: true,
          data: {
            adapters: [
              { id: "claude-code", name: "Claude Code", status: "connected_healthy", detected: true },
              { id: "codex", name: "OpenAI Codex", status: "installed_not_connected", detected: true },
            ],
          },
        } as never;
      }
      if (req.command === "agent_tools_probe") {
        return {
          ok: true,
          data: {
            tools: [
              { tool_id: "npx", binary_name: "npx", installed: true },
              { tool_id: "uvx", binary_name: "uvx", installed: true },
            ],
          },
        } as never;
      }
      if (req.command === "workflow_templates_list") {
        return {
          ok: true,
          data: {
            sync_source: "local_verified_cache",
            items: [
              {
                template_id: "wft_daily_digest",
                name: "Daily PR Digest",
                title_en: "Daily PR Digest",
                version: "1.0.0",
                primary_category: "automation-ops",
                subcategory: "git-cicd",
                description: "Summarize open pull requests",
                tags: ["git", "digest"],
                workflow_json: JSON.stringify({
                  nodes: [{ node_id: "n1", kind: "trigger_manual", label: "Start" }],
                }),
              },
            ],
          },
        } as never;
      }
      return { ok: true, data: { workflows: [], runs: [], items: [] } } as never;
    });

    render(
      wrap(
        <WorkflowsView
          activeWorkspace={createDefaultPersonalWorkspace()}
          refreshToken={0}
        />,
        "en"
      )
    );

    // Open wf-templates-modal
    const openTplModalBtn = await screen.findByTestId("wf-templates-open-btn");
    await user.click(openTplModalBtn);
    expect(await screen.findByTestId("wf-templates-modal")).toBeTruthy();

    // Open workflow_tpl TemplateDetailDrawer on top of wf-templates-modal
    const feedbackBtn = await screen.findByTestId("workflow-tpl-feedback-btn-wft_daily_digest");
    await user.click(feedbackBtn);
    expect(await screen.findByTestId("template-detail-drawer")).toBeTruthy();

    // Verify preflight lamps hydrated to green Ready + 2 installed agents!
    await waitFor(() => {
      const preflightText = screen.getByTestId("drawer-section-preflight").textContent ?? "";
      expect(preflightText).toContain("Installed Agents (2)");
      expect(preflightText).toContain(MESSAGES.en.drawerPreflightReady);
      expect(preflightText).not.toContain("Installed Agents (0)");
    });

    // 1st Escape closes ONLY the topmost TemplateDetailDrawer while keeping wf-templates-modal open!
    fireEvent.keyDown(window, { key: "Escape" });
    await waitFor(() => {
      expect(screen.queryByTestId("template-detail-drawer")).toBeNull();
    });
    expect(screen.getByTestId("wf-templates-modal")).toBeTruthy();

    // 2nd Escape closes wf-templates-modal!
    fireEvent.keyDown(window, { key: "Escape" });
    await waitFor(() => {
      expect(screen.queryByTestId("wf-templates-modal")).toBeNull();
    });

    cleanup();

    // Also verify connector drawer in FadeAppsCenterView hydrates green preflight lamps
    render(
      wrap(
        <FadeAppsCenterView
          activeWorkspace={createDefaultPersonalWorkspace()}
          refreshToken={0}
          connectorsOnly={true}
          onProjectsChanged={vi.fn()}
          onOpenProjectDir={vi.fn()}
          initialMcpPlatforms={[
            {
              platform_id: "github",
              region: "global",
              display_name: "GitHub",
              transport_priority: "official_remote_http",
              remote_mcp_url: "https://api.githubcopilot.com/mcp/",
              oauth_pkce_supported: true,
              auth_kind: "oauth2_pkce",
              capabilities: ["issues"],
              category: "code-devops",
            },
          ]}
        />,
        "en"
      )
    );
    await user.click(await screen.findByTestId("connector-feedback-btn-github"));
    await waitFor(() => {
      const preflightText = screen.getByTestId("drawer-section-preflight").textContent ?? "";
      expect(preflightText).toContain("Installed Agents (2)");
      expect(preflightText).toContain(MESSAGES.en.drawerPreflightReady);
    });
  });

  it("includes an inline SVG data-URI favicon in apps/desktop/index.html to prevent /favicon.ico 404s", () => {
    const indexHtmlPath = path.resolve(__dirname, "../../index.html");
    const html = fs.readFileSync(indexHtmlPath, "utf8");
    expect(html).toContain('rel="icon"');
    expect(html).toContain("data:image/svg+xml,");
  });
});
