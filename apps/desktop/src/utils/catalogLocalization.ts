import type { CatalogTaxonomyBundle } from "../bindings";
import type { Locale, MessageKey, TranslateFn } from "../i18n";
import type { CloudTemplateItemDto, OfficialTemplateSummaryDto } from "../services/bridge";
import {
  resolveDeliveryFormLabelKey,
  resolveDynamicCategoryLabels,
  resolveRuntimeLabelKey,
} from "./templateTaxonomy";

export const CJK_TEXT_RE = /[\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff]/;

export function containsCjk(value?: string | null): boolean {
  if (!value) return false;
  return CJK_TEXT_RE.test(value);
}

export function isEnglishLocale(langOrLocale?: string | null): boolean {
  return typeof langOrLocale === "string" && langOrLocale.trim().toLowerCase().startsWith("en");
}

function humanizeSlugId(raw: string): string {
  const cleaned = raw
    .trim()
    .replace(/^(sk_|plg_|mcp_|official-|tpl_)/i, "")
    .replace(/[-_]+/g, " ")
    .trim();
  if (!cleaned) return raw.trim();
  return cleaned
    .split(/\s+/)
    .map((word) => {
      if (word.length <= 3 && /^(ai|ui|db|bi|api|mcp|rag|iot|cli|cms|erp|crm|etl|llm|sql|ssh|ab)$/i.test(word)) {
        return word.toUpperCase();
      }
      return word.charAt(0).toUpperCase() + word.slice(1);
    })
    .join(" ");
}

function extractLeadingAsciiTitle(raw?: string | null): string | null {
  if (!raw) return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  if (!containsCjk(trimmed)) return trimmed;
  const match = trimmed.match(/^([A-Za-z0-9][A-Za-z0-9 ._+/#&:-]{1,60})/);
  if (!match) return null;
  const candidate = match[1].replace(/[\s:.-]+$/, "").trim();
  return candidate.length >= 2 ? candidate : null;
}

export function stripCjkMarkdownLines(md?: string | null, lang: Locale | string = "zh"): string {
  const raw = (md ?? "").trim();
  if (!raw || !isEnglishLocale(lang) || !containsCjk(raw)) return raw;
  const lines = raw.replace(/\r\n/g, "\n").split("\n");
  const out: string[] = [];
  let inCodeFence = false;
  for (const line of lines) {
    const trimmed = line.trim();
    if (trimmed.startsWith("```")) {
      inCodeFence = !inCodeFence;
      out.push(line);
      continue;
    }
    if (inCodeFence) {
      if (!containsCjk(line)) out.push(line);
      continue;
    }
    if (!containsCjk(line)) {
      out.push(line);
    }
  }
  return out.join("\n").replace(/\n{3,}/g, "\n\n").trim();
}

export interface OssLocalizableLike {
  id: number | string;
  slug?: string;
  name: string;
  title?: string;
  title_en?: string;
  summary?: string;
  summary_en?: string;
  desc?: string;
  desc_en?: string;
  description_md?: string;
  primary_category?: string;
  subcategory?: string;
  cat?: string;
  sub?: string;
  delivery_form?: string;
  lang?: string;
  license?: string;
}

export function resolveOssDisplayTitle(
  item: Pick<OssLocalizableLike, "id" | "slug" | "name" | "title" | "title_en">,
  lang: Locale | string
): { displayTitle: string; subtitleEn: string | null } {
  const enMode = isEnglishLocale(lang);
  const titleEn = item.title_en?.trim() ?? "";
  const name = item.name?.trim() ?? "";
  const title = item.title?.trim() ?? "";

  if (enMode) {
    const displayTitle =
      (titleEn && !containsCjk(titleEn) ? titleEn : "") ||
      (name && !containsCjk(name) ? name : "") ||
      (title && !containsCjk(title) ? title : "") ||
      extractLeadingAsciiTitle(title) ||
      extractLeadingAsciiTitle(name) ||
      (item.slug?.trim() ? humanizeSlugId(item.slug) : String(item.id));
    const altEn =
      name && !containsCjk(name) && name.toLowerCase() !== displayTitle.toLowerCase()
        ? name
        : null;
    return { displayTitle, subtitleEn: altEn };
  }

  const displayTitle = title || name || titleEn || String(item.id);
  const subtitleEn =
    titleEn && titleEn.toLowerCase() !== displayTitle.toLowerCase() ? titleEn : null;
  return { displayTitle, subtitleEn };
}

export function resolveOssDisplaySummary(
  item: OssLocalizableLike,
  lang: Locale | string,
  t: TranslateFn,
  dynamicTaxonomy?: CatalogTaxonomyBundle | null
): string {
  const enMode = isEnglishLocale(lang);
  const summary = item.summary?.trim() ?? "";
  const desc = item.desc?.trim() ?? "";
  if (!enMode) {
    return summary || desc;
  }
  const summaryEn = item.summary_en?.trim() ?? "";
  const descEn = item.desc_en?.trim() ?? "";
  if (summaryEn && !containsCjk(summaryEn)) return summaryEn;
  if (descEn && !containsCjk(descEn)) return descEn;
  if (summary && !containsCjk(summary)) return summary;
  if (desc && !containsCjk(desc)) return desc;

  const cleanMd = stripCjkMarkdownLines(item.description_md, "en")
    .split("\n")
    .map((l) => l.trim())
    .find((l) => l.length > 12 && !l.startsWith("#") && !l.startsWith("```"));
  if (cleanMd) return cleanMd;

  const { displayTitle } = resolveOssDisplayTitle(item, "en");
  const catLabels = resolveDynamicCategoryLabels(
    item.primary_category || item.cat || null,
    item.subcategory || item.sub || null,
    dynamicTaxonomy ?? null,
    "en",
    t
  );
  const category = catLabels.subLabel
    ? `${catLabels.primaryLabel} / ${catLabels.subLabel}`
    : catLabels.primaryLabel;
  const delivery = t(resolveDeliveryFormLabelKey(item.delivery_form || "deployable_service"));
  const metaTokens = [item.lang?.trim(), item.license?.trim()].filter(
    (v): v is string => Boolean(v) && !containsCjk(v)
  );
  const meta = metaTokens.length > 0 ? ` - ${metaTokens.join(" / ")}` : "";
  return t("ossFallbackEnSummary", {
    name: displayTitle,
    category,
    delivery,
    meta,
  });
}

export interface ExtensionLocalizableLike {
  id: string;
  slug?: string;
  name: string;
  title?: string;
  title_en?: string;
  kind?: string;
  runtime?: string;
  publisher?: string;
  primary_category?: string;
  subcategory?: string;
  category_name?: string;
  summary?: string;
  summary_en?: string;
  description?: string;
  description_en?: string;
  description_md?: string;
}

export function resolveExtensionDisplayTitle(
  item: Pick<ExtensionLocalizableLike, "id" | "slug" | "name" | "title" | "title_en">,
  lang: Locale | string
): string {
  const enMode = isEnglishLocale(lang);
  const titleEn = item.title_en?.trim() ?? "";
  const name = item.name?.trim() ?? "";
  const title = item.title?.trim() ?? "";
  if (!enMode) {
    return title || name || titleEn || item.id;
  }
  return (
    (titleEn && !containsCjk(titleEn) ? titleEn : "") ||
    (name && !containsCjk(name) ? name : "") ||
    (title && !containsCjk(title) ? title : "") ||
    extractLeadingAsciiTitle(title) ||
    extractLeadingAsciiTitle(name) ||
    humanizeSlugId(item.slug || item.id)
  );
}

export function resolveExtensionDisplaySummary(
  item: ExtensionLocalizableLike,
  lang: Locale | string,
  t: TranslateFn,
  dynamicTaxonomy?: CatalogTaxonomyBundle | null
): string {
  const enMode = isEnglishLocale(lang);
  const summary = item.summary?.trim() ?? "";
  const description = item.description?.trim() ?? "";
  if (!enMode) {
    return summary || description;
  }
  const summaryEn = item.summary_en?.trim() ?? "";
  const descriptionEn = item.description_en?.trim() ?? "";
  if (summaryEn && !containsCjk(summaryEn)) return summaryEn;
  if (descriptionEn && !containsCjk(descriptionEn)) return descriptionEn;
  if (summary && !containsCjk(summary)) return summary;
  if (description && !containsCjk(description)) return description;

  const cleanMd = stripCjkMarkdownLines(item.description_md, "en")
    .split("\n")
    .map((l) => l.trim())
    .find((l) => l.length > 12 && !l.startsWith("#") && !l.startsWith("```"));
  if (cleanMd) return cleanMd;

  const kindRaw = (item.kind ?? "skill").trim().toLowerCase();
  const kindLabel = kindRaw.startsWith("mcp")
    ? t("drawerKindMcp")
    : kindRaw.includes("plugin")
      ? t("drawerKindPlugin")
      : t("drawerKindSkill");
  const catLabels = resolveDynamicCategoryLabels(
    item.primary_category || null,
    item.subcategory || item.category_name || null,
    dynamicTaxonomy ?? null,
    "en",
    t
  );
  const category = catLabels.subLabel
    ? `${catLabels.primaryLabel} / ${catLabels.subLabel}`
    : catLabels.primaryLabel;
  const runtime = t(resolveRuntimeLabelKey(item.runtime || item.kind || "skill"));
  const pub = item.publisher?.trim() && !containsCjk(item.publisher) ? ` - ${item.publisher.trim()}` : "";
  return t("extFallbackEnSummary", {
    kind: kindLabel,
    category,
    runtime,
    meta: pub,
  });
}

interface OfficialTplI18nEntry {
  nameKey: MessageKey;
  descKey: MessageKey;
  servicesKey?: MessageKey;
}

const OFFICIAL_TEMPLATE_I18N_MAP: Readonly<Record<string, OfficialTplI18nEntry>> = {
  "official-web-vite-api": { nameKey: "offTpl_01_name", descKey: "offTpl_01_desc", servicesKey: "offTpl_01_svcs" },
  "official-web-wordpress-cms": { nameKey: "offTpl_02_name", descKey: "offTpl_02_desc", servicesKey: "offTpl_02_svcs" },
  "official-web-headless-cms": { nameKey: "offTpl_03_name", descKey: "offTpl_03_desc", servicesKey: "offTpl_03_svcs" },
  "official-web-astro-docs": { nameKey: "offTpl_04_name", descKey: "offTpl_04_desc", servicesKey: "offTpl_04_svcs" },
  "official-web-admin-saas": { nameKey: "offTpl_05_name", descKey: "offTpl_05_desc", servicesKey: "offTpl_05_svcs" },
  "official-script-python-uv": { nameKey: "offTpl_06_name", descKey: "offTpl_06_desc", servicesKey: "offTpl_06_svcs" },
  "official-script-etl-batch": { nameKey: "offTpl_07_name", descKey: "offTpl_07_desc", servicesKey: "offTpl_07_svcs" },
  "official-ai-llm-rag": { nameKey: "offTpl_08_name", descKey: "offTpl_08_desc", servicesKey: "offTpl_08_svcs" },
  "official-ai-mcp-agent": { nameKey: "offTpl_09_name", descKey: "offTpl_09_desc", servicesKey: "offTpl_09_svcs" },
  "official-monorepo-fullstack": { nameKey: "offTpl_10_name", descKey: "offTpl_10_desc", servicesKey: "offTpl_10_svcs" },
  "official-monorepo-cms-store": { nameKey: "offTpl_11_name", descKey: "offTpl_11_desc", servicesKey: "offTpl_11_svcs" },
  "official-app-flutter": { nameKey: "offTpl_12_name", descKey: "offTpl_12_desc", servicesKey: "offTpl_12_svcs" },
  "official-app-tauri-desktop": { nameKey: "offTpl_13_name", descKey: "offTpl_13_desc", servicesKey: "offTpl_13_svcs" },
  "official-hardware-pio": { nameKey: "offTpl_14_name", descKey: "offTpl_14_desc", servicesKey: "offTpl_14_svcs" },
  "official-hardware-iot-telemetry": { nameKey: "offTpl_15_name", descKey: "offTpl_15_desc", servicesKey: "offTpl_15_svcs" },
  "official-web-ghost-cms": { nameKey: "offTpl_16_name", descKey: "offTpl_16_desc" },
  "official-web-drupal-cms": { nameKey: "offTpl_17_name", descKey: "offTpl_17_desc" },
  "official-web-wikijs": { nameKey: "offTpl_18_name", descKey: "offTpl_18_desc" },
  "official-web-bookstack": { nameKey: "offTpl_19_name", descKey: "offTpl_19_desc" },
  "official-web-nocodb": { nameKey: "offTpl_20_name", descKey: "offTpl_20_desc" },
  "official-script-minio-objects": { nameKey: "offTpl_21_name", descKey: "offTpl_21_desc" },
  "official-script-postgres-jobs": { nameKey: "offTpl_22_name", descKey: "offTpl_22_desc" },
  "official-script-rabbitmq-worker": { nameKey: "offTpl_23_name", descKey: "offTpl_23_desc" },
  "official-script-meilisearch-index": { nameKey: "offTpl_24_name", descKey: "offTpl_24_desc" },
  "official-script-n8n-workflows": { nameKey: "offTpl_25_name", descKey: "offTpl_25_desc" },
  "official-ai-chromadb": { nameKey: "offTpl_26_name", descKey: "offTpl_26_desc" },
  "official-ai-weaviate": { nameKey: "offTpl_27_name", descKey: "offTpl_27_desc" },
  "official-ai-typesense": { nameKey: "offTpl_28_name", descKey: "offTpl_28_desc" },
  "official-ai-redis-stack": { nameKey: "offTpl_29_name", descKey: "offTpl_29_desc" },
  "official-ai-flowise": { nameKey: "offTpl_30_name", descKey: "offTpl_30_desc" },
  "official-monorepo-umami": { nameKey: "offTpl_31_name", descKey: "offTpl_31_desc" },
  "official-monorepo-listmonk": { nameKey: "offTpl_32_name", descKey: "offTpl_32_desc" },
  "official-monorepo-metabase": { nameKey: "offTpl_33_name", descKey: "offTpl_33_desc" },
  "official-monorepo-appsmith": { nameKey: "offTpl_34_name", descKey: "offTpl_34_desc" },
  "official-monorepo-grafana-loki": { nameKey: "offTpl_35_name", descKey: "offTpl_35_desc" },
  "official-app-pocketbase": { nameKey: "offTpl_36_name", descKey: "offTpl_36_desc" },
  "official-app-supabase-lite": { nameKey: "offTpl_37_name", descKey: "offTpl_37_desc" },
  "official-app-hasura": { nameKey: "offTpl_38_name", descKey: "offTpl_38_desc" },
  "official-app-postgrest": { nameKey: "offTpl_39_name", descKey: "offTpl_39_desc" },
  "official-app-surrealdb": { nameKey: "offTpl_40_name", descKey: "offTpl_40_desc" },
  "official-hardware-nodered": { nameKey: "offTpl_41_name", descKey: "offTpl_41_desc" },
  "official-hardware-zigbee2mqtt": { nameKey: "offTpl_42_name", descKey: "offTpl_42_desc" },
  "official-hardware-influx-telegraf": { nameKey: "offTpl_43_name", descKey: "offTpl_43_desc" },
  "official-hardware-homeassistant": { nameKey: "offTpl_44_name", descKey: "offTpl_44_desc" },
  "official-hardware-mosquitto-grafana": { nameKey: "offTpl_45_name", descKey: "offTpl_45_desc" },
};

function sanitizeServicesSummaryForEn(
  rawServices: readonly string[] | undefined,
  mappedServicesKey: MessageKey | undefined,
  t: TranslateFn
): string[] {
  const list = Array.isArray(rawServices) ? rawServices : [];
  if (mappedServicesKey) {
    return t(mappedServicesKey)
      .split("|")
      .map((s) => s.trim())
      .filter(Boolean);
  }
  return list.map((svc, idx) => {
    if (!containsCjk(svc)) return svc;
    const asciiPrefix = extractLeadingAsciiTitle(svc);
    if (asciiPrefix && idx === 0) return asciiPrefix;
    return t("offSvcOfflineSelfCheck");
  });
}

export function resolveOfficialTemplateLocalized(
  item: Pick<
    OfficialTemplateSummaryDto,
    "template_id" | "name" | "description" | "services_summary" | "primary_category" | "category" | "runtimes"
  > & { title_en?: string; description_en?: string },
  lang: Locale | string,
  t: TranslateFn,
  dynamicTaxonomy?: CatalogTaxonomyBundle | null
): { name: string; description: string; servicesSummary: string[] } {
  const rawServices = Array.isArray(item.services_summary) ? item.services_summary : [];
  if (!isEnglishLocale(lang)) {
    return {
      name: item.name,
      description: item.description,
      servicesSummary: rawServices,
    };
  }

  const mapped = OFFICIAL_TEMPLATE_I18N_MAP[item.template_id];
  if (mapped) {
    return {
      name: t(mapped.nameKey),
      description: t(mapped.descKey),
      servicesSummary: sanitizeServicesSummaryForEn(rawServices, mapped.servicesKey, t),
    };
  }

  const name =
    (item.title_en?.trim() && !containsCjk(item.title_en) ? item.title_en.trim() : "") ||
    (!containsCjk(item.name) ? item.name : "") ||
    extractLeadingAsciiTitle(item.name) ||
    humanizeSlugId(item.template_id);

  let description =
    (item.description_en?.trim() && !containsCjk(item.description_en)
      ? item.description_en.trim()
      : "") || (!containsCjk(item.description) ? item.description : "");
  if (!description) {
    const catLabels = resolveDynamicCategoryLabels(
      item.primary_category ?? null,
      item.category ?? null,
      dynamicTaxonomy ?? null,
      "en",
      t
    );
    const category = catLabels.subLabel
      ? `${catLabels.primaryLabel} / ${catLabels.subLabel}`
      : catLabels.primaryLabel;
    const meta = (item.runtimes ?? []).filter((r) => !containsCjk(r)).join(", ") || "MIT";
    description = t("cloudTplFallbackEnDesc", { name, category, meta });
  }

  const servicesSummary = rawServices.map((svc, idx) =>
    containsCjk(svc)
      ? extractLeadingAsciiTitle(svc) ?? t("offSvcGenericItem", { index: idx + 1 })
      : svc
  );
  return { name, description, servicesSummary };
}

export function resolveCloudTemplateLocalized(
  item: Pick<
    CloudTemplateItemDto,
    "id" | "slug" | "name" | "description" | "services_summary" | "primary_category" | "category" | "runtimes" | "license"
  > & { title_en?: string; description_en?: string },
  lang: Locale | string,
  t: TranslateFn,
  dynamicTaxonomy?: CatalogTaxonomyBundle | null
): { name: string; description: string; servicesSummary: string[] } {
  const rawServices = Array.isArray(item.services_summary) ? item.services_summary : [];
  if (!isEnglishLocale(lang)) {
    return {
      name: item.name,
      description: item.description,
      servicesSummary: rawServices,
    };
  }

  const mapped = OFFICIAL_TEMPLATE_I18N_MAP[item.slug] ?? OFFICIAL_TEMPLATE_I18N_MAP[item.id];
  if (mapped) {
    return {
      name: t(mapped.nameKey),
      description: t(mapped.descKey),
      servicesSummary: sanitizeServicesSummaryForEn(rawServices, mapped.servicesKey, t),
    };
  }

  const name =
    (item.title_en?.trim() && !containsCjk(item.title_en) ? item.title_en.trim() : "") ||
    (!containsCjk(item.name) ? item.name : "") ||
    extractLeadingAsciiTitle(item.name) ||
    humanizeSlugId(item.slug || item.id);

  let description =
    (item.description_en?.trim() && !containsCjk(item.description_en)
      ? item.description_en.trim()
      : "") || (!containsCjk(item.description) ? item.description : "");
  if (!description) {
    const catLabels = resolveDynamicCategoryLabels(
      item.primary_category ?? null,
      item.category ?? null,
      dynamicTaxonomy ?? null,
      "en",
      t
    );
    const category = catLabels.subLabel
      ? `${catLabels.primaryLabel} / ${catLabels.subLabel}`
      : catLabels.primaryLabel;
    const meta =
      (item.runtimes ?? []).filter((r) => !containsCjk(r)).join(", ") || item.license || "Cloud";
    description = t("cloudTplFallbackEnDesc", { name, category, meta });
  }

  const servicesSummary = rawServices.map((svc, idx) =>
    containsCjk(svc)
      ? extractLeadingAsciiTitle(svc) ?? t("offSvcGenericItem", { index: idx + 1 })
      : svc
  );
  return { name, description, servicesSummary };
}

const FADE_SEED_SUMMARY_MAP: Readonly<Record<string, MessageKey>> = {
  tpl_official_wikijs_t3: "fadeTplSeed_wikijs_t3_summary",
  tpl_closed_binary_appliance: "fadeTplSeed_closed_binary_summary",
  tpl_experimental_unverified_t2: "fadeTplSeed_exp_t2_summary",
  tpl_official_dev_starter_t1: "fadeTplSeed_dev_t1_summary",
  tpl_catalog_only_t0: "fadeTplSeed_raw_t0_summary",
};

export function resolveFadeEvaluatedTemplateLocalized(
  item: {
    effective_maturity: string;
    unavailable_reason?: string | null;
    source_origin?: string;
    source_scope?: string;
    entry: {
      template_id: string;
      name: string;
      summary: string;
      resource_kind: string;
      catalog_scope?: string;
    };
  },
  lang: Locale | string,
  t: TranslateFn
): { name: string; summary: string; unavailableReason: string | null } {
  if (!isEnglishLocale(lang)) {
    return {
      name: item.entry.name,
      summary: item.entry.summary,
      unavailableReason: item.unavailable_reason ?? null,
    };
  }

  const name = !containsCjk(item.entry.name)
    ? item.entry.name
    : extractLeadingAsciiTitle(item.entry.name) ?? humanizeSlugId(item.entry.template_id);

  const seedSummaryKey = FADE_SEED_SUMMARY_MAP[item.entry.template_id];
  let summary = item.entry.summary;
  if (seedSummaryKey) {
    summary = t(seedSummaryKey);
  } else if (containsCjk(summary) || !summary.trim()) {
    const isOrg =
      item.source_origin === "org_private" ||
      item.source_scope === "this_org" ||
      item.entry.catalog_scope === "org_private";
    summary = isOrg
      ? t("fadeTplOrgPrivateFallbackSummary")
      : t("fadeTplGenericFallbackSummary", {
          kind: item.entry.resource_kind,
          tier: item.effective_maturity,
        });
  }

  let unavailableReason = item.unavailable_reason ?? null;
  if (unavailableReason && containsCjk(unavailableReason)) {
    if (item.effective_maturity === "T1") {
      unavailableReason = t("fadeTplUnavailableReasonT1");
    } else if (item.effective_maturity === "T0") {
      unavailableReason = t("fadeTplUnavailableReasonT0");
    } else {
      unavailableReason = t("fadeTplUnavailableReasonGeneric");
    }
  }

  return { name, summary, unavailableReason };
}
