import type {
  ChannelProjectPublicationDto,
  ChannelProjectPublishPreviewResult,
} from "../services/channelAdmin";

export interface SnapshotManifestFile {
  path: string;
  size_bytes: number;
  sha256: string;
}

export interface SnapshotModifiedFile {
  path: string;
  before_sha256?: string;
  after_sha256?: string;
  before_size_bytes?: number;
  after_size_bytes?: number;
}

export interface SnapshotManifestDiff {
  base_revision?: number | null;
  is_initial?: boolean;
  previous_manifest_available?: boolean;
  added_files: SnapshotManifestFile[];
  removed_files: SnapshotManifestFile[];
  modified_files: SnapshotModifiedFile[];
  added_count?: number;
  removed_count?: number;
  modified_count?: number;
  unchanged_count?: number;
}

export interface SnapshotManifestView {
  files: SnapshotManifestFile[];
  excluded: string[];
  archiveSha256: string | null;
  archiveSizeBytes: number | null;
  totalUncompressedBytes: number;
  verifiedByServer: boolean;
  diff: SnapshotManifestDiff | null;
}

function parseFile(raw: unknown): SnapshotManifestFile {
  const item = (raw && typeof raw === "object" ? raw : {}) as Record<string, unknown>;
  return {
    path: String(item.path ?? ""),
    size_bytes: Number(item.size_bytes ?? 0),
    sha256: String(item.sha256 ?? ""),
  };
}

function parseFiles(raw: unknown): SnapshotManifestFile[] {
  if (!Array.isArray(raw)) return [];
  return raw.map(parseFile).filter((file) => file.path.length > 0);
}

function parseDiff(raw: unknown): SnapshotManifestDiff | null {
  if (!raw || typeof raw !== "object") return null;
  const item = raw as Record<string, unknown>;
  return {
    base_revision:
      typeof item.base_revision === "number" ? item.base_revision : null,
    is_initial: item.is_initial === true,
    previous_manifest_available: item.previous_manifest_available !== false,
    added_files: parseFiles(item.added_files),
    removed_files: parseFiles(item.removed_files),
    modified_files: Array.isArray(item.modified_files)
      ? item.modified_files
          .filter((entry): entry is Record<string, unknown> => Boolean(entry) && typeof entry === "object")
          .map((entry) => ({
            path: String(entry.path ?? ""),
            before_sha256:
              typeof entry.before_sha256 === "string" ? entry.before_sha256 : undefined,
            after_sha256:
              typeof entry.after_sha256 === "string" ? entry.after_sha256 : undefined,
            before_size_bytes:
              typeof entry.before_size_bytes === "number"
                ? entry.before_size_bytes
                : undefined,
            after_size_bytes:
              typeof entry.after_size_bytes === "number" ? entry.after_size_bytes : undefined,
          }))
          .filter((entry) => entry.path.length > 0)
      : [],
    added_count: typeof item.added_count === "number" ? item.added_count : undefined,
    removed_count: typeof item.removed_count === "number" ? item.removed_count : undefined,
    modified_count: typeof item.modified_count === "number" ? item.modified_count : undefined,
    unchanged_count: typeof item.unchanged_count === "number" ? item.unchanged_count : undefined,
  };
}

export function buildSnapshotManifestViewFromPublication(
  pub: ChannelProjectPublicationDto
): SnapshotManifestView {
  const manifest =
    pub.manifest_json && typeof pub.manifest_json === "object"
      ? (pub.manifest_json as Record<string, unknown>)
      : pub.manifest && typeof pub.manifest === "object" && !Array.isArray(pub.manifest)
        ? (pub.manifest as Record<string, unknown>)
        : Array.isArray(pub.manifest)
          ? { files: pub.manifest }
          : {};
  const files = parseFiles(manifest.files);
  const totalUncompressedBytes = files.reduce((sum, file) => sum + file.size_bytes, 0);
  return {
    files,
    excluded: Array.isArray(manifest.excluded)
      ? manifest.excluded.filter((entry): entry is string => typeof entry === "string")
      : [],
    archiveSha256:
      (typeof manifest.archive_sha256 === "string" && manifest.archive_sha256) ||
      pub.archive_sha256 ||
      null,
    archiveSizeBytes:
      (typeof manifest.archive_size_bytes === "number" ? manifest.archive_size_bytes : null) ??
      pub.archive_size_bytes ??
      pub.archive_bytes ??
      null,
    totalUncompressedBytes,
    verifiedByServer: manifest.verified_by_server === true,
    diff: parseDiff(manifest.diff),
  };
}

export function buildSnapshotManifestViewFromPreview(
  preview: ChannelProjectPublishPreviewResult
): SnapshotManifestView {
  const files = preview.files.map(parseFile);
  const totalUncompressedBytes =
    preview.total_uncompressed_bytes ||
    files.reduce((sum, file) => sum + file.size_bytes, 0);
  return {
    files,
    excluded: preview.excluded ?? [],
    archiveSha256: preview.archive_sha256 || null,
    archiveSizeBytes: preview.archive_size_bytes ?? null,
    totalUncompressedBytes,
    verifiedByServer: false,
    diff: {
      base_revision: null,
      is_initial: true,
      previous_manifest_available: true,
      added_files: files,
      removed_files: [],
      modified_files: [],
      added_count: files.length,
      removed_count: 0,
      modified_count: 0,
      unchanged_count: 0,
    },
  };
}

export function formatByteSize(bytes: number | null | undefined): string {
  if (bytes == null || !Number.isFinite(bytes) || bytes < 0) return "0 B";
  if (bytes < 1024) return `${Math.round(bytes)} B`;
  const kib = bytes / 1024;
  if (kib < 1024) return `${kib.toFixed(kib >= 10 ? 0 : 1)} KiB`;
  const mib = kib / 1024;
  return `${mib.toFixed(mib >= 10 ? 0 : 1)} MiB`;
}

export function shortSha(sha: string | null | undefined, length = 12): string {
  if (!sha) return "";
  return sha.length > length ? `${sha.slice(0, length)}…` : sha;
}
