import { Badge } from "../shell/primitives";
import { useI18n } from "../i18n";
import { formatByteSize, shortSha, type SnapshotManifestView } from "../utils/publicationManifest";

interface Props {
  view: SnapshotManifestView;
  testIdPrefix?: string;
  defaultOpen?: boolean;
}

export default function SnapshotManifestSummary({
  view,
  testIdPrefix = "snapshot-manifest",
  defaultOpen = false,
}: Props) {
  const { t } = useI18n();
  const diff = view.diff;
  const added = diff ? (diff.added_count ?? diff.added_files.length) : 0;
  const removed = diff ? (diff.removed_count ?? diff.removed_files.length) : 0;
  const modified = diff ? (diff.modified_count ?? diff.modified_files.length) : 0;
  const unchanged = diff?.unchanged_count ?? 0;

  let diffText: string | null = null;
  if (diff) {
    if (diff.is_initial) {
      diffText = t("snapshotManifestDiffInitial", { count: added });
    } else if (diff.previous_manifest_available === false) {
      diffText = t("snapshotManifestDiffUnavailable");
    } else {
      diffText = t("snapshotManifestDiffCounts", { added, modified, removed, unchanged });
    }
  }

  return (
    <div
      data-testid={`${testIdPrefix}-container`}
      className="space-y-2 rounded-lg border border-ink-200 bg-ink-50/40 px-2.5 py-2 text-[11px] text-ink-700"
    >
      <div
        data-testid={`${testIdPrefix}-summary`}
        className="flex flex-wrap items-center gap-1.5"
      >
        <Badge tone="neutral">
          {t("snapshotManifestFilesCount", { count: view.files.length })}
        </Badge>
        <Badge tone="neutral">
          {t("snapshotManifestSize", { size: formatByteSize(view.archiveSizeBytes) })}
        </Badge>
        <Badge tone="neutral">
          {t("snapshotManifestUncompressed", { size: formatByteSize(view.totalUncompressedBytes) })}
        </Badge>
        <Badge tone={view.verifiedByServer ? "good" : "neutral"}>
          {view.verifiedByServer
            ? t("snapshotManifestVerified")
            : t("snapshotManifestUnverified")}
        </Badge>
        {view.archiveSha256 && (
          <span
            data-testid={`${testIdPrefix}-digest`}
            title={view.archiveSha256}
            className="font-mono text-ink-500"
          >
            {t("snapshotManifestDigest", { sha: view.archiveSha256 })}
          </span>
        )}
      </div>
      {diffText && (
        <div data-testid={`${testIdPrefix}-diff-summary`} className="text-ink-600">
          {t("snapshotManifestDiff")}: {diffText}
        </div>
      )}
      <details
        data-testid={`${testIdPrefix}-details`}
        open={defaultOpen || undefined}
        className="rounded-md border border-ink-200 bg-white px-2 py-1.5"
      >
        <summary className="cursor-pointer select-none font-medium text-ink-700">
          {t("snapshotManifestIncluded")} / {t("snapshotManifestExcluded")}
        </summary>
        <div className="mt-1.5 space-y-2">
          <div>
            <div className="font-medium text-ink-600">
              {t("snapshotManifestIncluded")} ({view.files.length})
            </div>
            {view.files.length === 0 ? (
              <div className="text-ink-400">—</div>
            ) : (
              <ul
                data-testid={`${testIdPrefix}-files`}
                className="mt-1 max-h-48 space-y-0.5 overflow-auto font-mono"
              >
                {view.files.map((file) => (
                  <li
                    key={file.path}
                    data-testid={`${testIdPrefix}-file-${file.path}`}
                    className="flex flex-wrap items-center justify-between gap-2 border-b border-ink-100 py-0.5 last:border-b-0"
                  >
                    <span className="break-all text-ink-800">{file.path}</span>
                    <span className="text-ink-500">
                      {formatByteSize(file.size_bytes)} · {shortSha(file.sha256)}
                    </span>
                  </li>
                ))}
              </ul>
            )}
          </div>
          <div>
            <div className="font-medium text-ink-600">{t("snapshotManifestExcluded")}</div>
            {view.excluded.length === 0 ? (
              <div data-testid={`${testIdPrefix}-excluded-empty`} className="text-ink-400">
                {t("snapshotManifestExcludedNone")}
              </div>
            ) : (
              <ul data-testid={`${testIdPrefix}-excluded`} className="mt-1 space-y-0.5 font-mono">
                {view.excluded.map((path) => (
                  <li key={path} className="break-all text-ink-600">
                    {path}
                  </li>
                ))}
              </ul>
            )}
          </div>
          {diff && !diff.is_initial && diff.previous_manifest_available !== false && (
            <div data-testid={`${testIdPrefix}-diff`} className="space-y-1">
              {diff.added_files.length > 0 && (
                <div>
                  <div className="font-medium text-emerald-700">{t("snapshotManifestAdded")}</div>
                  <ul className="font-mono">
                    {diff.added_files.map((file) => (
                      <li key={file.path}>{file.path}</li>
                    ))}
                  </ul>
                </div>
              )}
              {diff.modified_files.length > 0 && (
                <div>
                  <div className="font-medium text-amber-700">{t("snapshotManifestModified")}</div>
                  <ul className="font-mono">
                    {diff.modified_files.map((file) => (
                      <li key={file.path}>
                        {file.path} ({shortSha(file.before_sha256)} → {shortSha(file.after_sha256)})
                      </li>
                    ))}
                  </ul>
                </div>
              )}
              {diff.removed_files.length > 0 && (
                <div>
                  <div className="font-medium text-rose-700">{t("snapshotManifestRemoved")}</div>
                  <ul className="font-mono">
                    {diff.removed_files.map((file) => (
                      <li key={file.path}>{file.path}</li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
          )}
        </div>
      </details>
    </div>
  );
}
