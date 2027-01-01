import type { ChannelProjectBrowseDto } from "../controllers/fadeWorkspaceController";
import { useI18n } from "../i18n";
import { Badge } from "../shell/primitives";

export default function ChannelProjectAvailability({ project }: { project: ChannelProjectBrowseDto }) {
  const { t } = useI18n();
  if (project.envelope.remote_only) return <Badge tone="warn">{t("projectRemoteOnlyBadge")}</Badge>;
  if (project.cache_revision != null) {
    return <Badge tone="good">{t("channelProjectCached", { revision: project.cache_revision })}</Badge>;
  }
  if (project.local_ready) return <Badge tone="good">{t("channelProjectLocalReady")}</Badge>;
  return <Badge>{t("channelProjectNotSynced")}</Badge>;
}
