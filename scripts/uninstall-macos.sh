#!/usr/bin/env bash
# T5-10 (REQ-36 / docs/11-client/02-install-update-uninstall.md §7.3)
# Explicit macOS Uninstaller for wpmmcc-dev.
#
# Preserves by default:
#   - User projects (~/wpmmcc-projects and custom project directories)
#   - Profile config, index, local backups, and file vault (~/.wpmmcc-dev*)
#   - OS Keychain decryption items
#   - Docker / Podman containers, images, networks, and volumes
#   - External tools (Docker, Podman, Git, Agents, editors)
#
# Cancelling at confirmation leaves ZERO changes on disk.
set -euo pipefail

PROFILE="${WPMMCC_PROFILE:-default}"
INCLUDE_PROFILE="false"
INCLUDE_KEYCHAIN="false"
APP_BUNDLE="${WPMMCC_APP_BUNDLE:-/Applications/wpmmcc-dev.app}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --profile) PROFILE="$2"; shift 2 ;;
    --include-profile-data) INCLUDE_PROFILE="true"; shift ;;
    --include-keychain) INCLUDE_KEYCHAIN="true"; shift ;;
    --app-bundle) APP_BUNDLE="$2"; shift 2 ;;
    -h|--help)
      echo "Usage: $0 [--profile NAME] [--include-profile-data] [--include-keychain] [--app-bundle PATH]"
      exit 0
      ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

CLI_BIN="${HOME}/.wpmmcc-dev/bin/wpmmcc-dev"
if [[ "$PROFILE" != "default" ]]; then
  CLI_BIN="${HOME}/.wpmmcc-dev-${PROFILE}/bin/wpmmcc-dev"
fi
if [[ ! -x "$CLI_BIN" ]] && command -v wpmmcc-dev >/dev/null 2>&1; then
  CLI_BIN="$(command -v wpmmcc-dev)"
fi
if [[ ! -x "$CLI_BIN" ]]; then
  echo "wpmmcc-dev CLI not found; manual cleanup paths:"
  echo "  App bundle: $APP_BUNDLE"
  echo "  Preserved user projects: ${HOME}/wpmmcc-projects"
  echo "  Preserved profile/backups: ${HOME}/.wpmmcc-dev"
  exit 1
fi

PREVIEW_ARGS=(--profile "$PROFILE" uninstall preview)
[[ "$INCLUDE_PROFILE" == "true" ]] && PREVIEW_ARGS+=(--include-profile-data)
[[ "$INCLUDE_KEYCHAIN" == "true" ]] && PREVIEW_ARGS+=(--include-keychain-entries)

echo "=== wpmmcc-dev Uninstall Preview (no changes made yet) ==="
PREVIEW_JSON="$("$CLI_BIN" "${PREVIEW_ARGS[@]}")"
echo "$PREVIEW_JSON"

PLAN_SHA="$(printf '%s' "$PREVIEW_JSON" | python3 -c 'import json,sys; d=json.load(sys.stdin); print((d.get("data") or d).get("plan_sha256",""))')"
if [[ -z "$PLAN_SHA" ]]; then
  echo "Failed to parse plan_sha256 from uninstall preview; aborting without changes." >&2
  exit 1
fi

read -r -p "Proceed with uninstall? User projects, containers, volumes, and external tools are preserved [y/N]: " REPLY
if [[ ! "$REPLY" =~ ^[Yy]$ ]]; then
  echo "Uninstall cancelled. Zero changes were made."
  exit 0
fi

EXEC_ARGS=(--profile "$PROFILE" uninstall execute --plan-sha256 "$PLAN_SHA" --confirm-stop-owner)
[[ "$INCLUDE_PROFILE" == "true" ]] && EXEC_ARGS+=(--include-profile-data)
[[ "$INCLUDE_KEYCHAIN" == "true" ]] && EXEC_ARGS+=(--include-keychain-entries)

"$CLI_BIN" "${EXEC_ARGS[@]}"

if [[ -d "$APP_BUNDLE" ]]; then
  echo "Moving $APP_BUNDLE to ~/.Trash (or remove manually if permission required)..."
  mv "$APP_BUNDLE" "${HOME}/.Trash/wpmmcc-dev-$(date +%s).app" 2>/dev/null || \
    echo "Please drag $APP_BUNDLE to Trash manually in Finder."
fi
echo "Uninstall complete. Preserved items remain untouched."
