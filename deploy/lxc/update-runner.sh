#!/usr/bin/env bash
# Run by mail-insite-update.service (as root) when the web app asks for an update by
# creating $DATA_DIR/update-request. Fetches the latest code, then runs the installer
# from it with --update. Progress goes to $DATA_DIR/update.log and update-status.
set -uo pipefail
export LANG=C.UTF-8 LC_ALL=C.UTF-8 DEBIAN_FRONTEND=noninteractive APT_LISTCHANGES_FRONTEND=none

ENV_FILE=${MAIL_INSITE_ENV_FILE:-/etc/mail-insite/mail-insite.env}
APP_DIR=${MAIL_INSITE_APP_DIR:-/opt/mail-insite}
DATA_DIR=$(sed -n 's/^DATA_DIR=//p' "$ENV_FILE" 2>/dev/null | tail -1)
DATA_DIR=${DATA_DIR:-/var/lib/mail-insite}
REQ="$DATA_DIR/update-request"
LOG="$DATA_DIR/update.log"
[ -f "$REQ" ] || exit 0
rm -f "$REQ"

status() {
  printf '{"state": "%s", "at": "%s"}\n' "$1" "$(date -u +%Y-%m-%dT%H:%M:%S+00:00)" > "$DATA_DIR/update-status"
  chmod 0644 "$DATA_DIR/update-status" "$LOG" 2>/dev/null || true
}

: > "$LOG"
status running
(
  echo "Update started $(date -u '+%Y-%m-%d %H:%M:%S') UTC"
  git -C "$APP_DIR/src" fetch -q --depth 1 origin main && git -C "$APP_DIR/src" checkout -q -f FETCH_HEAD || exit 1
  echo "Fetched $(git -C "$APP_DIR/src" rev-parse --short HEAD) ($(cat "$APP_DIR/src/VERSION"))"
  INSTALLER=$(mktemp)
  cp "$APP_DIR/src/deploy/lxc/install.sh" "$INSTALLER"
  bash "$INSTALLER" --update
  rc=$?
  rm -f "$INSTALLER"
  exit $rc
) >> "$LOG" 2>&1
rc=$?
# strip colour codes so the log reads cleanly in the browser
sed -i 's/\x1b\[[0-9;]*m//g' "$LOG" 2>/dev/null || true
if [ "$rc" -eq 0 ]; then
  echo "Update finished $(date -u '+%Y-%m-%d %H:%M:%S') UTC" >> "$LOG"
  status ok
else
  echo "Update failed (exit code $rc)" >> "$LOG"
  status failed
fi
