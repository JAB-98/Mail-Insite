#!/usr/bin/env bash
# Run by mail-insite-update.service (as root) when the web app asks for an update by
# creating $DATA_DIR/update-request. Runs the installed installer with --update, which
# downloads the latest signed release, checks its signature and SHA-256 against the
# installed signing keys, and only then installs it. Progress goes to $DATA_DIR/update.log
# and update-status.
set -uo pipefail
export LANG=C.UTF-8 LC_ALL=C.UTF-8 DEBIAN_FRONTEND=noninteractive APT_LISTCHANGES_FRONTEND=none

ENV_FILE=${MAIL_INSITE_ENV_FILE:-/etc/mail-insite/mail-insite.env}
APP_DIR=${MAIL_INSITE_APP_DIR:-/opt/mail-insite}
DATA_DIR=$(sed -n 's/^DATA_DIR=//p' "$ENV_FILE" 2>/dev/null | tail -1)
DATA_DIR=${DATA_DIR:-/var/lib/mail-insite}
REQ="$DATA_DIR/update-request"
LOG="$DATA_DIR/update.log"
[ -e "$REQ" ] || [ -L "$REQ" ] || exit 0
rm -f "$REQ"

# Everything written into DATA_DIR is written as the app's own user: that folder belongs to
# the web app, so a file there could be a symlink, and root must never follow it.
SVC_USER=$(stat -c %U "$DATA_DIR")
as_app() { if [ "$SVC_USER" = root ]; then "$@"; else runuser -u "$SVC_USER" -- "$@"; fi; }

status() {
  printf '{"state": "%s", "at": "%s"}\n' "$1" "$(date -u +%Y-%m-%dT%H:%M:%S+00:00)" | as_app tee "$DATA_DIR/update-status" >/dev/null
}

as_app sh -c ': > "$1"' _ "$LOG"
status running
(
  echo "Update started $(date -u '+%Y-%m-%d %H:%M:%S') UTC"
  INSTALLER=$(mktemp)
  cp "$APP_DIR/src/deploy/lxc/install.sh" "$INSTALLER"
  bash "$INSTALLER" --update
  rc=$?
  rm -f "$INSTALLER"
  exit $rc
) 2>&1 | sed -u 's/\x1b\[[0-9;]*m//g' | as_app tee -a "$LOG" >/dev/null
rc=${PIPESTATUS[0]}
if [ "$rc" -eq 0 ]; then
  echo "Update finished $(date -u '+%Y-%m-%d %H:%M:%S') UTC" | as_app tee -a "$LOG" >/dev/null
  status ok
else
  echo "Update failed (exit code $rc)" | as_app tee -a "$LOG" >/dev/null
  status failed
fi
