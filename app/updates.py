"""Check GitHub for a newer version and, on a native (LXC) install, update from the web.

The web process runs as an unprivileged user, so it never updates itself. It writes
a request file into DATA_DIR; a root systemd path unit (mail-insite-update.path,
installed by deploy/lxc/install.sh) notices it and runs deploy/lxc/update-runner.sh,
which runs the installer with --update and writes its progress back to DATA_DIR.
Docker installs are updated by pulling the new image instead.
"""
from __future__ import annotations

import json
import logging
import os
import re
from dataclasses import dataclass
from datetime import datetime, timezone

import httpx

from . import config

log = logging.getLogger("dmarc.updates")
HTTP_TRANSPORT = None  # replaced in tests
DEFAULT_REPO = "JAB-98/Mail-Insite"
REQUEST_FILE = config.DATA_DIR / "update-request"
STATUS_FILE = config.DATA_DIR / "update-status"
LOG_FILE = config.DATA_DIR / "update.log"


def install_method() -> str:
    """lxc (native install with systemd), docker, or source (anything else)."""
    m = os.environ.get("INSTALL_METHOD", "").lower()
    return m if m in ("lxc", "docker") else "source"


def repo() -> str:
    m = re.search(r"github\.com[/:]([^/]+/[^/.]+)", config.SOURCE_URL or "")
    return m.group(1) if m else DEFAULT_REPO


def _version_tuple(v: str) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", v)[:3]) or (0,)


@dataclass
class Latest:
    version: str = ""
    commit: str = ""
    date: str = ""
    message: str = ""
    error: str = ""


def fetch_latest(branch: str = "main") -> Latest:
    r = repo()
    try:
        with httpx.Client(timeout=15, transport=HTTP_TRANSPORT, follow_redirects=True,
                          headers={"Accept": "application/vnd.github+json", "User-Agent": "mail-insite-update-check"}) as c:
            v = c.get(f"https://raw.githubusercontent.com/{r}/{branch}/VERSION")
            cm = c.get(f"https://api.github.com/repos/{r}/commits/{branch}")
    except httpx.HTTPError as exc:
        return Latest(error=f"Couldn't reach GitHub: {exc.__class__.__name__}")
    if v.status_code != 200:
        return Latest(error=f"GitHub returned HTTP {v.status_code} for the version file.")
    out = Latest(version=v.text.strip())
    if cm.status_code == 200:
        body = cm.json()
        out.commit = body.get("sha", "")
        commit = body.get("commit") or {}
        out.date = (commit.get("committer") or {}).get("date", "")
        out.message = (commit.get("message") or "").split("\n")[0][:200]
    return out


def check(db, s, force: bool = False) -> Latest:
    """Fetch the latest version (at most every 6 hours unless forced) and remember it."""
    from . import settings as app_settings

    last = _parse(s.update_checked_at)
    if not force and last and (datetime.now(timezone.utc) - last).total_seconds() < 6 * 3600:
        return Latest(s.update_latest_version, s.update_latest_commit, s.update_latest_date, s.update_latest_message)
    latest = fetch_latest()
    values = {"update_checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "update_error": latest.error}
    if not latest.error:
        values.update(update_latest_version=latest.version, update_latest_commit=latest.commit,
                      update_latest_date=latest.date, update_latest_message=latest.message)
    app_settings.save(db, **values)
    return latest


def _parse(ts: str) -> datetime | None:
    try:
        return datetime.fromisoformat(ts) if ts else None
    except ValueError:
        return None


def available(s) -> str:
    """'' when up to date, else a short description of what is newer."""
    lv, lc = s.update_latest_version, s.update_latest_commit
    if not lv:
        return ""
    if _version_tuple(lv) > _version_tuple(config.APP_VERSION):
        return f"Version {lv} is available (you have {config.APP_VERSION})."
    if lc and config.BUILD_COMMIT and not lc.startswith(config.BUILD_COMMIT[:7]) and not config.BUILD_COMMIT.startswith(lc[:7]) \
            and _version_tuple(lv) == _version_tuple(config.APP_VERSION):
        return f"Newer changes are available for version {lv} ({lc[:7]})."
    return ""


# ------------------------------------------------------------------ running an update (LXC)

def can_update_here() -> bool:
    return install_method() == "lxc"


def status() -> dict:
    """{'state': idle|requested|running|ok|failed, 'log': last lines, 'at': time}"""
    st: dict = {"state": "idle", "at": "", "log": ""}
    try:
        st.update(json.loads(STATUS_FILE.read_text()))
    except (OSError, ValueError):
        pass
    if REQUEST_FILE.exists() and st["state"] not in ("running",):
        st["state"] = "requested"
    try:
        st["log"] = "\n".join(LOG_FILE.read_text(errors="replace").splitlines()[-60:])
    except OSError:
        pass
    return st


def request_update(user: str) -> None:
    if not can_update_here():
        raise RuntimeError("Updating from the web works on the native (LXC) install only.")
    if status()["state"] in ("requested", "running"):
        return
    REQUEST_FILE.write_text(json.dumps({"by": user, "at": datetime.now(timezone.utc).isoformat(timespec="seconds")}))
