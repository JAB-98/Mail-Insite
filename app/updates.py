"""Check GitHub for a newer version and, on a native (LXC) install, update from the web.

Only signed releases are installed: the installer checks the release's signature
(SSH signature over SHA256SUMS, keys in /opt/mail-insite/trust/allowed_signers) and
the tarball's SHA-256 before installing anything.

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
from pathlib import Path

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


def fetch_latest() -> Latest:
    """The latest published (signed) release on GitHub. Updates only ever install releases."""
    r = repo()
    try:
        with httpx.Client(timeout=15, transport=HTTP_TRANSPORT, follow_redirects=True,
                          headers={"Accept": "application/vnd.github+json", "User-Agent": "mail-insite-update-check"}) as c:
            resp = c.get(f"https://api.github.com/repos/{r}/releases/latest")
    except httpx.HTTPError as exc:
        return Latest(error=f"Couldn't reach GitHub: {exc.__class__.__name__}")
    if resp.status_code == 404:
        return Latest(error="No release has been published yet.")
    if resp.status_code != 200:
        return Latest(error=f"GitHub returned HTTP {resp.status_code}.")
    body = resp.json()
    names = {a.get("name") for a in body.get("assets") or []}
    out = Latest(version=str(body.get("tag_name", "")).lstrip("v"), date=body.get("published_at", "") or "",
                 message=(body.get("name") or "")[:200])
    if not {"SHA256SUMS", "SHA256SUMS.sig"} <= names:
        out.error = f"Release {out.version} is not signed, so it can't be installed from here."
    return out


def check(db, s, force: bool = False) -> Latest:
    """Fetch the latest version (at most every 6 hours unless forced) and remember it."""
    from . import settings as app_settings

    last = _parse(s.update_checked_at)
    if not force and last and (datetime.now(timezone.utc) - last).total_seconds() < 6 * 3600:
        return Latest(s.update_latest_version, s.update_latest_commit, s.update_latest_date, s.update_latest_message)
    latest = fetch_latest()
    values = {"update_checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "update_error": latest.error}
    if latest.version:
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
    """'' when up to date, else a short description of the newer release."""
    lv = s.update_latest_version
    if lv and _version_tuple(lv) > _version_tuple(config.APP_VERSION):
        return f"Version {lv} is available (you have {config.APP_VERSION})."
    return ""


# ------------------------------------------------------------------ running an update (LXC)

TRUST_FILE = Path(os.environ.get("MAIL_INSITE_TRUST_FILE", "/opt/mail-insite/trust/allowed_signers"))


def signing_key_installed() -> bool:
    """True when the trust file has at least one key line (comments don't count)."""
    try:
        lines = TRUST_FILE.read_text().splitlines()
    except OSError:
        return False
    return any(ln.strip() and not ln.lstrip().startswith("#") for ln in lines)


def can_update_here() -> bool:
    """Web updates: native install, with a release signing key to verify downloads against."""
    return install_method() == "lxc" and signing_key_installed()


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
    if install_method() != "lxc":
        raise RuntimeError("Updating from the web works on the native (LXC) install only.")
    if not signing_key_installed():
        raise RuntimeError("No release signing key is installed, so updates can't be verified.")
    if status()["state"] in ("requested", "running"):
        return
    REQUEST_FILE.write_text(json.dumps({"by": user, "at": datetime.now(timezone.utc).isoformat(timespec="seconds")}))
