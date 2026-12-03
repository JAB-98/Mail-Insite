"""Admin login, signed session cookie and the one-time setup code."""
from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import secrets
import time

from itsdangerous import BadSignature, URLSafeTimedSerializer

from . import config

log = logging.getLogger("dmarc.auth")

COOKIE = "dm_session"
MAX_HOURS = 12  # longest allowed session; the setting picks 1-12 hours


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return "scrypt$" + base64.b64encode(salt).decode() + "$" + base64.b64encode(dk).decode()


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, salt_b64, dk_b64 = stored.split("$")
        if algo != "scrypt":
            return False
        dk = hashlib.scrypt(password.encode(), salt=base64.b64decode(salt_b64), n=2**14, r=8, p=1, dklen=32)
        return hmac.compare_digest(dk, base64.b64decode(dk_b64))
    except Exception:
        return False


def safe_local_path(url: str | None, default: str = "/") -> str:
    """A same-site path to redirect to after sign-in, or `default`.
    Refuses anything a browser could read as another site: //host, /\\host, schemes,
    and control or space characters (browsers drop tabs and newlines inside URLs)."""
    from urllib.parse import urlsplit

    u = url or ""
    if not u.startswith("/") or u.startswith("//") or "\\" in u or any(ord(c) < 33 or ord(c) == 127 for c in u):
        return default
    parts = urlsplit(u)
    return u if not parts.scheme and not parts.netloc else default


def _serializer(secret: str) -> URLSafeTimedSerializer:
    return URLSafeTimedSerializer(secret, salt="dmarc-monitor-session")


def make_session(secret: str, user, via: str = "local", hours: int = MAX_HOURS, expires: float | None = None,
                 auth_at: float | None = None) -> str:
    """Signed session cookie value.

    uid/v: user and their session version (bumped to sign out every session).
    auth:  when the user last proved who they are (re-authentication for sensitive pages).
    exp:   hard expiry, never more than MAX_HOURS, earlier when the IdP says so (SAML)."""
    now = time.time()
    limit = now + max(1, min(MAX_HOURS, hours or MAX_HOURS)) * 3600
    exp = min(limit, expires) if expires else limit
    return _serializer(secret).dumps({"uid": int(user.id), "v": int(user.session_version or 0), "via": via,
                                      "iat": int(now), "auth": int(auth_at or now), "exp": int(exp)})


def read_session(secret: str, token: str | None) -> dict | None:
    """The session data if the cookie is genuine and not expired (does not check the user)."""
    if not token:
        return None
    try:
        data = _serializer(secret).loads(token, max_age=MAX_HOURS * 3600 + 60)
        if not isinstance(data, dict) or "exp" not in data:  # sessions from before 1.4 don't count
            return None
        if time.time() >= float(data["exp"]):
            return None
        data["uid"] = int(data["uid"])
        return data
    except (BadSignature, AttributeError, KeyError, TypeError, ValueError):
        return None


def is_fresh(data: dict | None, minutes: int) -> bool:
    """Did the user sign in (or re-authenticate) within the last `minutes`?"""
    return bool(data) and time.time() - float(data.get("auth", 0)) < max(1, minutes) * 60


# One-time setup code: printed to the web container's log on first start so only
# someone with access to the server can complete the setup wizard.
_setup_code: str | None = None
SETUP_CODE_FILE = config.DATA_DIR / "setup-code"


def setup_code() -> str:
    global _setup_code
    if _setup_code is None:
        _setup_code = "-".join(secrets.token_hex(2).upper() for _ in range(4))  # 64 bits
        banner = "=" * 60
        log.warning("\n%s\n  First-run setup code: %s\n  Open the web interface and enter it to start setup.\n%s",
                    banner, _setup_code, banner)
        try:  # for installers to show; removed when setup completes
            SETUP_CODE_FILE.parent.mkdir(parents=True, exist_ok=True)
            SETUP_CODE_FILE.write_text(_setup_code + "\n")
            SETUP_CODE_FILE.chmod(0o600)
        except OSError:
            pass
    return _setup_code


def clear_setup_code_file() -> None:
    try:
        SETUP_CODE_FILE.unlink(missing_ok=True)
    except OSError:
        pass


def check_setup_code(value: str) -> bool:
    return hmac.compare_digest(value.strip().upper(), setup_code())
