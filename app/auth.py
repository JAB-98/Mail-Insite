"""Admin login, signed session cookie and the one-time setup code."""
from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import secrets

from itsdangerous import BadSignature, URLSafeTimedSerializer

from . import config

log = logging.getLogger("dmarc.auth")

COOKIE = "dm_session"
MAX_AGE = 14 * 24 * 3600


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


def _serializer(secret: str) -> URLSafeTimedSerializer:
    return URLSafeTimedSerializer(secret, salt="dmarc-monitor-session")


def make_session(secret: str, user_id: int, via: str = "local") -> str:
    return _serializer(secret).dumps({"uid": int(user_id), "via": via})


def read_session(secret: str, token: str | None) -> int | None:
    if not token:
        return None
    try:
        data = _serializer(secret).loads(token, max_age=MAX_AGE)
        return int(data["uid"])
    except (BadSignature, AttributeError, KeyError, TypeError, ValueError):
        return None


# One-time setup code: printed to the web container's log on first start so only
# someone with access to the server can complete the setup wizard.
_setup_code: str | None = None
SETUP_CODE_FILE = config.DATA_DIR / "setup-code"


def setup_code() -> str:
    global _setup_code
    if _setup_code is None:
        _setup_code = "-".join(secrets.token_hex(2).upper() for _ in range(3))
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
