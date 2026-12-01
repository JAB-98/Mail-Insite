"""Encryption for secrets kept in the database (API keys, tokens, passwords, raw email).

The key never lives in the database. It comes from, in order:
1. MAIL_INSITE_SECRET_KEY: one or more Fernet keys, comma separated (the first one
   encrypts; the others still decrypt, for rotation). Inject it from a secret store
   such as Azure Key Vault, Docker/Kubernetes secrets or systemd credentials.
2. The file named by MAIL_INSITE_SECRET_KEY_FILE (same format), default
   DATA_DIR/secret.key. The LXC installer puts it in /etc/mail-insite/secret.key.
   It is created (mode 0600) on first start when missing.

Encrypted values look like "enc:v1:<fernet token>". Values without that prefix are
treated as legacy plaintext and encrypted on the next start (see migrate()).

Rotate the key:  python -m app.secretbox new-key   (prints a new key)
then put "NEW,OLD" in the key file and run:  python -m app.secretbox rotate
"""
from __future__ import annotations

import logging
import os
import sys
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken, MultiFernet

from . import config

log = logging.getLogger("dmarc.secrets")
PREFIX = "enc:v1:"
_box: MultiFernet | None = None


class SecretError(Exception):
    pass


def key_file() -> Path:
    return Path(os.environ.get("MAIL_INSITE_SECRET_KEY_FILE") or (config.DATA_DIR / "secret.key"))


def _load_keys() -> list[bytes]:
    raw = os.environ.get("MAIL_INSITE_SECRET_KEY", "").strip()
    if not raw:
        f = key_file()
        if not f.exists():
            f.parent.mkdir(parents=True, exist_ok=True)
            try:
                fd = os.open(f, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            except FileExistsError:  # the other process (web/smtp) created it first
                import time

                time.sleep(0.2)
                return _load_keys()
            with os.fdopen(fd, "w") as fh:
                fh.write(Fernet.generate_key().decode() + "\n")
            log.warning("Created a new encryption key for stored secrets at %s. Back it up: without it, saved "
                        "API keys and passwords can't be read.", f)
        raw = f.read_text().strip()
    keys = [k.strip().encode() for k in raw.replace("\n", ",").split(",") if k.strip()]
    if not keys:
        raise SecretError("No encryption key found for stored secrets.")
    return keys


def box() -> MultiFernet:
    global _box
    if _box is None:
        _box = MultiFernet([Fernet(k) for k in _load_keys()])
    return _box


def reset() -> None:
    """Forget the loaded key (tests, rotation)."""
    global _box
    _box = None


def is_encrypted(value) -> bool:
    return isinstance(value, str) and value.startswith(PREFIX)


def encrypt(value: str | None) -> str | None:
    if value is None or value == "" or is_encrypted(value):
        return value
    return PREFIX + box().encrypt(value.encode()).decode()


def decrypt(value):
    if not is_encrypted(value):
        return value
    try:
        return box().decrypt(value[len(PREFIX):].encode()).decode()
    except InvalidToken:
        log.error("A stored secret can't be decrypted with the current key (was the key file replaced?).")
        return ""


def encrypt_bytes(data: bytes | None) -> bytes | None:
    if data is None:
        return None
    return PREFIX.encode() + box().encrypt(data)


def decrypt_bytes(data: bytes | None) -> bytes | None:
    if data is None or not data.startswith(PREFIX.encode()):
        return data
    try:
        return box().decrypt(data[len(PREFIX):])
    except InvalidToken:
        log.error("Stored message can't be decrypted with the current key.")
        return None


def rotate_value(value):
    if not is_encrypted(value):
        return encrypt(value) if isinstance(value, str) else value
    return PREFIX + box().rotate(value[len(PREFIX):].encode()).decode()


def rotate_bytes(data: bytes):
    if data is None:
        return None
    if not data.startswith(PREFIX.encode()):
        return encrypt_bytes(data)
    return PREFIX.encode() + box().rotate(data[len(PREFIX):])


def migrate(db, rotate: bool = False) -> int:
    """Encrypt legacy plaintext secrets; with rotate, also re-encrypt everything with the first key."""
    from sqlalchemy import select, text

    from . import settings as app_settings
    from .models import Setting

    changed = 0
    for row in db.scalars(select(Setting).where(Setting.key.in_(app_settings.SECRET_FIELDS))):
        if isinstance(row.value, str) and row.value:
            new = rotate_value(row.value) if rotate else encrypt(row.value)
            if new != row.value:
                row.value, changed = new, changed + 1
    # read the column raw (bypassing the encrypting column type)
    for cid, value in list(db.execute(text("SELECT id, cloudflare_api_token FROM customers WHERE cloudflare_api_token IS NOT NULL"))):
        new = rotate_value(value) if rotate else encrypt(value)
        if new != value:
            db.execute(text("UPDATE customers SET cloudflare_api_token = :v WHERE id = :i"), {"v": new, "i": cid})
            changed += 1
    for mid, data in list(db.execute(text("SELECT id, raw FROM incoming_messages WHERE raw IS NOT NULL"))):
        data = bytes(data)
        new = rotate_bytes(data) if rotate else (data if data.startswith(PREFIX.encode()) else encrypt_bytes(data))
        if new != data:
            db.execute(text("UPDATE incoming_messages SET raw = :v WHERE id = :i"), {"v": new, "i": mid})
            changed += 1
    db.commit()
    app_settings.invalidate()
    return changed


def main(argv: list[str]) -> int:
    if argv[:1] == ["new-key"]:
        print(Fernet.generate_key().decode())
        return 0
    if argv[:1] == ["rotate"]:
        from . import db as dbmod

        dbmod.init_db()
        with dbmod.SessionLocal() as db:
            n = migrate(db, rotate=True)
        print(f"Re-encrypted {n} stored values with the first key. You can now remove the old key.")
        return 0
    print(__doc__)
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
