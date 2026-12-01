"""Application settings stored in the database (edited in the setup wizard / Settings page).

Environment variables only provide the initial defaults on first start.
"""
from __future__ import annotations

import os
import secrets
import time
from dataclasses import asdict, dataclass, fields

from sqlalchemy import select
from sqlalchemy.orm import Session

from .models import Setting


def _env(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()


def _env_bool(name: str, default: bool) -> bool:
    v = os.environ.get(name)
    return default if v is None else v.strip().lower() in ("1", "true", "yes", "on")


@dataclass
class Settings:
    # Setup / security
    setup_complete: bool = False
    admin_user: str = "admin"
    admin_password_hash: str = ""
    session_secret: str = ""
    api_token: str = ""
    # Branding
    app_name: str = "DMARC Monitor"
    accent_color: str = ""  # e.g. #2370cd; empty = default
    copyright_holder: str = ""
    footer_text: str = ""
    logo_mime: str = ""  # logo bytes live in Setting "logo"
    # Mail
    mail_domain: str = ""
    smtp_hostname: str = ""  # MX host name, also the TLS certificate name
    public_ipv4: str = ""
    public_ipv6: str = ""
    dmarc_enabled: bool = True
    tlsrpt_enabled: bool = True
    dmarc_mailbox: str = "dmarc"
    tlsrpt_mailbox: str = "tlsrpt"
    # TLS certificate
    tls_mode: str = "self-signed"  # self-signed | letsencrypt | off
    letsencrypt_email: str = ""
    letsencrypt_staging: bool = False
    le_last_run: str = ""
    le_last_ok: bool = False
    le_last_output: str = ""

    @property
    def mx_host(self) -> str:
        return self.smtp_hostname or self.mail_domain

    @property
    def dmarc_address(self) -> str:
        return f"{self.dmarc_mailbox}@{self.mail_domain}" if self.mail_domain else ""

    @property
    def tlsrpt_address(self) -> str:
        return f"{self.tlsrpt_mailbox}@{self.mail_domain}" if self.mail_domain else ""

    def mailbox_for(self, address: str) -> str | None:
        """Which mailbox ('dmarc' or 'tlsrpt') an RCPT TO address belongs to, or None to reject."""
        addr = address.strip().strip("<>").lower()
        local, _, domain = addr.partition("@")
        local = local.split("+", 1)[0]
        if self.mail_domain and domain != self.mail_domain:
            return None
        if self.dmarc_enabled and local == self.dmarc_mailbox:
            return "dmarc"
        if self.tlsrpt_enabled and local == self.tlsrpt_mailbox:
            return "tlsrpt"
        return None


def env_defaults() -> Settings:
    s = Settings()
    s.mail_domain = _env("MAIL_DOMAIN").lower()
    s.smtp_hostname = _env("SMTP_HOSTNAME").lower()
    s.dmarc_mailbox = _env("DMARC_MAILBOX", "dmarc").lower()
    s.tlsrpt_mailbox = _env("TLSRPT_MAILBOX", "tlsrpt").lower()
    s.app_name = _env("APP_NAME", s.app_name)
    s.letsencrypt_email = _env("LETSENCRYPT_EMAIL")
    s.public_ipv4 = _env("PUBLIC_IPV4")
    s.public_ipv6 = _env("PUBLIC_IPV6")
    s.tls_mode = _env("TLS_MODE", s.tls_mode)
    s.dmarc_enabled = _env_bool("DMARC_ENABLED", True)
    s.tlsrpt_enabled = _env_bool("TLSRPT_ENABLED", True)
    s.setup_complete = _env_bool("SKIP_SETUP", False)
    return s


_FIELD_NAMES = {f.name for f in fields(Settings)}
_cache: tuple[float, Settings] | None = None
CACHE_SECONDS = 5


def load(db: Session, use_cache: bool = True) -> Settings:
    global _cache
    if use_cache and _cache and time.monotonic() - _cache[0] < CACHE_SECONDS:
        return _cache[1]
    rows = {r.key: r.value for r in db.scalars(select(Setting).where(Setting.key.in_(_FIELD_NAMES)))}
    s = env_defaults()
    for k, v in rows.items():
        setattr(s, k, v)
    if not s.session_secret:
        s.session_secret = secrets.token_urlsafe(32)
        save(db, session_secret=s.session_secret)
    _cache = (time.monotonic(), s)
    return s


def save(db: Session, **values) -> None:
    global _cache
    for k, v in values.items():
        if k not in _FIELD_NAMES:
            raise KeyError(k)
        row = db.get(Setting, k)
        if row is None:
            db.add(Setting(key=k, value=v))
        else:
            row.value = v
    db.commit()
    _cache = None


def invalidate() -> None:
    global _cache
    _cache = None


def get_blob(db: Session, key: str) -> bytes | None:
    row = db.get(Setting, key)
    return row.blob if row else None


def set_blob(db: Session, key: str, data: bytes | None) -> None:
    row = db.get(Setting, key)
    if row is None:
        row = Setting(key=key, value=None)
        db.add(row)
    row.blob = data
    db.commit()


def as_public_dict(s: Settings) -> dict:
    d = asdict(s)
    for secret in ("admin_password_hash", "session_secret", "api_token", "le_last_output"):
        d.pop(secret, None)
    return d
