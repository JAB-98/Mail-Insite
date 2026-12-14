"""Application settings stored in the database (edited in the setup wizard / Settings page).

Environment variables only provide the initial defaults on first start.
"""
from __future__ import annotations

import hashlib
import os
import secrets
import time
from dataclasses import asdict, dataclass, fields, replace
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from . import secretbox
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
    api_token: str = ""  # write-only: save() keeps just its SHA-256 in api_token_hash
    api_token_hash: str = ""
    api_token_created_at: str = ""
    public_url: str = ""  # e.g. https://dmarc.example.com (needed for SAML)
    local_login_enabled: bool = True
    store_raw_messages: bool = False  # keep each received email (encrypted) for download/re-processing
    raw_retention_days: int = 14  # ...for this many days (1-30)
    session_hours: int = 12  # sign-in lasts this long (1-12)
    reauth_minutes: int = 15  # Settings, Users and integrations need a sign-in this recent
    # SAML SSO
    saml_enabled: bool = False
    saml_button_label: str = "Sign in with SSO"
    saml_idp_metadata_url: str = ""
    saml_idp_entity_id: str = ""
    saml_idp_sso_url: str = ""
    saml_idp_slo_url: str = ""
    saml_idp_cert: str = ""
    saml_attr_email: str = "email"
    saml_attr_name: str = "displayName"
    saml_attr_groups: str = "groups"
    saml_group_admin: str = ""
    saml_group_editor: str = ""
    saml_group_viewer: str = ""
    saml_default_role: str = ""  # role when no group matches; "" = deny access
    saml_auto_create: bool = True
    saml_sp_cert: str = ""
    saml_sp_key: str = ""
    # Time zone for times shown in the app and alert messages (app/timefmt.py); "" = server default
    time_zone: str = ""
    # Relay mode (app/relays.py)
    relay_mode: bool = False
    relay_sources: str = ""  # IPs, ranges, service names or host name suffixes, one per line
    relay_keep_days: int = 90  # delete relayed failing records older than this (0 = keep them)
    jobs_last_relay_tidy: str = ""
    jobs_last_hygiene: str = ""
    reports_add_domains: bool = True  # a report for an unknown domain adds it (off: only domains added here)
    hygiene_backfilled: bool = False
    relay_use_reasons: bool = True  # also trust receivers' forwarded / trusted_forwarder / mailing_list
    # Integrations
    itglue_api_key: str = ""
    itglue_region: str = "us"  # us | eu | au
    itglue_ignore: str = ""  # domains or wildcards never offered by the IT Glue check (one per line)
    itglue_check_hours: int = 24  # 0 = only when someone presses "Check now"
    itglue_check_result: str = ""  # JSON from app/itglue_check.py
    jobs_last_itglue: str = ""
    cloudflare_api_token: str = ""  # default token for customer zones
    cloudflare_zone_token: str = ""  # token for your own zone (the mail domain): delegated reporting, MX, A
    # Built-in Cloudflare Tunnel connector
    tunnel_enabled: bool = False
    tunnel_token: str = ""
    tunnel_hostname: str = ""
    # Scheduled jobs
    dns_check_hours: int = 24
    jobs_last_dns: str = ""
    jobs_last_alerts: str = ""
    # Alerts
    alerts_enabled: bool = False
    alert_rules: str = "ingest,job,dns,dns_change,pass,sender,tls,no_reports,cert"  # "dns" = every DNS record type
    alert_email_skip: str = ""  # alert types that are not emailed
    alert_ticket_skip: str = ""  # alert types that don't open an Autotask ticket
    alert_pass_threshold: int = 90  # % DMARC pass below which a domain alerts
    alert_pass_days: int = 7
    alert_min_messages: int = 100
    alert_sender_min: int = 50  # failing messages from one service in 3 days
    alert_tls_threshold: int = 5  # % failed TLS sessions
    alert_no_report_days: int = 3
    alerts_last_ingest_id: int = 0
    alerts_last_dns_change_id: int = 0
    # Alert email (SMTP relay for outgoing mail)
    alert_email_enabled: bool = False
    alert_email_min_severity: str = "warning"
    alert_email_to: str = ""
    alert_email_from: str = ""
    alert_email_resolved: bool = True
    relay_host: str = ""
    relay_port: int = 587
    relay_security: str = "starttls"  # starttls | ssl | none
    relay_username: str = ""
    relay_password: str = ""
    # Autotask PSA tickets
    autotask_enabled: bool = False
    autotask_min_severity: str = "warning"
    autotask_username: str = ""
    autotask_secret: str = ""
    autotask_integration_code: str = ""
    autotask_zone_url: str = ""  # e.g. https://webservices15.autotask.net/ATServicesRest/
    autotask_company_id: str = ""  # default company (customers can override)
    autotask_queue_id: str = ""
    autotask_priority: int = 2
    autotask_status: int = 1  # 1 = New
    autotask_ticket_type: str = ""
    autotask_issue_type: str = ""
    autotask_sub_issue_type: str = ""
    autotask_source: str = ""
    autotask_due_hours: int = 24
    autotask_note_on_resolve: bool = True
    # Updates (checked against GitHub)
    update_auto: bool = False
    update_checked_at: str = ""
    update_latest_version: str = ""
    update_latest_commit: str = ""
    update_latest_date: str = ""
    update_latest_message: str = ""
    update_error: str = ""
    # Branding
    app_name: str = "DMARC Monitor"
    accent_color: str = ""  # e.g. #2370cd; empty = default
    copyright_holder: str = ""
    footer_text: str = ""
    logo_mime: str = ""  # logo bytes live in Setting "logo"
    # Mail
    mail_domain: str = ""
    report_domains: str = ""  # other domains this server takes reports for (one per line); customers pick one
    smtp_hostname: str = ""  # MX host name, also the TLS certificate name
    public_ipv4: str = ""
    public_ipv6: str = ""
    dmarc_enabled: bool = True
    tlsrpt_enabled: bool = True
    dmarc_mailbox: str = "dmarc"
    tlsrpt_mailbox: str = "tlsrpt"
    # TLS certificate
    tls_mode: str = "self-signed"  # self-signed | letsencrypt | off
    le_challenge: str = "http-01"  # http-01 | dns-cloudflare
    letsencrypt_email: str = ""
    letsencrypt_staging: bool = False
    le_last_run: str = ""
    le_last_ok: bool = False
    le_last_output: str = ""

    def rule_on(self, rule: str) -> bool:
        on = {r.strip() for r in (self.alert_rules or "").split(",")}
        if rule in RULES_ON_UNLESS_OFF:  # added later: on for existing installs too, "!rule" turns it off
            return f"!{rule}" not in on
        return (rule in on or (rule.startswith("dns_") and rule != "dns_change" and "dns" in on)
                or (rule.startswith("dns_dmarc_") and "dns_dmarc" in on))

    def rule_channel(self, rule: str, channel: str) -> bool:
        """Is this alert type sent by "email" or as an Autotask "ticket"?"""
        skip = self.alert_email_skip if channel == "email" else self.alert_ticket_skip
        if rule == "dns":  # alerts from before the DNS split
            return True
        skipped = {r.strip() for r in (skip or "").split(",")}
        if rule.startswith("dns_dmarc_") and "dns_dmarc" in skipped:  # before the DMARC record split
            return False
        return rule not in skipped

    @property
    def mx_host(self) -> str:
        return self.smtp_hostname or self.mail_domain

    @property
    def dmarc_address(self) -> str:
        return f"{self.dmarc_mailbox}@{self.mail_domain}" if self.mail_domain else ""

    @property
    def tlsrpt_address(self) -> str:
        return f"{self.tlsrpt_mailbox}@{self.mail_domain}" if self.mail_domain else ""

    @property
    def other_report_domains(self) -> list[str]:
        """Extra report domains from Settings, not counting the main mail domain."""
        seen = {self.mail_domain}
        out = []
        for d in (self.report_domains or "").split():
            d = d.strip().strip(".").lower()
            if d and d not in seen:
                seen.add(d)
                out.append(d)
        return out

    @property
    def accepted_domains(self) -> list[str]:
        """Every domain the SMTP server takes reports for: the mail domain first, then the others."""
        return ([self.mail_domain] if self.mail_domain else []) + self.other_report_domains

    def mailbox_for(self, address: str) -> str | None:
        """Which mailbox ('dmarc' or 'tlsrpt') an RCPT TO address belongs to, or None to reject."""
        addr = address.strip().strip("<>").lower()
        local, _, domain = addr.partition("@")
        local = local.split("+", 1)[0]
        if self.mail_domain and domain not in self.accepted_domains:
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
    s.public_url = _env("PUBLIC_URL").rstrip("/")
    return s


_FIELD_NAMES = {f.name for f in fields(Settings)}
# Stored encrypted with the key outside the database (app/secretbox.py)
SECRET_FIELDS = ("session_secret", "saml_sp_key", "itglue_api_key", "cloudflare_api_token", "cloudflare_zone_token",
                 "tunnel_token",
                 "relay_password", "autotask_secret", "autotask_integration_code")
# When each secret was last saved, for the rotation reminder in Settings
SECRET_DATES_KEY = "secret_dates"
_cache: tuple[float, Settings] | None = None
CACHE_SECONDS = 5


def load(db: Session, use_cache: bool = True) -> Settings:
    global _cache
    if use_cache and _cache and time.monotonic() - _cache[0] < CACHE_SECONDS:
        return _cache[1]
    rows = {r.key: r.value for r in db.scalars(select(Setting).where(Setting.key.in_(_FIELD_NAMES)))}
    s = env_defaults()
    for k, v in rows.items():
        setattr(s, k, secretbox.decrypt(v) if k in SECRET_FIELDS else v)
    if not s.session_secret:
        s.session_secret = secrets.token_urlsafe(32)
        save(db, session_secret=s.session_secret)
    _cache = (time.monotonic(), s)
    return s


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


RULES_ON_UNLESS_OFF = {"itglue"}


def save(db: Session, **values) -> None:
    global _cache
    if "api_token" in values:  # never stored: keep only a hash
        token = values.pop("api_token") or ""
        values["api_token_hash"] = hash_token(token) if token else ""
        values["api_token_created_at"] = datetime.now(timezone.utc).isoformat(timespec="seconds") if token else ""
    dates = None
    for k, v in values.items():
        if k not in _FIELD_NAMES:
            raise KeyError(k)
        if k in SECRET_FIELDS and k != "session_secret":
            if dates is None:
                row = db.get(Setting, SECRET_DATES_KEY)
                dates = dict(row.value or {}) if row is not None else {}
            dates[k] = datetime.now(timezone.utc).isoformat(timespec="seconds") if v else ""
        if k in SECRET_FIELDS:
            v = secretbox.encrypt(v) if isinstance(v, str) else v
        row = db.get(Setting, k)
        if row is None:
            db.add(Setting(key=k, value=v))
        else:
            row.value = v
    if dates is not None:
        row = db.get(Setting, SECRET_DATES_KEY)
        if row is None:
            db.add(Setting(key=SECRET_DATES_KEY, value=dates))
        else:
            row.value = dates
    db.commit()
    _cache = None


def zone_token(s: Settings) -> str:
    """Cloudflare token for records in your own zone (the mail domain); falls back to the default token."""
    return s.cloudflare_zone_token or s.cloudflare_api_token


def secret_dates(db: Session) -> dict:
    """{field: {"date": "YYYY-MM-DD", "days": age}} for secrets saved since 1.4."""
    row = db.get(Setting, SECRET_DATES_KEY)
    out = {}
    now = datetime.now(timezone.utc)
    for k, v in (dict(row.value or {}) if row is not None else {}).items():
        try:
            d = datetime.fromisoformat(v)
        except (TypeError, ValueError):
            continue
        out[k] = {"date": v[:10], "days": (now - d).days}
    return out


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
    for secret in ("admin_password_hash", "api_token", "api_token_hash", "le_last_output", *SECRET_FIELDS):
        d.pop(secret, None)
    return d


def report_domain_for(s: Settings, customer) -> str:
    """The domain a customer's reports are sent to: its own pick when that is still one of the
    report domains in Settings, otherwise the main mail domain."""
    pick = (getattr(customer, "report_domain", None) or "").lower() if customer is not None else ""
    return pick if pick and s.mail_domain and pick in s.other_report_domains else s.mail_domain


def for_domain(s: Settings, domain) -> Settings:
    """Settings as seen by one domain: DMARC/TLS-RPT off when switched off for it or its customer,
    and mail_domain set to the customer's report domain (so addresses and delegation follow it)."""
    return replace(s, dmarc_enabled=domain.monitors("dmarc", s), tlsrpt_enabled=domain.monitors("tlsrpt", s),
                   mail_domain=report_domain_for(s, domain.customer), smtp_hostname=s.mx_host)


def for_customer(s: Settings, customer) -> Settings:
    return replace(s, dmarc_enabled=customer.monitors("dmarc", s), tlsrpt_enabled=customer.monitors("tlsrpt", s),
                   mail_domain=report_domain_for(s, customer), smtp_hostname=s.mx_host)
