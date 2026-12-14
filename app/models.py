"""Data model.

Customer 1--* Domain 1--* Report 1--* Record          (DMARC aggregate reports)
                   Domain 1--* TlsPolicy 1--* TlsFailure  (TLS-RPT; TlsReport 1--* TlsPolicy)

Customers are optional: a Domain's customer_id is nullable, so domains work on
their own today and can be grouped under customers later without a migration.
"""
from datetime import date, datetime, timezone

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    Column,
    Date,
    DateTime,
    ForeignKey,
    Integer,
    LargeBinary,
    String,
    Table,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.types import TypeDecorator

from .db import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class EncryptedText(TypeDecorator):
    """Text encrypted with the key outside the database (app/secretbox.py)."""

    impl = Text
    cache_ok = True

    def process_bind_param(self, value, dialect):
        from . import secretbox

        return secretbox.encrypt(value)

    def process_result_value(self, value, dialect):
        from . import secretbox

        return secretbox.decrypt(value)


class EncryptedBytes(TypeDecorator):
    impl = LargeBinary
    cache_ok = True

    def process_bind_param(self, value, dialect):
        from . import secretbox

        return value if value is None or value.startswith(secretbox.PREFIX.encode()) else secretbox.encrypt_bytes(value)

    def process_result_value(self, value, dialect):
        from . import secretbox

        return secretbox.decrypt_bytes(value)


class Setting(Base):
    """Key/value application settings (see app/settings.py)."""

    __tablename__ = "settings"

    key: Mapped[str] = mapped_column(String(100), primary_key=True)
    value: Mapped[object | None] = mapped_column(JSON)
    blob: Mapped[bytes | None] = mapped_column(LargeBinary)


user_customers = Table(
    "user_customers",
    Base.metadata,
    Column("user_id", ForeignKey("users.id", ondelete="CASCADE"), primary_key=True),
    Column("customer_id", ForeignKey("customers.id", ondelete="CASCADE"), primary_key=True),
)

ROLES = ("viewer", "editor", "admin")


class User(Base):
    """Local or SSO (SAML) user. Roles: viewer < editor < admin."""

    __tablename__ = "users"

    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(200), unique=True, index=True)
    email: Mapped[str | None] = mapped_column(String(300))
    display_name: Mapped[str | None] = mapped_column(String(200))
    password_hash: Mapped[str | None] = mapped_column(String(300))  # None for SSO-only users
    role: Mapped[str] = mapped_column(String(20), default="viewer")
    source: Mapped[str] = mapped_column(String(20), default="local")  # local | saml
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    all_customers: Mapped[bool] = mapped_column(Boolean, default=True)  # False = only `customers`
    role_from_idp: Mapped[bool] = mapped_column(Boolean, default=True)  # SAML: update role from groups at login
    session_version: Mapped[int] = mapped_column(Integer, default=0, server_default="0")  # +1 signs out every session
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    customers: Mapped[list["Customer"]] = relationship(secondary=user_customers)

    def has_role(self, role: str) -> bool:
        return ROLES.index(self.role) >= ROLES.index(role) if self.role in ROLES else False

    @property
    def label(self) -> str:
        return self.display_name or self.username


class Customer(Base):
    __tablename__ = "customers"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(200), unique=True)
    contact_name: Mapped[str | None] = mapped_column(String(200))
    contact_email: Mapped[str | None] = mapped_column(String(300))
    notes: Mapped[str | None] = mapped_column(Text)
    itglue_org_id: Mapped[str | None] = mapped_column(String(50), index=True)
    cloudflare_api_token: Mapped[str | None] = mapped_column(EncryptedText)  # optional per-customer token (encrypted)
    autotask_company_id: Mapped[str | None] = mapped_column(String(30))  # alerts open tickets here
    dmarc_on: Mapped[bool] = mapped_column(default=True, server_default="1")  # monitor DMARC for its domains
    tlsrpt_on: Mapped[bool] = mapped_column(default=True, server_default="1")  # monitor TLS-RPT for its domains
    relay_sources: Mapped[str | None] = mapped_column(Text)  # this customer's relays (app/relays.py)
    alerts_off: Mapped[str | None] = mapped_column(String(100))  # alert groups switched off, e.g. "dns,tls"
    itglue_ignore: Mapped[str | None] = mapped_column(Text)  # IT Glue check: domains/wildcards to skip
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    domains: Mapped[list["Domain"]] = relationship(back_populates="customer")

    def monitors(self, feature: str, s=None) -> bool:
        """feature is "dmarc" or "tlsrpt". With settings, also requires the feature to be on globally."""
        on = bool(getattr(self, f"{feature}_on"))
        return on and (s is None or bool(getattr(s, f"{feature}_enabled")))

    def alerts_on(self, group: str) -> bool:
        """Alert group ("dmarc", "dns", "tls") on for this customer's domains?"""
        return group not in {g.strip() for g in (self.alerts_off or "").split(",")}


class Domain(Base):
    __tablename__ = "domains"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(253), unique=True, index=True)
    customer_id: Mapped[int | None] = mapped_column(
        ForeignKey("customers.id", ondelete="SET NULL"), index=True
    )
    # None = same as the customer (on when there is no customer)
    dmarc_on: Mapped[bool | None] = mapped_column(default=None)
    tlsrpt_on: Mapped[bool | None] = mapped_column(default=None)
    # per alert group overrides, e.g. "dns:off,tls:on"; groups not listed follow the customer
    alert_overrides: Mapped[str | None] = mapped_column(String(100))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    customer: Mapped[Customer | None] = relationship(back_populates="domains")
    reports: Mapped[list["Report"]] = relationship(back_populates="domain")

    def monitors(self, feature: str, s=None) -> bool:
        """Is DMARC ("dmarc") or TLS-RPT ("tlsrpt") monitored for this domain?

        The domain's own switch wins; otherwise the customer's. With settings, the
        feature must also be on globally."""
        v = getattr(self, f"{feature}_on")
        if v is None:
            v = self.customer.monitors(feature) if self.customer is not None else True
        return bool(v) and (s is None or bool(getattr(s, f"{feature}_enabled")))

    def alert_override(self, group: str) -> bool | None:
        for part in (self.alert_overrides or "").split(","):
            g, _, v = part.strip().partition(":")
            if g == group:
                return v == "on"
        return None

    def alerts_on(self, group: str) -> bool:
        """Alert group ("dmarc", "dns", "tls", "system") on for this domain? Its own choice wins,
        otherwise the customer's. System alerts are never switched off per domain."""
        if group == "system":
            return True
        v = self.alert_override(group)
        if v is None:
            v = self.customer.alerts_on(group) if self.customer is not None else True
        return v


class IncomingMessage(Base):
    """Every email received by the SMTP server (or uploaded), with processing outcome."""

    __tablename__ = "incoming_messages"

    id: Mapped[int] = mapped_column(primary_key=True)
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    source: Mapped[str] = mapped_column(String(20), default="smtp")  # smtp | upload
    mailbox: Mapped[str | None] = mapped_column(String(20))  # dmarc | tlsrpt
    peer: Mapped[str | None] = mapped_column(String(100))
    mail_from: Mapped[str | None] = mapped_column(String(500))
    rcpt_to: Mapped[str | None] = mapped_column(Text)
    subject: Mapped[str | None] = mapped_column(Text)
    size: Mapped[int] = mapped_column(Integer, default=0)
    status: Mapped[str] = mapped_column(String(20), default="pending")  # ok | duplicate | no_report | error
    reports_found: Mapped[int] = mapped_column(Integer, default=0)
    reports_new: Mapped[int] = mapped_column(Integer, default=0)
    error: Mapped[str | None] = mapped_column(Text)
    raw: Mapped[bytes | None] = mapped_column(EncryptedBytes)  # encrypted; only kept when turned on in Settings


class Report(Base):
    """One DMARC aggregate (RUA) report: one reporter, one policy domain, one time window."""

    __tablename__ = "reports"
    __table_args__ = (UniqueConstraint("org_name", "report_id", "domain_id", name="uq_report"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    domain_id: Mapped[int] = mapped_column(ForeignKey("domains.id", ondelete="CASCADE"), index=True)
    incoming_message_id: Mapped[int | None] = mapped_column(
        ForeignKey("incoming_messages.id", ondelete="SET NULL")
    )

    org_name: Mapped[str] = mapped_column(String(300))
    org_email: Mapped[str | None] = mapped_column(String(300))
    report_id: Mapped[str] = mapped_column(String(300))
    date_begin: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    date_end: Mapped[datetime] = mapped_column(DateTime(timezone=True))

    # Published policy at the time of the report
    policy_domain: Mapped[str] = mapped_column(String(253))
    adkim: Mapped[str | None] = mapped_column(String(5))
    aspf: Mapped[str | None] = mapped_column(String(5))
    p: Mapped[str | None] = mapped_column(String(20))
    sp: Mapped[str | None] = mapped_column(String(20))
    pct: Mapped[int | None] = mapped_column(Integer)

    message_count: Mapped[int] = mapped_column(BigInteger, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    domain: Mapped[Domain] = relationship(back_populates="reports")
    records: Mapped[list["Record"]] = relationship(
        back_populates="report", cascade="all, delete-orphan"
    )


class Record(Base):
    """One <record> row: a source IP + identifiers + evaluated result, with a message count."""

    __tablename__ = "records"

    id: Mapped[int] = mapped_column(primary_key=True)
    report_pk: Mapped[int] = mapped_column(ForeignKey("reports.id", ondelete="CASCADE"), index=True)

    source_ip: Mapped[str] = mapped_column(String(45), index=True)
    count: Mapped[int] = mapped_column(BigInteger, default=0)
    disposition: Mapped[str | None] = mapped_column(String(20))  # none | quarantine | reject
    dkim_aligned: Mapped[bool] = mapped_column(default=False)  # policy_evaluated/dkim == pass
    spf_aligned: Mapped[bool] = mapped_column(default=False)  # policy_evaluated/spf == pass
    dmarc_pass: Mapped[bool] = mapped_column(default=False, index=True)

    header_from: Mapped[str | None] = mapped_column(String(253))
    envelope_from: Mapped[str | None] = mapped_column(String(253))
    envelope_to: Mapped[str | None] = mapped_column(String(253))

    # Raw auth_results / reasons as lists of dicts
    dkim_results: Mapped[list | None] = mapped_column(JSON)
    spf_results: Mapped[list | None] = mapped_column(JSON)
    reasons: Mapped[list | None] = mapped_column(JSON)
    # Relay mode: a failure caused by a relay or forwarder, left out of stats and alerts (app/relays.py)
    relayed: Mapped[bool] = mapped_column(default=False, server_default="0", index=True)

    report: Mapped[Report] = relationship(back_populates="records")


class TlsReport(Base):
    """One SMTP TLS report (RFC 8460) from one sending organisation."""

    __tablename__ = "tls_reports"
    __table_args__ = (UniqueConstraint("org_name", "report_id", name="uq_tls_report"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    incoming_message_id: Mapped[int | None] = mapped_column(
        ForeignKey("incoming_messages.id", ondelete="SET NULL")
    )
    org_name: Mapped[str] = mapped_column(String(300))
    report_id: Mapped[str] = mapped_column(String(300))
    contact_info: Mapped[str | None] = mapped_column(String(300))
    date_begin: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    date_end: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    policies: Mapped[list["TlsPolicy"]] = relationship(back_populates="report", cascade="all, delete-orphan")


class TlsPolicy(Base):
    """Per-domain/per-policy result inside a TLS report, with session counts."""

    __tablename__ = "tls_policies"

    id: Mapped[int] = mapped_column(primary_key=True)
    tls_report_pk: Mapped[int] = mapped_column(ForeignKey("tls_reports.id", ondelete="CASCADE"), index=True)
    domain_id: Mapped[int] = mapped_column(ForeignKey("domains.id", ondelete="CASCADE"), index=True)
    policy_type: Mapped[str] = mapped_column(String(30))  # sts | tlsa | no-policy-found
    policy_strings: Mapped[list | None] = mapped_column(JSON)
    mx_hosts: Mapped[list | None] = mapped_column(JSON)
    success_count: Mapped[int] = mapped_column(BigInteger, default=0)
    failure_count: Mapped[int] = mapped_column(BigInteger, default=0)

    report: Mapped[TlsReport] = relationship(back_populates="policies")
    domain: Mapped[Domain] = relationship()
    failures: Mapped[list["TlsFailure"]] = relationship(back_populates="policy", cascade="all, delete-orphan")


class TlsFailure(Base):
    __tablename__ = "tls_failures"

    id: Mapped[int] = mapped_column(primary_key=True)
    policy_pk: Mapped[int] = mapped_column(ForeignKey("tls_policies.id", ondelete="CASCADE"), index=True)
    result_type: Mapped[str] = mapped_column(String(60))
    sending_mta_ip: Mapped[str | None] = mapped_column(String(45))
    receiving_mx_hostname: Mapped[str | None] = mapped_column(String(253))
    receiving_mx_helo: Mapped[str | None] = mapped_column(String(253))
    receiving_ip: Mapped[str | None] = mapped_column(String(45))
    failed_session_count: Mapped[int] = mapped_column(BigInteger, default=0)
    additional_information: Mapped[str | None] = mapped_column(Text)
    failure_reason_code: Mapped[str | None] = mapped_column(Text)

    policy: Mapped[TlsPolicy] = relationship(back_populates="failures")


class SourceInfo(Base):
    """What we know about a sending IP: reverse DNS, network owner and the service it belongs to."""

    __tablename__ = "source_info"

    ip: Mapped[str] = mapped_column(String(45), primary_key=True)
    ptr: Mapped[str | None] = mapped_column(String(253))
    asn: Mapped[int | None] = mapped_column(Integer)
    as_name: Mapped[str | None] = mapped_column(String(300))
    country: Mapped[str | None] = mapped_column(String(2))
    service: Mapped[str | None] = mapped_column(String(60), index=True)  # key in senders.SERVICES
    looked_up_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class DnsSnapshot(Base):
    """Result of one scheduled DNS check of a domain."""

    __tablename__ = "dns_snapshots"

    id: Mapped[int] = mapped_column(primary_key=True)
    domain_id: Mapped[int] = mapped_column(ForeignKey("domains.id", ondelete="CASCADE"), index=True)
    checked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    records: Mapped[dict | None] = mapped_column(JSON)  # "name TYPE" -> sorted values
    problems: Mapped[list | None] = mapped_column(JSON)  # [{key, level, text}]
    error: Mapped[str | None] = mapped_column(Text)


class DnsChange(Base):
    """A record that changed between two DNS checks."""

    __tablename__ = "dns_changes"

    id: Mapped[int] = mapped_column(primary_key=True)
    domain_id: Mapped[int] = mapped_column(ForeignKey("domains.id", ondelete="CASCADE"), index=True)
    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    name: Mapped[str] = mapped_column(String(300))
    rtype: Mapped[str] = mapped_column(String(10))
    old: Mapped[list | None] = mapped_column(JSON)
    new: Mapped[list | None] = mapped_column(JSON)


SEVERITIES = ("info", "warning", "critical")


class Alert(Base):
    """A problem found by the alert job. Conditions stay open until they clear; events resolve at once."""

    __tablename__ = "alerts"

    id: Mapped[int] = mapped_column(primary_key=True)
    key: Mapped[str] = mapped_column(String(300), index=True)
    kind: Mapped[str] = mapped_column(String(40))
    severity: Mapped[str] = mapped_column(String(10), default="warning")
    title: Mapped[str] = mapped_column(String(500))
    detail: Mapped[str | None] = mapped_column(Text)
    domain_id: Mapped[int | None] = mapped_column(ForeignKey("domains.id", ondelete="SET NULL"), index=True)
    customer_id: Mapped[int | None] = mapped_column(ForeignKey("customers.id", ondelete="SET NULL"), index=True)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), index=True)
    resolved_by: Mapped[str | None] = mapped_column(String(200))
    emailed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    autotask_ticket_id: Mapped[str | None] = mapped_column(String(30))
    autotask_ticket_number: Mapped[str | None] = mapped_column(String(40))
    notify_error: Mapped[str | None] = mapped_column(Text)

    domain: Mapped[Domain | None] = relationship()
    customer: Mapped[Customer | None] = relationship()

    @property
    def is_open(self) -> bool:
        return self.resolved_at is None


class HygieneDay(Base):
    """One domain's mail hygiene checks on one day (key -> true/false/null), for the history charts."""

    __tablename__ = "hygiene_days"
    __table_args__ = (UniqueConstraint("domain_id", "day", name="uq_hygiene_domain_day"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    domain_id: Mapped[int] = mapped_column(ForeignKey("domains.id", ondelete="CASCADE"), index=True)
    day: Mapped[date] = mapped_column(Date, index=True)
    checks: Mapped[dict] = mapped_column(JSON)


class DkimSelector(Base):
    """A DKIM selector known for a domain: learned from the DKIM results in its DMARC reports,
    or found in DNS by probing selectors learned on other domains."""

    __tablename__ = "dkim_selectors"
    __table_args__ = (UniqueConstraint("domain_id", "signing_domain", "selector", name="uq_dkim_selector"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    domain_id: Mapped[int] = mapped_column(ForeignKey("domains.id", ondelete="CASCADE"), index=True)
    signing_domain: Mapped[str] = mapped_column(String(253))  # d= (the domain or one of its subdomains)
    selector: Mapped[str] = mapped_column(String(63), index=True)
    source: Mapped[str] = mapped_column(String(10), default="reports")  # "reports" or "dns"
    first_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), index=True)
    messages: Mapped[int] = mapped_column(BigInteger, default=0)
    passed: Mapped[int] = mapped_column(BigInteger, default=0)
    # from the last DNS check: "ok" (key published), "revoked" (empty p=), "missing", or None (not checked)
    key_status: Mapped[str | None] = mapped_column(String(10))
    key_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    @property
    def key_name(self) -> str:
        return f"{self.selector}._domainkey.{self.signing_domain}"

    @property
    def pass_pct(self) -> float | None:
        return 100.0 * self.passed / self.messages if self.messages else None
