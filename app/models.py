"""Data model.

Customer 1--* Domain 1--* Report 1--* Record

Customers are optional: a Domain's customer_id is nullable, so domains work on
their own today and can be grouped under customers later without a migration.
"""
from datetime import datetime, timezone

from sqlalchemy import (
    JSON,
    BigInteger,
    DateTime,
    ForeignKey,
    Integer,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .db import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Customer(Base):
    __tablename__ = "customers"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(200), unique=True)
    notes: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    domains: Mapped[list["Domain"]] = relationship(back_populates="customer")


class Domain(Base):
    __tablename__ = "domains"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(253), unique=True, index=True)
    customer_id: Mapped[int | None] = mapped_column(
        ForeignKey("customers.id", ondelete="SET NULL"), index=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    customer: Mapped[Customer | None] = relationship(back_populates="domains")
    reports: Mapped[list["Report"]] = relationship(back_populates="domain")


class IncomingMessage(Base):
    """Every email received by the SMTP server (or uploaded), with processing outcome."""

    __tablename__ = "incoming_messages"

    id: Mapped[int] = mapped_column(primary_key=True)
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    source: Mapped[str] = mapped_column(String(20), default="smtp")  # smtp | upload
    peer: Mapped[str | None] = mapped_column(String(100))
    mail_from: Mapped[str | None] = mapped_column(String(500))
    rcpt_to: Mapped[str | None] = mapped_column(Text)
    subject: Mapped[str | None] = mapped_column(Text)
    size: Mapped[int] = mapped_column(Integer, default=0)
    status: Mapped[str] = mapped_column(String(20), default="pending")  # ok | duplicate | no_report | error
    reports_found: Mapped[int] = mapped_column(Integer, default=0)
    reports_new: Mapped[int] = mapped_column(Integer, default=0)
    error: Mapped[str | None] = mapped_column(Text)
    raw: Mapped[bytes | None] = mapped_column(LargeBinary)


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

    report: Mapped[Report] = relationship(back_populates="records")
