"""Store parsed reports in the database."""
from __future__ import annotations

import logging

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from . import config
from .models import Domain, IncomingMessage, Record, Report
from .parser import ParsedReport, parse_email, reports_from_email, reports_from_file

log = logging.getLogger("dmarc.ingest")


def get_or_create_domain(db: Session, name: str) -> Domain:
    name = name.lower().rstrip(".")
    dom = db.scalar(select(Domain).where(Domain.name == name))
    if dom is None:
        dom = Domain(name=name)
        db.add(dom)
        try:
            with db.begin_nested():
                db.flush()
        except IntegrityError:  # created concurrently
            dom = db.scalar(select(Domain).where(Domain.name == name))
    return dom


def store_report(db: Session, parsed: ParsedReport, incoming_id: int | None = None) -> bool:
    """Insert a report. Returns False if it was already stored (duplicate)."""
    dom = get_or_create_domain(db, parsed.policy_domain)
    exists = db.scalar(
        select(Report.id).where(
            Report.org_name == parsed.org_name,
            Report.report_id == parsed.report_id,
            Report.domain_id == dom.id,
        )
    )
    if exists:
        return False
    report = Report(
        domain_id=dom.id,
        incoming_message_id=incoming_id,
        org_name=parsed.org_name,
        org_email=parsed.org_email,
        report_id=parsed.report_id,
        date_begin=parsed.date_begin,
        date_end=parsed.date_end,
        policy_domain=parsed.policy_domain,
        adkim=parsed.adkim,
        aspf=parsed.aspf,
        p=parsed.p,
        sp=parsed.sp,
        pct=parsed.pct,
        message_count=parsed.message_count,
        records=[
            Record(
                source_ip=r.source_ip,
                count=r.count,
                disposition=r.disposition,
                dkim_aligned=r.dkim_aligned,
                spf_aligned=r.spf_aligned,
                dmarc_pass=r.dmarc_pass,
                header_from=r.header_from,
                envelope_from=r.envelope_from,
                envelope_to=r.envelope_to,
                dkim_results=r.dkim_results,
                spf_results=r.spf_results,
                reasons=r.reasons,
            )
            for r in parsed.records
        ],
    )
    db.add(report)
    try:
        with db.begin_nested():
            db.flush()
    except IntegrityError:
        return False
    return True


def _finish(db: Session, incoming: IncomingMessage, reports: list[ParsedReport], errors: list[str]) -> IncomingMessage:
    new = 0
    for parsed in reports:
        if store_report(db, parsed, incoming.id):
            new += 1
    incoming.reports_found = len(reports)
    incoming.reports_new = new
    incoming.error = "\n".join(errors) or None
    if reports and new:
        incoming.status = "ok"
    elif reports:
        incoming.status = "duplicate"
    elif errors:
        incoming.status = "error"
    else:
        incoming.status = "no_report"
    db.commit()
    log.info("Message %s: %s (%d found, %d new)", incoming.id, incoming.status, len(reports), new)
    return incoming


def ingest_email(
    db: Session,
    raw: bytes,
    mail_from: str | None = None,
    rcpt_to: list[str] | None = None,
    peer: str | None = None,
) -> IncomingMessage:
    incoming = IncomingMessage(
        source="smtp",
        peer=peer,
        mail_from=mail_from,
        rcpt_to=", ".join(rcpt_to or []),
        size=len(raw),
        raw=raw if config.STORE_RAW_MESSAGES else None,
    )
    db.add(incoming)
    db.flush()
    try:
        msg = parse_email(raw)
        incoming.subject = str(msg.get("Subject", ""))[:1000]
        reports, errors = reports_from_email(msg)
    except Exception as exc:  # never lose the message because of a parser bug
        log.exception("Failed to parse message")
        reports, errors = [], [f"{type(exc).__name__}: {exc}"]
    return _finish(db, incoming, reports, errors)


def ingest_upload(db: Session, data: bytes, filename: str | None) -> IncomingMessage:
    incoming = IncomingMessage(
        source="upload",
        subject=filename,
        size=len(data),
        raw=data if config.STORE_RAW_MESSAGES else None,
    )
    db.add(incoming)
    db.flush()
    try:
        reports, errors = reports_from_file(data, filename)
    except Exception as exc:
        log.exception("Failed to parse upload")
        reports, errors = [], [f"{type(exc).__name__}: {exc}"]
    return _finish(db, incoming, reports, errors)
