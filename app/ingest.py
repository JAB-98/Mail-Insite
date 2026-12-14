"""Store parsed reports in the database."""
from __future__ import annotations

import logging

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .models import Domain, IncomingMessage, Record, Report, TlsFailure, TlsPolicy, TlsReport
from .parser import Extracted, ParsedReport, parse_email, reports_from_email, reports_from_file
from .tlsrpt_parser import ParsedTlsReport

log = logging.getLogger("dmarc.ingest")


def _keep_raw(db: Session) -> bool:
    """Raw emails can hold personal information, so they are only kept when turned on (encrypted, for a few days)."""
    from . import settings as app_settings

    return bool(app_settings.load(db).store_raw_messages)


def purge_raw(db: Session, older_than_days: int | None = None) -> int:
    """Delete stored raw emails (all, or those older than the given days). Returns how many."""
    from datetime import datetime, timedelta, timezone

    from sqlalchemy import update

    q = update(IncomingMessage).where(IncomingMessage.raw.is_not(None))
    if older_than_days is not None:
        q = q.where(IncomingMessage.received_at < datetime.now(timezone.utc) - timedelta(days=older_than_days))
    n = db.execute(q.values(raw=None).execution_options(synchronize_session=False)).rowcount or 0
    db.commit()
    db.expire_all()
    return n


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


class TurnedOff(Exception):
    """Reporting is switched off for this domain (or its customer)."""


class NotAdded(TurnedOff):
    """A report for a domain that hasn't been added, while new domains from reports are refused."""


def domain_for_report(db: Session, name: str) -> Domain:
    """The domain a report is for, created if new and the setting allows it."""
    from . import settings as app_settings

    name = name.lower().rstrip(".")
    dom = db.scalar(select(Domain).where(Domain.name == name))
    if dom is None and not app_settings.load(db).reports_add_domains:
        raise NotAdded(name)
    return dom or get_or_create_domain(db, name)


def store_report(db: Session, parsed: ParsedReport, incoming_id: int | None = None) -> bool:
    """Insert a report. Returns False if it was already stored (duplicate).
    Raises TurnedOff when DMARC monitoring is off for the domain."""
    dom = domain_for_report(db, parsed.policy_domain)
    if not dom.monitors("dmarc"):
        raise TurnedOff(dom.name)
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
    from . import dkim_learn

    try:
        with db.begin_nested():
            dkim_learn.learn_report(db, report)
            db.flush()
    except Exception:  # learning selectors must never lose a report
        log.warning("Could not learn DKIM selectors from report %s", parsed.report_id, exc_info=True)
    return True


def store_tls_report(db: Session, parsed: ParsedTlsReport, incoming_id: int | None = None) -> bool:
    """Insert a TLS report. Returns False if it was already stored (duplicate)."""
    exists = db.scalar(
        select(TlsReport.id).where(TlsReport.org_name == parsed.org_name, TlsReport.report_id == parsed.report_id)
    )
    if exists:
        return False
    rep = TlsReport(
        incoming_message_id=incoming_id,
        org_name=parsed.org_name,
        report_id=parsed.report_id,
        contact_info=parsed.contact_info,
        date_begin=parsed.date_begin,
        date_end=parsed.date_end,
    )
    skipped = []
    for p in parsed.policies:
        try:
            dom = domain_for_report(db, p.policy_domain)
        except NotAdded:
            skipped.append(p.policy_domain)
            continue
        if not dom.monitors("tlsrpt"):
            skipped.append(dom.name)
            continue
        rep.policies.append(
            TlsPolicy(
                domain_id=dom.id,
                policy_type=p.policy_type,
                policy_strings=p.policy_strings,
                mx_hosts=p.mx_hosts,
                success_count=p.success_count,
                failure_count=p.failure_count,
                failures=[TlsFailure(**vars(f)) for f in p.failures],
            )
        )
    if skipped and not rep.policies:
        raise TurnedOff(", ".join(skipped))
    db.add(rep)
    try:
        with db.begin_nested():
            db.flush()
    except IntegrityError:
        return False
    return True


def _finish(db: Session, incoming: IncomingMessage, ex: Extracted) -> IncomingMessage:
    new = 0
    off: list[str] = []
    not_added: list[str] = []
    for parsed in ex.dmarc:
        try:
            if store_report(db, parsed, incoming.id):
                new += 1
        except NotAdded as exc:
            not_added.append(str(exc))
        except TurnedOff as exc:
            off.append(str(exc))
    for parsed in ex.tls:
        try:
            if store_tls_report(db, parsed, incoming.id):
                new += 1
        except TurnedOff as exc:
            off.append(str(exc))
    if off:
        ex.errors.append("Not stored: reporting is turned off for " + ", ".join(dict.fromkeys(off)))
    if not_added:
        ex.errors.append("Not stored: domain not added here (new domains from reports are turned off) " + ", ".join(dict.fromkeys(not_added)))
    found = len(ex.dmarc) + len(ex.tls) - len(off) - len(not_added)
    if incoming.mailbox is None:
        incoming.mailbox = "tlsrpt" if ex.tls and not ex.dmarc else "dmarc" if ex.dmarc else None
    incoming.reports_found = found
    incoming.reports_new = new
    incoming.error = "\n".join(ex.errors) or None
    if found and new:
        incoming.status = "ok"
    elif found:
        incoming.status = "duplicate"
    elif off and len(ex.errors) == 1:
        incoming.status = "ignored"
    elif ex.errors:
        incoming.status = "error"
    else:
        incoming.status = "no_report"
    db.commit()
    log.info("Message %s (%s): %s (%d found, %d new)", incoming.id, incoming.mailbox, incoming.status, found, new)
    return incoming


def ingest_email(
    db: Session,
    raw: bytes,
    mail_from: str | None = None,
    rcpt_to: list[str] | None = None,
    peer: str | None = None,
    mailbox: str | None = None,
) -> IncomingMessage:
    incoming = IncomingMessage(
        source="smtp",
        mailbox=mailbox,
        peer=peer,
        mail_from=mail_from,
        rcpt_to=", ".join(rcpt_to or []),
        size=len(raw),
        raw=raw if _keep_raw(db) else None,
    )
    db.add(incoming)
    db.flush()
    try:
        msg = parse_email(raw)
        incoming.subject = str(msg.get("Subject", ""))[:1000]
        ex = reports_from_email(msg)
    except Exception as exc:  # never lose the message because of a parser bug
        log.exception("Failed to parse message")
        ex = Extracted(errors=[f"{type(exc).__name__}: {exc}"])
    return _finish(db, incoming, ex)


def ingest_upload(db: Session, data: bytes, filename: str | None) -> IncomingMessage:
    incoming = IncomingMessage(
        source="upload",
        subject=filename,
        size=len(data),
        raw=data if _keep_raw(db) else None,
    )
    db.add(incoming)
    db.flush()
    try:
        ex = reports_from_file(data, filename)
    except Exception as exc:
        log.exception("Failed to parse upload")
        ex = Extracted(errors=[f"{type(exc).__name__}: {exc}"])
    return _finish(db, incoming, ex)
