"""Alert rules, alert state and delivery.

Two kinds of alert:
* conditions (a domain's pass rate is low, a record is missing...) stay open
  while the condition holds and resolve by themselves when it clears;
* events (a report failed to import, a DNS record changed, a job crashed) are
  recorded once and resolved straight away.

Each new alert is emailed (one digest per run) and/or raised as an Autotask
ticket, depending on its severity and the settings. Resolved alerts close the
loop with a digest line and a ticket note.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select
from sqlalchemy.orm import Session, defer

from . import certs, dns_watch, notify, timefmt
from .models import Alert, DnsChange, Domain, IncomingMessage, Record, Report, TlsPolicy, TlsReport
from .settings import Settings

log = logging.getLogger("dmarc.alerts")

# Alert types, grouped as they appear in Settings. Groups other than "system" can also be
# switched off per customer and per domain.
GROUPS: list[tuple[str, str, list[tuple[str, str]]]] = [
    ("dmarc", "DMARC", [
        ("pass", "Low DMARC pass rate"),
        ("sender", "A sending service failing DMARC"),
        ("no_reports", "Reports stopped arriving"),
    ]),
    ("dns", "DNS records", [
        ("dns_dmarc_missing", "DMARC record missing"),
        ("dns_dmarc_rua", "DMARC record not sending reports here"),
        ("dns_report", "Delegated reporting record missing"),
        ("dns_tlsrpt", "TLS-RPT record missing or wrong"),
        ("dns_spf", "SPF record missing or broken"),
        ("dns_dkim", "DKIM key missing for a selector in use"),
        ("dns_change", "DNS record changes"),
    ]),
    ("tls", "TLS-RPT", [
        ("tls", "TLS delivery failures"),
    ]),
    ("system", "System", [
        ("ingest", "Report import errors"),
        ("job", "Background job errors"),
        ("cert", "Certificate expiring or renewal failing"),
        ("itglue", "IT Glue domains out of step with a customer"),
    ]),
]
RULES = {key: label for _, _, rules in GROUPS for key, label in rules}
RULE_GROUP = {key: g for g, _, rules in GROUPS for key, _ in rules}
DOMAIN_GROUPS = [(g, label) for g, label, _ in GROUPS if g != "system"]
DNS_RULES = [k for k, _ in GROUPS[1][2] if k != "dns_change"]
# alert kinds from before the DNS rule was split; still shown and resolved
LEGACY_KINDS = {"dns": "DNS problems", "dns_dmarc": "DMARC record missing or not sending reports here"}
# old rule names that now stand for several types
LEGACY_RULES = {"dns_dmarc": ("dns_dmarc_missing", "dns_dmarc_rua")}
KIND_LABELS = {**RULES, **LEGACY_KINDS}


def dns_rule(problem_key: str, problem: dict | None = None) -> str:
    """Which DNS alert type a dns_watch problem belongs to."""
    if problem_key.startswith("spf:"):
        return "dns_spf"
    if problem_key.startswith("dkim:"):
        return "dns_dkim"
    name = problem_key.split(":", 1)[-1]
    if name.startswith("_dmarc."):
        status = (problem or {}).get("status")
        missing = status == "missing" if status else "missing" in (problem or {}).get("text", "missing")
        return "dns_dmarc_missing" if missing else "dns_dmarc_rua"
    if name.startswith("_smtp._tls."):
        return "dns_tlsrpt"
    return "dns_report"


JOB_ERRORS: list[tuple[str, str]] = []  # (job name, error) waiting to become alerts


@dataclass
class Candidate:
    key: str
    kind: str
    severity: str
    title: str
    detail: str = ""
    domain: Domain | None = None
    event: bool = False
    customer_id: int | None = None


def record_job_error(job: str, error: str) -> None:
    JOB_ERRORS.append((job, error[:2000]))
    del JOB_ERRORS[:-50]


def _aware(d: datetime | None) -> datetime | None:
    if d is None:
        return None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


# ================================================================== rules

def evaluate(db: Session, s: Settings, now: datetime) -> tuple[list[Candidate], dict]:
    """Everything that is wrong right now, plus watermarks to save for event rules."""
    out: list[Candidate] = []
    marks: dict = {}

    if s.rule_on("ingest"):
        last = s.alerts_last_ingest_id or 0
        rows = list(db.scalars(select(IncomingMessage).options(defer(IncomingMessage.raw))
                            .where(IncomingMessage.id > last).order_by(IncomingMessage.id)))
        for m in rows:
            if m.status == "error":
                out.append(Candidate(f"ingest:{m.id}", "ingest", "warning",
                                     f"Report import failed: {(m.subject or 'message')[:120]}",
                                     f"From {m.mail_from or '?'} ({m.peer or '?'}), received {timefmt.fmt(m.received_at, s, with_zone=True)}.\n"
                                     f"Error: {m.error or 'unknown'}", event=True))
        if rows:
            marks["alerts_last_ingest_id"] = rows[-1].id

    if s.rule_on("job"):
        while JOB_ERRORS:
            job, err = JOB_ERRORS.pop(0)
            out.append(Candidate(f"job:{job}:{now:%Y%m%d%H%M%S}:{len(out)}", "job", "warning",
                                 f"Background job failed: {job}", err, event=True))

    domains = list(db.scalars(select(Domain)))
    by_id = {d.id: d for d in domains}
    # domains with DMARC / TLS-RPT monitoring switched on (globally, for the customer and the domain)
    dmarc_ids = {d.id: d for d in domains if d.monitors("dmarc", s)}
    tls_ids = {d.id: d for d in domains if d.monitors("tlsrpt", s)}

    if any(s.rule_on(r) for r in DNS_RULES):
        for d in domains:
            snap = dns_watch.latest(db, d.id)
            for p in (snap.problems or []) if snap else []:
                kind = dns_rule(p["key"], p)
                if s.rule_on(kind):
                    out.append(Candidate(f"dns:{d.name}:{p['key']}", kind, p.get("level", "warning"), p["text"],
                                         ("Publish: " + p["fix"]) if p.get("fix") else "", d))

    if s.rule_on("dns_change"):
        last = s.alerts_last_dns_change_id or 0
        rows = list(db.scalars(select(DnsChange).where(DnsChange.id > last).order_by(DnsChange.id)))
        for ch in rows:
            d = by_id.get(ch.domain_id)
            removed = bool(ch.old) and not ch.new
            label = {"SPF": "SPF record", "MX": "MX records", "DS": "DS record (DNSSEC)"}.get(ch.rtype, f"{ch.rtype} record")
            out.append(Candidate(
                f"dnschange:{ch.id}", "dns_change", "warning" if removed or ch.name.startswith("_dmarc.") else "info",
                f"{label} {'removed' if removed else 'changed'} at {ch.name}",
                "Before: " + (" | ".join(ch.old or []) or "(none)") + "\nNow:    " + (" | ".join(ch.new or []) or "(none)"),
                d, event=True))
        if rows:
            marks["alerts_last_dns_change_id"] = rows[-1].id

    if s.rule_on("pass"):
        since = now - timedelta(days=s.alert_pass_days or 7)
        q = select(Report.domain_id, func.sum(Record.count), func.sum(_case_pass()))
        q = q.join(Record, Record.report_pk == Report.id).where(Report.date_begin >= since, Record.relayed.is_(False)).group_by(Report.domain_id)
        for did, total, passed in db.execute(q):
            total, passed = int(total or 0), int(passed or 0)
            if total >= (s.alert_min_messages or 0) and total:
                pct = 100.0 * passed / total
                if pct < (s.alert_pass_threshold or 90) and did in dmarc_ids:
                    d = by_id[did]
                    out.append(Candidate(f"pass:{d.name}", "pass", "critical" if pct < 50 else "warning",
                                         f"DMARC pass rate for {d.name} is {pct:.1f}%",
                                         f"{passed:,} of {total:,} messages passed DMARC in the last {s.alert_pass_days} days "
                                         f"(alert below {s.alert_pass_threshold}%). See the sending services on the domain page.", d))

    if s.rule_on("sender"):
        out.extend(_failing_senders(db, s, now, dmarc_ids))

    if s.rule_on("tls"):
        since = now - timedelta(days=7)
        q = (select(TlsPolicy.domain_id, func.sum(TlsPolicy.success_count), func.sum(TlsPolicy.failure_count))
             .join(TlsReport, TlsPolicy.tls_report_pk == TlsReport.id).where(TlsReport.date_begin >= since)
             .group_by(TlsPolicy.domain_id))
        for did, ok, bad in db.execute(q):
            ok, bad = int(ok or 0), int(bad or 0)
            total = ok + bad
            if total >= 20 and did in tls_ids and 100.0 * bad / total > (s.alert_tls_threshold or 5):
                d = by_id[did]
                out.append(Candidate(f"tls:{d.name}", "tls", "warning",
                                     f"{100.0 * bad / total:.1f}% of TLS deliveries to {d.name} failed",
                                     f"{bad:,} of {total:,} sessions failed in the last 7 days. Check the TLS failures on the domain page.", d))

    if s.rule_on("no_reports"):
        days = s.alert_no_report_days or 3
        q = select(Report.domain_id, func.max(Report.date_end)).group_by(Report.domain_id)
        for did, last_end in db.execute(q):
            last_end = _aware(last_end)
            if did in dmarc_ids and last_end and now - timedelta(days=60) < last_end < now - timedelta(days=days):
                d = by_id[did]
                out.append(Candidate(f"noreports:{d.name}", "no_reports", "warning",
                                     f"No DMARC reports for {d.name} since {last_end:%Y-%m-%d}",
                                     "Reports usually arrive daily. Check the domain's DMARC record still points here, "
                                     "the delegated-reporting record, and that this server receives mail on port 25.", d))

    if s.rule_on("itglue") and s.itglue_api_key:
        from . import itglue_check

        res = itglue_check.load(s)
        for c in itglue_check.open_items(res):
            parts = []
            if c["new"]:
                parts.append(f"{len(c['new'])} new in IT Glue")
            if c["missing"]:
                parts.append(f"{len(c['missing'])} no longer in IT Glue")
            detail = []
            if c["new"]:
                detail.append("New in IT Glue: " + ", ".join(n["domain"] for n in c["new"][:20]))
            if c["missing"]:
                detail.append("Here but not in IT Glue: " + ", ".join(c["missing"][:20]))
            detail.append("Add, remove or ignore them on the IT Glue check page (Customers).")
            out.append(Candidate(f"itglue:{c['id']}", "itglue", "info",
                                 f"IT Glue domains for {c['name']}: {' and '.join(parts)}", "\n".join(detail),
                                 customer_id=c["id"]))

    if s.rule_on("cert") and s.tls_mode != "off":
        info = certs.cert_info()
        if info and info.days_left < 14:
            out.append(Candidate("cert:expiry", "cert", "critical" if info.days_left < 3 else "warning",
                                 f"SMTP certificate for {s.mx_host} expires in {info.days_left} days",
                                 f"Expires {info.not_after:%Y-%m-%d}. Renew it under Settings, TLS certificate."))
        if s.tls_mode == "letsencrypt" and s.le_last_run and not s.le_last_ok:
            out.append(Candidate("cert:letsencrypt", "cert", "warning",
                                 "Let's Encrypt certificate request failed",
                                 (s.le_last_output or "")[-1500:]))
    return out, marks


def _case_pass():
    from sqlalchemy import case

    return case((Record.dmarc_pass.is_(True), Record.count), else_=0)


def _failing_senders(db: Session, s: Settings, now: datetime, by_id: dict) -> list[Candidate]:
    from . import senders
    from .stats import SourceRow, Totals

    since = now - timedelta(days=3)
    q = (select(Report.domain_id, Record.source_ip, func.sum(Record.count), func.sum(_case_pass()))
         .join(Record, Record.report_pk == Report.id).where(Report.date_begin >= since, Record.relayed.is_(False))
         .group_by(Report.domain_id, Record.source_ip))
    per_domain: dict[int, list] = {}
    for did, ip, total, passed in db.execute(q):
        per_domain.setdefault(did, []).append(SourceRow(ip, Totals(messages=int(total or 0), passed=int(passed or 0)), 0))
    out = []
    for did, rows in per_domain.items():
        if did not in by_id:
            continue
        infos = senders.describe(db, [r.source_ip for r in rows], lookup_missing=False)
        for g in senders.group_services(rows, infos):
            if g.failing >= (s.alert_sender_min or 50) and (g.service is None or not g.service.forwarder) \
                    and (g.pass_pct or 0) < 90:
                d = by_id[did]
                known = g.service is not None
                out.append(Candidate(
                    f"sender:{d.name}:{g.key}", "sender", "warning",
                    f"{'' if known else 'Unrecognised sender '}{g.label} is failing DMARC for {d.name} "
                    f"({g.failing:,} messages in 3 days)",
                    ("Fix: " + " ".join(g.hints)) if known else
                    ("Unrecognised sender (" + ", ".join(g.ips[:5]) + "). " + " ".join(g.hints)), d))
    return out


# ================================================================== state and delivery

def run(db: Session, s: Settings, now: datetime | None = None) -> dict:
    """Evaluate the rules, open/resolve alerts and send notifications. Returns a summary."""
    now = now or datetime.now(timezone.utc)
    cands, marks = evaluate(db, s, now)
    cands = [c for c in cands if not (c.domain is not None and not c.domain.alerts_on(RULE_GROUP.get(c.kind, "system")))]
    open_alerts = {a.key: a for a in db.scalars(select(Alert).where(Alert.resolved_at.is_(None)))}
    new: list[Alert] = []
    seen = set()
    for c in cands:
        seen.add(c.key)
        a = open_alerts.get(c.key)
        if a:
            a.last_seen, a.title, a.detail, a.severity, a.kind = now, c.title, c.detail, c.severity, c.kind
            continue
        prev = db.scalar(select(Alert).where(Alert.key == c.key).order_by(Alert.id.desc()).limit(1))
        if c.event and prev is not None:
            continue
        if prev is not None and prev.resolved_by == "user" and _aware(prev.resolved_at) > now - timedelta(days=7):
            continue  # dismissed by someone; stays quiet for a week unless it clears and comes back
        a = Alert(key=c.key, kind=c.kind, severity=c.severity, title=c.title, detail=c.detail,
                  domain_id=c.domain.id if c.domain else None,
                  customer_id=c.domain.customer_id if c.domain else c.customer_id,
                  first_seen=now, last_seen=now, resolved_at=now if c.event else None,
                  resolved_by="event" if c.event else None)
        db.add(a)
        new.append(a)
    resolved = []
    for key, a in open_alerts.items():
        if key not in seen and a.kind in KIND_LABELS and a.resolved_by is None:
            if _switched_off(s, a):
                a.resolved_at, a.resolved_by = now, "off"  # alert type or group turned off: close quietly
                continue
            a.resolved_at, a.resolved_by = now, "cleared"
            resolved.append(a)
    if marks:
        from . import settings as app_settings

        app_settings.save(db, **marks)
    db.commit()
    deliver(db, s, new, resolved)
    return {"new": len(new), "resolved": len(resolved), "open": len(open_alerts) - len(resolved) + sum(1 for a in new if a.resolved_at is None)}


def _switched_off(s: Settings, a: Alert) -> bool:
    if a.kind == "dns":
        return not any(s.rule_on(r) for r in DNS_RULES)
    if a.kind in LEGACY_RULES:
        return not any(s.rule_on(r) for r in LEGACY_RULES[a.kind])
    if not s.rule_on(a.kind):
        return True
    return a.domain is not None and not a.domain.alerts_on(RULE_GROUP.get(a.kind, "system"))


def _link(s: Settings, a: Alert) -> str:
    base = s.public_url or ""
    if a.domain is not None:
        return f"{base}/domains/{a.domain.name}"
    if a.kind == "itglue":
        return f"{base}/integrations/itglue/check"
    return f"{base}/alerts"


def deliver(db: Session, s: Settings, new: list[Alert], resolved: list[Alert]) -> None:
    if not s.alerts_enabled:
        return
    if s.alert_email_enabled:
        to_mail = [a for a in new if notify.at_least(a.severity, s.alert_email_min_severity) and s.rule_channel(a.kind, "email")]
        closed = [a for a in resolved if a.emailed_at and s.alert_email_resolved]
        if to_mail or closed:
            try:
                subject, text = digest(s, to_mail, closed)
                notify.send_email(s, subject, text)
                for a in to_mail:
                    a.emailed_at = datetime.now(timezone.utc)
            except notify.NotifyError as exc:
                log.warning("Alert email failed: %s", exc)
                for a in to_mail:
                    a.notify_error = str(exc)
    if s.autotask_enabled:
        todo = [a for a in new if notify.at_least(a.severity, s.autotask_min_severity) and s.rule_channel(a.kind, "ticket")]
        closing = [a for a in resolved if a.autotask_ticket_id and s.autotask_note_on_resolve]
        if todo or closing:
            try:
                with notify.Autotask(s) as at:
                    for a in todo:
                        try:
                            company = a.customer.autotask_company_id if a.customer else None
                            a.autotask_ticket_id, a.autotask_ticket_number = at.create_ticket(
                                f"[{s.app_name}] {a.title}", ticket_text(s, a), company)
                        except notify.NotifyError as exc:
                            a.notify_error = str(exc)
                    for a in closing:
                        try:
                            at.add_note(a.autotask_ticket_id, "Resolved",
                                        f"{s.app_name}: this alert cleared at {timefmt.fmt(a.resolved_at, s, with_zone=True)}.")
                        except notify.NotifyError as exc:
                            log.warning("Autotask note failed: %s", exc)
            except notify.NotifyError as exc:
                log.warning("Autotask failed: %s", exc)
                for a in todo:
                    a.notify_error = str(exc)
    db.commit()


def ticket_text(s: Settings, a: Alert) -> str:
    lines = [a.title, "", a.detail or "", ""]
    if a.domain is not None:
        lines.append(f"Domain: {a.domain.name}")
    if a.customer is not None:
        lines.append(f"Customer: {a.customer.name}")
    lines += [f"Severity: {a.severity}", f"First seen: {timefmt.fmt(a.first_seen, s, with_zone=True)}", f"Details: {_link(s, a)}"]
    return "\n".join(lines)


def digest(s: Settings, new: list[Alert], resolved: list[Alert]) -> tuple[str, str]:
    crit = sum(1 for a in new if a.severity == "critical")
    if new:
        subject = f"[{s.app_name}] {len(new)} new alert{'s' if len(new) != 1 else ''}" + (f" ({crit} critical)" if crit else "")
        if len(new) == 1:
            subject = f"[{s.app_name}] {new[0].title}"
    else:
        subject = f"[{s.app_name}] {len(resolved)} alert{'s' if len(resolved) != 1 else ''} resolved"
    parts = []
    for a in sorted(new, key=lambda a: -notify.SEVERITY_RANK.get(a.severity, 1)):
        parts.append(f"[{a.severity.upper()}] {a.title}\n{a.detail or ''}\n{_link(s, a)}\n")
    if resolved:
        parts.append("Resolved:\n" + "\n".join(f"  - {a.title}" for a in resolved))
    parts.append(f"\nAll alerts: {(s.public_url or '')}/alerts")
    return subject, "\n".join(parts)
