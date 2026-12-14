"""Known DKIM selectors, learned from mail.

DMARC aggregate reports list the DKIM signatures receivers saw on each batch of
mail (d= signing domain, s= selector, result). Every report that arrives adds
the domain's own selectors (d= is the domain or one of its subdomains) to the
dkim_selectors table, with message and pass counts and first and last seen.

The DNS check then looks up the key of every selector in use, raises a problem
when one has gone, and stores the key's state on the selector. Selectors learned
on any domain are also probed on domains that have none of their own yet (most
providers use the same names everywhere, such as selector1/selector2 for
Microsoft 365), so a key published there is found and counted for mail hygiene.
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from . import dmarc_record as dr
from .models import DkimSelector, Domain, Record, Report

SELECTOR_RE = re.compile(r"^[a-z0-9._-]{1,63}$")
# selectors in use within this many days are checked in DNS (older ones are probably retired)
ACTIVE_DAYS = 90
MAX_CHECKED = 20
MAX_PROBED = 12


def _aware(t: datetime | None) -> datetime | None:
    return t.replace(tzinfo=timezone.utc) if t is not None and t.tzinfo is None else t


def _own(sd: str, domain: str, header_from: str) -> bool:
    return sd == domain or sd.endswith("." + domain) or (bool(header_from) and sd == header_from)


def _tally(domain: str, rows) -> dict[tuple[str, str], list]:
    """rows: (dkim_results, count, date_begin, date_end, header_from).
    Returns {(signing_domain, selector): [messages, passed, first, last]}."""
    out: dict[tuple[str, str], list] = {}
    for results, count, begin, end, header_from in rows:
        hf = (header_from or "").lower().rstrip(".")
        for r in results or []:
            if not isinstance(r, dict):
                continue
            sel = str(r.get("selector") or "").strip().lower()
            sd = str(r.get("domain") or "").strip().lower().rstrip(".")
            if not sel or not SELECTOR_RE.match(sel) or not _own(sd, domain, hf) or not dr.is_valid_domain(sd):
                continue
            t = out.setdefault((sd, sel), [0, 0, None, None])
            n = int(count or 0)
            t[0] += n
            if str(r.get("result") or "").lower() == "pass":
                t[1] += n
            begin, end = _aware(begin), _aware(end or begin)
            if begin and (t[2] is None or begin < t[2]):
                t[2] = begin
            if end and (t[3] is None or end > t[3]):
                t[3] = end
    return out


def _apply(db: Session, domain: Domain, tally: dict, replace: bool) -> int:
    """Add the tally to the domain's selectors (replace=True sets the totals instead). Returns new selectors."""
    have = {(k.signing_domain, k.selector): k for k in
            db.scalars(select(DkimSelector).where(DkimSelector.domain_id == domain.id))}
    new = 0
    for (sd, sel), (n, ok, first, last) in tally.items():
        k = have.get((sd, sel))
        if k is None:
            k = DkimSelector(domain_id=domain.id, signing_domain=sd, selector=sel, source="reports",
                             messages=0, passed=0, first_seen=first, last_seen=last)
            db.add(k)
            have[(sd, sel)] = k
            new += 1
        k.source = "reports"
        if replace:
            k.messages, k.passed, k.first_seen, k.last_seen = n, ok, first, last
            continue
        k.messages = (k.messages or 0) + n
        k.passed = (k.passed or 0) + ok
        if first and (k.first_seen is None or first < _aware(k.first_seen)):
            k.first_seen = first
        if last and (k.last_seen is None or last > _aware(k.last_seen)):
            k.last_seen = last
    return new


def learn_report(db: Session, report: Report) -> int:
    """Learn the selectors in one newly stored report. Returns how many were new."""
    domain = report.domain or db.get(Domain, report.domain_id)
    rows = [(r.dkim_results, r.count, report.date_begin, report.date_end, r.header_from) for r in report.records]
    return _apply(db, domain, _tally(domain.name, rows), replace=False)


def relearn_domain(db: Session, domain: Domain) -> int:
    """Recount a domain's selectors from all its stored reports (idempotent)."""
    q = (select(Record.dkim_results, Record.count, Report.date_begin, Report.date_end, Record.header_from)
         .join(Report, Record.report_pk == Report.id).where(Report.domain_id == domain.id)
         .execution_options(yield_per=2000))
    return _apply(db, domain, _tally(domain.name, db.execute(q)), replace=True)


def backfill(db: Session) -> tuple[int, int]:
    """Learn selectors from every stored report of every domain. Returns (domains, selectors)."""
    n_dom = 0
    for d in list(db.scalars(select(Domain).order_by(Domain.id))):
        relearn_domain(db, d)
        db.commit()
        n_dom += 1
    return n_dom, db.scalar(select(func.count(DkimSelector.id))) or 0


def for_domain(db: Session, domain: Domain) -> list[DkimSelector]:
    """All known selectors of a domain, most recently used first."""
    rows = list(db.scalars(select(DkimSelector).where(DkimSelector.domain_id == domain.id)))
    epoch = datetime(1970, 1, 1, tzinfo=timezone.utc)
    return sorted(rows, key=lambda k: (k.signing_domain != domain.name, -(_aware(k.last_seen) or epoch).timestamp(),
                                       -(k.messages or 0), k.selector))


def active(db: Session, domain: Domain, now: datetime | None = None) -> list[str]:
    """Key names ("selector._domainkey.signing-domain") of the selectors seen in the domain's reports
    in the last ACTIVE_DAYS days (older ones are probably retired). The DNS check looks up their keys
    and flags any that are missing."""
    since = (now or datetime.now(timezone.utc)) - timedelta(days=ACTIVE_DAYS)
    out = [k.key_name for k in for_domain(db, domain)
           if k.source == "reports" and k.last_seen is not None and _aware(k.last_seen) >= since]
    return out[:MAX_CHECKED]


def watched(db: Session, domain: Domain) -> list[str]:
    """Key names of selectors found in DNS by probing (not seen in reports): looked up each check
    so a change shows in the DNS history, but not flagged when missing."""
    return [k.key_name for k in for_domain(db, domain) if k.source == "dns"][:MAX_PROBED]


def learned_elsewhere(db: Session, domain: Domain | None = None, limit: int = MAX_PROBED) -> list[str]:
    """Selectors learned from the reports of other domains, the most widely used first."""
    q = (select(DkimSelector.selector, func.count(func.distinct(DkimSelector.domain_id)).label("n"),
                func.sum(DkimSelector.messages).label("m"))
         .where(DkimSelector.source == "reports").group_by(DkimSelector.selector))
    if domain is not None:
        q = q.where(DkimSelector.domain_id != domain.id)
    rows = sorted(db.execute(q), key=lambda r: (-r.n, -(r.m or 0), r.selector))
    return [r.selector for r in rows][:limit]


def probe_list(db: Session, domain: Domain) -> list[str]:
    """Key names of selectors learned on other domains to try on this one (found keys are recorded)."""
    have = {k.selector for k in for_domain(db, domain) if k.signing_domain == domain.name}
    return [f"{s}._domainkey.{domain.name}" for s in learned_elsewhere(db, domain, limit=MAX_PROBED + len(have))
            if s not in have][:MAX_PROBED]


def record_keys(db: Session, domain: Domain, records: dict, now: datetime) -> int:
    """Store the key state of the domain's selectors from a DNS check, and add selectors found by
    probing. Returns how many selectors were found in DNS for the first time."""
    rows = {(k.signing_domain, k.selector): k for k in
            db.scalars(select(DkimSelector).where(DkimSelector.domain_id == domain.id))}
    new = 0
    for key, vals in (records or {}).items():
        name, _, rtype = key.rpartition(" ")
        sel, sep, sd = name.partition("._domainkey.")
        if rtype != "TXT" or not sep or not _own(sd, domain.name, ""):
            continue
        k = rows.get((sd, sel))
        if k is None:
            if not vals or sd != domain.name:
                continue  # a probe that found nothing
            k = DkimSelector(domain_id=domain.id, signing_domain=sd, selector=sel, source="dns",
                             messages=0, passed=0)
            db.add(k)
            rows[(sd, sel)] = k
            new += 1
        k.key_status = key_status(vals)
        k.key_checked_at = now
    return new


def key_status(vals: list[str] | None) -> str:
    if not vals:
        return "missing"
    for v in vals:
        m = re.search(r"(?:^|;)\s*p\s*=\s*([^;]*)", v, re.I)
        if m and m.group(1).strip():
            return "ok"
    return "revoked"
