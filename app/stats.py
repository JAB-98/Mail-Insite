"""Aggregate statistics queries shared by the HTML pages and the JSON API."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone

from sqlalchemy import case, func, select
from sqlalchemy.orm import Session

from .models import Customer, Domain, Record, Report, TlsFailure, TlsPolicy, TlsReport

RANGES = {"7d": 7, "30d": 30, "90d": 90, "365d": 365, "all": None}
DEFAULT_RANGE = "30d"


def range_start(key: str) -> datetime | None:
    days = RANGES.get(key, RANGES[DEFAULT_RANGE])
    if days is None:
        return None
    today = datetime.now(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
    return today - timedelta(days=days - 1)


def _pct(part: int, whole: int) -> float | None:
    return round(100.0 * part / whole, 1) if whole else None


@dataclass
class Totals:
    messages: int = 0
    passed: int = 0
    dkim: int = 0
    spf: int = 0
    quarantined: int = 0
    rejected: int = 0
    reports: int = 0

    @property
    def failed(self) -> int:
        return self.messages - self.passed

    @property
    def pass_pct(self):
        return _pct(self.passed, self.messages)

    @property
    def dkim_pct(self):
        return _pct(self.dkim, self.messages)

    @property
    def spf_pct(self):
        return _pct(self.spf, self.messages)

    def as_dict(self) -> dict:
        return {
            "messages": self.messages,
            "pass": self.passed,
            "fail": self.failed,
            "pass_pct": self.pass_pct,
            "dkim_aligned": self.dkim,
            "dkim_aligned_pct": self.dkim_pct,
            "spf_aligned": self.spf,
            "spf_aligned_pct": self.spf_pct,
            "quarantined": self.quarantined,
            "rejected": self.rejected,
            "reports": self.reports,
        }


def _sum_if(cond):
    return func.coalesce(func.sum(case((cond, Record.count), else_=0)), 0)


_AGG = (
    func.coalesce(func.sum(Record.count), 0).label("messages"),
    _sum_if(Record.dmarc_pass.is_(True)).label("passed"),
    _sum_if(Record.dkim_aligned.is_(True)).label("dkim"),
    _sum_if(Record.spf_aligned.is_(True)).label("spf"),
    _sum_if(Record.disposition == "quarantine").label("quarantined"),
    _sum_if(Record.disposition == "reject").label("rejected"),
    func.count(func.distinct(Report.id)).label("reports"),
)


def _filtered(stmt, since: datetime | None, domain_ids: list[int] | None):
    stmt = stmt.select_from(Record).join(Report, Record.report_pk == Report.id).where(Record.relayed.is_(False))
    if since is not None:
        stmt = stmt.where(Report.date_begin >= since)
    if domain_ids is not None:
        stmt = stmt.where(Report.domain_id.in_(domain_ids or [-1]))
    return stmt


def _totals(row) -> Totals:
    return Totals(*(int(v or 0) for v in row[-7:]))


def relayed_totals(db: Session, since=None, domain_ids=None) -> Totals:
    """Failing messages left out because relay mode marked them as relayed."""
    stmt = select(*_AGG).select_from(Record).join(Report, Record.report_pk == Report.id).where(Record.relayed.is_(True))
    if since is not None:
        stmt = stmt.where(Report.date_begin >= since)
    if domain_ids is not None:
        stmt = stmt.where(Report.domain_id.in_(domain_ids or [-1]))
    return _totals(db.execute(stmt).one())


def totals(db: Session, since=None, domain_ids=None) -> Totals:
    return _totals(db.execute(_filtered(select(*_AGG), since, domain_ids)).one())


@dataclass
class DomainRow:
    domain: Domain
    totals: Totals
    last_report: datetime | None = None
    policy: str | None = None


def domain_table(db: Session, since=None, domain_ids=None) -> list[DomainRow]:
    """Every domain (even those without data in the window) with its totals."""
    stmt = _filtered(select(Report.domain_id, *_AGG), since, domain_ids).group_by(Report.domain_id)
    by_domain = {row[0]: _totals(row) for row in db.execute(stmt)}

    last_q = select(Report.domain_id, func.max(Report.date_end)).group_by(Report.domain_id)
    last = dict(db.execute(last_q).all())

    # Most recent published policy per domain
    latest = (
        select(Report.domain_id, func.max(Report.id).label("rid")).group_by(Report.domain_id).subquery()
    )
    pol = dict(db.execute(select(Report.domain_id, Report.p).join(latest, Report.id == latest.c.rid)).all())

    q = select(Domain).order_by(Domain.name)
    if domain_ids is not None:
        q = q.where(Domain.id.in_(domain_ids or [-1]))
    rows = [
        DomainRow(d, by_domain.get(d.id, Totals()), last.get(d.id), pol.get(d.id)) for d in db.scalars(q)
    ]
    rows.sort(key=lambda r: (-r.totals.messages, r.domain.name))
    return rows


# Columns the domains list can sort by; the value is the default direction (True = descending).
DOMAIN_SORTS = {"domain": False, "customer": False, "policy": False, "messages": True, "pass": False,
                "dkim": False, "spf": False, "fail": True, "tls": False, "last": True}
_POLICY_ORDER = {"reject": 0, "quarantine": 1, "none": 2}


def filter_sort_domains(rows: list[DomainRow], q: str = "", sort: str = "", desc: bool | None = None,
                        tls: dict | None = None) -> tuple[list[DomainRow], str, bool]:
    """Search (domain or customer name contains q) and sort the domains list.
    Returns the rows plus the sort key and direction actually used."""
    q = (q or "").strip().lower()
    if q:
        rows = [r for r in rows if q in r.domain.name or (r.domain.customer and q in r.domain.customer.name.lower())]
    if sort not in DOMAIN_SORTS:
        return rows, "", True  # default order: most mail first
    desc = DOMAIN_SORTS[sort] if desc is None else desc
    tls = tls or {}

    def num(v):  # None (no data) always sorts last
        return (v is None, -(v or 0) if desc else (v or 0))

    keys = {
        "domain": lambda r: r.domain.name,
        "customer": lambda r: ((r.domain.customer is None), (r.domain.customer.name.lower() if r.domain.customer else ""), r.domain.name),
        "policy": lambda r: (_POLICY_ORDER.get(r.policy or "", 9), r.domain.name),
        "messages": lambda r: num(r.totals.messages),
        "pass": lambda r: num(r.totals.pass_pct),
        "dkim": lambda r: num(r.totals.dkim_pct),
        "spf": lambda r: num(r.totals.spf_pct),
        "fail": lambda r: num(r.totals.failed),
        "tls": lambda r: num(tls[r.domain.id].success_pct if r.domain.id in tls else None),
        "last": lambda r: num(r.last_report.timestamp() if r.last_report else None),
    }
    text = sort in ("domain", "customer", "policy")
    rows = sorted(rows, key=keys[sort], reverse=desc if text else False)
    return rows, sort, desc


@dataclass
class DayPoint:
    day: date
    passed: int = 0
    failed: int = 0

    @property
    def total(self) -> int:
        return self.passed + self.failed


def daily_series(db: Session, since=None, domain_ids=None) -> list[DayPoint]:
    stmt = _filtered(
        select(
            Report.date_begin,
            func.coalesce(func.sum(Record.count), 0),
            _sum_if(Record.dmarc_pass.is_(True)),
        ),
        since,
        domain_ids,
    ).group_by(Report.date_begin)
    buckets: dict[date, DayPoint] = {}
    for begin, total, passed in db.execute(stmt):
        if begin.tzinfo is None:
            begin = begin.replace(tzinfo=timezone.utc)
        d = begin.astimezone(timezone.utc).date()
        p = buckets.setdefault(d, DayPoint(d))
        p.passed += int(passed)
        p.failed += int(total) - int(passed)
    if not buckets:
        return []
    start = since.date() if since else min(buckets)
    end = max(max(buckets), datetime.now(timezone.utc).date() if since else max(buckets))
    out, d = [], start
    while d <= end:
        out.append(buckets.get(d, DayPoint(d)))
        d += timedelta(days=1)
    return out


@dataclass
class RatePoint:
    """One day of authentication results: DMARC/DKIM/SPF from aggregate reports, TLS from TLS-RPT."""
    day: date
    messages: int = 0
    dmarc: int = 0
    dkim: int = 0
    spf: int = 0
    tls_total: int = 0
    tls_ok: int = 0

    def rate(self, key: str) -> float | None:
        if key == "tls":
            return _pct(self.tls_ok, self.tls_total)
        return _pct(getattr(self, key), self.messages)


def rate_series(db: Session, since=None, domain_ids=None, tls: bool = True) -> list[RatePoint]:
    """Daily DMARC, DKIM, SPF and TLS pass counts for the range, one point per day (gaps included)."""
    stmt = _filtered(select(Report.date_begin, *_AGG[:4]), since, domain_ids).group_by(Report.date_begin)
    buckets: dict[date, RatePoint] = {}

    def day(begin):
        if begin.tzinfo is None:
            begin = begin.replace(tzinfo=timezone.utc)
        d = begin.astimezone(timezone.utc).date()
        return buckets.setdefault(d, RatePoint(d))

    for begin, total, passed, dkim, spf in db.execute(stmt):
        p = day(begin)
        p.messages += int(total or 0)
        p.dmarc += int(passed or 0)
        p.dkim += int(dkim or 0)
        p.spf += int(spf or 0)
    if tls:
        for begin, ok, bad in db.execute(_tls_filtered(select(TlsReport.date_begin, *_TLS_AGG[:2]), since, domain_ids)
                                         .group_by(TlsReport.date_begin)):
            p = day(begin)
            p.tls_ok += int(ok or 0)
            p.tls_total += int(ok or 0) + int(bad or 0)
    if not buckets:
        return []
    start = since.date() if since else min(buckets)
    end = max(max(buckets), datetime.now(timezone.utc).date() if since else max(buckets))
    out, d = [], start
    while d <= end:
        out.append(buckets.get(d, RatePoint(d)))
        d += timedelta(days=1)
    return out


@dataclass
class SourceRow:
    source_ip: str
    totals: Totals
    reporters: int
    header_froms: list[str] = field(default_factory=list)


def source_table(db: Session, since=None, domain_ids=None, limit: int = 100) -> list[SourceRow]:
    stmt = (
        _filtered(
            select(Record.source_ip, *_AGG, func.count(func.distinct(Report.org_name))),
            since,
            domain_ids,
        )
        .group_by(Record.source_ip)
        .order_by(func.sum(Record.count).desc())
        .limit(limit)
    )
    rows = []
    for row in db.execute(stmt):
        rows.append(SourceRow(row[0], Totals(*(int(v or 0) for v in row[1:8])), int(row[8])))
    if rows:
        hf = _filtered(
            select(Record.source_ip, Record.header_from).distinct(), since, domain_ids
        ).where(Record.source_ip.in_([r.source_ip for r in rows]))
        m: dict[str, list[str]] = {}
        for ip, h in db.execute(hf):
            if h:
                m.setdefault(ip, []).append(h)
        for r in rows:
            r.header_froms = sorted(m.get(r.source_ip, []))
    return rows


@dataclass
class FromDomain:
    """Mail from one sender under one From (header) domain."""
    name: str
    totals: Totals = field(default_factory=Totals)
    envelope_froms: set[str] = field(default_factory=set)


def source_domains(db: Session, since=None, domain_ids=None, ips: list[str] | None = None) -> dict[str, dict[str, FromDomain]]:
    """Per source IP: totals per From domain, with the envelope (SPF) domains seen."""
    if not ips:
        return {}
    stmt = (
        _filtered(select(Record.source_ip, Record.header_from, Record.envelope_from, *_AGG), since, domain_ids)
        .where(Record.source_ip.in_(ips))
        .group_by(Record.source_ip, Record.header_from, Record.envelope_from)
    )
    out: dict[str, dict[str, FromDomain]] = {}
    for row in db.execute(stmt):
        ip, hf, env = row[0], (row[1] or "(none)").lower(), (row[2] or "").lower()
        fd = out.setdefault(ip, {}).setdefault(hf, FromDomain(hf))
        add_totals(fd.totals, _totals(row))
        if env:
            fd.envelope_froms.add(env)
    return out


def add_totals(into: Totals, t: Totals) -> None:
    into.messages += t.messages
    into.passed += t.passed
    into.dkim += t.dkim
    into.spf += t.spf
    into.quarantined += t.quarantined
    into.rejected += t.rejected
    into.reports += t.reports  # an upper bound when summed across groups


def reporter_table(db: Session, since=None, domain_ids=None) -> list[tuple[str, Totals]]:
    stmt = (
        _filtered(select(Report.org_name, *_AGG), since, domain_ids)
        .group_by(Report.org_name)
        .order_by(func.sum(Record.count).desc())
    )
    return [(row[0], _totals(row)) for row in db.execute(stmt)]


def recent_reports(db: Session, domain_id: int | None = None, since=None, limit: int = 50) -> list[Report]:
    q = select(Report).order_by(Report.date_begin.desc(), Report.id.desc()).limit(limit)
    if domain_id is not None:
        q = q.where(Report.domain_id == domain_id)
    if since is not None:
        q = q.where(Report.date_begin >= since)
    return list(db.scalars(q))


def customer_groups(db: Session, rows: list[DomainRow]) -> list[tuple[Customer | None, Totals, list[DomainRow]]]:
    """Group a domain table by customer; unassigned domains go last."""
    groups: dict[int | None, list[DomainRow]] = {}
    for r in rows:
        groups.setdefault(r.domain.customer_id, []).append(r)
    customers = {c.id: c for c in db.scalars(select(Customer))}
    out = []
    for cid, members in groups.items():
        t = Totals()
        for m in members:
            for f in ("messages", "passed", "dkim", "spf", "quarantined", "rejected", "reports"):
                setattr(t, f, getattr(t, f) + getattr(m.totals, f))
        out.append((customers.get(cid) if cid else None, t, members))
    out.sort(key=lambda g: (g[0] is None, g[0].name.lower() if g[0] else ""))
    return out


# ------------------------------------------------------------------ TLS-RPT

@dataclass
class TlsTotals:
    success: int = 0
    failure: int = 0
    reports: int = 0

    @property
    def sessions(self) -> int:
        return self.success + self.failure

    @property
    def success_pct(self):
        return _pct(self.success, self.sessions)

    def as_dict(self) -> dict:
        return {"sessions": self.sessions, "success": self.success, "failure": self.failure,
                "success_pct": self.success_pct, "reports": self.reports}


_TLS_AGG = (
    func.coalesce(func.sum(TlsPolicy.success_count), 0),
    func.coalesce(func.sum(TlsPolicy.failure_count), 0),
    func.count(func.distinct(TlsReport.id)),
)


def _tls_filtered(stmt, since, domain_ids):
    stmt = stmt.select_from(TlsPolicy).join(TlsReport, TlsPolicy.tls_report_pk == TlsReport.id)
    if since is not None:
        stmt = stmt.where(TlsReport.date_begin >= since)
    if domain_ids is not None:
        stmt = stmt.where(TlsPolicy.domain_id.in_(domain_ids or [-1]))
    return stmt


def tls_totals(db: Session, since=None, domain_ids=None) -> TlsTotals:
    row = db.execute(_tls_filtered(select(*_TLS_AGG), since, domain_ids)).one()
    return TlsTotals(*(int(v or 0) for v in row))


def tls_by_domain(db: Session, since=None) -> dict[int, TlsTotals]:
    stmt = _tls_filtered(select(TlsPolicy.domain_id, *_TLS_AGG), since, None).group_by(TlsPolicy.domain_id)
    return {row[0]: TlsTotals(*(int(v or 0) for v in row[1:])) for row in db.execute(stmt)}


def tls_daily(db: Session, since=None, domain_ids=None) -> list[DayPoint]:
    stmt = _tls_filtered(select(TlsReport.date_begin, *_TLS_AGG[:2]), since, domain_ids).group_by(TlsReport.date_begin)
    buckets: dict[date, DayPoint] = {}
    for begin, ok, bad in db.execute(stmt):
        if begin.tzinfo is None:
            begin = begin.replace(tzinfo=timezone.utc)
        d = begin.astimezone(timezone.utc).date()
        p = buckets.setdefault(d, DayPoint(d))
        p.passed += int(ok)
        p.failed += int(bad)
    if not buckets:
        return []
    start = since.date() if since else min(buckets)
    end = max(max(buckets), datetime.now(timezone.utc).date() if since else max(buckets))
    out, d = [], start
    while d <= end:
        out.append(buckets.get(d, DayPoint(d)))
        d += timedelta(days=1)
    return out


@dataclass
class TlsFailureRow:
    result_type: str
    receiving_mx_hostname: str | None
    sessions: int
    senders: int
    reporters: int


def tls_failures(db: Session, since=None, domain_ids=None, limit: int = 50) -> list[TlsFailureRow]:
    stmt = (
        _tls_filtered(
            select(
                TlsFailure.result_type,
                TlsFailure.receiving_mx_hostname,
                func.sum(TlsFailure.failed_session_count),
                func.count(func.distinct(TlsFailure.sending_mta_ip)),
                func.count(func.distinct(TlsReport.org_name)),
            ),
            since,
            domain_ids,
        )
        .join(TlsFailure, TlsFailure.policy_pk == TlsPolicy.id)
        .group_by(TlsFailure.result_type, TlsFailure.receiving_mx_hostname)
        .order_by(func.sum(TlsFailure.failed_session_count).desc())
        .limit(limit)
    )
    return [TlsFailureRow(r[0], r[1], int(r[2] or 0), int(r[3]), int(r[4])) for r in db.execute(stmt)]


def tls_reporters(db: Session, since=None, domain_ids=None) -> list[tuple[str, TlsTotals]]:
    stmt = (
        _tls_filtered(select(TlsReport.org_name, *_TLS_AGG), since, domain_ids)
        .group_by(TlsReport.org_name)
        .order_by(func.sum(TlsPolicy.success_count + TlsPolicy.failure_count).desc())
    )
    return [(r[0], TlsTotals(*(int(v or 0) for v in r[1:]))) for r in db.execute(stmt)]


def tls_policy_types(db: Session, domain_id: int) -> list[str]:
    latest = db.scalar(
        select(TlsReport.date_begin)
        .join(TlsPolicy, TlsPolicy.tls_report_pk == TlsReport.id)
        .where(TlsPolicy.domain_id == domain_id)
        .order_by(TlsReport.date_begin.desc())
        .limit(1)
    )
    if latest is None:
        return []
    q = (
        select(TlsPolicy.policy_type).distinct()
        .join(TlsReport, TlsPolicy.tls_report_pk == TlsReport.id)
        .where(TlsPolicy.domain_id == domain_id, TlsReport.date_begin == latest)
    )
    return sorted(db.scalars(q))


# ------------------------------------------------------------------ domains not sending DMARC reports

@dataclass
class ReportingRow:
    domain: Domain
    last_report: datetime | None  # end of the newest report window
    reports_30d: int
    days_silent: int | None  # None = never reported
    state: str  # ok | silent | never
    record: str  # DMARC record from the last DNS check: ok | missing | elsewhere | unknown


def reporting_status(db: Session, s, now: datetime | None = None, scope: list[int] | None = None,
                     silent_days: int | None = None) -> list[ReportingRow]:
    """Every domain with DMARC monitoring on, and whether its reports are still arriving."""
    from . import dns_watch

    now = now or datetime.now(timezone.utc)
    silent_days = silent_days or s.alert_no_report_days or 3
    q = select(Report.domain_id, func.max(Report.date_end),
               func.sum(case((Report.date_end >= now - timedelta(days=30), 1), else_=0))).group_by(Report.domain_id)
    last = {did: (end, int(n or 0)) for did, end, n in db.execute(q)}
    doms = select(Domain).order_by(Domain.name)
    if scope is not None:
        doms = doms.where(Domain.id.in_(scope or [-1]))
    out = []
    for d in db.scalars(doms):
        if not d.monitors("dmarc", s):
            continue
        end, n = last.get(d.id, (None, 0))
        if end is not None and end.tzinfo is None:
            end = end.replace(tzinfo=timezone.utc)
        days = None if end is None else max(0, (now - end).days)
        state = "never" if end is None else ("silent" if now - end > timedelta(days=silent_days) else "ok")
        record = "unknown"
        snap = dns_watch.latest(db, d.id)
        if snap is not None:
            record = "ok"
            for p in snap.problems or []:
                if p.get("key", "").split(":", 1)[-1].startswith("_dmarc."):
                    missing = p.get("status") == "missing" if p.get("status") else "missing" in p.get("text", "")
                    record = "missing" if missing else "elsewhere"
        out.append(ReportingRow(d, end, n, days, state, record))
    return out
