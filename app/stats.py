"""Aggregate statistics queries shared by the HTML pages and the JSON API."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone

from sqlalchemy import case, func, select
from sqlalchemy.orm import Session

from .models import Customer, Domain, Record, Report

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
    stmt = stmt.select_from(Record).join(Report, Record.report_pk == Report.id)
    if since is not None:
        stmt = stmt.where(Report.date_begin >= since)
    if domain_ids is not None:
        stmt = stmt.where(Report.domain_id.in_(domain_ids or [-1]))
    return stmt


def _totals(row) -> Totals:
    return Totals(*(int(v or 0) for v in row[-7:]))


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
