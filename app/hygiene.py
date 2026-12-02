"""Mail hygiene: per-domain SPF, DKIM, DMARC enforcement, DNSSEC, MTA-STS and TLS-RPT,
from the last DNS check (and, for DKIM, the reports in the chosen range)."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from . import access, dns_watch, stats
from .models import Customer, DnsSnapshot, Domain, HygieneDay, Record, Report
from .templating import get_db, render

router = APIRouter()

# (key, label, short description)
CHECKS = [
    ("dmarc_record", "DMARC published", "A DMARC record exists"),
    ("reporting", "Reporting here", "DMARC aggregate reports for the domain are arriving here (none for longer than the silent-days alert setting counts as no)"),
    ("spf", "SPF valid", "An SPF record without errors"),
    ("dkim", "DKIM signing", "Most reported mail carries an aligned DKIM signature (or a key is published)"),
    ("dmarc", "DMARC enforced", "DMARC policy is quarantine or reject"),
    ("dnssec", "DNSSEC", "The zone is signed (DS record at the parent)"),
    ("mta_sts", "MTA-STS", "An MTA-STS record is published"),
    ("tlsrpt", "TLS-RPT", "A TLS reporting record is published"),
    ("bimi", "BIMI", "A BIMI record (brand logo) is published"),
    ("mx", "MX records", "The domain has MX records (receives mail)"),
    ("passing", "Mail passing DMARC", "At least 95% of reported mail passed DMARC in the period"),
    ("tls_ok", "TLS delivery", "At least 95% of TLS sessions succeeded in the period (TLS-RPT)"),
]
TLS_KEYS = {"tlsrpt", "tls_ok"}
# The headline checks drawn together on the dashboard (key, label, categorical slot; fixed order).
HEADLINE = [("dmarc", "DMARC enforced", 1), ("spf", "SPF valid", 2), ("dkim", "DKIM signing", 3), ("dnssec", "DNSSEC", 4)]


@dataclass
class Row:
    domain: Domain
    checks: dict  # key -> True / False / None (not checked yet)
    policy: str | None


def _policy(txt: list[str] | None) -> str | None:
    for v in txt or []:
        m = re.search(r"(?:^|;)\s*p\s*=\s*(\w+)", v, re.I)
        if m:
            return m.group(1).lower()
    return None


def _evaluate(d: Domain, snap, dkim_nm: tuple[int, int], pol_fallback: str | None, passing, tls_ok, reporting):
    """The checks for one domain from a DNS snapshot plus report-based inputs. Returns (checks, policy)."""
    rec = (snap.records or {}) if snap else {}
    probs = (snap.problems or []) if snap else []
    known = snap is not None

    def has(key):
        if not known or key not in rec:
            return None
        return bool(rec[key])

    spf = None if not known or f"{d.name} SPF" not in rec else \
        bool(rec[f"{d.name} SPF"]) and not any(p.get("key", "").startswith("spf:") for p in probs)
    n, ok = dkim_nm
    if n:
        dkim_ok = ok * 2 >= n
    elif known:
        dkim_ok = any(k.endswith(" TXT") and "._domainkey." in k and v for k, v in rec.items())
    else:
        dkim_ok = None
    p = _policy(rec.get(f"_dmarc.{d.name} TXT")) if known else None
    p = p or (pol_fallback or "").lower() or None
    dmarc = None if (p is None and not known) else p in ("quarantine", "reject")
    return {"dmarc_record": has(f"_dmarc.{d.name} TXT"), "reporting": reporting, "spf": spf, "dkim": dkim_ok, "dmarc": dmarc,
            "dnssec": has(f"{d.name} DS"), "mta_sts": has(f"_mta-sts.{d.name} TXT"),
            "tlsrpt": has(f"_smtp._tls.{d.name} TXT"), "bimi": has(f"default._bimi.{d.name} TXT"),
            "mx": has(f"{d.name} MX"), "passing": passing, "tls_ok": tls_ok}, p


def rows(db: Session, s, ids: list[int] | None, since) -> list[Row]:
    q = select(Domain).order_by(Domain.name)
    if ids is not None:
        q = q.where(Domain.id.in_(ids or [-1]))
    doms = list(db.scalars(q))
    dk = select(Report.domain_id, func.sum(Record.count),
                stats._sum_if(Record.dkim_aligned.is_(True))).join(Record, Record.report_pk == Report.id)
    if since is not None:
        dk = dk.where(Report.date_begin >= since)
    dkim = {did: (int(n or 0), int(ok or 0)) for did, n, ok in db.execute(dk.group_by(Report.domain_id))}
    table = {r.domain.id: r for r in stats.domain_table(db, since, [d.id for d in doms])}
    pol = {r.domain.id: r.policy for r in stats.domain_table(db, None, [d.id for d in doms])}
    tls = stats.tls_by_domain(db, since)
    # "Reporting here" means DMARC reports are actually arriving (within the silent-days alert setting),
    # whatever address the record uses (forwarded or delegated addresses count).
    arriving = {r.domain.id: r.state == "ok" for r in stats.reporting_status(db, s, scope=[d.id for d in doms])}
    out = []
    for d in doms:
        t = table.get(d.id)
        passing = None if t is None or not t.totals.messages else (t.totals.pass_pct or 0) >= 95
        tt = tls.get(d.id)
        tls_ok = None if tt is None or not tt.sessions else (tt.success_pct or 0) >= 95
        checks, p = _evaluate(d, dns_watch.latest(db, d.id), dkim.get(d.id, (0, 0)), pol.get(d.id), passing, tls_ok,
                              arriving.get(d.id))
        out.append(Row(d, checks, p))
    return out


# ------------------------------------------------------------------ history

@dataclass
class HyPoint:
    day: date
    ok: dict = field(default_factory=dict)       # key -> domains passing
    checked: dict = field(default_factory=dict)  # key -> domains with a result

    def rate(self, key: str) -> float | None:
        n = self.checked.get(key, 0)
        return 100.0 * self.ok.get(key, 0) / n if n else None


def record_day(db: Session, s, now: datetime | None = None) -> int:
    """Store today's checks for every domain (replacing an earlier run today)."""
    now = now or datetime.now(timezone.utc)
    day = now.date()
    rs = rows(db, s, None, now - timedelta(days=30))
    db.execute(delete(HygieneDay).where(HygieneDay.day == day))
    for r in rs:
        db.add(HygieneDay(domain_id=r.domain.id, day=day, checks=r.checks))
    db.commit()
    return len(rs)


def backfill(db: Session, s, now: datetime | None = None, max_days: int = 365) -> int:
    """Fill earlier days from the stored DNS checks and reports, so the charts start with history.
    TLS delivery is left empty for back-filled days."""
    now = now or datetime.now(timezone.utc)
    today = now.date()
    first = today - timedelta(days=max_days)
    have = {(did, d) for did, d in db.execute(select(HygieneDay.domain_id, HygieneDay.day).where(HygieneDay.day >= first))}
    # daily report totals per domain: messages, DMARC pass, DKIM aligned
    q = (select(Report.domain_id, Report.date_begin, func.sum(Record.count), stats._sum_if(Record.dmarc_pass.is_(True)),
                stats._sum_if(Record.dkim_aligned.is_(True)))
         .join(Record, Record.report_pk == Report.id)
         .where(Report.date_begin >= datetime.combine(first - timedelta(days=30), datetime.min.time(), timezone.utc))
         .group_by(Report.domain_id, Report.date_begin))
    daily: dict[int, dict[date, list[int]]] = {}
    for did, begin, n, ok, dk in db.execute(q):
        if begin.tzinfo is None:
            begin = begin.replace(tzinfo=timezone.utc)
        b = daily.setdefault(did, {}).setdefault(begin.astimezone(timezone.utc).date(), [0, 0, 0])
        b[0] += int(n or 0)
        b[1] += int(ok or 0)
        b[2] += int(dk or 0)
    silent = s.alert_no_report_days or 3
    added = 0
    for d in db.scalars(select(Domain)):
        snaps = list(db.scalars(select(DnsSnapshot).where(DnsSnapshot.domain_id == d.id).order_by(DnsSnapshot.checked_at)))
        if not snaps:
            continue
        start = max(first, _day(snaps[0].checked_at))
        days = daily.get(d.id, {})
        report_days = sorted(days)
        monitors = d.monitors("dmarc", s)
        i = 0
        day = start
        while day < today:
            while i + 1 < len(snaps) and _day(snaps[i + 1].checked_at) <= day:
                i += 1
            if (d.id, day) not in have:
                win = [days[x] for x in days if day - timedelta(days=29) <= x <= day]
                n = sum(w[0] for w in win)
                passing = (100.0 * sum(w[1] for w in win) / n >= 95) if n else None
                last = max((x for x in report_days if x <= day), default=None)
                reporting = None if not monitors else (last is not None and (day - last).days <= silent)
                checks, _ = _evaluate(d, snaps[i], (n, sum(w[2] for w in win)), None, passing, None, reporting)
                db.add(HygieneDay(domain_id=d.id, day=day, checks=checks))
                added += 1
            day += timedelta(days=1)
    db.commit()
    return added


def _day(ts: datetime) -> date:
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    return ts.astimezone(timezone.utc).date()


def history(db: Session, ids: list[int] | None, since: datetime | None, now: datetime | None = None) -> list[HyPoint]:
    """Share of domains passing each check, per day, from the stored daily results."""
    now = now or datetime.now(timezone.utc)
    q = select(HygieneDay.day, HygieneDay.checks)
    if ids is not None:
        q = q.where(HygieneDay.domain_id.in_(ids or [-1]))
    if since is not None:
        q = q.where(HygieneDay.day >= _day(since))
    pts: dict[date, HyPoint] = {}
    for day, checks in db.execute(q):
        p = pts.setdefault(day, HyPoint(day))
        for k, v in (checks or {}).items():
            if v is None:
                continue
            p.checked[k] = p.checked.get(k, 0) + 1
            if v:
                p.ok[k] = p.ok.get(k, 0) + 1
    if not pts:
        return []
    first = _day(since) if since is not None else min(pts)
    out, day = [], first
    while day <= now.date():
        out.append(pts.get(day) or HyPoint(day))
        day += timedelta(days=1)
    return out


def summary(rs: list[Row], s=None) -> list[dict]:
    out = []
    for key, label, desc in CHECKS:
        if s is not None and key in TLS_KEYS and not s.tlsrpt_enabled:
            continue
        if s is not None and key in ("passing", "reporting", "dmarc_record") and not s.dmarc_enabled and key != "dmarc_record":
            continue
        vals = [r.checks[key] for r in rs if r.checks[key] is not None]
        ok = sum(1 for v in vals if v)
        pct = 100.0 * ok / len(vals) if vals else None
        out.append({"key": key, "label": label, "desc": desc, "ok": ok, "checked": len(vals), "total": len(rs),
                    "pct": pct, "level": None if pct is None else ("good" if pct >= 80 else "warn" if pct >= 50 else "bad")})
    return out


@router.get("/hygiene", response_class=HTMLResponse)
def hygiene_page(request: Request, db: Session = Depends(get_db)):
    s = request.state.settings
    scope = access.domain_scope(request, db)
    customers = list(db.scalars(select(Customer).order_by(Customer.name)))
    cs = access.customer_scope(request)
    if cs is not None:
        customers = [c for c in customers if c.id in cs]
    qp = request.query_params
    customer = next((c for c in customers if str(c.id) == qp.get("customer", "")), None)
    ids = scope
    if customer is not None:
        ids = [d.id for d in customer.domains if scope is None or d.id in scope]
    rkey = qp.get("range", stats.DEFAULT_RANGE)
    if rkey not in stats.RANGES:
        rkey = stats.DEFAULT_RANGE
    all_rows = rows(db, s, ids, stats.range_start("30d"))
    keys = [h["key"] for h in summary(all_rows, s)]
    missing = qp.get("missing", "")
    shown = [r for r in all_rows if r.checks.get(missing) is False] if missing in keys else all_rows
    return render(request, "hygiene.html", rows=shown, summ=summary(all_rows, s), checks=[c for c in CHECKS if c[0] in keys],
                  customers=customers, customer=customer, missing=missing if missing in keys else "",
                  range=rkey, trends=trends(db, ids, stats.range_start(rkey), keys), points=history(db, ids, stats.range_start(rkey)))


def trends(db: Session, ids, since, keys: list[str]) -> list[dict]:
    """One small chart per check: the share of domains passing it each day, with the change over the range."""
    from .charts import rate_chart

    pts = history(db, ids, since)
    out = []
    for key, label, desc in CHECKS:
        if key not in keys:
            continue
        vals = [(p.rate(key), p) for p in pts if p.rate(key) is not None]
        out.append({"key": key, "label": label, "desc": desc,
                    "now": vals[-1][0] if vals else None,
                    "ok": vals[-1][1].ok.get(key, 0) if vals else 0, "checked": vals[-1][1].checked.get(key, 0) if vals else 0,
                    "change": (vals[-1][0] - vals[0][0]) if len(vals) > 1 else None,
                    "chart": rate_chart(pts, [key], 400, 150, labels=4, pad_right=12, defs=[(key, label, 1)]) if vals else None})
    return out
