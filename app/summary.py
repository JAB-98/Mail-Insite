"""Reports section: a client-friendly report per customer and a global report across customers.

Both are plain HTML pages that print cleanly (Print, Save as PDF) and use only stored data, so
they render quickly and never call out to DNS or other services.
"""
from __future__ import annotations

import csv
import io
from dataclasses import dataclass, field

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse, Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from . import access, senders, stats
from .charts import rate_chart
from .models import Alert, Customer, Domain
from .templating import get_db, render

router = APIRouter()

ENFORCING = ("quarantine", "reject")


@dataclass
class DomainHealth:
    name: str
    status: str  # protected | monitoring | at_risk | no_data
    headline: str
    policy: str | None
    messages: int
    pass_pct: float | None
    reporting: str  # ok | silent | never


@dataclass
class Summary:
    totals: stats.Totals
    tls: stats.TlsTotals
    domains: list[DomainHealth]
    score: int | None
    grade: str
    enforcing: int
    monitored: int
    silent: int
    open_alerts: int
    actions: list[str] = field(default_factory=list)


def _health(row: stats.DomainRow, rep: stats.ReportingRow | None) -> DomainHealth:
    t, pol = row.totals, (row.policy or "").lower() or None
    reporting = rep.state if rep else "ok"
    if rep is not None and rep.record == "missing":
        status, text = "at_risk", "No DMARC record: anyone can send email pretending to be this domain."
    elif not t.messages:
        status, text = "no_data", ("No reports yet." if reporting == "never" else "No email reports in this period.")
    elif (t.pass_pct or 0) < 90:
        status, text = "at_risk", f"{100 - (t.pass_pct or 0):.0f}% of email failed authentication."
    elif pol in ENFORCING:
        status, text = "protected", f"Protected: spoofed email is {'blocked' if pol == 'reject' else 'sent to spam'}."
    else:
        status, text = "monitoring", "Monitored only: spoofed email is still delivered. Ready to enforce once all senders pass."
    return DomainHealth(row.domain.name, status, text, pol, t.messages, t.pass_pct, reporting)


def grade(score: int | None) -> str:
    if score is None:
        return "–"
    return "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"


def build(db: Session, s, ids: list[int] | None, since, customer_ids: list[int] | None = None,
          actions: bool = True) -> Summary:
    rows = stats.domain_table(db, since, ids)
    reporting = {r.domain.id: r for r in stats.reporting_status(db, s, scope=ids)}
    health = [_health(r, reporting.get(r.domain.id)) for r in rows]
    totals = stats.totals(db, since, ids)
    enforcing = sum(1 for h in health if h.policy in ENFORCING)
    score = None
    if totals.messages and health:
        score = round(0.6 * (totals.pass_pct or 0) + 0.4 * 100 * enforcing / len(health))
    q = select(func.count(Alert.id)).where(Alert.resolved_at.is_(None))
    if ids is not None:
        q = q.where(Alert.domain_id.in_(ids or [-1]))
    out = Summary(totals, stats.tls_totals(db, since, ids), sorted(health, key=_order), score, grade(score),
                  enforcing, len(health), sum(1 for r in reporting.values() if r.state != "ok"), db.scalar(q) or 0)
    if actions:
        out.actions = _actions(db, health, since, ids, out)
    return out


def _order(h: DomainHealth):
    return ({"at_risk": 0, "monitoring": 1, "no_data": 2, "protected": 3}[h.status], -h.messages, h.name)


def _actions(db, health, since, ids, summ: Summary) -> list[str]:
    acts = []
    missing = [h.name for h in health if h.status == "at_risk" and h.headline.startswith("No DMARC")]
    if missing:
        acts.append(f"Publish a DMARC record for {', '.join(missing[:5])}{' and others' if len(missing) > 5 else ''}.")
    sources = stats.source_table(db, since, ids, limit=200)
    if sources:
        infos = senders.describe(db, [x.source_ip for x in sources], lookup_missing=False)
        for g in senders.group_services(sources, infos)[:30]:
            if g.messages >= 20 and (g.pass_pct or 0) < 90 and not (g.service and g.service.forwarder):
                acts.append(f"Set up SPF and DKIM for {g.label}: {g.messages - g.dmarc_pass:,} of its "
                            f"{g.messages:,} messages failed.")
            if len(acts) >= 6:
                break
    ready = [h.name for h in health if h.status == "monitoring" and (h.pass_pct or 0) >= 98]
    if ready:
        acts.append(f"Move {', '.join(ready[:5])} from monitoring (p=none) to quarantine: almost all email already passes.")
    silent = [h.name for h in health if h.reporting != "ok"]
    if silent:
        acts.append(f"Check why no reports are arriving for {', '.join(silent[:5])}: usually a missing or changed DMARC record.")
    if summ.tls.success + summ.tls.failure and (summ.tls.success_pct or 100) < 95:
        acts.append("Look at TLS delivery failures: some mail servers could not deliver to you securely.")
    return acts


def _customers(request: Request, db: Session) -> list[Customer]:
    cs = list(db.scalars(select(Customer).order_by(Customer.name)))
    scope = access.customer_scope(request)
    return cs if scope is None else [c for c in cs if c.id in scope]


def _range(request: Request):
    key = request.query_params.get("range", "30d")
    if key not in stats.RANGES:
        key = "30d"
    return key, stats.range_start(key)


@router.get("/summary", response_class=HTMLResponse)
def index(request: Request, db: Session = Depends(get_db)):
    rkey, since = _range(request)
    s = request.state.settings
    rows = []
    for c in _customers(request, db):
        ids = [d.id for d in c.domains]
        if not ids:
            continue
        rows.append((c, build(db, s, ids, since, actions=False)))
    return render(request, "summary_index.html", range=rkey, rows=rows,
                  all_customers=access.customer_scope(request) is None)


@router.get("/summary/customer/{cid}", response_class=HTMLResponse)
def customer_report(cid: int, request: Request, db: Session = Depends(get_db)):
    cust = next((c for c in _customers(request, db) if c.id == cid), None)
    if cust is None:
        raise HTTPException(404)
    rkey, since = _range(request)
    s = request.state.settings
    ids = [d.id for d in cust.domains]
    summ = build(db, s, ids, since)
    points = stats.rate_series(db, since, ids or [-1], tls=False)
    return render(request, "summary_customer.html", range=rkey, customer=cust, summ=summ,
                  chart=rate_chart(points, ["dmarc"], 960, 240, labels=6, narrow=True, pad_right=16),
                  domain_count=len(ids))


def _global(request: Request, db: Session, since):
    s = request.state.settings
    rows = []
    for c in _customers(request, db):
        ids = [d.id for d in c.domains]
        if ids:
            rows.append((c, build(db, s, ids, since, actions=False)))
    if access.customer_scope(request) is None:
        loose = list(db.scalars(select(Domain.id).where(Domain.customer_id.is_(None))))
        if loose:
            rows.append((None, build(db, s, loose, since, actions=False)))
    scope = access.domain_scope(request, db)
    return rows, build(db, s, scope, since, actions=False)


@router.get("/summary/global", response_class=HTMLResponse)
def global_report(request: Request, db: Session = Depends(get_db)):
    rkey, since = _range(request)
    rows, overall = _global(request, db, since)
    points = stats.rate_series(db, since, access.domain_scope(request, db), tls=request.state.settings.tlsrpt_enabled)
    keys = ["dmarc", "spf", "dkim"] + (["tls"] if request.state.settings.tlsrpt_enabled else [])
    rows.sort(key=lambda r: (r[1].score if r[1].score is not None else 999, r[0].name if r[0] else "~"))
    return render(request, "summary_global.html", range=rkey, rows=rows, overall=overall,
                  chart=rate_chart(points, keys, 1200, 260, labels=8, narrow=True))


def _cell(text: str) -> str:
    """Stop spreadsheet apps reading a name such as =HYPERLINK(...) as a formula."""
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


@router.get("/summary/global.csv")
def global_csv(request: Request, db: Session = Depends(get_db)):
    rkey, since = _range(request)
    rows, _ = _global(request, db, since)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["customer", "grade", "score", "domains", "enforcing", "messages", "dmarc_pass_pct", "spf_pct",
                "dkim_pct", "tls_success_pct", "not_reporting", "open_alerts"])
    for c, m in rows:
        t = m.totals
        r = lambda v: "" if v is None else f"{v:.1f}"  # noqa: E731
        w.writerow([_cell(c.name) if c else "(no customer)", m.grade, "" if m.score is None else m.score, m.monitored,
                    m.enforcing, t.messages, r(t.pass_pct), r(t.spf_pct), r(t.dkim_pct), r(m.tls.success_pct),
                    m.silent, m.open_alerts])
    return Response(buf.getvalue(), media_type="text/csv",
                    headers={"Content-Disposition": f'attachment; filename="email-security-{rkey}.csv"'})
