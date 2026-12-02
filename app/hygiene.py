"""Mail hygiene: per-domain SPF, DKIM, DMARC enforcement, DNSSEC, MTA-STS and TLS-RPT,
from the last DNS check (and, for DKIM, the reports in the chosen range)."""
from __future__ import annotations

import re
from dataclasses import dataclass

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from . import access, dns_watch, stats
from .models import Customer, Domain, Record, Report
from .templating import get_db, render

router = APIRouter()

# (key, label, short description)
CHECKS = [
    ("dmarc_record", "DMARC published", "A DMARC record exists"),
    ("reporting", "Reporting here", "The DMARC record sends aggregate reports to this server"),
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
    out = []
    for d in doms:
        snap = dns_watch.latest(db, d.id)
        rec = (snap.records or {}) if snap else {}
        probs = (snap.problems or []) if snap else []
        known = snap is not None

        def has(key):
            if not known or key not in rec:
                return None
            return bool(rec[key])

        spf = None if not known or f"{d.name} SPF" not in rec else \
            bool(rec[f"{d.name} SPF"]) and not any(p.get("key", "").startswith("spf:") for p in probs)
        n, ok = dkim.get(d.id, (0, 0))
        if n:
            dkim_ok = ok * 2 >= n
        elif known:
            dkim_ok = any(k.endswith(" TXT") and "._domainkey." in k and v for k, v in rec.items())
        else:
            dkim_ok = None
        p = _policy(rec.get(f"_dmarc.{d.name} TXT")) if known else None
        p = p or (pol.get(d.id) or "").lower() or None
        dmarc = None if (p is None and not known) else p in ("quarantine", "reject")
        dmarc_rec = has(f"_dmarc.{d.name} TXT")
        dmarc_probs = [x for x in probs if x.get("key", "").split(":", 1)[-1].startswith("_dmarc.")]
        reporting = None if not known else (not dmarc_probs and bool(dmarc_rec))
        t = table.get(d.id)
        passing = None if t is None or not t.totals.messages else (t.totals.pass_pct or 0) >= 95
        tt = tls.get(d.id)
        tls_ok = None if tt is None or not tt.sessions else (tt.success_pct or 0) >= 95
        mx = has(f"{d.name} MX")
        out.append(Row(d, {"dmarc_record": dmarc_rec, "reporting": reporting, "spf": spf, "dkim": dkim_ok, "dmarc": dmarc,
                           "dnssec": has(f"{d.name} DS"), "mta_sts": has(f"_mta-sts.{d.name} TXT"),
                           "tlsrpt": has(f"_smtp._tls.{d.name} TXT"), "bimi": has(f"default._bimi.{d.name} TXT"),
                           "mx": mx, "passing": passing, "tls_ok": tls_ok}, p))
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
    all_rows = rows(db, s, ids, stats.range_start("30d"))
    keys = [h["key"] for h in summary(all_rows, s)]
    missing = qp.get("missing", "")
    shown = [r for r in all_rows if r.checks.get(missing) is False] if missing in keys else all_rows
    return render(request, "hygiene.html", rows=shown, summ=summary(all_rows, s), checks=[c for c in CHECKS if c[0] in keys],
                  customers=customers, customer=customer, missing=missing if missing in keys else "")
