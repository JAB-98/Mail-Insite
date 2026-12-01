"""SPF, DKIM, BIMI and MTA-STS checker pages and JSON endpoints."""
from __future__ import annotations

import re
from dataclasses import asdict

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from . import integrations, mail_records
from .models import Domain, Record, Report
from .templating import get_db, render

router = APIRouter()


def _lookup(name, rtype):
    return integrations.LOOKUP(name, rtype)


def seen_selectors(db: Session, domain: str) -> list[str]:
    """DKIM selectors that appear in this domain's DMARC reports."""
    dom = db.scalar(select(Domain).where(Domain.name == domain))
    if dom is None:
        return []
    q = (select(Record.dkim_results).join(Report).where(Report.domain_id == dom.id)
         .order_by(Report.date_begin.desc()).limit(2000))
    out = []
    for results in db.scalars(q):
        for r in results or []:
            if isinstance(r, dict) and r.get("selector") and str(r.get("domain", "")).lower() == domain:
                out.append(str(r["selector"]).lower())
    return list(dict.fromkeys(out))


@router.get("/tools/spf/check", response_class=HTMLResponse)
def spf_page(request: Request, domain: str = ""):
    result = mail_records.check_spf(domain, _lookup) if domain.strip() else None
    return render(request, "mail_check.html", kind="spf", domain=domain, result=result)


@router.get("/tools/dkim/check", response_class=HTMLResponse)
def dkim_page(request: Request, domain: str = "", selectors: str = "", db: Session = Depends(get_db)):
    result = None
    if domain.strip():
        sels = [x for x in re.split(r"[\s,;]+", selectors) if x]
        d = mail_records.dr.normalise_domain(domain)
        result = mail_records.check_dkim(d, sels, _lookup, seen=seen_selectors(db, d))
    return render(request, "mail_check.html", kind="dkim", domain=domain, selectors=selectors, result=result)


@router.get("/tools/bimi/check", response_class=HTMLResponse)
def bimi_page(request: Request, domain: str = "", selector: str = "default", logo: str = "", vmc: str = ""):
    result = mail_records.check_bimi(domain, selector or "default", _lookup) if domain.strip() else None
    built = mail_records.build_bimi(logo, vmc) if logo.strip() else None
    return render(request, "mail_check.html", kind="bimi", domain=domain, selector=selector, result=result,
                  logo=logo, vmc=vmc, built=built)


@router.get("/tools/mta-sts/check", response_class=HTMLResponse)
def mtasts_page(request: Request, domain: str = "", mode: str = "testing"):
    result = mail_records.check_mtasts(domain, _lookup) if domain.strip() else None
    policy = None
    if result and not result.error:
        mx = result.policy.get("mx") or result.mx_hosts
        policy = mail_records.build_mtasts_policy(mode if mode in ("testing", "enforce") else "testing", mx)
    from datetime import datetime, timezone

    return render(request, "mail_check.html", kind="mtasts", domain=domain, result=result, mode=mode,
                  built_policy=policy, now_id=datetime.now(timezone.utc).strftime("%Y%m%d%H%M"))


def _json(obj):
    d = asdict(obj)
    d["status"] = obj.status
    return d


@router.get("/api/check-spf/{domain}")
def api_spf(domain: str):
    return _json(mail_records.check_spf(domain, _lookup))


@router.get("/api/check-dkim/{domain}")
def api_dkim(domain: str, selectors: str = "", db: Session = Depends(get_db)):
    sels = [x for x in re.split(r"[\s,;]+", selectors) if x]
    d = mail_records.dr.normalise_domain(domain)
    return _json(mail_records.check_dkim(d, sels, _lookup, seen=seen_selectors(db, d)))


@router.get("/api/check-bimi/{domain}")
def api_bimi(domain: str, selector: str = "default"):
    return _json(mail_records.check_bimi(domain, selector, _lookup))


@router.get("/api/check-mta-sts/{domain}")
def api_mtasts(domain: str):
    return _json(mail_records.check_mtasts(domain, _lookup))
