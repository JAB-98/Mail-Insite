"""Customers: create/edit customers, manage their domains, DNS setup guide."""
from __future__ import annotations

import re

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from . import dns_guide, stats
from .charts import volume_chart
from .dmarc_record import is_valid_domain, normalise_domain
from .ingest import get_or_create_domain
from .models import Customer, Domain
from .templating import get_db, render

router = APIRouter()


def _range(request: Request):
    key = request.query_params.get("range", stats.DEFAULT_RANGE)
    if key not in stats.RANGES:
        key = stats.DEFAULT_RANGE
    return key, stats.range_start(key)


def _safe_next(url: str, default: str) -> str:
    return url if url.startswith("/") and not url.startswith("//") else default


def _parse_domains(text: str) -> tuple[list[str], list[str]]:
    good, bad = [], []
    for raw in re.split(r"[\s,;]+", text or ""):
        if not raw.strip():
            continue
        d = normalise_domain(raw)
        (good if is_valid_domain(d) else bad).append(d or raw)
    return list(dict.fromkeys(good)), bad


def _customer_or_404(db: Session, cid: int) -> Customer:
    cust = db.get(Customer, cid)
    if cust is None:
        raise HTTPException(404, "Unknown customer")
    return cust


@router.get("/customers", response_class=HTMLResponse)
def customers_page(request: Request, db: Session = Depends(get_db)):
    rkey, since = _range(request)
    rows = stats.domain_table(db, since)
    groups = {(c.id if c else None): (t, members) for c, t, members in stats.customer_groups(db, rows)}
    tls = stats.tls_by_domain(db, since)
    customers = list(db.scalars(select(Customer).order_by(Customer.name)))
    summary = []
    for c in customers:
        t, members = groups.get(c.id, (stats.Totals(), []))
        tt = stats.TlsTotals()
        for d in c.domains:
            x = tls.get(d.id)
            if x:
                tt.success += x.success
                tt.failure += x.failure
        summary.append((c, t, tt))
    unassigned = [d for d in db.scalars(select(Domain).where(Domain.customer_id.is_(None)).order_by(Domain.name))]
    return render(request, "customers.html", range=rkey, summary=summary, customers=customers,
                  unassigned=unassigned, flash=request.query_params.get("msg"))


@router.post("/customers")
def create_customer(
    name: str = Form(...),
    contact_name: str = Form(""),
    contact_email: str = Form(""),
    domains: str = Form(""),
    db: Session = Depends(get_db),
):
    name = name.strip()
    if not name:
        return RedirectResponse("/customers", status_code=303)
    cust = db.scalar(select(Customer).where(Customer.name == name))
    if cust is None:
        cust = Customer(name=name, contact_name=contact_name.strip() or None, contact_email=contact_email.strip() or None)
        db.add(cust)
        db.flush()
    good, bad = _parse_domains(domains)
    for d in good:
        get_or_create_domain(db, d).customer_id = cust.id
    db.commit()
    msg = f"&msg=Ignored invalid domains: {', '.join(bad)}" if bad else ""
    return RedirectResponse(f"/customers/{cust.id}/dns" + ("?" + msg.lstrip("&") if msg else ""), status_code=303)


@router.get("/customers/{cid}", response_class=HTMLResponse)
def customer_detail(cid: int, request: Request, db: Session = Depends(get_db)):
    cust = _customer_or_404(db, cid)
    rkey, since = _range(request)
    ids = [d.id for d in cust.domains]
    s = request.state.settings
    return render(
        request,
        "customer.html",
        range=rkey,
        customer=cust,
        totals=stats.totals(db, since, ids),
        chart=volume_chart(stats.daily_series(db, since, ids)),
        rows=stats.domain_table(db, since, ids),
        tls=stats.tls_by_domain(db, since),
        tls_total=stats.tls_totals(db, since, ids),
        tls_chart=volume_chart(stats.tls_daily(db, since, ids)) if s.tlsrpt_enabled else None,
        sources=stats.source_table(db, since, ids, limit=25),
        flash=request.query_params.get("msg"),
    )


@router.post("/customers/{cid}/edit")
def edit_customer(
    cid: int,
    name: str = Form(...),
    contact_name: str = Form(""),
    contact_email: str = Form(""),
    notes: str = Form(""),
    db: Session = Depends(get_db),
):
    cust = _customer_or_404(db, cid)
    name = name.strip()
    if name and name != cust.name and not db.scalar(select(Customer).where(Customer.name == name)):
        cust.name = name
    cust.contact_name = contact_name.strip() or None
    cust.contact_email = contact_email.strip() or None
    cust.notes = notes.strip() or None
    db.commit()
    return RedirectResponse(f"/customers/{cid}?msg=Saved", status_code=303)


@router.post("/customers/{cid}/domains")
def add_customer_domains(cid: int, domains: str = Form(""), db: Session = Depends(get_db)):
    cust = _customer_or_404(db, cid)
    good, bad = _parse_domains(domains)
    moved = []
    for d in good:
        dom = get_or_create_domain(db, d)
        if dom.customer_id and dom.customer_id != cust.id:
            moved.append(d)
        dom.customer_id = cust.id
    db.commit()
    parts = [f"Added {len(good)} domain{'s' if len(good) != 1 else ''}"]
    if moved:
        parts.append(f"moved from another customer: {', '.join(moved)}")
    if bad:
        parts.append(f"ignored invalid: {', '.join(bad)}")
    return RedirectResponse(f"/customers/{cid}/dns?msg={'. '.join(parts)}", status_code=303)


@router.post("/customers/{cid}/domains/{name}/remove")
def remove_customer_domain(cid: int, name: str, db: Session = Depends(get_db)):
    dom = db.scalar(select(Domain).where(Domain.name == name.lower(), Domain.customer_id == cid))
    if dom:
        dom.customer_id = None
        db.commit()
    return RedirectResponse(f"/customers/{cid}/dns?msg=Removed {name} (its report history is kept)", status_code=303)


@router.post("/customers/{cid}/delete")
def delete_customer(cid: int, db: Session = Depends(get_db)):
    cust = db.get(Customer, cid)
    if cust:
        for d in cust.domains:
            d.customer_id = None
        db.delete(cust)
        db.commit()
    return RedirectResponse("/customers?msg=Customer deleted. Its domains and report history are kept.", status_code=303)


@router.get("/customers/{cid}/dns", response_class=HTMLResponse)
def customer_dns(cid: int, request: Request, db: Session = Depends(get_db)):
    cust = _customer_or_404(db, cid)
    s = request.state.settings
    domains = [d.name for d in sorted(cust.domains, key=lambda d: d.name)]
    wildcard, guide = dns_guide.customer_guide(s, domains) if s.mail_domain else (False, {})
    return render(request, "customer_dns.html", customer=cust, guide=guide, wildcard=wildcard,
                  summarise=dns_guide.summarise, flash=request.query_params.get("msg"),
                  print_mode=request.query_params.get("print") == "1")


@router.get("/customers/{cid}/dns.zone", response_class=PlainTextResponse)
def customer_zone(cid: int, request: Request, db: Session = Depends(get_db)):
    cust = _customer_or_404(db, cid)
    s = request.state.settings
    domains = [d.name for d in sorted(cust.domains, key=lambda d: d.name)]
    _, guide = dns_guide.customer_guide(s, domains)
    recs = [r for rs in guide.values() for r in rs]
    slug = re.sub(r"[^a-z0-9]+", "-", cust.name.lower()).strip("-") or "customer"
    return PlainTextResponse(
        dns_guide.zone_file(f"DNS records for {cust.name}", recs),
        headers={"Content-Disposition": f'attachment; filename="{slug}-dns-records.txt"'},
    )


@router.post("/domains/{name}/customer")
def assign_customer(name: str, customer_id: str = Form(""), next: str = Form("/customers"), db: Session = Depends(get_db)):
    dom = db.scalar(select(Domain).where(Domain.name == name.lower()))
    if dom is None:
        raise HTTPException(404)
    dom.customer_id = int(customer_id) if customer_id else None
    db.commit()
    return RedirectResponse(_safe_next(next, "/customers"), status_code=303)


@router.post("/domains")
def add_domain(name: str = Form(...), db: Session = Depends(get_db)):
    """Pre-register domains so they show up before their first report arrives."""
    good, _ = _parse_domains(name)
    for d in good:
        get_or_create_domain(db, d)
    db.commit()
    return RedirectResponse("/customers", status_code=303)
