"""Customers: create/edit customers, manage their domains, DNS setup guide."""
from __future__ import annotations

import re
from urllib.parse import quote

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from . import access, dns_guide, integrations, senders, stats
from . import settings as app_settings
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
    from .auth import safe_local_path

    return safe_local_path(url, default)


def _parse_domains(text: str) -> tuple[list[str], list[str]]:
    good, bad = [], []
    for raw in re.split(r"[\s,;]+", text or ""):
        if not raw.strip():
            continue
        d = normalise_domain(raw)
        (good if is_valid_domain(d) else bad).append(d or raw)
    return list(dict.fromkeys(good)), bad


def _customer_or_404(db: Session, cid: int, request: Request) -> Customer:
    cust = db.get(Customer, cid)
    if cust is None:
        raise HTTPException(404, "Unknown customer")
    access.check_customer_allowed(request, cust)
    return cust


@router.get("/customers", response_class=HTMLResponse)
def customers_page(request: Request, db: Session = Depends(get_db)):
    rkey, since = _range(request)
    rows = stats.domain_table(db, since, access.domain_scope(request, db))
    groups = {(c.id if c else None): (t, members) for c, t, members in stats.customer_groups(db, rows)}
    tls = stats.tls_by_domain(db, since)
    cscope = access.customer_scope(request)
    q = select(Customer).order_by(Customer.name)
    if cscope is not None:
        q = q.where(Customer.id.in_(cscope or [-1]))
    customers = list(db.scalars(q))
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
    unassigned = [] if cscope is not None else list(
        db.scalars(select(Domain).where(Domain.customer_id.is_(None)).order_by(Domain.name)))
    return render(request, "customers.html", range=rkey, summary=summary, customers=customers,
                  unassigned=unassigned, flash=request.query_params.get("msg"))


@router.post("/customers")
def create_customer(
    request: Request,
    name: str = Form(...),
    contact_name: str = Form(""),
    contact_email: str = Form(""),
    domains: str = Form(""),
    db: Session = Depends(get_db),
):
    if access.customer_scope(request) is not None:
        raise HTTPException(403, "Only users with access to all customers can add customers")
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
    cust = _customer_or_404(db, cid, request)
    rkey, since = _range(request)
    ids = [d.id for d in cust.domains]
    s = request.state.settings
    sources = stats.source_table(db, since, ids, limit=50)
    infos, services = senders.for_sources(db, sources, since, ids, integrations.LOOKUP)
    return render(
        request,
        "customer.html",
        range=rkey,
        customer=cust,
        totals=stats.totals(db, since, ids),
        relayed=stats.relayed_totals(db, since, ids),
        chart=volume_chart(stats.daily_series(db, since, ids)),
        rows=stats.domain_table(db, since, ids),
        tls=stats.tls_by_domain(db, since),
        tls_total=stats.tls_totals(db, since, ids),
        tls_chart=volume_chart(stats.tls_daily(db, since, ids)) if s.tlsrpt_enabled else None,
        sources=sources,
        infos=infos,
        services=services,
        flash=request.query_params.get("msg"),
    )


@router.post("/customers/{cid}/edit")
def edit_customer(
    request: Request,
    cid: int,
    name: str = Form(...),
    contact_name: str = Form(""),
    contact_email: str = Form(""),
    notes: str = Form(""),
    cloudflare_api_token: str = Form(""),
    clear_cloudflare: str = Form(""),
    autotask_company_id: str = Form(""),
    dmarc_on: str = Form(""),
    tlsrpt_on: str = Form(""),
    relay_sources: str = Form(""),
    alerts_dmarc: str = Form(""),
    alerts_dns: str = Form(""),
    alerts_tls: str = Form(""),
    itglue_ignore: str | None = Form(None),
    report_domain: str | None = Form(None),
    db: Session = Depends(get_db),
):
    from . import itglue_check, relays
    from .alerts import DOMAIN_GROUPS

    cust = _customer_or_404(db, cid, request)
    bad = relays.parse(relay_sources).invalid
    if bad:
        return RedirectResponse(f"/customers/{cid}?msg=" + quote("Not saved: not an IP address, range, service or host name: " + ", ".join(bad[:5])), status_code=303)
    changed = (cust.relay_sources or "") != relay_sources.strip()
    cust.relay_sources = relay_sources.strip()[:5000] or None
    cust.dmarc_on, cust.tlsrpt_on = dmarc_on == "on", tlsrpt_on == "on"
    picked = {"dmarc": alerts_dmarc, "dns": alerts_dns, "tls": alerts_tls}
    cust.alerts_off = ",".join(g for g, _ in DOMAIN_GROUPS if picked.get(g) != "on") or None
    if itglue_ignore is not None:
        cust.itglue_ignore = "\n".join(itglue_check.patterns(itglue_ignore))[:5000] or None
    cust.autotask_company_id = "".join(c for c in autotask_company_id if c.isdigit()) or None
    s = app_settings.load(db)
    if report_domain is not None:
        rd = report_domain.strip().lower()
        if rd and rd not in s.other_report_domains and rd != cust.report_domain:
            return RedirectResponse(f"/customers/{cid}?msg=" + quote("Not saved: pick a report domain listed in Settings."), status_code=303)
        cust.report_domain = rd or None
    if cloudflare_api_token.strip():
        cust.cloudflare_api_token = cloudflare_api_token.strip()
    elif clear_cloudflare == "on":
        cust.cloudflare_api_token = None
    name = name.strip()
    if name and name != cust.name and not db.scalar(select(Customer).where(Customer.name == name)):
        cust.name = name
    cust.contact_name = contact_name.strip() or None
    cust.contact_email = contact_email.strip() or None
    cust.notes = notes.strip() or None
    db.commit()
    if changed:
        relays.recompute(db, app_settings.load(db, use_cache=False), [d.id for d in cust.domains])
    return RedirectResponse(f"/customers/{cid}?msg=Saved", status_code=303)


@router.post("/customers/{cid}/domains")
def add_customer_domains(
    request: Request,
    cid: int, domains: str = Form(""), db: Session = Depends(get_db)):
    cust = _customer_or_404(db, cid, request)
    good, bad = _parse_domains(domains)
    moved = []
    scoped = access.customer_scope(request) is not None
    for d in good:
        dom = get_or_create_domain(db, d)
        if dom.customer_id and dom.customer_id != cust.id:
            if scoped:  # restricted users can't take domains from other customers
                bad.append(f"{d} (belongs to another customer)")
                continue
            moved.append(d)
        dom.customer_id = cust.id
    db.commit()
    added = len(good) - len([b for b in bad if b.endswith("(belongs to another customer)")])
    parts = [f"Added {added} domain{'s' if added != 1 else ''}"]
    if moved:
        parts.append(f"moved from another customer: {', '.join(moved)}")
    if bad:
        parts.append(f"ignored invalid: {', '.join(bad)}")
    return RedirectResponse(f"/customers/{cid}/dns?msg={'. '.join(parts)}", status_code=303)


@router.post("/customers/{cid}/domains/{name}/remove")
def remove_customer_domain(
    request: Request,
    cid: int, name: str, db: Session = Depends(get_db)):
    _customer_or_404(db, cid, request)
    dom = db.scalar(select(Domain).where(Domain.name == name.lower(), Domain.customer_id == cid))
    if dom:
        dom.customer_id = None
        db.commit()
    return RedirectResponse(f"/customers/{cid}/dns?msg=Removed {name} (its report history is kept)", status_code=303)


@router.post("/customers/{cid}/delete")
def delete_customer(
    request: Request,
    cid: int, with_domains: str = Form(""), confirm: str = Form(""), next: str = Form("/customers"),
    db: Session = Depends(get_db)):
    """Delete a customer. Its domains become unassigned with their history kept, or, for an
    admin who ticks the box and types the customer's name, are deleted with all their data."""
    cust = db.get(Customer, cid)
    if cust is None:
        return RedirectResponse("/customers", status_code=303)
    access.check_customer_allowed(request, cust)
    name = cust.name
    if with_domains == "on":
        me = access.current_user(request)
        if me is None or not me.has_role("admin"):
            raise HTTPException(403)
        if confirm.strip().lower() != name.strip().lower():
            return RedirectResponse(f"/customers/{cid}?msg=" + quote("Not deleted: type the customer's name to confirm."), status_code=303)
        n = reports = 0
        for d in list(cust.domains):
            reports += delete_domain_data(db, d)["reports"]
            n += 1
        db.delete(db.get(Customer, cid))
        db.commit()
        return RedirectResponse("/customers?msg=" + quote(f"Deleted {name} with {n} domain{'s' if n != 1 else ''} and {reports} DMARC reports."), status_code=303)
    for d in cust.domains:
        d.customer_id = None
    db.delete(cust)
    db.commit()
    return RedirectResponse(_safe_next(next, "/customers") + ("&" if "?" in next else "?") + "msg="
                            + quote(f"Deleted {name}. Its domains and report history are kept (now without a customer)."), status_code=303)


@router.post("/domains/delete-selected")
def delete_selected_domains(request: Request, names: list[str] = Form(default=[]), db: Session = Depends(get_db)):
    """Delete several domains and all their data at once (admins; from the list of domains without a customer)."""
    me = access.current_user(request)
    if me is None or not me.has_role("admin") or access.customer_scope(request) is not None:
        raise HTTPException(403)
    done, reports = [], 0
    for n in dict.fromkeys(x.strip().lower() for x in names if x.strip()):
        dom = db.scalar(select(Domain).where(Domain.name == n))
        if dom is not None:
            reports += delete_domain_data(db, dom)["reports"]
            done.append(n)
    msg = (f"Deleted {len(done)} domain{'s' if len(done) != 1 else ''} with {reports} DMARC reports: {', '.join(done[:10])}"
           + (" and more" if len(done) > 10 else "")) if done else "Nothing deleted: tick the domains first."
    return RedirectResponse("/customers?msg=" + quote(msg) + "#unassigned", status_code=303)


@router.get("/customers/{cid}/dns", response_class=HTMLResponse)
def customer_dns(cid: int, request: Request, db: Session = Depends(get_db)):
    cust = _customer_or_404(db, cid, request)
    s = request.state.settings
    doms = sorted(cust.domains, key=lambda d: d.name)
    domains = [d.name for d in doms]
    wildcard, guide = dns_guide.customer_guide(s, doms, integrations.LOOKUP) if s.mail_domain else (False, {})
    me = access.current_user(request)
    can_cf = bool(cust.cloudflare_api_token or s.cloudflare_api_token or s.cloudflare_zone_token) and me is not None and me.has_role("editor")
    on_cf = integrations.cloudflare_status(domains) if can_cf and guide else {}
    return render(request, "customer_dns.html", customer=cust, guide=guide, wildcard=wildcard, on_cf=on_cf,
                  rs=app_settings.for_customer(s, cust),
                  dmarc_on=cust.monitors("dmarc", s), tls_on=cust.monitors("tlsrpt", s),
                  summarise=dns_guide.summarise, flash=request.query_params.get("msg"),
                  print_mode=request.query_params.get("print") == "1")


@router.get("/customers/{cid}/dns.zone", response_class=PlainTextResponse)
def customer_zone(cid: int, request: Request, db: Session = Depends(get_db)):
    cust = _customer_or_404(db, cid, request)
    s = request.state.settings
    _, guide = dns_guide.customer_guide(s, sorted(cust.domains, key=lambda d: d.name))
    recs = [r for rs in guide.values() for r in rs]
    slug = re.sub(r"[^a-z0-9]+", "-", cust.name.lower()).strip("-") or "customer"
    return PlainTextResponse(
        dns_guide.zone_file(f"DNS records for {cust.name}", recs),
        headers={"Content-Disposition": f'attachment; filename="{slug}-dns-records.txt"'},
    )


@router.post("/domains/{name}/customer")
def assign_customer(request: Request, name: str, customer_id: str = Form(""), next: str = Form("/customers"),
                    db: Session = Depends(get_db)):
    if access.customer_scope(request) is not None:
        raise HTTPException(403)
    dom = db.scalar(select(Domain).where(Domain.name == name.lower()))
    if dom is None:
        raise HTTPException(404)
    dom.customer_id = int(customer_id) if customer_id else None
    db.commit()
    return RedirectResponse(_safe_next(next, "/customers"), status_code=303)


@router.post("/domains/{name}/monitoring")
def domain_monitoring(request: Request, name: str, dmarc: str = Form(""), tlsrpt: str = Form(""),
                      alerts_dmarc: str = Form(""), alerts_dns: str = Form(""), alerts_tls: str = Form(""),
                      db: Session = Depends(get_db)):
    dom = db.scalar(select(Domain).where(Domain.name == name.lower()))
    if dom is None:
        raise HTTPException(404)
    access.check_domain_allowed(request, db, dom)
    choice = {"on": True, "off": False}
    dom.dmarc_on, dom.tlsrpt_on = choice.get(dmarc), choice.get(tlsrpt)
    picked = {"dmarc": alerts_dmarc, "dns": alerts_dns, "tls": alerts_tls}
    dom.alert_overrides = ",".join(f"{g}:{picked[g]}" for g in ("dmarc", "dns", "tls") if picked[g] in ("on", "off")) or None
    db.commit()
    return RedirectResponse(f"/domains/{dom.name}?msg=Monitoring saved", status_code=303)


def delete_domain_data(db: Session, dom: Domain) -> dict:
    """Delete a domain with its reports, TLS results, DNS history and alerts.
    Received emails are deleted too unless they also carried data for another domain."""
    from sqlalchemy import delete, exists

    from .models import Alert, DnsChange, DnsSnapshot, IncomingMessage, Record, Report, TlsFailure, TlsPolicy, TlsReport

    rep_ids = list(db.scalars(select(Report.id).where(Report.domain_id == dom.id)))
    msg_ids = set(db.scalars(select(Report.incoming_message_id).where(Report.domain_id == dom.id, Report.incoming_message_id.is_not(None))))
    pol_ids = list(db.scalars(select(TlsPolicy.id).where(TlsPolicy.domain_id == dom.id)))
    tls_ids = set(db.scalars(select(TlsPolicy.tls_report_pk).where(TlsPolicy.domain_id == dom.id)))
    counts = {"reports": len(rep_ids), "tls": len(pol_ids)}
    if rep_ids:
        db.execute(delete(Record).where(Record.report_pk.in_(rep_ids)))
        db.execute(delete(Report).where(Report.id.in_(rep_ids)))
    if pol_ids:
        db.execute(delete(TlsFailure).where(TlsFailure.policy_pk.in_(pol_ids)))
        db.execute(delete(TlsPolicy).where(TlsPolicy.id.in_(pol_ids)))
    for tid in tls_ids:  # TLS reports left with no policies for any domain
        if not db.scalar(select(exists().where(TlsPolicy.tls_report_pk == tid))):
            mid = db.scalar(select(TlsReport.incoming_message_id).where(TlsReport.id == tid))
            if mid:
                msg_ids.add(mid)
            db.execute(delete(TlsReport).where(TlsReport.id == tid))
    for mid in msg_ids:  # received emails that held only this domain's data
        if not db.scalar(select(exists().where(Report.incoming_message_id == mid))) and \
                not db.scalar(select(exists().where(TlsReport.incoming_message_id == mid))):
            db.execute(delete(IncomingMessage).where(IncomingMessage.id == mid))
    db.execute(delete(DnsSnapshot).where(DnsSnapshot.domain_id == dom.id))
    db.execute(delete(DnsChange).where(DnsChange.domain_id == dom.id))
    db.execute(delete(Alert).where(Alert.domain_id == dom.id))
    db.delete(dom)
    db.commit()
    return counts


@router.post("/domains/{name}/delete")
def delete_domain(request: Request, name: str, confirm: str = Form(""), db: Session = Depends(get_db)):
    me = access.current_user(request)
    if me is None or not me.has_role("admin"):
        raise HTTPException(403)
    dom = db.scalar(select(Domain).where(Domain.name == name.lower()))
    if dom is None:
        raise HTTPException(404)
    access.check_domain_allowed(request, db, dom)
    if confirm.strip().lower().rstrip(".") != dom.name:
        return RedirectResponse(f"/domains/{dom.name}?msg=" + quote("Not deleted: type the domain name to confirm."), status_code=303)
    counts = delete_domain_data(db, dom)
    msg = f"Deleted {name} with {counts['reports']} DMARC reports and {counts['tls']} TLS results."
    return RedirectResponse("/?msg=" + quote(msg), status_code=303)


@router.post("/domains")
def add_domain(request: Request, name: str = Form(...), db: Session = Depends(get_db)):
    """Pre-register domains so they show up before their first report arrives."""
    if access.customer_scope(request) is not None:
        raise HTTPException(403)
    good, _ = _parse_domains(name)
    for d in good:
        get_or_create_domain(db, d)
    db.commit()
    return RedirectResponse("/customers", status_code=303)
