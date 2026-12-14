"""CIPP integration: link a customer to its Microsoft 365 tenant and add email aliases
to its shared mailboxes and distribution groups (through CIPP's GDAP access)."""
from __future__ import annotations

import logging
import re
from urllib.parse import quote

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy.orm import Session

from . import access
from . import settings as app_settings
from .cipp import CIPP, CIPPError, Tenant, configured
from .dmarc_record import normalise_domain
from .models import Customer
from .templating import get_db, render

router = APIRouter()
log = logging.getLogger("dmarc.cipp")

TRANSPORT = None  # swappable in tests
LOCAL_PART = re.compile(r"^[a-z0-9!#$%&'*+/=?^_`{|}~-]+(\.[a-z0-9!#$%&'*+/=?^_`{|}~-]+)*$")
SUGGESTED = ("postmaster", "abuse", "dmarc", "tls-rpt", "hostmaster", "security")
MAX_ALIASES = 20


def _client(request: Request) -> CIPP:
    return CIPP(request.state.settings, transport=TRANSPORT)


def _customer(db: Session, cid: int, request: Request) -> Customer:
    cust = db.get(Customer, cid)
    if cust is None:
        raise HTTPException(404, "Unknown customer")
    access.check_customer_allowed(request, cust)
    return cust


def _all_customers(request: Request) -> bool:
    me = access.current_user(request)
    return me is None or bool(me.all_customers)


def suggest_tenant(cust: Customer, tenants: list[Tenant]) -> Tenant | None:
    """The tenant whose default or initial domain is one of the customer's, else one with the same name."""
    names = {d.name for d in cust.domains}
    for t in tenants:
        if t.domain in names or t.initial_domain in names:
            return t
    for t in tenants:
        if t.name.strip().lower() == cust.name.strip().lower():
            return t
    return None


def parse_aliases(text: str, domains: set[str]) -> tuple[list[str], list[str]]:
    """Addresses from free text (commas, spaces or lines). Returns (good, problems)."""
    good, bad = [], []
    for raw in re.split(r"[\s,;]+", (text or "").strip()):
        if not raw:
            continue
        a = raw.strip().lower()
        if a.startswith("smtp:"):
            a = a[5:]
        local, _, dom = a.rpartition("@")
        dom = normalise_domain(dom) if dom else ""
        if not local or not LOCAL_PART.match(local) or len(local) > 64:
            bad.append(f"{raw} is not an email address")
        elif dom not in domains:
            bad.append(f"{raw}: {dom or 'no domain'} is not one of this customer's domains")
        else:
            good.append(f"{local}@{dom}")
    return list(dict.fromkeys(good)), bad


@router.get("/integrations/cipp/customers/{cid}", response_class=HTMLResponse)
def cipp_customer(cid: int, request: Request, db: Session = Depends(get_db), relink: int = 0):
    cust = _customer(db, cid, request)
    s = request.state.settings
    error, tenants, suggested, targets = None, [], None, []
    domains = sorted(d.name for d in cust.domains)
    if not configured(s):
        error = "CIPP isn't set up yet."
    elif not cust.cipp_tenant or relink:
        if _all_customers(request):
            try:
                with _client(request) as c:
                    tenants = c.tenants()
                suggested = suggest_tenant(cust, tenants)
            except CIPPError as exc:
                error = str(exc)
    else:
        try:
            with _client(request) as c:
                targets = c.targets(cust.cipp_tenant)
        except CIPPError as exc:
            error = str(exc)
    return render(request, "cipp_customer.html", customer=cust, error=error, tenants=tenants, suggested=suggested,
                  targets=targets, domains=domains, suggestions=[f"{p}@{d}" for d in domains[:5] for p in SUGGESTED],
                  relink=bool(relink), can_link=_all_customers(request), msg=request.query_params.get("msg"),
                  picked=request.query_params.get("target", ""))


@router.post("/integrations/cipp/customers/{cid}/link")
def cipp_link(cid: int, request: Request, tenant: str = Form(""), db: Session = Depends(get_db)):
    cust = _customer(db, cid, request)
    if not _all_customers(request):
        raise HTTPException(403, "Only users with access to every customer can link tenants.")
    if not tenant:
        cust.cipp_tenant = cust.cipp_tenant_name = None
        db.commit()
        return RedirectResponse(f"/integrations/cipp/customers/{cid}?msg=" + quote("Unlinked from the Microsoft 365 tenant."), status_code=303)
    try:
        with _client(request) as c:
            match = next((t for t in c.tenants() if t.domain == tenant.strip().lower()), None)
    except CIPPError as exc:
        return RedirectResponse(f"/integrations/cipp/customers/{cid}?relink=1&msg=" + quote(str(exc)), status_code=303)
    if match is None:
        raise HTTPException(400, "Unknown tenant")
    cust.cipp_tenant, cust.cipp_tenant_name = match.domain, match.name[:255]
    db.commit()
    return RedirectResponse(f"/integrations/cipp/customers/{cid}?msg=" + quote(f"Linked to {match.name} ({match.domain})."), status_code=303)


@router.post("/integrations/cipp/customers/{cid}/aliases")
def cipp_add_aliases(cid: int, request: Request, target: str = Form(""), aliases: str = Form(""),
                     db: Session = Depends(get_db)):
    cust = _customer(db, cid, request)
    back = f"/integrations/cipp/customers/{cid}"
    if not cust.cipp_tenant:
        return RedirectResponse(back, status_code=303)
    picked, bad = parse_aliases(aliases, {d.name for d in cust.domains})
    if bad or not picked or len(picked) > MAX_ALIASES:
        why = "; ".join(bad[:5]) if bad else ("Enter at least one alias." if not picked else f"Add at most {MAX_ALIASES} at a time.")
        return RedirectResponse(f"{back}?target={quote(target)}&msg=" + quote("Nothing added: " + why), status_code=303)
    try:
        with _client(request) as c:
            targets = c.targets(cust.cipp_tenant)
            tgt = next((t for t in targets if t.key == target), None)
            if tgt is None:
                return RedirectResponse(f"{back}?msg=" + quote("Pick a shared mailbox or group from the list."), status_code=303)
            # Exchange refuses an address that another recipient already has; say which one here.
            taken = {a: t for t in targets if t is not tgt for a in [t.address, *t.aliases]}
            clash = [f"{a} (already on {taken[a].name})" for a in picked if a in taken]
            if clash:
                return RedirectResponse(f"{back}?target={quote(target)}&msg=" + quote("Nothing added: " + "; ".join(clash[:5])), status_code=303)
            new = [a for a in picked if a != tgt.address and a not in tgt.aliases]
            if not new:
                return RedirectResponse(f"{back}?target={quote(target)}&msg=" + quote(f"{tgt.name} already has {', '.join(picked)}."), status_code=303)
            c.add_aliases(cust.cipp_tenant, tgt, new)
    except CIPPError as exc:
        return RedirectResponse(f"{back}?target={quote(target)}&msg=" + quote(f"CIPP: {exc}"), status_code=303)
    who = access.current_user(request)
    log.info(f"Added {', '.join(new)} to {tgt.name} ({tgt.address}) in {cust.cipp_tenant} for {cust.name}"
         + (f" by {who.username}" if who else ""))
    note = " Exchange can take a few minutes to show it." if tgt.kind == "group" else ""
    return RedirectResponse(f"{back}?msg=" + quote(f"Added {', '.join(new)} to {tgt.name}.{note}"), status_code=303)


@router.post("/integrations/cipp/test")
def cipp_test(request: Request, db: Session = Depends(get_db)):
    s = app_settings.load(db, use_cache=False)
    try:
        with CIPP(s, transport=TRANSPORT) as c:
            n = len(c.tenants())
        msg = f"CIPP connected: {n} tenant{'s' if n != 1 else ''} visible."
    except CIPPError as exc:
        msg = f"CIPP test failed: {exc}"
    return RedirectResponse(f"/settings?msg={quote(msg)}&section=integrations#cipp", status_code=303)

