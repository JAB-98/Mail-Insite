"""IT Glue customer import and Cloudflare DNS record publishing."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from . import access, dns_guide
from . import dmarc_record as dr
from . import settings as app_settings
from .cloudflare import Change, Cloudflare, CloudflareError, uses_cloudflare
from .dmarc_record import is_valid_domain, normalise_domain
from .ingest import get_or_create_domain
from .itglue import ITGlue, ITGlueError
from .models import Customer, Domain
from .templating import get_db, render

router = APIRouter()

# Swappable in tests: DNS lookup function and HTTP transports for the two APIs.
def LOOKUP(name: str, rtype: str):  # noqa: N802 - module-level hook, replaced in tests
    return dr.dns_lookup(name, rtype)


ITGLUE_TRANSPORT = None
CLOUDFLARE_TRANSPORT = None


def _itglue(request: Request) -> ITGlue:
    s = request.state.settings
    return ITGlue(s.itglue_api_key, s.itglue_region, transport=ITGLUE_TRANSPORT)


def _clean_domains(names) -> list[str]:
    out = []
    for n in names:
        d = normalise_domain(n)
        if d and is_valid_domain(d):
            out.append(d)
    return list(dict.fromkeys(out))


# ------------------------------------------------------------------ IT Glue

@router.get("/integrations/itglue", response_class=HTMLResponse)
def itglue_orgs(request: Request, db: Session = Depends(get_db)):
    error, orgs = None, []
    try:
        with _itglue(request) as ig:
            orgs = ig.organizations()
    except ITGlueError as exc:
        error = str(exc)
    linked = {c.itglue_org_id: c for c in db.scalars(select(Customer).where(Customer.itglue_org_id.is_not(None)))}
    return render(request, "itglue.html", orgs=orgs, linked=linked, error=error,
                  msg=request.query_params.get("msg"))


@router.post("/integrations/itglue/preview", response_class=HTMLResponse)
async def itglue_preview(request: Request, db: Session = Depends(get_db)):
    form = await request.form()
    ids = [i for i in form.getlist("org_ids") if str(i).isdigit()][:200]
    if not ids:
        return RedirectResponse("/integrations/itglue?msg=Pick at least one organisation.", status_code=303)
    try:
        with _itglue(request) as ig:
            names = {o.id: o.name for o in ig.organizations() if o.id in ids}
            with ThreadPoolExecutor(max_workers=6) as pool:
                doms = dict(zip(ids, pool.map(ig.domains, ids)))
    except ITGlueError as exc:
        return render(request, "itglue.html", orgs=[], linked={}, error=str(exc), msg=None, status_code=502)
    owners = {d.name: d.customer for d in db.scalars(select(Domain))}
    linked = {c.itglue_org_id: c for c in db.scalars(select(Customer).where(Customer.itglue_org_id.in_(ids)))}
    by_name = {c.name.lower(): c for c in db.scalars(select(Customer))}
    rows = []
    for oid in ids:
        if oid not in names:
            continue
        existing = linked.get(oid) or by_name.get(names[oid].lower())
        rows.append({"id": oid, "name": names[oid], "customer": existing,
                     "domains": [(d, owners.get(d)) for d in _clean_domains(doms.get(oid, []))]})
    return render(request, "itglue_preview.html", rows=rows)


@router.post("/integrations/itglue/import")
async def itglue_import(request: Request, db: Session = Depends(get_db)):
    form = await request.form()
    created = updated = added = 0
    for oid in [i for i in form.getlist("org_ids") if str(i).isdigit()]:
        name = (form.get(f"name_{oid}") or "").strip()[:200]
        if not name:
            continue
        cust = db.scalar(select(Customer).where(Customer.itglue_org_id == oid)) \
            or db.scalar(select(Customer).where(Customer.name == name))
        if cust is None:
            cust = Customer(name=name, itglue_org_id=oid)
            db.add(cust)
            db.flush()
            created += 1
        else:
            cust.itglue_org_id = oid
            updated += 1
        for d in _clean_domains(form.getlist(f"domains_{oid}")):
            dom = get_or_create_domain(db, d)
            if dom.customer_id != cust.id:
                dom.customer_id = cust.id
                added += 1
    db.commit()
    msg = f"Imported from IT Glue: {created} new customers, {updated} linked or updated, {added} domains assigned."
    return RedirectResponse(f"/customers?msg={msg}", status_code=303)


@router.post("/integrations/itglue/sync/{cid}")
def itglue_sync(cid: int, request: Request, db: Session = Depends(get_db)):
    cust = db.get(Customer, cid)
    if cust is None or not cust.itglue_org_id:
        raise HTTPException(404)
    try:
        with _itglue(request) as ig:
            names = _clean_domains(ig.domains(cust.itglue_org_id))
    except ITGlueError as exc:
        return RedirectResponse(f"/customers/{cid}/dns?msg=IT Glue: {exc}", status_code=303)
    added, skipped = 0, []
    for d in names:
        dom = get_or_create_domain(db, d)
        if dom.customer_id is None:
            dom.customer_id = cust.id
            added += 1
        elif dom.customer_id != cust.id:
            skipped.append(d)
    db.commit()
    msg = f"Synced from IT Glue: {added} new domains."
    if skipped:
        msg += f" Left with their current customer: {', '.join(skipped[:10])}."
    return RedirectResponse(f"/customers/{cid}/dns?msg={msg}", status_code=303)


@router.get("/integrations/itglue/check", response_class=HTMLResponse)
def itglue_check_page(request: Request, db: Session = Depends(get_db)):
    from . import itglue_check

    s = request.state.settings
    res = itglue_check.load(s)
    custs = {c.id: c for c in db.scalars(select(Customer).where(Customer.itglue_org_id.is_not(None)))}
    rows = [c for c in res["customers"] if c["id"] in custs]
    return render(request, "itglue_check.html", res=res, rows=rows, open_rows=[c for c in rows if c["new"] or c["missing"]],
                  custs=custs, linked=len(custs), global_ignore=itglue_check.patterns(s.itglue_ignore),
                  msg=request.query_params.get("msg"))


@router.post("/integrations/itglue/check/run")
def itglue_check_run(request: Request, db: Session = Depends(get_db)):
    from . import itglue_check

    s = app_settings.load(db, use_cache=False)
    res = itglue_check.run(db, s, transport=ITGLUE_TRANSPORT)
    app_settings.save(db, jobs_last_itglue=res.get("checked_at") or "")
    msg = f"IT Glue: {res['error']}" if res.get("error") else \
        f"Checked {len(res['customers'])} linked customer{'s' if len(res['customers']) != 1 else ''}: {len(itglue_check.open_items(res))} with changes."
    return RedirectResponse(f"/integrations/itglue/check?msg={msg}", status_code=303)


@router.post("/integrations/itglue/check/{cid}")
async def itglue_check_act(cid: int, request: Request, db: Session = Depends(get_db)):
    """Add, remove or ignore the ticked domains for one customer."""
    from . import itglue_check

    cust = db.get(Customer, cid)
    if cust is None or not cust.itglue_org_id:
        raise HTTPException(404)
    form = await request.form()
    action = form.get("action", "")
    picked = _clean_domains(form.getlist("domains"))
    if not picked:
        return RedirectResponse(f"/integrations/itglue/check?msg=Tick at least one domain for {cust.name}.#c{cid}", status_code=303)
    if action == "add":
        for d in picked:
            get_or_create_domain(db, d).customer_id = cust.id
        msg = f"Added {len(picked)} domain{'s' if len(picked) != 1 else ''} to {cust.name}."
    elif action == "remove":
        for dom in db.scalars(select(Domain).where(Domain.name.in_(picked), Domain.customer_id == cust.id)):
            dom.customer_id = None
        msg = f"Removed {len(picked)} domain{'s' if len(picked) != 1 else ''} from {cust.name}. Their report history is kept."
    elif action == "ignore":
        cust.itglue_ignore = "\n".join(itglue_check.patterns(cust.itglue_ignore) + picked)[:5000]
        msg = f"Ignoring {len(picked)} domain{'s' if len(picked) != 1 else ''} for {cust.name}."
    else:
        raise HTTPException(400)
    db.commit()
    itglue_check.forget(db, app_settings.load(db, use_cache=False), cid, set(picked))
    return RedirectResponse(f"/integrations/itglue/check?msg={msg}", status_code=303)


@router.post("/integrations/itglue/ignore/{cid}")
def itglue_ignore_list(cid: int, request: Request, ignore: str = Form(""), db: Session = Depends(get_db)):
    from . import itglue_check

    cust = db.get(Customer, cid)
    if cust is None:
        raise HTTPException(404)
    cust.itglue_ignore = "\n".join(itglue_check.patterns(ignore))[:5000] or None
    db.commit()
    return RedirectResponse(f"/integrations/itglue/check?msg=Ignore list for {cust.name} saved. It applies from the next check.", status_code=303)


# ------------------------------------------------------------------ Cloudflare

def cloudflare_status(domains: list[str]) -> dict[str, bool | None]:
    with ThreadPoolExecutor(max_workers=8) as pool:
        return dict(zip(domains, pool.map(lambda d: uses_cloudflare(d, LOOKUP), domains)))


def _plan(recs: list[dns_guide.DnsRecord], token_for) -> tuple[list[Change], list[str]]:
    """Group records by the token that manages their zone, then plan each group."""
    groups: dict[str, list[dns_guide.DnsRecord]] = {}
    for r in recs:
        groups.setdefault(token_for(r), []).append(r)
    changes, errors = [], []
    for token, rs in groups.items():
        try:
            with Cloudflare(token, transport=CLOUDFLARE_TRANSPORT) as cf:
                changes.extend(cf.plan(rs))
        except CloudflareError as exc:
            errors.append(str(exc))
            changes.extend(Change(r, "skip", reason="Not checked: Cloudflare error.") for r in rs)
    return changes, errors


def _apply(changes: list[Change], token_for, picked: set[str]) -> list[Change]:
    todo = [c for c in changes if c.action in ("create", "update") and _key(c) in picked]
    groups: dict[str, list[Change]] = {}
    for c in todo:
        groups.setdefault(token_for(c.record), []).append(c)
    for token, cs in groups.items():
        try:
            with Cloudflare(token, transport=CLOUDFLARE_TRANSPORT) as cf:
                cf.apply(cs)
        except CloudflareError as exc:
            for c in cs:
                c.error = str(exc)
    return todo


def _key(c: Change) -> str:
    return f"{c.record.rtype}|{c.record.name}"


def _customer_records(request: Request, cust: Customer, domain: str | None):
    s = request.state.settings
    names = sorted(d.name for d in cust.domains)
    if domain:
        if domain not in names:
            raise HTTPException(404, "Unknown domain")
        names = [domain]
    from .settings import for_customer, for_domain

    cs = for_customer(s, cust)  # its report domain: the mail domain or one it was given
    wildcard = dns_guide.wildcard_present(cs, LOOKUP)
    by_name = {d.name: d for d in cust.domains}
    recs = [r for d in names for r in dns_guide.customer_records(for_domain(s, by_name[d]), d, LOOKUP, wildcard)]
    # The per-domain authorisation record isn't needed while the wildcard exists.
    recs = [r for r in recs if not (wildcard and r.zone == cs.mail_domain)]
    customer_token = cust.cloudflare_api_token or s.cloudflare_api_token
    own_zones = set(s.accepted_domains)

    def token_for(r):
        return app_settings.zone_token(s) if r.zone in own_zones else customer_token

    return names, recs, token_for


def _customer(db: Session, cid: int, request: Request) -> Customer:
    cust = db.get(Customer, cid)
    if cust is None:
        raise HTTPException(404)
    access.check_customer_allowed(request, cust)
    return cust


@router.get("/integrations/cloudflare/customers/{cid}", response_class=HTMLResponse)
def cf_customer_plan(cid: int, request: Request, domain: str | None = None, db: Session = Depends(get_db)):
    cust = _customer(db, cid, request)
    names, recs, token_for = _customer_records(request, cust, domain)
    changes, errors = _plan(recs, token_for)
    return render(request, "cloudflare_plan.html", title=f"Publish DNS for {cust.name}",
                  back=f"/customers/{cid}/dns", back_label=cust.name, domains=names, changes=changes,
                  errors=errors, action=f"/integrations/cloudflare/customers/{cid}" + (f"?domain={domain}" if domain else ""),
                  key=_key, results=None)


@router.post("/integrations/cloudflare/customers/{cid}", response_class=HTMLResponse)
async def cf_customer_apply(cid: int, request: Request, domain: str | None = None, db: Session = Depends(get_db)):
    cust = _customer(db, cid, request)
    form = await request.form()
    names, recs, token_for = _customer_records(request, cust, domain)
    changes, errors = _plan(recs, token_for)
    results = _apply(changes, token_for, set(form.getlist("pick")))
    return render(request, "cloudflare_plan.html", title=f"Publish DNS for {cust.name}",
                  back=f"/customers/{cid}/dns", back_label=cust.name, domains=names, changes=changes,
                  errors=errors, action=None, key=_key, results=results)


def _server_records(request: Request):
    s = request.state.settings
    recs = dns_guide.server_records(s, LOOKUP, check=False)
    return recs, (lambda r: app_settings.zone_token(s))


@router.get("/mail-dns/cloudflare", response_class=HTMLResponse)
def cf_mail_plan(request: Request):
    recs, token_for = _server_records(request)
    changes, errors = _plan(recs, token_for)
    s = request.state.settings
    return render(request, "cloudflare_plan.html", title=f"Publish mail server DNS for {s.mail_domain}",
                  back="/mail-dns", back_label="Mail server DNS", domains=s.accepted_domains, changes=changes,
                  errors=errors, action="/mail-dns/cloudflare", key=_key, results=None)


@router.post("/mail-dns/cloudflare", response_class=HTMLResponse)
async def cf_mail_apply(request: Request):
    form = await request.form()
    recs, token_for = _server_records(request)
    changes, errors = _plan(recs, token_for)
    results = _apply(changes, token_for, set(form.getlist("pick")))
    s = request.state.settings
    return render(request, "cloudflare_plan.html", title=f"Publish mail server DNS for {s.mail_domain}",
                  back="/mail-dns", back_label="Mail server DNS", domains=s.accepted_domains, changes=changes,
                  errors=errors, action=None, key=_key, results=results)
