from __future__ import annotations

import logging
import threading
from contextlib import asynccontextmanager
from urllib.parse import quote, urlparse

from fastapi import Depends, FastAPI, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from sqlalchemy import func, select
from sqlalchemy.orm import Session, defer

from . import access, auth, config, dkim_learn, senders, stats, tlsrpt_record
from . import db as dbmod
from . import settings as app_settings
from .charts import RATE_SERIES, rate_chart, rate_summary, volume_chart
from .db import init_db
from .dmarc_record import TAG_ORDER, build_record, check_domain, normalise_domain
from .ingest import ingest_upload
from .models import Customer, Domain, IncomingMessage, Report, User
from .templating import BASE, get_db, render

log = logging.getLogger("dmarc.web")


def _migrate_secrets(db) -> None:
    """1.4: encrypt secrets saved by earlier versions, and keep only a hash of the API token."""
    from . import secretbox
    from .models import Setting

    n = secretbox.migrate(db)
    legacy = db.get(Setting, "api_token")
    if legacy is not None and legacy.value:
        token = str(legacy.value)
        legacy.value = ""
        db.commit()
        app_settings.save(db, api_token=token)
        n += 1
    if n:
        logging.getLogger("dmarc.secrets").info("Encrypted %s stored secrets from an earlier version", n)


@asynccontextmanager
async def lifespan(app: FastAPI):
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    init_db()
    with dbmod.SessionLocal() as db:
        _migrate_secrets(db)
        s = app_settings.load(db, use_cache=False)
    with dbmod.SessionLocal() as db:
        from .routes_admin import migrate_legacy_admin

        migrate_legacy_admin(db)
    if not s.setup_complete:
        auth.setup_code()  # prints the one-time code to the log (and DATA_DIR/setup-code)
    else:
        auth.clear_setup_code_file()
    from . import jobs, tunnel
    from .routes_admin import start_cert_maintenance

    stop = threading.Event()
    start_cert_maintenance(stop)
    tunnel.start_supervisor(stop)
    jobs.start(stop)
    yield
    stop.set()


app = FastAPI(title="DMARC Monitor", lifespan=lifespan, docs_url=None, redoc_url=None)
app.mount("/static", StaticFiles(directory=BASE / "static"), name="static")

PUBLIC_PREFIXES = ("/static/", "/brand/", "/.well-known/acme-challenge/", "/healthz", "/login", "/setup", "/saml/")


@app.middleware("http")
async def auth_middleware(request: Request, call_next):
    path = request.url.path
    with dbmod.SessionLocal() as db:
        s = app_settings.load(db)
        sess = auth.read_session(s.session_secret, request.cookies.get(auth.COOKIE))
        user = db.get(User, sess["uid"]) if sess else None
        if user is not None:
            # revoked (password, role or access changed, or "sign out everywhere") or disabled
            if not user.active or int(sess.get("v", -1)) != int(user.session_version or 0):
                user, sess = None, None
            else:
                _ = list(user.customers)  # load before the session closes
                db.expunge(user)
    request.state.settings = s
    request.state.session = sess
    request.state.user_obj = user
    request.state.user = user.label if user else None
    if path.startswith(PUBLIC_PREFIXES):
        return await call_next(request)
    if not s.setup_complete:
        if path.startswith("/api/"):
            return JSONResponse({"error": "setup not complete"}, status_code=503)
        return RedirectResponse("/setup", status_code=303)
    if user is not None:
        if not access.allowed(user, path, request.method):
            if path.startswith("/api/"):
                return JSONResponse({"error": "forbidden"}, status_code=403)
            return render(request, "error.html", status_code=403, title="No access",
                          message="Your role doesn't allow this page. Ask an administrator if you need access.")
        if access.needs_reauth(path, request.method) and not auth.is_fresh(sess, s.reauth_minutes):
            if request.method in ("GET", "HEAD"):
                back = path + (("?" + request.url.query) if request.url.query else "")
            else:  # can't replay a form post: go back to the page it came from
                ref = urlparse(request.headers.get("referer", ""))
                back = ref.path if ref.path and ref.netloc in ("", request.url.netloc) else "/settings"
            return RedirectResponse("/reauth?next=" + quote(back, safe=""), status_code=303)
        return await call_next(request)
    if path.startswith("/api/"):
        header = request.headers.get("authorization", "")
        if (request.method == "GET" and s.api_token_hash and header.lower().startswith("bearer ")
                and auth.hmac.compare_digest(app_settings.hash_token(header[7:].strip()), s.api_token_hash)):
            return await call_next(request)
        return JSONResponse({"error": "authentication required"}, status_code=401)
    target = path + (("?" + request.url.query) if request.url.query else "")
    return RedirectResponse("/login?next=" + quote(target, safe=""), status_code=303)


# Paths that receive cross-site form posts by design (the SAML IdP posts its response here).
CROSS_SITE_POST_OK = ("/saml/",)
CSP = ("default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; "
       "object-src 'none'; base-uri 'none'; frame-ancestors 'none'")


def _same_origin(request: Request) -> bool:
    """For form posts: the browser's Origin (or, without one, Referer) must be this site.
    SameSite=Lax cookies already stop most cross-site posts; this also covers sibling
    subdomains (same site, different origin) and older browsers."""
    src = request.headers.get("origin") or request.headers.get("referer")
    if not src:
        return True  # not sent by a browser (API clients, curl); the cookie still has to be valid
    if src == "null":
        return False
    return urlparse(src).netloc.lower() == (request.headers.get("host") or request.url.netloc).lower()


@app.middleware("http")
async def security_middleware(request: Request, call_next):
    if (request.method not in ("GET", "HEAD", "OPTIONS") and not request.url.path.startswith(CROSS_SITE_POST_OK)
            and not _same_origin(request)):
        return PlainTextResponse("Cross-site form posts are not allowed.", status_code=403)
    resp = await call_next(request)
    h = resp.headers
    h.setdefault("X-Content-Type-Options", "nosniff")
    h.setdefault("X-Frame-Options", "DENY")
    h.setdefault("Referrer-Policy", "same-origin")
    h.setdefault("Content-Security-Policy", CSP)
    if request.url.scheme == "https":
        h.setdefault("Strict-Transport-Security", "max-age=31536000")
    return resp


def _range(request: Request) -> tuple[str, object]:
    key = request.query_params.get("range", stats.DEFAULT_RANGE)
    if key not in stats.RANGES:
        key = stats.DEFAULT_RANGE
    return key, stats.range_start(key)


# ------------------------------------------------------------------ pages

@app.get("/", response_class=HTMLResponse)
def overview(request: Request, db: Session = Depends(get_db)):
    rkey, since = _range(request)
    scope = access.domain_scope(request, db)
    grouped = request.query_params.get("group") == "customer"
    qp = request.query_params
    tls = stats.tls_by_domain(db, since)
    search = (qp.get("q") or "")[:100]
    direction = {"asc": False, "desc": True}.get(qp.get("dir", ""))
    rows, sort, desc = stats.filter_sort_domains(stats.domain_table(db, since, scope), search, qp.get("sort", ""), direction, tls)
    return render(
        request,
        "overview.html",
        range=rkey,
        totals=stats.totals(db, since, scope),
        relayed=stats.relayed_totals(db, since, scope),
        chart=volume_chart(stats.daily_series(db, since, scope)),
        tls_total=stats.tls_totals(db, since, scope),
        tls=tls,
        rows=rows,
        search=search,
        sort=sort,
        desc=desc,
        groups=stats.customer_groups(db, rows) if grouped else None,
        grouped=grouped,
        has_customers=db.scalar(select(func.count(Customer.id))) > 0,
        welcome=request.query_params.get("welcome") == "1",
        msg=request.query_params.get("msg"),
        last_incoming=db.scalar(select(IncomingMessage).order_by(IncomingMessage.id.desc()).limit(1)) if scope is None else None,
    )


@app.get("/dashboard", response_class=HTMLResponse)
def dashboard(request: Request, db: Session = Depends(get_db)):
    """DMARC, SPF, DKIM and TLS pass rates over the selected range, optionally for one customer."""
    rkey, since = _range(request)
    s = request.state.settings
    scope = access.domain_scope(request, db)
    cust_scope = access.customer_scope(request)
    customers = list(db.scalars(select(Customer).order_by(Customer.name)))
    if cust_scope is not None:
        customers = [c for c in customers if c.id in cust_scope]
    customer = None
    cid = request.query_params.get("customer", "")
    if cid.isdigit():
        customer = next((c for c in customers if c.id == int(cid)), None)
    ids = scope
    if customer is not None:
        ids = [d.id for d in customer.domains if scope is None or d.id in scope]
    keys = [k for k, _, _ in RATE_SERIES if (k != "tls" and s.dmarc_enabled) or (k == "tls" and s.tlsrpt_enabled)]
    points = stats.rate_series(db, since, ids, tls=s.tlsrpt_enabled)
    metrics = []
    for key, label, slot in RATE_SERIES:
        if key not in keys:
            continue
        metrics.append({"key": key, "label": label, "slot": slot, **rate_summary(points, key),
                        "chart": rate_chart(points, [key], 400, 170, labels=4, pad_right=12)})
    return render(
        request, "dashboard.html", range=rkey, customers=customers, customer=customer,
        combined=rate_chart(points, keys), metrics=metrics, points=points, keys=keys,
        relayed=stats.relayed_totals(db, since, ids),
        reporting=_reporting_counts(stats.reporting_status(db, s, scope=ids)) if s.dmarc_enabled else None,
        hygiene=_hygiene(db, s, ids, since),
    )


def _hygiene(db, s, ids, since) -> dict:
    from . import hygiene

    rs = hygiene.rows(db, s, ids, since)
    items = hygiene.summary(rs, s)
    shown = {h["key"] for h in items}
    series = [x for x in hygiene.HEADLINE if x[0] in shown]
    hist = hygiene.history(db, ids, since)
    return {"total": len(rs), "items": items, "points": hist,
            "chart": rate_chart(hist, [k for k, _, _ in series], height=260, pad_right=160, defs=series) if hist else None}


def _reporting_counts(rows) -> dict:
    return {"total": len(rows), "ok": sum(1 for r in rows if r.state == "ok"),
            "silent": sum(1 for r in rows if r.state == "silent"), "never": sum(1 for r in rows if r.state == "never")}


@app.get("/not-reporting", response_class=HTMLResponse)
def not_reporting(request: Request, db: Session = Depends(get_db)):
    """Domains (and customers) whose DMARC reports have stopped arriving or never started."""
    s = request.state.settings
    qp = request.query_params
    scope = access.domain_scope(request, db)
    cust_scope = access.customer_scope(request)
    days = qp.get("days", "")
    days = min(max(int(days), 1), 90) if days.isdigit() else (s.alert_no_report_days or 3)
    rows = stats.reporting_status(db, s, scope=scope, silent_days=days)
    customers = list(db.scalars(select(Customer).order_by(Customer.name)))
    if cust_scope is not None:
        customers = [c for c in customers if c.id in cust_scope]
    customer = None
    cid = qp.get("customer", "")
    if cid.isdigit():
        customer = next((c for c in customers if c.id == int(cid)), None)
    if customer is not None:
        rows = [r for r in rows if r.domain.customer_id == customer.id]
    show_all = qp.get("show") == "all"
    order = {"never": 0, "silent": 1, "ok": 2}
    rows.sort(key=lambda r: (order[r.state], -(r.days_silent or 0), r.domain.name))
    by_customer: dict = {}
    for r in rows:
        c = by_customer.setdefault(r.domain.customer_id, {"customer": r.domain.customer, "total": 0, "silent": 0, "never": 0,
                                                            "rows": []})
        c["total"] += 1
        if r.state != "ok":
            c[r.state] += 1
            c["rows"].append(r)
    cust_rows = sorted((c for c in by_customer.values() if c["silent"] or c["never"]),
                       key=lambda c: (-(c["silent"] + c["never"]) / c["total"], (c["customer"].name if c["customer"] else "~")))
    counts = {k: sum(1 for r in rows if r.state == k) for k in ("ok", "silent", "never")}
    return render(
        request, "not_reporting.html", rows=rows if show_all else [r for r in rows if r.state != "ok"],
        counts=counts, total=len(rows), cust_rows=cust_rows, customers=customers, customer=customer,
        days=days, show_all=show_all,
        customers_affected=sum(1 for c in cust_rows if c["customer"] is not None),
    )


@app.get("/domains/{name}", response_class=HTMLResponse)
def domain_detail(name: str, request: Request, db: Session = Depends(get_db)):
    dom = db.scalar(select(Domain).where(Domain.name == name.lower()))
    if dom is None:
        raise HTTPException(404, "Unknown domain")
    access.check_domain_allowed(request, db, dom)
    rkey, since = _range(request)
    ids = [dom.id]
    latest = db.scalar(select(Report).where(Report.domain_id == dom.id).order_by(Report.date_end.desc()).limit(1))
    sources = stats.source_table(db, since, ids)
    infos, services = senders.for_sources(db, sources, since, ids, integrations.LOOKUP)
    return render(
        request,
        "domain.html",
        range=rkey,
        domain=dom,
        mon_dmarc=dom.monitors("dmarc", request.state.settings),
        mon_tls=dom.monitors("tlsrpt", request.state.settings),
        flash=request.query_params.get("msg"),
        latest=latest,
        totals=stats.totals(db, since, ids),
        relayed=stats.relayed_totals(db, since, ids),
        chart=volume_chart(stats.daily_series(db, since, ids)),
        sources=sources,
        infos=infos,
        services=services,
        reporters=stats.reporter_table(db, since, ids),
        reports=stats.recent_reports(db, dom.id, since, limit=15),
        tls_total=stats.tls_totals(db, since, ids),
        tls_chart=volume_chart(stats.tls_daily(db, since, ids)),
        tls_failures=stats.tls_failures(db, since, ids),
        tls_reporters=stats.tls_reporters(db, since, ids),
        tls_policy_types=stats.tls_policy_types(db, dom.id),
        customers=list(db.scalars(select(Customer).order_by(Customer.name))),
        dkim_selectors=dkim_learn.for_domain(db, dom),
    )


@app.get("/reports/{rid}", response_class=HTMLResponse)
def report_detail(rid: int, request: Request, db: Session = Depends(get_db)):
    rep = db.get(Report, rid)
    if rep is None:
        raise HTTPException(404, "Unknown report")
    access.check_domain_allowed(request, db, rep.domain)
    records = sorted(rep.records, key=lambda r: -r.count)
    return render(request, "report.html", report=rep, records=records)


@app.get("/ingest", response_class=HTMLResponse)
def ingest_page(request: Request, db: Session = Depends(get_db)):
    msgs = list(db.scalars(select(IncomingMessage).options(defer(IncomingMessage.raw))
                           .order_by(IncomingMessage.id.desc()).limit(200)))
    ids = [m.id for m in msgs]
    raw_ids = set(db.scalars(select(IncomingMessage.id).where(IncomingMessage.id.in_(ids or [-1]),
                                                              IncomingMessage.raw.is_not(None))))
    return render(
        request,
        "ingest.html",
        messages=msgs,
        raw_ids=raw_ids,
        smtp_port=config.SMTP_PUBLIC_PORT,
        flash=request.query_params.get("msg"),
    )


@app.post("/ingest/upload")
async def upload(files: list[UploadFile], db: Session = Depends(get_db)):
    found = new = 0
    for f in files:
        data = await f.read()
        if not data:
            continue
        inc = ingest_upload(db, data, f.filename)
        found += inc.reports_found
        new += inc.reports_new
    return RedirectResponse(f"/ingest?msg=Uploaded: {found} reports found, {new} new", status_code=303)


@app.get("/ingest/{mid}/raw")
def raw_message(mid: int, request: Request, db: Session = Depends(get_db)):
    me = access.current_user(request)
    if me is None or not me.has_role("admin"):  # raw email can hold personal information
        raise HTTPException(403)
    msg = db.get(IncomingMessage, mid)
    if msg is None or msg.raw is None:
        raise HTTPException(404)
    ext = "eml" if msg.source == "smtp" else "bin"
    return Response(
        msg.raw,
        media_type="application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="message-{mid}.{ext}"'},
    )


# ------------------------------------------------------------------ record tools

TAG_HELP = {
    "v": "Version. Always DMARC1.",
    "p": "Policy for the domain: none (monitor), quarantine (spam folder) or reject.",
    "sp": "Policy for subdomains. Defaults to p.",
    "np": "Policy for subdomains that do not exist (DMARCbis). Defaults to sp.",
    "pct": "Percentage of failing mail the policy applies to. Default 100.",
    "t": "Testing mode (DMARCbis): y means apply one step softer than the policy.",
    "rua": "Where aggregate (daily summary) reports are sent.",
    "ruf": "Where failure (per-message) reports are sent.",
    "adkim": "DKIM alignment: r relaxed (subdomains match), s strict (exact match).",
    "aspf": "SPF alignment: r relaxed, s strict.",
    "fo": "When to send failure reports: 0 all fail, 1 any fail, d DKIM fail, s SPF fail.",
    "rf": "Failure report format. afrf.",
    "ri": "Requested aggregate report interval in seconds. Default 86400 (daily).",
    "psd": "Public suffix domain flag (DMARCbis).",
}


@app.get("/tools/check", response_class=HTMLResponse)
def check_page(request: Request, domain: str = "", db: Session = Depends(get_db)):
    result = check_domain(domain) if domain.strip() else None
    monitored = None
    gen_link = None
    if result:
        monitored = db.scalar(select(Domain).where(Domain.name == result.domain))
        q = {"domain": result.domain}
        if result.parsed and not result.inherited:
            q.update({k: v for k, v in result.parsed.tags.items() if k in TAG_ORDER and k != "v"})
        from urllib.parse import urlencode
        gen_link = "/tools/generate?" + urlencode(q)
    return render(request, "check.html", domain=domain, result=result, monitored=monitored,
                  gen_link=gen_link, tag_help=TAG_HELP)


@app.get("/tools/generate", response_class=HTMLResponse)
def generate_page(request: Request):
    values = {k: v for k, v in request.query_params.items() if k in TAG_ORDER or k == "domain"}
    st = request.state.settings
    if "rua" not in values and st.dmarc_address:
        values["rua"] = "mailto:" + st.dmarc_address
    values.setdefault("p", "none")
    values["domain"] = normalise_domain(values.get("domain", ""))
    return render(request, "generate.html", v=values, record=build_record(values), tag_help=TAG_HELP)


@app.get("/tools/tlsrpt/check", response_class=HTMLResponse)
def tlsrpt_check_page(request: Request, domain: str = ""):
    result = tlsrpt_record.check_domain(domain) if domain.strip() else None
    gen_link = None
    if result:
        from urllib.parse import urlencode

        q = {"domain": result.domain}
        if result.parsed and result.parsed.tags.get("rua"):
            q["rua"] = result.parsed.tags["rua"]
        gen_link = "/tools/tlsrpt/generate?" + urlencode(q)
    return render(request, "tlsrpt_check.html", domain=domain, result=result, gen_link=gen_link)


@app.get("/tools/tlsrpt/generate", response_class=HTMLResponse)
def tlsrpt_generate_page(request: Request, domain: str = "", rua: str = ""):
    st = request.state.settings
    if not rua and st.tlsrpt_address:
        rua = "mailto:" + st.tlsrpt_address
    domain = normalise_domain(domain)
    return render(request, "tlsrpt_generate.html", domain=domain, rua=rua,
                  record=tlsrpt_record.build_record(rua))


# ------------------------------------------------------------------ JSON API

@app.get("/api/check-tlsrpt/{domain}")
def api_check_tlsrpt(domain: str):
    r = tlsrpt_record.check_domain(domain)
    return {
        "domain": r.domain,
        "status": r.status,
        "record_name": r.record_name,
        "records": r.records,
        "rua": r.parsed.uris if r.parsed else [],
        "mta_sts": r.mta_sts,
        "findings": [{"level": f.level, "message": f.message} for f in r.all_findings],
        "error": r.error,
    }

@app.get("/api/check/{domain}")
def api_check(domain: str):
    r = check_domain(domain)
    return {
        "domain": r.domain,
        "status": r.status,
        "record_name": r.record_name,
        "found_at": r.found_at,
        "inherited": r.inherited,
        "records": r.records,
        "tags": r.parsed.tags if r.parsed else {},
        "findings": [{"level": f.level, "message": f.message} for f in r.all_findings],
        "external_authorisation": [{"domain": d, "authorised": ok} for d, ok in r.external],
        "spf": r.spf,
        "error": r.error,
    }


@app.get("/api/domains")
def api_domains(request: Request, db: Session = Depends(get_db)):
    rkey, since = _range(request)
    scope = access.domain_scope(request, db)
    tls = stats.tls_by_domain(db, since)
    return {
        "range": rkey,
        "domains": [
            {
                "domain": r.domain.name,
                "customer": r.domain.customer.name if r.domain.customer else None,
                "policy": r.policy,
                "last_report": r.last_report.isoformat() if r.last_report else None,
                **r.totals.as_dict(),
                "tls": tls.get(r.domain.id, stats.TlsTotals()).as_dict(),
            }
            for r in stats.domain_table(db, since, scope)
        ],
    }


@app.get("/api/domains/{name}")
def api_domain(name: str, request: Request, db: Session = Depends(get_db)):
    dom = db.scalar(select(Domain).where(Domain.name == name.lower()))
    if dom is None:
        raise HTTPException(404)
    access.check_domain_allowed(request, db, dom)
    rkey, since = _range(request)
    ids = [dom.id]
    return {
        "domain": dom.name,
        "range": rkey,
        "totals": stats.totals(db, since, ids).as_dict(),
        "daily": [
            {"date": p.day.isoformat(), "pass": p.passed, "fail": p.failed}
            for p in stats.daily_series(db, since, ids)
        ],
        "tls": {
            "totals": stats.tls_totals(db, since, ids).as_dict(),
            "daily": [{"date": p.day.isoformat(), "success": p.passed, "failure": p.failed}
                      for p in stats.tls_daily(db, since, ids)],
            "failures": [vars(f) for f in stats.tls_failures(db, since, ids)],
        },
        "sources": [
            {"source_ip": s.source_ip, "reporters": s.reporters, "header_from": s.header_froms, **s.totals.as_dict()}
            for s in stats.source_table(db, since, ids)
        ],
    }


@app.get("/api/customers")
def api_customers(request: Request, db: Session = Depends(get_db)):
    rkey, since = _range(request)
    rows = stats.domain_table(db, since, access.domain_scope(request, db))
    return {
        "range": rkey,
        "customers": [
            {
                "customer": c.name if c else None,
                "domains": [m.domain.name for m in members],
                **t.as_dict(),
            }
            for c, t, members in stats.customer_groups(db, rows)
        ],
    }


@app.get("/healthz", include_in_schema=False)
def healthz(db: Session = Depends(get_db)):
    db.execute(select(1))
    return {"ok": True}


from . import (  # noqa: E402
    hygiene,
    integrations,
    routes_admin,
    routes_alerts,
    routes_customers,
    routes_tools,
    routes_users,
    saml,
    summary,
)

app.include_router(routes_admin.router)
app.include_router(routes_customers.router)
app.include_router(routes_users.router)
app.include_router(saml.router)
app.include_router(integrations.router)
app.include_router(routes_tools.router)
app.include_router(routes_alerts.router)
app.include_router(summary.router)
app.include_router(hygiene.router)
