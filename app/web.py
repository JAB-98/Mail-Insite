from __future__ import annotations

import base64
import logging
import secrets
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from . import config, stats
from .charts import volume_chart
from . import tlsrpt_record
from .dmarc_record import TAG_ORDER, build_record, check_domain, normalise_domain
from . import db as dbmod
from .db import init_db
from .ingest import get_or_create_domain, ingest_upload
from .models import Customer, Domain, IncomingMessage, Report

BASE = Path(__file__).parent
log = logging.getLogger("dmarc.web")


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    yield


def require_auth(request: Request) -> None:
    if not config.BASIC_AUTH_USER or request.url.path == "/healthz":
        return
    header = request.headers.get("authorization", "")
    if header.lower().startswith("basic "):
        try:
            user, _, pw = base64.b64decode(header[6:]).decode().partition(":")
        except Exception:
            user, pw = "", ""
        if secrets.compare_digest(user, config.BASIC_AUTH_USER) and secrets.compare_digest(
            pw, config.BASIC_AUTH_PASSWORD
        ):
            return
    raise HTTPException(401, headers={"WWW-Authenticate": 'Basic realm="DMARC monitor"'})


app = FastAPI(title="DMARC Monitor", lifespan=lifespan, dependencies=[Depends(require_auth)])
app.mount("/static", StaticFiles(directory=BASE / "static"), name="static")
templates = Jinja2Templates(directory=BASE / "templates")


def get_db():
    with dbmod.SessionLocal() as db:
        yield db


def fmt_pct(v):
    return "–" if v is None else f"{v:.1f}%"


def fmt_int(v):
    return f"{int(v):,}"


def pct_class(v):
    if v is None:
        return "muted"
    if v >= 98:
        return "good"
    if v >= 90:
        return "warn"
    return "bad"


templates.env.filters.update(pct=fmt_pct, num=fmt_int, pct_class=pct_class)
templates.env.globals["RANGES"] = list(stats.RANGES)


def _range(request: Request) -> tuple[str, object]:
    key = request.query_params.get("range", stats.DEFAULT_RANGE)
    if key not in stats.RANGES:
        key = stats.DEFAULT_RANGE
    return key, stats.range_start(key)


def render(request: Request, name: str, **ctx) -> HTMLResponse:
    return templates.TemplateResponse(request, name, ctx)


# ------------------------------------------------------------------ pages

@app.get("/", response_class=HTMLResponse)
def overview(request: Request, db: Session = Depends(get_db)):
    rkey, since = _range(request)
    rows = stats.domain_table(db, since)
    grouped = request.query_params.get("group") == "customer"
    return render(
        request,
        "overview.html",
        range=rkey,
        totals=stats.totals(db, since),
        chart=volume_chart(stats.daily_series(db, since)),
        tls_total=stats.tls_totals(db, since),
        tls=stats.tls_by_domain(db, since),
        rows=rows,
        groups=stats.customer_groups(db, rows) if grouped else None,
        grouped=grouped,
        has_customers=db.scalar(select(func.count(Customer.id))) > 0,
        last_incoming=db.scalar(select(IncomingMessage).order_by(IncomingMessage.id.desc()).limit(1)),
    )


@app.get("/domains/{name}", response_class=HTMLResponse)
def domain_detail(name: str, request: Request, db: Session = Depends(get_db)):
    dom = db.scalar(select(Domain).where(Domain.name == name.lower()))
    if dom is None:
        raise HTTPException(404, "Unknown domain")
    rkey, since = _range(request)
    ids = [dom.id]
    latest = db.scalar(select(Report).where(Report.domain_id == dom.id).order_by(Report.date_end.desc()).limit(1))
    return render(
        request,
        "domain.html",
        range=rkey,
        domain=dom,
        latest=latest,
        totals=stats.totals(db, since, ids),
        chart=volume_chart(stats.daily_series(db, since, ids)),
        sources=stats.source_table(db, since, ids),
        reporters=stats.reporter_table(db, since, ids),
        reports=stats.recent_reports(db, dom.id, since, limit=15),
        tls_total=stats.tls_totals(db, since, ids),
        tls_chart=volume_chart(stats.tls_daily(db, since, ids)),
        tls_failures=stats.tls_failures(db, since, ids),
        tls_reporters=stats.tls_reporters(db, since, ids),
        tls_policy_types=stats.tls_policy_types(db, dom.id),
        customers=list(db.scalars(select(Customer).order_by(Customer.name))),
    )


@app.get("/customers", response_class=HTMLResponse)
def customers_page(request: Request, db: Session = Depends(get_db)):
    return render(
        request,
        "customers.html",
        customers=list(db.scalars(select(Customer).order_by(Customer.name))),
        domains=list(db.scalars(select(Domain).order_by(Domain.name))),
    )


@app.get("/customers/{cid}", response_class=HTMLResponse)
def customer_detail(cid: int, request: Request, db: Session = Depends(get_db)):
    cust = db.get(Customer, cid)
    if cust is None:
        raise HTTPException(404, "Unknown customer")
    rkey, since = _range(request)
    ids = [d.id for d in cust.domains]
    return render(
        request,
        "customer.html",
        range=rkey,
        customer=cust,
        totals=stats.totals(db, since, ids),
        chart=volume_chart(stats.daily_series(db, since, ids)),
        rows=stats.domain_table(db, since, ids),
        sources=stats.source_table(db, since, ids, limit=25),
    )


@app.post("/customers")
def create_customer(name: str = Form(...), db: Session = Depends(get_db)):
    name = name.strip()
    if name and not db.scalar(select(Customer).where(Customer.name == name)):
        db.add(Customer(name=name))
        db.commit()
    return RedirectResponse("/customers", status_code=303)


@app.post("/customers/{cid}/delete")
def delete_customer(cid: int, db: Session = Depends(get_db)):
    cust = db.get(Customer, cid)
    if cust:
        for d in cust.domains:
            d.customer_id = None
        db.delete(cust)
        db.commit()
    return RedirectResponse("/customers", status_code=303)


@app.post("/domains/{name}/customer")
def assign_customer(name: str, customer_id: str = Form(""), next: str = Form("/customers"), db: Session = Depends(get_db)):
    dom = db.scalar(select(Domain).where(Domain.name == name.lower()))
    if dom is None:
        raise HTTPException(404)
    dom.customer_id = int(customer_id) if customer_id else None
    db.commit()
    if not next.startswith("/") or next.startswith("//"):
        next = "/customers"
    return RedirectResponse(next, status_code=303)


@app.post("/domains")
def add_domain(name: str = Form(...), db: Session = Depends(get_db)):
    """Pre-register a domain so it shows up before its first report arrives."""
    name = name.strip().lower()
    if name:
        get_or_create_domain(db, name)
        db.commit()
    return RedirectResponse("/customers", status_code=303)


@app.get("/reports/{rid}", response_class=HTMLResponse)
def report_detail(rid: int, request: Request, db: Session = Depends(get_db)):
    rep = db.get(Report, rid)
    if rep is None:
        raise HTTPException(404, "Unknown report")
    records = sorted(rep.records, key=lambda r: -r.count)
    return render(request, "report.html", report=rep, records=records)


@app.get("/ingest", response_class=HTMLResponse)
def ingest_page(request: Request, db: Session = Depends(get_db)):
    msgs = list(db.scalars(select(IncomingMessage).order_by(IncomingMessage.id.desc()).limit(200)))
    return render(
        request,
        "ingest.html",
        messages=msgs,
        smtp_port=config.SMTP_PORT,
        dmarc_address=config.DMARC_ADDRESS,
        tlsrpt_address=config.TLSRPT_ADDRESS,
        dmarc_local=config.DMARC_LOCAL,
        tlsrpt_local=config.TLSRPT_LOCAL,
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
def raw_message(mid: int, db: Session = Depends(get_db)):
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
    if "rua" not in values and config.DMARC_ADDRESS:
        values["rua"] = "mailto:" + config.DMARC_ADDRESS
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
    if not rua and config.TLSRPT_ADDRESS:
        rua = "mailto:" + config.TLSRPT_ADDRESS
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
            for r in stats.domain_table(db, since)
        ],
    }


@app.get("/api/domains/{name}")
def api_domain(name: str, request: Request, db: Session = Depends(get_db)):
    dom = db.scalar(select(Domain).where(Domain.name == name.lower()))
    if dom is None:
        raise HTTPException(404)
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
    rows = stats.domain_table(db, since)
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
