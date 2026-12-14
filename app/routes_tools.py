"""SPF, DKIM, BIMI and MTA-STS checker pages and JSON endpoints."""
from __future__ import annotations

import re
from dataclasses import asdict

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from . import dkim_learn, integrations, mail_records
from .models import Domain
from .templating import get_db, render

router = APIRouter()


def _lookup(name, rtype):
    return integrations.LOOKUP(name, rtype)


def seen_selectors(db: Session, domain: str) -> list[str]:
    """DKIM selectors known for this domain (from its DMARC reports or found in DNS), most recent first."""
    dom = db.scalar(select(Domain).where(Domain.name == domain))
    if dom is None:
        return []
    return list(dict.fromkeys(k.selector for k in dkim_learn.for_domain(db, dom) if k.signing_domain == domain))


def probe_selectors(db: Session, domain: str) -> list[str]:
    """Selectors to try when checking a domain: its own known ones, then those learned on other domains."""
    dom = db.scalar(select(Domain).where(Domain.name == domain))
    return list(dict.fromkeys([*seen_selectors(db, domain), *dkim_learn.learned_elsewhere(db, dom)]))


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
        result = mail_records.check_dkim(d, sels, _lookup, seen=probe_selectors(db, d))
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
    return _json(mail_records.check_dkim(d, sels, _lookup, seen=probe_selectors(db, d)))


@router.get("/api/check-bimi/{domain}")
def api_bimi(domain: str, selector: str = "default"):
    return _json(mail_records.check_bimi(domain, selector, _lookup))


@router.get("/api/check-mta-sts/{domain}")
def api_mtasts(domain: str):
    return _json(mail_records.check_mtasts(domain, _lookup))


# ------------------------------------------------------------------ generators (SPF, DKIM, BIMI, MTA-STS)

def _snapshot(db: Session, domain: str) -> dict:
    from . import dns_watch

    dom = db.scalar(select(Domain).where(Domain.name == domain))
    snap = dns_watch.latest(db, dom.id) if dom else None
    return (snap.records or {}) if snap else {}


def _seen_services(db: Session, domain: str) -> list:
    """Sending services seen for this domain in the last 90 days of reports (from cached sender info)."""
    from datetime import datetime, timedelta, timezone

    from . import senders, stats

    dom = db.scalar(select(Domain).where(Domain.name == domain))
    if dom is None:
        return []
    since = datetime.now(timezone.utc) - timedelta(days=90)
    sources = stats.source_table(db, since, [dom.id], limit=200)
    if not sources:
        return []
    infos = senders.describe(db, [x.source_ip for x in sources], lookup_missing=False)
    return [g.service for g in senders.group_services(sources, infos) if g.service is not None and g.messages]


SPF_LOOKUP_MECHS = ("include:", "a", "mx", "exists:", "redirect=", "ptr")


def build_spf(mx: bool, a: bool, ips: list[str], includes: list[str], qualifier: str) -> tuple[str, int]:
    parts = ["v=spf1"]
    if mx:
        parts.append("mx")
    if a:
        parts.append("a")
    for ip in ips:
        parts.append(("ip6:" if ":" in ip else "ip4:") + ip)
    parts += [i if i.startswith("include:") else "include:" + i for i in includes]
    parts.append(qualifier if qualifier in ("-all", "~all", "?all") else "-all")
    lookups = sum(1 for p in parts[1:] if p in ("a", "mx") or p.startswith(("include:", "exists:", "redirect=")))
    return " ".join(parts), lookups


def _split(text: str) -> list[str]:
    return [t for t in re.split(r"[\s,]+", text or "") if t]


@router.get("/tools/spf/generate", response_class=HTMLResponse)
def spf_generate(request: Request, db: Session = Depends(get_db)):
    from .dmarc_record import normalise_domain
    from .senders import SERVICES

    qp = request.query_params
    domain = normalise_domain(qp.get("domain", ""))
    providers = [x for x in SERVICES if x.spf.startswith("include:")]
    prefilled = []
    if "built" in qp:
        picked = set(qp.getlist("svc"))
        mx, a = qp.get("mx") == "on", qp.get("a") == "on"
        ips, extra, qual = _split(qp.get("ips", "")), _split(qp.get("includes", "")), qp.get("all", "-all")
    else:  # first visit: start from the live record (last DNS check) and the senders seen in reports
        picked, mx, a, ips, extra, qual = set(), False, False, [], [], "-all"
        current = (_snapshot(db, domain).get(f"{domain} SPF") or [""])[0] if domain else ""
        known = {x.spf.split(":", 1)[1]: x.key for x in providers}
        for tok in current.split()[1:]:
            t = tok.lstrip("+")
            if t in ("mx", "a"):
                mx, a = mx or t == "mx", a or t == "a"
            elif t.startswith(("ip4:", "ip6:")):
                ips.append(t.split(":", 1)[1])
            elif t.startswith("include:"):
                inc = t.split(":", 1)[1]
                (picked.add(known[inc]) if inc in known else extra.append(inc))
            elif t.endswith("all"):
                qual = t if t in ("-all", "~all", "?all") else "-all"
        if domain:
            for svc in _seen_services(db, domain):
                if svc.spf and svc.key not in picked:
                    picked.add(svc.key)
                    prefilled.append(svc.name)
        if not current and not picked:
            mx = True
    includes = [x.spf for x in providers if x.key in picked] + extra
    record, lookups = build_spf(mx, a, ips, includes, qual)
    return render(request, "mail_generate.html", kind="spf", domain=domain, providers=providers, picked=picked, mx=mx, a=a,
                  ips="\n".join(ips), includes="\n".join(extra), qual=qual, record=record, lookups=lookups,
                  prefilled=prefilled)


@router.get("/tools/dkim/generate", response_class=HTMLResponse)
def dkim_generate(request: Request, provider: str = "m365", domain: str = "", tenant: str = "", selector: str = "",
                  key: str = "", keytype: str = "rsa", db: Session = Depends(get_db)):
    from .dmarc_record import normalise_domain

    domain = normalise_domain(domain)
    provider = provider if provider in ("m365", "google", "custom") else "m365"
    seen = seen_selectors(db, domain) if domain else []
    records = []  # (type, name, value)
    if provider == "m365" and domain:
        t = re.sub(r"\.onmicrosoft\.com$", "", tenant.strip().lower()) or "yourtenant"
        dashed = domain.replace(".", "-")
        for sel in ("selector1", "selector2"):
            records.append(("CNAME", f"{sel}._domainkey.{domain}", f"{sel}-{dashed}._domainkey.{t}.onmicrosoft.com"))
    else:
        sel = (selector.strip().lower() or ("google" if provider == "google" else (seen[0] if seen else "default")))
        k = re.sub(r"-----[^-]+-----|\s", "", key)
        if domain and k:
            records.append(("TXT", f"{sel}._domainkey.{domain}", f"v=DKIM1; k={'ed25519' if keytype == 'ed25519' else 'rsa'}; p={k}"))
        selector = sel
    return render(request, "mail_generate.html", kind="dkim", domain=domain, provider=provider, tenant=tenant,
                  selector=selector, key=key, keytype=keytype, records=records, seen=seen)


@router.get("/tools/bimi/generate", response_class=HTMLResponse)
def bimi_generate(request: Request, domain: str = "", logo: str = "", vmc: str = "", selector: str = "default",
                  db: Session = Depends(get_db)):
    from .dmarc_record import normalise_domain

    domain = normalise_domain(domain)
    rec = _snapshot(db, domain) if domain else {}
    if not logo and rec.get(f"default._bimi.{domain} TXT"):
        m = re.search(r"l=([^;\s]+)", rec[f"default._bimi.{domain} TXT"][0])
        logo = m.group(1) if m else ""
    dmarc = " ".join(rec.get(f"_dmarc.{domain} TXT") or [])
    enforced = bool(re.search(r"p\s*=\s*(quarantine|reject)", dmarc, re.I)) if dmarc else None
    record = mail_records.build_bimi(logo or f"https://{domain or 'example.com'}/logo.svg", vmc)
    return render(request, "mail_generate.html", kind="bimi", domain=domain, logo=logo, vmc=vmc,
                  selector=re.sub(r"[^a-z0-9-]", "", selector.lower()) or "default", record=record, enforced=enforced)


@router.get("/tools/mta-sts/generate", response_class=HTMLResponse)
def mtasts_generate(request: Request, domain: str = "", mode: str = "testing", mx: str = "", max_age: int = 604800,
                    db: Session = Depends(get_db)):
    from datetime import datetime, timezone

    from .dmarc_record import normalise_domain

    domain = normalise_domain(domain)
    mode = mode if mode in ("testing", "enforce", "none") else "testing"
    hosts = _split(mx.lower())
    if not hosts and domain:
        hosts = sorted({v.split()[-1].rstrip(".") for v in _snapshot(db, domain).get(f"{domain} MX") or []})
    max_age = max(86400, min(31557600, max_age))
    policy = mail_records.build_mtasts_policy(mode, hosts, max_age)
    rid = datetime.now(timezone.utc).strftime("%Y%m%d%H%M")
    return render(request, "mail_generate.html", kind="mtasts", domain=domain, mode=mode, mx="\n".join(hosts),
                  max_age=max_age, policy=policy, rid=rid)
