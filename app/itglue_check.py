"""Compare each IT Glue-linked customer's Domain Tracker with the domains assigned here.

* new: in IT Glue for the organisation, not assigned to the customer here (it may not exist
  here yet, or belong to another customer);
* missing: assigned to the customer here, no longer in IT Glue.
Domains matching an ignore pattern (global in Settings, or on the customer) are left out.
The result is kept in the settings table so the page and the alert rule can read it without
calling IT Glue again.
"""
from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from fnmatch import fnmatchcase

from sqlalchemy import select
from sqlalchemy.orm import Session

from . import settings as app_settings
from .dmarc_record import is_valid_domain, normalise_domain
from .itglue import ITGlue, ITGlueError
from .models import Customer, Domain

TRANSPORT = None  # swapped in tests


def patterns(text: str | None) -> list[str]:
    """One domain or wildcard (*.onmicrosoft.com) per line or comma."""
    out = []
    for p in (text or "").replace(",", "\n").splitlines():
        p = p.strip().lower().rstrip(".")
        if p and not p.startswith("#"):
            out.append(p)
    return list(dict.fromkeys(out))


def ignored(domain: str, pats: list[str]) -> bool:
    return any(fnmatchcase(domain, p) for p in pats)


def _clean(names) -> list[str]:
    out = []
    for n in names:
        d = normalise_domain(n)
        if d and is_valid_domain(d):
            out.append(d)
    return sorted(set(out))


def compare(db: Session, s, fetch) -> dict:
    """fetch(org_id) -> IT Glue domain names. Returns the stored result shape."""
    custs = list(db.scalars(select(Customer).where(Customer.itglue_org_id.is_not(None)).order_by(Customer.name)))
    owners = {d.name: d.customer for d in db.scalars(select(Domain))}
    with ThreadPoolExecutor(max_workers=6) as pool:
        fetched = dict(zip([c.id for c in custs], pool.map(lambda c: fetch(c.itglue_org_id), custs)))
    glob = patterns(s.itglue_ignore)
    rows = []
    for c in custs:
        pats = glob + patterns(c.itglue_ignore)
        remote = _clean(fetched[c.id])
        here = sorted(d.name for d in c.domains)
        new, missing, skipped = [], [], 0
        for d in remote:
            if d in here:
                continue
            if ignored(d, pats):
                skipped += 1
                continue
            owner = owners.get(d)
            new.append({"domain": d, "owner": owner.name if owner else None, "owner_id": owner.id if owner else None})
        for d in here:
            if d in remote:
                continue
            if ignored(d, pats):
                skipped += 1
                continue
            missing.append(d)
        rows.append({"id": c.id, "name": c.name, "itglue": len(remote), "here": len(here),
                     "new": new, "missing": missing, "ignored": skipped})
    return {"checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "customers": rows, "error": None}


def run(db: Session, s, transport=None) -> dict:
    """Check every linked customer against IT Glue and save the result."""
    if not s.itglue_api_key:
        res = {"checked_at": None, "customers": [], "error": "No IT Glue API key."}
    else:
        try:
            with ITGlue(s.itglue_api_key, s.itglue_region, transport=transport or TRANSPORT) as ig:
                res = compare(db, s, ig.domains)
        except ITGlueError as exc:
            prev = load(s)
            res = {**prev, "error": str(exc), "failed_at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    save(db, res)
    return res


def load(s) -> dict:
    try:
        res = json.loads(s.itglue_check_result or "{}")
    except ValueError:
        res = {}
    res.setdefault("customers", [])
    res.setdefault("checked_at", None)
    res.setdefault("error", None)
    return res


def save(db: Session, res: dict) -> None:
    app_settings.save(db, itglue_check_result=json.dumps(res))


def forget(db: Session, s, cid: int, domains: set[str]) -> None:
    """Drop domains from the stored result after someone acted on them."""
    res = load(s)
    for c in res["customers"]:
        if c["id"] == cid:
            c["new"] = [n for n in c["new"] if n["domain"] not in domains]
            c["missing"] = [d for d in c["missing"] if d not in domains]
    save(db, res)


def open_items(res: dict) -> list[dict]:
    return [c for c in res["customers"] if c["new"] or c["missing"]]
