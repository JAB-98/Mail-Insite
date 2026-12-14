"""Scheduled DNS check of every monitored domain, with change history.

Each run stores a snapshot of the mail-related records of every domain (MX,
SPF, DMARC, TLS-RPT, MTA-STS, BIMI and DKIM selectors seen in reports), the
problems found, and one DnsChange row for each record that differs from the
previous successful look-up.
"""
from __future__ import annotations

import logging
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from . import dkim_learn, dns_guide, mail_records
from . import dmarc_record as dr
from .models import DnsChange, DnsSnapshot, Domain
from .settings import Settings, for_domain

log = logging.getLogger("dmarc.dnswatch")
KEEP_SNAPSHOTS = 60


def _selectors(db: Session, domain: Domain, now: datetime | None = None) -> tuple[list[str], list[str], list[str]]:
    """DKIM key names: (in use per its reports, found earlier by probing, to probe)."""
    return dkim_learn.active(db, domain, now), dkim_learn.watched(db, domain), dkim_learn.probe_list(db, domain)


def collect(s: Settings, name: str, selectors: list[str], lookup, watched=(), probes=()) -> tuple[dict, list[dict], str | None]:
    """Look up a domain's records and work out its problems. Returns (records, problems, error).

    DKIM: selectors (in use per the reports) are always recorded and flagged when the key is missing;
    watched selectors are always recorded; probes are recorded only when a key is found. Each is a
    selector name (a key on the domain itself) or a full key name "sel._domainkey.sub.domain"."""
    def keyname(sel: str) -> str:
        return sel if "._domainkey." in sel else f"{sel}._domainkey.{name}"

    selectors, watched, probes = ([keyname(x) for x in lst] for lst in (selectors, watched, probes))
    records: dict[str, list[str]] = {}
    errors: list[str] = []

    def get(qname: str, rtype: str, prefix: str | None = None):
        key = f"{qname} {rtype}"
        try:
            vals = lookup(qname, rtype) or []
        except dr.DnsError as exc:
            errors.append(str(exc))
            return
        if prefix:
            vals = [v for v in vals if v.lower().replace(" ", "").startswith(prefix)]
        if rtype == "MX":
            vals = [v.rstrip(".").lower() for v in vals]
        records[key] = sorted(vals)

    get(name, "MX")
    get(name, "TXT", "v=spf1")
    get(f"_dmarc.{name}", "TXT", "v=dmarc1")
    get(f"_smtp._tls.{name}", "TXT", "v=tlsrptv1")
    get(f"_mta-sts.{name}", "TXT", "v=stsv1")
    get(f"default._bimi.{name}", "TXT", "v=bimi1")
    get(name, "DS")  # DNSSEC: a DS record at the parent zone
    for kn in dict.fromkeys([*selectors, *watched]):
        get(kn, "TXT")
    for kn in probes:
        if kn in selectors or kn in watched:
            continue
        key = f"{kn} TXT"
        try:
            vals = [v for v in (lookup(kn, "TXT") or []) if "p=" in v.replace(" ", "")]
        except dr.DnsError:
            continue  # a probe that fails is not an error of the domain
        if vals:
            records[key] = sorted(vals)
    # SPF is stored under a clearer key
    if f"{name} TXT" in records:
        records[f"{name} SPF"] = records.pop(f"{name} TXT")

    problems: list[dict] = []
    if s.mail_domain:
        for r in dns_guide.customer_records(s, name, lookup, dns_guide.wildcard_present(s, lookup)):
            if not r.required or r.status not in (dns_guide.MISSING, dns_guide.UPDATE):
                continue
            is_dmarc = r.name.startswith("_dmarc.")
            what = "DMARC" if is_dmarc else ("TLS-RPT" if r.name.startswith("_smtp._tls.") else "Delegated reporting")
            text = (f"{what} record missing at {r.name}" if r.status == dns_guide.MISSING
                    else f"{what} record at {r.name} doesn't send reports here")
            problems.append({"key": f"{r.rtype}:{r.name}", "level": "critical" if is_dmarc and r.status == dns_guide.MISSING else "warning",
                             "text": text, "fix": r.value, "status": r.status})
    spf = mail_records.check_spf(name, lookup)
    if not spf.error:
        if spf.status == "missing":
            problems.append({"key": "spf:missing", "level": "warning", "text": f"No SPF record on {name}", "fix": ""})
        else:
            for f in spf.findings:
                if f.level == "error":
                    problems.append({"key": "spf:" + f.message.split(".")[0][:60], "level": "warning",
                                     "text": f"SPF on {name}: {f.message}", "fix": ""})
    for kn in selectors:
        vals = records.get(f"{kn} TXT")
        if vals == []:
            sel, _, sd = kn.partition("._domainkey.")
            problems.append({"key": f"dkim:{sel}" if sd == name else f"dkim:{sel}@{sd}", "level": "warning",
                             "text": f"DKIM selector {sel} is used in reports but has no key at {kn}", "fix": ""})
    return records, problems, ("; ".join(dict.fromkeys(errors)) if errors else None)


def check_domain(db: Session, s: Settings, domain: Domain, lookup, now: datetime | None = None,
                 collected=None) -> tuple[DnsSnapshot, list[DnsChange]]:
    now = now or datetime.now(timezone.utc)
    if collected is None:
        used, watched, probes = _selectors(db, domain, now)
        collected = collect(for_domain(s, domain), domain.name, used, lookup, watched=watched, probes=probes)
    records, problems, error = collected
    prev = db.scalar(select(DnsSnapshot).where(DnsSnapshot.domain_id == domain.id)
                     .order_by(DnsSnapshot.checked_at.desc(), DnsSnapshot.id.desc()).limit(1))
    snap = DnsSnapshot(domain_id=domain.id, checked_at=now, records=records, problems=problems, error=error)
    db.add(snap)
    dkim_learn.record_keys(db, domain, records, now)
    changes = []
    if prev is not None and prev.records is not None:
        for key in sorted(set(prev.records) | set(records)):
            if key not in records or key not in prev.records:
                continue  # not looked up this time or last time (lookup error or new selector)
            if prev.records[key] != records[key]:
                qname, rtype = key.rsplit(" ", 1)
                ch = DnsChange(domain_id=domain.id, detected_at=now, name=qname, rtype=rtype,
                               old=prev.records[key], new=records[key])
                db.add(ch)
                changes.append(ch)
    return snap, changes


def run_all(db: Session, s: Settings, lookup, now: datetime | None = None, only_new: int = 0) -> tuple[int, int]:
    """Check every domain (or, with only_new, up to that many never-checked domains).
    Returns (domains checked, changes found)."""
    q = select(Domain).order_by(Domain.name)
    if only_new:
        q = q.where(Domain.id.not_in(select(DnsSnapshot.domain_id).distinct())).limit(only_new)
    domains = list(db.scalars(q))
    if not domains:
        return 0, 0
    sels = {d.id: _selectors(db, d, now) for d in domains}
    with ThreadPoolExecutor(max_workers=8) as pool:
        scoped = {d.id: for_domain(s, d) for d in domains}
        results = list(pool.map(lambda d: collect(scoped[d.id], d.name, sels[d.id][0], lookup,
                                                  watched=sels[d.id][1], probes=sels[d.id][2]), domains))
    n_changes = 0
    for d, res in zip(domains, results):
        _, changes = check_domain(db, s, d, lookup, now, collected=res)
        n_changes += len(changes)
    db.commit()
    prune(db)
    return len(domains), n_changes


def prune(db: Session) -> None:
    for (domain_id,) in db.execute(select(DnsSnapshot.domain_id).group_by(DnsSnapshot.domain_id)
                                   .having(func.count(DnsSnapshot.id) > KEEP_SNAPSHOTS)):
        keep = select(DnsSnapshot.id).where(DnsSnapshot.domain_id == domain_id) \
            .order_by(DnsSnapshot.checked_at.desc()).limit(KEEP_SNAPSHOTS).scalar_subquery()
        db.execute(delete(DnsSnapshot).where(DnsSnapshot.domain_id == domain_id, DnsSnapshot.id.not_in(keep)))
    db.commit()


def latest(db: Session, domain_id: int) -> DnsSnapshot | None:
    return db.scalar(select(DnsSnapshot).where(DnsSnapshot.domain_id == domain_id)
                     .order_by(DnsSnapshot.checked_at.desc(), DnsSnapshot.id.desc()).limit(1))
