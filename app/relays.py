"""Relay mode: ignore DMARC failures caused by relaying or forwarding.

Mail that passes through a relay (a gateway such as Mimecast, a smart host, a
forwarding service or a mailing list) often fails DMARC at the final receiver even
though the original sender is legitimate. With relay mode on, failing records are
marked "relayed" and left out of pass rates, failure counts and alerts when:

* the sending IP is in a listed IP address or range, or
* the sender is a listed service (for example "mimecast" or "Proofpoint") or its
  reverse DNS ends with a listed host name suffix (".smtp.example.net"), or
* the receiver says why it overrode DMARC: forwarded, trusted_forwarder or
  mailing_list (when "trust forwarding reasons" is on).

The list is global (Settings) plus each customer's own list. Passing mail is never
touched. Relayed failures stay in the database and are shown separately.
"""
from __future__ import annotations

import ipaddress
import logging
import re
from dataclasses import dataclass, field

from sqlalchemy import delete, exists, select, update
from sqlalchemy.orm import Session

from .models import Customer, Domain, Record, Report, SourceInfo

log = logging.getLogger("dmarc.relays")
FORWARD_REASONS = {"forwarded", "trusted_forwarder", "mailing_list"}


@dataclass
class RelayList:
    nets: list = field(default_factory=list)
    services: set[str] = field(default_factory=set)
    suffixes: list[str] = field(default_factory=list)
    invalid: list[str] = field(default_factory=list)

    def __bool__(self):
        return bool(self.nets or self.services or self.suffixes)

    def merged(self, other: RelayList) -> RelayList:
        return RelayList(self.nets + other.nets, self.services | other.services, self.suffixes + other.suffixes)


def parse(text: str | None) -> RelayList:
    """One entry per line or comma: an IP, a range (CIDR), a service name, or a host name suffix."""
    from .senders import SERVICES

    names = {s.key: s.key for s in SERVICES} | {s.name.lower(): s.key for s in SERVICES}
    names |= {s.name.split(" / ")[0].lower(): s.key for s in SERVICES}
    out = RelayList()
    for raw in re.split(r"[,\n]", text or ""):
        item = raw.split("#", 1)[0].strip().lower()
        if not item:
            continue
        try:
            out.nets.append(ipaddress.ip_network(item, strict=False))
            continue
        except ValueError:
            pass
        if item in names:
            out.services.add(names[item])
        elif re.fullmatch(r"\.?[a-z0-9-]+(\.[a-z0-9-]+)+\.?", item):
            out.suffixes.append("." + item.strip(".") if not item.startswith(".") else item.rstrip("."))
        else:
            out.invalid.append(raw.strip())
    return out


def is_relayed(rec_ip: str, reasons, info: SourceInfo | None, relays: RelayList, use_reasons: bool) -> bool:
    if use_reasons:
        for r in reasons or []:
            if isinstance(r, dict) and str(r.get("type", "")).lower() in FORWARD_REASONS:
                return True
    if not relays:
        return False
    try:
        ip = ipaddress.ip_address(rec_ip)
        if any(ip.version == n.version and ip in n for n in relays.nets):
            return True
    except ValueError:
        pass
    if info is not None:
        if info.service and info.service in relays.services:
            return True
        ptr = (info.ptr or "").lower().rstrip(".")
        if ptr and any(ptr.endswith(sfx) or ptr == sfx.lstrip(".") for sfx in relays.suffixes):
            return True
    return False


def recompute(db: Session, s, domain_ids: list[int] | None = None) -> int:
    """Re-mark failing records (all, or for some domains). Returns how many are marked relayed."""
    clear = update(Record).where(Record.relayed.is_(True))
    if domain_ids is not None:
        clear = clear.where(Record.report_pk.in_(select(Report.id).where(Report.domain_id.in_(domain_ids or [-1]))))
    db.execute(clear.values(relayed=False).execution_options(synchronize_session=False))
    if not s.relay_mode:
        db.commit()
        return 0
    base = parse(s.relay_sources)
    per_customer = {c.id: base.merged(parse(c.relay_sources)) for c in db.scalars(select(Customer))}
    q = (select(Record.id, Record.source_ip, Record.reasons, Domain.customer_id)
         .join(Report, Record.report_pk == Report.id).join(Domain, Report.domain_id == Domain.id)
         .where(Record.dmarc_pass.is_(False)))
    if domain_ids is not None:
        q = q.where(Report.domain_id.in_(domain_ids or [-1]))
    rows = list(db.execute(q))
    infos = {r.ip: r for r in db.scalars(select(SourceInfo).where(SourceInfo.ip.in_({x[1] for x in rows} or {""})))}
    ids = [rid for rid, ip, reasons, cid in rows
           if is_relayed(ip, reasons, infos.get(ip), per_customer.get(cid, base) if cid else base, s.relay_use_reasons)]
    for i in range(0, len(ids), 500):
        db.execute(update(Record).where(Record.id.in_(ids[i:i + 500])).values(relayed=True)
                   .execution_options(synchronize_session=False))
    db.commit()
    db.expire_all()
    return len(ids)


def tidy(db: Session, s, now=None) -> tuple[int, int]:
    """Delete relayed failing records from reports older than relay_keep_days, and reports
    left with no records. Returns (records, reports) deleted. Nothing happens when relay mode
    is off or the setting is 0."""
    from datetime import datetime, timedelta, timezone

    days = s.relay_keep_days or 0
    if not s.relay_mode or days <= 0:
        return 0, 0
    cutoff = (now or datetime.now(timezone.utc)) - timedelta(days=days)
    old = select(Report.id).where(Report.date_end < cutoff)
    n = db.execute(delete(Record).where(Record.relayed.is_(True), Record.report_pk.in_(old))
                   .execution_options(synchronize_session=False)).rowcount or 0
    empty = 0
    if n:
        empty = db.execute(delete(Report).where(Report.date_end < cutoff, ~exists().where(Record.report_pk == Report.id))
                           .execution_options(synchronize_session=False)).rowcount or 0
    db.commit()
    db.expire_all()
    return n, empty
