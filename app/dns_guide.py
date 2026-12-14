"""Works out every DNS record needed for reports to reach this server, and checks them live.

Two sets of records:
* Mail server records (the operator's zone): MX/A/AAAA for the mail domain, the
  reporting-authorisation ("delegate reporting") record, and hygiene records.
* Customer domain records: _dmarc and _smtp._tls TXT records pointing at our
  mailboxes, plus a per-domain authorisation record if the wildcard isn't used.
"""
from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

from . import dmarc_record as dr
from .settings import Settings

OK, UPDATE, MISSING, INFO, UNKNOWN = "ok", "update", "missing", "info", "unknown"


@dataclass
class DnsRecord:
    name: str
    rtype: str
    value: str
    purpose: str
    zone: str  # which zone it goes in
    status: str = UNKNOWN
    current: list[str] = field(default_factory=list)
    note: str = ""
    required: bool = True

    def zone_line(self) -> str:
        val = f'"{self.value}"' if self.rtype == "TXT" else self.value
        return f"{self.name}.\t3600\tIN\t{self.rtype}\t{val}"


def _lookup(name: str, rtype: str, lookup) -> tuple[list[str] | None, str | None]:
    try:
        return lookup(name, rtype), None
    except dr.DnsError as exc:
        return None, str(exc)


def _merge_tag_uri(record: str, tag: str, uri: str) -> str:
    """Add uri to a tag's comma list in a DMARC/TLS-RPT record, keeping everything else."""
    parts = [p.strip() for p in record.strip().rstrip(";").split(";") if p.strip()]
    out, found = [], False
    for p in parts:
        k, _, v = p.partition("=")
        if k.strip().lower() == tag:
            found = True
            uris = [u.strip() for u in v.split(",") if u.strip()]
            if uri.lower() not in [u.lower() for u in uris]:
                uris.append(uri)
            p = f"{tag}={','.join(uris)}"
        out.append(p)
    if not found:
        out.append(f"{tag}={uri}")
    return "; ".join(out) + ";"


def _has_uri(record: str, tag: str, address: str) -> bool:
    m = re.search(rf"(?:^|;)\s*{tag}\s*=([^;]*)", record, re.I)
    # a size limit suffix ("mailto:x@y!10m") still sends reports to the address
    return bool(m) and f"mailto:{address}".lower() in [u.strip().split("!", 1)[0].lower() for u in m.group(1).split(",")]


def _org(domain: str) -> str:
    # Good enough for deciding whether an authorisation record is needed.
    parts = domain.split(".")
    return ".".join(parts[-3:]) if len(parts) > 2 and len(parts[-1]) == 2 and len(parts[-2]) <= 3 else ".".join(parts[-2:])


# ------------------------------------------------------------------ operator records

def server_records(s: Settings, lookup=dr.dns_lookup, check: bool = True) -> list[DnsRecord]:
    m, host = s.mail_domain, s.mx_host
    if not m:
        return []
    recs: list[DnsRecord] = [
        DnsRecord(m, "MX", f"10 {host}.", f"Delivers mail for {m} (both report mailboxes) to this server.", m),
    ]
    if s.public_ipv4:
        recs.append(DnsRecord(host, "A", s.public_ipv4, "Points the mail server name at this server.", m))
    else:
        recs.append(DnsRecord(host, "A", "<this server's public IPv4>", "Points the mail server name at this server. Set the IP in Settings to fill this in.", m))
    if s.public_ipv6:
        recs.append(DnsRecord(host, "AAAA", s.public_ipv6, "IPv6 address of this server.", m, required=False))
    if s.dmarc_enabled:
        recs.append(DnsRecord(f"*._report._dmarc.{m}", "TXT", "v=DMARC1;",
                              "Delegated reporting: authorises reports for any customer domain to be sent here "
                              "(RFC 7489 7.1). Without it, providers drop reports for domains outside "
                              f"{_org(m)}. You can list domains one by one instead (see each customer's DNS guide).", m))
    recs.append(DnsRecord(m, "TXT", "v=spf1 -all", f"{m} only receives mail; tells receivers nothing may send as it.", m, required=False))
    recs.append(DnsRecord(f"_dmarc.{m}", "TXT", "v=DMARC1; p=reject;", f"Blocks spoofing of {m}.", m, required=False))
    if s.tlsrpt_enabled:
        recs.append(DnsRecord(f"_smtp._tls.{m}", "TXT", f"v=TLSRPTv1; rua=mailto:{s.tlsrpt_address};",
                              "Lets senders report TLS problems delivering reports to this server.", m, required=False))
    for other in s.other_report_domains:
        recs.extend(report_domain_records(s, other))
    if check:
        _check_all(recs, lookup)
    return recs


def report_domain_records(s: Settings, d: str) -> list[DnsRecord]:
    """Records for an extra report domain (Settings), in its own zone. Its mail goes to the same
    server as the main mail domain, so it needs no A record or certificate of its own."""
    host = s.mx_host
    recs = [DnsRecord(d, "MX", f"10 {host}.", f"Delivers report mail for {d} to this server.", d)]
    if s.dmarc_enabled:
        recs.append(DnsRecord(f"*._report._dmarc.{d}", "TXT", "v=DMARC1;",
                              f"Delegated reporting: authorises reports for customer domains to be sent to {d}.", d))
    recs.append(DnsRecord(d, "TXT", "v=spf1 -all", f"{d} only receives mail; tells receivers nothing may send as it.", d, required=False))
    recs.append(DnsRecord(f"_dmarc.{d}", "TXT", "v=DMARC1; p=reject;", f"Blocks spoofing of {d}.", d, required=False))
    return recs


# ------------------------------------------------------------------ customer records

def customer_records(s: Settings, domain: str, lookup=dr.dns_lookup, wildcard_ok: bool | None = None) -> list[DnsRecord]:
    """Records the customer must publish for one domain, with live status and merged values."""
    recs: list[DnsRecord] = []
    m = s.mail_domain
    if s.dmarc_enabled and s.dmarc_address:
        name = f"_dmarc.{domain}"
        cur, err = _lookup(name, "TXT", lookup)
        cur = [t for t in (cur or []) if t.lower().startswith("v=dmarc1")]
        uri = f"mailto:{s.dmarc_address}"
        if err:
            rec = DnsRecord(name, "TXT", f"v=DMARC1; p=none; rua={uri};", "", domain, UNKNOWN, note=err)
        elif not cur:
            rec = DnsRecord(name, "TXT", f"v=DMARC1; p=none; rua={uri};", "", domain, MISSING,
                            note="Starts in monitoring mode (p=none). Tighten to quarantine/reject once reports show all legitimate senders pass.")
        elif len(cur) > 1:
            rec = DnsRecord(name, "TXT", _merge_tag_uri(cur[0], "rua", uri), "", domain, UPDATE, cur,
                            note="More than one DMARC record exists. Keep only this one.")
        elif _has_uri(cur[0], "rua", s.dmarc_address):
            rec = DnsRecord(name, "TXT", cur[0], "", domain, OK, cur)
        else:
            rec = DnsRecord(name, "TXT", _merge_tag_uri(cur[0], "rua", uri), "", domain, UPDATE, cur,
                            note="Existing policy kept; our address added to rua.")
        rec.purpose = "DMARC policy. Sends daily aggregate reports to this monitor."
        recs.append(rec)

        if m and _org(domain) != _org(m):
            auth_name = f"{domain}._report._dmarc.{m}"
            cur, err = _lookup(auth_name, "TXT", lookup)
            ok = any(t.lower().startswith("v=dmarc1") for t in cur or [])
            note = ""
            if ok and wildcard_ok:
                note = "Covered by the wildcard record; no separate record needed."
            recs.append(DnsRecord(auth_name, "TXT", "v=DMARC1;",
                                  f"Delegated reporting: lets {m} receive reports for {domain}. Goes in YOUR zone ({m}), not the customer's.",
                                  m, OK if ok else (UNKNOWN if err else MISSING), cur or [], note or (err or ""),
                                  required=not wildcard_ok))

    if s.tlsrpt_enabled and s.tlsrpt_address:
        name = f"_smtp._tls.{domain}"
        cur, err = _lookup(name, "TXT", lookup)
        cur = [t for t in (cur or []) if t.lower().startswith("v=tlsrptv1")]
        uri = f"mailto:{s.tlsrpt_address}"
        if err:
            rec = DnsRecord(name, "TXT", f"v=TLSRPTv1; rua={uri};", "", domain, UNKNOWN, note=err)
        elif not cur:
            rec = DnsRecord(name, "TXT", f"v=TLSRPTv1; rua={uri};", "", domain, MISSING)
        elif len(cur) > 1:
            rec = DnsRecord(name, "TXT", _merge_tag_uri(cur[0], "rua", uri), "", domain, UPDATE, cur,
                            note="More than one TLS-RPT record exists. Keep only this one.")
        elif _has_uri(cur[0], "rua", s.tlsrpt_address):
            rec = DnsRecord(name, "TXT", cur[0], "", domain, OK, cur)
        else:
            rec = DnsRecord(name, "TXT", _merge_tag_uri(cur[0], "rua", uri), "", domain, UPDATE, cur,
                            note="Existing destinations kept; our address added.")
        rec.purpose = "TLS reporting. Sends daily TLS delivery reports to this monitor."
        recs.append(rec)
    return recs


def wildcard_present(s: Settings, lookup=dr.dns_lookup) -> bool:
    if not s.mail_domain:
        return False
    # A wildcard answers for any label; probe with a name that surely has no own record.
    cur, _ = _lookup(f"wildcard-probe.invalid-domain._report._dmarc.{s.mail_domain}", "TXT", lookup)
    return any(t.lower().startswith("v=dmarc1") for t in cur or [])


def customer_guide(s: Settings, domains: list, lookup=dr.dns_lookup) -> tuple[bool, dict[str, list[DnsRecord]]]:
    """domains: names, or Domain objects (then each one's DMARC/TLS-RPT switches apply)."""
    from .settings import for_domain

    pairs = [(d, s) if isinstance(d, str) else (d.name, for_domain(s, d)) for d in domains]
    # A customer can send reports to another report domain, which has its own wildcard record.
    wild = {m: wildcard_present(ds, lookup) for m, ds in {ds.mail_domain: ds for _, ds in pairs}.items()}
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(lambda p: customer_records(p[1], p[0], lookup, wild[p[1].mail_domain]), pairs))
    wildcard = all(wild.values()) if wild else wildcard_present(s, lookup)
    return wildcard, dict(zip([n for n, _ in pairs], results))


def summarise(recs: list[DnsRecord]) -> str:
    st = {r.status for r in recs if r.required}
    if not recs:
        return INFO
    if MISSING in st:
        return MISSING
    if UPDATE in st:
        return UPDATE
    if UNKNOWN in st:
        return UNKNOWN
    return OK


def _check_all(recs: list[DnsRecord], lookup) -> None:
    def one(r: DnsRecord):
        if r.value.startswith("<"):
            r.status = INFO
            return
        cur, err = _lookup(r.name.replace("*", "wildcard-probe"), r.rtype, lookup)
        r.current = cur or []
        if err:
            r.status, r.note = UNKNOWN, err
            return
        want = r.value.rstrip(".").lower()
        norm = [c.rstrip(".").lower().replace('"', "") for c in r.current]
        if r.rtype == "MX":
            hosts = [c.split()[-1] for c in norm]
            r.status = OK if want.split()[-1] in hosts else (UPDATE if hosts else MISSING)
        elif r.rtype == "TXT":
            prefix = want.split(";")[0]
            same = [c for c in norm if c.split(";")[0] == prefix]
            r.status = OK if same else MISSING
            if same and r.name.startswith("_smtp._tls.") and r.value.split("rua=")[-1].rstrip(";").lower() not in same[0]:
                r.status = UPDATE
        else:
            r.status = OK if want in norm else (UPDATE if norm else MISSING)

    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(one, recs))


def zone_file(title: str, recs: list[DnsRecord]) -> str:
    lines = [f"; {title}", "; Generated by DMARC Monitor. Paste into your DNS provider or zone file.", ""]
    zones: dict[str, list[DnsRecord]] = {}
    for r in recs:
        zones.setdefault(r.zone, []).append(r)
    for zone, rs in zones.items():
        lines.append(f"; ---- zone: {zone}")
        for r in rs:
            lines.append(f"; {r.purpose}" + ("" if r.required else " (recommended)"))
            lines.append(("; " if r.value.startswith("<") else "") + r.zone_line())
        lines.append("")
    return "\n".join(lines)
