"""Identify the service behind a sending IP and suggest how to fix its authentication.

Each IP gets a reverse DNS name (PTR) and its network owner (ASN, through Team
Cymru's public DNS service). Those, plus the DKIM domains seen in reports, are
matched against a list of well-known sending services. Results are cached in
the source_info table and refreshed after 30 days.
"""
from __future__ import annotations

import ipaddress
import logging
import time
from concurrent.futures import ThreadPoolExecutor, wait
from dataclasses import dataclass, field
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from . import dmarc_record as dr
from .models import SourceInfo, utcnow

log = logging.getLogger("dmarc.senders")
REFRESH = timedelta(days=30)


@dataclass(frozen=True)
class Service:
    key: str
    name: str
    ptr: tuple[str, ...] = ()  # reverse DNS suffixes
    asn: tuple[int, ...] = ()
    dkim: tuple[str, ...] = ()  # DKIM signing domain suffixes
    spf: str = ""  # SPF include to add
    dkim_hint: str = ""
    forwarder: bool = False  # mailbox providers that mostly forward or relay


SERVICES: list[Service] = [
    Service("m365", "Microsoft 365", ptr=(".outbound.protection.outlook.com", ".protection.outlook.com"),
            asn=(8075,), dkim=(".onmicrosoft.com",), spf="include:spf.protection.outlook.com",
            dkim_hint="In Microsoft Defender, Email authentication settings, DKIM: publish the two selector CNAMEs and turn on signing for the domain."),
    Service("google", "Google Workspace", ptr=(".google.com", ".googlemail.com"), asn=(15169,),
            dkim=("gappssmtp.com",), spf="include:_spf.google.com",
            dkim_hint="In the Google Admin console, Apps, Gmail, Authenticate email: generate a key, publish google._domainkey and start authentication."),
    Service("mailchimp", "Mailchimp / Mandrill", ptr=(".mcsv.net", ".rsgsv.net", ".mandrillapp.com", ".mcdlv.net"),
            dkim=("mcsv.net", "mandrillapp.com", "mcdlv.net"), spf="include:servers.mcsv.net",
            dkim_hint="Authenticate the domain in Mailchimp (Domains): publish the k2 and k3 _domainkey CNAMEs."),
    Service("sendgrid", "SendGrid", ptr=(".sendgrid.net",), asn=(11377,), dkim=("sendgrid.net",),
            spf="include:sendgrid.net",
            dkim_hint="In SendGrid, Sender Authentication: authenticate the domain and publish its CNAMEs."),
    Service("ses", "Amazon SES", ptr=(".amazonses.com",), dkim=("amazonses.com",), spf="include:amazonses.com",
            dkim_hint="Verify the domain in Amazon SES with Easy DKIM and publish the three CNAMEs. Use a custom MAIL FROM domain for SPF alignment."),
    Service("mailgun", "Mailgun", ptr=(".mailgun.net", ".mailgun.info"), dkim=("mailgun.org", "mailgun.info"),
            spf="include:mailgun.org", dkim_hint="Add the domain in Mailgun and publish its DKIM TXT record."),
    Service("postmark", "Postmark", ptr=(".mtasv.net",), dkim=("mtasv.net", "pm.mtasv.net"), spf="include:spf.mtasv.net",
            dkim_hint="In Postmark, Sender Signatures: verify the domain and publish its DKIM record. Set a custom Return-Path for SPF alignment."),
    Service("sparkpost", "SparkPost", ptr=(".sparkpostmail.com",), dkim=("sparkpostmail.com",), spf="include:sparkpostmail.com",
            dkim_hint="Add a sending domain in SparkPost and publish its DKIM TXT record."),
    Service("brevo", "Brevo (Sendinblue)", ptr=(".sendinblue.com", ".brevo.com", ".sender-sib.com"),
            dkim=("sendinblue.com", "brevo.com"), spf="include:spf.brevo.com",
            dkim_hint="Authenticate the domain in Brevo, Senders and domains, and publish its DKIM records."),
    Service("zoho", "Zoho Mail", ptr=(".zoho.com", ".zohomail.com", ".zoho.eu", ".zoho.com.au"), dkim=("zoho.com",),
            spf="include:zoho.com", dkim_hint="In the Zoho Mail admin console, Domains, Email configuration: add a DKIM selector and publish it."),
    Service("salesforce", "Salesforce", ptr=(".salesforce.com", ".exacttarget.com"), dkim=("salesforce.com", "exacttarget.com"),
            spf="include:_spf.salesforce.com", dkim_hint="In Salesforce Setup, DKIM Keys: create a key for the domain and publish the CNAMEs."),
    Service("hubspot", "HubSpot", ptr=(".hubspotemail.net", ".hubspot.com"), dkim=("hubspotemail.net", "hubspot.com"),
            spf="",
            dkim_hint="Connect the email sending domain in HubSpot settings and publish the DKIM CNAMEs it shows."),
    Service("zendesk", "Zendesk", ptr=(".zendesk.com",), dkim=("zendesk.com", "zdsys.com"), spf="include:mail.zendesk.com",
            dkim_hint="In Zendesk Admin Center, Email, Settings: turn on Digital signatures and publish the two CNAMEs."),
    Service("freshdesk", "Freshdesk", ptr=(".freshdesk.com", ".freshemail.io"), dkim=("freshdesk.com",),
            spf="include:email.freshdesk.com", dkim_hint="In Freshdesk, Email, DKIM: configure the domain and publish the records."),
    Service("constantcontact", "Constant Contact", ptr=(".constantcontact.com", ".roving.com", ".ctctcdn.com"),
            dkim=("constantcontact.com", "ctct.net"), spf="include:spf.constantcontact.com",
            dkim_hint="Turn on self-authentication in Constant Contact and publish its DKIM CNAMEs."),
    Service("mimecast", "Mimecast", ptr=(".mimecast.com", ".mimecast-offshore.com"), dkim=("mimecast.com",),
            spf="the Mimecast include for your region (for example include:au._netblocks.mimecast.com)",
            dkim_hint="Create a DNS authentication (DKIM) definition in Mimecast and publish its TXT record."),
    Service("proofpoint", "Proofpoint", ptr=(".pphosted.com", ".ppe-hosted.com"), dkim=("pphosted.com",),
            spf="the Proofpoint include from your Proofpoint console",
            dkim_hint="Enable DKIM signing for the domain in Proofpoint and publish its key."),
    Service("barracuda", "Barracuda Email Security", ptr=(".barracudanetworks.com", ".ess.barracudanetworks.com"),
            dkim=("barracudanetworks.com",), spf="include:spf.ess.barracudanetworks.com",
            dkim_hint="Turn on DKIM signing for the domain in Barracuda Email Gateway Defense and publish its keys."),
    Service("outlook", "Outlook.com / Hotmail", ptr=(".hotmail.com", ".outlook.com"), forwarder=True),
    Service("yahoo", "Yahoo / AOL", ptr=(".yahoo.com", ".yahoo.net", ".aol.com"), asn=(36646, 34010), forwarder=True),
    Service("icloud", "Apple iCloud Mail", ptr=(".icloud.com", ".me.com", ".apple.com"), asn=(714,), forwarder=True),
]
BY_KEY = {s.key: s for s in SERVICES}


@dataclass
class Info:
    ip: str
    ptr: str | None = None
    asn: int | None = None
    as_name: str | None = None
    country: str | None = None
    service: str | None = None

    @property
    def service_obj(self) -> Service | None:
        return BY_KEY.get(self.service or "")

    @property
    def label(self) -> str:
        svc = self.service_obj
        if svc:
            return svc.name
        if self.as_name:
            return self.as_name.split(",")[0].split(" - ")[-1].strip()[:60]
        return self.ptr or self.ip


def identify(ptr: str | None, asn: int | None, dkim_domains: list[str] | None = None) -> str | None:
    p = (ptr or "").lower().rstrip(".")
    for svc in SERVICES:
        if p and any(p.endswith(suf) or p == suf.lstrip(".") for suf in svc.ptr):
            return svc.key
    for d in dkim_domains or []:
        d = d.lower()
        for svc in SERVICES:
            if any(d == suf.lstrip(".") or d.endswith(suf if suf.startswith(".") else "." + suf) or d == suf for suf in svc.dkim):
                return svc.key
    if asn:
        for svc in SERVICES:
            if asn in svc.asn:
                return svc.key
    return None


# ------------------------------------------------------------------ lookups

def _ptr(ip: str, lookup) -> str | None:
    name = ipaddress.ip_address(ip).reverse_pointer
    try:
        res = lookup(name, "PTR")
    except dr.DnsError:
        return None
    return res[0].rstrip(".").lower() if res else None


def _asn(ip: str, lookup) -> tuple[int | None, str | None, str | None]:
    addr = ipaddress.ip_address(ip)
    if addr.version == 4:
        q = ".".join(reversed(ip.split("."))) + ".origin.asn.cymru.com"
    else:
        q = ".".join(reversed(addr.exploded.replace(":", ""))) + ".origin6.asn.cymru.com"
    try:
        res = lookup(q, "TXT")
        if not res:
            return None, None, None
        parts = [p.strip() for p in res[0].split("|")]
        asn = int(parts[0].split()[0])
        country = parts[2][:2] if len(parts) > 2 and parts[2] else None
        res2 = lookup(f"AS{asn}.asn.cymru.com", "TXT")
        name = res2[0].split("|")[-1].strip() if res2 else None
        return asn, name, country
    except (dr.DnsError, ValueError, IndexError):
        return None, None, None


def lookup_ip(ip: str, lookup=dr.dns_lookup, dkim_domains: list[str] | None = None) -> Info:
    info = Info(ip)
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return info
    info.ptr = _ptr(ip, lookup)
    info.asn, info.as_name, info.country = _asn(ip, lookup)
    info.service = identify(info.ptr, info.asn, dkim_domains)
    return info


def describe(db: Session, ips: list[str], lookup=dr.dns_lookup, lookup_missing: bool = True,
             budget: float = 4.0, dkim_domains: dict[str, list[str]] | None = None) -> dict[str, Info]:
    """Cached info for each IP. Missing or stale IPs are looked up (in parallel, within budget seconds)."""
    ips = list(dict.fromkeys(ips))
    rows = {r.ip: r for r in db.scalars(select(SourceInfo).where(SourceInfo.ip.in_(ips or [""])))}
    out = {ip: Info(ip, r.ptr, r.asn, r.as_name, r.country, r.service) for ip, r in rows.items()}
    stale = utcnow() - REFRESH
    todo = [ip for ip in ips if ip not in rows or _aware(rows[ip].looked_up_at) < stale]
    if lookup_missing and todo:
        start = time.monotonic()
        pool = ThreadPoolExecutor(max_workers=16)
        futs = {pool.submit(lookup_ip, ip, lookup, (dkim_domains or {}).get(ip)): ip for ip in todo}
        done, _ = wait(futs, timeout=max(0.1, budget - (time.monotonic() - start)))
        pool.shutdown(wait=False, cancel_futures=True)
        for f in done:
            info = f.result()
            out[info.ip] = info
            row = rows.get(info.ip) or SourceInfo(ip=info.ip)
            row.ptr, row.asn, row.as_name, row.country, row.service = info.ptr, info.asn, info.as_name, info.country, info.service
            row.looked_up_at = utcnow()
            db.merge(row)
        db.commit()
    for ip in ips:
        out.setdefault(ip, Info(ip))
    # A DKIM domain seen in reports can identify a service the network couldn't
    for ip, info in out.items():
        if not info.service and dkim_domains and dkim_domains.get(ip):
            info.service = identify(None, None, dkim_domains[ip])
    return out


def _aware(d):
    from datetime import timezone

    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


# ------------------------------------------------------------------ grouping and advice

@dataclass
class ServiceRow:
    key: str
    label: str
    service: Service | None
    ips: list[str] = field(default_factory=list)
    messages: int = 0
    dmarc_pass: int = 0
    dkim_pass: int = 0
    spf_pass: int = 0
    header_froms: set[str] = field(default_factory=set)
    hints: list[str] = field(default_factory=list)
    domains: dict = field(default_factory=dict)  # From domain -> stats.FromDomain

    @property
    def domain_rows(self) -> list:
        """From domains for this sender, most mail first."""
        return sorted(self.domains.values(), key=lambda d: (-d.totals.messages, d.name))

    def pct(self, n: int) -> float | None:
        return 100.0 * n / self.messages if self.messages else None

    @property
    def pass_pct(self):
        return self.pct(self.dmarc_pass)

    @property
    def dkim_pct(self):
        return self.pct(self.dkim_pass)

    @property
    def spf_pct(self):
        return self.pct(self.spf_pass)

    @property
    def failing(self) -> int:
        return self.messages - self.dmarc_pass


def group_services(sources, infos: dict[str, Info], by_domain: dict | None = None) -> list[ServiceRow]:
    """Roll source rows (stats.SourceRow) up into one row per service (or network owner).
    by_domain (stats.source_domains) adds the per-From-domain breakdown."""
    from .stats import FromDomain, add_totals

    groups: dict[str, ServiceRow] = {}
    for src in sources:
        info = infos.get(src.source_ip) or Info(src.source_ip)
        key = info.service or (f"as{info.asn}" if info.asn else f"ip:{src.source_ip}")
        row = groups.get(key)
        if row is None:
            row = groups[key] = ServiceRow(key, info.label, info.service_obj)
        t = src.totals
        row.ips.append(src.source_ip)
        row.messages += t.messages
        row.dmarc_pass += t.passed
        row.dkim_pass += t.dkim
        row.spf_pass += t.spf
        row.header_froms.update(src.header_froms)
        for name, fd in ((by_domain or {}).get(src.source_ip) or {}).items():
            agg = row.domains.setdefault(name, FromDomain(name))
            add_totals(agg.totals, fd.totals)
            agg.envelope_froms |= fd.envelope_froms
    for row in groups.values():
        row.hints = advice(row)
    return sorted(groups.values(), key=lambda r: -r.messages)


def advice(row: ServiceRow) -> list[str]:
    if not row.messages or (row.pass_pct or 0) >= 98:
        return []
    svc = row.service
    hints: list[str] = []
    if svc and svc.forwarder:
        return ["Mailbox provider: these are usually forwarded or auto-replied messages. Failures here are expected "
                "when forwarding breaks DKIM, and are not a sign of a misconfigured sender."]
    if svc is None:
        if (row.dkim_pct or 0) < 10 and (row.spf_pct or 0) < 10:
            return ["Not a known sending service and nothing passes. If you don't recognise it, this is likely "
                    "spoofing; a p=quarantine or p=reject policy will stop it. If it's yours (a server, printer or "
                    "app), add its IP to SPF or set up DKIM signing on it."]
        hints.append("Unrecognised sender that partly passes. Check whether it's a service you use, then set up DKIM for it.")
        return hints
    if (row.dkim_pct or 0) < 90 and svc.dkim_hint:
        hints.append(f"DKIM: {svc.dkim_hint}")
    if (row.spf_pct or 0) < 90 and svc.spf:
        hints.append(f"SPF: add {svc.spf} to the SPF record of the sending domain"
                     + (" (only aligns when the service uses your domain as its bounce address)." if svc.key in ("ses", "postmark", "sendgrid", "mailgun", "mailchimp") else "."))
    if not hints:
        hints.append("Some messages fail. These are usually forwarded copies; check the reports for this service's IPs.")
    return hints


def dkim_domains_by_ip(db: Session, since, domain_ids=None) -> dict[str, list[str]]:
    """DKIM signing domains seen per source IP in the period (helps identify services)."""
    from .models import Record, Report

    q = select(Record.source_ip, Record.dkim_results).join(Report)
    if since is not None:  # None: all time
        q = q.where(Report.date_begin >= since)
    if domain_ids is not None:
        q = q.where(Report.domain_id.in_(domain_ids or [-1]))
    out: dict[str, set[str]] = {}
    for ip, results in db.execute(q.limit(20000)):
        for r in results or []:
            d = (r or {}).get("domain") if isinstance(r, dict) else None
            if d:
                out.setdefault(ip, set()).add(str(d).lower())
    return {k: sorted(v) for k, v in out.items()}


def for_sources(db: Session, sources, since, domain_ids, lookup) -> tuple[dict[str, Info], list[ServiceRow]]:
    """Info per source IP plus the per-service summary, for a dashboard page."""
    ips = [x.source_ip for x in sources]
    from .stats import source_domains

    infos = describe(db, ips, lookup, dkim_domains=dkim_domains_by_ip(db, since, domain_ids) if ips else {})
    return infos, group_services(sources, infos, source_domains(db, since, domain_ids, ips))
