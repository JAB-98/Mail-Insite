"""SMTP TLS Reporting (TLS-RPT, RFC 8460) record parsing, validation, building and lookup.

The record is a TXT at _smtp._tls.<domain>, e.g.
    v=TLSRPTv1; rua=mailto:tlsrpt@example.com,https://reports.example.com/tlsrpt
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from .dmarc_record import DnsError, Finding, is_valid_domain, normalise_domain, txt_lookup

URI_RE = re.compile(r"^(mailto:[^@\s,;]+@[^@\s,;]+\.[^@\s,;]+|https://[^\s,;]+)$", re.I)


@dataclass
class ParsedTlsrpt:
    raw: str
    tags: dict[str, str] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)

    @property
    def valid(self) -> bool:
        return not any(f.level == "error" for f in self.findings)

    @property
    def uris(self) -> list[str]:
        return [u.strip() for u in self.tags.get("rua", "").split(",") if u.strip()]


def parse_record(raw: str) -> ParsedTlsrpt:
    rec = ParsedTlsrpt(raw=raw.strip())
    add = rec.findings.append
    parts = [p.strip() for p in rec.raw.split(";")]
    if parts and parts[-1] == "":
        parts.pop()
    for i, part in enumerate(parts):
        if not part:
            add(Finding("warning", "Empty field (two semicolons in a row)."))
            continue
        if "=" not in part:
            add(Finding("error", f"'{part}' is not a field=value pair."))
            continue
        k, v = (s.strip() for s in part.split("=", 1))
        if i == 0 and k != "v":
            add(Finding("error", "The record must start with v=TLSRPTv1."))
        if k in rec.tags:
            add(Finding("error", f"Field '{k}' appears more than once."))
        if k not in ("v", "rua"):
            add(Finding("info", f"Extension field '{k}' is ignored by senders that do not understand it."))
        rec.tags[k] = v

    if rec.tags.get("v") != "TLSRPTv1":
        add(Finding("error", "v=TLSRPTv1 is missing or wrong (it is case sensitive)."))
    if not rec.tags.get("rua"):
        add(Finding("error", "The required rua= field is missing, so no TLS reports can be sent."))
    else:
        mailto = https = 0
        for u in rec.uris:
            if not URI_RE.match(u):
                if u.lower().startswith("http://"):
                    add(Finding("error", f"'{u}' must use https://, not http://."))
                else:
                    add(Finding("error", f"'{u}' is not a valid mailto: or https:// address."))
            elif u.lower().startswith("mailto:"):
                mailto += 1
            else:
                https += 1
        if rec.valid:
            kinds = " and ".join(x for x in (f"{mailto} email" if mailto else "", f"{https} HTTPS" if https else "") if x)
            add(Finding("ok", f"TLS reports go to {kinds} destination{'s' if mailto + https > 1 else ''}: {', '.join(rec.uris)}."))
    return rec


def normalise_uri(u: str) -> str:
    u = u.strip()
    if re.match(r"^(mailto:|https?://)", u, re.I):
        return u
    return "mailto:" + u if "@" in u else "https://" + u


def build_record(rua: str) -> str:
    uris = [normalise_uri(u) for u in re.split(r"[,;\s]+", rua or "") if u.strip()]
    return "v=TLSRPTv1; rua=" + ",".join(uris) + ";" if uris else "v=TLSRPTv1; rua=;"


@dataclass
class TlsrptCheck:
    domain: str
    record_name: str
    records: list[str] = field(default_factory=list)
    parsed: ParsedTlsrpt | None = None
    findings: list[Finding] = field(default_factory=list)
    mta_sts: list[str] = field(default_factory=list)
    error: str | None = None

    @property
    def all_findings(self) -> list[Finding]:
        return (self.parsed.findings if self.parsed else []) + self.findings

    @property
    def status(self) -> str:
        if self.error:
            return "error"
        if not self.parsed:
            return "missing"
        lv = {f.level for f in self.all_findings}
        return "error" if "error" in lv else "warning" if "warning" in lv else "ok"


def check_domain(domain: str, lookup=txt_lookup) -> TlsrptCheck:
    domain = normalise_domain(domain)
    if domain.startswith("_smtp._tls."):
        domain = domain[len("_smtp._tls."):]
    res = TlsrptCheck(domain=domain, record_name=f"_smtp._tls.{domain}")
    if not is_valid_domain(domain):
        res.error = f"'{domain}' does not look like a domain name."
        return res
    try:
        txts = lookup(res.record_name) or []
        res.mta_sts = [t for t in (lookup(f"_mta-sts.{domain}") or []) if t.strip().lower().startswith("v=stsv1")]
    except DnsError as exc:
        res.error = str(exc)
        return res
    res.records = [t for t in txts if t.strip().lower().startswith("v=tlsrptv1")]
    if not res.records:
        res.findings.append(Finding("error", f"No TLS-RPT record at {res.record_name}. Use the generator to create one."))
    else:
        if len(res.records) > 1:
            res.findings.append(Finding("error", f"{len(res.records)} TLS-RPT records found. Senders ignore TLS-RPT when there is more than one."))
        res.parsed = parse_record(res.records[0])
    if res.mta_sts:
        res.findings.append(Finding("ok", "MTA-STS is published, so TLS reports will cover policy failures too."))
    else:
        res.findings.append(Finding("info", "No MTA-STS record (_mta-sts TXT). TLS-RPT is most useful alongside MTA-STS or DANE."))
    return res
