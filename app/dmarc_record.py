"""DMARC DNS record parsing, validation, building and live lookup.

Follows RFC 7489, plus the DMARCbis tags (np, psd, t) and DNS tree walk where
they help. Lookups use the system resolver unless DNS_RESOLVERS is set.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field

VALID_POLICIES = ("none", "quarantine", "reject")
KNOWN_TAGS = {"v", "p", "sp", "np", "adkim", "aspf", "pct", "fo", "rf", "ri", "rua", "ruf", "psd", "t"}
TAG_ORDER = ["v", "p", "sp", "np", "pct", "t", "rua", "ruf", "adkim", "aspf", "fo", "rf", "ri", "psd"]
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?!-)([a-z0-9-]{1,63}(?<!-)\.)+[a-z]{2,63}$", re.I)


@dataclass
class Finding:
    level: str  # error | warning | info | ok
    message: str


@dataclass
class ParsedRecord:
    raw: str
    tags: dict[str, str] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)

    @property
    def valid(self) -> bool:
        return not any(f.level == "error" for f in self.findings)

    def uris(self, tag: str) -> list[str]:
        return [u.strip() for u in self.tags.get(tag, "").split(",") if u.strip()]

    def report_domains(self, tag: str) -> list[str]:
        out = []
        for u in self.uris(tag):
            m = re.match(r"^mailto:[^@]+@([^!\s]+)", u, re.I)
            if m:
                out.append(m.group(1).lower().rstrip("."))
        return out


def normalise_domain(value: str) -> str:
    v = value.strip().lower()
    v = re.sub(r"^[a-z]+://", "", v).split("/")[0].split("@")[-1].rstrip(".")
    if v.startswith("_dmarc."):
        v = v[len("_dmarc."):]
    return v


def is_valid_domain(value: str) -> bool:
    return bool(DOMAIN_RE.match(value))


def parse_record(raw: str) -> ParsedRecord:
    rec = ParsedRecord(raw=raw.strip())
    add = rec.findings.append
    parts = [p.strip() for p in rec.raw.split(";")]
    if parts and parts[-1] == "":
        parts.pop()
    for i, part in enumerate(parts):
        if not part:
            add(Finding("warning", "Empty tag (two semicolons in a row)."))
            continue
        if "=" not in part:
            add(Finding("error", f"'{part}' is not a tag=value pair."))
            continue
        k, v = (s.strip() for s in part.split("=", 1))
        k = k.lower()
        if k in rec.tags:
            add(Finding("error", f"Tag '{k}' appears more than once."))
        if i == 0 and k != "v":
            add(Finding("error", "The record must start with v=DMARC1."))
        if k not in KNOWN_TAGS:
            add(Finding("warning", f"Unknown tag '{k}' will be ignored by receivers."))
        rec.tags[k] = v

    t = rec.tags
    if t.get("v") != "DMARC1":
        add(Finding("error", "v=DMARC1 is missing or wrong (it is case sensitive)."))

    p = t.get("p", "").lower()
    if "p" not in t:
        if t.get("rua"):
            add(Finding("warning", "No p= tag. With rua= present receivers treat it as p=none, but p= is required."))
        else:
            add(Finding("error", "The required p= tag is missing."))
    elif p not in VALID_POLICIES:
        add(Finding("error", f"p={t['p']} is not valid. Use none, quarantine or reject."))
    elif p == "none":
        add(Finding("warning", "p=none only monitors. Spoofed mail is still delivered. Move to quarantine, then reject, once legitimate senders pass."))
    elif p == "quarantine":
        add(Finding("info", "p=quarantine sends failing mail to spam. p=reject is the strongest setting."))
    else:
        add(Finding("ok", "p=reject: failing mail is rejected."))

    for tag in ("sp", "np"):
        if tag in t:
            if t[tag].lower() not in VALID_POLICIES:
                add(Finding("error", f"{tag}={t[tag]} is not valid. Use none, quarantine or reject."))
            elif p in ("quarantine", "reject") and t[tag].lower() == "none":
                what = "subdomains" if tag == "sp" else "non-existent subdomains"
                add(Finding("warning", f"{tag}=none leaves {what} unprotected even though p={p}."))

    for tag in ("adkim", "aspf"):
        if tag in t and t[tag].lower() not in ("r", "s"):
            add(Finding("error", f"{tag}={t[tag]} is not valid. Use r (relaxed) or s (strict)."))

    if "pct" in t:
        if not t["pct"].isdigit() or not 0 <= int(t["pct"]) <= 100:
            add(Finding("error", f"pct={t['pct']} must be a whole number from 0 to 100."))
        elif int(t["pct"]) < 100:
            add(Finding("warning", f"pct={t['pct']}: the policy applies to only {t['pct']}% of failing mail. (DMARCbis replaces pct with t=y/n.)"))

    if "t" in t and t["t"].lower() not in ("y", "n"):
        add(Finding("error", f"t={t['t']} is not valid. Use y or n."))
    if "psd" in t and t["psd"].lower() not in ("y", "n", "u"):
        add(Finding("error", f"psd={t['psd']} is not valid. Use y, n or u."))

    if "fo" in t:
        opts = [o.strip() for o in t["fo"].split(":")]
        bad = [o for o in opts if o not in ("0", "1", "d", "s")]
        if bad:
            add(Finding("error", f"fo={t['fo']} has invalid options ({', '.join(bad)}). Use 0, 1, d, s separated by colons."))
    if "rf" in t and t["rf"].lower() not in ("afrf", "iodef"):
        add(Finding("warning", f"rf={t['rf']} is unusual. afrf is the standard value."))
    if "ri" in t and not t["ri"].isdigit():
        add(Finding("error", f"ri={t['ri']} must be a number of seconds."))

    for tag in ("rua", "ruf"):
        for u in rec.uris(tag):
            if not re.match(r"^mailto:[^@\s]+@[^@\s!]+(![0-9]+[kmgt]?)?$", u, re.I):
                add(Finding("error", f"{tag} address '{u}' is not a valid mailto: URI."))
    if not t.get("rua"):
        add(Finding("warning", "No rua= address, so you will not receive aggregate reports."))
    else:
        add(Finding("ok", f"Aggregate reports go to {', '.join(rec.uris('rua'))}."))
    if t.get("ruf"):
        add(Finding("info", "ruf= requests failure reports. Few providers send them, and they can contain personal data."))
    return rec


def normalise_uri(u: str) -> str:
    u = u.strip()
    return u if u.lower().startswith("mailto:") else "mailto:" + u


def build_record(values: dict[str, str]) -> str:
    """Build a record from form values, omitting defaults and empty fields."""
    defaults = {"adkim": "r", "aspf": "r", "pct": "100", "fo": "0", "rf": "afrf", "ri": "86400"}
    parts = ["v=DMARC1"]
    for tag in TAG_ORDER[1:]:
        v = (values.get(tag) or "").strip()
        if not v or defaults.get(tag) == v:
            continue
        if tag in ("rua", "ruf"):
            v = ",".join(normalise_uri(u) for u in v.replace(";", ",").split(",") if u.strip())
        parts.append(f"{tag}={v}")
    return "; ".join(parts) + ";"


# ------------------------------------------------------------------ DNS

class DnsError(Exception):
    pass


def _resolver():
    import dns.resolver

    r = dns.resolver.Resolver()
    servers = [s.strip() for s in os.environ.get("DNS_RESOLVERS", "").split(",") if s.strip()]
    if servers:
        r.nameservers = servers
    r.lifetime = 6
    return r


def txt_lookup(name: str) -> list[str] | None:
    """TXT strings at name. None = name does not exist / no TXT. Raises DnsError on failure."""
    import dns.exception
    import dns.resolver

    try:
        ans = _resolver().resolve(name, "TXT")
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return None
    except dns.exception.DNSException as exc:
        raise DnsError(f"DNS lookup for {name} failed: {exc.__class__.__name__}") from exc
    return [b"".join(r.strings).decode("utf-8", "replace") for r in ans]


def dns_lookup(name: str, rtype: str) -> list[str] | None:
    """Generic lookup returning text values (MX as 'pref host'). None = no such record."""
    import dns.exception
    import dns.resolver

    try:
        ans = _resolver().resolve(name, rtype)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return None
    except dns.exception.DNSException as exc:
        raise DnsError(f"DNS lookup for {name} failed: {exc.__class__.__name__}") from exc
    if rtype == "TXT":
        return [b"".join(r.strings).decode("utf-8", "replace") for r in ans]
    return [r.to_text().rstrip(".").lower() for r in ans]


@dataclass
class CheckResult:
    domain: str
    record_name: str
    found_at: str | None = None  # domain whose _dmarc record applies
    inherited: bool = False
    records: list[str] = field(default_factory=list)
    parsed: ParsedRecord | None = None
    findings: list[Finding] = field(default_factory=list)
    external: list[tuple[str, bool | None]] = field(default_factory=list)  # (rua domain, authorised?)
    spf: list[str] = field(default_factory=list)
    error: str | None = None

    @property
    def status(self) -> str:
        if self.error:
            return "error"
        if not self.parsed:
            return "missing"
        lv = {f.level for f in self.all_findings}
        return "error" if "error" in lv else "warning" if "warning" in lv else "ok"

    @property
    def all_findings(self) -> list[Finding]:
        return (self.parsed.findings if self.parsed else []) + self.findings


def _dmarc_records(txts: list[str] | None) -> list[str]:
    return [t for t in (txts or []) if t.strip().lower().startswith("v=dmarc1")]


def check_domain(domain: str, lookup=txt_lookup) -> CheckResult:
    domain = normalise_domain(domain)
    res = CheckResult(domain=domain, record_name=f"_dmarc.{domain}")
    if not is_valid_domain(domain):
        res.error = f"'{domain}' does not look like a domain name."
        return res
    try:
        # Own record first, then walk up the tree (DMARCbis) to find an inherited policy.
        labels = domain.split(".")
        candidates = [".".join(labels[i:]) for i in range(len(labels) - 1)]
        for i, cand in enumerate(candidates):
            recs = _dmarc_records(lookup(f"_dmarc.{cand}"))
            if recs:
                res.found_at, res.inherited, res.records = cand, i > 0, recs
                break
        res.spf = [t for t in (lookup(domain) or []) if t.lower().startswith("v=spf1")]
    except DnsError as exc:
        res.error = str(exc)
        return res

    if not res.records:
        res.findings.append(Finding("error", f"No DMARC record at _dmarc.{domain}. Use the generator to create one."))
    else:
        if len(res.records) > 1:
            res.findings.append(Finding("error", f"{len(res.records)} DMARC records found. Receivers ignore DMARC when there is more than one."))
        res.parsed = parse_record(res.records[0])
        if res.inherited:
            pol = res.parsed.tags.get("sp") or res.parsed.tags.get("p")
            res.findings.append(Finding("info", f"No record of its own. The policy is inherited from {res.found_at} (sp/p = {pol})."))
        # External destination authorisation (RFC 7489 section 7.1)
        owner = res.found_at or domain
        for tag in ("rua", "ruf"):
            for rd in res.parsed.report_domains(tag):
                if rd == owner or rd.endswith("." + owner) or owner.endswith("." + rd):
                    continue
                if any(rd == x for x, _ in res.external):
                    continue
                try:
                    txts = lookup(f"{owner}._report._dmarc.{rd}")
                    ok = bool(_dmarc_records(txts))
                except DnsError:
                    ok = None
                res.external.append((rd, ok))
                if ok is False:
                    res.findings.append(Finding(
                        "error",
                        f"{rd} has not authorised reports for {owner}. Add TXT {owner}._report._dmarc.{rd} \"v=DMARC1;\" or reports will not arrive.",
                    ))
                elif ok:
                    res.findings.append(Finding("ok", f"{rd} accepts reports for {owner}."))

    if not res.spf:
        res.findings.append(Finding("warning", f"No SPF record on {domain}. DMARC can then pass only through DKIM."))
    elif len(res.spf) > 1:
        res.findings.append(Finding("error", "More than one SPF record. SPF will return permerror."))
    return res
