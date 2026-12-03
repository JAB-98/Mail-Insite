"""SPF, DKIM, BIMI and MTA-STS record checkers.

Each check_* function takes a DNS lookup function (name, rtype) -> list[str] | None
that raises dmarc_record.DnsError on failure, so tests can use fake zones.
HTTPS fetches (BIMI logo, MTA-STS policy) go through an httpx transport hook.
"""
from __future__ import annotations

import base64
import ipaddress
import re
from dataclasses import dataclass, field

import httpx

from . import dmarc_record as dr
from .dmarc_record import Finding

HTTP_TRANSPORT = None  # replaced in tests
MAX_LOOKUPS = 10
MAX_VOID = 2


def _status(findings: list[Finding], missing: bool = False) -> str:
    if missing:
        return "missing"
    levels = {f.level for f in findings}
    return "error" if "error" in levels else ("warning" if "warning" in levels else "ok")


def _txt(lookup, name: str) -> list[str] | None:
    return lookup(name, "TXT")


class BlockedAddress(httpx.HTTPError):
    """The host resolves to a private, loopback or other non-public address."""


def _public_host(host: str) -> bool:
    """Every address the host resolves to is a public one. The URLs checked here come from
    DNS records anyone can publish, so they must not reach this server's own network."""
    import ipaddress
    import socket

    try:
        infos = socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError):
        return True  # let the request fail with its own error
    for info in infos:
        ip = ipaddress.ip_address(info[4][0].split("%")[0])
        if not ip.is_global:
            return False
    return True


def _http_get(url: str, limit: int = 512 * 1024) -> tuple[int, bytes, str]:
    if HTTP_TRANSPORT is None:
        host = httpx.URL(url).host
        if not host or not _public_host(host):
            raise BlockedAddress(f"{host} is not a public address")
    with httpx.Client(timeout=10, follow_redirects=False, transport=HTTP_TRANSPORT) as c:
        with c.stream("GET", url, headers={"User-Agent": "MailInsite-checker"}) as r:
            body = b""
            for chunk in r.iter_bytes():
                body += chunk
                if len(body) >= limit:
                    break
            return r.status_code, body[:limit], r.headers.get("content-type", "")


# ================================================================== SPF

@dataclass
class SpfNode:
    domain: str
    record: str | None = None
    lookups: int = 0  # lookups this record's own terms cost
    children: list["SpfNode"] = field(default_factory=list)
    ips: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    via: str = ""  # the term that led here


@dataclass
class SpfCheck:
    domain: str
    records: list[str] = field(default_factory=list)
    tree: SpfNode | None = None
    lookups: int = 0
    void_lookups: int = 0
    all_qualifier: str | None = None
    findings: list[Finding] = field(default_factory=list)
    flattened: list[str] = field(default_factory=list)
    error: str | None = None

    @property
    def status(self) -> str:
        return _status(self.findings, missing=not self.records and not self.error)

    def flat_records(self, limit: int = 450) -> list[str]:
        """The resolved IPs as SPF records, split to stay under DNS string limits."""
        terms = [("ip6:" if ":" in ip else "ip4:") + ip for ip in self.flattened]
        out, cur = [], "v=spf1"
        for t in terms:
            if len(cur) + 1 + len(t) > limit:
                out.append(cur)
                cur = "v=spf1"
            cur += " " + t
        out.append(cur + f" {self.all_qualifier or '~'}all")
        return out


TERM = re.compile(r"^([+\-~?]?)([a-z0-9]+)(?:([:=])(.*))?$", re.I)


def _spf_records(lookup, domain) -> list[str]:
    return [t for t in (_txt(lookup, domain) or []) if t.lower().split(" ", 1)[0] == "v=spf1"]


def check_spf(domain: str, lookup=None) -> SpfCheck:
    lookup = lookup or dr.dns_lookup
    domain = dr.normalise_domain(domain)
    res = SpfCheck(domain)
    if not dr.is_valid_domain(domain):
        res.error = "Enter a valid domain name."
        return res
    try:
        res.records = _spf_records(lookup, domain)
    except dr.DnsError as exc:
        res.error = str(exc)
        return res
    f = res.findings
    if not res.records:
        f.append(Finding("error", "No SPF record. Receivers can't tell which servers may send as this domain."))
        return res
    if len(res.records) > 1:
        f.append(Finding("error", "More than one SPF record. That is a permanent error: receivers ignore SPF entirely. Merge them into one."))
    state = {"lookups": 0, "void": 0, "ips": [], "seen": set()}
    res.tree = _walk(domain, res.records[0], lookup, state, depth=0)
    res.lookups, res.void_lookups = state["lookups"], state["void"]
    res.flattened = list(dict.fromkeys(state["ips"]))

    rec = res.records[0]
    terms = rec.split()[1:]
    for t in terms:
        m = TERM.match(t)
        if m and m.group(2).lower() == "all":
            res.all_qualifier = m.group(1) or "+"
    if len(rec) > 450:
        f.append(Finding("warning", f"The record is {len(rec)} characters. Some DNS hosts split or reject long TXT records."))
    if res.lookups > MAX_LOOKUPS:
        f.append(Finding("error", f"{res.lookups} DNS lookups. SPF allows at most {MAX_LOOKUPS}; receivers return a permanent error and SPF fails for every message. Remove unused includes or flatten some of them."))
    elif res.lookups >= 8:
        f.append(Finding("warning", f"{res.lookups} of {MAX_LOOKUPS} DNS lookups used. Adding another service may push it over the limit."))
    else:
        f.append(Finding("ok", f"{res.lookups} of {MAX_LOOKUPS} DNS lookups used."))
    if res.void_lookups > MAX_VOID:
        f.append(Finding("error", f"{res.void_lookups} lookups return nothing (the limit is {MAX_VOID}). Remove includes for domains that no longer publish SPF."))
    q = res.all_qualifier
    if q is None and "redirect=" not in rec.lower():
        f.append(Finding("warning", "No 'all' at the end. Without it, unlisted servers get a neutral result. End the record with ~all or -all."))
    elif q == "+":
        f.append(Finding("error", "'+all' lets every server on the internet send as this domain. Use ~all or -all."))
    elif q == "?":
        f.append(Finding("warning", "'?all' is neutral and gives no protection. Use ~all (soft fail) or -all (fail)."))
    elif q == "~":
        f.append(Finding("ok", "Ends with ~all (soft fail). With DMARC at enforcement this is the usual choice."))
    elif q == "-":
        f.append(Finding("ok", "Ends with -all (fail)."))
    if re.search(r"(^|\s)[+\-~?]?ptr(\s|:|$)", rec, re.I):
        f.append(Finding("warning", "The ptr mechanism is slow, unreliable and deprecated (RFC 7208). Replace it with ip4/ip6 or include."))
    for node in _nodes(res.tree):
        for e in node.errors:
            f.append(Finding("error" if "loop" in e or "syntax" in e.lower() else "warning", f"{node.domain}: {e}"))
    return res


def _nodes(node: SpfNode | None):
    if node is None:
        return
    yield node
    for c in node.children:
        yield from _nodes(c)


def _walk(domain: str, record: str, lookup, state: dict, depth: int, via: str = "") -> SpfNode:
    node = SpfNode(domain, record, via=via)
    if depth > 10:
        node.errors.append("Includes nested too deeply (possible loop).")
        return node
    if domain in state["seen"]:
        node.errors.append("Include loop.")
        return node
    state["seen"].add(domain)
    for t in record.split()[1:]:
        m = TERM.match(t)
        if not m:
            node.errors.append(f"Syntax error in term '{t}'.")
            continue
        mech, value = m.group(2).lower(), (m.group(4) or "")
        target = value.split("/")[0] if value else domain
        if mech in ("ip4", "ip6"):
            try:
                net = ipaddress.ip_network(value, strict=False)
                state["ips"].append(str(net) if net.num_addresses > 1 else str(net.network_address))
            except ValueError:
                node.errors.append(f"Invalid address in '{t}'.")
        elif mech in ("include", "redirect"):
            node.lookups += 1
            state["lookups"] += 1
            try:
                child = _spf_records(lookup, value)
            except dr.DnsError as exc:
                node.children.append(SpfNode(value, None, errors=[str(exc)], via=t))
                continue
            if not child:
                state["void"] += 1
                node.children.append(SpfNode(value, None, errors=["No SPF record here (void lookup)."], via=t))
                continue
            node.children.append(_walk(value, child[0], lookup, state, depth + 1, via=t))
        elif mech in ("a", "mx"):
            node.lookups += 1
            state["lookups"] += 1
            try:
                hosts = [target] if mech == "a" else [h.split()[-1] for h in (lookup(target, "MX") or [])]
                if mech == "mx" and len(hosts) > 10:
                    node.errors.append(f"'{t}' has more than 10 MX hosts.")
                found = False
                for h in hosts[:10]:
                    for rt in ("A", "AAAA"):
                        for ip in lookup(h, rt) or []:
                            state["ips"].append(ip)
                            found = True
                if not found:
                    state["void"] += 1
            except dr.DnsError as exc:
                node.errors.append(str(exc))
        elif mech in ("ptr", "exists"):
            node.lookups += 1
            state["lookups"] += 1
        elif mech in ("all", "exp", "v"):
            continue
        else:
            node.errors.append(f"Unknown term '{t}'.")
    return node


# ================================================================== DKIM

COMMON_SELECTORS = ["default", "selector1", "selector2", "google", "k1", "k2", "k3", "s1", "s2", "dkim", "mail",
                    "smtp", "mx", "mandrill", "mxvault", "pm", "zoho", "zmail", "sig1", "everlytickey1", "everlytickey2",
                    "scph0122", "smtpapi", "sendgrid", "ses", "amazonses", "mailjet", "key1", "key2", "dk", "m1", "fm1",
                    "fm2", "fm3", "protonmail", "protonmail2", "protonmail3", "hs1", "hs2", "cm", "krs"]


@dataclass
class DkimKey:
    selector: str
    name: str
    record: str
    tags: dict[str, str] = field(default_factory=dict)
    key_type: str = "rsa"
    bits: int | None = None
    findings: list[Finding] = field(default_factory=list)

    @property
    def status(self) -> str:
        return _status(self.findings)


@dataclass
class DkimCheck:
    domain: str
    selectors_tried: list[str] = field(default_factory=list)
    keys: list[DkimKey] = field(default_factory=list)
    not_found: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    error: str | None = None

    @property
    def status(self) -> str:
        if self.error:
            return "error"
        if not self.keys:
            return "missing"
        return _status(self.findings + [f for k in self.keys for f in k.findings])


def parse_dkim(record: str) -> dict[str, str]:
    tags = {}
    for part in record.split(";"):
        k, sep, v = part.strip().partition("=")
        if sep:
            tags[k.strip().lower()] = re.sub(r"\s+", "", v)
    return tags


def _dkim_key(selector: str, name: str, record: str) -> DkimKey:
    key = DkimKey(selector, name, record, parse_dkim(record))
    t, f = key.tags, key.findings
    if t.get("v", "DKIM1") != "DKIM1":
        f.append(Finding("error", "v= must be DKIM1."))
    key.key_type = t.get("k", "rsa").lower()
    p = t.get("p")
    if p is None:
        f.append(Finding("error", "No public key (p=)."))
        return key
    if p == "":
        f.append(Finding("info", "The key is revoked (empty p=). Mail signed with this selector fails DKIM."))
        return key
    try:
        der = base64.b64decode(p, validate=True)
    except ValueError:
        f.append(Finding("error", "The public key is not valid base64."))
        return key
    if key.key_type == "ed25519":
        key.bits = 256
        f.append(Finding("ok", "Ed25519 key. Some receivers don't verify Ed25519 yet, so also sign with an RSA key."))
    else:
        try:
            from cryptography.hazmat.primitives.serialization import load_der_public_key

            pub = load_der_public_key(der)
            key.bits = pub.key_size
        except Exception:
            f.append(Finding("error", "The public key can't be read as an RSA key."))
            return key
        if key.bits < 1024:
            f.append(Finding("error", f"{key.bits}-bit key. Receivers treat keys under 1024 bits as invalid. Rotate to 2048 bits."))
        elif key.bits < 2048:
            f.append(Finding("warning", f"{key.bits}-bit key. 2048 bits is the recommended minimum; rotate when you can."))
        else:
            f.append(Finding("ok", f"{key.bits}-bit RSA key."))
    if "y" in t.get("t", "").split(":"):
        f.append(Finding("warning", "Testing mode (t=y): receivers may treat failures as passes. Remove t=y once signing works."))
    if t.get("h") and "sha256" not in t["h"]:
        f.append(Finding("warning", "h= doesn't allow sha256."))
    return key


def check_dkim(domain: str, selectors: list[str] | None = None, lookup=None, seen: list[str] | None = None) -> DkimCheck:
    """Check given selectors, or probe common ones plus those seen in reports."""
    lookup = lookup or dr.dns_lookup
    domain = dr.normalise_domain(domain)
    res = DkimCheck(domain)
    if not dr.is_valid_domain(domain):
        res.error = "Enter a valid domain name."
        return res
    explicit = [s.strip().lower() for s in (selectors or []) if re.match(r"^[A-Za-z0-9._-]{1,63}$", s.strip())]
    sels = explicit or list(dict.fromkeys([*(seen or []), *COMMON_SELECTORS]))
    res.selectors_tried = sels
    from concurrent.futures import ThreadPoolExecutor

    def one(sel):
        name = f"{sel}._domainkey.{domain}"
        try:
            vals = _txt(lookup, name) or []
        except dr.DnsError:
            return sel, name, None
        vals = [v for v in vals if "p=" in v or v.lower().startswith("v=dkim1")]
        return sel, name, vals[0] if vals else None

    with ThreadPoolExecutor(max_workers=12) as pool:
        for sel, name, rec in pool.map(one, sels):
            if rec is None:
                res.not_found.append(sel)
            else:
                res.keys.append(_dkim_key(sel, name, rec))
    if not res.keys:
        res.findings.append(Finding(
            "warning" if not explicit else "error",
            ("No DKIM key at " + ", ".join(explicit) + "." if explicit else
             f"No DKIM key found at {len(sels)} common selectors. DKIM selectors can be any name: look in a "
             "received message's DKIM-Signature header (s=) and enter it above.")))
    return res


# ================================================================== BIMI

@dataclass
class BimiCheck:
    domain: str
    selector: str = "default"
    record: str | None = None
    tags: dict[str, str] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    svg_ok: bool | None = None
    error: str | None = None

    @property
    def status(self) -> str:
        return _status(self.findings, missing=not self.record and not self.error)


def check_bimi(domain: str, selector: str = "default", lookup=None, fetch: bool = True) -> BimiCheck:
    lookup = lookup or dr.dns_lookup
    domain = dr.normalise_domain(domain)
    res = BimiCheck(domain, selector or "default")
    if not dr.is_valid_domain(domain):
        res.error = "Enter a valid domain name."
        return res
    f = res.findings
    try:
        recs = [t for t in (_txt(lookup, f"{res.selector}._bimi.{domain}") or []) if t.lower().startswith("v=bimi1")]
    except dr.DnsError as exc:
        res.error = str(exc)
        return res
    # BIMI needs DMARC at enforcement
    dm = dr.check_domain(domain, lambda n: lookup(n, "TXT"))
    tags = dm.parsed.tags if dm.parsed else {}
    p, pct = tags.get("p", "none"), tags.get("pct", "100")
    if not dm.parsed:
        f.append(Finding("error", "No DMARC record. BIMI needs DMARC with p=quarantine or p=reject."))
    elif p not in ("quarantine", "reject") or pct != "100":
        f.append(Finding("error", f"DMARC is p={p}{'' if pct == '100' else f'; pct={pct}'}. BIMI logos only show with p=quarantine or p=reject at pct=100."))
    else:
        f.append(Finding("ok", f"DMARC is at enforcement (p={p})."))
    if not recs:
        f.append(Finding("error", f"No BIMI record at {res.selector}._bimi.{domain}."))
        return res
    res.record = recs[0]
    res.tags = {k: v for k, v in (parse_dkim(res.record)).items()}
    logo, vmc = res.tags.get("l", ""), res.tags.get("a", "")
    if not logo:
        f.append(Finding("warning", "No logo URL (l=). An empty l= means the domain opts out of BIMI."))
    elif not logo.lower().startswith("https://"):
        f.append(Finding("error", "The logo URL must use https://."))
    elif not logo.lower().endswith(".svg"):
        f.append(Finding("warning", "The logo should be an SVG file (SVG Tiny PS profile)."))
    if not vmc:
        f.append(Finding("warning", "No certificate (a=). Gmail and Apple Mail only show logos backed by a Verified Mark Certificate (VMC) or Common Mark Certificate (CMC)."))
    elif not vmc.lower().startswith("https://"):
        f.append(Finding("error", "The certificate URL (a=) must use https://."))
    else:
        f.append(Finding("ok", "Mark certificate URL present."))
    if fetch and logo.lower().startswith("https://"):
        try:
            code, body, ctype = _http_get(logo)
            if code != 200:
                f.append(Finding("error", f"The logo URL returned HTTP {code}."))
                res.svg_ok = False
            else:
                text = body.decode("utf-8", "replace")
                if "<svg" not in text:
                    f.append(Finding("error", "The logo URL doesn't return an SVG image."))
                    res.svg_ok = False
                elif 'baseProfile="tiny-ps"' not in text and "baseProfile='tiny-ps'" not in text:
                    f.append(Finding("warning", "The SVG isn't declared as SVG Tiny PS (baseProfile=\"tiny-ps\"). Most mailbox providers require that profile."))
                    res.svg_ok = False
                elif "<script" in text.lower():
                    f.append(Finding("error", "The SVG contains a script, which BIMI forbids."))
                    res.svg_ok = False
                else:
                    f.append(Finding("ok", "The logo is an SVG Tiny PS image."))
                    res.svg_ok = True
        except httpx.HTTPError as exc:
            f.append(Finding("warning", f"Couldn't fetch the logo: {exc.__class__.__name__}."))
    return res


def build_bimi(logo: str, vmc: str = "") -> str:
    return f"v=BIMI1; l={logo.strip()}; a={vmc.strip()};" if vmc.strip() else f"v=BIMI1; l={logo.strip()};"


# ================================================================== MTA-STS

@dataclass
class MtaStsCheck:
    domain: str
    record: str | None = None
    record_id: str | None = None
    policy_url: str = ""
    policy_text: str | None = None
    policy: dict = field(default_factory=dict)
    mx_hosts: list[str] = field(default_factory=list)
    tlsrpt: bool = False
    findings: list[Finding] = field(default_factory=list)
    error: str | None = None

    @property
    def status(self) -> str:
        return _status(self.findings, missing=not self.record and not self.error)


def parse_policy(text: str) -> dict:
    out: dict = {"mx": []}
    for line in text.replace("\r\n", "\n").split("\n"):
        k, sep, v = line.partition(":")
        if not sep:
            continue
        k, v = k.strip().lower(), v.strip()
        if k == "mx":
            out["mx"].append(v.lower())
        else:
            out[k] = v
    return out


def mx_matches(host: str, patterns: list[str]) -> bool:
    host = host.lower().rstrip(".")
    for p in patterns:
        p = p.rstrip(".")
        if p.startswith("*."):
            if host.endswith(p[1:]) and host.count(".") == p.count("."):
                return True
        elif host == p:
            return True
    return False


def check_mtasts(domain: str, lookup=None, fetch: bool = True) -> MtaStsCheck:
    lookup = lookup or dr.dns_lookup
    domain = dr.normalise_domain(domain)
    res = MtaStsCheck(domain, policy_url=f"https://mta-sts.{domain}/.well-known/mta-sts.txt")
    if not dr.is_valid_domain(domain):
        res.error = "Enter a valid domain name."
        return res
    f = res.findings
    try:
        recs = [t for t in (_txt(lookup, f"_mta-sts.{domain}") or []) if t.lower().replace(" ", "").startswith("v=stsv1")]
        res.mx_hosts = sorted(h.split()[-1].rstrip(".").lower() for h in (lookup(domain, "MX") or []))
        res.tlsrpt = any(t.lower().startswith("v=tlsrptv1") for t in (_txt(lookup, f"_smtp._tls.{domain}") or []))
    except dr.DnsError as exc:
        res.error = str(exc)
        return res
    if not recs:
        f.append(Finding("error", f"No MTA-STS record at _mta-sts.{domain}. Without MTA-STS, senders fall back to unencrypted delivery if someone tampers with STARTTLS."))
    else:
        if len(recs) > 1:
            f.append(Finding("error", "More than one MTA-STS record. Senders ignore MTA-STS when there are several."))
        res.record = recs[0]
        m = re.search(r"id=([A-Za-z0-9]{1,32})\s*;?", res.record)
        if not m:
            f.append(Finding("error", "The record needs id= with 1 to 32 letters or digits. Change it whenever the policy changes."))
        else:
            res.record_id = m.group(1)
            f.append(Finding("ok", f"Record found (id={res.record_id})."))
    if not res.tlsrpt:
        f.append(Finding("warning", "No TLS-RPT record. Add one so you hear about delivery failures, especially in enforce mode."))
    if not fetch:
        return res
    try:
        code, body, ctype = _http_get(res.policy_url, 64 * 1024)
    except httpx.HTTPError as exc:
        f.append(Finding("error" if res.record else "info", f"Couldn't fetch the policy from {res.policy_url} ({exc.__class__.__name__}). "
                         "The host mta-sts." + domain + " needs a valid HTTPS certificate."))
        return res
    if code != 200:
        f.append(Finding("error" if res.record else "info", f"The policy URL returned HTTP {code} (redirects are not allowed)."))
        return res
    if "text/plain" not in ctype.lower():
        f.append(Finding("warning", f"The policy should be served as text/plain, not {ctype or 'no type'}."))
    res.policy_text = body.decode("utf-8", "replace")
    pol = res.policy = parse_policy(res.policy_text)
    if pol.get("version") != "STSv1":
        f.append(Finding("error", "The policy must start with version: STSv1."))
    mode = pol.get("mode", "")
    if mode not in ("enforce", "testing", "none"):
        f.append(Finding("error", "mode must be enforce, testing or none."))
    elif mode == "testing":
        f.append(Finding("info", "Testing mode: failures are reported (with TLS-RPT) but mail is still delivered. Move to enforce once reports are clean."))
    elif mode == "none":
        f.append(Finding("warning", "mode: none turns MTA-STS off."))
    else:
        f.append(Finding("ok", "Enforce mode."))
    try:
        age = int(pol.get("max_age", ""))
        if age < 86400:
            f.append(Finding("warning", f"max_age {age} is short. Use at least 86400 (a day); 604800 or more is typical."))
        elif age > 31557600:
            f.append(Finding("error", "max_age can't be more than 31557600 (one year)."))
    except ValueError:
        f.append(Finding("error", "max_age is missing or not a number."))
    if not pol["mx"]:
        f.append(Finding("error", "The policy lists no mx: lines."))
    else:
        missing = [h for h in res.mx_hosts if not mx_matches(h, pol["mx"])]
        if missing:
            f.append(Finding("error", "These MX hosts aren't covered by the policy, so mail to them fails in enforce mode: " + ", ".join(missing)))
        elif res.mx_hosts:
            f.append(Finding("ok", "Every MX host matches the policy."))
    return res


def build_mtasts_policy(mode: str, mx: list[str], max_age: int = 604800) -> str:
    lines = ["version: STSv1", f"mode: {mode}", *[f"mx: {m}" for m in mx], f"max_age: {max_age}"]
    return "\r\n".join(lines) + "\r\n"
