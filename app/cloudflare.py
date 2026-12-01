"""Cloudflare DNS: detect Cloudflare-hosted zones and create or update the records we need."""
from __future__ import annotations

from dataclasses import dataclass

import httpx

from . import dmarc_record as dr
from .dns_guide import DnsRecord

API = "https://api.cloudflare.com/client/v4"


class CloudflareError(Exception):
    pass


def uses_cloudflare(domain: str, lookup=dr.dns_lookup) -> bool | None:
    """True if the domain's zone is served by Cloudflare name servers; None if DNS can't tell."""
    labels = domain.rstrip(".").split(".")
    for i in range(len(labels) - 1):
        name = ".".join(labels[i:])
        try:
            ns = lookup(name, "NS")
        except dr.DnsError:
            return None
        if ns:
            return any(n.rstrip(".").lower().endswith(".ns.cloudflare.com") for n in ns)
    return False


@dataclass
class Change:
    record: DnsRecord
    action: str  # create | update | ok | skip
    zone_name: str = ""
    zone_id: str = ""
    record_id: str = ""
    old: str = ""
    new: str = ""
    reason: str = ""
    done: bool = False
    error: str = ""


def _unquote(v: str) -> str:
    v = v.strip()
    # Cloudflare may return TXT content wrapped in quotes, sometimes split into several strings.
    if v.startswith('"') and v.endswith('"'):
        v = "".join(part for part in v[1:-1].split('" "'))
    return v


def _txt_prefix(v: str) -> str:
    return _unquote(v).split(";")[0].strip().lower().replace(" ", "")


class Cloudflare:
    def __init__(self, token: str, transport: httpx.BaseTransport | None = None):
        if not token:
            raise CloudflareError("Add a Cloudflare API token under Settings, Integrations (or on the customer).")
        self.client = httpx.Client(base_url=API, headers={"Authorization": f"Bearer {token}"},
                                   timeout=30, transport=transport)
        self._zones: dict[str, tuple[str, str] | None] = {}

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.client.close()

    def _call(self, method: str, path: str, **kw) -> dict:
        try:
            r = self.client.request(method, path, **kw)
        except httpx.HTTPError as exc:
            raise CloudflareError(f"Could not reach Cloudflare: {exc.__class__.__name__}") from exc
        try:
            body = r.json()
        except ValueError:
            body = {}
        if r.status_code >= 400 or not body.get("success", False):
            errs = "; ".join(e.get("message", "") for e in body.get("errors") or []) or f"HTTP {r.status_code}"
            if r.status_code in (401, 403):
                errs = f"Token not allowed ({errs}). It needs Zone:Read and DNS:Edit on this zone."
            raise CloudflareError(errs)
        return body

    def zone_for(self, name: str) -> tuple[str, str] | None:
        """(zone id, zone name) of the Cloudflare zone holding name, walking up the labels."""
        labels = name.rstrip(".").lstrip("*.").split(".")
        for i in range(len(labels) - 1):
            cand = ".".join(labels[i:])
            if cand in self._zones:
                if self._zones[cand]:
                    return self._zones[cand]
                continue
            res = self._call("GET", "/zones", params={"name": cand}).get("result") or []
            self._zones[cand] = (res[0]["id"], res[0]["name"]) if res else None
            if res:
                return self._zones[cand]
        return None

    def records(self, zone_id: str, name: str, rtype: str) -> list[dict]:
        return self._call("GET", f"/zones/{zone_id}/dns_records",
                          params={"name": name, "type": rtype, "per_page": 100}).get("result") or []

    # ---------------------------------------------------------------- planning

    def plan(self, recs: list[DnsRecord]) -> list[Change]:
        changes = []
        for r in recs:
            changes.append(self._plan_one(r))
        return changes

    def _plan_one(self, r: DnsRecord) -> Change:
        if r.value.startswith("<"):
            return Change(r, "skip", reason="Value not known yet; fill it in under Settings.")
        zone = self.zone_for(r.name)
        if zone is None:
            return Change(r, "skip", reason=f"No Cloudflare zone for {r.name} on this token.")
        zid, zname = zone
        existing = self.records(zid, r.name, r.rtype)
        want = r.value
        if r.rtype == "TXT":
            prefix = _txt_prefix(want)
            same = [e for e in existing if _txt_prefix(e.get("content", "")) == prefix]
            if not same:
                return Change(r, "create", zname, zid, new=want)
            cur = _unquote(same[0]["content"])
            if cur == want:
                return Change(r, "ok", zname, zid, same[0]["id"], cur, want)
            return Change(r, "update", zname, zid, same[0]["id"], cur, want)
        if r.rtype == "MX":
            pref, host = want.split(None, 1)
            host = host.rstrip(".").lower()
            for e in existing:
                if e.get("content", "").rstrip(".").lower() == host:
                    return Change(r, "ok", zname, zid, e["id"], f"{e.get('priority')} {e['content']}", want)
            return Change(r, "create", zname, zid, new=want,
                          reason="Other MX records are left alone; remove them yourself if this domain only receives reports.")
        # A / AAAA
        if any(e.get("content") == want and not e.get("proxied") for e in existing):
            e = next(e for e in existing if e.get("content") == want)
            return Change(r, "ok", zname, zid, e["id"], want, want)
        if len(existing) == 1:
            e = existing[0]
            note = "Also turns off the Cloudflare proxy (orange cloud), because SMTP can't pass through it." if e.get("proxied") else ""
            return Change(r, "update", zname, zid, e["id"], e.get("content", ""), want, reason=note)
        if len(existing) > 1:
            return Change(r, "skip", zname, zid, reason=f"{len(existing)} {r.rtype} records exist; fix this one by hand.")
        return Change(r, "create", zname, zid, new=want)

    # ---------------------------------------------------------------- applying

    def apply(self, changes: list[Change]) -> list[Change]:
        for c in changes:
            if c.action not in ("create", "update"):
                continue
            body = self._body(c.record)
            try:
                if c.action == "create":
                    self._call("POST", f"/zones/{c.zone_id}/dns_records", json=body)
                else:
                    self._call("PATCH", f"/zones/{c.zone_id}/dns_records/{c.record_id}", json=body)
                c.done = True
            except CloudflareError as exc:
                c.error = str(exc)
        return changes

    @staticmethod
    def _body(r: DnsRecord) -> dict:
        body: dict = {"type": r.rtype, "name": r.name, "ttl": 1, "comment": "Added by DMARC Monitor"}
        if r.rtype == "MX":
            pref, host = r.value.split(None, 1)
            body.update(content=host.rstrip("."), priority=int(pref))
        elif r.rtype == "TXT":
            body["content"] = f'"{r.value}"'
        else:
            body.update(content=r.value, proxied=False)
        return body
