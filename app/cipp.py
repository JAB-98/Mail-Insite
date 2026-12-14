"""Minimal CIPP API client: tenants, shared mailboxes, mail-enabled groups, and adding aliases.

CIPP (https://cipp.app) manages customer Microsoft 365 tenants through GDAP. Its API is
reached with an Entra app registration made in CIPP (Integrations, CIPP-API), using the
OAuth client credentials flow: the token's scope is api://<client id>/.default and it
comes from the tenant the CIPP instance lives in.

Endpoints used (all under <CIPP API URL>/api/):
  GET  ListTenants
  GET  ListMailboxes?tenantFilter=<tenant>&RecipientTypeDetails=SharedMailbox
  GET  ListGroups?tenantFilter=<tenant>
  POST EditUserAliases  {tenantFilter, id, AddedAliases: "a@x,b@x"}   (mailboxes)
  POST EditGroup        {tenantFilter, groupId, groupType, groupName, AddedAliases: [..]}  (groups)
"""
from __future__ import annotations

import re
import threading
import time
from dataclasses import dataclass, field

import httpx

TOKEN_URL = "https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token"
# Groups that can carry an email alias. Plain security groups have no mailbox.
MAIL_GROUP_TYPES = ("Distribution List", "Mail-Enabled Security", "Microsoft 365")
GUID = re.compile(r"^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$")

_tokens: dict[tuple, tuple[str, float]] = {}
_lock = threading.Lock()


class CIPPError(Exception):
    pass


@dataclass
class Tenant:
    id: str  # customerId (Entra tenant id)
    name: str
    domain: str  # defaultDomainName, used as tenantFilter
    initial_domain: str = ""


@dataclass
class Target:
    """A shared mailbox or a mail-enabled group that an alias can be added to."""
    kind: str  # "mailbox" or "group"
    id: str
    name: str
    address: str
    group_type: str = ""
    aliases: list[str] = field(default_factory=list)

    @property
    def key(self) -> str:
        return f"{self.kind}:{self.id}"

    @property
    def label(self) -> str:
        return "Shared mailbox" if self.kind == "mailbox" else self.group_type


def clean_url(url: str) -> str:
    """CIPP API URL without a trailing /api or slash. Empty if it isn't https."""
    url = (url or "").strip().rstrip("/")
    if url.lower().endswith("/api"):
        url = url[:-4]
    return url if re.match(r"^https://[^/\s]+$", url) else ""


def configured(s) -> bool:
    return bool(s.cipp_url and s.cipp_tenant_id and s.cipp_client_id and s.cipp_client_secret)


def smtp_aliases(addresses) -> list[str]:
    """Secondary SMTP addresses from an EmailAddresses list (smtp:a@x; SMTP: is the primary)."""
    out = []
    for a in addresses or []:
        a = str(a)
        if a.startswith("smtp:"):
            out.append(a[5:].lower())
    return sorted(set(out))


def _rows(body) -> list[dict]:
    if isinstance(body, dict):
        body = body.get("Results", body.get("results", []))
    return [r for r in body if isinstance(r, dict)] if isinstance(body, list) else []


class CIPP:
    def __init__(self, s, transport: httpx.BaseTransport | None = None):
        if not configured(s):
            raise CIPPError("Add the CIPP API URL and app credentials under Settings, Integrations.")
        self.s = s
        self.transport = transport
        self.client = httpx.Client(base_url=s.cipp_url.rstrip("/") + "/api/", timeout=60, transport=transport)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.client.close()

    # ---------------------------------------------------------------- auth

    def _token(self) -> str:
        key = (self.s.cipp_tenant_id, self.s.cipp_client_id, self.s.cipp_client_secret)
        with _lock:
            hit = _tokens.get(key)
            if hit and hit[1] > time.time() + 60:
                return hit[0]
        try:
            with httpx.Client(timeout=30, transport=self.transport) as c:
                r = c.post(TOKEN_URL.format(tenant=self.s.cipp_tenant_id), data={
                    "grant_type": "client_credentials", "client_id": self.s.cipp_client_id,
                    "client_secret": self.s.cipp_client_secret, "scope": f"api://{self.s.cipp_client_id}/.default"})
        except httpx.HTTPError as exc:
            raise CIPPError(f"Could not reach Microsoft sign-in: {exc.__class__.__name__}") from exc
        if r.status_code >= 400:
            try:
                code = (r.json().get("error_codes") or [""])[0]
                desc = (r.json().get("error") or "")
            except ValueError:
                code, desc = "", ""
            hint = f" ({desc} AADSTS{code})" if code else (f" ({desc})" if desc else "")
            raise CIPPError(f"Microsoft refused the CIPP app credentials{hint}. Check the tenant ID, client ID and secret.")
        body = r.json()
        tok = body.get("access_token") or ""
        if not tok:
            raise CIPPError("Microsoft sign-in returned no token for the CIPP app.")
        with _lock:
            _tokens[key] = (tok, time.time() + int(body.get("expires_in") or 3600))
        return tok

    def _call(self, method: str, path: str, **kw):
        try:
            r = self.client.request(method, path, headers={"Authorization": f"Bearer {self._token()}"}, **kw)
        except httpx.HTTPError as exc:
            raise CIPPError(f"Could not reach CIPP: {exc.__class__.__name__}") from exc
        if r.status_code in (401, 403):
            raise CIPPError("CIPP refused the request. Check that the API client is enabled in CIPP and has a role that allows this.")
        if r.status_code == 404:
            raise CIPPError("CIPP answered 404. Check the CIPP API URL (the Function App address, not the portal).")
        try:
            body = r.json()
        except ValueError:
            body = None
        if r.status_code >= 400:
            detail = ""
            if isinstance(body, dict):
                detail = str(body.get("Results") or body.get("error") or "")[:300]
            elif isinstance(body, str):
                detail = body[:300]
            raise CIPPError(f"CIPP returned HTTP {r.status_code}" + (f": {detail}" if detail else "."))
        return body

    # ---------------------------------------------------------------- reads

    def tenants(self) -> list[Tenant]:
        out = []
        for t in _rows(self._call("GET", "ListTenants")):
            dom = (t.get("defaultDomainName") or "").strip().lower()
            if not dom or dom == "alltenants":
                continue
            out.append(Tenant(id=str(t.get("customerId") or ""), name=(t.get("displayName") or dom).strip(),
                              domain=dom, initial_domain=(t.get("initialDomainName") or "").strip().lower()))
        return sorted(out, key=lambda t: t.name.lower())

    def shared_mailboxes(self, tenant: str) -> list[Target]:
        rows = _rows(self._call("GET", "ListMailboxes", params={"tenantFilter": tenant,
                                                                "RecipientTypeDetails": "SharedMailbox"}))
        out = []
        for m in rows:
            if (m.get("recipientTypeDetails") or "SharedMailbox") != "SharedMailbox":
                continue
            addr = (m.get("primarySmtpAddress") or m.get("UPN") or "").lower()
            ident = str(m.get("Id") or m.get("id") or m.get("ExternalDirectoryObjectId") or m.get("UPN") or "")
            if ident and addr:
                out.append(Target("mailbox", ident, m.get("displayName") or addr, addr,
                                  aliases=smtp_aliases(m.get("EmailAddresses"))))
        return sorted(out, key=lambda t: t.name.lower())

    def mail_groups(self, tenant: str) -> list[Target]:
        out = []
        for g in _rows(self._call("GET", "ListGroups", params={"tenantFilter": tenant})):
            gtype = g.get("groupType") or ""
            if gtype not in MAIL_GROUP_TYPES or not g.get("mail") or not g.get("id"):
                continue
            out.append(Target("group", str(g["id"]), g.get("displayName") or g["mail"], g["mail"].lower(), gtype,
                              aliases=smtp_aliases(g.get("proxyAddresses"))))
        return sorted(out, key=lambda t: t.name.lower())

    def targets(self, tenant: str) -> list[Target]:
        return self.shared_mailboxes(tenant) + self.mail_groups(tenant)

    # ---------------------------------------------------------------- writes

    def add_aliases(self, tenant: str, target: Target, aliases: list[str]) -> list[str]:
        """Add aliases to a shared mailbox or group. Returns CIPP's result lines."""
        if target.kind == "mailbox":
            body = self._call("POST", "EditUserAliases", json={
                "tenantFilter": tenant, "id": target.id, "AddedAliases": ",".join(aliases)})
        else:
            body = self._call("POST", "EditGroup", json={
                "tenantFilter": tenant, "groupId": target.id, "groupType": target.group_type,
                "groupName": target.name, "AddedAliases": aliases})
        results = body.get("Results", body.get("results")) if isinstance(body, dict) else body
        if isinstance(results, str):
            results = [results]
        lines = [str(x.get("resultText") or x) if isinstance(x, dict) else str(x) for x in (results or [])]
        failed = [x for x in lines if x.lower().startswith(("failed", "error"))]
        if failed:
            raise CIPPError("; ".join(failed)[:500])
        return lines
