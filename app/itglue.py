"""Minimal IT Glue API client: organisations and their Domain Tracker entries."""
from __future__ import annotations

from dataclasses import dataclass, field

import httpx

BASES = {
    "us": "https://api.itglue.com",
    "eu": "https://api.eu.itglue.com",
    "au": "https://api.au.itglue.com",
}
PAGE_SIZE = 1000
MAX_PAGES = 50


class ITGlueError(Exception):
    pass


@dataclass
class Org:
    id: str
    name: str
    org_type: str = ""
    status: str = ""
    domains: list[str] = field(default_factory=list)


class ITGlue:
    def __init__(self, api_key: str, region: str = "us", transport: httpx.BaseTransport | None = None):
        if not api_key:
            raise ITGlueError("Add an IT Glue API key under Settings, Integrations.")
        self.client = httpx.Client(
            base_url=BASES.get(region, BASES["us"]),
            headers={"x-api-key": api_key, "Content-Type": "application/vnd.api+json",
                     "Accept": "application/vnd.api+json"},
            timeout=30,
            transport=transport,
        )

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.client.close()

    def _pages(self, path: str, params: dict) -> list[dict]:
        out: list[dict] = []
        for page in range(1, MAX_PAGES + 1):
            try:
                r = self.client.get(path, params={**params, "page[size]": PAGE_SIZE, "page[number]": page})
            except httpx.HTTPError as exc:
                raise ITGlueError(f"Could not reach IT Glue: {exc.__class__.__name__}") from exc
            if r.status_code in (401, 403):
                raise ITGlueError("IT Glue refused the API key. Check the key and its region in Settings.")
            if r.status_code >= 400:
                raise ITGlueError(f"IT Glue returned HTTP {r.status_code}.")
            body = r.json()
            out.extend(body.get("data") or [])
            meta = body.get("meta") or {}
            total = meta.get("total-pages") or meta.get("total_pages") or 1
            if page >= int(total):
                break
        return out

    def organizations(self) -> list[Org]:
        rows = self._pages("/organizations", {"sort": "name"})
        orgs = []
        for row in rows:
            a = row.get("attributes") or {}
            orgs.append(Org(
                id=str(row.get("id")),
                name=(a.get("name") or "").strip() or f"Organisation {row.get('id')}",
                org_type=a.get("organization-type-name") or "",
                status=a.get("organization-status-name") or "",
            ))
        return orgs

    def domains(self, org_id: str) -> list[str]:
        """Domain Tracker entries for one organisation."""
        rows = self._pages(f"/organizations/{org_id}/relationships/domains", {})
        names = []
        for row in rows:
            name = ((row.get("attributes") or {}).get("name") or "").strip().lower().rstrip(".")
            if name:
                names.append(name)
        return sorted(set(names))
