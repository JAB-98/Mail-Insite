"""Alert delivery: email through an SMTP relay, and tickets in Autotask PSA."""
from __future__ import annotations

import logging
import smtplib
import ssl
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from email.utils import make_msgid

import httpx

from .settings import Settings

log = logging.getLogger("dmarc.notify")
SEVERITY_RANK = {"info": 0, "warning": 1, "critical": 2}
AUTOTASK_TRANSPORT = None  # replaced in tests
SMTP_FACTORY = None  # replaced in tests: callable(host, port, security) -> smtplib.SMTP-like


class NotifyError(Exception):
    pass


def at_least(severity: str, minimum: str) -> bool:
    return SEVERITY_RANK.get(severity, 1) >= SEVERITY_RANK.get(minimum, 1)


# ================================================================== email

def _smtp(s: Settings):
    if SMTP_FACTORY:
        return SMTP_FACTORY(s.relay_host, s.relay_port, s.relay_security)
    ctx = ssl.create_default_context()
    if s.relay_security == "ssl":
        return smtplib.SMTP_SSL(s.relay_host, s.relay_port or 465, timeout=20, context=ctx)
    conn = smtplib.SMTP(s.relay_host, s.relay_port or 587, timeout=20)
    if s.relay_security == "starttls":
        conn.starttls(context=ctx)
    return conn


def send_email(s: Settings, subject: str, text: str, html: str | None = None, to: list[str] | None = None) -> None:
    recipients = to or [a.strip() for a in (s.alert_email_to or "").replace(";", ",").split(",") if a.strip()]
    if not s.relay_host:
        raise NotifyError("Set the SMTP relay under Settings, Alerts.")
    if not recipients:
        raise NotifyError("Add at least one alert recipient.")
    sender = s.alert_email_from or s.relay_username or f"mail-insite@{s.mail_domain or 'localhost'}"
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = sender
    msg["To"] = ", ".join(recipients)
    msg["Message-ID"] = make_msgid(domain=(sender.split("@")[-1] or None))
    msg["Auto-Submitted"] = "auto-generated"
    msg.set_content(text)
    if html:
        msg.add_alternative(html, subtype="html")
    try:
        conn = _smtp(s)
        try:
            if s.relay_username:
                conn.login(s.relay_username, s.relay_password)
            conn.send_message(msg, from_addr=sender, to_addrs=recipients)
        finally:
            try:
                conn.quit()
            except Exception:
                pass
    except (smtplib.SMTPException, OSError) as exc:
        raise NotifyError(f"Email failed: {exc}") from exc


# ================================================================== Autotask

ZONE_LOOKUP = "https://webservices.autotask.net/atservicesrest/v1.0/zoneInformation"


class Autotask:
    def __init__(self, s: Settings):
        if not (s.autotask_username and s.autotask_secret and s.autotask_integration_code):
            raise NotifyError("Autotask needs an API user name, secret and integration code.")
        self.s = s
        self.headers = {
            "UserName": s.autotask_username,
            "Secret": s.autotask_secret,
            "ApiIntegrationCode": s.autotask_integration_code,
            "Content-Type": "application/json",
        }
        self.client = httpx.Client(timeout=30, transport=AUTOTASK_TRANSPORT)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.client.close()

    def zone_url(self) -> str:
        if self.s.autotask_zone_url:
            return self.s.autotask_zone_url.rstrip("/") + "/"
        return self.discover_zone()

    def discover_zone(self) -> str:
        try:
            r = self.client.get(ZONE_LOOKUP, params={"user": self.s.autotask_username})
        except httpx.HTTPError as exc:
            raise NotifyError(f"Couldn't reach Autotask: {exc.__class__.__name__}") from exc
        if r.status_code != 200 or not r.json().get("url"):
            raise NotifyError(f"Autotask zone lookup failed (HTTP {r.status_code}). Check the API user name.")
        return r.json()["url"].rstrip("/") + "/"

    def _call(self, method: str, path: str, **kw) -> dict:
        url = self.zone_url() + "V1.0/" + path.lstrip("/")
        try:
            r = self.client.request(method, url, headers=self.headers, **kw)
        except httpx.HTTPError as exc:
            raise NotifyError(f"Couldn't reach Autotask: {exc.__class__.__name__}") from exc
        try:
            body = r.json()
        except ValueError:
            body = {}
        if r.status_code >= 400:
            errs = "; ".join(body.get("errors") or []) if isinstance(body, dict) else ""
            if r.status_code in (401, 403):
                errs = errs or "credentials refused"
            raise NotifyError(f"Autotask HTTP {r.status_code}: {errs or r.text[:300]}")
        return body

    def check(self) -> str:
        """Confirm the credentials work; returns the zone URL."""
        zone = self.zone_url()
        self._call("GET", "Companies/0")
        return zone

    def create_ticket(self, title: str, description: str, company_id: str | None) -> tuple[str, str]:
        s = self.s
        cid = company_id or s.autotask_company_id
        if not str(cid or "").strip():
            raise NotifyError("Set a default Autotask company ID (or one on the customer).")
        body: dict = {
            "companyID": int(cid),
            "title": title[:255],
            "description": description[:8000],
            "status": int(s.autotask_status or 1),
            "priority": int(s.autotask_priority or 2),
            "dueDateTime": (datetime.now(timezone.utc) + timedelta(hours=s.autotask_due_hours or 24))
            .strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
        for field, value in (("queueID", s.autotask_queue_id), ("ticketType", s.autotask_ticket_type),
                             ("issueType", s.autotask_issue_type), ("subIssueType", s.autotask_sub_issue_type),
                             ("source", s.autotask_source)):
            if str(value or "").strip():
                body[field] = int(value)
        res = self._call("POST", "Tickets", json=body)
        tid = str(res.get("itemId") or "")
        number = ""
        if tid:
            try:
                item = self._call("GET", f"Tickets/{tid}").get("item") or {}
                number = item.get("ticketNumber") or ""
            except NotifyError:
                pass
        return tid, number

    def add_note(self, ticket_id: str, title: str, text: str) -> None:
        self._call("POST", f"Tickets/{ticket_id}/Notes",
                   json={"title": title[:250], "description": text[:3000], "noteType": 1, "publish": 1})
