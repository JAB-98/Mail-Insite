"""Receive-only SMTP server for DMARC and TLS-RPT reports.

* Two mailboxes, configured in the web UI: <dmarc>@<mail domain> and <tlsrpt>@<mail domain>.
  Everything else is rejected; mail is never relayed.
* STARTTLS on the plain port (25) and implicit TLS on the SMTPS port (465), using
  the certificate on the shared /data volume (self-signed or Let's Encrypt). The
  certificate is reloaded automatically when it changes.
"""
from __future__ import annotations

import asyncio
import logging
import os
import signal
import ssl
import threading

from aiosmtpd.controller import Controller
from aiosmtpd.smtp import SMTP, Envelope, Session

from . import certs, config
from . import db as dbmod
from . import settings as app_settings
from .db import init_db
from .ingest import ingest_email

log = logging.getLogger("dmarc.smtp")


class State:
    """Settings and TLS context, refreshed in the background."""

    def __init__(self) -> None:
        self.settings = app_settings.Settings()
        self.tls: ssl.SSLContext | None = None
        self._cert_mtime = 0.0
        self.refresh()

    def refresh(self) -> None:
        try:
            with dbmod.SessionLocal() as db:
                self.settings = app_settings.load(db, use_cache=False)
        except Exception:
            log.exception("Could not load settings; keeping previous ones")
        s = self.settings
        if s.tls_mode == "off":
            self.tls = None
            return
        try:
            certs.ensure_certificate(s.smtp_hostname or s.mail_domain, s.tls_mode)
            mtime = certs.FULLCHAIN.stat().st_mtime
            if self.tls is None or mtime != self._cert_mtime:
                ctx = self.tls or ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
                ctx.minimum_version = ssl.TLSVersion.TLSv1_2
                # Re-loading into the same context applies to new handshakes immediately.
                ctx.load_cert_chain(certs.FULLCHAIN, certs.PRIVKEY)
                self.tls, self._cert_mtime = ctx, mtime
                info = certs.cert_info()
                log.info("TLS certificate loaded: %s (issuer %s, expires %s)",
                         info.subject if info else "?", info.issuer if info else "?",
                         info.not_after.date() if info else "?")
        except Exception:
            log.exception("Could not load TLS certificate")


STATE: State | None = None


class DmarcHandler:
    async def handle_RCPT(self, server: SMTP, session: Session, envelope: Envelope, address: str, rcpt_options):
        if STATE.settings.mailbox_for(address) is None:
            return "550 5.1.1 No such mailbox"
        envelope.rcpt_tos.append(address)
        return "250 OK"

    async def handle_DATA(self, server: SMTP, session: Session, envelope: Envelope):
        raw = envelope.original_content or envelope.content
        if isinstance(raw, str):
            raw = raw.encode("utf-8", "surrogateescape")
        peer = session.peer[0] if session.peer else None
        loop = asyncio.get_running_loop()
        try:
            await loop.run_in_executor(
                None, _ingest_blocking, raw, envelope.mail_from, list(envelope.rcpt_tos), peer
            )
        except Exception:
            log.exception("Could not store message")
            return "451 4.3.0 Temporary failure storing message, try again later"
        return "250 Message accepted"


def _ingest_blocking(raw: bytes, mail_from, rcpt_tos, peer) -> None:
    s = STATE.settings
    boxes = {s.mailbox_for(r) for r in rcpt_tos} - {None}
    mailbox = boxes.pop() if len(boxes) == 1 else None  # both = decide by content
    with dbmod.SessionLocal() as db:
        ingest_email(db, raw, mail_from=mail_from, rcpt_to=rcpt_tos, peer=peer, mailbox=mailbox)


class DmarcController(Controller):
    """Builds a fresh SMTP protocol per connection so settings/TLS changes apply live."""

    def __init__(self, *args, implicit_tls: bool = False, **kwargs):
        self.implicit_tls = implicit_tls
        super().__init__(*args, **kwargs)

    def factory(self):
        s = STATE.settings
        hostname = s.smtp_hostname or s.mail_domain or None
        kw = dict(
            data_size_limit=config.SMTP_MAX_MESSAGE_BYTES,
            decode_data=False,
            enable_SMTPUTF8=True,
            ident="ESMTP report receiver",
            auth_exclude_mechanism=["LOGIN", "PLAIN"],
        )
        if hostname:
            kw["hostname"] = hostname
        if STATE.tls and not self.implicit_tls:
            kw["tls_context"] = STATE.tls
        return SMTP(self.handler, **kw)


def main() -> None:
    global STATE
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    init_db()
    STATE = State()
    tls_at_start = STATE.tls is not None

    controllers = [DmarcController(DmarcHandler(), hostname=config.SMTP_HOST, port=config.SMTP_PORT)]
    if tls_at_start and config.SMTPS_PORT:
        controllers.append(DmarcController(DmarcHandler(), hostname=config.SMTP_HOST, port=config.SMTPS_PORT,
                                           ssl_context=STATE.tls, implicit_tls=True))
    for c in controllers:
        c.start()
    s = STATE.settings
    log.info("SMTP receiver listening on port %s (STARTTLS %s)%s", config.SMTP_PORT,
             "on" if tls_at_start else "off",
             f" and {config.SMTPS_PORT} (implicit TLS)" if len(controllers) > 1 else "")
    log.info("Mailboxes: DMARC %s, TLS-RPT %s",
             (s.dmarc_address or f"{s.dmarc_mailbox}@*") if s.dmarc_enabled else "disabled",
             (s.tlsrpt_address or f"{s.tlsrpt_mailbox}@*") if s.tlsrpt_enabled else "disabled")

    stop = threading.Event()

    def watcher():
        while not stop.wait(30):
            STATE.refresh()
            if (STATE.tls is not None) != tls_at_start:
                log.info("TLS was switched %s; restarting to apply", "on" if STATE.tls else "off")
                os.kill(os.getpid(), signal.SIGTERM)

    threading.Thread(target=watcher, daemon=True).start()

    loop = asyncio.new_event_loop()
    done = asyncio.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, done.set)
    try:
        loop.run_until_complete(done.wait())
    finally:
        stop.set()
        for c in controllers:
            c.stop()


if __name__ == "__main__":
    main()
