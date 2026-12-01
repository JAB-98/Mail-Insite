"""Receive-only SMTP server that ingests DMARC aggregate reports.

It never relays mail. Point the MX record of your rua address's domain at this
host (port 25), or have an existing mail server forward reports to it.
"""
from __future__ import annotations

import asyncio
import logging
import signal

from aiosmtpd.controller import Controller
from aiosmtpd.smtp import SMTP, Envelope, Session

from . import config
from .db import SessionLocal, init_db
from .ingest import ingest_email

log = logging.getLogger("dmarc.smtp")


class DmarcHandler:
    async def handle_RCPT(self, server: SMTP, session: Session, envelope: Envelope, address: str, rcpt_options):
        if config.mailbox_for(address) is None:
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
    boxes = {config.mailbox_for(r) for r in rcpt_tos} - {None}
    mailbox = boxes.pop() if len(boxes) == 1 else None  # both = decide by content
    with SessionLocal() as db:
        ingest_email(db, raw, mail_from=mail_from, rcpt_to=rcpt_tos, peer=peer, mailbox=mailbox)


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    init_db()
    controller = Controller(
        DmarcHandler(),
        hostname=config.SMTP_HOST,
        port=config.SMTP_PORT,
        data_size_limit=config.SMTP_MAX_MESSAGE_BYTES,
        decode_data=False,
    )
    controller.start()
    if config.DMARC_ADDRESS or config.TLSRPT_ADDRESS:
        boxes = f"DMARC <{config.DMARC_ADDRESS or '-'}>, TLS-RPT <{config.TLSRPT_ADDRESS or '-'}>"
    else:
        boxes = f"{config.DMARC_LOCAL}@* and {config.TLSRPT_LOCAL}@* (set MAIL_DOMAIN to restrict)"
    log.info("SMTP receiver listening on %s:%s, mailboxes: %s", config.SMTP_HOST, config.SMTP_PORT, boxes)
    stop = asyncio.Event()
    loop = asyncio.new_event_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stop.set)
    try:
        loop.run_until_complete(stop.wait())
    finally:
        controller.stop()


if __name__ == "__main__":
    main()
