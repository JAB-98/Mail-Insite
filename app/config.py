import os

DATABASE_URL = os.environ.get("DATABASE_URL", "sqlite:///./dmarc.db")

# SMTP receiver
SMTP_HOST = os.environ.get("SMTP_HOST", "0.0.0.0")
SMTP_PORT = int(os.environ.get("SMTP_PORT", "25"))

# Mailboxes. Set MAIL_DOMAIN (e.g. reports.example.com) and the receiver accepts
# exactly two addresses: dmarc@MAIL_DOMAIN and tlsrpt@MAIL_DOMAIN. Override either
# full address with DMARC_ADDRESS / TLSRPT_ADDRESS. Everything else is rejected.
# With no MAIL_DOMAIN, mail to any domain is accepted and routed by local part
# (dmarc@... / tlsrpt@...), which is fine on a private network only.
MAIL_DOMAIN = os.environ.get("MAIL_DOMAIN", "").strip().lower()
DMARC_LOCAL = os.environ.get("DMARC_MAILBOX", "dmarc").strip().lower()
TLSRPT_LOCAL = os.environ.get("TLSRPT_MAILBOX", "tlsrpt").strip().lower()
DMARC_ADDRESS = os.environ.get("DMARC_ADDRESS", "").strip().lower() or (
    f"{DMARC_LOCAL}@{MAIL_DOMAIN}" if MAIL_DOMAIN else ""
)
TLSRPT_ADDRESS = os.environ.get("TLSRPT_ADDRESS", "").strip().lower() or (
    f"{TLSRPT_LOCAL}@{MAIL_DOMAIN}" if MAIL_DOMAIN else ""
)


def mailbox_for(address: str) -> str | None:
    """Which mailbox ('dmarc' or 'tlsrpt') an RCPT TO address belongs to, or None to reject."""
    addr = address.strip().strip("<>").lower()
    if DMARC_ADDRESS and addr == DMARC_ADDRESS:
        return "dmarc"
    if TLSRPT_ADDRESS and addr == TLSRPT_ADDRESS:
        return "tlsrpt"
    if DMARC_ADDRESS or TLSRPT_ADDRESS:
        return None
    local = addr.split("@", 1)[0].split("+", 1)[0]
    if local == DMARC_LOCAL:
        return "dmarc"
    if local == TLSRPT_LOCAL:
        return "tlsrpt"
    return None
SMTP_MAX_MESSAGE_BYTES = int(os.environ.get("SMTP_MAX_MESSAGE_BYTES", str(25 * 1024 * 1024)))

# Safety limit for decompressed report size (zip/gzip bombs)
MAX_REPORT_BYTES = int(os.environ.get("MAX_REPORT_BYTES", str(100 * 1024 * 1024)))

# Optional HTTP basic auth for the web UI
BASIC_AUTH_USER = os.environ.get("BASIC_AUTH_USER", "")
BASIC_AUTH_PASSWORD = os.environ.get("BASIC_AUTH_PASSWORD", "")

# Keep the raw incoming email in the database (useful for re-processing / debugging)
STORE_RAW_MESSAGES = os.environ.get("STORE_RAW_MESSAGES", "true").lower() in ("1", "true", "yes")
