import os

DATABASE_URL = os.environ.get("DATABASE_URL", "sqlite:///./dmarc.db")

# SMTP receiver
SMTP_HOST = os.environ.get("SMTP_HOST", "0.0.0.0")
SMTP_PORT = int(os.environ.get("SMTP_PORT", "25"))
# Comma-separated list of recipient domains to accept mail for (e.g. "dmarc.example.com").
# Empty = accept any recipient (fine on a private network, not on the open internet).
SMTP_ACCEPT_DOMAINS = [
    d.strip().lower() for d in os.environ.get("SMTP_ACCEPT_DOMAINS", "").split(",") if d.strip()
]
SMTP_MAX_MESSAGE_BYTES = int(os.environ.get("SMTP_MAX_MESSAGE_BYTES", str(25 * 1024 * 1024)))

# Safety limit for decompressed report size (zip/gzip bombs)
MAX_REPORT_BYTES = int(os.environ.get("MAX_REPORT_BYTES", str(100 * 1024 * 1024)))

# Optional HTTP basic auth for the web UI
BASIC_AUTH_USER = os.environ.get("BASIC_AUTH_USER", "")
BASIC_AUTH_PASSWORD = os.environ.get("BASIC_AUTH_PASSWORD", "")

# Keep the raw incoming email in the database (useful for re-processing / debugging)
STORE_RAW_MESSAGES = os.environ.get("STORE_RAW_MESSAGES", "true").lower() in ("1", "true", "yes")

# Address this monitor receives reports at; pre-filled as rua= in the record generator.
DMARC_RUA_ADDRESS = os.environ.get("DMARC_RUA_ADDRESS", "")
# Pre-filled rua= in the TLS-RPT generator.
TLSRPT_RUA_ADDRESS = os.environ.get("TLSRPT_RUA_ADDRESS", "")
