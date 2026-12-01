"""Process-level configuration from environment variables.

Everything a user would want to change at runtime (mail domain, mailboxes,
branding, TLS certificate, features) lives in the database instead: see
app/settings.py, the setup wizard and the Settings page.
"""
import os
from pathlib import Path

DATABASE_URL = os.environ.get("DATABASE_URL", "sqlite:///./dmarc.db")
DATA_DIR = Path(os.environ.get("DATA_DIR", "./data")).resolve()

# SMTP receiver (ports inside the container)
SMTP_HOST = os.environ.get("SMTP_HOST", "0.0.0.0")
SMTP_PORT = int(os.environ.get("SMTP_PORT", "25"))  # plain + STARTTLS
SMTPS_PORT = int(os.environ.get("SMTPS_PORT", "465"))  # implicit TLS; 0 disables
SMTP_MAX_MESSAGE_BYTES = int(os.environ.get("SMTP_MAX_MESSAGE_BYTES", str(25 * 1024 * 1024)))
# Ports as published on the host (shown in the UI and DNS guide)
SMTP_PUBLIC_PORT = int(os.environ.get("SMTP_PUBLIC_PORT", "25"))
SMTPS_PUBLIC_PORT = int(os.environ.get("SMTPS_PUBLIC_PORT", "465"))

# Safety limit for decompressed report size (zip/gzip bombs)
MAX_REPORT_BYTES = int(os.environ.get("MAX_REPORT_BYTES", str(100 * 1024 * 1024)))

# Keep the raw incoming email in the database (useful for re-processing / debugging)
STORE_RAW_MESSAGES = os.environ.get("STORE_RAW_MESSAGES", "true").lower() in ("1", "true", "yes")

# Build information, baked in by `docker build --build-arg ...` (see Dockerfile)
def _version() -> str:
    v = os.environ.get("APP_VERSION", "")
    if v:
        return v
    f = Path(__file__).resolve().parent.parent / "VERSION"
    return f.read_text().strip() if f.exists() else "dev"


APP_VERSION = _version()
BUILD_COMMIT = os.environ.get("BUILD_COMMIT", "")
BUILD_DATE = os.environ.get("BUILD_DATE", "")
SOURCE_URL = os.environ.get("SOURCE_URL", "")
