"""TLS certificate for the SMTP server: self-signed fallback and Let's Encrypt.

Files live on the shared /data volume so the web container (which answers the
ACME HTTP-01 challenge and runs certbot) and the smtp container (which serves
STARTTLS/SMTPS) see the same certificate. The smtp container reloads it when
the file changes.
"""
from __future__ import annotations

import datetime as dt
import logging
import os
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

from . import config

log = logging.getLogger("dmarc.certs")

CERT_DIR = config.DATA_DIR / "certs"
FULLCHAIN = CERT_DIR / "fullchain.pem"
PRIVKEY = CERT_DIR / "privkey.pem"
ACME_WEBROOT = config.DATA_DIR / "acme"
LE_DIR = config.DATA_DIR / "letsencrypt"


@dataclass
class CertInfo:
    subject: str
    names: list[str]
    issuer: str
    not_before: dt.datetime
    not_after: dt.datetime
    self_signed: bool

    @property
    def days_left(self) -> int:
        return (self.not_after - dt.datetime.now(dt.timezone.utc)).days

    @property
    def is_letsencrypt(self) -> bool:
        return "let's encrypt" in self.issuer.lower() or "(staging)" in self.issuer.lower()


def _atomic_write(path: Path, data: bytes, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def cert_info() -> CertInfo | None:
    if not FULLCHAIN.exists():
        return None
    from cryptography import x509
    from cryptography.x509.oid import NameOID

    try:
        cert = x509.load_pem_x509_certificates(FULLCHAIN.read_bytes())[0]
    except Exception:
        return None
    try:
        names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        names = []
    cn = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    return CertInfo(
        subject=cn[0].value if cn else cert.subject.rfc4514_string(),
        names=list(names),
        issuer=cert.issuer.rfc4514_string(),
        not_before=cert.not_valid_before_utc,
        not_after=cert.not_valid_after_utc,
        self_signed=cert.issuer == cert.subject,
    )


def generate_self_signed(hostname: str) -> None:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    hostname = hostname or "localhost"
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostname)])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=825))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(hostname)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    _atomic_write(PRIVKEY, key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    _atomic_write(FULLCHAIN, cert.public_bytes(serialization.Encoding.PEM), 0o644)
    log.info("Generated self-signed certificate for %s", hostname)


def ensure_certificate(hostname: str, mode: str) -> None:
    """Make sure some certificate exists when TLS is on (self-signed until Let's Encrypt succeeds)."""
    if mode == "off":
        return
    info = cert_info()
    if info is None:
        generate_self_signed(hostname)
    elif info.self_signed and hostname and info.subject != hostname:
        # Host name changed (or was set after first start): re-issue the stand-in certificate.
        generate_self_signed(hostname)


def _certbot_args() -> list[str]:
    return ["--config-dir", str(LE_DIR), "--work-dir", str(LE_DIR / "work"), "--logs-dir", str(LE_DIR / "logs")]


def _install_from_live(hostname: str) -> bool:
    live = LE_DIR / "live" / hostname
    chain, key = live / "fullchain.pem", live / "privkey.pem"
    if not chain.exists():
        return False
    new_chain = chain.read_bytes()
    if FULLCHAIN.exists() and FULLCHAIN.read_bytes() == new_chain:
        return False
    _atomic_write(PRIVKEY, key.read_bytes())
    _atomic_write(FULLCHAIN, new_chain, 0o644)
    log.info("Installed Let's Encrypt certificate for %s", hostname)
    return True


CF_CREDENTIALS = LE_DIR / "cloudflare.ini"


def write_cloudflare_credentials(token: str) -> Path:
    """certbot-dns-cloudflare reads the API token from a private ini file."""
    _atomic_write(CF_CREDENTIALS, f"dns_cloudflare_api_token = {token}\n".encode(), 0o600)
    return CF_CREDENTIALS


def issue_letsencrypt(hostname: str, email: str, staging: bool = False, challenge: str = "http-01",
                      cloudflare_token: str = "") -> tuple[bool, str]:
    """Request a certificate with HTTP-01 (served by the web app on port 80) or DNS-01 through Cloudflare."""
    if not shutil.which("certbot"):
        return False, "certbot is not installed in this container."
    if not hostname or not email:
        return False, "Set the SMTP host name and a contact email first."
    if challenge == "dns-cloudflare":
        if not cloudflare_token:
            return False, "DNS validation through Cloudflare needs a Cloudflare API token (Settings, Integrations)."
        creds = write_cloudflare_credentials(cloudflare_token)
        how = ["--authenticator", "dns-cloudflare", "--dns-cloudflare-credentials", str(creds),
               "--dns-cloudflare-propagation-seconds", "30"]
    else:
        ACME_WEBROOT.mkdir(parents=True, exist_ok=True)
        how = ["--webroot", "-w", str(ACME_WEBROOT)]
    cmd = ["certbot", "certonly", *how, "-d", hostname,
           "--email", email, "--agree-tos", "--non-interactive", "--keep-until-expiring",
           "--cert-name", hostname, *_certbot_args()]
    if staging:
        cmd.append("--staging")
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    except subprocess.TimeoutExpired:
        return False, "certbot timed out after 5 minutes."
    out = (proc.stdout + "\n" + proc.stderr).strip()
    if proc.returncode != 0:
        return False, out[-4000:]
    _install_from_live(hostname)
    return True, out[-4000:]


def renew_letsencrypt(hostname: str, cloudflare_token: str = "") -> tuple[bool, str]:
    if not shutil.which("certbot") or not (LE_DIR / "renewal").exists():
        return False, "No Let's Encrypt certificate to renew."
    if cloudflare_token:
        write_cloudflare_credentials(cloudflare_token)  # keep the renewal credentials current
    proc = subprocess.run(["certbot", "renew", "--non-interactive", *_certbot_args()],
                          capture_output=True, text=True, timeout=600)
    changed = _install_from_live(hostname)
    out = (proc.stdout + "\n" + proc.stderr).strip()
    return proc.returncode == 0, ("Installed renewed certificate.\n" if changed else "") + out[-4000:]


def acme_challenge(token: str) -> bytes | None:
    if not token or "/" in token or token.startswith("."):
        return None
    f = ACME_WEBROOT / ".well-known" / "acme-challenge" / token
    return f.read_bytes() if f.is_file() else None
