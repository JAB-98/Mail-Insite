"""Which reverse proxies may set X-Forwarded-For / X-Forwarded-Proto.

Forwarded headers are only honoured when the connection comes from one of these
addresses; from anywhere else they are ignored, so a client can't fake its IP
address (used for sign-in throttling and logs) or claim HTTPS.

TRUSTED_PROXIES is a comma-separated list of IPs and CIDR ranges. The word
"cloudflare" adds Cloudflare's published ranges (for the orange-cloud proxy
pointing straight at this server). Default: 127.0.0.1 and ::1, which covers the
built-in Cloudflare Tunnel connector and a reverse proxy on the same host.
"""
from __future__ import annotations

import logging
import os

log = logging.getLogger("dmarc.proxies")

# https://www.cloudflare.com/ips/ (update with the app when Cloudflare changes them)
CLOUDFLARE = (
    "173.245.48.0/20,103.21.244.0/22,103.22.200.0/22,103.31.4.0/22,141.101.64.0/18,108.162.192.0/18,"
    "190.93.240.0/20,188.114.96.0/20,197.234.240.0/22,198.41.128.0/17,162.158.0.0/15,104.16.0.0/13,"
    "104.24.0.0/14,172.64.0.0/13,131.0.72.0/22,"
    "2400:cb00::/32,2606:4700::/32,2803:f800::/32,2405:b500::/32,2405:8100::/32,2a06:98c0::/29,2c0f:f248::/32"
)
DEFAULT = "127.0.0.1,::1"


def allow_string() -> str:
    raw = os.environ.get("TRUSTED_PROXIES") or os.environ.get("FORWARDED_ALLOW_IPS") or DEFAULT
    parts = []
    for p in (x.strip() for x in raw.split(",")):
        if not p:
            continue
        if p.lower() == "cloudflare":
            parts.extend(CLOUDFLARE.split(","))
        else:
            parts.append(p)
    if "*" in parts:
        log.warning("TRUSTED_PROXIES is '*': forwarded headers are trusted from any client. "
                    "List your reverse proxies instead.")
    return ",".join(dict.fromkeys(parts)) or DEFAULT
