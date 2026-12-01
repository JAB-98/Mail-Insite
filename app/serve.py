"""Run the web app without Docker: one process listening on the web port and,
optionally, port 80 for Let's Encrypt HTTP-01 challenges.

    WEB_HOST=0.0.0.0 WEB_PORT=8080 ACME_HTTP_PORT=80 python -m app.serve
"""
from __future__ import annotations

import os
import socket

import uvicorn


def _bind(host: str, port: int) -> socket.socket:
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    s = socket.socket(family, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if family == socket.AF_INET6:
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    s.bind((host, port))
    s.set_inheritable(True)
    return s


def main() -> None:
    host = os.environ.get("WEB_HOST", "0.0.0.0")
    ports = [int(os.environ.get("WEB_PORT", "8080"))]
    acme = int(os.environ.get("ACME_HTTP_PORT", "0") or 0)
    if acme and acme not in ports:
        ports.append(acme)
    from .proxies import allow_string

    # forwarded headers only from the reverse proxies in TRUSTED_PROXIES (default: this host)
    config = uvicorn.Config("app.web:app", proxy_headers=True, forwarded_allow_ips=allow_string(),
                            server_header=False)
    uvicorn.Server(config).run(sockets=[_bind(host, p) for p in ports])


if __name__ == "__main__":
    main()
