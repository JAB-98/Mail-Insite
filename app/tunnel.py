"""Built-in Cloudflare Tunnel connector.

When a tunnel token is saved (setup wizard or Settings), the web process runs
`cloudflared tunnel run` itself and keeps it running, so no extra container or
service is needed. The token goes to cloudflared through the TUNNEL_TOKEN
environment variable, never the command line. In Cloudflare, the tunnel's
public hostname must point at http://localhost:8080.
"""
from __future__ import annotations

import collections
import logging
import os
import re
import shutil
import subprocess
import threading
import time
from datetime import datetime, timezone

from . import db as dbmod
from . import settings as app_settings

log = logging.getLogger("dmarc.tunnel")
TOKEN_RE = re.compile(r"^[A-Za-z0-9_\-=+/]{40,}$")


def binary() -> str | None:
    return os.environ.get("CLOUDFLARED_BIN") or shutil.which("cloudflared")


def token_looks_valid(token: str) -> bool:
    return bool(TOKEN_RE.match(token.strip()))


class Tunnel:
    def __init__(self):
        self.proc: subprocess.Popen | None = None
        self.lines: collections.deque[str] = collections.deque(maxlen=200)
        self.connections = 0
        self.started_at: datetime | None = None
        self.last_exit: str | None = None
        self.token = ""
        self.lock = threading.Lock()
        self.failures = 0

    # ---------------------------------------------------------------- state

    @property
    def running(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def status(self) -> dict:
        return {
            "installed": bool(binary()),
            "running": self.running,
            "connected": self.running and self.connections > 0,
            "connections": self.connections if self.running else 0,
            "started_at": self.started_at,
            "last_exit": self.last_exit,
            "log": list(self.lines)[-40:],
        }

    # ---------------------------------------------------------------- control

    def start(self, token: str) -> None:
        exe = binary()
        if not exe:
            self.last_exit = "cloudflared is not installed in this container or server."
            return
        env = {**os.environ, "TUNNEL_TOKEN": token, "NO_AUTOUPDATE": "true"}
        self.lines.clear()
        self.connections = 0
        self.proc = subprocess.Popen(
            [exe, "tunnel", "--no-autoupdate", "--metrics", "localhost:0", "run"],
            env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1,
        )
        self.token = token
        self.started_at = datetime.now(timezone.utc)
        threading.Thread(target=self._read, args=(self.proc,), name="cloudflared-log", daemon=True).start()
        log.info("Started Cloudflare Tunnel connector (pid %s)", self.proc.pid)

    def _read(self, proc: subprocess.Popen) -> None:
        for line in proc.stdout:  # type: ignore[union-attr]
            line = line.rstrip()
            self.lines.append(line)
            low = line.lower()
            if "registered tunnel connection" in low:
                self.connections += 1
            elif "unregistered tunnel connection" in low or "connection terminated" in low:
                self.connections = max(0, self.connections - 1)

    def stop(self) -> None:
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
            log.info("Stopped Cloudflare Tunnel connector")
        self.proc = None
        self.connections = 0
        self.token = ""

    def reconcile(self, enabled: bool, token: str) -> None:
        with self.lock:
            want = enabled and bool(token)
            if not want:
                if self.proc:
                    self.stop()
                return
            if self.running and token == self.token:
                return
            if self.proc and self.proc.poll() is not None:
                code = self.proc.returncode
                self.last_exit = f"cloudflared exited with code {code}: " + (self.lines[-1] if self.lines else "")
                self.failures += 1
                self.proc = None
            if self.running:  # token changed
                self.stop()
            self.start(token)


TUNNEL = Tunnel()


def start_supervisor(stop: threading.Event, interval: float = 5.0) -> None:
    """Keep the connector in line with the saved settings, restarting it if it exits."""

    def loop():
        backoff = 0.0
        while not stop.is_set():
            try:
                with dbmod.SessionLocal() as db:
                    s = app_settings.load(db)
                if TUNNEL.proc is not None and TUNNEL.proc.poll() is not None:
                    backoff = min(300.0, max(5.0, backoff * 2))
                    if stop.wait(backoff):
                        break
                elif TUNNEL.running:
                    backoff = 0.0
                TUNNEL.reconcile(s.tunnel_enabled, s.tunnel_token)
            except Exception:
                log.exception("Tunnel supervisor error")
            if stop.wait(interval):
                break
        TUNNEL.stop()

    threading.Thread(target=loop, name="tunnel-supervisor", daemon=True).start()


def wait_connected(timeout: float = 15.0) -> bool:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if TUNNEL.status()["connected"]:
            return True
        time.sleep(0.5)
    return False
