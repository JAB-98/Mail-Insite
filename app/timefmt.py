"""Times shown in the app, alert emails and tickets use the time zone from Settings.

Stored times stay in UTC. The default zone is the server's own (TZ, /etc/timezone or
/etc/localtime) when that is a real zone other than UTC, else Pacific/Auckland.
"""
from __future__ import annotations

import os
from datetime import date, datetime, timezone
from functools import lru_cache
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError, available_timezones

FALLBACK = "Pacific/Auckland"
FMT = "%Y-%m-%d %H:%M"


def valid(name: str | None) -> bool:
    if not name or "/" not in name and name != "UTC":
        return False
    try:
        ZoneInfo(name)
        return True
    except (ZoneInfoNotFoundError, ValueError):
        return False


@lru_cache(maxsize=1)
def server_zone() -> str:
    candidates = [os.environ.get("TZ", "").lstrip(":")]
    try:
        candidates.append(Path("/etc/timezone").read_text().strip())
    except OSError:
        pass
    try:
        link = os.readlink("/etc/localtime")
        candidates.append(link.split("zoneinfo/", 1)[1] if "zoneinfo/" in link else "")
    except OSError:
        pass
    for c in candidates:
        if valid(c) and c not in ("UTC", "Etc/UTC", "Etc/Universal", "Universal", "Zulu", "Etc/Zulu"):
            return c
    return FALLBACK


def zone_name(s) -> str:
    name = getattr(s, "time_zone", "") if s is not None else ""
    return name if valid(name) else server_zone()


@lru_cache(maxsize=64)
def _zone(name: str) -> ZoneInfo:
    try:
        return ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError):
        return ZoneInfo("UTC")


def to_local(value, s) -> datetime | None:
    """A stored time (aware or naive UTC datetime, or ISO string) in the configured zone."""
    if value in (None, ""):
        return None
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    if isinstance(value, date) and not isinstance(value, datetime):
        return datetime(value.year, value.month, value.day, tzinfo=_zone(zone_name(s)))
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(_zone(zone_name(s)))


def fmt(value, s, pattern: str = FMT, with_zone: bool = False) -> str:
    dt = to_local(value, s)
    if dt is None:
        return value if isinstance(value, str) else ""
    out = dt.strftime(pattern)
    return f"{out} {dt.strftime('%Z')}" if with_zone else out


@lru_cache(maxsize=1)
def all_zones() -> list[str]:
    return sorted(z for z in available_timezones() if "/" in z and not z.startswith(("Etc/", "SystemV/", "posix/", "right/"))) + ["UTC"]
