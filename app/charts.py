"""Tiny server-side SVG chart builder (no JS charting library, works offline)."""
from __future__ import annotations

from dataclasses import dataclass

from .stats import DayPoint


@dataclass
class Bar:
    x: float
    w: float
    y_pass: float
    h_pass: float
    y_fail: float
    h_fail: float
    label: str
    passed: int
    failed: int


def _nice_max(v: int) -> int:
    if v <= 0:
        return 10
    import math

    exp = 10 ** int(math.floor(math.log10(v)))
    for m in (1, 2, 2.5, 5, 10):
        if v <= m * exp:
            return int(m * exp) if m * exp >= 1 else 1
    return v


def volume_chart(points: list[DayPoint], width: int = 1440, height: int = 280, labels: int = 10,
                 narrow: bool = True) -> dict | None:
    """Bar chart geometry. The default is wide (for 16:9 screens); "narrow" is a second,
    phone-sized version so axis text stays readable on small screens."""
    if not points:
        return None
    left, right, top, bottom = 48, 8, 12, 28
    pw, ph = width - left - right, height - top - bottom
    ymax = _nice_max(max(p.total for p in points))
    slot = pw / len(points)
    gap = 2 if slot > 4 else 0  # surface gap between adjacent bars
    bw = max(slot - gap, 1)
    bars = []
    for i, p in enumerate(points):
        hp = ph * p.passed / ymax
        hf = ph * p.failed / ymax
        # pass sits on the baseline, fail stacked on top, 2px gap between segments when both exist
        seg_gap = 2 if (hp >= 3 and hf >= 3) else 0
        y_pass = top + ph - hp
        y_fail = y_pass - hf
        bars.append(
            Bar(
                x=left + i * slot + gap / 2,
                w=bw,
                y_pass=y_pass,
                h_pass=hp,
                y_fail=y_fail,
                h_fail=max(hf - seg_gap, 0),
                label=p.day.isoformat(),
                passed=p.passed,
                failed=p.failed,
            )
        )
    ticks = [(top + ph - ph * f, int(ymax * f)) for f in (0, 0.25, 0.5, 0.75, 1)]
    step = max(1, -(-len(points) // labels))
    xlabels = [
        (left + i * slot + slot / 2, p.day.strftime("%d %b"))
        for i, p in enumerate(points)
        if i % step == 0
    ]
    return {
        "width": width,
        "height": height,
        "left": left,
        "right": width - right,
        "baseline": top + ph,
        "bars": bars,
        "yticks": ticks,
        "xlabels": xlabels,
        "narrow": volume_chart(points, 400, 240, labels=4, narrow=False) if narrow else None,
    }
