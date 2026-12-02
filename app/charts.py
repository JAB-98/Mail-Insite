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


# ------------------------------------------------------------------ rate lines (dashboard)

RATE_SERIES = [  # key, label, categorical slot (fixed order: colour follows the metric, never its rank)
    ("dmarc", "DMARC", 1),
    ("spf", "SPF", 2),
    ("dkim", "DKIM", 3),
    ("tls", "TLS", 4),
]


def _y_floor(values: list[float]) -> int:
    """Lower bound of the y axis: a round number a little under the lowest value (never above 90)."""
    lo = min(values) if values else 0
    for step in (90, 80, 60, 40, 20, 0):
        if lo - 2 >= step:
            return step
    return 0


def rate_chart(points, keys: list[str], width: int = 1440, height: int = 300, labels: int = 10,
               narrow: bool = True, pad_right: int = 64, defs: list | None = None) -> dict | None:
    """Line chart of daily pass rates (0-100 %) for one or more metrics. Days without data
    leave a gap in the line rather than drawing a misleading zero."""
    series_def = [x for x in (defs or RATE_SERIES) if x[0] in keys]
    vals = {k: [p.rate(k) for p in points] for k, _, _ in series_def}
    present = [v for k in vals for v in vals[k] if v is not None]
    if not points or not present:
        return None
    left, right, top, bottom = 44, pad_right, 14, 28
    pw, ph = width - left - right, height - top - bottom
    y0 = _y_floor(present)
    n = len(points)
    step_x = pw / max(n - 1, 1)

    def X(i):
        return round(left + (i * step_x if n > 1 else pw / 2), 2)

    def Y(v):
        return round(top + ph - ph * (v - y0) / (100 - y0), 2)

    series = []
    for key, label, slot in series_def:
        line, area, seg, segs, dots = [], [], [], [], []
        for i, v in enumerate(vals[key]):
            if v is None:
                if seg:
                    segs.append(seg)
                seg = []
                continue
            seg.append((X(i), Y(v)))
        if seg:
            segs.append(seg)
        for sg in segs:
            line.append("M" + " L".join(f"{x},{y}" for x, y in sg))
            if len(sg) > 1:
                area.append(f"M{sg[0][0]},{top + ph} L" + " L".join(f"{x},{y}" for x, y in sg) + f" L{sg[-1][0]},{top + ph} Z")
            else:
                dots.append(sg[0])
        last_i = max(i for i, v in enumerate(vals[key]) if v is not None) if any(v is not None for v in vals[key]) else None
        series.append({
            "key": key, "label": label, "slot": slot,
            "line": " ".join(line), "area": " ".join(area), "dots": dots,
            "last": (X(last_i), Y(vals[key][last_i]), vals[key][last_i]) if last_i is not None else None,
        })
    # direct end labels: nudge apart so they never overlap
    ends = sorted((s for s in series if s["last"]), key=lambda s: s["last"][1])
    prev = -99.0
    for s in ends:
        y = max(s["last"][1], prev + 14)
        s["label_y"] = y
        prev = y
    ticks_n = 4
    yticks = [(Y(y0 + (100 - y0) * f / ticks_n), round(y0 + (100 - y0) * f / ticks_n)) for f in range(ticks_n + 1)]
    lstep = max(1, -(-n // labels))
    xlabels = [(X(i), p.day.strftime("%d %b")) for i, p in enumerate(points) if i % lstep == 0]
    cols = [{"x": X(i), "day": p.day.isoformat(),
             "values": {k: (None if vals[k][i] is None else round(vals[k][i], 1)) for k, _, _ in series_def}}
            for i, p in enumerate(points)]
    return {
        "width": width, "height": height, "left": left, "right": width - right, "top": top,
        "baseline": top + ph, "series": series, "yticks": yticks, "xlabels": xlabels, "cols": cols,
        "half": step_x / 2 if n > 1 else pw / 2,
        "narrow": rate_chart(points, keys, 400, 240, labels=4, narrow=False, pad_right=44, defs=defs) if narrow else None,
    }


def rate_summary(points, key: str) -> dict:
    """Overall rate for the range (weighted by volume) and the change from the first to the second half."""
    from .stats import _pct

    num_attr, den_attr = ("tls_ok", "tls_total") if key == "tls" else (key, "messages")
    tot = sum(getattr(p, den_attr) for p in points)
    ok = sum(getattr(p, num_attr) for p in points)
    half = len(points) // 2
    a, b = points[:half], points[half:]
    ra = _pct(sum(getattr(p, num_attr) for p in a), sum(getattr(p, den_attr) for p in a))
    rb = _pct(sum(getattr(p, num_attr) for p in b), sum(getattr(p, den_attr) for p in b))
    return {"rate": _pct(ok, tot), "volume": tot, "change": (rb - ra) if ra is not None and rb is not None else None}
