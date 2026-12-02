// Crosshair tooltips for the dashboard's rate charts (pointer and keyboard).
(function () {
  const tip = document.getElementById("rate-tip");
  if (!tip) return;
  document.querySelectorAll("svg.rate-chart").forEach((svg) => {
    const cols = JSON.parse(svg.dataset.cols || "[]");
    const keys = JSON.parse(svg.dataset.keys || "[]");
    const labels = JSON.parse(svg.dataset.labels || "[]");
    const hit = svg.querySelector(".hit");
    const hover = svg.querySelector(".hover");
    const xhair = svg.querySelector(".xhair");
    if (!cols.length || !hit) return;
    const y0 = parseFloat(hit.dataset.y0), top = parseFloat(hit.dataset.top), base = parseFloat(hit.dataset.base);
    const Y = (v) => top + (base - top) - (base - top) * (v - y0) / (100 - y0);
    let idx = -1;

    function show(i, clientX, clientY) {
      idx = Math.max(0, Math.min(cols.length - 1, i));
      const c = cols[idx];
      hover.style.display = "block";
      xhair.setAttribute("x1", c.x); xhair.setAttribute("x2", c.x);
      svg.querySelectorAll(".hdot").forEach((d) => {
        const v = c.values[d.dataset.key];
        d.style.visibility = v == null ? "hidden" : "visible";
        d.setAttribute("cx", v == null ? -20 : c.x);
        d.setAttribute("cy", v == null ? -20 : Y(Math.max(v, y0)));
      });
      const head = document.createElement("b");
      head.textContent = new Date(c.day + "T00:00:00Z").toLocaleDateString(undefined, { weekday: "short", day: "numeric", month: "short", timeZone: "UTC" });
      const rows = keys.map((k, n) => {
        const row = document.createElement("div");
        row.className = "tip-row";
        const key = document.createElement("i");
        key.className = "key " + (svg.querySelector('.hdot[data-key="' + k + '"]').classList[1] || "");
        const val = document.createElement("strong");
        val.textContent = c.values[k] == null ? "no data" : c.values[k].toFixed(1) + "%";
        const name = document.createElement("span");
        name.textContent = labels[n];
        row.append(key, val, name);
        return row;
      });
      tip.replaceChildren(head, ...rows);
      tip.style.display = "block";
      const r = svg.getBoundingClientRect();
      const pt = svg.createSVGPoint(); pt.x = c.x; pt.y = top;
      const scr = pt.matrixTransform(svg.getScreenCTM());
      const x = clientX ?? scr.x, y = clientY ?? (r.top + 24);
      const w = tip.offsetWidth, h = tip.offsetHeight;
      tip.style.left = Math.min(window.innerWidth - w - 8, Math.max(8, (x > window.innerWidth / 2 ? x - w - 14 : x + 14))) + "px";
      tip.style.top = Math.min(window.innerHeight - h - 8, Math.max(8, y - h / 2)) + "px";
    }
    function hide() { tip.style.display = "none"; hover.style.display = "none"; }
    function nearest(evt) {
      const pt = svg.createSVGPoint(); pt.x = evt.clientX; pt.y = evt.clientY;
      const p = pt.matrixTransform(svg.getScreenCTM().inverse());
      let best = 0, d = Infinity;
      cols.forEach((c, i) => { const dd = Math.abs(c.x - p.x); if (dd < d) { d = dd; best = i; } });
      return best;
    }
    svg.addEventListener("pointermove", (e) => show(nearest(e), e.clientX, e.clientY));
    svg.addEventListener("pointerleave", hide);
    svg.addEventListener("blur", hide);
    svg.addEventListener("focus", () => show(idx < 0 ? cols.length - 1 : idx));
    svg.addEventListener("keydown", (e) => {
      if (e.key === "ArrowLeft") { e.preventDefault(); show(idx - 1); }
      else if (e.key === "ArrowRight") { e.preventDefault(); show(idx + 1); }
      else if (e.key === "Home") { e.preventDefault(); show(0); }
      else if (e.key === "End") { e.preventDefault(); show(cols.length - 1); }
      else if (e.key === "Escape") hide();
    });
  });
})();
