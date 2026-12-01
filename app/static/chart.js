// Hover tooltip for the server-rendered volume charts.
(function () {
  const tip = document.createElement("div");
  tip.className = "tip";
  document.body.appendChild(tip);
  const fmt = (n) => Number(n).toLocaleString();
  document.querySelectorAll(".chart .hit").forEach((el) => {
    el.addEventListener("mousemove", (e) => {
      const svg = el.ownerSVGElement.dataset;
      const p = +el.dataset.pass, f = +el.dataset.fail, t = p + f;
      const pct = t ? ((100 * p) / t).toFixed(1) + "%" : "–";
      const b = document.createElement("b");
      b.textContent = el.dataset.day;
      tip.replaceChildren(b, `${fmt(t)} ${svg.unit}`, document.createElement("br"),
        `${svg.plabel} ${fmt(p)} · ${svg.flabel} ${fmt(f)}`, document.createElement("br"),
        `${svg.plabel} rate ${pct}`);
      tip.style.display = "block";
      const x = Math.min(e.clientX + 14, window.innerWidth - tip.offsetWidth - 8);
      tip.style.left = x + "px";
      tip.style.top = e.clientY + 14 + "px";
    });
    el.addEventListener("mouseleave", () => (tip.style.display = "none"));
  });
})();
