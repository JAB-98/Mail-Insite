// Filters the domains list as you type (the form also works without JavaScript).
(function () {
  const input = document.getElementById("domain-search");
  const table = document.getElementById("domain-table");
  if (!input || !table) return;
  const count = document.getElementById("domain-count");
  const none = document.getElementById("no-match");
  const rows = Array.from(table.tBodies[0].rows);
  function apply() {
    const q = input.value.trim().toLowerCase();
    let shown = 0, group = null, groupShown = 0;
    const finishGroup = () => { if (group) group.hidden = q && !groupShown; };
    rows.forEach((tr) => {
      if (tr.hasAttribute("data-group")) { finishGroup(); group = tr; groupShown = 0; return; }
      const hit = !q || (tr.dataset.search || "").includes(q);
      tr.hidden = !hit;
      if (hit) { shown++; groupShown++; }
    });
    finishGroup();
    if (count) count.textContent = shown;
    if (none) none.hidden = shown > 0;
    table.hidden = shown === 0;
  }
  input.addEventListener("input", apply);
  input.addEventListener("keydown", (e) => { if (e.key === "Escape") { input.value = ""; apply(); } });
  document.addEventListener("keydown", (e) => {
    if (e.key === "/" && document.activeElement.tagName !== "INPUT" && document.activeElement.tagName !== "TEXTAREA") { e.preventDefault(); input.focus(); }
  });
})();
