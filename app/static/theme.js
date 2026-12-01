// Cycles the colour theme: auto (follow the OS) -> light -> dark.
(function () {
  const btn = document.getElementById("theme-toggle");
  if (!btn) return;
  const root = document.documentElement;
  const names = { auto: "Auto", light: "Light", dark: "Dark" };
  const get = () => root.dataset.theme || "auto";
  function show() {
    const t = get();
    btn.dataset.mode = t;
    btn.querySelector(".theme-label").textContent = names[t];
    btn.title = btn.ariaLabel = "Colour theme: " + names[t].toLowerCase() + " (click to change)";
  }
  btn.addEventListener("click", () => {
    const next = { auto: "light", light: "dark", dark: "auto" }[get()];
    if (next === "auto") delete root.dataset.theme; else root.dataset.theme = next;
    try { next === "auto" ? localStorage.removeItem("theme") : localStorage.setItem("theme", next); } catch (e) {}
    show();
  });
  show();
})();
