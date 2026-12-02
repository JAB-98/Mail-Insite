// Phone menu: the sidebar slides in as a drawer.
(function () {
  const body = document.body;
  const openBtn = document.querySelector(".nav-open");
  function set(open) {
    body.classList.toggle("nav-is-open", open);
    if (openBtn) openBtn.setAttribute("aria-expanded", open ? "true" : "false");
  }
  document.querySelectorAll("[data-nav-toggle]").forEach((el) =>
    el.addEventListener("click", () => set(!body.classList.contains("nav-is-open"))));
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") set(false); });
  window.matchMedia("(min-width: 1024px)").addEventListener("change", () => set(false));
})();
