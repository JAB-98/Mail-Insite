// Copy buttons: data-copy="<element id>" or data-copy-text="<literal>".
document.addEventListener("click", (e) => {
  const b = e.target.closest("button.copy");
  if (!b) return;
  const text = b.dataset.copyText ?? document.getElementById(b.dataset.copy)?.textContent ?? "";
  navigator.clipboard.writeText(text).then(() => {
    const t = b.textContent; b.textContent = "Copied"; setTimeout(() => (b.textContent = t), 1200);
  });
});
