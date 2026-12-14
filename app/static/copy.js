// Copy buttons: data-copy="<element id>" or data-copy-text="<literal>".
// navigator.clipboard only exists on HTTPS or localhost, so on a plain-HTTP
// dashboard fall back to a hidden textarea and execCommand("copy").
function fallbackCopy(text) {
  const ta = document.createElement("textarea");
  ta.value = text;
  ta.setAttribute("readonly", "");
  ta.style.cssText = "position:fixed;top:0;left:0;width:1px;height:1px;opacity:0;";
  document.body.appendChild(ta);
  ta.focus();
  ta.select();
  ta.setSelectionRange(0, text.length);
  let ok = false;
  try { ok = document.execCommand("copy"); } catch (_) { ok = false; }
  document.body.removeChild(ta);
  return ok ? Promise.resolve() : Promise.reject(new Error("copy failed"));
}

function copyText(text) {
  if (navigator.clipboard && window.isSecureContext) {
    return navigator.clipboard.writeText(text).catch(() => fallbackCopy(text));
  }
  return fallbackCopy(text);
}

function selectElementText(el) {
  const r = document.createRange();
  r.selectNodeContents(el);
  const sel = window.getSelection();
  sel.removeAllRanges();
  sel.addRange(r);
}

document.addEventListener("click", (e) => {
  const b = e.target.closest("button.copy");
  if (!b) return;
  const src = b.dataset.copy ? document.getElementById(b.dataset.copy) : null;
  const text = (b.dataset.copyText ?? src?.textContent ?? "").trim();
  if (!b.dataset.label) b.dataset.label = b.textContent;
  const done = (label) => { b.textContent = label; setTimeout(() => (b.textContent = b.dataset.label), 1500); };
  copyText(text).then(() => done("Copied"), () => {
    // Last resort: select the text so Ctrl+C / Cmd+C works.
    const target = src || b.previousElementSibling;
    if (target) selectElementText(target);
    done("Press Ctrl+C");
  });
});
