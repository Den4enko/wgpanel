// The theme is set right away, before the page is drawn, to avoid a flash.
const root = document.documentElement;
const themes = ["auto", "light", "dark"];
root.dataset.theme = localStorage.theme || "auto";

document.addEventListener("DOMContentLoaded", () => {
  const dialog = document.getElementById("dialog");
  if (!dialog) return; // the login page

  const toastEl = document.getElementById("toast");
  let toastTimer;
  function toast(text) {
    toastEl.textContent = text;
    toastEl.hidePopover();
    toastEl.showPopover(); // above an open dialog
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => toastEl.hidePopover(), 5000);
  }

  // --- expanded cards: they survive a redraw of the list ---
  const open = new Set();
  function restore() {
    for (const head of document.querySelectorAll(".head"))
      head.setAttribute("aria-expanded", open.has(head.id));
  }

  // --- dialog ---
  const locked = () => dialog.querySelector("[data-locked]");
  dialog.addEventListener("cancel", (e) => { if (locked()) e.preventDefault(); });
  dialog.addEventListener("keydown", (e) => { if (e.key === "Escape" && locked()) e.preventDefault(); });
  // Drop the content: a private key must not stay in the DOM after closing.
  dialog.addEventListener("close", () => dialog.replaceChildren());
  document.addEventListener("close-dialog", () => dialog.close());
  window.addEventListener("beforeunload", (e) => { if (locked()) e.preventDefault(); });

  document.addEventListener("htmx:afterSwap", (e) => {
    restore();
    if (e.detail.target !== dialog) return;
    // closedby=none also blocks the system back gesture on Android.
    dialog.setAttribute("closedby", locked() ? "none" : "any");
    if (!dialog.open) {
      dialog.showModal();
      dialog.scrollTop = 0; // autofocus scrolls, but the whole QR code has to be visible
    } else if (locked()) dialog.scrollTop = 0;
    else dialog.querySelector("[autofocus], [aria-invalid]")?.focus();
  });
  document.addEventListener("htmx:oobAfterSwap", restore);

  document.addEventListener("click", async (e) => {
    const head = e.target.closest(".head");
    if (head) {
      if (!open.delete(head.id)) open.add(head.id);
      restore();
    }
    if (e.target.closest("[data-close]")) dialog.close();
    if (e.target === dialog && !locked()) dialog.close(); // a click outside
    if (e.target.closest("#theme")) {
      const next = themes[(themes.indexOf(root.dataset.theme) + 1) % themes.length];
      root.dataset.theme = localStorage.theme = next;
      toast({ auto: "Theme: system", light: "Theme: light", dark: "Theme: dark" }[next]);
    }
    const copy = e.target.closest("[data-copy]");
    if (copy) {
      try {
        await navigator.clipboard.writeText(document.querySelector(copy.dataset.copy).textContent);
        toast("Copied");
      } catch {
        toast("The browser did not allow copying, open the text below");
      }
    }
  });

  document.addEventListener("htmx:responseError", (e) => {
    if (e.detail.xhr.status !== 401) toast(e.detail.xhr.responseText || "Server error");
  });
  document.addEventListener("htmx:sendError", (e) => {
    if (e.detail.pathInfo.requestPath !== "/status") toast("No connection to the panel");
  });

  // --- status: only in a visible tab, otherwise the server never unloads the UI ---
  const poll = () => {
    if (!document.hidden && document.getElementById("hero")) htmx.ajax("GET", "/status", { source: "#hero", swap: "none" });
  };
  setInterval(poll, 7000);
  document.addEventListener("visibilitychange", poll);
});
