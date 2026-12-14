// Restore before the first paint, including direct links to presentation mode.
(() => {
  const root = document.documentElement;
  try {
    root.classList.toggle("dark", localStorage.getItem("ct-theme") === "dark");
  } catch { /* Storage may be disabled. The switch still works on this page. */ }
  document.addEventListener("DOMContentLoaded", () => {
    const button = document.getElementById("theme");
    const sync = () => button.setAttribute("aria-pressed", root.classList.contains("dark"));
    sync();
    button.addEventListener("click", () => {
      const dark = root.classList.toggle("dark");
      sync();
      try { localStorage.setItem("ct-theme", dark ? "dark" : "light"); } catch {}
    });
  });
})();
