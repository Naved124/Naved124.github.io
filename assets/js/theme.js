// The light/dark button in the header. With no pick, the page follows the
// visitor's system setting; a pick is remembered in this browser.
(function () {
  var btn = document.querySelector("[data-theme-toggle]");
  if (!btn) return;
  var root = document.documentElement;
  var dark = window.matchMedia && matchMedia("(prefers-color-scheme: dark)");
  function current() {
    return root.dataset.theme || (dark && dark.matches ? "dark" : "light");
  }
  function label() {
    btn.setAttribute("aria-label", current() === "dark" ? "Switch to light" : "Switch to dark");
  }
  btn.addEventListener("click", function () {
    var next = current() === "dark" ? "light" : "dark";
    root.dataset.theme = next;
    try { localStorage.setItem("theme", next); } catch (e) {}
    label();
  });
  label();
})();
