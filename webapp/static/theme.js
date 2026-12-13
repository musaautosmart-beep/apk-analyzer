// Applied before first paint to avoid a light/dark flash. Kept as a separate
// file because the Content-Security-Policy forbids inline scripts.
(function () {
  try {
    var t = localStorage.getItem("apkscan-theme");
    if (t === "light" || t === "dark") document.documentElement.setAttribute("data-theme", t);
  } catch (e) { /* storage unavailable: follow the system theme */ }
})();
