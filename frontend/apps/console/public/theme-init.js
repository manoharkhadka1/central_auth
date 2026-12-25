// Applies the saved/system theme before React loads (no flash of wrong theme).
// Kept tiny and dependency-free; mirrors packages/ui/src/lib/prefs.ts.
(function () {
  var pref = null;
  try {
    pref = localStorage.getItem("ca.theme");
  } catch (e) {}
  var dark = pref === "dark" || (pref !== "light" && window.matchMedia("(prefers-color-scheme: dark)").matches);
  if (dark) document.documentElement.classList.add("dark");
})();
