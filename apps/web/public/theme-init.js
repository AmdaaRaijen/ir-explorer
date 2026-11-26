// runs before first paint (blocking script in <head>): applies a stored theme choice so there is no flash
(function () {
  try {
    var t = localStorage.getItem("ir-theme");
    if (t === "light" || t === "dark") document.documentElement.setAttribute("data-theme", t);
  } catch (e) {}
})();
