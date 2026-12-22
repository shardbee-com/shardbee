(function () {
  "use strict";
  var KEY = "shardbee-theme";
  var root = document.documentElement;
  var mqLight = window.matchMedia ? window.matchMedia("(prefers-color-scheme: light)") : null;
  var mqReduce = window.matchMedia ? window.matchMedia("(prefers-reduced-motion: reduce)") : null;
  var choice = readStored(); // in-memory explicit choice; survives storage failure
  var busy = false;

  function readStored() {
    try {
      var v = window.localStorage.getItem(KEY);
      return v === "light" || v === "dark" ? v : null;
    } catch (e) {
      return null;
    }
  }
  function writeStored(v) {
    try {
      window.localStorage.setItem(KEY, v);
    } catch (e) {
      /* blocked: keep in memory */
    }
  }
  function system() {
    return mqLight && mqLight.matches ? "light" : "dark";
  }
  function meta(name, val) {
    var m = document.querySelector('meta[name="' + name + '"]');
    if (m) m.setAttribute("content", val);
  }
  function apply(t) {
    root.setAttribute("data-theme", t);
    meta("color-scheme", t);
    meta("theme-color", t === "light" ? "#ffffff" : "#1a1b26");
    var b = document.getElementById("theme-toggle");
    if (b) b.setAttribute("aria-pressed", t === "dark" ? "true" : "false");
  }
  function applyInstant(t) {
    // no transitions, no icon morph
    root.setAttribute("data-theme-switching", "");
    apply(t);
    window.requestAnimationFrame(function () {
      window.requestAnimationFrame(function () {
        root.removeAttribute("data-theme-switching");
      });
    });
  }
  apply(choice || system()); // runs in <head>, before first paint

  function onClick(ev) {
    if (busy) return;
    var btn = ev.currentTarget;
    var next = root.getAttribute("data-theme") === "light" ? "dark" : "light";
    choice = next;
    writeStored(next);
    var canReveal =
      typeof document.startViewTransition === "function" &&
      typeof root.animate === "function" &&
      !(mqReduce && mqReduce.matches);
    if (!canReveal) {
      applyInstant(next);
      return;
    }
    var r = btn.getBoundingClientRect();
    var x = r.left + r.width / 2;
    var y = r.top + r.height / 2;
    var end = Math.hypot(
      Math.max(x, window.innerWidth - x),
      Math.max(y, window.innerHeight - y)
    );
    var vt;
    busy = true;
    try {
      vt = document.startViewTransition(function () {
        apply(next);
      });
    } catch (e) {
      busy = false;
      applyInstant(next);
      return;
    }
    vt.ready
      .then(function () {
        root.animate(
          {
            clipPath: [
              "circle(0px at " + x + "px " + y + "px)",
              "circle(" + end + "px at " + x + "px " + y + "px)",
            ],
          },
          {
            duration: 560,
            easing: "cubic-bezier(0.22, 1, 0.36, 1)",
            pseudoElement: "::view-transition-new(root)",
          }
        );
      })
      .catch(function () {});
    vt.finished.then(
      function () {
        busy = false;
      },
      function () {
        busy = false;
      }
    );
  }

  document.addEventListener("DOMContentLoaded", function () {
    apply(root.getAttribute("data-theme") || "dark"); // sync aria-pressed now that the button exists
    var b = document.getElementById("theme-toggle");
    if (b) b.addEventListener("click", onClick);
    if (mqLight && typeof mqLight.addEventListener === "function") {
      mqLight.addEventListener("change", function () {
        if (!choice) applyInstant(system());
      });
    }
  });
})();
