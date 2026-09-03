/* ==========================================================================
   MealTrack — Theme + Haptics
   Small, dependency-free module shared by index/admin/guest pages.
   - Persists a manual light/dark/midnight choice in localStorage
     ('mt-theme'). Midnight (true black) is only ever reached by explicit
     choice — prefers-color-scheme has no concept of a third state, so the
     OS can hand us "light" or "dark" but never "midnight".
   - If the user hasn't chosen, the CSS itself already follows the OS
     (prefers-color-scheme), so this script only needs to *record* an
     explicit choice, never force one.
   - Exposes window.mtHaptic(pattern) — a thin wrapper over the Vibration
     API so every touch interaction (keypad, tabs, point picker, primary
     actions) can call it without checking feature support each time.
   ========================================================================== */
(function () {
  'use strict';

  var STORAGE_KEY = 'mt-theme';
  var CYCLE = ['light', 'dark', 'midnight'];

  function applyStoredTheme() {
    try {
      var saved = localStorage.getItem(STORAGE_KEY);
      if (CYCLE.indexOf(saved) !== -1) {
        document.documentElement.setAttribute('data-theme', saved);
      }
    } catch (e) { /* localStorage unavailable — fall back to OS preference */ }
  }

  function currentTheme() {
    var explicit = document.documentElement.getAttribute('data-theme');
    if (explicit) return explicit;
    return (window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches)
      ? 'light' : 'dark';
  }

  function wireToggle() {
    var btn = document.getElementById('themeToggle');
    if (!btn) return;
    btn.addEventListener('click', function () {
      var idx = CYCLE.indexOf(currentTheme());
      var next = CYCLE[(idx + 1) % CYCLE.length];  // -1 (not found) + 1 = 0 → 'light', a safe default
      document.documentElement.setAttribute('data-theme', next);
      try { localStorage.setItem(STORAGE_KEY, next); } catch (e) {}
      window.mtHaptic(12);
    });
  }

  /** Fire a short haptic pulse on devices that support it. Silently
   *  no-ops everywhere else (desktop, iOS Safari without the API, etc.) —
   *  callers never need to feature-detect themselves. */
  window.mtHaptic = function (pattern) {
    try {
      if (navigator.vibrate) navigator.vibrate(pattern || 10);
    } catch (e) { /* ignore */ }
  };

  // Theme was already applied synchronously in <head> to avoid a flash;
  // this just re-applies in case that inline script was blocked, and
  // wires the toggle once the button exists in the DOM.
  applyStoredTheme();
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', wireToggle);
  } else {
    wireToggle();
  }
})();
