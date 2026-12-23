/* ==========================================================================
   app-11-shell.js — part 11 of 16 of the dashboard bundle.

   SHELL — view switching and the hidden admin reveal

   Every file in this directory is concatenated, in name order, into the
   single /app.js the page loads. They share one global scope, so a
   function declared here is visible to later parts — order matters.
   Keep one feature per file: a part that grows past ~900 lines is a
   signal to split it, not to let it grow (see assets_test.go).
   ========================================================================== */

/* ==========================================================================
   SHELL — sidebar view switching
   ========================================================================== */
var VIEW_KEY = 'ss_view';
var VIEW_IDS = ['viewOverview', 'viewSecurity', 'viewCertificate', 'viewInsights', 'viewHistory', 'viewAdmin'];

function rememberView(id) {
  try { localStorage.setItem(VIEW_KEY, id); } catch (e) {}
}
function savedView() {
  try {
    var v = localStorage.getItem(VIEW_KEY);
    if (v && VIEW_IDS.indexOf(v) >= 0) return v;
  } catch (e) {}
  return '';
}

function showView(id, opts) {
  opts = opts || {};
  if (VIEW_IDS.indexOf(id) < 0) return;

  VIEW_IDS.forEach(function(v) {
    var el = document.getElementById(v);
    if (!el) return;
    if (v === id) el.classList.remove('hidden');
    else el.classList.add('hidden');
  });

  var links = document.querySelectorAll('.sb-link[data-view]');
  for (var i = 0; i < links.length; i++) {
    if (links[i].getAttribute('data-view') === id) {
      links[i].classList.add('active');
      links[i].setAttribute('aria-current', 'page');
    } else {
      links[i].classList.remove('active');
      links[i].removeAttribute('aria-current');
    }
  }

  if (!opts.silent) rememberView(id);
  syncCommandTitle();

  if (id === 'viewHistory') {
    renderHistory();
    renderGateHistory();
  }
  if (id === 'viewCertificate') {
    certRefreshReset();
    certLoadLatest();
  }
  if (id === 'viewAdmin') adminStart();
  else adminStop();
}

function wireShortcutsHelp() {
  var modal = document.getElementById('shortcutsModal');
  var trigger = document.getElementById('shortcutsTrigger');
  var closeBtn = document.getElementById('shortcutsClose');
  var okBtn = document.getElementById('shortcutsOk');
  var backdrop = document.getElementById('shortcutsBackdrop');
  if (!modal) return;
  var lastFocus = null;

  function isOpen() { return !modal.hidden; }
  function open() {
    if (isOpen()) return;
    lastFocus = document.activeElement;
    modal.hidden = false;
    if (trigger) trigger.setAttribute('aria-expanded', 'true');
    var target = closeBtn || okBtn;
    if (target && target.focus) target.focus();
  }
  function close() {
    if (!isOpen()) return;
    modal.hidden = true;
    if (trigger) trigger.setAttribute('aria-expanded', 'false');
    if (lastFocus && lastFocus.focus) lastFocus.focus();
  }

  if (trigger) trigger.addEventListener('click', function () { if (isOpen()) close(); else open(); });
  if (closeBtn) closeBtn.addEventListener('click', close);
  if (okBtn) okBtn.addEventListener('click', close);
  if (backdrop) backdrop.addEventListener('click', close);

  document.addEventListener('keydown', function (ev) {
    var t = ev.target;
    var tag = t && t.tagName ? t.tagName.toUpperCase() : '';
    var typing = tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || !!(t && t.isContentEditable);
    if (ev.key === 'Escape' && isOpen()) {
      ev.preventDefault();
      ev.stopPropagation();
      close();
      return;
    }
    if (isOpen()) return;
    if (typing || ev.altKey || ev.ctrlKey || ev.metaKey) return;
    if (ev.key === '?' || (ev.key === '/' && ev.shiftKey)) {
      // Avoid opening when role picker is open (it has its own key handling).
      var rolePicker = document.getElementById('rolePicker');
      if (rolePicker && !rolePicker.hidden) return;
      ev.preventDefault();
      open();
    }
  });

  // Expose for other modules that need to avoid conflicting with it.
  window.__shortcutsHelpOpen = isOpen;
}

function wireNav() {
  var links = document.querySelectorAll('.sb-link[data-view]');
  for (var i = 0; i < links.length; i++) {
    links[i].addEventListener('click', function(ev) {
      ev.preventDefault();
      if (this.getAttribute('aria-disabled') === 'true') return;
      showView(this.getAttribute('data-view'));
    });
  }

  // Security quick-nav: switch view then scroll to the selected scanner panel.
  var secLinks = document.querySelectorAll('.sec-chip[href^="#"]');
  for (var j = 0; j < secLinks.length; j++) {
    secLinks[j].addEventListener('click', function(ev) {
      var href = this.getAttribute('href') || '';
      if (href.charAt(0) !== '#') return;
      var target = document.querySelector(href);
      if (!target) return;
      ev.preventDefault();
      showView('viewSecurity');
      window.setTimeout(function() {
        try {
          target.scrollIntoView({ behavior: reducedMotion ? 'auto' : 'smooth', block: 'start' });
        } catch (e) {
          target.scrollIntoView();
        }
      }, 40);
    });
  }

  // Alt+1..5 / Alt+A. Alt avoids fighting the existing S/E run shortcuts and
  // normal typing inside the URL and token fields.
  document.addEventListener('keydown', function(ev) {
    if (!ev.altKey || ev.ctrlKey || ev.metaKey) return;
    var map = { '1': 'viewOverview', '2': 'viewSecurity', '3': 'viewCertificate', '4': 'viewHistory', '5': 'viewInsights', 'a': 'viewAdmin' };
    var id = map[String(ev.key).toLowerCase()];
    if (!id) return;
    if (id === 'viewAdmin') {
      var nav = document.getElementById('navAdmin');
      if (nav && nav.getAttribute('aria-disabled') === 'true') {
        ev.preventDefault();
        return;
      }
    }
    ev.preventDefault();
    showView(id);
  });

  wireShortcutsHelp();
}

/* ==========================================================================
   SHELL — hidden admin reveal via secret hash (#slasz#)
   ========================================================================== */
var adminRevealed = false;

function revealAdmin(open) {
  if (!adminRevealed) {
    adminRevealed = true;
    var nav = document.getElementById('navAdmin');
    if (nav) nav.classList.remove('hidden');
    try { sessionStorage.setItem('ss_admin_revealed', '1'); } catch (e) {}
  }
  if (open) showView('viewAdmin');
}

function wireAdminReveal() {
  try { if (sessionStorage.getItem('ss_admin_revealed') === '1') revealAdmin(false); } catch (e) {}

  // Browsers may encode '#' as '%23', so match on the secret substring instead.
  function hashIsAdmin(h) { return h.indexOf('slasz') >= 0 || h.indexOf('admin') >= 0; }

  if (hashIsAdmin(location.hash)) revealAdmin(true);
  window.addEventListener('hashchange', function() {
    if (hashIsAdmin(location.hash)) revealAdmin(true);
  });

  // The brand logo advertises a five-click reveal, so wire it up. Clicks must
  // land within a short window to count as one gesture.
  var brand = document.getElementById('brandLogo');
  if (brand) {
    var brandClicks = 0;
    var brandLast = 0;
    brand.addEventListener('click', function() {
      var now = Date.now();
      if (now - brandLast > 1200) brandClicks = 0;
      brandLast = now;
      brandClicks += 1;
      if (brandClicks >= 5) {
        brandClicks = 0;
        revealAdmin(true);
        if (typeof toast === 'function') toast('Admin area revealed', 'info');
      }
    });
  }

  // Refresh buttons for history tables on viewHistory.
  var btnGh = document.getElementById('btnRefreshGateHistory');
  if (btnGh) btnGh.addEventListener('click', function () { renderGateHistory(); });
}

/* ==========================================================================
   SHELL - left rail collapse and command-bar section title
   ========================================================================== */
var RAIL_KEY = 'ss_rail_collapsed';

function initRail() {
  var app = document.getElementById('app');
  var btn = document.getElementById('railToggle');
  if (!app || !btn) return;
  try { if (localStorage.getItem(RAIL_KEY) === '1') app.classList.add('rail-collapsed'); } catch (e) {}
  function sync() {
    var collapsed = app.classList.contains('rail-collapsed');
    btn.setAttribute('aria-pressed', collapsed ? 'true' : 'false');
    btn.setAttribute('aria-label', collapsed ? 'Expand navigation' : 'Collapse navigation');
    btn.title = collapsed ? 'Expand navigation' : 'Collapse navigation';
  }
  sync();
  btn.addEventListener('click', function () {
    app.classList.toggle('rail-collapsed');
    try { localStorage.setItem(RAIL_KEY, app.classList.contains('rail-collapsed') ? '1' : '0'); } catch (e) {}
    sync();
  });
}

function syncCommandTitle() {
  var title = document.getElementById('cmdTitle');
  if (!title) return;
  var active = document.querySelector('.sb-link.active[data-view]');
  if (!active) return;
  var label = active.querySelector('.sb-label') || active;
  title.textContent = label.textContent.trim();
}
