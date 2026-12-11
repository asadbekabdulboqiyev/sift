/* ==========================================================================
   shell_battery.js - node-based battery for app-11-shell.js.

   The shell decides which view is visible and persists it, so the
   battery pins:

     - savedView only trusts ids from the fixed VIEW_IDS list, and a
       throwing localStorage degrades to '';
     - showView shows exactly one view, marks exactly one sidebar link
       active (aria-current), persists unless silent, fires the view's
       loaders (history/certificate) and starts/stops admin tracking;
     - an unknown id is a no-op;
     - the Alt+<n> shortcut maps to the right view and ignores ctrl/meta;
     - the secret-hash reveal and the five-click brand reveal (within
       the 1.2s window) open the admin view and persist for the session.

   Run: node internal/dashboard/assets/test/shell_battery.js
   ========================================================================== */
'use strict';

var fs = require('fs');
var path = require('path');
var vm = require('vm');

var SOURCE = fs.readFileSync(path.join(__dirname, '..', 'app-11-shell.js'), 'utf8');

// ------------------------------------------------------------ DOM stubs
function makeEl(tag) {
  var classes = {};
  var el = {
    tagName: String(tag || 'div'),
    attrs: {},
    handlers: {},
    style: {},
    textContent: '',
    classList: {
      add: function (c) { classes[c] = true; },
      remove: function (c) { delete classes[c]; },
      contains: function (c) { return !!classes[c]; },
      toggle: function (c, on) { if (on) classes[c] = true; else delete classes[c]; }
    },
    getAttribute: function (k) { return Object.prototype.hasOwnProperty.call(el.attrs, k) ? el.attrs[k] : null; },
    setAttribute: function (k, v) { el.attrs[k] = String(v); },
    removeAttribute: function (k) { delete el.attrs[k]; },
    addEventListener: function (ev, fn) { (el.handlers[ev] = el.handlers[ev] || []).push(fn); },
    appendChild: function (c) { return c; },
    hasClass: function (c) { return !!classes[c]; }
  };
  return el;
}

var registry = {};
var links = ['viewOverview', 'viewSecurity', 'viewCertificate', 'viewInsights', 'viewHistory', 'viewAdmin'].map(function (id) {
  var l = makeEl('a');
  l.attrs['data-view'] = id;
  return l;
});
var docHandlers = {};
var documentStub = {
  getElementById: function (id) {
    if (!registry[id]) registry[id] = makeEl('div');
    return registry[id];
  },
  querySelectorAll: function (sel) { return sel === '.sb-link[data-view]' ? links : []; },
  querySelector: function () { return null; },
  addEventListener: function (ev, fn) { (docHandlers[ev] = docHandlers[ev] || []).push(fn); }
};

var localData = {}, sessionData = {};
var localThrows = false;
var local = {
  getItem: function (k) { if (localThrows) throw new Error('blocked'); return Object.prototype.hasOwnProperty.call(localData, k) ? localData[k] : null; },
  setItem: function (k, v) { if (localThrows) throw new Error('blocked'); localData[k] = String(v); }
};
var session = {
  getItem: function (k) { return Object.prototype.hasOwnProperty.call(sessionData, k) ? sessionData[k] : null; },
  setItem: function (k, v) { sessionData[k] = String(v); }
};

var winHandlers = {};
var clock = 1000;
var locationStub = { hash: '' };

var counts = { renderHistory: 0, renderGateHistory: 0, renderUrlHistory: 0, certRefreshReset: 0, certLoadLatest: 0, adminStart: 0, adminStop: 0, toast: 0 };

var sandbox = {
  document: documentStub,
  localStorage: local,
  sessionStorage: session,
  location: locationStub,
  window: {
    addEventListener: function (ev, fn) { (winHandlers[ev] = winHandlers[ev] || []).push(fn); },
    setTimeout: function (cb) { cb(); }
  },
  Date: { now: function () { return clock; } },
  renderHistory: function () { counts.renderHistory++; },
  renderGateHistory: function () { counts.renderGateHistory++; },
  renderUrlHistory: function () { counts.renderUrlHistory++; },
  certRefreshReset: function () { counts.certRefreshReset++; },
  certLoadLatest: function () { counts.certLoadLatest++; },
  adminStart: function () { counts.adminStart++; },
  adminStop: function () { counts.adminStop++; },
  toast: function () { counts.toast++; },
  reducedMotion: false,
  Math: Math, JSON: JSON, String: String, Number: Number, Array: Array, Object: Object, parseInt: parseInt
};
vm.runInNewContext(SOURCE, sandbox, { filename: 'app-11-shell.js' });

var rememberView = sandbox.rememberView;
var savedView = sandbox.savedView;
var showView = sandbox.showView;
var revealAdmin = sandbox.revealAdmin;
var wireAdminReveal = sandbox.wireAdminReveal;
var wireNav = sandbox.wireNav;

// ------------------------------------------------------------- helpers
var failures = 0;

function check(cond, msg) {
  if (!cond) {
    failures++;
    console.error('FAIL: ' + msg);
  }
}

function visibleViews() {
  return sandbox.VIEW_IDS.filter(function (id) {
    var el = registry[id];
    return el && !el.hasClass('hidden');
  });
}

function activeLinks() {
  return links.filter(function (l) { return l.hasClass('active'); })
    .map(function (l) { return l.getAttribute('data-view'); });
}

// ------------------------------------------------------------- cases
// savedView: only ids from the fixed list, storage failures degrade to ''.
check(savedView() === '', 'empty storage -> empty view');
rememberView('viewInsights');
check(savedView() === 'viewInsights', 'round-trip');
localData.ss_view = 'viewEvil';
check(savedView() === '', 'an unknown stored id is ignored');
localThrows = true;
check(savedView() === '', 'throwing storage -> empty view');
var storedBeforeThrow = localData.ss_view;
rememberView('viewOverview'); // must not throw
localThrows = false;
check(localData.ss_view === storedBeforeThrow, 'a throwing setItem is a no-op');

// showView: exactly one visible view, one active link, persisted.
showView('viewInsights');
check(JSON.stringify(visibleViews()) === JSON.stringify(['viewInsights']), 'one visible view, got ' + JSON.stringify(visibleViews()));
check(JSON.stringify(activeLinks()) === JSON.stringify(['viewInsights']), 'one active link, got ' + JSON.stringify(activeLinks()));
check(links[3].getAttribute('aria-current') === 'page', 'aria-current on the active link');
check(links[0].getAttribute('aria-current') === null, 'aria-current removed elsewhere');
check(localData.ss_view === 'viewInsights', 'the view is persisted');

// silent does not persist.
localData.ss_view = 'viewInsights';
showView('viewOverview', { silent: true });
check(localData.ss_view === 'viewInsights', 'silent does not persist');

// Loaders per view.
showView('viewHistory');
check(counts.renderHistory === 1 && counts.renderGateHistory === 1 && counts.renderUrlHistory === 1, 'history loaders fire');
showView('viewCertificate');
check(counts.certRefreshReset === 1 && counts.certLoadLatest === 1, 'certificate loaders fire');

// Admin tracking: started only while the admin view is shown.
var startsBefore = counts.adminStart, stopsBefore = counts.adminStop;
showView('viewAdmin');
check(counts.adminStart === startsBefore + 1, 'adminStart on the admin view');
showView('viewOverview');
check(counts.adminStop === stopsBefore + 1, 'adminStop on leaving');

// Unknown id is a no-op.
var before = JSON.stringify(visibleViews());
showView('viewEvil');
check(JSON.stringify(visibleViews()) === before, 'an unknown id changes nothing');

// Keyboard: Alt+4 opens history, Alt+4 with ctrl does not.
wireNav();
var keydown = docHandlers.keydown[0];
var histBefore = counts.renderHistory;
var prevented = false;
keydown({ altKey: true, key: '4', preventDefault: function () { prevented = true; } });
check(counts.renderHistory === histBefore + 1, 'Alt+4 opens history');
check(prevented, 'the shortcut prevents the default');
keydown({ altKey: true, ctrlKey: true, key: '4', preventDefault: function () {} });
check(counts.renderHistory === histBefore + 1, 'ctrl+alt+4 is ignored');
keydown({ altKey: true, key: 'z', preventDefault: function () {} }); // unmapped: no throw

// Secret hash reveal, then the session flag.
locationStub.hash = '#slasz';
wireAdminReveal();
check(!registry.navAdmin.hasClass('hidden'), 'the admin nav is revealed by the hash');
check(sessionData.ss_admin_revealed === '1', 'the reveal is stored for the session');

// Five brand clicks inside the window reveal + toast; a slow click resets.
var brand = registry.brandLogo;
var clicks = brand.handlers.click[0];
var toastsBefore = counts.toast;
for (var i = 0; i < 4; i++) clicks();
check(counts.toast === toastsBefore, 'four clicks are not enough');
clicks();
check(counts.toast === toastsBefore + 1, 'five clicks reveal');
for (var j = 0; j < 4; j++) clicks();
clock += 2000;
clicks();
check(counts.toast === toastsBefore + 1, 'a slow click resets the count');

if (failures) {
  console.error(failures + ' shell cases failed');
  process.exit(1);
}
console.log('ok: shell cases');
