/* ==========================================================================
   admin_battery.js - node-based battery for app-13-admin.js.

   The admin bypass is a security control: it disables authorization for
   a window, so its display must never lie. The battery pins:

     - adminRenderStatus: ON/OFF text and class, seconds_left is
       authoritative, expires_at is only a fallback, and a malformed
       timestamp yields no countdown (never NaN);
     - adminTick: 'Xm SSs left' formatting, the expiry message, and
       exactly one status refetch when the bypass expires (not a
       request storm);
     - adminStart/adminStop: the two intervals are started once and
       both cleared, and can be restarted.

   Run: node internal/dashboard/assets/test/admin_battery.js
   ========================================================================== */
'use strict';

var fs = require('fs');
var path = require('path');
var vm = require('vm');

var SOURCE = fs.readFileSync(path.join(__dirname, '..', 'app-13-admin.js'), 'utf8');

// ------------------------------------------------------------ DOM stubs
function makeEl(tag) {
  var classes = {};
  var el = {
    tagName: String(tag || 'div'),
    dataset: {},
    style: {},
    textContent: '',
    className: '',
    handlers: {},
    classList: {
      add: function (c) { classes[c] = true; },
      remove: function (c) { delete classes[c]; },
      contains: function (c) { return !!classes[c]; },
      toggle: function (c, on) { if (on) classes[c] = true; else delete classes[c]; }
    },
    addEventListener: function (ev, fn) { (el.handlers[ev] = el.handlers[ev] || []).push(fn); },
    hasClass: function (c) { return !!classes[c]; }
  };
  return el;
}

var registry = {};
var clock = 1700000000000;
var fetchCalls = 0;
var intervals = {};
var nextInterval = 1;

var sandbox = {
  document: {
    getElementById: function (id) {
      if (!registry[id]) registry[id] = makeEl('div');
      return registry[id];
    },
    createElement: function (tag) { return makeEl(tag); }
  },
  API: '',
  fetch: function () { fetchCalls++; return new Promise(function () {}); },
  setInterval: function (fn) { var id = nextInterval++; intervals[id] = fn; return id; },
  clearInterval: function (id) { delete intervals[id]; },
  Date: { now: function () { return clock; }, parse: Date.parse },
  Math: Math, JSON: JSON, String: String, Number: Number, Array: Array, Object: Object,
  parseInt: parseInt, isFinite: isFinite,
  // Bundle-global functions the boot sequence calls.
  wireNav: function () {},
  wireAdminReveal: function () {},
  initRail: function () {},
  syncCommandTitle: function () {},
  wireCertificate: function () {},
  savedView: function () { return ''; },
  revealAdmin: function () {},
  showView: function () {},
  toast: function () {}
};
vm.runInNewContext(SOURCE, sandbox, { filename: 'app-13-admin.js' });

var adminRenderStatus = sandbox.adminRenderStatus;
var adminTick = sandbox.adminTick;
var adminStart = sandbox.adminStart;
var adminStop = sandbox.adminStop;

// ------------------------------------------------------------- helpers
var failures = 0;

function check(cond, msg) {
  if (!cond) {
    failures++;
    console.error('FAIL: ' + msg);
  }
}

// Pre-create the elements the renderer looks up lazily.
registry.adminStateValue = makeEl('div');
registry.adminCountdown = makeEl('div');
var value = registry.adminStateValue;
var countdown = registry.adminCountdown;

// ------------------------------------------------------------- cases
// ON with seconds_left: authoritative, formatted, countdown visible.
adminRenderStatus({ active: true, seconds_left: 90 });
check(value.textContent === 'ON — authorization bypassed', 'ON text = ' + value.textContent);
check(value.className === 'admin-state-value on', 'ON class = ' + value.className);
check(!countdown.hasClass('hidden'), 'countdown is visible');
check(countdown.textContent === 'Bypass active — 1m 30s left', 'countdown = ' + countdown.textContent);

// Padding below ten seconds.
adminRenderStatus({ active: true, seconds_left: 65 });
check(countdown.textContent === 'Bypass active — 1m 05s left', 'padded seconds = ' + countdown.textContent);

// expires_at is the fallback when seconds_left is missing.
var iso = new Date(clock + 42000).toISOString();
adminRenderStatus({ active: true, expires_at: iso });
check(countdown.textContent === 'Bypass active — 0m 42s left', 'expires_at fallback = ' + countdown.textContent);

// A malformed timestamp never leaks NaN.
adminRenderStatus({ active: true, seconds_left: NaN, expires_at: 'not-a-date' });
check(countdown.hasClass('hidden'), 'malformed timestamp hides the countdown');
check(countdown.textContent.indexOf('NaN') === -1, 'no NaN in the countdown');
check(registry.adminStateValue.textContent === 'ON — authorization bypassed', 'still ON');

// OFF: text, class, hidden and cleared countdown.
adminRenderStatus({ active: false });
check(value.textContent === 'OFF — authorization enforced', 'OFF text = ' + value.textContent);
check(value.className === 'admin-state-value off', 'OFF class = ' + value.className);
check(countdown.hasClass('hidden') && countdown.textContent === '', 'OFF clears the countdown');

// Expiry: the message appears and the status is refetched exactly once.
adminRenderStatus({ active: true, seconds_left: 1 });
var fetchBefore = fetchCalls;
clock += 2000;
adminTick();
check(countdown.textContent === 'Bypass expired — authorization is enforced again.', 'expiry message = ' + countdown.textContent);
check(fetchCalls === fetchBefore + 1, 'one refetch on expiry, got ' + (fetchCalls - fetchBefore));
adminTick();
adminTick();
check(fetchCalls === fetchBefore + 1, 'no refetch storm after expiry');

// Timers: started once, both cleared, restartable.
var intervalsBefore = Object.keys(intervals).length;
adminStart();
adminStart(); // second call is a no-op
check(Object.keys(intervals).length === intervalsBefore + 2, 'two intervals started once, got ' + (Object.keys(intervals).length - intervalsBefore));
adminStop();
check(Object.keys(intervals).length === intervalsBefore, 'both intervals cleared');
adminStart();
check(Object.keys(intervals).length === intervalsBefore + 2, 'restartable');
adminStop();

if (failures) {
  console.error(failures + ' admin cases failed');
  process.exit(1);
}
console.log('ok: admin cases');
