/* ==========================================================================
   admin_battery.js - node-based battery for app-13-admin.js.

   Admin bypass routes are intentionally removed in this build. The battery
   pins the safe contract:
     - adminRenderStatus always shows OFF/enforced and hides countdown
     - no fetch calls are made (no /api/admin/* polling)
     - adminStart/adminStop do not create refetch storms/timers for bypass state
   ========================================================================== */
'use strict';

var fs = require('fs');
var path = require('path');
var vm = require('vm');

var SOURCE = fs.readFileSync(path.join(__dirname, '..', 'app-13-admin.js'), 'utf8');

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
  fetch: function () { fetchCalls++; return Promise.resolve({ json: function(){ return Promise.resolve({}); } }); },
  setInterval: function (fn) { var id = nextInterval++; intervals[id] = fn; return id; },
  clearInterval: function (id) { delete intervals[id]; },
  Date: { now: function () { return clock; }, parse: Date.parse },
  Math: Math, JSON: JSON, String: String, Number: Number, Array: Array, Object: Object,
  parseInt: parseInt, isFinite: isFinite,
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
var adminStart = sandbox.adminStart;
var adminStop = sandbox.adminStop;
var adminFetchStatus = sandbox.adminFetchStatus;

var failures = 0;
function check(cond, msg) {
  if (!cond) { failures++; console.error('FAIL: ' + msg); }
}

registry.adminStateValue = makeEl('div');
registry.adminCountdown = makeEl('div');
registry.adminStatus = makeEl('div');
var value = registry.adminStateValue;
var countdown = registry.adminCountdown;

adminRenderStatus({ active: true, seconds_left: 90 });
check(value.textContent === 'OFF — authorization enforced', 'active input still renders OFF: ' + value.textContent);
check(value.className === 'admin-state-value off', 'OFF class = ' + value.className);
check(countdown.hasClass('hidden'), 'countdown hidden');
check(countdown.textContent === '', 'countdown cleared');

adminRenderStatus({ active: false });
check(value.textContent === 'OFF — authorization enforced', 'inactive renders OFF');

var before = fetchCalls;
adminFetchStatus();
adminStart();
adminStop();
check(fetchCalls === before, 'no admin API fetches, got ' + (fetchCalls - before));
check(Object.keys(intervals).length === 0, 'no intervals left behind');

var status = registry.adminStatus;
check((status.textContent || '').toLowerCase().indexOf('disabled') !== -1, 'status message indicates disabled');

if (failures) {
  console.error(failures + ' admin cases failed');
  process.exit(1);
}
console.log('ok: admin cases');
