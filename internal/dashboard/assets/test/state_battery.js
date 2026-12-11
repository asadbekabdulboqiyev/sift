/* ==========================================================================
   state_battery.js - node-based battery for app-01-state.js.

   Loads the real state asset into a stubbed window and pins its small,
   dependency-free contracts:

     - pushHist is a capped ring per series: it grows, then drops the oldest
       entry at MAX_HIST, and each series is independent;
     - lsGet/lsSet never throw: a blocked or full localStorage degrades to
       null / a silent no-op;
     - scheduleRender coalesces bursts into one animation frame, re-arms
       afterwards, and a throwing render is reported, not raised;
     - refreshHistory respects the lock and renders each panel exactly once
       (it used to call bpRenderLatest('bpOut') twice).

   Run: node internal/dashboard/assets/test/state_battery.js
   ========================================================================== */
'use strict';

var fs = require('fs');
var path = require('path');
var vm = require('vm');

var SOURCE = fs.readFileSync(path.join(__dirname, '..', 'app-01-state.js'), 'utf8');

// ------------------------------------------------------------ stubs
var rafQueue = [];
var renderCalls = 0;
var loggedErrors = [];
var bpRenders = [];
var historyRendered = 0;
var onboardingSynced = 0;
var storage = {
  data: {},
  failGet: false,
  failSet: false,
  getItem: function (k) {
    if (storage.failGet) throw new Error('blocked');
    return Object.prototype.hasOwnProperty.call(storage.data, k) ? storage.data[k] : null;
  },
  setItem: function (k, v) {
    if (storage.failSet) throw new Error('quota');
    storage.data[k] = String(v);
  }
};
var fetchResponse = null;

var sandbox = {
  location: { origin: 'http://127.0.0.1:8095' },
  window: {
    localStorage: storage,
    requestAnimationFrame: function (cb) { rafQueue.push(cb); return rafQueue.length; }
  },
  document: { getElementById: function () { return null; } },
  render: function () {
    renderCalls++;
    if (sandbox.renderThrows) throw new Error('render blew up');
  },
  renderThrows: false,
  logRenderError: function (e) { loggedErrors.push(String(e && e.message)); },
  renderHistory: function () { historyRendered++; },
  syncOnboarding: function () { onboardingSynced++; },
  bpRenderLatest: function (id) { bpRenders.push(id); },
  guardStatus: function () { return false; },
  fetch: function () { return Promise.resolve(fetchResponse); },
  setTimeout: setTimeout,
  Promise: Promise,
  Math: Math,
  JSON: JSON,
  String: String,
  Number: Number,
  Array: Array,
  Object: Object,
  parseInt: parseInt
};
vm.runInNewContext(SOURCE, sandbox, { filename: 'app-01-state.js' });

var S = sandbox.S;
var MAX_HIST = sandbox.MAX_HIST;

// ------------------------------------------------------------- helpers
var failures = 0;

function check(cond, msg) {
  if (!cond) {
    failures++;
    console.error('FAIL: ' + msg);
  }
}

function tick() {
  return new Promise(function (resolve) { setTimeout(resolve, 0); });
}

// ------------------------------------------------------------- cases
function testPushHist() {
  S.rpsHist = [];
  S.errHist = [];
  for (var i = 0; i < MAX_HIST + 20; i++) sandbox.pushHist('rpsHist', i);
  check(S.rpsHist.length === MAX_HIST, 'ring is capped at MAX_HIST, got ' + S.rpsHist.length);
  check(S.rpsHist[0] === 20, 'ring dropped the oldest 20, first = ' + S.rpsHist[0]);
  check(S.rpsHist[MAX_HIST - 1] === MAX_HIST + 19, 'ring kept the newest');
  check(S.errHist.length === 0, 'series are independent');

  sandbox.pushHist('errHist', 'x');
  check(S.errHist.length === 1 && S.errHist[0] === 'x', 'push appends to its own series');
}

// 100 randomized push sequences: the ring always holds the last MAX_HIST
// values in order, whatever the batch sizes.
function testPushHistRandom() {
  var s = 20261211 >>> 0;
  function rng() { s = (s * 1664525 + 1013904223) >>> 0; return s; }
  for (var c = 0; c < 100; c++) {
    S.rpsHist = [];
    var pushed = [];
    var batches = 1 + (rng() % 8);
    for (var b = 0; b < batches; b++) {
      var n = rng() % (MAX_HIST / 2);
      for (var i = 0; i < n; i++) {
        var v = rng();
        pushed.push(v);
        sandbox.pushHist('rpsHist', v);
      }
      var want = pushed.slice(Math.max(0, pushed.length - MAX_HIST));
      if (JSON.stringify(S.rpsHist) !== JSON.stringify(want)) {
        check(false, 'case ' + c + ': ring content diverged');
        return;
      }
    }
    if (S.rpsHist.length > MAX_HIST) {
      check(false, 'case ' + c + ': ring exceeded MAX_HIST');
      return;
    }
  }
}

function testSafeLocalStorage() {
  storage.failGet = false;
  storage.failSet = false;
  sandbox.lsSet('k', 'v');
  check(storage.data.k === 'v', 'lsSet writes');
  check(sandbox.lsGet('k') === 'v', 'lsGet reads');
  check(sandbox.lsGet('missing') === null, 'lsGet missing key is null');

  storage.failGet = true;
  storage.failSet = true;
  check(sandbox.lsGet('k') === null, 'lsGet swallows a throwing localStorage');
  var threw = false;
  try { sandbox.lsSet('k', 'v2'); } catch (e) { threw = true; }
  check(!threw, 'lsSet swallows a throwing localStorage');
  storage.failGet = false;
  storage.failSet = false;
}

function testScheduleRender() {
  rafQueue.length = 0;
  renderCalls = 0;
  sandbox.scheduleRender();
  sandbox.scheduleRender();
  sandbox.scheduleRender();
  check(rafQueue.length === 1, 'a burst queues one frame, got ' + rafQueue.length);
  rafQueue.shift()();
  check(renderCalls === 1, 'one render per frame, got ' + renderCalls);

  sandbox.scheduleRender();
  check(rafQueue.length === 1, 'the scheduler re-arms after a frame');
  rafQueue.shift()();

  sandbox.renderThrows = true;
  loggedErrors.length = 0;
  sandbox.scheduleRender();
  var threw = false;
  try { rafQueue.shift()(); } catch (e) { threw = true; }
  sandbox.renderThrows = false;
  check(!threw, 'a throwing render must not escape the frame');
  check(loggedErrors.length === 1 && loggedErrors[0] === 'render blew up',
    'the render error is logged, got ' + JSON.stringify(loggedErrors));
}

async function testRefreshHistory() {
  fetchResponse = { json: function () { return Promise.resolve([{ id: 1 }, { id: 2 }]); } };
  S.locked = false;
  S.history = [];
  bpRenders.length = 0;
  historyRendered = 0;
  sandbox.refreshHistory();
  await tick();
  check(JSON.stringify(S.history) === JSON.stringify([{ id: 1 }, { id: 2 }]), 'history stored');
  check(historyRendered === 1, 'history rendered once');
  check(JSON.stringify(bpRenders) === JSON.stringify(['bpOut', 'runTwinPrediction']),
    'each panel rendered exactly once, got ' + JSON.stringify(bpRenders));

  S.locked = true;
  S.history = ['keep'];
  bpRenders.length = 0;
  sandbox.refreshHistory();
  await tick();
  check(S.history[0] === 'keep', 'locked state ignores the refresh');
  check(bpRenders.length === 0, 'locked state renders nothing');
  S.locked = false;
}

testPushHist();
testPushHistRandom();
testSafeLocalStorage();
testScheduleRender();

testRefreshHistory().then(function () {
  if (failures) {
    console.error(failures + ' state cases failed');
    process.exit(1);
  }
  console.log('ok: 100 state cases');
}).catch(function (e) {
  console.error(e && e.stack || e);
  process.exit(1);
});
