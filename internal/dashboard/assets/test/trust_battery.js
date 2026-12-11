/* ==========================================================================
   trust_battery.js - node-based battery for app-17-trust.js.

   Loads the real trust and certificate assets into a stubbed DOM (so
   certFact/certClear are the production helpers) and pins:

     - trustRender: the empty state, the label fallback chain
       (label -> issuer -> "(no label)"), the fingerprint prefix, and the
       status/until/statement/accepted bits;
     - timelineRender: one li per stage, the tl-<state> class, name and
       state spans, and the joined detail line;
     - neither renderer ever assigns innerHTML: every server-derived
       string goes through textContent, so a hostile payload stays text.

   Run: node internal/dashboard/assets/test/trust_battery.js
   ========================================================================== */
'use strict';

var fs = require('fs');
var path = require('path');
var vm = require('vm');

var ASSETS = path.join(__dirname, '..');
var SOURCE = fs.readFileSync(path.join(ASSETS, 'app-12-certificate.js'), 'utf8') + '\n' +
  fs.readFileSync(path.join(ASSETS, 'app-17-trust.js'), 'utf8');

// ------------------------------------------------------------ DOM stubs
var innerHTMLSets = 0;

function makeEl(tag) {
  var el = {
    tagName: String(tag || 'div'),
    children: [],
    className: '',
    style: {},
    appendChild: function (c) { el.children.push(c); return c; },
    removeChild: function (c) {
      var i = el.children.indexOf(c);
      if (i >= 0) el.children.splice(i, 1);
      return c;
    },
    setAttribute: function () {},
    addEventListener: function () {}
  };
  var text = '';
  Object.defineProperty(el, 'textContent', {
    get: function () { return text; },
    set: function (v) { text = String(v); el.children.length = 0; }
  });
  Object.defineProperty(el, 'firstChild', {
    get: function () { return el.children.length ? el.children[0] : null; }
  });
  Object.defineProperty(el, 'innerHTML', {
    get: function () { return ''; },
    set: function () { innerHTMLSets++; }
  });
  return el;
}

var facts = makeEl('div');
var timeline = makeEl('div');
var registry = { trustFacts: facts, timelineList: timeline };

var sandbox = {
  document: {
    getElementById: function (id) { return registry[id] || null; },
    createElement: function (tag) { return makeEl(tag); }
  },
  API: '',
  guardStatus: null,
  // The panel's load-time IIFE calls fetch when #trustFacts exists; a fetch
  // that never settles keeps it inert while the renderers load as written.
  fetch: function () { return new Promise(function () {}); },
  Promise: Promise,
  Math: Math,
  JSON: JSON,
  String: String,
  Number: Number,
  Array: Array,
  Object: Object,
  parseInt: parseInt
};
vm.runInNewContext(SOURCE, sandbox, { filename: 'trust bundle' });

var trustRender = sandbox.trustRender;
var timelineRender = sandbox.timelineRender;

// ------------------------------------------------------------- helpers
var failures = 0;

function check(cond, msg) {
  if (!cond) {
    failures++;
    console.error('FAIL: ' + msg);
  }
}

function makeRng(seed) {
  var s = seed >>> 0;
  return function () {
    s = (s * 1664525 + 1013904223) >>> 0;
    return s;
  };
}

function factValue(fact) { return fact.children[1].textContent; }
function factLabel(fact) { return fact.children[0].textContent; }

// ------------------------------------------------------------- cases
// Empty state.
trustRender({});
check(facts.children.length === 1, 'empty state: one fact, got ' + facts.children.length);
check(factLabel(facts.children[0]) === 'Pinned issuers', 'empty state label');
check(factValue(facts.children[0]) === 'none yet', 'empty state value');

// Full entry: every bit, in order.
var fp = 'abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789';
trustRender({ issuers: [{
  label: 'Root CA', issuer: 'ignored', status: 'pinned', not_after: '2027-01-01',
  sequence: 42, accepted: true, fingerprint: fp
}] });
check(facts.children.length === 1, 'one issuer: one fact');
check(factLabel(facts.children[0]) === 'Root CA', 'explicit label wins');
check(factValue(facts.children[0]) === fp.slice(0, 24) + '… · pinned · until 2027-01-01 · statement 42 · accepted now',
  'full entry value = ' + factValue(facts.children[0]));

// Fallbacks and defaults.
trustRender({ issuers: [
  { issuer: 'Issuer X', fingerprint: 'ab', accepted: false },
  { fingerprint: 'cd' }
] });
check(facts.children.length === 2, 'two issuers: two facts');
check(factLabel(facts.children[0]) === 'Issuer X', 'issuer is the second fallback');
check(factValue(facts.children[0]) === 'ab… · manual · not accepted now', 'defaults: manual status');
check(factLabel(facts.children[1]) === '(no label)', 'no label fallback');

// A falsy sequence is not shown (sequence starts at 1).
trustRender({ issuers: [{ label: 'L', sequence: 0, accepted: true, fingerprint: 'ff' }] });
check(factValue(facts.children[0]) === 'ff… · manual · accepted now', 'sequence 0 hidden');

// Timeline.
timelineRender({ stages: [
  { name: 'Issued', state: 'done', detail: { at: '2026-01-01', by: 'issuer' } },
  { name: 'Anchored', state: 'active' },
  { name: 'Witness' }
] });
check(timeline.children.length === 3, 'one li per stage, got ' + timeline.children.length);
var li0 = timeline.children[0];
check(li0.className === 'timeline-item tl-done', 'li class = ' + li0.className);
check(li0.children[0].className === 'timeline-name' && li0.children[0].textContent === 'Issued', 'stage name span');
check(li0.children[1].className === 'timeline-state' && li0.children[1].textContent === 'done', 'stage state span');
check(li0.children[2].className === 'timeline-detail', 'detail div appended');
check(li0.children[2].textContent === 'at: 2026-01-01 · by: issuer', 'detail joined: ' + li0.children[2].textContent);
check(timeline.children[1].children.length === 2, 'no detail div without detail');
check(timeline.children[2].className === 'timeline-item tl-pending', 'missing state defaults to pending');

timelineRender({});
check(timeline.children.length === 0, 'empty timeline clears the list');

// Hostile payloads stay text: innerHTML is never assigned and the payload
// appears literally in textContent.
var payload = '"><img src=x onerror=alert(1)>';
trustRender({ issuers: [{ label: payload, status: payload, not_after: payload, sequence: 1, accepted: true, fingerprint: payload }] });
timelineRender({ stages: [{ name: payload, state: payload, detail: { k: payload } }] });
check(innerHTMLSets === 0, 'innerHTML was assigned ' + innerHTMLSets + ' times');
check(factLabel(facts.children[0]) === payload, 'label payload is literal text');
check(timeline.children[0].children[0].textContent === payload, 'stage name payload is literal text');
check(timeline.children[0].children[2].textContent === 'k: ' + payload, 'detail payload is literal text');

// Randomized: counts and invariants hold for any issuer/stage shape.
var rng = makeRng(20261211);
for (var i = 0; i < 100; i++) {
  var n = rng() % 5;
  var issuers = [];
  for (var j = 0; j < n; j++) {
    var e = { fingerprint: Math.floor(rng()).toString(16) };
    if (rng() % 2) e.label = 'L' + (rng() % 10);
    else if (rng() % 2) e.issuer = 'I' + (rng() % 10);
    if (rng() % 2) e.status = 'pinned';
    if (rng() % 2) e.not_after = '2027-01-01';
    if (rng() % 2) e.sequence = 1 + (rng() % 99);
    e.accepted = rng() % 2 === 1;
    issuers.push(e);
  }
  trustRender({ issuers: issuers });
  check(facts.children.length === (n || 1), 'case ' + i + ': fact count');
  if (n) {
    for (var k = 0; k < n; k++) {
      var v = factValue(facts.children[k]);
      check(v.indexOf(String(issuers[k].fingerprint).slice(0, 24) + '… · ') === 0,
        'case ' + i + '/' + k + ': fingerprint prefix');
      check(v.slice(-('accepted now'.length)) === (issuers[k].accepted ? 'accepted now' : 'accepted now'.replace('accepted', 'not accepted')),
        'case ' + i + '/' + k + ': accepted suffix');
    }
  }

  var m = rng() % 5;
  var stages = [];
  for (var s = 0; s < m; s++) {
    var st = { name: 'S' + s };
    if (rng() % 2) st.state = ['done', 'active', 'pending'][rng() % 3];
    if (rng() % 2) st.detail = { x: rng() % 10 };
    stages.push(st);
  }
  timelineRender({ stages: stages });
  check(timeline.children.length === m, 'case ' + i + ': stage count');
}
check(innerHTMLSets === 0, 'innerHTML was assigned during the randomized cases');

if (failures) {
  console.error(failures + ' trust cases failed');
  process.exit(1);
}
console.log('ok: 100 trust cases');
