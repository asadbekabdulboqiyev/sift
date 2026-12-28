/* ==========================================================================
   scanners_battery.js - node-based battery for app-10-scanners.js.

   Every scanner panel renders target-derived data. The battery drives all
   nine renderers with hostile payloads in every field they print and
   requires, for each one:

     - no exception;
     - no innerHTML assignment anywhere (the stub counts them; these
       panels are textContent-only by design);
     - the payload appears literally in the rendered text.

   Run: node internal/dashboard/assets/test/scanners_battery.js
   ========================================================================== */
'use strict';

var fs = require('fs');
var path = require('path');
var vm = require('vm');

var ASSETS = path.join(__dirname, '..');
var SOURCE = fs.readFileSync(path.join(ASSETS, 'app-10-scanners.js'), 'utf8') + '\n' +
  fs.readFileSync(path.join(ASSETS, 'app-10a-crawl.js'), 'utf8');

// ------------------------------------------------------------ DOM stubs
var innerHTMLSets = 0;

function makeEl(tag) {
  var classes = {};
  var el = {
    tagName: String(tag || 'div'),
    className: '',
    children: [],
    style: {},
    value: '',
    handlers: {},
    classList: {
      add: function (c) { classes[c] = true; },
      remove: function (c) { delete classes[c]; },
      contains: function (c) { return !!classes[c]; },
      toggle: function (c, on) { if (on) classes[c] = true; else delete classes[c]; }
    },
    appendChild: function (c) { el.children.push(c); return c; },
    removeChild: function (c) {
      var i = el.children.indexOf(c);
      if (i >= 0) el.children.splice(i, 1);
      return c;
    },
    addEventListener: function (ev, fn) { (el.handlers[ev] = el.handlers[ev] || []).push(fn); },
    setAttribute: function () {},
    getAttribute: function () { return null; },
    focus: function () {},
    scrollIntoView: function () {},
    querySelector: function () { return null; }
  };
  var text = '';
  Object.defineProperty(el, 'textContent', {
    get: function () { return text; },
    set: function (v) { text = String(v); el.children.length = 0; }
  });
  Object.defineProperty(el, 'innerHTML', {
    get: function () { return ''; },
    set: function () { innerHTMLSets++; }
  });
  Object.defineProperty(el, 'firstChild', {
    get: function () { return el.children.length ? el.children[0] : null; }
  });
  return el;
}

var registry = {};
var sandbox = {
  document: {
    getElementById: function (id) {
      if (!registry[id]) registry[id] = makeEl('div');
      return registry[id];
    },
    createElement: function (tag) { return makeEl(tag); },
    querySelector: function () { return null; },
    querySelectorAll: function () { return []; }
  },
  window: {},
  API: '',
  toast: function () {},
  guardStatus: function () { return false; },
  setLocked: function () {},
  hideSummary: function () {}, // bundle-global, from app-04
  viewReport: function () {},
  startRun: function () {},
  updateFieldHints: function () {},
  bindSlider: function () {},
  fmtUsersHint: function () { return ''; },
  fmtDurationHint: function () { return ''; },
  closeLocked: function () {},
  connect: function () {},
  S: {},
  fetch: function () { return new Promise(function () {}); },
  setTimeout: function () {},
  Math: Math, JSON: JSON, String: String, Number: Number, Array: Array, Object: Object,
  parseInt: parseInt, parseFloat: parseFloat, isNaN: isNaN, isFinite: isFinite,
  encodeURIComponent: encodeURIComponent
};
vm.runInNewContext(SOURCE, sandbox, { filename: 'app-10-scanners.js' });

// ------------------------------------------------------------- helpers
var failures = 0;

function check(cond, msg) {
  if (!cond) {
    failures++;
    console.error('FAIL: ' + msg);
  }
}

function walk(node, fn) {
  fn(node);
  (node.children || []).forEach(function (c) { walk(c, fn); });
}

function registryText() {
  var out = [];
  Object.keys(registry).forEach(function (id) {
    walk(registry[id], function (n) { if (n.textContent) out.push(n.textContent); });
  });
  return out.join(' | ');
}

var PAYLOAD = '"><img src=x onerror=alert(1)>';

function run(name, fn) {
  innerHTMLSets = 0;
  var threw = null;
  try { fn(); } catch (e) { threw = e; }
  check(threw === null, name + ' threw: ' + (threw && threw.message));
  check(innerHTMLSets === 0, name + ' assigned innerHTML ' + innerHTMLSets + ' times');
  check(registryText().indexOf(PAYLOAD) !== -1, name + ': the payload is not rendered as text');
}

// ------------------------------------------------------------- cases
run('crawlRender', function () {
  sandbox.crawlRender({
    target: PAYLOAD, scope: [PAYLOAD], pages: 3, endpoints: 2, duration_sec: 1.5,
    gate: { requests_sent: 4, requests_refused: 1, refused_out_of_scope: 1 },
    discovered: [{ url: PAYLOAD, method: PAYLOAD, params: [PAYLOAD], kind: PAYLOAD, found_at: PAYLOAD }],
    notes: [PAYLOAD]
  });
});

run('fuzzRender', function () {
  sandbox.fuzzRender({
    target: PAYLOAD, scope: [PAYLOAD], sent: 4, refused: 1, interesting: 2,
    gate: { requests_sent: 4, requests_refused: 1 },
    findings: [{ path: PAYLOAD, status: PAYLOAD, length: PAYLOAD }],
    notes: [PAYLOAD]
  });
});

run('subdomainRender', function () {
  sandbox.subdomainRender({
    target: PAYLOAD, found: 2, resolved: 1,
    subdomains: [{ subdomain: PAYLOAD, ip: PAYLOAD }],
    notes: [PAYLOAD]
  });
});

run('portscanRender', function () {
  sandbox.portscanRender({
    target: PAYLOAD, opened: 1, closed: 2,
    ports: [{ port: PAYLOAD, service: PAYLOAD, state: PAYLOAD }],
    notes: [PAYLOAD]
  });
});

run('dirbustRender', function () {
  sandbox.dirbustRender({
    target: PAYLOAD, found: 1,
    entries: [{ path: PAYLOAD, status: PAYLOAD, size: PAYLOAD }],
    notes: [PAYLOAD]
  });
});

run('sslscanRender', function () {
  sandbox.sslscanRender({
    target: PAYLOAD, valid: true, expired: false, issuer: PAYLOAD,
    version: PAYLOAD, cipher: PAYLOAD, protocols: { 'TLS 1.0': true },
    issues: [PAYLOAD]
  });
});

run('jwtRender', function () {
  sandbox.jwtRender({ valid: false, algo_confusion: true, issues: [PAYLOAD] });
});

run('graphqlRender', function () {
  sandbox.graphqlRender({
    endpoint: PAYLOAD, reachable: true, introspection: false,
    types: [{ name: PAYLOAD, kind: PAYLOAD }],
    issues: [PAYLOAD]
  });
});

run('websocketRender', function () {
  sandbox.websocketRender({ url: PAYLOAD, connected: true, subprotocol: PAYLOAD, issues: [PAYLOAD] });
});

if (failures) {
  console.error(failures + ' scanner cases failed');
  process.exit(1);
}
console.log('ok: scanner cases');
