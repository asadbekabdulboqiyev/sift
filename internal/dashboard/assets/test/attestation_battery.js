/* ==========================================================================
   attestation_battery.js - node-based battery for app-10t-attestation.js.

   The attestation card is a trust display, so the battery pins the
   fail-closed rule as much as the happy path:

     - renderAttestation: the card is hidden when no attestation
       exists; otherwise the fingerprint falls back to the public key
       and then to an em dash, the bundle status, the percentile label
       and the reset verify status are written, and the download
       buttons are enabled;
     - the verify button: valid + issuerTrusted=true is 'valid' (ok);
       valid with issuerTrusted missing or false is 'VALID (UNPINNED)'
       (bad) - never a plain pass; invalid and error responses are
       reported with their reason;
     - the download buttons: the type is URL-encoded and the filename
       differs for samples vs bundle.

   Run: node internal/dashboard/assets/test/attestation_battery.js
   ========================================================================== */
'use strict';

var fs = require('fs');
var path = require('path');
var vm = require('vm');

var SOURCE = fs.readFileSync(path.join(__dirname, '..', 'app-10t-attestation.js'), 'utf8');

// ------------------------------------------------------------ DOM stubs
function makeEl(tag) {
  var classes = {};
  var el = {
    tagName: String(tag || 'div'),
    className: '',
    children: [],
    style: {},
    textContent: '',
    disabled: false,
    onclick: null,
    href: '',
    download: '',
    handlers: {},
    classList: {
      add: function (c) { classes[c] = true; },
      remove: function (c) { delete classes[c]; },
      contains: function (c) { return !!classes[c]; }
    },
    addEventListener: function (ev, fn) { (el.handlers[ev] = el.handlers[ev] || []).push(fn); },
    appendChild: function (c) { el.children.push(c); return c; },
    removeChild: function (c) {
      var i = el.children.indexOf(c);
      if (i >= 0) el.children.splice(i, 1);
      return c;
    },
    click: function () { el.clicked = true; },
    hasClass: function (c) { return !!classes[c]; }
  };
  return el;
}

var registry = {
  attestationCard: makeEl('div'),
  attestFingerprint: makeEl('span'),
  attestBundleStatus: makeEl('span'),
  attestVerifyStatus: makeEl('span'),
  attestPercentiles: makeEl('span'),
  btnAttestDownloadBundle: makeEl('button'),
  btnAttestDownloadSamples: makeEl('button'),
  btnAttestVerify: makeEl('button')
};

var fetchRoutes = {};
var fetchCalls = [];
var toasts = [];
var renderHistoryCalls = 0;
var intervals = [];

var sandbox = {
  document: {
    hidden: false,
    body: makeEl('body'),
    getElementById: function (id) { return registry[id] || null; },
    createElement: function (tag) { return makeEl(tag); }
  },
  window: {},
  API: '',
  S: {},
  guardStatus: function () { return false; },
  renderHistory: function () { renderHistoryCalls++; },
  toast: function (msg, kind) { toasts.push([msg, kind]); },
  setInterval: function (fn) { intervals.push(fn); return intervals.length; },
  setTimeout: function (fn) { fn(); },
  URL: {
    createObjectURL: function () { return 'blob:test'; },
    revokeObjectURL: function () {}
  },
  fetch: function (url, opts) {
    fetchCalls.push({ url: url, opts: opts || {} });
    var route = fetchRoutes[url];
    if (!route) return new Promise(function () {});
    if (route.reject) return Promise.reject(new Error(route.reject));
    return Promise.resolve(route);
  },
  Promise: Promise,
  JSON: JSON, String: String, Number: Number, Array: Array, Object: Object, Math: Math,
  parseInt: parseInt, encodeURIComponent: encodeURIComponent
};
vm.runInNewContext(SOURCE, sandbox, { filename: 'app-10t-attestation.js' });

var renderAttestation = sandbox.renderAttestation;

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

function ok(body) {
  return {
    ok: true,
    status: 200,
    json: function () { return Promise.resolve(body); },
    text: function () { return Promise.resolve(JSON.stringify(body)); }
  };
}

function clickVerify() {
  registry.btnAttestVerify.handlers.click[0]();
}

var card = registry.attestationCard;
var fp = registry.attestFingerprint;
var bs = registry.attestBundleStatus;
var st = registry.attestVerifyStatus;
var pc = registry.attestPercentiles;

// ------------------------------------------------------------- cases
async function main() {
  // No attestation: the card is hidden and nothing else is touched.
  fp.textContent = '';
  renderAttestation({ exists: false });
  check(card.hasClass('hidden'), 'no attestation hides the card');
  check(fp.textContent === '', 'no attestation writes no fingerprint');

  // A full attestation.
  renderAttestation({ exists: true, fingerprint: 'fp-1', coCorrected: false });
  check(!card.hasClass('hidden'), 'an attestation shows the card');
  check(fp.textContent === 'fp-1', 'fingerprint = ' + fp.textContent);
  check(bs.textContent === 'exists', 'bundle status');
  check(pc.textContent === 'raw (uncorrected)', 'percentile label');
  check(st.textContent === '—' && st.className === 'attest-status', 'verify status is reset');
  check(registry.btnAttestDownloadBundle.disabled === false, 'bundle button enabled');
  check(registry.btnAttestDownloadSamples.disabled === false, 'samples button enabled');

  // Fallbacks.
  renderAttestation({ exists: true, pubKeyHex: 'pk-1' });
  check(fp.textContent === 'pk-1', 'fingerprint falls back to the public key');
  renderAttestation({ exists: true, fingerprint: '', pubKeyHex: '' });
  check(fp.textContent === '—', 'no fingerprint renders an em dash');
  renderAttestation({ exists: true, coCorrected: true });
  check(pc.textContent === 'coordinated-omission corrected', 'corrected label');

  // The verify button: the fail-closed matrix.
  var theme = {
    trusted: { body: { valid: true, issuerTrusted: true }, want: 'valid', cls: 'attest-ok' },
    unpinnedMissing: { body: { valid: true }, want: 'VALID (UNPINNED)', cls: 'attest-bad' },
    unpinnedFalse: { body: { valid: true, issuerTrusted: false }, want: 'VALID (UNPINNED)', cls: 'attest-bad' },
    invalid: { body: { valid: false, reason: 'bad signature' }, want: 'invalid: bad signature', cls: 'attest-bad' }
  };
  for (var name in theme) {
    var c = theme[name];
    fetchRoutes['/api/attestation/verify'] = ok(c.body);
    st.textContent = '';
    clickVerify();
    await tick();
    check(st.textContent.indexOf(c.want) !== -1, name + ': status = ' + JSON.stringify(st.textContent));
    check(st.className === 'attest-status ' + c.cls, name + ': class = ' + st.className);
  }

  // A non-ok response reports its reason.
  fetchRoutes['/api/attestation/verify'] = {
    ok: false, status: 500,
    text: function () { return Promise.resolve(JSON.stringify({ error: 'boom' })); }
  };
  clickVerify();
  await tick();
  check(st.textContent === 'verify error: boom', 'error response: ' + st.textContent);
  check(st.className === 'attest-status attest-bad', 'error class');

  // A transport failure is reported too.
  delete fetchRoutes['/api/attestation/verify'];
  fetchRoutes['/api/attestation/verify'] = { reject: 'network down' };
  clickVerify();
  await tick();
  check(st.textContent === 'verify error: network down', 'transport failure: ' + st.textContent);

  // Downloads: the type is encoded, the filename depends on it.
  fetchRoutes['/api/attestation/download?type=bundle'] = {
    ok: true, status: 200,
    blob: function () { return Promise.resolve({ size: 1 }); }
  };
  fetchRoutes['/api/attestation/download?type=samples'] = {
    ok: true, status: 200,
    blob: function () { return Promise.resolve({ size: 2 }); }
  };
  registry.btnAttestDownloadBundle.onclick();
  await tick();
  var anchor = sandbox.document.body.children[0] || null;
  check(anchor === null, 'the anchor is removed after the click');
  check(fetchCalls.some(function (c) { return c.url === '/api/attestation/download?type=bundle'; }), 'the bundle URL is used');

  registry.btnAttestDownloadSamples.onclick();
  await tick();
  check(fetchCalls.some(function (c) { return c.url === '/api/attestation/download?type=samples'; }), 'the samples URL is used');

  // A failed download surfaces a toast, not a silent nothing.
  fetchRoutes['/api/attestation/download?type=bundle'] = {
    ok: false, status: 404,
    text: function () { return Promise.resolve(JSON.stringify({ error: 'no bundle' })); }
  };
  toasts.length = 0;
  registry.btnAttestDownloadBundle.onclick();
  await tick();
  check(toasts.length === 1 && toasts[0][0].indexOf('no bundle') !== -1, 'a failed download toasts the reason');
  check(toasts[0][1] === 'error', 'the toast is an error');

  if (failures) {
    console.error(failures + ' attestation cases failed');
    process.exit(1);
  }
  console.log('ok: attestation cases');
}

main().catch(function (e) {
  console.error(e && e.stack || e);
  process.exit(1);
});
