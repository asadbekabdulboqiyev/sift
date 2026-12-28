/* ==========================================================================
   certificate_verify_battery.js - node-based battery for
   app-12c-certificate-verify.js.

   certVerifyFile decides the content type sent to /api/certificate/verify
   and renders the verdict, so the battery pins:

     - the type decision: PDF by name or MIME (sent as an ArrayBuffer),
       HTML by name, MIME or a body starting with '<', JSON only when the
       text actually parses, and an unsupported file is reported without
       any request;
     - the VALID branch: verdict text, the facts, a missing document_sha
       rendered as an em dash (it once dereferenced an undefined variable
       and fell into the generic error path), the store chain line and
       the QR redraw;
     - the REVOKED, INVALID and transport-failure branches.

   Run: node internal/dashboard/assets/test/certificate_verify_battery.js
   ========================================================================== */
'use strict';

var fs = require('fs');
var path = require('path');
var vm = require('vm');

var SOURCE = fs.readFileSync(path.join(__dirname, '..', 'app-12c-certificate-verify.js'), 'utf8');

// ------------------------------------------------------------ DOM stubs
function makeEl(tag) {
  var classes = {};
  var el = {
    tagName: String(tag || 'div'),
    className: '',
    children: [],
    style: {},
    textContent: '',
    classList: {
      add: function (c) { classes[c] = true; },
      remove: function (c) { delete classes[c]; },
      contains: function (c) { return !!classes[c]; }
    },
    appendChild: function (c) { el.children.push(c); return c; },
    removeChild: function (c) {
      var i = el.children.indexOf(c);
      if (i >= 0) el.children.splice(i, 1);
      return c;
    },
    hasClass: function (c) { return !!classes[c]; }
  };
  Object.defineProperty(el, 'firstChild', {
    get: function () { return el.children.length ? el.children[0] : null; }
  });
  return el;
}

var registry = {};
var fetchCalls = [];
var responseBody = null;
var fetchFails = false;
var facts = [];
var qrDraws = [];
var toasts = [];
var certState = {};

function FileReader() {}
FileReader.prototype.readAsText = function (file) { this.result = file.content; this.onload(); };
FileReader.prototype.readAsArrayBuffer = function (file) { this.result = file.content; this.onload(); };

var sandbox = {
  document: {
    getElementById: function (id) {
      if (!registry[id]) registry[id] = makeEl('div');
      return registry[id];
    },
    createElement: function (tag) { return makeEl(tag); }
  },
  API: '',
  FileReader: FileReader,
  fetch: function (url, opts) {
    fetchCalls.push({ url: url, opts: opts || {} });
    if (fetchFails) return Promise.reject(new Error('network down'));
    return Promise.resolve({
      ok: true,
      status: 200,
      json: function () { return Promise.resolve(responseBody); }
    });
  },
  guardStatus: function () { return false; },
  certVerifyStatusMsg: null, // replaced below with a spy that keeps the real element write
  certAppendFact: function (node, label, value) {
    facts.push([label, value]);
    node.appendChild(makeEl('div'));
  },
  certDrawQr: function (id, hint, data) { qrDraws.push(data); },
  certState: certState,
  toast: function (msg, kind) { toasts.push([msg, kind]); },
  Promise: Promise,
  JSON: JSON, String: String, Number: Number, Array: Array, Object: Object, Math: Math,
  parseInt: parseInt
};
sandbox.window = sandbox;
vm.runInNewContext(SOURCE, sandbox, { filename: 'app-12c-certificate-verify.js' });

var certVerifyFile = sandbox.certVerifyFile;

// Pre-create the elements the renderer looks up lazily.
['certVerifyStatus', 'certVerifyVerdict', 'certVerifyFacts', 'certVerifyChain',
 'certVerifyResult', 'certVerifyQrWrap', 'certVerifyQrHint'].forEach(function (id) {
  sandbox.document.getElementById(id);
});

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

function statusText() {
  return registry.certVerifyStatus.textContent;
}

function verdictText() {
  return registry.certVerifyVerdict.textContent;
}

function factValue(label) {
  for (var i = 0; i < facts.length; i++) if (facts[i][0] === label) return facts[i][1];
  return undefined;
}

function reset() {
  fetchCalls.length = 0;
  facts.length = 0;
  qrDraws.length = 0;
  toasts.length = 0;
  responseBody = null;
  fetchFails = false;
  registry.certVerifyStatus.textContent = '';
  registry.certVerifyVerdict.textContent = '';
}

// ------------------------------------------------------------- cases
async function main() {
  // Type decision.
  reset();
  certVerifyFile({ name: 'a.pdf', type: '', content: 'PDFBYTES' });
  await tick();
  check(fetchCalls.length === 1, 'a PDF triggers one request');
  check(fetchCalls[0].opts.headers['Content-Type'] === 'application/pdf', 'PDF content type');
  check(fetchCalls[0].opts.body === 'PDFBYTES', 'PDF body is the raw buffer');

  reset();
  certVerifyFile({ name: 'a.bin', type: 'application/pdf', content: 'BYTES' });
  await tick();
  check(fetchCalls[0].opts.headers['Content-Type'] === 'application/pdf', 'PDF by MIME type');

  reset();
  certVerifyFile({ name: 'a.json', type: '', content: '{"x":1}' });
  await tick();
  check(fetchCalls[0].opts.headers['Content-Type'] === 'application/json', 'valid JSON content type');

  reset();
  certVerifyFile({ name: 'a.txt', type: '', content: '   <html><body>x' });
  await tick();
  check(fetchCalls[0].opts.headers['Content-Type'] === 'text/html', 'a body starting with < is HTML');
  check(fetchCalls[0].opts.body === '   <html><body>x', 'HTML body keeps the text');

  reset();
  certVerifyFile({ name: 'a.HTM', type: '', content: 'hello' });
  await tick();
  check(fetchCalls[0].opts.headers['Content-Type'] === 'text/html', 'HTML by extension (case-insensitive)');

  reset();
  certVerifyFile({ name: 'a.txt', type: '', content: 'not json' });
  await tick();
  check(fetchCalls.length === 0, 'an unsupported file sends nothing');
  check(statusText().indexOf('Unsupported file') !== -1, 'the unsupported file is reported');

  reset();
  certVerifyFile(null);
  await tick();
  check(fetchCalls.length === 0, 'no file is a no-op');

  // VALID with a document hash.
  reset();
  responseBody = { valid: true, certificate_id: 'cert-1', target: 'https://x', grade: 'A', verdict: 'pass', risk_score: 0, signed_at: 'now', version: 'v1', document_sha: 'abc123', findings_count: 2, covered: ['A01', 'A02'], chain_intact: true };
  certVerifyFile({ name: 'a.json', content: '{"x":1}' });
  await tick();
  check(verdictText().indexOf('VALID') === 0, 'VALID verdict, got ' + verdictText());
  check(factValue('Document SHA-256') === 'abc123', 'the document hash is shown');
  check(factValue('Risk score') === '0/100', 'a zero risk score is shown, not a dash');
  check(certState.certId === 'cert-1', 'the certificate id is remembered');
  check(registry.certVerifyChain.children.length === 1, 'the chain line is appended');
  check(registry.certVerifyChain.children[0].className === 'chain-ok', 'an intact chain is ok');
  check(qrDraws.length === 1, 'the QR is redrawn');
  check(statusText() === 'Certificate is valid.', 'the valid status');
  check(toasts.length === 1 && toasts[0][1] === 'ok', 'the valid toast');

  // VALID without a document hash: the em dash, not the generic error path.
  reset();
  responseBody = { valid: true, certificate_id: 'cert-2', document_sha: '', assessment: { document_sha: 'from-assessment' }, covered: [], chain_intact: false };
  certVerifyFile({ name: 'a.json', content: '{}' });
  await tick();
  check(verdictText().indexOf('VALID') === 0, 'VALID verdict with a missing hash, got ' + verdictText());
  check(factValue('Document SHA-256') === 'from-assessment', 'the assessment fallback hash');
  check(registry.certVerifyChain.children[0].className === 'chain-bad', 'a broken chain is flagged');
  check(statusText() !== 'Could not reach the dashboard API.', 'a missing hash must not look like a transport error');

  reset();
  responseBody = { valid: true, certificate_id: 'cert-3', document_sha: '', covered: [] };
  certVerifyFile({ name: 'a.json', content: '{}' });
  await tick();
  check(factValue('Document SHA-256') === '—', 'no hash at all renders an em dash');

  // REVOKED.
  reset();
  responseBody = { valid: false, revoked: true, reason: 'key compromised', certificate_id: 'cert-4', revoked_at: 'yesterday' };
  certVerifyFile({ name: 'a.json', content: '{}' });
  await tick();
  check(verdictText().indexOf('REVOKED') === 0, 'REVOKED verdict');
  check(verdictText().indexOf('key compromised') !== -1, 'the revocation reason is shown');
  check(factValue('Revoked at') === 'yesterday', 'the revocation time is shown');

  // INVALID.
  reset();
  responseBody = { valid: false, reason: 'signature mismatch' };
  certVerifyFile({ name: 'a.json', content: '{}' });
  await tick();
  check(verdictText().indexOf('INVALID') === 0, 'INVALID verdict');
  check(verdictText().indexOf('signature mismatch') !== -1, 'the invalid reason is shown');

  // Transport failure.
  reset();
  fetchFails = true;
  certVerifyFile({ name: 'a.json', content: '{}' });
  await tick();
  check(statusText() === 'Could not reach the dashboard API.', 'a transport failure is reported');

  if (failures) {
    console.error(failures + ' certificate-verify cases failed');
    process.exit(1);
  }
  console.log('ok: certificate-verify cases');
}

main().catch(function (e) {
  console.error(e && e.stack || e);
  process.exit(1);
});
