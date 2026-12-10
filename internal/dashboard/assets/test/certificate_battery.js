/* ==========================================================================
   certificate_battery.js - node-based battery for app-12-certificate.js.

   Loads the real certificate asset into a stubbed DOM (no jsdom
   dependency) and pins the QR payload contract, which is what a scanned
   certificate resolves to:

     - no certificate -> empty payload (nothing to scan);
     - a certificate with an id -> the verifier URL on this origin, with the
       id percent-encoded, and it round-trips exactly through
       decodeURIComponent (ids contain ':', '/', spaces and unicode);
     - no id but an assessment -> the compact JSON form with the document
       hash, version, id and type;
     - a payload over 240 characters drops the version field rather than
       producing an unscannable QR.

   Run: node internal/dashboard/assets/test/certificate_battery.js
   ========================================================================== */
'use strict';

var fs = require('fs');
var path = require('path');
var vm = require('vm');

var SOURCE = fs.readFileSync(path.join(__dirname, '..', 'app-12-certificate.js'), 'utf8');

// ------------------------------------------------------------ DOM stubs
function makeEl() {
  var el = {
    children: [],
    style: {},
    className: '',
    classList: { add: function () {}, remove: function () {}, toggle: function () {}, contains: function () { return false; } },
    setAttribute: function () {},
    getAttribute: function () { return null; },
    appendChild: function (c) { el.children.push(c); return c; },
    addEventListener: function () {},
    removeChild: function (c) { var i = el.children.indexOf(c); if (i >= 0) el.children.splice(i, 1); return c; },
    querySelector: function () { return null; },
    querySelectorAll: function () { return []; }
  };
  Object.defineProperty(el, 'textContent', { get: function () { return ''; }, set: function () {} });
  Object.defineProperty(el, 'firstChild', { get: function () { return el.children[0] || null; } });
  return el;
}

function newPage(origin) {
  var ids = {};
  var doc = {
    getElementById: function (id) { return ids[id] || (ids[id] = makeEl()); },
    createElement: function () { return makeEl(); },
    querySelectorAll: function () { return []; },
    addEventListener: function () {}
  };
  var sandbox = {
    document: doc,
    window: { location: { origin: origin } },
    console: console,
    Math: Math, Number: Number, String: String, Array: Array, Object: Object,
    JSON: JSON, encodeURIComponent: encodeURIComponent, isNaN: isNaN, parseInt: parseInt,
    setTimeout: function () {}, clearTimeout: function () {}
  };
  vm.runInNewContext(SOURCE, sandbox, { filename: 'app-12-certificate.js' });
  return sandbox;
}

// ------------------------------------------------------------- cases
var failures = 0;
function check(cond, msg) { if (!cond) throw new Error(msg); }
function runCase(name, fn) {
  try { fn(); } catch (e) { failures++; console.error('FAIL ' + name + ': ' + e.message); }
}

var ORIGIN = 'https://sift.example';
var page = newPage(ORIGIN);

runCase('no certificate means no payload', function () {
  check(page.certQrPayload(null) === '', 'null certificate produced a payload');
  check(page.certQrPayload(undefined) === '', 'undefined certificate produced a payload');
});

function seeded(i) { return (i * 2654435761) % 4294967296; }
var ALPHABET = ['a', 'Z', '0', ':', '/', ' ', '-', '_', 'é', '中', '&', '?', '#', '%'];

for (var i = 0; i < 100; i++) {
  (function (n) {
    var id = '';
    var len = 1 + (Math.abs(seeded(n)) % 24);
    for (var k = 0; k < len; k++) id += ALPHABET[Math.abs(seeded(n + k + 1)) % ALPHABET.length];
    runCase('id round-trip #' + n, function () {
      var payload = page.certQrPayload({ certificate_id: id });
      var prefix = ORIGIN + '/verify?id=';
      check(payload.indexOf(prefix) === 0, 'payload is not the verifier URL: ' + payload);
      var encoded = payload.slice(prefix.length);
      check(encoded.indexOf('?') < 0 && encoded.indexOf('#') < 0 && encoded.indexOf('&') < 0,
        'raw id separators leaked into the query: ' + encoded);
      check(decodeURIComponent(encoded) === id,
        'id did not round-trip: ' + JSON.stringify(decodeURIComponent(encoded)) + ' vs ' + JSON.stringify(id));
    });
  })(i);
}

runCase('no id falls back to the compact JSON form', function () {
  var payload = page.certQrPayload({
    assessment: { document_sha: 'deadbeef' },
    version: 'ss-cert/v3'
  });
  var obj = JSON.parse(payload);
  check(obj.v === 1 && obj.type === 'sift.certificate', 'type fields missing: ' + payload);
  check(obj.id === '' && obj.sha === 'deadbeef' && obj.ver === 'ss-cert/v3', 'fields lost: ' + payload);
});

runCase('an over-long payload drops the version, stays scannable', function () {
  // document_sha is always a 64-char SHA-256 in practice; a long version is
  // what can push the full form over the QR limit.
  var sha = new Array(65).join('a');
  var payload = page.certQrPayload({
    assessment: { document_sha: sha },
    version: new Array(301).join('v')
  });
  check(payload.length <= 240, 'payload is ' + payload.length + ' chars, over the QR limit');
  var obj = JSON.parse(payload);
  check(obj.sha === sha, 'document hash lost or truncated');
  check(!('ver' in obj), 'version kept in the fallback: ' + payload);
});

if (failures) {
  console.error(failures + ' certificate cases failed');
  process.exit(1);
}
console.log('ok: 100 certificate cases');
