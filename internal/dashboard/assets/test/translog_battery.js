/* ==========================================================================
   translog_battery.js - node-based battery for app-16-translog.js.

   Loads the real translog asset and pins its browser-side Merkle
   verification (RFC 6962 inclusion proofs), which is deliberately an
   independent reimplementation of the Go engine and therefore has no Go
   counterpart to lean on:

     - a valid inclusion proof verifies for every (size, index) pair;
     - a tampered leaf, root or proof node is rejected;
     - a truncated or extended proof is rejected;
     - a proof checked against the wrong index is rejected;
     - size 1 (empty proof) and the last leaf are handled;
     - hexToBytes/bytesEqual round-trip.

   The reference tree and path builders below are written from the RFC's
   recursive definition (MTH and PATH), not from the asset's iterative
   fn/sn algorithm, so a bug in one does not hide a bug in the other.

   Run: node internal/dashboard/assets/test/translog_battery.js
   ========================================================================== */
'use strict';

var fs = require('fs');
var path = require('path');
var vm = require('vm');
var webcrypto = require('crypto').webcrypto;

var SOURCE = fs.readFileSync(path.join(__dirname, '..', 'app-16-translog.js'), 'utf8');

// ------------------------------------------------------------ load the asset
var sandbox = {
  crypto: webcrypto,
  Uint8Array: Uint8Array,
  Promise: Promise,
  Array: Array,
  Math: Math,
  JSON: JSON,
  String: String,
  Number: Number,
  parseInt: parseInt,
  document: { getElementById: function () { return null; } },
  // The asset's load-time IIFE binds buttons (all absent) and fires two
  // fetches. A fetch that never settles keeps the panel inert while the pure
  // Merkle functions load exactly as written.
  API: '',
  guardStatus: null,
  fetch: function () { return new Promise(function () {}); }
};
vm.runInNewContext(SOURCE, sandbox, { filename: 'app-16-translog.js' });

var verifyInclusionJS = sandbox.verifyInclusionJS;
var hexToBytes = sandbox.hexToBytes;
var bytesEqual = sandbox.bytesEqual;

// ---------------------------------------------------- RFC 6962 reference
function sha256(bytes) {
  return webcrypto.subtle.digest('SHA-256', bytes).then(function (d) {
    return new Uint8Array(d);
  });
}

function refHash(left, right) {
  var buf = new Uint8Array(1 + left.length + right.length);
  buf[0] = 1; // node prefix
  buf.set(left, 1);
  buf.set(right, 1 + left.length);
  return sha256(buf);
}

// MTH: the RFC's recursive definition over the full leaf list.
function refRoot(leaves) {
  if (leaves.length === 1) return Promise.resolve(leaves[0]);
  var k = 1;
  while (k * 2 < leaves.length) k *= 2;
  return Promise.all([refRoot(leaves.slice(0, k)), refRoot(leaves.slice(k))])
    .then(function (h) { return refHash(h[0], h[1]); });
}

// PATH: same split, appending the sibling subtree hash on the way back up.
function refPath(m, leaves) {
  var n = leaves.length;
  if (n === 1) return Promise.resolve([]);
  var k = 1;
  while (k * 2 < n) k *= 2;
  if (m < k) {
    return Promise.all([refPath(m, leaves.slice(0, k)), refRoot(leaves.slice(k))])
      .then(function (r) { return r[0].concat([r[1]]); });
  }
  return Promise.all([refPath(m - k, leaves.slice(k)), refRoot(leaves.slice(0, k))])
    .then(function (r) { return r[0].concat([r[1]]); });
}

// ------------------------------------------------------------- helpers
var failures = 0;

function check(cond, msg) {
  if (!cond) {
    failures++;
    console.error('FAIL: ' + msg);
  }
}

// Deterministic PRNG so a failing case is reproducible from its index.
function makeRng(seed) {
  var s = seed >>> 0;
  return function () {
    s = (s * 1664525 + 1013904223) >>> 0;
    return s;
  };
}

function randomBytes(rng) {
  var out = new Uint8Array(32);
  for (var i = 0; i < out.length; i++) out[i] = rng() & 0xff;
  return out;
}

function flipFirstByte(bytes) {
  var c = new Uint8Array(bytes.length);
  c.set(bytes);
  c[0] ^= 1;
  return c;
}

// ------------------------------------------------------------- cases
async function main() {
  // hexToBytes / bytesEqual contracts.
  var h = hexToBytes('00ff10');
  check(h.length === 3 && h[0] === 0 && h[1] === 255 && h[2] === 16, 'hexToBytes(00ff10) = ' + h);
  check(bytesEqual(new Uint8Array([1, 2]), new Uint8Array([1, 2])), 'bytesEqual equal arrays');
  check(!bytesEqual(new Uint8Array([1, 2]), new Uint8Array([1, 3])), 'bytesEqual differing arrays');
  check(!bytesEqual(new Uint8Array([1]), new Uint8Array([1, 0])), 'bytesEqual differing lengths');
  check(!bytesEqual(null, new Uint8Array([1])), 'bytesEqual null');

  var rng = makeRng(20261211);
  for (var i = 0; i < 100; i++) {
    var n = 1 + (rng() % 64);
    var idx = rng() % n;
    var leaves = [];
    for (var j = 0; j < n; j++) leaves.push(randomBytes(rng));

    var root = await refRoot(leaves);
    var proof = await refPath(idx, leaves);
    var tag = 'case ' + i + ' (n=' + n + ', idx=' + idx + ')';

    check(await verifyInclusionJS(idx, n, leaves[idx], proof, root), tag + ': valid proof rejected');

    check(!(await verifyInclusionJS(idx, n, flipFirstByte(leaves[idx]), proof, root)),
      tag + ': tampered leaf accepted');
    check(!(await verifyInclusionJS(idx, n, leaves[idx], proof, flipFirstByte(root))),
      tag + ': tampered root accepted');

    if (proof.length) {
      var pi = rng() % proof.length;
      var badProof = proof.slice();
      badProof[pi] = flipFirstByte(badProof[pi]);
      check(!(await verifyInclusionJS(idx, n, leaves[idx], badProof, root)),
        tag + ': tampered proof node accepted');
      check(!(await verifyInclusionJS(idx, n, leaves[idx], proof.slice(0, -1), root)),
        tag + ': truncated proof accepted');
      check(!(await verifyInclusionJS(idx, n, leaves[idx], proof.concat([proof[0]]), root)),
        tag + ': extended proof accepted');
    }

    if (n > 1) {
      var wrong = (idx + 1) % n;
      check(!(await verifyInclusionJS(wrong, n, leaves[idx], proof, root)),
        tag + ': proof accepted under the wrong index');
    }
  }

  // Edge cases with a fixed tree: size 1 has an empty proof, and the last
  // leaf of an odd-sized tree exercises the fn === sn branch.
  var single = [randomBytes(rng)];
  var singleRoot = await refRoot(single);
  check(await verifyInclusionJS(0, 1, single[0], [], singleRoot), 'size 1: empty proof rejected');

  var five = [];
  for (var k = 0; k < 5; k++) five.push(randomBytes(rng));
  var fiveRoot = await refRoot(five);
  var lastProof = await refPath(4, five);
  check(await verifyInclusionJS(4, 5, five[4], lastProof, fiveRoot), 'last leaf of 5 rejected');

  if (failures) {
    console.error(failures + ' translog cases failed');
    process.exit(1);
  }
  console.log('ok: 100 translog cases');
}

main().catch(function (e) {
  console.error(e && e.stack || e);
  process.exit(1);
});
