#!/usr/bin/env node
//
// json-enc-compare.mjs — differential comparison of the portal's Go-compatible
// JSON string/float encoding (goQuote/goFloat) against Go's encoding/json.
//
// Corpus: every BMP code point (surrogates excluded), a sample of astral code
// points, hand-picked floats and thousands of random float64 bit patterns.
//
// Usage:
//   node scripts/json-enc-compare.mjs [randomFloats] [seed]
//
// Exit: 0 when every value encodes identically, 1 otherwise.

import { spawnSync } from 'node:child_process';
import { goQuote, goFloat } from '../web/trust-portal/certificate.mjs';

const RANDOM_FLOATS = Number(process.argv[2] || 5000);
let state = (Number(process.argv[3] || 7) >>> 0) || 7;
function rand32() {
  state |= 0;
  state = (state + 0x6d2b79f5) | 0;
  let t = Math.imul(state ^ (state >>> 15), 1 | state);
  t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
  return (t ^ (t >>> 14)) >>> 0;
}

const items = [];
const pushStr = (s) => items.push({ kind: 'str', value: s, encode: () => goQuote(s) });
const pushFloat = (f) => {
  if (!Number.isFinite(f)) return;
  // String(-0) is "0" and would lose the sign on the Go side: send "-0" so
  // Go's ParseFloat reconstructs the same negative zero.
  items.push({ kind: 'float', value: Object.is(f, -0) ? '-0' : String(f), encode: () => goFloat(f) });
};

// Every BMP scalar, minus surrogates.
for (let cp = 0; cp <= 0xffff; cp++) {
  if (cp >= 0xd800 && cp <= 0xdfff) continue;
  pushStr(String.fromCodePoint(cp));
}
// Astral samples.
for (const cp of [0x10000, 0x1f600, 0x1d11e, 0x10ffff, 0x2f800]) pushStr(String.fromCodePoint(cp));
// Mixed strings.
pushStr('');
pushStr('a<b>c&d');
pushStr('line\u2028sep\u2029');
pushStr('"quoted" \\ slash');
pushStr('tab\tnewline\nreturn\r');
pushStr('é中🚀');

// Hand-picked floats around every threshold Go's encoder treats specially.
for (const f of [
  0, -0, 1, -1, 0.1, 1 / 3, 2.5, 1234.5, 1235.5, 99.99,
  1e-6, 1e-7, 1.5e-7, 1.23e-8, -1e-7, 5e-324, 2.2250738585072014e-308,
  1e15, 1e16, 1e17, 1e20, 1e21, 1.5e21, -1e21, 1e300, 1.7976931348623157e308,
  2 ** 53, 2 ** 53 + 2, 9007199254740992, 123456789012345678,
]) pushFloat(f);

// Random bit patterns (skip NaN/Inf).
for (let i = 0; i < RANDOM_FLOATS; i++) {
  const hi = rand32();
  const lo = rand32();
  const view = new DataView(new ArrayBuffer(8));
  view.setUint32(0, hi);
  view.setUint32(4, lo);
  pushFloat(view.getFloat64(0));
}

const input = items.map((it) => JSON.stringify({ kind: it.kind, value: it.value })).join('\n') + '\n';
const go = spawnSync('go', ['run', 'scripts/json-enc-tool.go'], { input, encoding: 'utf8', maxBuffer: 512 * 1024 * 1024 });
if (go.status !== 0) {
  console.error('go run failed:', go.stderr);
  process.exit(1);
}
const goLines = go.stdout.split('\n');
let failed = 0;
for (let i = 0; i < items.length; i++) {
  const want = goLines[i];
  const got = items[i].encode();
  if (want !== got) {
    failed++;
    if (failed <= 10) {
      const label = items[i].kind === 'str' ? JSON.stringify(items[i].value) : items[i].value;
      console.log(`DIFF ${items[i].kind} ${label}: go=${want} js=${got}`);
    }
  }
}
if (failed === 0) {
  console.log(`json-enc-compare: OK — ${items.length} values encode identically (${RANDOM_FLOATS} random floats)`);
  process.exit(0);
}
console.log(`json-enc-compare: FAILED — ${failed}/${items.length} values differ`);
process.exit(1);
