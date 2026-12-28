#!/usr/bin/env node
//
// time-parse-compare.mjs — differential comparison of the portal's timestamp
// and duration parsers (parseRFC3339Nano, parseGoDuration) against Go's
// time.Parse / time.ParseDuration.
//
// Corpus: hand-written edge cases plus random strings built from the
// characters a timestamp or duration can contain.
//
// Usage:
//   node scripts/time-parse-compare.mjs [cases] [seed]
//
// Exit: 0 when both sides agree on every input, 1 otherwise.

import { spawnSync } from 'node:child_process';
import { parseRFC3339Nano, parseGoDuration } from '../web/trust-portal/certificate.mjs';

const CASES = Number(process.argv[2] || 300);
let state = (Number(process.argv[3] || 3) >>> 0) || 3;
function rand() {
  state |= 0;
  state = (state + 0x6d2b79f5) | 0;
  let t = Math.imul(state ^ (state >>> 15), 1 | state);
  t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
  return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
}
const pick = (a) => a[Math.floor(rand() * a.length)];
const int = (n) => Math.floor(rand() * n);

const items = [];
const timeVals = [
  '2026-12-01T09:20:00Z', '2026-12-01T09:20:12Z', '2026-12-01t09:20:00z',
  '2026-12-01T09:20:00.123456789Z', '2026-12-01T09:20:00+05:00', '2026-12-01T09:20:00-05:30',
  '2026-02-30T00:00:00Z', '2026-13-01T00:00:00Z', '2026-12-01T24:00:00Z',
  '2026-12-01T09:20:60Z', '2026-12-01T09:20:61Z', '0001-01-01T00:00:00Z',
  '2026-12-01 09:20:00Z', '2026-12-01T09:20:00', '2026-12-01', '',
  ' 2026-12-01T09:20:00Z ', '2026-12-01T09:20:00.Z', '2026-12-01T09:20:00,5Z',
  '2026-1-01T09:20:00Z', '2026-12-01T9:20:00Z', '+2026-12-01T09:20:00Z',
];
for (const v of timeVals) items.push({ kind: 'time', value: v, parse: () => parseRFC3339Nano(v) });

const durVals = [
  '12s', '1h2m3.5s', '250ms', '0s', '-5s', '+5s', '1.5h', '.5s', '5.s', '1us', '1µs', '1μs',
  '1ns', '1m', '1h', '1d', '1', 's', '1x', '1h30', '1h30x', '--5s', '1h-5m', '9999999999999999999h',
  '1.0000000000000000001s', '01h02m03s', '0.5s500ms', '5s5s', '',
  ' 1h', '1h ', '1.5.5s', '0', '+0', '-0', '00', '1.s', '.', '0.5.5s', '+.5s', '-0.5s',
  '1..5s', '.s', '+.s', '0.0', '9223372036854775807ns', '-9223372036854775808ns',
  '9223372036854775808ns', '1h2m3s4ms5us6ns', '1h 2m',
];
for (const v of durVals) items.push({ kind: 'duration', value: v, parse: () => parseGoDuration(v) });

// Random strings from the characters both grammars can contain.
const CHARS = '0123456789.:-+TZtz hmsuµμn';
for (let i = 0; i < CASES; i++) {
  const len = 1 + int(24);
  let v = '';
  for (let j = 0; j < len; j++) v += pick(CHARS);
  if (i % 2 === 0) items.push({ kind: 'time', value: v, parse: () => parseRFC3339Nano(v) });
  else items.push({ kind: 'duration', value: v, parse: () => parseGoDuration(v) });
}
// Random well-formed-ish timestamps and durations.
const pad = (n, w = 2) => String(n).padStart(w, '0');
for (let i = 0; i < CASES; i++) {
  const y = 1 + int(9999);
  const mo = 1 + int(12);
  const d = 1 + int(31);
  const h = int(24);
  const mi = int(60);
  const se = int(61);
  const frac = int(2) ? '' : '.' + String(int(1e9)).padStart(9, '0');
  const zone = pick(['Z', 'z', '+05:00', '-05:30', '+00:00']);
  const v = `${pad(y, 4)}-${pad(mo)}-${pad(d)}T${pad(h)}:${pad(mi)}:${pad(se)}${frac}${zone}`;
  items.push({ kind: 'time', value: v, parse: () => parseRFC3339Nano(v) });
  if (i % 2) {
    const dv = `${int(3) ? '' : int(10) + '.'}${int(10)}${pick(['h', 'm', 's', 'ms', 'us', 'ns', 'µs'])}${int(2) ? `${int(59)}m` : ''}`;
    items.push({ kind: 'duration', value: dv, parse: () => parseGoDuration(dv) });
  }
}

// normalizeNs renders BigInt nanoseconds as Go's UTC RFC3339Nano form.
function normalizeNs(ns) {
  const B = 1_000_000_000n;
  let sec = ns / B;
  let frac = ns % B;
  if (frac < 0n) { frac += B; sec -= 1n; }
  const d = new Date(Number(sec) * 1000);
  const p = (n, w = 2) => String(n).padStart(w, '0');
  let out = `${p(d.getUTCFullYear(), 4)}-${p(d.getUTCMonth() + 1)}-${p(d.getUTCDate())}T${p(d.getUTCHours())}:${p(d.getUTCMinutes())}:${p(d.getUTCSeconds())}`;
  const fracStr = String(frac).padStart(9, '0').replace(/0+$/, '');
  if (fracStr) out += '.' + fracStr;
  return out + 'Z';
}

const input = items.map((it) => JSON.stringify({ kind: it.kind, value: it.value })).join('\n') + '\n';
const go = spawnSync('go', ['run', 'scripts/time-parse-tool.go'], { input, encoding: 'utf8', maxBuffer: 512 * 1024 * 1024 });
if (go.status !== 0) {
  console.error('go run failed:', go.stderr);
  process.exit(1);
}
const goLines = go.stdout.trimEnd().split('\n');

let failed = 0;
for (let i = 0; i < items.length; i++) {
  const it = items[i];
  const [want, wantNs] = goLines[i].split(' ');
  let got = 'err';
  let gotNs = null;
  try {
    const v = it.parse();
    if (v !== null && v !== undefined) {
      got = 'ok';
      gotNs = it.kind === 'time' ? normalizeNs(v) : String(v);
    }
  } catch {
    got = 'err';
  }
  // Go's time.Parse rejects a leap second (60) and sub-nanosecond fractions;
  // compare acceptance and, when both accept, the exact nanosecond value.
  if (want !== got || (want === 'ok' && wantNs !== gotNs)) {
    failed++;
    if (failed <= 12) console.log(`DIFF ${it.kind} ${JSON.stringify(it.value)}: go=${goLines[i]} js=${got}${gotNs !== null ? ' ' + gotNs : ''}`);
  }
}

if (failed === 0) {
  console.log(`time-parse-compare: OK — ${items.length} inputs parse identically (${CASES} random, seed ${process.argv[3] || 3})`);
  process.exit(0);
}
console.log(`time-parse-compare: FAILED — ${failed}/${items.length} inputs differ`);
process.exit(1);
