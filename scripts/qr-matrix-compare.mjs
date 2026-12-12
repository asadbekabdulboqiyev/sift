#!/usr/bin/env node
//
// qr-matrix-compare.mjs — differential comparison of the portal's QR encoder
// (web/trust-portal/certificate.mjs) against the Go reference
// (internal/sealqr). Every payload must produce the exact same module matrix:
// version choice, mask choice, format/version bits and data placement.
//
// Usage:
//   node scripts/qr-matrix-compare.mjs [cases] [seed]
//
// Exit: 0 when every matrix matches, 1 otherwise.

import { spawnSync } from 'node:child_process';
import { qrMatrix } from '../web/trust-portal/certificate.mjs';

const CASES = Number(process.argv[2] || 400);
let state = (Number(process.argv[3] || 1) >>> 0) || 1;
function rand() {
  state |= 0;
  state = (state + 0x6d2b79f5) | 0;
  let t = Math.imul(state ^ (state >>> 15), 1 | state);
  t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
  return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
}
const pick = (a) => a[Math.floor(rand() * a.length)];

const CHARS = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_:/#?&=%.{}"é中🚀 \n';
const payloads = [];
for (let i = 0; i < CASES; i++) {
  const len = 1 + Math.floor(rand() * 260);
  let s = '';
  for (let j = 0; j < len; j++) s += pick(CHARS);
  payloads.push(s);
}
// Realistic seal payloads (the shapes the certificate actually embeds).
payloads.push(JSON.stringify({ v: 1, type: 'sift.certificate', id: 'ss-cert-1c8d098d590f0773', sha: 'ab'.repeat(32), target: 'https://demo.sift.dev/api/checkout' }));
payloads.push(JSON.stringify({ v: 1, type: 'sift.certificate', id: 'ss-cert-1c8d098d590f0773', sha: 'ab'.repeat(32) }));
payloads.push('x');
payloads.push('');

const go = spawnSync('go', ['run', 'scripts/qr-matrix-tool.go'], {
  input: payloads.map((p) => p.replace(/\n/g, ' ')).join('\n') + '\n',
  encoding: 'utf8',
  maxBuffer: 512 * 1024 * 1024,
});
if (go.status !== 0) {
  console.error('go run failed:', go.stderr);
  process.exit(1);
}
const goLines = go.stdout.trimEnd().split('\n');

let failed = 0;
for (let i = 0; i < payloads.length; i++) {
  const text = payloads[i].replace(/\n/g, ' ');
  const want = goLines[i];
  const matrix = qrMatrix(text);
  const got = matrix ? matrix.map((row) => row.map((v) => (v ? '1' : '0')).join('')).join('/') : 'ERR';
  if (want !== got) {
    failed++;
    if (failed <= 3) {
      console.log(`--- case ${i} differs (len ${text.length})`);
      if (want === 'ERR' || got === 'ERR') {
        console.log(`  go=${want.slice(0, 20)} js=${got.slice(0, 20)}`);
      } else {
        const wr = want.split('/');
        const gr = got.split('/');
        console.log(`  go size=${wr.length} js size=${gr.length}`);
        for (let r = 0; r < Math.min(wr.length, gr.length); r++) {
          if (wr[r] !== gr[r]) {
            console.log(`  first row diff at ${r}`);
            console.log(`  go: ${wr[r]}`);
            console.log(`  js: ${gr[r]}`);
            break;
          }
        }
      }
    }
  }
}

if (failed === 0) {
  console.log(`qr-matrix-compare: OK — ${payloads.length} QR matrices are identical to Go (seed ${process.argv[3] || 1})`);
  process.exit(0);
}
console.log(`qr-matrix-compare: FAILED — ${failed}/${payloads.length} matrices differ`);
process.exit(1);
