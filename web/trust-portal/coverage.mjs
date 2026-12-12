// coverage.mjs — the JavaScript verifier's coverage ratchet.
//
// It runs both JS suites with Node's built-in coverage and fails when line or
// branch coverage of a tracked file drops below the number in
// coverage-thresholds.json. The point is not the percentage: it is that new
// code cannot land without tests while nobody notices. When coverage
// improves, raise the threshold in the same change.
//
// Usage:  node web/trust-portal/coverage.mjs
// Exit:   0 when every tracked file is at or above its threshold, 1 otherwise.

import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join, resolve } from 'node:path';

const here = dirname(fileURLToPath(import.meta.url));
const repo = resolve(here, '..', '..');
// An optional path makes the ratchet itself testable: point it at a file with
// an impossible threshold and the run must fail.
const thresholdsPath = process.argv[2] || join(here, 'coverage-thresholds.json');
const thresholds = JSON.parse(readFileSync(thresholdsPath, 'utf8'));

const res = spawnSync(
  process.execPath,
  ['--experimental-test-coverage', '--test', 'web/verifier/vpmp.test.mjs', 'web/trust-portal/portal.test.mjs'],
  { cwd: repo, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 },
);
const out = `${res.stdout || ''}\n${res.stderr || ''}`;

if (res.status !== 0) {
  // The suites themselves failed; their output already says why.
  console.log(out.split('\n').slice(-30).join('\n'));
  console.error('verifier-coverage: the test suites failed');
  process.exit(1);
}

// Node prints one table row per file:  ℹ   name.mjs | line % | branch % | funcs % | ...
const measured = new Map();
for (const line of out.split('\n')) {
  const m = line.match(/^\s*(?:ℹ\s+)?([A-Za-z0-9_.-]+\.mjs)\s*\|\s*([\d.]+)\s*\|\s*([\d.]+)\s*\|/);
  if (m) measured.set(m[1], { line: Number(m[2]), branch: Number(m[3]) });
}

let failed = 0;
for (const [file, want] of Object.entries(thresholds)) {
  const got = measured.get(file);
  if (!got) {
    console.log(`  MISS  ${file.padEnd(10)} not in the coverage report`);
    failed++;
    continue;
  }
  const bad = [];
  if (got.line < want.line) bad.push(`line ${got.line}% < ${want.line}%`);
  if (got.branch < want.branch) bad.push(`branch ${got.branch}% < ${want.branch}%`);
  const tag = bad.length ? 'FAIL' : 'ok  ';
  console.log(
    `  ${tag}  ${file.padEnd(10)} line ${got.line.toFixed(2).padStart(6)}% (>= ${want.line})  branch ${got.branch.toFixed(2).padStart(6)}% (>= ${want.branch})${bad.length ? `  ${bad.join(', ')}` : ''}`,
  );
  if (bad.length) failed++;
}

if (failed) {
  console.log('verifier-coverage: FAILED — add tests for the new code, or lower a threshold only with a written reason.');
  process.exit(1);
}
console.log('verifier-coverage: OK');
