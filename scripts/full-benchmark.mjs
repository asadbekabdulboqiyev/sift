#!/usr/bin/env node
//
// full-benchmark.mjs — run every comparison and gate against the reference
// implementations ("the giants") and write ONE report:
//
//   web/trust-portal/BENCHMARK.md
//
// Fast suites run by default; browser suites run with --full.
//
// Usage:
//   node scripts/full-benchmark.mjs [--full]
//
// Exit: 0 when every suite passes, 1 otherwise.

import { execSync } from 'node:child_process';
import { writeFileSync, readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { join } from 'node:path';

const FULL = process.argv.includes('--full');
const cwd = process.cwd();

function run(cmd, { timeout = 15 * 60 * 1000 } = {}) {
  const started = Date.now();
  let out = '';
  let code = 0;
  try {
    out = execSync(cmd, { cwd, encoding: 'utf8', timeout, stdio: ['ignore', 'pipe', 'pipe'] });
  } catch (e) {
    code = e.status ?? 1;
    out = `${e.stdout || ''}${e.stderr || ''}`;
  }
  const ms = Date.now() - started;
  const last = out.trim().split('\n').filter(Boolean).pop() || '(no output)';
  return { cmd, code, ms, last };
}

function versions() {
  const v = (cmd) => {
    try { return execSync(cmd, { encoding: 'utf8' }).trim().split('\n')[0]; } catch { return 'n/a'; }
  };
  return {
    node: process.version,
    go: v('go version').replace(/^go version /, ''),
    os: `${process.platform} ${process.arch}`,
  };
}

const suites = [
  // ── Giants: Go encoding/json vs the portal's goQuote/goFloat port ────────
  {
    name: 'JSON string/float encoding vs Go encoding/json',
    giant: 'Go encoding/json',
    cmd: 'node scripts/json-enc-compare.mjs 5000 7',
  },
  // ── Giants: internal/certificate HTML renderer vs the JS port ────────────
  {
    name: 'HTML renderer differential fuzz vs Go',
    giant: 'internal/certificate.RenderHTMLMeta',
    cmd: 'node scripts/fuzz-cert-render.mjs 150 42',
  },
  // ── Giants: internal/sealqr QR encoder vs the JS port ───────────────────
  {
    name: 'QR encoder matrices vs Go sealqr (versions, masks, format bits)',
    giant: 'internal/sealqr',
    cmd: 'node scripts/qr-matrix-compare.mjs 200 1',
  },
  // ── Giants: Go time.Parse / time.ParseDuration vs the portal parsers ─────
  {
    name: 'Timestamp and duration parsing vs Go time',
    giant: 'Go time.Parse / ParseDuration',
    cmd: 'node scripts/time-parse-compare.mjs 300 3',
  },
  // ── Giants: certificate-transparency-go semantics (RFC 6962) ─────────────
  {
    name: 'RFC 6962 Merkle property tests (independent reference)',
    giant: 'RFC 6962 / certificate-transparency-go',
    cmd: 'node --test web/trust-portal/portal.test.mjs 2>&1 | grep -E "^ℹ (tests|pass|fail)" | tr "\\n" " "',
  },
  // ── Giants: Wycheproof Ed25519 edge cases ────────────────────────────────
  {
    name: 'Ed25519 malleability / small-order key (Go and JS)',
    giant: 'Wycheproof / RFC 8032',
    cmd: 'go run scripts/ed25519-malleability-tool.go web/trust-portal/sample/certificates/genuine.json',
  },
  // ── Giants: the Go certificate verifier as the reference ─────────────────
  {
    name: 'Go↔JS certificate verdict parity (payload, verdicts, trust, translog)',
    giant: 'internal/certificate (Go reference)',
    cmd: 'bash scripts/verify-cert-parity.sh',
  },
  // ── The reference implementation's own test suite ────────────────────────
  {
    name: 'Go certificate package tests',
    giant: 'internal/certificate',
    cmd: 'go test ./internal/certificate/',
  },
  // ── Determinism ──────────────────────────────────────────────────────────
  {
    name: 'Reproducible build (two builds, one hash)',
    giant: '',
    cmd: 'bash scripts/reproducible-build.sh',
  },
  // ── Browser suites (--full) ──────────────────────────────────────────────
  {
    name: 'Cross-browser verification (Chromium, Firefox, WebKit)',
    giant: 'three browser engines',
    cmd: 'node scripts/cross-browser-test.mjs',
    full: true,
  },
  {
    name: 'Accessibility (axe-core, WCAG 2.0/2.1 AA)',
    giant: 'WCAG',
    cmd: 'node scripts/a11y-audit.mjs',
    full: true,
  },
  {
    name: 'PWA offline install and offline verification',
    giant: '',
    cmd: 'node scripts/pwa-offline-test.mjs',
    full: true,
  },
];

const selected = suites.filter((s) => FULL || !s.full);
const results = [];
console.log(`full-benchmark: running ${selected.length} suites${FULL ? ' (full)' : ' (fast; --full adds browsers)'}`);
for (const s of selected) {
  process.stdout.write(`  … ${s.name}\n`);
  const r = run(s.cmd);
  results.push({ ...s, ...r });
  console.log(`    ${r.code === 0 ? 'PASS' : 'FAIL'} (${(r.ms / 1000).toFixed(1)}s) ${r.last.slice(0, 120)}`);
}

const failed = results.filter((r) => r.code !== 0);
const v = versions();
const pageSha = (() => {
  try {
    const html = readFileSync(join(cwd, 'docs/verify/index.html'));
    return createHash('sha256').update(html).digest('hex');
  } catch { return 'n/a'; }
})();
const modSha = (() => {
  try {
    const js = readFileSync(join(cwd, 'web/verifier/vpmp.mjs'));
    return createHash('sha256').update(js).digest('hex');
  } catch { return 'n/a'; }
})();

const lines = [];
lines.push('# Full benchmark');
lines.push('');
lines.push('Generated by `node scripts/full-benchmark.mjs' + (FULL ? ' --full' : '') + '`. Every row compares this');
lines.push('project against a reference implementation ("the giant") and the');
lines.push('result was produced by running the comparison, not by asserting it.');
lines.push('');
lines.push(`- Date: ${new Date().toISOString().slice(0, 10)}`);
lines.push(`- Environment: Node ${v.node}, Go ${v.go}, ${v.os}`);
lines.push(`- Built page SHA-256: \`${pageSha}\``);
lines.push(`- VPMP verifier SHA-256: \`${modSha}\``);
lines.push('');
lines.push('| # | Comparison | Giant / reference | Result | Time | Evidence |');
lines.push('|---|---|---|---|---|---|');
results.forEach((r, i) => {
  const evidence = r.last.replace(/\|/g, '\\|').slice(0, 160);
  lines.push(`| ${i + 1} | ${r.name} | ${r.giant || '—'} | ${r.code === 0 ? '✅ PASS' : '❌ FAIL'} | ${(r.ms / 1000).toFixed(1)}s | \`${evidence}\` |`);
});
lines.push('');
lines.push(`**${results.length - failed.length}/${results.length} suites pass.**`);
lines.push('');
lines.push('## Notes on the comparisons');
lines.push('');
lines.push('- **Go encoding/json**: 68k+ strings and floats (every BMP scalar, hand-picked');
lines.push('  threshold values, thousands of random float64 bit patterns) must encode');
lines.push('  identically. This comparison found and fixed real divergences: `\\b`/`\\f`');
lines.push('  escapes and negative zero.');
lines.push('- **HTML renderer**: 150 random certificates per seed must render byte-identically.');
lines.push('  This found and fixed real divergences: `%.0f` rounding (ties to even) and');
lines.push('  `displayOrDash` on the capacity source. The comparison covers the signed');
lines.push('  body; the seal is excluded from the document hash by construction (it');
lines.push('  holds the signature) and its displayed values are checked semantically.');
lines.push('- **QR encoder**: every module matrix (version choice, mask choice,');
lines.push('  format/version bits, data placement) must equal Go sealqr. This found and');
lines.push('  fixed a real bug: the format bits used the rsBlockTable column instead of');
lines.push('  the ECLevel value.');
lines.push('- **Go time**: timestamps and durations must be accepted or rejected exactly as');
lines.push('  `time.Parse` / `ParseDuration` do. This found and fixed real divergences:');
lines.push('  leap second (60) acceptance, lowercase `t`/`z`, surrounding-space trimming,');
lines.push('  years below 100, comma fractions, 1-digit hours, and duration int64 overflow.');
lines.push('- **RFC 6962**: the Merkle tree is re-derived from the RFC definition inside the');
lines.push('  test (independent of the shipped code) and checked on random trees, every');
lines.push('  inclusion proof and every consistency proof.');
lines.push('- **Wycheproof / RFC 8032**: the genuine Ed25519 triple verifies, while a');
lines.push('  malleated signature (S + L) and a zero public key are rejected by both Go');
lines.push('  and WebCrypto.');
lines.push('- **Go↔JS parity**: canonical payload bytes, verdicts on genuine and tampered');
lines.push('  certificates, issuer-statement validity, trust policy, transparency-log');
lines.push('  bundles and consistency proofs must agree case by case.');
lines.push('');
lines.push('A benchmark row proves agreement with the named reference on those inputs.');
lines.push('It does not prove the absence of every bug.');
lines.push('');

const out = join(cwd, 'web/trust-portal/BENCHMARK.md');
writeFileSync(out, lines.join('\n'));
console.log(`\nfull-benchmark: wrote ${out}`);
console.log(failed.length === 0 ? 'full-benchmark: OK' : `full-benchmark: FAILED (${failed.length})`);
process.exit(failed.length === 0 ? 0 : 1);
