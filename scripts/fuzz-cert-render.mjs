#!/usr/bin/env node
//
// fuzz-cert-render.mjs — differential fuzz of the JavaScript HTML renderer
// against the Go reference (internal/certificate.RenderHTMLMeta).
//
// Generates random assessments (all optional finding fields, HTML-special and
// non-ASCII strings, capacity present/absent, v2 and v3), renders each with
// both implementations, and compares the signed body byte for byte.
//
// Usage:
//   node scripts/fuzz-cert-render.mjs [cases] [seed]
//
// Exit: 0 when every case matches, 1 otherwise.

import { spawnSync } from 'node:child_process';
import { stripSeal, renderCertificateHTML } from '../web/trust-portal/certificate.mjs';

const CASES = Number(process.argv[2] || 120);
const SEED = Number(process.argv[3] || 42);

// Deterministic PRNG (mulberry32).
let state = SEED >>> 0;
function rand() {
  state |= 0;
  state = (state + 0x6d2b79f5) | 0;
  let t = Math.imul(state ^ (state >>> 15), 1 | state);
  t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
  return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
}
const pick = (arr) => arr[Math.floor(rand() * arr.length)];
const int = (max) => Math.floor(rand() * (max + 1));

const ATOMS = [
  '', 'a', 'Sift', '<script>alert(1)</script>', '&', '"', "'", 'é', '中文', '🚀',
  'line\nbreak', 'x'.repeat(60), 'A&B<C>', '0', '…', '→', ' ', '  padded  ',
  'CWE-89', 'https://demo.sift.dev/?q=1&r=2', 'id=1\' OR \'1\'=\'1',
];
const str = () => pick(ATOMS);
// Occasionally huge and multibyte, to exercise the v4 card truncation.
const longStr = (max) => Array.from({ length: int(max) }, () => pick(ATOMS)).join('');
const maybe = (fn, p = 0.5) => (rand() < p ? fn() : undefined);

const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info', 'weird', ' HIGH ', ''];
const STATUSES = ['PASS', 'FAIL', 'NOT TESTED', 'skip', ''];
const FLOATS = [0, 1234.5, 1235.5, 0.5, 2.5, -3, 99.99, 1e6, 1234567.89];

function finding() {
  const f = {
    id: str(),
    severity: pick(SEVERITIES),
    title: rand() < 0.08 ? longStr(80) : str(),
    evidence: rand() < 0.08 ? longStr(2200) : maybe(str, 0.7),
    url: maybe(str, 0.7),
    category: maybe(str, 0.5),
    parameter: maybe(str, 0.5),
    cwe: maybe(str, 0.5),
    confidence: maybe(str, 0.5),
    impact: maybe(str, 0.4),
    remediation: maybe(str, 0.5),
    poc: maybe(str, 0.4),
    references: maybe(() => Array.from({ length: int(3) }, str), 0.4),
  };
  for (const k of Object.keys(f)) if (f[k] === undefined) delete f[k];
  return f;
}

function assessment() {
  const a = {
    tool: str(),
    tool_version: str(),
    target: str(),
    scope: str(),
    started: pick(['2026-12-01T09:20:00Z', '', 'bad']),
    ended: pick(['2026-12-01T09:20:12Z', '', 'bad']),
    duration: pick(['12s', '', '0s']),
    risk_score: int(100),
    grade: pick(['A', 'B', '', 'F']),
    verdict: pick(['MODERATE', 'CLEAN -- nothing found', 'HIGH RISK -- fix now', '', 'MEDIUM RISK -- Remediation recommended', 'PASS', 'REVIEW']),
    counts: { critical: int(3), high: int(3), medium: int(3), low: int(3), info: int(3) },
    owasp_pass: int(10),
    profile: pick(['templates', 'web', '']),
    findings: Array.from({ length: int(4) }, finding),
    compliance: Array.from({ length: int(3) }, () => ({
      framework: str(), id: str(), title: str(), status: pick(STATUSES),
    })),
    covered: Array.from({ length: int(4) }, str),
    document_sha: pick(['ab'.repeat(32), '']),
    issuer: str(),
    signed_at: pick(['2026-12-01T09:30:00Z', '']),
  };
  if (rand() < 0.5) {
    // Go marshals the numbers with omitempty, so a zero field is absent
    // from the JSON the verifier sees. Leave fields out sometimes: the
    // renderers must treat an absent number as Go's zero value.
    a.capacity = { source: str(), measured: rand() < 0.5 };
    if (rand() < 0.65) a.capacity.max_safe_rps = pick(FLOATS);
    if (rand() < 0.65) a.capacity.crash_rps = pick(FLOATS);
    if (rand() < 0.65) a.capacity.estimated_crash_users = pick([1, 50, 123456]);
    if (rand() < 0.6) a.capacity.verdict = str();
  }
  return a;
}

const cases = [];
for (let i = 0; i < CASES; i++) {
  cases.push({ version: pick(['ss-cert/v4', 'ss-cert/v4', 'ss-cert/v3', 'ss-cert/v2']), assessment: assessment() });
}

const input = cases.map((c) => JSON.stringify(c)).join('\n') + '\n';
const go = spawnSync('go', ['run', 'scripts/cert-render-tool.go'], {
  input,
  encoding: 'utf8',
  maxBuffer: 512 * 1024 * 1024,
});
if (go.status !== 0) {
  console.error('go run failed:', go.stderr);
  process.exit(1);
}
const goLines = go.stdout.trimEnd().split('\n');
if (goLines.length !== cases.length) {
  console.error(`expected ${cases.length} renders, got ${goLines.length}`);
  process.exit(1);
}

let failed = 0;
for (let i = 0; i < cases.length; i++) {
  const goHtml = Buffer.from(goLines[i], 'base64').toString('utf8');
  const jsHtml = renderCertificateHTML({
    version: cases[i].version,
    assessment: cases[i].assessment,
    signature: '', public_key: '', signed_at: '', certificate_id: '',
    previous_certificate_hash: '', validity_period: '',
  });
  const a = stripSeal(goHtml);
  const b = stripSeal(jsHtml);
  if (a !== b) {
    failed++;
    if (failed <= 3) {
      console.log(`--- case ${i} differs (${cases[i].version})`);
      for (let k = 0; k < Math.min(a.length, b.length); k++) {
        if (a[k] !== b[k]) {
          console.log('  at', k);
          console.log('  go:', JSON.stringify(a.slice(Math.max(0, k - 80), k + 120)));
          console.log('  js:', JSON.stringify(b.slice(Math.max(0, k - 80), k + 120)));
          break;
        }
      }
      if (a.length !== b.length) console.log('  lengths', a.length, b.length);
    }
  }
}

if (failed === 0) {
  console.log(`fuzz-cert-render: OK — ${cases.length} random certificates render byte-identically in Go and JS (seed ${SEED})`);
  process.exit(0);
}
console.log(`fuzz-cert-render: FAILED — ${failed}/${cases.length} cases differ (seed ${SEED})`);
process.exit(1);
