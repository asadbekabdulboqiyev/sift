// certificate.mjs — an independent JavaScript verifier for Sift certificates
// (ss-cert/v2 and ss-cert/v3), mirroring internal/certificate in Go.
//
// The signed bytes are not "JSON with sorted keys": Go marshals typed structs
// in declaration order, with omitempty rules and HTML-escaping of <, > and &.
// This file reproduces that encoding exactly, which is why the Go side can
// compare its SignedPayload byte for byte against ours.

import { sha256, utf8, bytesToHex, hexToBytes } from '../verifier/vpmp.mjs';

const V2 = 'ss-cert/v2';
const V3 = 'ss-cert/v3';

/* ------------------------- Go-compatible encoding ------------------------ */

// goQuote reproduces encoding/json's string encoding with SetEscapeHTML(true):
// C0 controls, quote and backslash escaped, <, >, & and U+2028/2029 escaped,
// invalid UTF-16 replaced by U+FFFD exactly like Go's UTF-8 decoding does.
export function goQuote(s) {
  let out = '"';
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    switch (c) {
      case 0x22: out += '\\"'; break;
      case 0x5c: out += '\\\\'; break;
      case 0x0a: out += '\\n'; break;
      case 0x0d: out += '\\r'; break;
      case 0x09: out += '\\t'; break;
      case 0x3c: out += '\\u003c'; break;
      case 0x3e: out += '\\u003e'; break;
      case 0x26: out += '\\u0026'; break;
      case 0x2028: out += '\\u2028'; break;
      case 0x2029: out += '\\u2029'; break;
      default:
        if (c < 0x20) {
          out += `\\u${c.toString(16).padStart(4, '0')}`;
        } else if (c >= 0xd800 && c <= 0xdfff) {
          const next = s.charCodeAt(i + 1);
          if (c <= 0xdbff && next >= 0xdc00 && next <= 0xdfff) {
            out += s[i] + s[i + 1];
            i++;
          } else {
            out += '\\ufffd';
          }
        } else {
          out += s[i];
        }
    }
  }
  return `${out}"`;
}

// goFloat matches encoding/json's float64 encoding (shortest round-trip form,
// 'f' below 1e21 and above 1e-6, 'e' outside; JavaScript's Number#toString uses
// the same thresholds and shortest representation).
function goFloat(f) {
  if (!Number.isFinite(f)) throw new Error('certificate: non-finite number');
  if (Object.is(f, -0)) return '-0';
  return String(f);
}

const enc = new TextEncoder();

// cmpStr is Go's byte-wise string ordering (JavaScript compares UTF-16 code
// units, which differs from UTF-8 byte order for some non-ASCII strings).
function cmpStr(a, b) {
  if (a === b) return 0;
  const A = enc.encode(a);
  const B = enc.encode(b);
  const n = Math.min(A.length, B.length);
  for (let i = 0; i < n; i++) if (A[i] !== B[i]) return A[i] < B[i] ? -1 : 1;
  return A.length - B.length;
}

const T = {
  str: (v) => goQuote(v),
  int: (v) => String(v),
  float: (v) => goFloat(v),
  bool: (v) => (v ? 'true' : 'false'),
  counts: (v) => encStruct(v, COUNTS_FIELDS),
  finding: (v) => encStruct(v, FINDING_FIELDS),
  findings: (v) => `[${v.map((x) => encStruct(x, FINDING_FIELDS)).join(',')}]`,
  compliance: (v) => `[${v.map((x) => encStruct(x, COMPLIANCE_FIELDS)).join(',')}]`,
  strings: (v) => `[${v.map(goQuote).join(',')}]`,
  capacity: (v) => encStruct(v, CAPACITY_FIELDS),
};

function isEmptyValue(v) {
  return v === undefined || v === null || v === '' || v === 0 || v === false || (Array.isArray(v) && v.length === 0);
}

function encStruct(obj, fields) {
  const parts = [];
  for (const [name, type, omit] of fields) {
    const v = obj?.[name];
    if (omit && isEmptyValue(v)) continue;
    parts.push(`${goQuote(name)}:${T[type](v)}`);
  }
  return `{${parts.join(',')}}`;
}

const COUNTS_FIELDS = [
  ['critical', 'int'], ['high', 'int'], ['medium', 'int'], ['low', 'int'], ['info', 'int'],
];
const FINDING_FIELDS = [
  ['id', 'str'], ['severity', 'str'], ['title', 'str'], ['evidence', 'str', true],
  ['url', 'str', true], ['category', 'str', true], ['parameter', 'str', true], ['cwe', 'str', true],
  ['confidence', 'str', true], ['impact', 'str', true], ['remediation', 'str', true],
  ['poc', 'str', true], ['references', 'strings', true],
];
const COMPLIANCE_FIELDS = [
  ['framework', 'str'], ['id', 'str'], ['title', 'str'], ['status', 'str'],
];
const CAPACITY_FIELDS = [
  ['source', 'str'], ['measured', 'bool'], ['max_safe_rps', 'float', true],
  ['crash_rps', 'float', true], ['estimated_crash_users', 'int', true], ['verdict', 'str', true],
];
const ASSESSMENT_FIELDS = [
  ['tool', 'str'], ['tool_version', 'str'], ['target', 'str'], ['scope', 'str'],
  ['started', 'str'], ['ended', 'str'], ['duration', 'str'],
  ['risk_score', 'int'], ['grade', 'str'], ['verdict', 'str'], ['counts', 'counts'], ['owasp_pass', 'int'],
  ['profile', 'str', true], ['findings', 'findings', true], ['compliance', 'compliance', true],
  ['covered', 'strings', true], ['capacity', 'capacity', true],
  ['document_sha', 'str'], ['issuer', 'str'], ['signed_at', 'str'],
];
const ENVELOPE_FIELDS = [
  ['version', 'str'], ['signed_at', 'str'], ['validity_period', 'str'],
  ['previous_certificate_hash', 'str'], ['experiment_reference', 'str'], ['public_key', 'str'],
];

/* --------------------------- canonical payload -------------------------- */

function severityRank(s) {
  switch (String(s || '').toLowerCase()) {
    case 'critical': return 0;
    case 'high': return 1;
    case 'medium': return 2;
    case 'low': return 3;
    default: return 4;
  }
}

function sortedFindingsLegacy(inList) {
  return inList.slice().sort((x, y) => {
    const rx = severityRank(x.severity);
    const ry = severityRank(y.severity);
    if (rx !== ry) return rx - ry;
    return cmpStr(x.id || '', y.id || '');
  });
}

function sortedFindingsTotal(inList) {
  return inList.slice().sort((x, y) => {
    const rx = severityRank(x.severity);
    const ry = severityRank(y.severity);
    if (rx !== ry) return rx - ry;
    for (const [a, b] of [
      [x.id, y.id], [x.title, y.title], [x.url, y.url], [x.evidence, y.evidence], [x.parameter, y.parameter],
    ]) {
      const c = cmpStr(a || '', b || '');
      if (c !== 0) return c;
    }
    return 0;
  });
}

function sortedCompliance(inList) {
  return inList.slice().sort((x, y) => {
    const c = cmpStr(x.framework || '', y.framework || '');
    if (c !== 0) return c;
    return cmpStr(x.id || '', y.id || '');
  });
}

function canonicalAssessment(a, legacy = false) {
  const copy = { ...a };
  copy.findings = legacy ? sortedFindingsLegacy(a.findings || []) : sortedFindingsTotal(a.findings || []);
  copy.compliance = sortedCompliance(a.compliance || []);
  copy.covered = [...(a.covered || [])].sort(cmpStr);
  return encStruct(copy, ASSESSMENT_FIELDS);
}

function canonicalEnvelope(c, assessmentJson) {
  const parts = [];
  for (const [name, type] of ENVELOPE_FIELDS) parts.push(`${goQuote(name)}:${T[type](c[name])}`);
  parts.push(`"assessment":${assessmentJson}`);
  return `{${parts.join(',')}}`;
}

// signedPayload returns the exact UTF-8 bytes the Ed25519 signature covers.
export function signedPayload(c) {
  if (!c || typeof c !== 'object') throw new Error('certificate: nil certificate');
  if (c.version === V2) return canonicalEnvelope(c, canonicalAssessment(c.assessment, true));
  if (c.version === V3) return canonicalEnvelope(c, canonicalAssessment(c.assessment, false));
  throw new Error(`certificate: unsupported version ${JSON.stringify(c.version)}`);
}

/* ------------------------------ document -------------------------------- */

// stripSeal removes the signature seal block so the document hash covers the
// body only (the seal displays the signature, so it cannot be inside it).
export function stripSeal(html) {
  const h = String(html ?? '');
  const open = '<div class="seal">';
  const close = '</div>';
  const start = h.indexOf(open);
  if (start < 0) return h;
  const rest = h.slice(start);
  let depth = 0;
  for (let i = 0; i < rest.length; i++) {
    if (rest.startsWith('<div', i)) depth++;
    else if (rest.startsWith(close, i)) {
      depth--;
      if (depth === 0) return h.slice(0, start) + rest.slice(i + close.length);
      if (depth < 0) return h.slice(0, start);
    }
  }
  return h.slice(0, start);
}

export function documentSHA(html) {
  return bytesToHex(sha256(utf8(stripSeal(html))));
}

function extractSealBlock(html) {
  const open = '<div class="seal">';
  const close = '</div>';
  const start = String(html || '').indexOf(open);
  if (start < 0) return '';
  const rest = String(html).slice(start);
  let depth = 0;
  for (let i = 0; i < rest.length; i++) {
    if (rest.startsWith('<div', i)) depth++;
    else if (rest.startsWith(close, i)) {
      depth--;
      if (depth === 0) return rest.slice(0, i + close.length);
      if (depth < 0) return '';
    }
  }
  return '';
}

// sealDisplaysSignedValues checks the seal text (outside the document hash)
// still shows the material it claims: the full key and signature (as hex,
// ignoring grouping), the certificate id, validity, issuer and signing time.
function sealDisplaysSignedValues(c) {
  const seal = extractSealBlock(c.html || '');
  if (!seal) return false;
  const hexOnly = (seal.toLowerCase().match(/[0-9a-f]/g) || []).join('');
  const key = String(c.public_key || '').toLowerCase();
  const sig = String(c.signature || '').toLowerCase();
  if (key && !hexOnly.includes(key)) return false;
  if (sig && !hexOnly.includes(sig)) return false;
  for (const want of [
    String(c.certificate_id || '').trim(),
    String(c.validity_period || '').trim(),
    String(c.assessment?.issuer || '').trim() || '—',
    String(c.signed_at || '').trim(),
  ]) {
    if (want && !seal.includes(want)) return false;
  }
  return true;
}

/* ---------------------------- id + validation --------------------------- */

function sha256Hex(s) {
  return bytesToHex(sha256(utf8(s)));
}

// certificateID is the historical envelope identifier (unsigned material
// included). validateEnvelope checks this exact derivation.
function certificateID(c) {
  if (!c) return '';
  const a = c.assessment || {};
  const input = `${c.signature}\u0000${c.public_key}\u0000${a.signed_at}\u0000${a.target}\u0000${c.previous_certificate_hash}\u0000${c.experiment_reference}\u0000${c.validity_period}`;
  return `ss-cert-${sha256Hex(input).slice(0, 16)}`;
}

// parseRFC3339Nano parses RFC3339 into exact nanoseconds since the epoch.
export function parseRFC3339Nano(s) {
  const m = /^(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?([Zz]|[+-]\d{2}:\d{2})$/.exec(String(s || '').trim());
  if (!m) return null;
  const [, Y, Mo, D, h, mi, sec, frac, zone] = m;
  const y = Number(Y);
  const mo = Number(Mo);
  const day = Number(D);
  const hh = Number(h);
  const mm = Number(mi);
  const ss = Number(sec);
  if (mo < 1 || mo > 12 || day < 1 || day > 31 || hh > 23 || mm > 59 || ss > 60) return null;
  const base = Date.UTC(y, mo - 1, day, hh, mm, ss);
  const check = new Date(base);
  if (check.getUTCFullYear() !== y || check.getUTCMonth() !== mo - 1 || check.getUTCDate() !== day) return null;
  let ns = BigInt(base) * 1_000_000n;
  if (frac) ns += BigInt(frac.padEnd(9, '0'));
  if (zone !== 'Z' && zone !== 'z') {
    const sign = zone[0] === '-' ? -1n : 1n;
    const [oh, om] = zone.slice(1).split(':').map(Number);
    ns -= sign * BigInt(oh * 3600 + om * 60) * 1_000_000_000n;
  }
  return ns;
}

// parseGoDuration parses Go's duration syntax ("1h2m3.5s", "250ms") into
// nanoseconds, truncating fractions exactly like time.ParseDuration.
export function parseGoDuration(s) {
  const text = String(s || '').trim();
  if (!text) return null;
  let i = 0;
  let neg = false;
  if (text[i] === '+' || text[i] === '-') {
    neg = text[i] === '-';
    i++;
  }
  if (i >= text.length) return null;
  const units = { ns: 1n, us: 1000n, 'µs': 1000n, 'μs': 1000n, ms: 1_000_000n, s: 1_000_000_000n, m: 60_000_000_000n, h: 3_600_000_000_000n };
  let total = 0n;
  while (i < text.length) {
    let j = i;
    while (j < text.length && /[0-9.]/.test(text[j])) j++;
    if (j === i) return null;
    const num = text.slice(i, j);
    let k = j;
    while (k < text.length && /[a-zµμ]/.test(text[k])) k++;
    const unit = text.slice(j, k);
    const mult = units[unit];
    if (mult === undefined) return null;
    const [whole, frac = ''] = num.split('.');
    if (frac.length > 0 && !/^\d+$/.test(frac)) return null;
    if (!/^\d*$/.test(whole) || (whole === '' && frac === '')) return null;
    const scale = 10n ** BigInt(frac.length);
    total += BigInt(whole || '0') * mult + (BigInt(frac || '0') * mult) / scale;
    i = k;
  }
  return neg ? -total : total;
}

function validateAssessment(a) {
  if (!a || typeof a !== 'object') throw new Error('assessment is missing');
  if (!String(a.target || '').trim()) throw new Error('assessment target is empty');
  if (!(a.risk_score >= 0 && a.risk_score <= 100)) throw new Error(`risk_score ${a.risk_score} is outside 0..100`);
  if (!(a.owasp_pass >= 0 && a.owasp_pass <= 10)) throw new Error(`owasp_pass ${a.owasp_pass} is outside 0..10`);
  const counts = a.counts || {};
  for (const name of ['critical', 'high', 'medium', 'low', 'info']) {
    if (!(Number(counts[name]) >= 0)) throw new Error(`${name} count ${counts[name]} is negative`);
  }
  const derived = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of a.findings || []) {
    switch (String(f.severity || '').toLowerCase().trim()) {
      case 'critical': derived.critical++; break;
      case 'high': derived.high++; break;
      case 'medium': derived.medium++; break;
      case 'low': derived.low++; break;
      default: derived.info++;
    }
  }
  for (const name of ['critical', 'high', 'medium', 'low', 'info']) {
    if (Number(counts[name]) !== derived[name]) throw new Error(`severity counts do not match findings (${name}: counts ${counts[name]}, findings ${derived[name]})`);
  }
  if (!a.document_sha || a.document_sha.length !== 64 || !/^[0-9a-f]{64}$/i.test(a.document_sha)) {
    throw new Error('document_sha is missing or malformed');
  }
  const start = parseRFC3339Nano(a.started);
  const end = parseRFC3339Nano(a.ended);
  if (start === null || end === null) throw new Error('assessment timestamps are invalid');
  if (end < start) throw new Error('ended timestamp is before started timestamp');
  const dur = parseGoDuration(a.duration);
  if (dur === null) throw new Error('duration is invalid');
  if (dur <= 0n) throw new Error('duration must be greater than zero');
  if (end - start !== dur) throw new Error(`duration ${a.duration} does not match timestamps (${end - start}ns)`);
}

function validateEnvelope(c) {
  if (!String(c.certificate_id || '').trim()) throw new Error('certificate_id is missing');
  const want = certificateID(c);
  if (c.certificate_id !== want) throw new Error('certificate_id does not match certificate contents');
  if (String(c.previous_certificate_hash || '') !== '') {
    if (!/^[0-9a-f]{64}$/i.test(c.previous_certificate_hash)) throw new Error('previous_certificate_hash is malformed');
  }
  if (c.version === V2 || c.version === V3) {
    if (c.signed_at !== c.assessment?.signed_at) throw new Error('signed_at does not match the assessment');
  }
}

/* ------------------------------- verifier ------------------------------- */

async function ed25519VerifyHex(publicKeyHex, data, sigHex) {
  const key = await crypto.subtle.importKey('raw', hexToBytes(publicKeyHex.toLowerCase()), { name: 'Ed25519' }, false, ['verify']);
  return crypto.subtle.verify('Ed25519', key, hexToBytes(sigHex.toLowerCase()), data);
}

// verifyCertificate checks the seal exactly like the Go verifier does for
// v2/v3 certificates: signature over the canonical payload, document hash,
// assessment consistency, envelope identity and the seal's displayed values.
// It returns a structured verdict; `valid` is true iff every check passed.
export async function verifyCertificate(cert) {
  const checks = [];
  const pass = (name, detail) => checks.push({ name, ok: true, detail });
  const fail = (name, detail) => checks.push({ name, ok: false, detail });
  const result = {
    valid: false,
    version: '',
    certificateId: '',
    issuer: '',
    target: '',
    riskScore: null,
    signedAt: '',
    documentSha: '',
    checks,
    errors: [],
  };

  try {
    if (!cert || typeof cert !== 'object') throw new Error('certificate is missing');
    result.version = String(cert.version || '');
    result.certificateId = String(cert.certificate_id || '');
    result.issuer = String(cert.assessment?.issuer || '');
    result.target = String(cert.assessment?.target || '');
    result.riskScore = cert.assessment?.risk_score ?? null;
    result.signedAt = String(cert.signed_at || '');
    result.documentSha = String(cert.assessment?.document_sha || '');

    let payload = null;
    try {
      payload = signedPayload(cert);
      pass('version', `${result.version} is supported`);
    } catch (e) {
      fail('version', e.message);
    }

    const pub = String(cert.public_key || '');
    const sig = String(cert.signature || '');
    if (!/^[0-9a-f]{64}$/i.test(pub)) fail('public-key', 'malformed public key');
    else if (!/^[0-9a-f]{128}$/i.test(sig)) fail('signature', 'malformed signature');
    else if (payload !== null) {
      try {
        const ok = await ed25519VerifyHex(pub, utf8(payload), sig);
        if (ok) pass('signature', 'Ed25519 verifies over the canonical payload');
        else fail('signature', 'signature invalid — assessment, envelope or signature was altered');
      } catch (e) {
        fail('signature', `Ed25519 unavailable: ${e?.message || e}`);
      }
    }

    const got = documentSHA(cert.html || '');
    if (got !== cert.assessment?.document_sha) fail('document', 'document hash mismatch — rendered body was altered');
    else pass('document', 'the stored page body hashes to the signed document_sha');

    try {
      validateAssessment(cert.assessment);
      pass('assessment', 'target, score, counts, hash and timing are consistent');
    } catch (e) {
      fail('assessment', e.message);
    }

    try {
      validateEnvelope(cert);
      pass('envelope', 'certificate_id and envelope fields match the sealed contents');
    } catch (e) {
      fail('envelope', e.message);
    }

    if (sealDisplaysSignedValues(cert)) pass('seal', 'the seal displays the signed key, signature, id, issuer and time');
    else fail('seal', 'rendered document does not match the sealed certificate — the seal block was altered');
  } catch (e) {
    fail('certificate', e?.message || String(e));
  }

  result.valid = checks.length > 0 && checks.every((c) => c.ok);
  result.errors = checks.filter((c) => !c.ok);
  return result;
}
