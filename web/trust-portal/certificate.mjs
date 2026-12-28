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
const V4 = 'ss-cert/v4';
const V5 = 'ss-cert/v5';
const V6 = 'ss-cert/v6';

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
      case 0x08: out += '\\b'; break;
      case 0x0c: out += '\\f'; break;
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
            // Go's decoder turns a lone surrogate into U+FFFD, and its
            // encoder writes that character raw (valid UTF-8), not an escape.
            out += '\uFFFD';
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
export function goFloat(f) {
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
  str: (v) => goQuote(v ?? ''), // an absent JSON field is Go's zero value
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
  ['poc', 'str', true], ['references', 'strings', true], ['remediation_summary', 'str', true],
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
// v5 signs the display fields and the seal-template hash too. The order is
// the Go struct's, and every field is always present.
const ENVELOPE_FIELDS_V5 = [
  ...ENVELOPE_FIELDS,
  ['verify_url', 'str'], ['organization', 'str'], ['seal_template_sha256', 'str'],
];

// v6 keeps v5's fields and adds one normalized institutional block. The
// encoding mirrors internal/certificate.v6: struct field order, omitempty on
// exactly the fields Go marks, and the matrix/quorum sorted by their Go keys.
function encIssuerDN(d) {
  d = d || {};
  const parts = [`"cn":${goQuote(d.cn ?? '')}`];
  if (d.o) parts.push(`"o":${goQuote(d.o)}`);
  if (d.ou) parts.push(`"ou":${goQuote(d.ou)}`);
  if (d.c) parts.push(`"c":${goQuote(d.c)}`);
  return `{${parts.join(',')}}`;
}

function encControl(x) {
  const parts = [
    `"framework":${goQuote(x.framework ?? '')}`,
    `"id":${goQuote(x.id ?? '')}`,
    `"title":${goQuote(x.title ?? '')}`,
    `"status":${goQuote(x.status ?? '')}`,
  ];
  if (x.evidence) parts.push(`"evidence":${goQuote(x.evidence)}`);
  return `{${parts.join(',')}}`;
}

function encSignoff(x) {
  return `{"officer":${goQuote(x.officer ?? '')},"key_id":${goQuote(x.key_id ?? '')},"signed_at":${goQuote(x.signed_at ?? '')}}`;
}

function encInstitutional(inBlock) {
  const v = inBlock || {};
  const parts = [
    `"serial_number":${goQuote(v.serial_number ?? '')}`,
    `"issuer_dn":${encIssuerDN(v.issuer_dn)}`,
    `"subject_uri":${goQuote(v.subject_uri ?? '')}`,
  ];
  if (v.resolved_ip) parts.push(`"resolved_ip":${goQuote(v.resolved_ip)}`);
  if (v.tls_fingerprint) parts.push(`"tls_fingerprint":${goQuote(v.tls_fingerprint)}`);
  parts.push(`"not_before":${goQuote(v.not_before ?? '')}`);
  parts.push(`"not_after":${goQuote(v.not_after ?? '')}`);
  parts.push(`"mode":${goQuote(v.mode ?? '')}`);
  parts.push(`"assurance_grade":${goQuote(v.assurance_grade ?? '')}`);
  const controls = (v.compliance_matrix || []).slice().sort((x, y) => {
    const c = cmpStr(x.framework || '', y.framework || '');
    return c !== 0 ? c : cmpStr(x.id || '', y.id || '');
  });
  if (controls.length) parts.push(`"compliance_matrix":[${controls.map(encControl).join(',')}]`);
  const signoffs = (v.quorum_signoffs || []).slice().sort((x, y) => {
    const c = cmpStr(x.officer || '', y.officer || '');
    return c !== 0 ? c : cmpStr(x.key_id || '', y.key_id || '');
  });
  if (signoffs.length) parts.push(`"quorum_signoffs":[${signoffs.map(encSignoff).join(',')}]`);
  if (v.merkle_root) parts.push(`"merkle_root":${goQuote(v.merkle_root)}`);
  return `{${parts.join(',')}}`;
}

const ENVELOPE_FIELDS_V6 = [
  ...ENVELOPE_FIELDS_V5,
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
  return canonicalEnvelopeFields(c, assessmentJson, ENVELOPE_FIELDS);
}

function canonicalEnvelopeFields(c, assessmentJson, fields) {
  const parts = [];
  for (const [name, type] of fields) parts.push(`${goQuote(name)}:${T[type](c[name])}`);
  parts.push(`"assessment":${assessmentJson}`);
  return `{${parts.join(',')}}`;
}

// signedPayload returns the exact UTF-8 bytes the Ed25519 signature covers.
export function signedPayload(c) {
  if (!c || typeof c !== 'object') throw new Error('certificate: nil certificate');
  if (c.version === V2) return canonicalEnvelope(c, canonicalAssessment(c.assessment, true));
  if (c.version === V3 || c.version === V4) return canonicalEnvelope(c, canonicalAssessment(c.assessment, false));
  if (c.version === V5) return canonicalEnvelopeFields(c, canonicalAssessment(c.assessment, false), ENVELOPE_FIELDS_V5);
  if (c.version === V6) {
    const parts = [];
    for (const [name, type] of ENVELOPE_FIELDS_V6) parts.push(`${goQuote(name)}:${T[type](c[name])}`);
    parts.push(`"institutional":${encInstitutional(c.institutional)}`);
    parts.push(`"assessment":${canonicalAssessment(c.assessment, false)}`);
    return `{${parts.join(',')}}`;
  }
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

// stripRevocationBlock removes the post-signing revocation status block.
// Revocation arrives after signing and is rendered outside the seal, so it is
// not part of DocumentSHA and must not participate in document hashing.
export function stripRevocationBlock(html) {
  const h = String(html ?? '');
  const open = '<div class="revocation">';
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
    }
  }
  return h.slice(0, start);
}

export function documentSHA(html) {
  return bytesToHex(sha256(utf8(stripRevocationBlock(stripSeal(html)))));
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
// sealTemplate is the JS mirror of Go's sealTemplate: the signature and id
// displays are tokenized and the QR code and embedded JSON removed.
const SEAL_QR_RE = /<p style="margin:8px 0 0;text-align:center"><img[^>]*alt="Verification QR"[^>]*>[\s\S]*?<\/p>/;
const SEAL_DATA_RE = /<script[^>]*id="sift-certificate"[^>]*>[\s\S]*?<\/script>/;
function sealTemplate(page, signature, certificateID) {
  const seal = extractSealBlock(String(page ?? ''));
  if (!seal) return null;
  let n = seal.replace(SEAL_QR_RE, '').replace(SEAL_DATA_RE, '');
  const sig = String(signature || '').trim();
  if (sig) n = n.split(sig).join('SIGNATURE');
  const id = String(certificateID || '').trim();
  if (id) n = n.split(id).join('ID');
  return n;
}

// unescapeHTML reverses the entities the Go renderer writes (html.EscapeString
// produces &amp; &lt; &gt; &#34; &#39;), plus the named quotes and any numeric
// form, in a single pass like Go's html.UnescapeString: &amp;lt; becomes &lt;,
// never <.
function unescapeHTML(s) {
  return String(s ?? '')
    .replace(/&#x([0-9a-f]+);/gi, (_, h) => String.fromCodePoint(parseInt(h, 16)))
    .replace(/&#(\d+);/g, (_, d) => String.fromCodePoint(parseInt(d, 10)))
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&amp;/g, '&');
}

function sealDisplaysSignedValues(c) {
  // The renderer HTML-escapes displayed text (an issuer may legitimately
  // contain &, <, > or quotes), so the checks run on the unescaped seal -
  // the same rule as Go's sealDisplaysSignedValues.
  const seal = unescapeHTML(extractSealBlock(c.html || ''));
  if (!seal) return false;
  // Exactly the checks Go's sealDisplaysSignedValues performs: every critical
  // signed/displayed value must still be present in the stored seal.
  const checks = [
    String(c.signature || '').trim(),
    String(c.certificate_id || '').trim(),
    displayOrDash(c.assessment?.issuer),
  ];
  const signedAt = displayTime(c.signed_at);
  if (signedAt !== '') checks.push(signedAt);
  const validity = String(c.validity_period || '').trim();
  if (validity !== '') checks.push(validity);
  const previous = String(c.previous_certificate_hash || '').trim();
  if (previous !== '') checks.push(shortHexGrouped(previous, 16));
  const publicKey = String(c.public_key || '').trim();
  if (publicKey !== '') checks.push(groupHex(publicKey, 4));
  for (const want of checks) {
    if (want === '') continue;
    if (!seal.includes(want)) return false;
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

// parseRFC3339Nano parses RFC3339 into exact nanoseconds since the epoch,
// accepting exactly what Go's time.Parse(time.RFC3339Nano) accepts:
// no surrounding whitespace, uppercase T and Z, a 4-digit year, 2-digit
// month/day/minute/second, a 1-2 digit hour, '.' or ',' before the fraction
// (truncated to nanoseconds), and no leap second (60 is rejected).
// periodEndsNs is validity_period ("90 days") applied to signed_at, in
// nanoseconds. It mirrors the Go certificate.ValidityEndsAt.
function periodEndsNs(period, signedAt) {
  const fields = String(period || '').trim().toLowerCase().split(/\s+/);
  if (fields.length !== 2) return null;
  const n = Number(fields[0]);
  if (!Number.isInteger(n) || n <= 0) return null;
  const unit = { hour: 3600, day: 86400, week: 604800, month: 2592000, year: 31536000 }[fields[1].replace(/s$/, '')];
  if (!unit) return null;
  const at = parseRFC3339Nano(String(signedAt || '').trim());
  if (at === null) return null;
  return at + BigInt(n) * BigInt(unit) * 1_000_000_000n;
}

// certificateLifecycle mirrors the Go certificate.LifecycleAt badge: the
// institutional window (ss-cert/v6) first, then the signed validity period.
// REVOKED always wins; EXPIRING SOON is the <= 7 days window. Display only:
// the verifier's verdict never depends on it.
export function certificateLifecycle(cert, nowMs = Date.now()) {
  const out = { badge: 'VALID', expiresAt: '', daysLeft: 0, revoked: false };
  let endsNs = null;
  const notAfter = String(cert?.institutional?.not_after || '').trim();
  if (notAfter) endsNs = parseRFC3339Nano(notAfter);
  if (endsNs === null) {
    endsNs = periodEndsNs(cert?.validity_period, cert?.signed_at || cert?.assessment?.signed_at);
  }
  if (endsNs !== null) {
    const endsMs = Number(endsNs / 1_000_000n);
    out.expiresAt = new Date(endsMs).toISOString().replace(/\.\d{3}Z$/, 'Z');
    const leftMs = endsMs - nowMs;
    if (leftMs <= 0) {
      out.badge = 'EXPIRED';
    } else {
      out.daysLeft = Math.ceil(leftMs / 86_400_000);
      if (leftMs <= 7 * 86_400_000) out.badge = 'EXPIRING SOON';
    }
  }
  if (cert?.revocation) {
    out.badge = 'REVOKED';
    out.revoked = true;
  }
  return out;
}

export function parseRFC3339Nano(s) {
  const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{1,2}):(\d{2}):(\d{2})(?:[.,](\d+))?(Z|[+-]\d{2}:\d{2})$/.exec(String(s ?? ''));
  if (!m) return null;
  const [, Y, Mo, D, h, mi, sec, frac, zone] = m;
  const y = Number(Y);
  const mo = Number(Mo);
  const day = Number(D);
  const hh = Number(h);
  const mm = Number(mi);
  const ss = Number(sec);
  if (mo < 1 || mo > 12 || day < 1 || hh > 23 || mm > 59 || ss > 59) return null;
  // setUTCFullYear keeps years 0..99 literal (Date.UTC would map them to 1900+).
  const d = new Date(0);
  d.setUTCFullYear(y, mo - 1, day);
  d.setUTCHours(hh, mm, ss, 0);
  if (d.getUTCFullYear() !== y || d.getUTCMonth() !== mo - 1 || d.getUTCDate() !== day) return null;
  let ns = BigInt(d.getTime()) * 1_000_000n;
  if (frac) ns += BigInt(frac.slice(0, 9).padEnd(9, '0'));
  if (zone !== 'Z') {
    const sign = zone[0] === '-' ? -1n : 1n;
    const [oh, om] = zone.slice(1).split(':').map(Number);
    ns -= sign * BigInt(oh * 3600 + om * 60) * 1_000_000_000n;
  }
  return ns;
}

// parseGoDuration parses Go's duration syntax ("1h2m3.5s", "250ms") into
// nanoseconds, truncating fractions exactly like time.ParseDuration.
export function parseGoDuration(s) {
  // No trimming: time.ParseDuration rejects surrounding spaces.
  const text = String(s ?? '');
  if (!text) return null;
  let i = 0;
  let neg = false;
  if (text[i] === '+' || text[i] === '-') {
    neg = text[i] === '-';
    i++;
  }
  // Special case: after the sign, a bare "0" is zero (Go does this).
  if (text.slice(i) === '0') return 0n;
  if (i >= text.length) return null;
  const units = { ns: 1n, us: 1000n, 'µs': 1000n, 'μs': 1000n, ms: 1_000_000n, s: 1_000_000_000n, m: 60_000_000_000n, h: 3_600_000_000_000n };
  let total = 0n;
  while (i < text.length) {
    let j = i;
    while (j < text.length && /[0-9.]/.test(text[j])) j++;
    if (j === i) return null;
    const num = text.slice(i, j);
    // At most one dot, at least one digit: "1.", ".5" and "1.5" are Go
    // numbers; "1.5.5" is not (Go rejects it).
    if (!/^\d*(?:\.\d*)?$/.test(num) || !/\d/.test(num)) return null;
    let k = j;
    while (k < text.length && /[a-zµμ]/.test(text[k])) k++;
    const unit = text.slice(j, k);
    const mult = units[unit];
    if (mult === undefined) return null;
    const [whole, frac = ''] = num.split('.');
    const scale = 10n ** BigInt(frac.length);
    total += BigInt(whole || '0') * mult + (BigInt(frac || '0') * mult) / scale;
    i = k;
  }
  const out = neg ? -total : total;
  // Go's ParseDuration returns an int64 of nanoseconds and rejects overflow.
  if (out > 9_223_372_036_854_775_807n || out < -9_223_372_036_854_775_808n) return null;
  return out;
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

function validateInstitutional(inst) {
  if (!inst || typeof inst !== 'object') throw new Error('the institutional block is missing');
  const serial = String(inst.serial_number || '').trim();
  if (!serial) throw new Error('serial_number is required');
  const uuid = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;
  if (!uuid.test(serial) && !(serial.length >= 32 && /^[0-9a-fA-F]+$/.test(serial))) {
    throw new Error(`serial_number ${JSON.stringify(serial)} is not an RFC 4122 UUID or hex serial`);
  }
  if (!String(inst.issuer_dn?.cn || '').trim()) throw new Error('issuer_dn.cn is required');
  let parsed = null;
  try { parsed = new URL(String(inst.subject_uri || '')); } catch { parsed = null; }
  if (!parsed || !parsed.protocol || !parsed.host) throw new Error('subject_uri must be an absolute URL');
  const nb = parseRFC3339Nano(inst.not_before);
  const na = parseRFC3339Nano(inst.not_after);
  if (nb === null || na === null) throw new Error('not_before/not_after must be RFC 3339');
  if (na <= nb) throw new Error('not_after must be after not_before');
  if (!['active', 'read-only-bas', 'load+pentest'].includes(inst.mode)) {
    throw new Error(`mode ${JSON.stringify(inst.mode)} is not active, read-only-bas or load+pentest`);
  }
  if (!['A+', 'A', 'B', 'C', 'D', 'F'].includes(inst.assurance_grade)) {
    throw new Error(`assurance_grade ${JSON.stringify(inst.assurance_grade)} is not A+/A/B/C/D/F`);
  }
  for (const ctl of inst.compliance_matrix || []) {
    if (!String(ctl.framework || '').trim() || !String(ctl.id || '').trim()) throw new Error('a compliance row needs framework and id');
    const st = String(ctl.status || '').trim().toUpperCase();
    if (!['PASS', 'FAIL', 'NOT_TESTED', 'NOT TESTED'].includes(st)) throw new Error(`compliance status ${JSON.stringify(ctl.status)} is not PASS/FAIL/NOT_TESTED`);
  }
  const seen = new Set();
  for (const so of inst.quorum_signoffs || []) {
    if (!String(so.officer || '').trim()) throw new Error('a quorum sign-off has no officer');
    if (!/^[0-9a-fA-F]{16,}$/.test(String(so.key_id || ''))) throw new Error(`quorum sign-off for ${so.officer} has no valid key fingerprint`);
    if (parseRFC3339Nano(so.signed_at) === null) throw new Error(`quorum sign-off for ${so.officer} has no RFC 3339 time`);
    if (seen.has(so.officer)) throw new Error(`duplicate quorum sign-off for ${so.officer}`);
    seen.add(so.officer);
  }
  const mr = String(inst.merkle_root || '').trim();
  if (mr && !/^[0-9a-fA-F]{64}$/.test(mr)) throw new Error('merkle_root must be 64 hex characters');
}

function concatBytes(...arrays) {
  const len = arrays.reduce((n, a) => n + a.length, 0);
  const out = new Uint8Array(len);
  let off = 0;
  for (const a of arrays) { out.set(a, off); off += a.length; }
  return out;
}

// certMerkleRootHex is the RFC 6962-style root of internal/certificate.MerkleRoot.
function certMerkleRootHex(leaves) {
  if (!leaves.length) return bytesToHex(sha256(new Uint8Array(0)));
  let level = leaves.map((l) => sha256(concatBytes(new Uint8Array([0]), l)));
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      if (i + 1 === level.length) { next.push(level[i]); continue; }
      next.push(sha256(concatBytes(new Uint8Array([1]), level[i], level[i + 1])));
    }
    level = next;
  }
  return bytesToHex(level[0]);
}

function evidenceMerkleRoot(a) {
  const leaves = [utf8(canonicalAssessment(a, false))];
  for (const f of sortedFindingsTotal(a.findings || [])) leaves.push(utf8(encStruct(f, FINDING_FIELDS)));
  return certMerkleRootHex(leaves);
}

function validateEnvelope(c) {
  if (!String(c.certificate_id || '').trim()) throw new Error('certificate_id is missing');
  const want = certificateID(c);
  if (c.certificate_id !== want) throw new Error('certificate_id does not match certificate contents');
  if (String(c.previous_certificate_hash || '') !== '') {
    if (!/^[0-9a-f]{64}$/i.test(c.previous_certificate_hash)) throw new Error('previous_certificate_hash is malformed');
  }
  if (c.version === V2 || c.version === V3 || c.version === V4 || c.version === V5 || c.version === V6) {
    if (c.signed_at !== c.assessment?.signed_at) throw new Error('signed_at does not match the assessment');
  }
}

/* --------------------------- HTML renderer (Go parity) --------------------------- */

// Port of internal/certificate/html.go: RenderHTMLMeta + HTML.
// The rendered page body (everything before <div class="seal">) is covered by
// the signed document_sha, so it must reproduce Go's output byte for byte.
// The seal block is excluded from the document hash; its exact QR / JSON
// embedding does not affect verification, but it is rendered for display.

const VersionV1 = 'ss-cert/v1';
const VersionV2 = 'ss-cert/v2';
const VersionV3 = 'ss-cert/v3';

// escapeHtml reproduces Go's html.EscapeString exactly: &, ', <, > and "
// are replaced, in that order, with the same entities Go emits.
function escapeHtml(s) {
  return String(s || '')
    .replace(/&/g, '&amp;')
    .replace(/'/g, '&#39;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&#34;');
}

function displayTime(s) {
  s = String(s || '').trim();
  if (!s || s === '0001-01-01T00:00:00Z') return '—';
  return s;
}

function displayOrDash(s) {
  s = String(s || '').trim();
  if (!s) return '—';
  return s;
}

function groupHex(s, width = 4) {
  s = String(s || '').trim();
  if (!s) return '—';
  if (width <= 0) width = 4;
  const parts = [];
  for (let i = 0; i < s.length; i += width) parts.push(s.slice(i, i + width));
  return parts.join(' ');
}

function shortHexGrouped(s, n) {
  s = String(s || '').trim();
  if (!s) return '—';
  if (s.length <= n) return s;
  const half = Math.max(4, Math.floor(n / 2));
  return s.slice(0, half) + '…' + s.slice(s.length - half);
}

function splitVerdict(v) {
  v = String(v || '').trim();
  if (!v) return { head: '—', detail: '', tone: '' };
  let head = v, detail = '';
  for (const sep of [' -- ', ' — ', ' --', '-- ', '--', '—']) {
    const i = v.indexOf(sep);
    if (i > 0) {
      head = v.slice(0, i).trim();
      detail = v.slice(i + sep.length).trim();
      break;
    }
  }
  return { head, detail, tone: verdictTone(head) };
}

function verdictTone(head) {
  const f = String(head || '').toUpperCase().trim();
  if (f.startsWith('CRITICAL') || f.startsWith('HIGH') || f.startsWith('FAIL')) return 'v-fail';
  if (f.startsWith('MEDIUM') || f.startsWith('LOW') || f.startsWith('REVIEW') || f.startsWith('WARN')) return 'v-warn';
  if (f.startsWith('CLEAN') || f.startsWith('PASS')) return 'v-pass';
  return '';
}

function verdictDetailHTML(detail) {
  const d = String(detail || '').trim();
  if (!d) return '';
  return `<div class="vd">${escapeHtml(d)}</div>`;
}

function severityClass(s) {
  switch (String(s || '').toLowerCase().trim()) {
    case 'critical': case 'high': case 'medium': case 'low': case 'info':
      return String(s || '').toLowerCase().trim();
    default:
      return 'info';
  }
}

function statusClass(s) {
  switch (String(s || '').toUpperCase().trim()) {
    case 'PASS': return 'pass';
    case 'FAIL': return 'fail';
    default: return 'not-tested';
  }
}

function zeroClass(n) {
  return Number(n) === 0 ? ' zero' : '';
}

function annexNote(has) {
  return has ? 'included (page 2 of 2)' : 'none &mdash; no findings were recorded';
}

// ----- ss-cert/v4 layout: a faithful port of internal/certificate/html_v4.go -----
// v3's layout is frozen inside its signed documents; v4 is the fixed design
// (A4 landscape, engraved rail, compact seal, one sheet per annex chunk).

const V4_STYLE = `
  @page { size: A4 portrait; margin: 0; }
  * { box-sizing: border-box; }
  html, body { margin: 0; padding: 0; background: #dfe3ea; }
  body {
    font-family: "Iowan Old Style", "Palatino Linotype", Palatino, Georgia, "Times New Roman", serif;
    color: #0b1f3a; line-height: 1.4;
    -webkit-print-color-adjust: exact; print-color-adjust: exact;
  }
  .sheet {
    position: relative; width: 210mm; max-width: 794px; min-height: 297mm; margin: 8mm auto;
    background: #fbf8ef; color: #0b1f3a; overflow: hidden;
    break-after: page; page-break-after: always;
  }
  .sheet:last-child { break-after: auto; page-break-after: auto; }
  .sheet .side {
    position: absolute; left: 0; top: 0; bottom: 0; width: 88mm;
    background: #0b1f3a; color: #f6efdc; text-align: center; overflow: hidden;
  }
  .sheet .main {
    position: absolute; left: 100mm; right: 13mm; top: 12mm; bottom: 10mm;
    display: flex; flex-direction: column;
  }
  /* The sheet is fixed: long target/scope text must clip before the seal
     (signature, id, validity) is pushed out of the page. */
  .main > * { min-width: 0; }
  .main > .target, .main > .rows, .main > .strip, .main > .fine { min-height: 0; overflow: hidden; }
  .main > .seal { flex-shrink: 0; }
  .sheet:not(.annex)::after {
    content: ""; position: absolute; left: 93mm; right: 5mm; top: 5mm; bottom: 5mm;
    border: 0.4mm solid #a8842c; outline: 0.2mm solid #a8842c; outline-offset: 1.2mm;
    pointer-events: none;
  }
  @media print {
    html, body { background: #fff; }
    .sheet { margin: 0; box-shadow: none; }
  }
  @media screen and (max-width: 1100px) { .sheet { zoom: .6; } }
  @media screen and (max-width: 700px) { .sheet { zoom: .34; } }
  @media print { .sheet { zoom: 1; } }

  /* ---- the navy rail ---- */
  .side .in { position: absolute; inset: 0; padding-top: 14mm; }
  .side .brand { font-size: 21pt; letter-spacing: .42em; padding-left: .42em; font-weight: 400; }
  .side .brand small { display: block; font-family: ui-sans-serif, system-ui, sans-serif; font-size: 5pt; letter-spacing: .3em; color: #c9b16a; margin-top: 1mm; }
  .side .emblem { width: 58mm; height: 58mm; margin: 8mm auto 5mm; color: #f6efdc; }
  .side .emblem svg { width: 100%; height: 100%; display: block; }
  .side .emblem .ring { fill: none; stroke: #e8cf85; stroke-width: 0.45; }
  .side .emblem .ring-2 { fill: none; stroke: #f6efdc; stroke-width: 0.2; opacity: .7; }
  .side .emblem .tick { stroke: #e8cf85; stroke-width: 0.2; opacity: .85; }
  .side .emblem .glyph { fill: #f6efdc; font-family: "Iowan Old Style", Palatino, Georgia, serif; font-size: 22px; font-weight: 700; }
  .side .emblem .sub { fill: #c9b16a; font-family: ui-sans-serif, system-ui, sans-serif; font-size: 3.6px; letter-spacing: 1.1px; }
  .side .grade { font-size: 42pt; line-height: 1; font-weight: 700; color: #f6efdc; }
  .side .grade-l { font-family: ui-sans-serif, system-ui, sans-serif; font-size: 5.6pt; letter-spacing: .3em; text-transform: uppercase; color: #c9b16a; margin-top: 1.2mm; }
  .side .v { font-size: 13pt; font-weight: 700; letter-spacing: .12em; text-transform: uppercase; color: #e8cf85; margin: 5mm 10mm 0; }
  .side .vd { font-style: italic; font-size: 8pt; color: #c8d3e0; margin: 2.4mm 9mm 0; line-height: 1.45; }
  .side .risk { margin-top: 6mm; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 7pt; letter-spacing: .14em; color: #f6efdc; text-transform: uppercase; }
  .side .risk b { display: block; font-size: 15pt; letter-spacing: 0; color: #e8cf85; margin-top: .6mm; }
  .v-pass { color: #7fc8a0 !important; } .v-fail { color: #e8cf85 !important; } .v-warn { color: #e8cf85 !important; }

  /* ---- the ivory field ---- */
  .micro { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 5.4pt; letter-spacing: .24em; color: #a8842c; text-transform: uppercase; white-space: nowrap; overflow: hidden; }
  .main h1 { font-size: 25pt; font-weight: 400; line-height: 1.05; margin: 3mm 0 2mm; white-space: nowrap; letter-spacing: .02em; border-left: 1.6mm solid #a8842c; padding-left: 5mm; color: #0b1f3a; }
  .lead { font-style: italic; font-size: 9pt; color: #53606e; margin: 0 0 4mm 6.6mm; }
  .target { font-size: 15pt; font-weight: 700; border-bottom: 0.5mm solid #a8842c; padding: 1mm 0; margin: 0 0 3.4mm; word-break: break-all; }
  .rows { display: flex; justify-content: space-between; gap: 3mm; margin-bottom: 2.6mm; font-family: ui-sans-serif, system-ui, sans-serif; font-size: 6pt; color: #66707c; }
  .rows div { min-width: 0; }
  .rows b { overflow-wrap: anywhere; }
  .rows b { display: block; font-family: "Iowan Old Style", Palatino, Georgia, serif; font-size: 10.5pt; font-weight: 700; color: #0b1f3a; margin-top: .4mm; }
  .strip { display: flex; border-top: 0.2mm solid #d9cda6; border-bottom: 0.2mm solid #d9cda6; margin-bottom: 2mm; }
  .strip .cell { flex: 1 1 0; text-align: center; padding: 1.4mm 0; border-right: 0.13mm solid #e2dccb; }
  .strip .cell:last-child { border-right: 0; }
  .strip .n { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 10.5pt; font-weight: 700; color: #0b1f3a; }
  .strip .n.zero { color: #b6bcc2; font-weight: 400; }
  .strip .c { font-family: ui-sans-serif, system-ui, sans-serif; font-size: 4.8pt; letter-spacing: .14em; text-transform: uppercase; color: #66707c; }
  .fine { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 5.8pt; color: #66707c; letter-spacing: .05em; margin: 0 0 1mm; }
  .fine b { color: #0b1f3a; }
  .spacer { flex: 1 1 auto; min-height: 0; }

  /* ---- the seal (post-signing values; excluded from the document hash) ---- */
  .seal { border-top: 0.3mm solid #0b1f3a; padding-top: 1.8mm; }
  .seal .cols { display: flex; gap: 5mm; align-items: flex-start; }
  .seal .notes { flex: 1 1 auto; font-family: ui-sans-serif, system-ui, sans-serif; font-size: 5.8pt; line-height: 1.4; color: #53606e; }
  .seal .notes .h { font-size: 5.4pt; letter-spacing: .16em; text-transform: uppercase; color: #a8842c; margin-bottom: .5mm; }
  .seal .notes code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 5.8pt; color: #0b1f3a; background: #f2efe4; padding: 0 .7mm; }
  .seal .sign { flex: 0 0 40mm; text-align: center; }
  .seal .stamp { width: 15mm; height: 15mm; margin: 0 auto .6mm; border-radius: 50%; border: 0.5mm double #a8842c; color: #0b1f3a; display: flex; flex-direction: column; align-items: center; justify-content: center; font-family: ui-sans-serif, system-ui, sans-serif; font-size: 3.2pt; letter-spacing: .06em; text-transform: uppercase; line-height: 1.15; background: #fffdf6; }
  .seal .stamp .big { font-size: 4.4pt; letter-spacing: .12em; font-weight: 700; }
  .seal .sigline { border-top: 0.2mm solid #0b1f3a; margin-top: .5mm; padding-top: .5mm; font-size: 5.6pt; }
  .seal .sigline .role { font-family: ui-sans-serif, system-ui, sans-serif; font-size: 4.8pt; letter-spacing: .1em; text-transform: uppercase; color: #66707c; }
  .seal .finger { margin-top: .8mm; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 4.8pt; line-height: 1.25; color: #0b1f3a; word-break: break-all; }
  .seal .finger .l, .footnote .l { font-family: ui-sans-serif, system-ui, sans-serif; font-size: 4.5pt; letter-spacing: .1em; text-transform: uppercase; color: #66707c; }
  .seal .prov { margin-top: 1mm; border-top: 0.16mm solid #d9cda6; padding-top: .6mm; }
  .seal .prov .h { font-family: ui-sans-serif, system-ui, sans-serif; font-size: 5.2pt; letter-spacing: .14em; text-transform: uppercase; color: #a8842c; margin-bottom: .4mm; }
  .seal .prov td { padding: .15mm 0; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 4.9pt; color: #0b1f3a; vertical-align: top; }
  .seal .prov td.k { width: 18%; color: #66707c; font-family: ui-sans-serif, system-ui, sans-serif; font-size: 4.5pt; letter-spacing: .08em; text-transform: uppercase; }
  .seal .prov .ok { color: #1d6b4f; font-weight: 700; }
  .seal .prov .bad { color: #8c2b2b; font-weight: 700; }
  .footnote { margin-top: .8mm; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 4.6pt; line-height: 1.3; color: #53606e; word-break: break-all; }
  .pagefoot { margin-top: .6mm; display: flex; flex-wrap: wrap; gap: 0 3mm; justify-content: space-between; font-family: ui-sans-serif, system-ui, sans-serif; font-size: 4.5pt; letter-spacing: .1em; text-transform: uppercase; color: #8b949d; }
  .pagefoot div { min-width: 0; overflow-wrap: anywhere; }

  /* ---- annex sheets ---- */
  .annex .main { left: 12mm; right: 12mm; top: 10mm; bottom: 9mm; }
  .annex .head { display: flex; align-items: flex-end; justify-content: space-between; gap: 6mm; border-bottom: 0.4mm solid #0b1f3a; padding-bottom: 1.4mm; }
  .annex .head .brand { font-size: 12pt; letter-spacing: .34em; color: #0b1f3a; }
  .annex .head .brand small { display: block; font-family: ui-sans-serif, system-ui, sans-serif; font-size: 4.8pt; letter-spacing: .26em; color: #a8842c; margin-top: .6mm; }
  .annex .head .meta { text-align: right; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 5.4pt; letter-spacing: .08em; color: #66707c; text-transform: uppercase; line-height: 1.8; }
  .annex h2 { font-family: ui-sans-serif, system-ui, sans-serif; font-size: 6.4pt; letter-spacing: .22em; text-transform: uppercase; color: #0b1f3a; margin: 3mm 0 1.4mm; padding-bottom: .6mm; border-bottom: 0.16mm solid #a8842c; }
  .annex .foot { margin-top: 2mm; padding-top: 1.6mm; border-top: 0.16mm solid #d9cda6; display: flex; justify-content: space-between; gap: 6mm; font-family: ui-sans-serif, system-ui, sans-serif; font-size: 5.4pt; color: #8b949d; }

  .card { border-left: 1.1mm solid #a8842c; background: #fffdf7; padding: 1.2mm 2.4mm; margin-bottom: 1.3mm; font-family: ui-sans-serif, system-ui, sans-serif; font-size: 6.6pt; line-height: 1.32; }
  .card.critical { border-color: #a32626; } .card.high { border-color: #a35a26; } .card.medium { border-color: #b8860b; }
  .card.low { border-color: #2d7a55; } .card.info { border-color: #3a6ea5; }
  .card .t { display: flex; gap: 2mm; font-weight: 700; }
  .card .t .sev { flex: 0 0 auto; font-size: 5.4pt; letter-spacing: .08em; text-transform: uppercase; color: #66707c; }
  .card .t .title { flex: 1; }
  .card .t .id { flex: 0 0 auto; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-weight: 400; color: #66707c; }
  .card .e { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 5.9pt; color: #45525c; word-break: break-word; }
  .card .e .dim { color: #8b949d; }
  .matrix { display: flex; flex-direction: column; }
  .matrix .c { display: flex; gap: 1.4mm; min-width: 0; font-family: ui-sans-serif, system-ui, sans-serif; font-size: 5.6pt; border-bottom: 0.13mm solid #e2dccb; padding: .5mm 0; }
  .matrix .c span { flex: 1; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .matrix .c .st { flex: 0 0 auto; font-weight: 700; }
  .matrix .c.pass .st { color: #1d6b4f; } .matrix .c.fail .st { color: #a32626; } .matrix .c.other .st { color: #66707c; }
`;

function v4Emblem(grade) {
  let ticks = '';
  const n = 96;
  for (let i = 0; i < n; i++) {
    const angle = (i * 360.0 / n).toFixed(2);
    const y2 = i % 8 === 0 ? '9.5' : '6.5';
    ticks += `<line class="tick" x1="50" y1="4" x2="50" y2="${y2}" transform="rotate(${angle} 50 50)"/>`;
  }
  return `<svg viewBox="0 0 100 100" aria-hidden="true">
    <circle class="ring" cx="50" cy="50" r="48"/>
    <circle class="ring-2" cx="50" cy="50" r="44.5"/>
    ` + ticks + `
    <circle class="ring-2" cx="50" cy="50" r="37.5"/>
    <circle class="ring" cx="50" cy="50" r="35" style="stroke-width:.2"/>
    <text class="glyph" x="50" y="50" text-anchor="middle">${escapeHtml(grade)}</text>
    <text class="sub" x="50" y="62" text-anchor="middle">GRADE</text>
  </svg>`;
}

function v4EstimateLines(v, charsPerLine) {
  let n = 0;
  for (const line of String(v ?? '').split('\n')) {
    const runes = [...line].length;
    let l = Math.trunc((runes + charsPerLine - 1) / charsPerLine);
    if (l < 1) l = 1;
    n += l;
  }
  return n;
}

const V4_CARD_CHAR_CAP = 5200;

function v4ClampRunes(v, max) {
  if (max <= 0) return '';
  const a = [...String(v ?? '')];
  return a.length <= max ? a.join('') : a.slice(0, max).join('');
}

// v4CardText is the text one card actually renders: an oversized finding is
// truncated with a visible marker, never silently clipped by the sheet.
function v4CardText(f) {
  const title = v4ClampRunes(f.title, 400);
  let room = V4_CARD_CHAR_CAP - [...title].length;
  if (room < 0) room = 0;
  let evidence = String(f.evidence ?? '');
  if ([...evidence].length > room) {
    evidence = v4ClampRunes(evidence, room) + '\n… truncated; the full text is in the signed JSON';
  }
  return { title, evidence };
}

function v4FindingHeightMM(f, v3) {
  const c = v4CardText(f);
  let title = c.title;
  let evidence = c.evidence;
  if (!v3) return 5 + 3.2 * v4EstimateLines(`${title} ${evidence}`, 130);
  if (f.url) title += ' ' + f.url;
  const meta = [];
  if (f.cwe) meta.push(f.cwe);
  if (f.parameter) meta.push('param: ' + f.parameter);
  if (f.confidence) meta.push('confidence: ' + f.confidence);
  if (meta.length > 0) title += ' ' + meta.join(' · ');
  if (f.poc) evidence += '\npoc: ' + f.poc;
  if (f.remediation) evidence += '\nfix: ' + f.remediation;
  for (const ref of f.references || []) evidence += '\n' + ref;
  title = v4ClampRunes(title, 400);
  evidence = v4ClampRunes(evidence, V4_CARD_CHAR_CAP);
  return 3.2 + 3.0 * (v4EstimateLines(title, 118) + v4EstimateLines(evidence, 124));
}

function v4FindingCard(f, v3) {
  const sev = severityClass(f.severity);
  const card = v4CardText(f);
  let out = `  <div class="card ${sev}">
    <div class="t"><span class="sev">${escapeHtml(String(f.severity || '').toUpperCase().trim())}</span><span class="title">${escapeHtml(card.title)}`;
  if (v3 && f.url) out += ` <span class="dim">· ${escapeHtml(f.url)}</span>`;
  out += `</span><span class="id">${escapeHtml(f.id)}</span></div>`;
  if (card.evidence) out += `
    <div class="e">${escapeHtml(card.evidence)}</div>`;
  const meta = [];
  if (v3) {
    if (f.cwe) meta.push(f.cwe);
    if (f.parameter) meta.push('param: ' + f.parameter);
    if (f.confidence) meta.push('confidence: ' + f.confidence);
    if (f.poc) meta.push('poc: ' + f.poc);
    if (f.remediation) meta.push('fix: ' + f.remediation);
    meta.push(...(f.references || []));
  }
  if (meta.length > 0) out += `
    <div class="e dim">${escapeHtml(v4ClampRunes(meta.join(' · '), 800))}</div>`;
  return out + `
  </div>
`;
}

// RenderHTMLMetaV4 mirrors internal/certificate/html_v4.go: one A4 landscape
// certificate page and one A4 landscape sheet per annex chunk.
function RenderHTMLMetaV4(a, m) {
  const version = String(m.version || '').trim() || V4;
  let signedAt = String(m.signedAt || '').trim();
  if (!signedAt) signedAt = String(a.signed_at ?? '');
  const v3 = version === V3 || version === V4 || version === V5;

  const total = (a.counts?.critical || 0) + (a.counts?.high || 0) + (a.counts?.medium || 0) + (a.counts?.low || 0) + (a.counts?.info || 0);
  const grade = String(a.grade || '').trim() || '—';
  const verdict = String(a.verdict || '').trim() || '—';
  const { head: verdictHead, detail: verdictDetail, tone: verdictTone } = splitVerdict(verdict);
  let owaspText = `${a.owasp_pass}/10`;
  if ((version === V4 || version === V5) && a.profile === 'templates') owaspText = 'not assessed';
  const hasAnnex = (a.findings || []).length > 0 || (a.compliance || []).length > 0;
  const certID = String(m.certificateID || '').trim() || 'assigned on signing';

  let capacityLine = '';
  if (a.capacity) {
    const cap = a.capacity;
    const basis = cap.measured ? 'measured' : 'extrapolated';
    // Go marshals the capacity numbers with omitempty, so a zero arrives
    // as undefined here; Go itself renders the in-memory zero.
    const capNum = (v) => {
      v = Number(v ?? 0);
      if (v <= 0) return '&mdash;';
      if (v >= 2 ** 52) return BigInt(v).toString(); // exact double, like %.0f
      const f = Math.floor(v);
      const d = v - f;
      const n = d > 0.5 ? f + 1 : d < 0.5 ? f : f % 2 === 0 ? f : f + 1;
      return String(n);
    };
    const capInt = (v) => {
      v = Number(v ?? 0);
      if (Math.abs(v) >= 2 ** 52) return BigInt(v).toString();
      return String(v);
    };
    capacityLine = `<p class="fine">CAPACITY <b>${capNum(cap.max_safe_rps)} req/s safe</b> · crash at <b>${capNum(cap.crash_rps)} req/s</b> (${basis}) · <b>${capInt(cap.estimated_crash_users)} users</b> · ${escapeHtml(displayOrDash(cap.source))}</p>`;
  }

  const page1 = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sift — Security Assessment Certificate</title>
<style>${V4_STYLE}</style>
</head>
<body>
<div class="sheet">

  <div class="side">
    <div class="in">
      <div class="brand">SIFT<small>Evidence protocol</small></div>
      <div class="emblem">${v4Emblem(grade)}</div>
      <div class="v ${verdictTone}">${escapeHtml(verdictHead)}</div>
      <div class="vd">${escapeHtml(verdictDetail)}</div>
      <div class="risk">Risk score<b>${a.risk_score}/100</b></div>
    </div>
  </div>

  <div class="main">

    <div class="micro">SIFT &middot; SECURITY ASSESSMENT CERTIFICATE &middot; ${escapeHtml(version)} &middot; ED25519 SEALED</div>

    <h1>Security Assessment Certificate</h1>
    <div class="lead">Recording the scope, the measured result and the evidence hash of one assessment.</div>

    <div class="target">${escapeHtml(displayOrDash(a.target))}</div>

    <div class="rows">
      <div>ISSUER<b>${escapeHtml(displayOrDash(a.issuer))}</b></div>
      <div>SEALED<b>${escapeHtml(displayTime(a.signed_at))}</b></div>
      <div>SCOPE<b>${escapeHtml(displayOrDash(a.scope))}</b></div>
      <div>DURATION<b>${escapeHtml(displayOrDash(a.duration))}</b></div>
      <div>TOOL<b>${escapeHtml(displayOrDash(String(a.tool || '') + ' ' + String(a.tool_version || '')).trim() || '—')}</b></div>
      <div>ANNEX<b>${hasAnnex ? 'included' : 'none'}</b></div>
    </div>

    <div class="strip">
      <div class="cell"><div class="n">${total}</div><div class="c">Findings</div></div>
      <div class="cell"><div class="n${zeroClass(a.counts?.critical || 0)}">${a.counts?.critical || 0}</div><div class="c">Critical</div></div>
      <div class="cell"><div class="n${zeroClass(a.counts?.high || 0)}">${a.counts?.high || 0}</div><div class="c">High</div></div>
      <div class="cell"><div class="n${zeroClass(a.counts?.medium || 0)}">${a.counts?.medium || 0}</div><div class="c">Medium</div></div>
      <div class="cell"><div class="n${zeroClass(a.counts?.low || 0)}">${a.counts?.low || 0}</div><div class="c">Low</div></div>
      <div class="cell"><div class="n${zeroClass(a.counts?.info || 0)}">${a.counts?.info || 0}</div><div class="c">Info</div></div>
      <div class="cell"><div class="n">${owaspText}</div><div class="c">OWASP Top 10</div></div>
    </div>
${capacityLine}
    <div class="spacer"></div>

    <div class="seal">
      <div class="cols">
        <div class="notes">
          <div class="h">What this document proves</div>
          This assessment was sealed by the signing key below, and this page is the
          sealed document: any edit to one byte fails verification. It does not prove
          the target is secure or that the signer is an authority you trust.
          <div class="h" style="margin-top:1mm">How to verify</div>
          <code>sift certificate cert.json</code> or <code>cert.pdf</code> &middot; pin once with
          <code>sift trust add --key &lt;issuer.pub&gt;</code> (an unpinned signer is INVALID
          unless <code>--allow-unpinned</code>).
        </div>
        <div class="sign">
          <div class="stamp">
            <div class="big">SIFT</div>
            <div>tamper-evident</div>
            <div>evidence</div>
          </div>
          <div class="sigline">
            ${escapeHtml(displayOrDash(a.issuer))}
            <div class="role">Issuer of record &middot; sealed ${escapeHtml(displayTime(signedAt))}</div>
          </div>
          <div class="finger">
            <div class="l">Signer key fingerprint (SHA-256)</div>
            ${escapeHtml(groupHex(m.publicKey, 4))}
          </div>
          ${certHTMLQRBlock(m, a)}
        </div>
      </div>
      ${certHTMLDataBlock(m)}
      ${certHTMLProvenance(m, true)}
      ${m.revoked ? certHTMLRevocationBlock(true, m.revokedAt, m.revocationReason) : certHTMLRevocationBlock(false, '', '')}
      <div class="footnote">
        <span class="l">Ed25519 signature</span>
        ${escapeHtml(m.signature)}<br>
        <span class="l">Document SHA-256 (this page, seal excluded)</span>
        ${escapeHtml(groupHex(a.document_sha || '', 8))}<br>
        <span class="l">Certificate id</span> ${escapeHtml(certID)}
        &nbsp;&middot;&nbsp; <span class="l">Validity</span> ${escapeHtml(displayOrDash(m.validityPeriod))}
        &nbsp;&middot;&nbsp; <span class="l">Previous</span> ${escapeHtml(shortHexGrouped(m.previousCertificateHash, 16))}
      </div>
      <div class="pagefoot">
        <div>Sift &middot; ${escapeHtml(version)}</div>
        <div>${escapeHtml(displayOrDash(a.target))}</div>
      </div>
    </div>

  </div>
</div>
`;

  if (!hasAnnex) return page1 + `</body>\n</html>`;

  const annexBudget = 152.0;
  const sheets = [];
  let cur = { findings: [], comps: [] };
  let used = 0;
  for (const f of a.findings || []) {
    const h = v4FindingHeightMM(f, v3);
    if ((cur.findings.length > 0 || cur.comps.length > 0) && used + h > annexBudget) {
      sheets.push(cur);
      cur = { findings: [], comps: [] };
      used = 0;
    }
    cur.findings.push(f);
    used += h;
  }
  let compStarted = false;
  for (const ctl of a.compliance || []) {
    let need = 3.4;
    if (!compStarted) need = 9.0 + 3.4;
    if ((cur.findings.length > 0 || cur.comps.length > 0) && used + need > annexBudget) {
      sheets.push(cur);
      cur = { findings: [], comps: [] };
      used = 0;
      compStarted = false;
      need = 9.0 + 3.4;
    }
    cur.comps.push(ctl);
    used += need;
    compStarted = true;
  }
  if (cur.findings.length > 0 || cur.comps.length > 0) sheets.push(cur);
  const totalSheets = sheets.length;
  let annex = '';
  let sheet = 0;
  const annexHead = (kind) => {
    sheet++;
    annex += `<div class="sheet annex">
  <div class="main">
    <div class="head">
      <div class="brand">SIFT<small>Annex to the certificate</small></div>
      <div class="meta">
        ${escapeHtml(displayOrDash(a.target))} &middot; ${escapeHtml(displayTime(a.signed_at))}<br>
        ${kind} &middot; page ${sheet + 1} of ${totalSheets + 1}
      </div>
    </div>
`;
  };
  const annexFoot = () => {
    annex += `    <div class="spacer"></div>
    <div class="foot">
      <div>This annex is part of the same signed document as the certificate page.
      Categories not listed here were not tested and are not claimed to pass.</div>
      <div>${escapeHtml(version)}</div>
    </div>
  </div>
</div>
`;
  };
  for (const sh of sheets) {
    let kind = 'Findings';
    if (sh.findings.length === 0) kind = 'Compliance';
    else if (sh.comps.length > 0) kind = 'Findings &amp; compliance';
    annexHead(kind);
    if (sh.findings.length > 0) {
      annex += `    <h2>Findings</h2>
`;
      for (const f of sh.findings) annex += v4FindingCard(f, v3);
    }
    if (sh.comps.length > 0) {
      annex += `    <h2>Compliance mapping</h2>
    <div class="matrix">
`;
      for (const ctl of sh.comps) {
        let cls = 'other';
        const sc = statusClass(ctl.status);
        if (sc === 'pass') cls = 'pass';
        else if (sc === 'fail') cls = 'fail';
        annex += `      <div class="c ${cls}"><span>${escapeHtml(ctl.framework)} &middot; ${escapeHtml(ctl.id)} &middot; ${escapeHtml(ctl.title)}</span><span class="st">${escapeHtml(String(ctl.status || '').toUpperCase().trim())}</span></div>
`;
      }
      annex += `    </div>
`;
    }
    annexFoot();
  }

  return page1 + annex + `</body>\n</html>`;
}

// ----- QR encoder: a faithful port of internal/sealqr (ECM = M) -----
// The seal's verification QR must be scannable, so this is not an
// approximation: it is checked matrix-for-matrix against the Go encoder by
// scripts/qr-compare.mjs (all versions, all masks, random payloads).

const QR_EXP = new Uint8Array(256);
const QR_LOG = new Int16Array(256);
for (let i = 0; i < 8; i++) QR_EXP[i] = 1 << i;
for (let i = 8; i < 256; i++) QR_EXP[i] = QR_EXP[i - 4] ^ QR_EXP[i - 5] ^ QR_EXP[i - 6] ^ QR_EXP[i - 8];
for (let i = 0; i < 255; i++) QR_LOG[QR_EXP[i]] = i;

function qrGlog(n) {
  if (n < 1) throw new Error('qr: glog of zero');
  return QR_LOG[n];
}
function qrGexp(n) {
  while (n < 0) n += 255;
  while (n >= 256) n -= 255;
  return QR_EXP[n];
}

function qrNewPoly(num, shift) {
  let offset = 0;
  while (offset < num.length && num[offset] === 0) offset++;
  const out = new Array(num.length - offset + shift).fill(0);
  for (let i = offset; i < num.length; i++) out[i - offset] = num[i];
  return out;
}
function qrPolyMul(p, e) {
  const num = new Array(p.length + e.length - 1).fill(0);
  for (let i = 0; i < p.length; i++) {
    if (p[i] === 0) continue;
    for (let j = 0; j < e.length; j++) {
      if (e[j] === 0) continue;
      num[i + j] ^= qrGexp(qrGlog(p[i]) + qrGlog(e[j]));
    }
  }
  return qrNewPoly(num, 0);
}
function qrPolyMod(p, e) {
  if (p.length - e.length < 0) return p;
  if (p[0] === 0 || e[0] === 0) {
    const num = p.slice();
    if (p[0] === 0) return qrPolyMod(qrNewPoly(num.slice(1), 0), e);
    return p;
  }
  const ratio = qrGlog(p[0]) - qrGlog(e[0]);
  const num = p.slice();
  for (let i = 0; i < e.length; i++) {
    if (e[i] === 0) continue;
    num[i] ^= qrGexp(qrGlog(e[i]) + ratio);
  }
  return qrPolyMod(qrNewPoly(num, 0), e);
}

class QrBits {
  constructor() {
    this.buf = [];
    this.length = 0;
  }
  put(num, length) {
    for (let i = 0; i < length; i++) this.putBit(((num >> (length - i - 1)) & 1) === 1);
  }
  putBit(bit) {
    const idx = this.length >> 3;
    if (this.buf.length <= idx) this.buf.push(0);
    if (bit) this.buf[idx] |= 0x80 >> (this.length & 7);
    this.length++;
  }
}

const QR_PAT_POS = [[], [6, 18], [6, 22], [6, 26], [6, 30], [6, 34], [6, 22, 38], [6, 24, 42], [6, 26, 46], [6, 28, 50]];
const QR_G15 = (1 << 10) | (1 << 8) | (1 << 5) | (1 << 4) | (1 << 2) | (1 << 1) | (1 << 0);
const QR_G18 = (1 << 12) | (1 << 11) | (1 << 10) | (1 << 9) | (1 << 8) | (1 << 5) | (1 << 2) | (1 << 0);
const QR_G15_MASK = (1 << 14) | (1 << 12) | (1 << 10) | (1 << 4) | (1 << 1);

function qrBchDigit(data) {
  let digit = 0;
  while (data !== 0) {
    digit++;
    data >>>= 1;
  }
  return digit;
}
function qrBchTypeInfo(data) {
  let d = data << 10;
  while (qrBchDigit(d) - qrBchDigit(QR_G15) >= 0) d ^= QR_G15 << (qrBchDigit(d) - qrBchDigit(QR_G15));
  return ((data << 10) | d) ^ QR_G15_MASK;
}
function qrBchTypeNumber(data) {
  let d = data << 12;
  while (qrBchDigit(d) - qrBchDigit(QR_G18) >= 0) d ^= QR_G18 << (qrBchDigit(d) - qrBchDigit(QR_G18));
  return (data << 12) | d;
}
function qrMaskFn(mask, i, j) {
  switch (mask) {
    case 0: return (i + j) % 2 === 0;
    case 1: return i % 2 === 0;
    case 2: return j % 3 === 0;
    case 3: return (i + j) % 3 === 0;
    case 4: return ((i / 2 | 0) + (j / 3 | 0)) % 2 === 0;
    case 5: return ((i * j) % 2) + ((i * j) % 3) === 0;
    case 6: return (((i * j) % 2) + ((i * j) % 3)) % 2 === 0;
    case 7: return (((i * j) % 3) + ((i + j) % 2)) % 2 === 0;
    default: throw new Error('qr: bad mask');
  }
}
function qrErrorCorrectPoly(ecLength) {
  let a = [1];
  for (let i = 0; i < ecLength; i++) a = qrPolyMul(a, [1, qrGexp(i)]);
  return a;
}

const QR_RS_BLOCK_TABLE = [
  [1, 26, 19], [1, 26, 16], [1, 26, 13], [1, 26, 9],
  [1, 44, 34], [1, 44, 28], [1, 44, 22], [1, 44, 16],
  [1, 70, 55], [1, 70, 44], [2, 35, 17], [2, 35, 13],
  [1, 100, 80], [2, 50, 32], [2, 50, 24], [4, 25, 9],
  [1, 134, 108], [2, 67, 43], [2, 33, 15, 2, 34, 16], [2, 33, 11, 2, 34, 12],
  [2, 86, 68], [4, 43, 27], [4, 43, 19], [4, 43, 15],
  [2, 98, 78], [4, 49, 31], [2, 32, 14, 4, 33, 15], [4, 39, 13, 1, 40, 14],
  [2, 121, 97], [2, 60, 38, 2, 61, 39], [4, 40, 18, 2, 41, 19], [4, 40, 14, 2, 41, 15],
  [2, 146, 116], [3, 58, 36, 2, 59, 37], [4, 36, 16, 4, 37, 17], [4, 36, 12, 4, 37, 13],
  [2, 86, 68, 2, 87, 69], [4, 69, 43, 1, 70, 44], [6, 43, 19, 2, 44, 20], [6, 43, 15, 2, 44, 16],
];

function qrRsBlocks(typeNumber, ecIdx) {
  const idx = (typeNumber - 1) * 4 + ecIdx;
  if (idx < 0 || idx >= QR_RS_BLOCK_TABLE.length) throw new Error('qr: bad rs block');
  const table = QR_RS_BLOCK_TABLE[idx];
  const list = [];
  for (let i = 0; i < table.length; i += 3) {
    for (let j = 0; j < table[i]; j++) list.push({ totalCount: table[i + 1], dataCount: table[i + 2] });
  }
  return list;
}

function qrCreateData(typeNumber, ecIdx, dataBytes) {
  const rsBlocks = qrRsBlocks(typeNumber, ecIdx);
  const buffer = new QrBits();
  buffer.put(4, 4);
  buffer.put(dataBytes.length, typeNumber < 10 ? 8 : 16);
  for (const b of dataBytes) buffer.put(b, 8);
  const totalDataCount = rsBlocks.reduce((n, b) => n + b.dataCount, 0);
  if (buffer.length > totalDataCount * 8) throw new Error('qr: code length overflow');
  for (; buffer.length + 4 <= totalDataCount * 8;) buffer.put(0, 4);
  while (buffer.length % 8 !== 0) buffer.putBit(false);
  while (buffer.length < totalDataCount * 8) {
    buffer.put(0xec, 8);
    if (buffer.length >= totalDataCount * 8) break;
    buffer.put(0x11, 8);
  }
  const data = buffer.buf.slice(0, totalDataCount);
  const dcdata = [];
  const ecdata = [];
  let offset = 0;
  let maxDc = 0;
  let maxEc = 0;
  for (const b of rsBlocks) {
    const dcCount = b.dataCount;
    const ecCount = b.totalCount - b.dataCount;
    maxDc = Math.max(maxDc, dcCount);
    maxEc = Math.max(maxEc, ecCount);
    const dc = [];
    for (let i = 0; i < dcCount; i++) dc.push(data[i + offset]);
    offset += dcCount;
    const rsPoly = qrErrorCorrectPoly(ecCount);
    const rawPoly = qrNewPoly(dc, rsPoly.length - 1);
    const modPoly = qrPolyMod(rawPoly, rsPoly);
    const ec = new Array(rsPoly.length - 1).fill(0);
    for (let i = 0; i < ec.length; i++) {
      const modIndex = i + modPoly.length - ec.length;
      ec[i] = modIndex >= 0 ? modPoly[modIndex] : 0;
    }
    dcdata.push(dc);
    ecdata.push(ec);
  }
  const out = [];
  for (let i = 0; i < maxDc; i++) for (const dc of dcdata) if (i < dc.length) out.push(dc[i] & 0xff);
  for (let i = 0; i < maxEc; i++) for (const ec of ecdata) if (i < ec.length) out.push(ec[i] & 0xff);
  return out;
}

class QrModel {
  constructor(typeNumber, ecIdx, dataBytes) {
    this.typeNumber = typeNumber;
    this.ecIdx = ecIdx;
    this.dataBytes = dataBytes;
    this.moduleCount = 0;
    this.modules = null;
    this.dataCache = null;
  }
  isDark(r, c) {
    return this.modules[r][c] === true;
  }
  setupPosProbe(row, col) {
    for (let r = -1; r <= 7; r++) {
      if (row + r <= -1 || this.moduleCount <= row + r) continue;
      for (let c = -1; c <= 7; c++) {
        if (col + c <= -1 || this.moduleCount <= col + c) continue;
        const on = (0 <= r && r <= 6 && (c === 0 || c === 6)) || (0 <= c && c <= 6 && (r === 0 || r === 6)) || (2 <= r && r <= 4 && 2 <= c && c <= 4);
        this.modules[row + r][col + c] = on;
      }
    }
  }
  setupTiming() {
    for (let i = 8; i < this.moduleCount - 8; i++) {
      if (this.modules[i][6] === null) this.modules[i][6] = i % 2 === 0;
      if (this.modules[6][i] === null) this.modules[6][i] = i % 2 === 0;
    }
  }
  setupPosAdjust() {
    const pos = QR_PAT_POS[this.typeNumber - 1];
    for (const row of pos) {
      for (const col of pos) {
        if (this.modules[row][col] !== null) continue;
        for (let r = -2; r <= 2; r++) {
          for (let c = -2; c <= 2; c++) {
            this.modules[row + r][col + c] = r === -2 || r === 2 || c === -2 || c === 2 || (r === 0 && c === 0);
          }
        }
      }
    }
  }
  setupTypeNumber(test) {
    const bits = qrBchTypeNumber(this.typeNumber);
    for (let i = 0; i < 18; i++) {
      const mod = !test && ((bits >> i) & 1) === 1;
      this.modules[Math.floor(i / 3)][(i % 3) + this.moduleCount - 8 - 3] = mod;
      this.modules[(i % 3) + this.moduleCount - 8 - 3][Math.floor(i / 3)] = mod;
    }
  }
  setupTypeInfo(test, mask) {
    // Go uses the ECLevel value (M = 0), not the rsBlockTable column index.
    const data = (0 << 3) | mask;
    const bits = qrBchTypeInfo(data);
    for (let i = 0; i < 15; i++) {
      const mod = !test && ((bits >> i) & 1) === 1;
      if (i < 6) this.modules[i][8] = mod;
      else if (i < 8) this.modules[i + 1][8] = mod;
      else this.modules[this.moduleCount - 15 + i][8] = mod;
      if (i < 8) this.modules[8][this.moduleCount - i - 1] = mod;
      else if (i < 9) this.modules[8][15 - i - 1 + 1] = mod;
      else this.modules[8][15 - i - 1] = mod;
    }
    this.modules[this.moduleCount - 8][8] = !test;
  }
  mapData(data, mask) {
    let inc = -1;
    let row = this.moduleCount - 1;
    let bitIndex = 7;
    let byteIndex = 0;
    for (let col = this.moduleCount - 1; col > 0; col -= 2) {
      if (col === 6) col--;
      for (;;) {
        for (let c = 0; c < 2; c++) {
          if (this.modules[row][col - c] === null) {
            let dark = false;
            if (byteIndex < data.length) dark = ((data[byteIndex] >>> bitIndex) & 1) === 1;
            if (qrMaskFn(mask, row, col - c)) dark = !dark;
            this.modules[row][col - c] = dark;
            bitIndex--;
            if (bitIndex === -1) {
              byteIndex++;
              bitIndex = 7;
            }
          }
        }
        row += inc;
        if (row < 0 || this.moduleCount <= row) {
          row -= inc;
          inc = -inc;
          break;
        }
      }
    }
  }
  lostPoint() {
    const mc = this.moduleCount;
    let lost = 0;
    for (let row = 0; row < mc; row++) {
      for (let col = 0; col < mc; col++) {
        let same = 0;
        const dark = this.isDark(row, col);
        for (let r = -1; r <= 1; r++) {
          if (row + r < 0 || mc <= row + r) continue;
          for (let c = -1; c <= 1; c++) {
            if (col + c < 0 || mc <= col + c) continue;
            if (r === 0 && c === 0) continue;
            if (dark === this.isDark(row + r, col + c)) same++;
          }
        }
        if (same > 5) lost += 3 + same - 5;
      }
    }
    for (let row = 0; row < mc - 1; row++) {
      for (let col = 0; col < mc - 1; col++) {
        let cnt = 0;
        if (this.isDark(row, col)) cnt++;
        if (this.isDark(row + 1, col)) cnt++;
        if (this.isDark(row, col + 1)) cnt++;
        if (this.isDark(row + 1, col + 1)) cnt++;
        if (cnt === 0 || cnt === 4) lost += 3;
      }
    }
    for (let row = 0; row < mc; row++) {
      for (let col = 0; col < mc - 6; col++) {
        if (this.isDark(row, col) && !this.isDark(row, col + 1) && this.isDark(row, col + 2) && this.isDark(row, col + 3) && this.isDark(row, col + 4) && !this.isDark(row, col + 5) && this.isDark(row, col + 6)) lost += 40;
      }
    }
    for (let col = 0; col < mc; col++) {
      for (let row = 0; row < mc - 6; row++) {
        if (this.isDark(row, col) && !this.isDark(row + 1, col) && this.isDark(row + 2, col) && this.isDark(row + 3, col) && this.isDark(row + 4, col) && !this.isDark(row + 5, col) && this.isDark(row + 6, col)) lost += 40;
      }
    }
    let darkCount = 0;
    for (let i = 0; i < mc; i++) for (let j = 0; j < mc; j++) if (this.isDark(i, j)) darkCount++;
    const ratio = Math.trunc(Math.abs(Math.trunc(Math.trunc(darkCount * 100 / mc) / mc) - 50) / 5);
    lost += ratio * 10;
    return lost;
  }
  makeImpl(test, mask) {
    this.moduleCount = this.typeNumber * 4 + 17;
    this.modules = Array.from({ length: this.moduleCount }, () => new Array(this.moduleCount).fill(null));
    this.setupPosProbe(0, 0);
    this.setupPosProbe(this.moduleCount - 7, 0);
    this.setupPosProbe(0, this.moduleCount - 7);
    this.setupPosAdjust();
    this.setupTiming();
    this.setupTypeInfo(test, mask);
    if (this.typeNumber >= 7) this.setupTypeNumber(test);
    if (this.dataCache === null) this.dataCache = qrCreateData(this.typeNumber, this.ecIdx, this.dataBytes);
    this.mapData(this.dataCache, mask);
  }
  bestMask() {
    let minLost = 0;
    let pattern = 0;
    for (let i = 0; i < 8; i++) {
      this.makeImpl(true, i);
      const lost = this.lostPoint();
      if (i === 0 || minLost > lost) {
        minLost = lost;
        pattern = i;
      }
    }
    return pattern;
  }
}

// qrMatrix encodes text at the ECM (M) level with the same version/mask choice
// as the Go encoder, returning a boolean matrix (true = dark) or null.
export function qrMatrix(text) {
  let data = new TextEncoder().encode(text);
  if (data.length === 0) data = new TextEncoder().encode(' ');
  const ecIdx = 1; // ECM (M) column: L=0, M=1, Q=2, H=3
  for (let tn = 1; tn <= 10; tn++) {
    const q = new QrModel(tn, ecIdx, data);
    try {
      q.makeImpl(false, 0);
    } catch {
      continue;
    }
    const mask = q.bestMask();
    q.makeImpl(false, mask);
    const out = [];
    for (let r = 0; r < q.moduleCount; r++) {
      const row = [];
      for (let c = 0; c < q.moduleCount; c++) row.push(q.isDark(r, c));
      out.push(row);
    }
    return out;
  }
  return null;
}

function qrMatrixToSVG(matrix, modulePx) {
  const n = matrix.length;
  const size = n * modulePx;
  let d = '';
  for (let r = 0; r < n; r++) {
    const y = r * modulePx;
    let x0 = -1;
    for (let c = 0; c < n; c++) {
      if (matrix[r][c]) {
        if (x0 < 0) x0 = c;
      } else if (x0 >= 0) {
        d += `M${x0 * modulePx} ${y}h${(c - x0) * modulePx}v${modulePx}h-${(c - x0) * modulePx}z`;
        x0 = -1;
      }
    }
    if (x0 >= 0) d += `M${x0 * modulePx} ${y}h${(n - x0) * modulePx}v${modulePx}h-${(n - x0) * modulePx}z`;
  }
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="${size}" height="${size}" viewBox="0 0 ${size} ${size}" shape-rendering="crispEdges"><rect width="${size}" height="${size}" fill="#ffffff"/><path fill="#111827" d="${d}"/></svg>`;
  return 'data:image/svg+xml;base64,' + btoa(svg);
}

function qrDataURI(text) {
  const matrix = qrMatrix(text);
  if (!matrix) return '';
  return qrMatrixToSVG(matrix, 4);
}

/* --------------------------- certificate HTML blocks --------------------------- */

// DefaultVerifyURL is the public Trust Portal, where the seal's QR points when
// the certificate carries no verify URL of its own.
const DEFAULT_VERIFY_URL = 'https://asadbekabdulboqiyev.github.io/verify/';

// queryEscape reproduces Go's url.QueryEscape: space becomes '+', and the
// characters encodeURIComponent leaves alone but Go escapes ('!()* etc.) are
// escaped too.
function queryEscape(s) {
  return encodeURIComponent(String(s))
    .replace(/[!'()*]/g, (c) => '%' + c.charCodeAt(0).toString(16).toUpperCase())
    .replace(/%20/g, '+');
}

function certQRPayloadMeta(m, a) {
  const verifyURL = String(m.verifyURL || '').trim();
  if (verifyURL) return verifyURL;
  // A reference URL (see the Go certQRPayloadMeta): the QR opens the verifier
  // and names the certificate; it carries no signature.
  const id = String(m.certificateID || '').trim();
  const sha = String(a.document_sha || '').trim();
  let ref = `${DEFAULT_VERIFY_URL}#cert=${queryEscape(id)}&sha=${queryEscape(sha)}`;
  const target = String(a.target || '').trim();
  if (target && ref.length + target.length < 170) ref += `&target=${queryEscape(target)}`;
  return ref;
}

function certHTMLQRBlock(m, a) {
  // Same rule as Go: the verifier URL the issuer signed comes first (v5),
  // then the detached statement (digest | issuer key id, no signature), then
  // a plain reference URL. A QR code binds its rendered pixels, so the
  // signature stays out of the QR and lives in the seal.
  const candidates = [];
  const verifyURL = String(m.verifyURL || '').trim();
  if (verifyURL) candidates.push(verifyURL);
  if (String(m.qrDet || '').trim()) candidates.push(`${DEFAULT_VERIFY_URL}#det=${String(m.qrDet).trim()}`);
  candidates.push(certQRPayloadMeta(m, a));
  let uri = '';
  for (const payload of candidates) {
    uri = qrDataURI(payload);
    if (uri) break;
  }
  if (!uri) return '';
  return `<p style="margin:8px 0 0;text-align:center"><img src="${uri}" alt="Verification QR" width="112" height="112" style="border:1px solid #d8e0e8;border-radius:6px;background:#fff"><br><span style="font-size:6px;letter-spacing:.08em;text-transform:uppercase;color:#6b7785">SCAN TO VERIFY · LIVE CRYPTOGRAPHIC CHECK</span></p>`;
}

function b64encodeBytes(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i++) out += String.fromCharCode(bytes[i]);
  return btoa(out);
}

function certHTMLDataBlock(m) {
  if (!String(m.certificateJSON || '').trim()) return '';
  const bytes = new TextEncoder().encode(String(m.certificateJSON));
  const encoded = b64encodeBytes(bytes);
  // Split the closing script tag so the inlined bundle cannot prematurely
  // close a surrounding <script> block when embedded into index.html.
  return `<script type="application/sift-certificate+json" id="sift-certificate" data-encoding="base64">${encoded}</scr` + `ipt>`;
}

function certHTMLProvenance(m, modern = false) {
  const rows = [];
  const add = (label, value) => {
    if (!String(value || '').trim()) return;
    rows.push(`<tr><td class="k">${escapeHtml(label)}</td><td>${value}</td></tr>`);
  };
  add('Signer key', shortHexGrouped(m.publicKey, 16));
  if (m.issuerSequence > 0 || m.issuerKeyStatus !== '') {
    let window = 'unbounded';
    if (m.issuerKeyNotBefore && m.issuerKeyNotAfter) {
      window = `${m.issuerKeyNotBefore} → ${m.issuerKeyNotAfter}`;
    } else if (m.issuerKeyNotAfter) {
      window = `until ${m.issuerKeyNotAfter}`;
    } else if (m.issuerKeyNotBefore) {
      window = `from ${m.issuerKeyNotBefore}`;
    }
    add('Issuer statement', `sequence ${m.issuerSequence} · ${escapeHtml(m.issuerKeyStatus || '—')} · ${escapeHtml(window)}`);
  } else {
    add('Issuer statement', 'none attached');
  }
  if (m.transparencyRoot !== '') {
    add('Transparency log', `leaf #${m.transparencyLeaf} · tree size ${m.transparencySize} · Merkle root ${shortHexGrouped(m.transparencyRoot, 24)}`);
    add('Witness', m.witnessCosigned ? '<span class="ok">witness cosignature verified</span>' : '<span class="bad">not cosigned</span>');
  } else {
    add('Transparency log', 'not anchored');
  }
  add('Offline verification', '<code>sift certificate cert.json</code> · <code>sift certificate cert.pdf</code>');
  return `<div class="prov"><div class="h">Cryptographic provenance &amp; trust chain</div><table>${rows.join('')}</table></div>`;
}

// certHTMLRevocationBlock renders the revocation status outside the seal,
// because revocation arrives after signing and can never be part of the
// sealed template.
function certHTMLRevocationBlock(revoked, revokedAt, reason) {
  if (revoked) {
    return `<div class="revocation"><span class="bad">REVOKED</span> at ${escapeHtml(displayOrDash(revokedAt))} · ${escapeHtml(reason || 'no reason given')}</div>`;
  }
  return `<div class="revocation"><span class="ok">not revoked here</span> · no revocation statement</div>`;
}

/* --------------------------- RenderHTMLMeta --------------------------- */

// RenderHTMLMeta renders the certificate as a self-contained, printable A4
// document, mirroring internal/certificate/html.go exactly so the JS verifier
// can re-render a certificate and compare its signed document body hash.
function RenderHTMLMeta(a, m) {
  const version = String(m.version || '').trim() || VersionV3;
  let signedAt = String(m.signedAt || '').trim();
  if (!signedAt) signedAt = String(a.signed_at || '');

  // v4 has its own layout; the v3 branch below is frozen forever.
  if (version === V4 || version === V5) return RenderHTMLMetaV4(a, m);

  const v3 = version === VersionV3;
  const findingsRows = [];
  for (const f of a.findings || []) {
    const sev = severityClass(f.severity);
    const badge = `<span class="badge b-${sev}">${escapeHtml(String(f.severity || '').toUpperCase().trim())}</span>`;
    if (!v3) {
      findingsRows.push(`      <tr><td class="sev">${badge}</td><td>${escapeHtml(f.title)}</td><td class="mono dim">${escapeHtml(f.evidence)}</td><td class="mono dim id">${escapeHtml(f.id)}</td></tr>`);
      continue;
    }
    let title = escapeHtml(f.title);
    if (f.url) title += `<br><span class="mono dim">${escapeHtml(f.url)}</span>`;
    const meta = [];
    if (f.cwe) meta.push(f.cwe);
    if (f.parameter) meta.push(`param: ${f.parameter}`);
    if (f.confidence) meta.push(`confidence: ${f.confidence}`);
    if (meta.length > 0) title += `<br><span class="mono dim">${escapeHtml(meta.join(' · '))}</span>`;
    let evidence = escapeHtml(f.evidence);
    if (f.poc) evidence += `<br><span class="mono dim">poc: ${escapeHtml(f.poc)}</span>`;
    if (f.remediation) evidence += `<br><span class="mono dim">fix: ${escapeHtml(f.remediation)}</span>`;
    for (const ref of f.references || []) evidence += `<br><span class="mono dim">${escapeHtml(ref)}</span>`;
    findingsRows.push(`      <tr><td class="sev">${badge}</td><td>${title}</td><td class="mono dim">${evidence}</td><td class="mono dim id">${escapeHtml(f.id)}</td></tr>`);
  }
  if (findingsRows.length === 0) {
    findingsRows.push('      <tr><td colspan="4" class="dim">No defects were recorded in the tested categories.</td></tr>');
  }

  const compsRows = [];
  for (const ctl of a.compliance || []) {
    compsRows.push(`      <tr><td>${escapeHtml(ctl.framework)}</td><td class="mono dim">${escapeHtml(ctl.id)}</td><td>${escapeHtml(ctl.title)}</td><td class="status s-${statusClass(ctl.status)}">${escapeHtml(String(ctl.status || '').toUpperCase().trim())}</td></tr>`);
  }
  if (compsRows.length === 0) {
    compsRows.push('      <tr><td colspan="4" class="dim">No compliance controls were mapped.</td></tr>');
  }

  const covered = (a.covered || []).map(x => escapeHtml(x));
  let coveredText = covered.join(' &middot; ');
  if (!coveredText) coveredText = '&mdash;';

  const total = (a.counts?.critical || 0) + (a.counts?.high || 0) + (a.counts?.medium || 0) + (a.counts?.low || 0) + (a.counts?.info || 0);

  let capacityHTML = '';
  if (a.capacity) {
    const cap = a.capacity;
    const basis = cap.measured ? 'measured' : 'extrapolated';
    // capNum reproduces Go's fmt.Sprintf("%.0f", v): nearest, ties to even.
    // omitempty means a zero capacity arrives as undefined; Go renders zero.
    const capNum = (v) => {
      v = Number(v ?? 0);
      if (v <= 0) return '&mdash;';
      if (v >= 2 ** 52) return BigInt(v).toString();
      const f = Math.floor(v);
      const d = v - f;
      const n = d > 0.5 ? f + 1 : d < 0.5 ? f : f % 2 === 0 ? f : f + 1;
      return String(n);
    };
    capacityHTML = `
  <h2>Measured capacity</h2>
  <div class="counts">
    <div><div class="n">${capNum(cap.max_safe_rps)}</div><div class="c">Safe limit &middot; req/s</div></div>
    <div><div class="n">${capNum(cap.crash_rps)}</div><div class="c">Crash point &middot; req/s (${basis})</div></div>
    <div><div class="n">${Number(cap.estimated_crash_users ?? 0)}</div><div class="c">Users at crash</div></div>
    <div><div class="n">${escapeHtml(displayOrDash(cap.source))}</div><div class="c">Source</div></div>
  </div>
  <p class="dim">${escapeHtml(cap.verdict)}</p>`;
  }

  const owaspText = (v3 && a.profile === 'templates') ? 'not assessed' : `${a.owasp_pass}/10`;
  const grade = String(a.grade || '').trim() || '—';
  const verdict = String(a.verdict || '').trim() || '—';
  const { head: verdictHead, detail: verdictDetail, tone: verdictToneClass } = splitVerdict(verdict);

  const certID = String(m.certificateID || '').trim() || 'assigned on signing';
  const hasAnnex = (a.findings || []).length > 0 || (a.compliance || []).length > 0;
  const pageCount = hasAnnex ? '1 / 2' : '1';

  const annex = hasAnnex ? `
<div class="sheet annex">
  <div class="annexhead">
    <div class="wordmark small">Sift<small>Annex to the certificate</small></div>
    <div class="meta">
      ${escapeHtml(displayOrDash(a.target))}<br>
      ${escapeHtml(displayTime(a.signed_at))}
    </div>
  </div>
  <div class="rule"></div>

  <h2 style="margin-top:6mm">Findings</h2>
  <table class="findings">
    <thead><tr><th>Severity</th><th>Title</th><th>Evidence</th><th style="text-align:right">ID</th></tr></thead>
    <tbody>
${findingsRows.join('\n')}
    </tbody>
  </table>

  <h2>Compliance mapping</h2>
  <table class="findings">
    <thead><tr><th>Framework</th><th>Control</th><th>Title</th><th>Status</th></tr></thead>
    <tbody>
${compsRows.join('\n')}
    </tbody>
  </table>

  <div class="annexfoot">
    This annex is part of the same signed document as the certificate page.
    Categories not listed here were not tested and are not claimed to pass.
  </div>
</div>
` : '';

  const css = `  /* A4, no margins: each sheet draws its own border so a print dialog cannot
     shift the frame or add a second white edge. */
  @page { size: A4 portrait; margin: 0; }
  * { box-sizing: border-box; }
  html, body { margin: 0; padding: 0; background: #eceff2; }
  body {
    font-family: "Iowan Old Style", "Palatino Linotype", Palatino, Georgia, "Times New Roman", serif;
    color: #1c2a33; line-height: 1.42;
    -webkit-print-color-adjust: exact; print-color-adjust: exact;
  }
  .sheet {
    position: relative;
    width: 210mm; margin: 8mm auto; background: #fdfcf8;
    box-shadow: 0 6px 24px rgba(13,43,69,.18);
    padding: 14mm 16mm 11mm;
  }
  /* The certificate page is exactly one sheet: it must not spill. Overflow is
     clipped at the border box, but the 11 mm bottom padding stays inside the
     clip, so a browser with slightly different font metrics loses nothing —
     text is only ever cut after 11 mm of grace. Without this, a 0.48 px
     rounding difference between the box (297 mm) and the paper pushes the
     footer onto a second page. */
  .sheet.page1 { height: 297mm; display: flex; flex-direction: column; overflow: hidden; }
  /* The annex flows: a long findings list legitimately runs onto more pages, so
     it carries no absolute frame — a frame would be cut in half at a page
     boundary. It gets a rule under its own masthead instead. It is a plain
     block on purpose: Chrome ignores a forced page break on a flex container,
     which would glue the annex onto the certificate's page. */
  .sheet.annex { min-height: 297mm; display: block; }

  /* Double frame: heavy navy outside, hairline gold inside. Certificate page
     only, for the reason above. */
  .sheet.page1::before {
    content: ""; position: absolute; inset: 6mm;
    border: 0.7mm solid #0d2b45; pointer-events: none;
  }
  .sheet.page1::after {
    content: ""; position: absolute; inset: 8mm;
    border: 0.25mm solid #b3893b; pointer-events: none;
  }

  .masthead { display: flex; align-items: flex-end; justify-content: space-between; gap: 8mm; }
  .sigstrip { display: flex; flex-wrap: wrap; gap: 1.6mm 6mm; margin-top: 2.4mm; padding-top: 2mm; border-top: 0.2mm solid #e6e1d3; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 5.6pt; line-height: 1.35; color: #0d2b45; word-break: break-all; }
  .sigstrip .l { font-family: ui-sans-serif, system-ui, sans-serif; font-size: 5.2pt; letter-spacing: .12em; text-transform: uppercase; color: #6b7785; margin-right: 1mm; }
  .wordmark { font-size: 19pt; font-weight: 700; letter-spacing: .34em; color: #0d2b45; text-transform: uppercase; }
  .wordmark small { display: block; font-family: ui-sans-serif, system-ui, -apple-system, "Segoe UI", Helvetica, Arial, sans-serif; font-size: 6.4pt; letter-spacing: .18em; color: #6b7785; text-transform: uppercase; margin-top: 1mm; }
  .wordmark.small { font-size: 13pt; }
  .meta { text-align: right; font-family: ui-sans-serif, system-ui, -apple-system, "Segoe UI", Helvetica, Arial, sans-serif; font-size: 6.8pt; letter-spacing: .06em; color: #6b7785; text-transform: uppercase; line-height: 1.7; }
  .meta b { color: #0d2b45; font-weight: 600; }

  .rule { height: 0.6mm; background: #0d2b45; margin: 4mm 0 0; }
  .rule.thin { height: 0.2mm; background: #b3893b; margin: 1.2mm 0 0; }

  .titleblock { text-align: center; margin: 8mm 0 6mm; }
  .titleblock h1 {
    font-size: 20pt; line-height: 1.15; margin: 0; letter-spacing: .06em;
    text-transform: uppercase; color: #0d2b45; font-weight: 600;
  }
  .titleblock .sub { margin-top: 2.2mm; font-size: 8.6pt; color: #6b7785; font-style: italic; }
  .titleblock .cid {
    margin-top: 3mm; font-family: ui-sans-serif, system-ui, -apple-system, "Segoe UI", Helvetica, Arial, sans-serif;
    font-size: 7.4pt; letter-spacing: .1em; color: #0d2b45; text-transform: uppercase;
  }

  .verdictrow { display: flex; align-items: center; gap: 6mm; margin: 0 0 5mm; }
  .medallion {
    flex: 0 0 auto; width: 24mm; height: 24mm; border-radius: 50%;
    border: 0.7mm solid #b3893b; display: flex; flex-direction: column;
    align-items: center; justify-content: center; background: #fffdf6;
  }
  .medallion .g { font-size: 20pt; line-height: 1; font-weight: 700; color: #0d2b45; }
  .medallion .l { font-family: ui-sans-serif, system-ui, sans-serif; font-size: 5.4pt; letter-spacing: .16em; text-transform: uppercase; color: #6b7785; margin-top: 0.8mm; }
  .verdictcopy { flex: 1 1 auto; }
  .verdictcopy .v { font-size: 12pt; letter-spacing: .14em; text-transform: uppercase; font-weight: 700; }
  .verdictcopy .vd { font-size: 8.6pt; color: #45525c; margin-top: 1mm; }
  .verdictcopy .t { font-size: 9pt; color: #45525c; margin-top: 1.2mm; }
  .v-pass { color: #1d6b4f; } .v-fail { color: #8c2b2b; } .v-warn { color: #8a5a12; }
  .stats { display: flex; gap: 6mm; flex-wrap: wrap; margin-top: 2.4mm; }
  .stat { font-family: ui-sans-serif, system-ui, -apple-system, "Segoe UI", Helvetica, Arial, sans-serif; font-size: 6.6pt; letter-spacing: .1em; text-transform: uppercase; color: #6b7785; }
  .stat b { display: block; font-size: 12pt; letter-spacing: 0; color: #0d2b45; font-weight: 700; }

  h2 {
    font-family: ui-sans-serif, system-ui, -apple-system, "Segoe UI", Helvetica, Arial, sans-serif;
    font-size: 7.2pt; letter-spacing: .2em; text-transform: uppercase; color: #0d2b45;
    margin: 5mm 0 1.6mm; padding-bottom: 1mm; border-bottom: 0.2mm solid #d8cfae;
  }
  table { width: 100%; border-collapse: collapse; }
  .kv td { padding: 1.3mm 0; font-size: 8.8pt; vertical-align: top; border-bottom: 0.15mm solid #e6e1d3; }
  .kv td.k { width: 26%; color: #6b7785; font-family: ui-sans-serif, system-ui, -apple-system, "Segoe UI", Helvetica, Arial, sans-serif; font-size: 7pt; letter-spacing: .08em; text-transform: uppercase; padding-top: 1.8mm; }
  .grid2 { display: flex; gap: 9mm; }
  .grid2 > div { flex: 1 1 0; }

  .findings th, .findings td { text-align: left; padding: 1.3mm 1.5mm; font-size: 8pt; vertical-align: top; border-bottom: 0.15mm solid #e6e1d3; }
  .findings th { font-family: ui-sans-serif, system-ui, -apple-system, "Segoe UI", Helvetica, Arial, sans-serif; font-size: 6.4pt; letter-spacing: .14em; text-transform: uppercase; color: #6b7785; font-weight: 600; }
  .findings td.sev { width: 17mm; white-space: nowrap; }
  .findings td.id { width: 22mm; text-align: right; }
  .badge { display: inline-block; padding: 0.3mm 1.5mm; border-radius: 1mm; font-family: ui-sans-serif, system-ui, sans-serif; font-size: 6pt; font-weight: 700; letter-spacing: .08em; }
  .b-critical { background: #f7dede; color: #8c2b2b; }
  .b-high { background: #f9e4d8; color: #8c3f2b; }
  .b-medium { background: #fbf0d2; color: #8a5a12; }
  .b-low { background: #dfeee2; color: #1d6b4f; }
  .b-info { background: #e0e9f2; color: #0d2b45; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
  .dim { color: #6b7785; }
  .status { font-family: ui-sans-serif, system-ui, sans-serif; font-size: 6.6pt; font-weight: 700; letter-spacing: .08em; white-space: nowrap; }
  .s-pass { color: #1d6b4f; } .s-fail { color: #8c2b2b; } .s-not-tested, .s-skip { color: #6b7785; }

  .counts { display: flex; gap: 0; border-top: 0.2mm solid #d8cfae; border-bottom: 0.2mm solid #d8cfae; }
  .counts div { flex: 1 1 0; padding: 1.8mm 0; text-align: center; border-right: 0.15mm solid #e6e1d3; }
  .counts div:last-child { border-right: 0; }
  .counts .n { font-size: 12pt; font-weight: 700; color: #0d2b45; }
  .counts .n.zero { color: #b6bcc2; font-weight: 400; }
  .counts .c { font-family: ui-sans-serif, system-ui, sans-serif; font-size: 5.8pt; letter-spacing: .14em; text-transform: uppercase; color: #6b7785; }

  .spacer { flex: 1 1 auto; }

  /* ---- Seal: excluded from the signed document hash ---- */
  .seal { margin-top: auto; border-top: 0.4mm solid #0d2b45; padding-top: 2.4mm; }
  .seal .cols { display: flex; gap: 5mm; align-items: flex-start; }
  .seal .notes { flex: 1 1 auto; font-family: ui-sans-serif, system-ui, -apple-system, "Segoe UI", Helvetica, Arial, sans-serif; font-size: 6.3pt; line-height: 1.35; color: #45525c; }
  .seal .notes .h { font-size: 6.2pt; letter-spacing: .16em; text-transform: uppercase; color: #6b7785; margin-bottom: 1mm; }
  .seal .notes code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 6.6pt; color: #0d2b45; background: #f2efe4; padding: 0.2mm 0.9mm; }
  .seal .sign { flex: 0 0 58mm; text-align: center; }
  .seal .stamp {
    width: 22mm; height: 22mm; margin: 0 auto 1mm; border-radius: 50%;
    border: 0.7mm double #b3893b; color: #0d2b45; transform: rotate(-7deg);
    display: flex; flex-direction: column; align-items: center; justify-content: center;
    font-family: ui-sans-serif, system-ui, -apple-system, "Segoe UI", Helvetica, Arial, sans-serif;
    font-size: 5pt; letter-spacing: .12em; text-transform: uppercase; line-height: 1.25;
    background: #fffdf6;
  }
  .seal .stamp .big { font-size: 6.4pt; letter-spacing: .22em; font-weight: 700; }
  .seal .sigline { border-top: 0.2mm solid #1c2a33; margin-top: 0.8mm; padding-top: 0.8mm; font-size: 6.6pt; }
  .seal .sigline .role { font-family: ui-sans-serif, system-ui, sans-serif; font-size: 5.8pt; letter-spacing: .12em; text-transform: uppercase; color: #6b7785; }
  .seal .prov { margin-top: 2.4mm; border-top: 0.2mm solid #d8cfae; padding-top: 1.6mm; }
  .seal .prov .h { font-family: ui-sans-serif, system-ui, sans-serif; font-size: 6.2pt; letter-spacing: .16em; text-transform: uppercase; color: #6b7785; margin-bottom: 1mm; }
  .seal .prov table { width: 100%; border-collapse: collapse; }
  .seal .prov td { padding: 0.5mm 0; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 5.6pt; color: #0d2b45; vertical-align: top; }
  .seal .prov td.k { width: 22%; color: #6b7785; font-family: ui-sans-serif, system-ui, sans-serif; font-size: 5.2pt; letter-spacing: .1em; text-transform: uppercase; }
  .seal .prov .ok { color: #1d6b4f; font-weight: 700; }
  .seal .prov .bad { color: #8c2b2b; font-weight: 700; }
  .seal .finger { margin-top: 1.6mm; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 5.5pt; line-height: 1.35; color: #0d2b45; word-break: break-all; }
  .seal .finger .l, .footnote .l { font-family: ui-sans-serif, system-ui, sans-serif; font-size: 5.2pt; letter-spacing: .12em; text-transform: uppercase; color: #6b7785; }
  .footnote { margin-top: 1.8mm; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 5.2pt; line-height: 1.3; color: #45525c; word-break: break-all; }
  .footnote .l { margin-right: 1mm; }
  .pagefoot { margin-top: 1.4mm; display: flex; justify-content: space-between; font-family: ui-sans-serif, system-ui, sans-serif; font-size: 5.2pt; letter-spacing: .12em; text-transform: uppercase; color: #8b949d; }

  .annexhead { display: flex; align-items: flex-end; justify-content: space-between; gap: 8mm; }
  /* The annex footer closes the flowing block. margin-top:auto only resolves in
     a flex container, and the annex is a block on purpose (Chrome ignores a
     forced page break on a flex container), so it gets a fixed gap instead. */
  .annexfoot { margin-top: 6mm; padding-top: 5mm; border-top: 0.2mm solid #e6e1d3; font-family: ui-sans-serif, system-ui, sans-serif; font-size: 6.6pt; line-height: 1.5; color: #7a8590; }

  /* Pagination rules for the annex. Without these a printer splits a finding
     across two sheets and repeats nothing, so page 3 of a long annex arrives
     with no column headings and half a row. */
  .annex thead { display: table-header-group; }
  .annex tr { break-inside: avoid; page-break-inside: avoid; }
  .annex h2 { break-after: avoid; page-break-after: avoid; }

  @media print {
    html, body { background: #fff; }
    .sheet { margin: 0; box-shadow: none; width: 210mm; }
    .sheet.page1 { height: 297mm; }
    .sheet.annex { break-before: page; page-break-before: always; min-height: 0; }
    .sheet.annex .annexhead { break-after: avoid; page-break-after: avoid; }
  }
  @media screen and (max-width: 780px) {
    .sheet { width: auto; min-height: 0; height: auto; margin: 0 0 6mm; padding: 10mm; box-shadow: none; }
    .grid2, .seal .cols { display: block; }
    .seal .sign { margin-top: 5mm; }
    .sheet.page1 { height: auto; }
  }
`;

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sift — Security Assessment Certificate</title>
<style>
${css}</style>
</head>
<body>
<div class="sheet page1">

  <div class="masthead">
    <div class="wordmark">Sift<small>Evidence protocol</small></div>
    <div class="meta">
      Format <b>${escapeHtml(version)}</b><br>
      Signature <b>Ed25519</b><br>
      Verifies <b>offline</b>
    </div>
  </div>
  <div class="sigstrip">
    <span><span class="l">Signed</span>${escapeHtml(displayTime(a.signed_at))}</span>
    <span><span class="l">Issuer</span>${escapeHtml(displayOrDash(a.issuer))}</span>
    <span><span class="l">Target</span>${escapeHtml(displayOrDash(a.target))}</span>
    <span><span class="l">Signature</span>Ed25519 &middot; full value at the foot of this page</span>
  </div>
  <div class="rule"></div>
  <div class="rule thin"></div>

  <div class="titleblock">
    <h1>Security Assessment Certificate</h1>
    <div class="sub">Recording the scope, the measured result and the evidence hash of one assessment</div>
    <div class="cid">${escapeHtml(displayOrDash(a.issuer))} &middot; ${escapeHtml(displayTime(a.signed_at))}</div>
  </div>

  <div class="verdictrow">
    <div class="medallion"><div class="g">${escapeHtml(grade)}</div><div class="l">Grade</div></div>
    <div class="verdictcopy">
      <div class="v ${verdictToneClass}">${escapeHtml(verdictHead)}</div>
      ${verdictDetailHTML(verdictDetail)}
      <div class="t">${escapeHtml(displayOrDash(a.target))}</div>
      <div class="stats">
        <div class="stat">Risk score<b>${a.risk_score}/100</b></div>
        <div class="stat">Findings<b>${total}</b></div>
        <div class="stat">OWASP Top 10<b>${owaspText}</b></div>
        <div class="stat">Tested families<b>${(a.covered || []).length}</b></div>
      </div>
    </div>
  </div>

  <div class="grid2">
    <div>
      <h2>Assessment</h2>
      <table class="kv">
        <tr><td class="k">Target</td><td>${escapeHtml(displayOrDash(a.target))}</td></tr>
        <tr><td class="k">Scope</td><td>${escapeHtml(displayOrDash(a.scope))}</td></tr>
        <tr><td class="k">Started</td><td>${escapeHtml(displayTime(a.started))}</td></tr>
        <tr><td class="k">Ended</td><td>${escapeHtml(displayTime(a.ended))}</td></tr>
        <tr><td class="k">Duration</td><td>${escapeHtml(displayOrDash(a.duration))}</td></tr>
      </table>
    </div>
    <div>
      <h2>Issuance</h2>
      <table class="kv">
        <tr><td class="k">Issuer</td><td>${escapeHtml(displayOrDash(a.issuer))}</td></tr>
        <tr><td class="k">Issued</td><td>${escapeHtml(displayTime(a.signed_at))}</td></tr>
        <tr><td class="k">Tool</td><td>${escapeHtml(displayOrDash(String(a.tool || '') + ' ' + String(a.tool_version || '')).trim() || '—')}</td></tr>
        <tr><td class="k">Families</td><td>${coveredText}</td></tr>
        <tr><td class="k">Annex</td><td>${annexNote(hasAnnex)}</td></tr>
      </table>
    </div>
  </div>

  <h2>Severity counts</h2>
  <div class="counts">
    <div><div class="n${zeroClass(a.counts?.critical || 0)}">${a.counts?.critical || 0}</div><div class="c">Critical</div></div>
    <div><div class="n${zeroClass(a.counts?.high || 0)}">${a.counts?.high || 0}</div><div class="c">High</div></div>
    <div><div class="n${zeroClass(a.counts?.medium || 0)}">${a.counts?.medium || 0}</div><div class="c">Medium</div></div>
    <div><div class="n${zeroClass(a.counts?.low || 0)}">${a.counts?.low || 0}</div><div class="c">Low</div></div>
    <div><div class="n${zeroClass(a.counts?.info || 0)}">${a.counts?.info || 0}</div><div class="c">Info</div></div>
    <div><div class="n">${total}</div><div class="c">Total</div></div>
  </div>
${capacityHTML}

  <div class="spacer"></div>

  <div class="seal">
    <div class="cols">
      <div class="notes">
        <div class="h">What this document proves</div>
        It proves that this assessment was sealed by the signing key below, and
        that the document you are reading is the one that was sealed. Any edit to
        a single byte of the assessment or of this page makes verification fail.
        <br><br>
        It does not prove that the target is secure, that the scan was
        exhaustive, or that the signer is an authority you trust. It is
        tamper-evident evidence, not a warranty.
        <div class="h" style="margin-top:2.6mm">How to verify</div>
        <code>sift certificate cert.json</code> &nbsp;or&nbsp; <code>sift certificate cert.pdf</code>
        <br>
        Pin the issuer once with <code>sift trust add --key &lt;issuer.pub&gt;</code>.
        Verification requires a trust anchor by default, so a certificate from any
        other key is refused. Use <code>--allow-unpinned</code> only for an explicit
        self-consistency-only check.
      </div>
      <div class="sign">
        <div class="stamp">
          <div class="big">SIFT</div>
          <div>tamper-evident</div>
          <div>evidence</div>
        </div>
        <div class="sigline">
          ${escapeHtml(displayOrDash(a.issuer))}
          <div class="role">Issuer of record &middot; sealed ${escapeHtml(displayTime(signedAt))}</div>
        </div>
        <div class="finger">
          <div class="l">Signer key fingerprint (SHA-256)</div>
          ${escapeHtml(groupHex(m.publicKey, 4))}
        </div>
        ${certHTMLQRBlock(m, a)}
      </div>
    </div>
    ${certHTMLDataBlock(m)}
    ${certHTMLProvenance(m)}
    <div class="footnote">
      <span class="l">Ed25519 signature</span><br>
      ${escapeHtml(m.signature)}<br>
      <span class="l">Document SHA-256 (this page, seal excluded)</span><br>
      ${escapeHtml(groupHex(a.documentSHA || '', 8))}<br>
      <span class="l">Certificate id</span> ${escapeHtml(certID)}
      &nbsp;&middot;&nbsp; <span class="l">Validity</span> ${escapeHtml(displayOrDash(m.validityPeriod))}
      &nbsp;&middot;&nbsp; <span class="l">Previous</span> ${escapeHtml(shortHexGrouped(m.previousCertificateHash, 16))}
    </div>
    <div class="pagefoot">
      <div>Sift &middot; ${escapeHtml(version)} &middot; page ${pageCount}</div>
      <div>${escapeHtml(displayOrDash(a.target))}</div>
    </div>
  </div>

</div>
${annex}
</body>
</html>`;
}

/* --------------------------- HTML(c) --------------------------- */

// renderCertificateHTML re-renders a sealed certificate into its HTML page,
// mirroring Go's internal/certificate.HTML(c). Used by verifyCertificate to
// detect stored pages that no longer match a fresh rendering.
export function renderCertificateHTML(cert) {
  if (!cert || typeof cert !== 'object') return '';
  const a = cert.assessment || {};
  const m = {
    signature: cert.signature || '',
    publicKey: cert.public_key || '',
    signedAt: cert.signed_at || '',
    version: cert.version || '',
    certificateID: cert.certificate_id || '',
    previousCertificateHash: cert.previous_certificate_hash || '',
    validityPeriod: cert.validity_period || '',
    verifyURL: cert.verify_url || '',
    qrDet: cert.qr_det || '',
    certificateJSON: '',
    issuerSequence: 0,
    issuerKeyStatus: '',
    issuerKeyNotBefore: '',
    issuerKeyNotAfter: '',
    transparencyLeaf: 0,
    transparencySize: 0,
    transparencyRoot: '',
    witnessCosigned: false,
    revoked: !!cert.revocation,
    revokedAt: cert.revocation && cert.revocation.statement ? cert.revocation.statement.revoked_at || '' : '',
    revocationReason: cert.revocation && cert.revocation.statement ? cert.revocation.statement.reason || '' : '',
  };
  // Embed the signed certificate JSON inside the seal (base64), exactly like Go.
  try { m.certificateJSON = JSON.stringify(cert); } catch { m.certificateJSON = ''; }
  return RenderHTMLMeta(a, m);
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
    institutional: null,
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
    result.institutional = cert.institutional || null;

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

    // Co-signatures: optional second-officer approvals outside the primary
    // payload (the Go verifier's cosign.go). Each must verify over the same
    // canonical payload with a distinct key that is not the primary signer's.
    const cosignatures = Array.isArray(cert.cosignatures) ? cert.cosignatures : [];
    if (cosignatures.length > 0) {
      if (payload === null) {
        fail('cosignatures', 'the primary payload could not be built');
      } else {
        const seen = new Set();
        let clean = true;
        for (let i = 0; i < cosignatures.length; i++) {
          const cs = cosignatures[i] || {};
          const label = `${i} (${cs.officer || 'unnamed'})`;
          const cpub = String(cs.public_key || '');
          const csig = String(cs.signature || '');
          if (!String(cs.officer || '').trim()) {
            clean = false;
            fail('cosignatures', `cosignature ${label}: officer is empty`);
            continue;
          }
          if (!/^[0-9a-f]{64}$/i.test(cpub) || !/^[0-9a-f]{128}$/i.test(csig)) {
            clean = false;
            fail('cosignatures', `cosignature ${label}: malformed key or signature`);
            continue;
          }
          if (cpub.toLowerCase() === pub.toLowerCase()) {
            clean = false;
            fail('cosignatures', `cosignature ${label}: the primary signer cannot co-sign its own certificate`);
            continue;
          }
          if (seen.has(cpub.toLowerCase())) {
            clean = false;
            fail('cosignatures', `cosignature ${label}: the key already co-signed`);
            continue;
          }
          seen.add(cpub.toLowerCase());
          let ok = false;
          try {
            ok = await ed25519VerifyHex(cpub, utf8(payload), csig);
          } catch (e) {
            clean = false;
            fail('cosignatures', `cosignature ${label}: Ed25519 unavailable: ${e?.message || e}`);
            continue;
          }
          if (!ok) {
            clean = false;
            fail('cosignatures', `cosignature ${label}: invalid signature over this certificate`);
          }
        }
        if (clean) pass('cosignatures', `${cosignatures.length} officer co-signature(s) verify`);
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

    if (cert.version === V6) {
      try {
        validateInstitutional(cert.institutional);
        pass('institutional', 'serial, issuer DN, validity window, mode, grade, matrix and quorum are consistent');
      } catch (e) {
        fail('institutional', e.message);
      }
      try {
        const want = String(cert.institutional?.merkle_root || '').toLowerCase();
        const got = evidenceMerkleRoot(cert.assessment || {});
        if (want && want === got) pass('merkle-root', 'the institutional Merkle root reproduces the attested evidence');
        else fail('merkle-root', 'the Merkle root does not reproduce the attested evidence');
      } catch (e) {
        fail('merkle-root', e.message);
      }
    }

    // Go parity: the stored page must be consistent with a fresh rendering.
    // The seal sits outside the document hash by construction (it holds the
    // signature, which cannot cover itself), so when the stored page differs
    // from a fresh rendering the re-rendered body must still hash to the
    // signed document_sha and the seal must still display the signed values.
    // The renderer is a byte-exact port of the Go one for the signed body.
    const storedHtml = String(cert.html || '');
    // ss-cert/v6: no re-render comparison, by design rather than for lack of a
    // port. The v6 layout is NOT frozen: certificates signed by earlier Sift
    // versions carry earlier layouts (the checked-in v6 fixture is one), so a
    // byte-exact comparison against today's renderer would mark valid
    // certificates INVALID. Go's verifyV6 does not re-render either. The
    // stored body stays bound: its SHA-256 must equal the signed
    // document_sha (checked above), and the seal is checked separately below.
    if (cert.version !== V6 && storedHtml && storedHtml !== renderCertificateHTML(cert)) {
      if (documentSHA(renderCertificateHTML(cert)) !== cert.assessment?.document_sha) {
        fail('document-render', 'rendered document does not match the sealed certificate — the page was altered after signing');
      } else {
        pass('document-render', 'the stored page re-renders to the signed document');
      }
    }
    // v6 seals its template too: Go checks seal_template_sha256 and the
    // embedded certificate for both v5 (verifyV5) and v6 (verifyV6), so the
    // browser must not skip them for v6 just because the v6 page layout is not
    // ported.
    if (cert.version === V5 || cert.version === V6) {
      const tmpl = storedHtml.trim() ? sealTemplate(storedHtml, cert.signature, cert.certificate_id) : null;
      if (tmpl === null) {
        fail('seal-template', 'a v5 certificate must carry its rendered document');
      } else if (bytesToHex(sha256(utf8(tmpl))) === String(cert.seal_template_sha256 || '').toLowerCase()) {
        pass('seal-template', 'the seal matches the signed template');
      } else {
        fail('seal-template', 'the seal was altered after signing');
      }
      // The embedded JSON is normalized out of the template (it carries the
      // signature), so it is bound separately: it must be this certificate.
      const block = /<script[^>]*id="sift-certificate"[^>]*>([\s\S]*?)<\/script>/.exec(storedHtml);
      let inner = null;
      if (block) {
        try {
          const bin = atob(block[1].trim());
          const bytes = Uint8Array.from(bin, (ch) => ch.charCodeAt(0));
          inner = JSON.parse(new TextDecoder().decode(bytes));
        } catch { inner = null; }
      }
      if (!inner) {
        fail('seal-payload', 'the seal carries no readable embedded certificate');
      } else {
        try {
          if (signedPayload(inner) === signedPayload(cert)) pass('seal-payload', 'the embedded certificate matches this one');
          else fail('seal-payload', 'the embedded certificate does not match this one');
        } catch (e) {
          fail('seal-payload', e.message);
        }
      }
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

/* ------------------------ revocation status list ------------------------ */

// statusListSignedBytes is the canonical byte string an issuer signs for a
// status list (the CRL snapshot), mirroring internal/revocation.
export function statusListSignedBytes(list) {
  const ids = Array.isArray(list?.revoked) ? list.revoked : [];
  return utf8(`${String(list?.version || '')}\n${String(list?.issuer_key || '')}\n${String(list?.issued_at || '')}\n${ids.join('\n')}`);
}

// checkStatusList verifies an issuer-signed status list and the certificate's
// membership in it. Returns { checked, revoked, issuedAt, error }; an error
// means the list cannot be trusted (the caller must fail closed).
export async function checkStatusList(cert, list) {
  const out = { checked: false, revoked: false, issuedAt: '', error: '' };
  if (!list || typeof list !== 'object') {
    out.error = 'the status list is not an object';
    return out;
  }
  if (String(list.version || '') !== 'sift-status/v1') {
    out.error = `unsupported status-list version ${JSON.stringify(list.version)}`;
    return out;
  }
  const ids = Array.isArray(list.revoked) ? list.revoked : [];
  for (let i = 0; i < ids.length; i++) {
    if (!String(ids[i] || '').trim()) {
      out.error = 'the status list has an empty id';
      return out;
    }
    if (i > 0 && !(ids[i - 1] < ids[i])) {
      out.error = 'the status list ids are not sorted and unique';
      return out;
    }
  }
  if (parseRFC3339Nano(list.issued_at) === null) {
    out.error = 'the status list issued_at is not RFC 3339';
    return out;
  }
  try {
    const ok = await ed25519VerifyHex(String(list.issuer_key || ''), statusListSignedBytes(list), String(list.signature || ''));
    if (!ok) {
      out.error = 'the status list signature does not verify';
      return out;
    }
  } catch (e) {
    out.error = `Ed25519 unavailable: ${e?.message || e}`;
    return out;
  }
  if (String(cert?.public_key || '').toLowerCase() !== String(list.issuer_key || '').toLowerCase()) {
    out.error = 'the list is signed by a different key, not this certificate issuer';
    return out;
  }
  out.checked = true;
  out.issuedAt = String(list.issued_at || '');
  out.revoked = ids.includes(String(cert?.certificate_id || '').trim());
  return out;
}

/* ---------------------- Institutional Assurance Card --------------------- */

// renderInstitutionalCardHTML renders the v6 institutional block for the
// Trust Portal. Every value is escaped; nothing here is trusted input.
export function renderInstitutionalCardHTML(cert) {
  const inst = cert?.institutional;
  if (!inst) return '';
  const esc = (v) => escapeHtml(String(v ?? ''));
  const dn = inst.issuer_dn || {};
  const dnText = [dn.cn && `CN=${dn.cn}`, dn.o && `O=${dn.o}`, dn.ou && `OU=${dn.ou}`, dn.c && `C=${dn.c}`].filter(Boolean).join(', ');
  const badge = (status) => {
    const st = String(status || '').toUpperCase();
    const color = st === 'PASS' ? '#166534' : st === 'FAIL' ? '#991b1b' : '#92400e';
    const bg = st === 'PASS' ? '#dcfce7' : st === 'FAIL' ? '#fee2e2' : '#fef3c7';
    return `<span style="display:inline-block;padding:1px 8px;border-radius:999px;font-size:11px;font-weight:700;color:${color};background:${bg}">${esc(st || 'UNKNOWN')}</span>`;
  };
  const matrix = (inst.compliance_matrix || []).map((c) =>
    `<tr><td style="padding:3px 8px;border-bottom:1px solid #e5e7eb">${esc(c.framework)}</td><td style="padding:3px 8px;border-bottom:1px solid #e5e7eb">${esc(c.id)}</td><td style="padding:3px 8px;border-bottom:1px solid #e5e7eb">${esc(c.title)}</td><td style="padding:3px 8px;border-bottom:1px solid #e5e7eb;text-align:right">${badge(c.status)}</td></tr>`).join('');
  const quorum = (inst.quorum_signoffs || []).map((q) =>
    `<li><b>${esc(q.officer)}</b> · key ${esc(String(q.key_id || '').slice(0, 16))}… · ${esc(q.signed_at)}</li>`).join('');
  const grade = esc(inst.assurance_grade || '—');
  return `<section style="margin-top:16px;border:1px solid #cbd5e1;border-radius:12px;overflow:hidden;background:#fff">
  <header style="display:flex;justify-content:space-between;align-items:center;padding:10px 14px;background:#0f172a;color:#e2e8f0">
    <strong style="letter-spacing:.08em;font-size:12px">INSTITUTIONAL ASSURANCE CARD</strong>
    <span style="font-size:22px;font-weight:800">${grade}</span>
  </header>
  <div style="padding:12px 14px;display:grid;grid-template-columns:1fr 1fr;gap:6px 18px;font-size:12px;color:#0f172a">
    <div><b>Serial</b><br>${esc(inst.serial_number || '—')}</div>
    <div><b>Issuer DN</b><br>${esc(dnText || '—')}</div>
    <div><b>Subject</b><br>${esc(inst.subject_uri || '—')}</div>
    <div><b>Validity</b><br>${esc(inst.not_before || '—')} → ${esc(inst.not_after || '—')}</div>
    <div><b>Mode</b><br>${esc(inst.mode || '—')}</div>
    <div><b>Merkle root</b><br><code style="font-size:10px;word-break:break-all">${esc(inst.merkle_root || '—')}</code></div>
  </div>
  ${matrix ? `<div style="padding:0 14px 8px"><b style="font-size:12px">Regulatory compliance matrix</b><table style="width:100%;border-collapse:collapse;font-size:12px;margin-top:6px"><thead><tr><th style="text-align:left;padding:3px 8px">Framework</th><th style="text-align:left;padding:3px 8px">Control</th><th style="text-align:left;padding:3px 8px">Title</th><th style="text-align:right;padding:3px 8px">Status</th></tr></thead><tbody>${matrix}</tbody></table></div>` : ''}
  ${quorum ? `<div style="padding:0 14px 12px"><b style="font-size:12px">Quorum officer sign-offs</b><ul style="margin:6px 0 0 18px;font-size:12px">${quorum}</ul></div>` : ''}
</section>`;
}
