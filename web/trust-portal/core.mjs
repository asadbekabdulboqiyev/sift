// core.mjs — the trust portal's decision logic, with no DOM in sight.
//
// Everything here is exercised directly by portal.test.mjs: payload parsing,
// attestation extraction from JSON / HTML / PDF, the trust lookup and the final
// verdict. app.mjs only renders what these functions return, so a claim in the
// UI is always a claim the test suite can reproduce.
//
// The cryptographic verification itself is never re-implemented here: it is
// delegated to web/verifier/vpmp.mjs, the same module the Go<=>JS parity test
// compares check by check with the Go verifier.

import { verifyBundle, sha256, bytesToHex, hexToBytes, bundleDigestHex, parseJSONStrict } from '../verifier/vpmp.mjs';
import { trustEntries, lookupTrustAt } from './issuer.mjs';

export const TRUST_FORMAT = 'sift-trust/v1';
export const BUNDLE_FORMAT = 'vpmp/v1';

/* ------------------------------------------------------------------------- */
/* base64url                                                                  */
/* ------------------------------------------------------------------------- */

// decodeBase64Url accepts both the URL-safe and the standard alphabet, with or
// without padding: a QR code produced by one library and pasted into another
// tool should still verify.
export function decodeBase64Url(input) {
  let s = String(input ?? '').trim().replace(/\s+/g, '');
  if (!s) throw new Error('empty base64 payload');
  s = s.replace(/-/g, '+').replace(/_/g, '/');
  const pad = s.length % 4;
  if (pad === 1) throw new Error('invalid base64 length');
  if (pad) s += '='.repeat(4 - pad);
  const bin = atob(s);
  const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
  return new TextDecoder().decode(bytes);
}

export function encodeBase64Url(text) {
  const bytes = new TextEncoder().encode(String(text));
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/* ------------------------------------------------------------------------- */
/* payload parsing (QR text, URL, raw JSON)                                   */
/* ------------------------------------------------------------------------- */

// parsePayloadText understands everything a QR code may carry:
//   - a full URL with ?bundle= / #vpmp= / ?digest=&sig=&issuer=
//   - a raw vpmp/v1 bundle (or {bundle, samples} container) as JSON
//   - the same JSON, base64url-encoded
export function parsePayloadText(raw, depth = 0) {
  const text = String(raw ?? '').trim();
  if (!text) return { error: 'empty payload' };
  if (depth > 3) return { error: 'payload nests too deeply' };

  if (/^https?:\/\//i.test(text) || /^[?#]/.test(text) || /#(vpmp|bundle|det)=|[?&](bundle|digest)=/.test(text)) {
    return parseUrlPayload(text, depth);
  }
  if (text.startsWith('{')) return fromJson(text);

  try {
    const decoded = decodeBase64Url(text);
    if (decoded.trim().startsWith('{')) return fromJson(decoded);
    if (/^https?:\/\//i.test(decoded.trim())) return parseUrlPayload(decoded.trim(), depth + 1);
  } catch {
    /* not base64; fall through */
  }
  return { error: 'unrecognized payload: not a URL, JSON bundle or base64url bundle' };
}

// A QR part carries one slice of a larger artifact, so an artifact bigger
// than one QR code can be scanned as several codes. The generator splits the
// UTF-8 bytes, base64url-encodes each slice, and uses the first 8 hex of
// SHA-256 over the whole payload as the group id: parts of different artifacts
// can never be mixed silently.
const QR_PART = /^#?vpmp-part=([0-9a-f]{8})\.(\d{1,2})\.(\d{1,2})\.([A-Za-z0-9_-]+)$/;
export const MAX_QR_PARTS = 64;
const MAX_QR_BYTES = 64 * 1024 * 1024;
// One QR code holds a few kilobytes; a pasted part claiming megabytes is
// refused before it is decoded into memory.
const MAX_QR_PART_BYTES = 64 * 1024;

function qrBase64Bytes(text) {
  const b64 = String(text).replace(/-/g, '+').replace(/_/g, '/');
  const padded = b64 + '='.repeat((4 - (b64.length % 4)) % 4);
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function parseQrPart(raw) {
  const m = QR_PART.exec(String(raw ?? '').trim());
  if (!m) return null;
  const index = Number(m[2]);
  const total = Number(m[3]);
  if (total < 1 || total > MAX_QR_PARTS || index >= total) return null;
  let bytes;
  try {
    bytes = qrBase64Bytes(m[4]);
  } catch {
    return null;
  }
  if (!bytes.length || bytes.length > MAX_QR_PART_BYTES) return null;
  return { group: m[1], index, total, bytes };
}

// joinQrParts assembles a complete set of parts and checks it against the
// group id. It reports what is missing instead of guessing or padding.
export function joinQrParts(parts) {
  if (!Array.isArray(parts) || parts.length === 0) return { error: 'no QR parts' };
  const group = parts[0].group;
  const total = parts[0].total;
  const byIndex = new Map();
  let size = 0;
  for (const part of parts) {
    if (!part || part.group !== group || part.total !== total) return { error: 'QR parts are from different payloads' };
    if (part.index < 0 || part.index >= total) return { error: 'QR part index is outside the payload' };
    if (byIndex.has(part.index)) return { error: `QR part ${part.index} was supplied twice` };
    byIndex.set(part.index, part.bytes);
    size += part.bytes.length;
    if (size > MAX_QR_BYTES) return { error: 'QR payload is too large' };
  }
  if (byIndex.size !== total) return { error: `QR payload is incomplete: ${byIndex.size} of ${total} parts`, incomplete: true, have: byIndex.size, total };
  const out = new Uint8Array(size);
  let off = 0;
  for (let i = 0; i < total; i++) {
    out.set(byIndex.get(i), off);
    off += byIndex.get(i).length;
  }
  const digest = bytesToHex(sha256(out));
  if (!digest.startsWith(group)) return { error: 'QR payload does not match its group id (mixed or corrupted parts)' };
  return { bytes: out };
}

export function parseUrlPayload(raw, depth = 0) {
  let url;
  try {
    url = new URL(raw, 'https://verify.invalid/');
  } catch {
    return { error: 'invalid URL payload' };
  }
  const query = url.searchParams;
  const hash = url.hash.startsWith('#') ? url.hash.slice(1) : url.hash;
  const frag = new URLSearchParams(hash);
  const get = (k) => query.get(k) ?? frag.get(k);

  const encoded = get('vpmp') || get('bundle');
  if (encoded) {
    try {
      return parsePayloadText(decodeBase64Url(encoded), depth + 1);
    } catch (e) {
      return { error: `bundle parameter is not base64url: ${e.message}` };
    }
  }

  // Compact detached form. Current statement: digest | issuer key id, 54
  // base64url characters (40 bytes); it carries NO signature, because a QR
  // binds its own rendered pixels - the signature lives in the seal and this
  // code is a reference, never evidence. Legacy statement: digest | signature
  // | key id, 139 base64url characters (104 bytes), still accepted so old
  // codes keep working. Legacy hex form: 256 hex chars with the full key.
  const compact = get('det');
  if (compact) {
    const clean = String(compact).trim();
    if (/^[0-9a-f]{256}$/i.test(clean)) {
      const h = clean.toLowerCase();
      return {
        detached: { digestHex: h.slice(0, 64), sigHex: h.slice(64, 192), issuerHex: h.slice(192) },
        source: 'url-detached-compact-legacy',
      };
    }
    let raw = null;
    try {
      raw = qrBase64Bytes(clean);
    } catch {
      raw = null;
    }
    if (raw && raw.length === 40) {
      // No signature: name the document digest and the signer key id so the
      // portal can match them against a certificate the user loads.
      return {
        certificateRef: { id: '', sha: bytesToHex(raw.subarray(0, 32)), keyID: bytesToHex(raw.subarray(32, 40)) },
        source: 'url-detached-compact-v2',
      };
    }
    if (!raw || raw.length !== 104) {
      return { error: 'compact detached payload must be 54 base64url characters (32-byte digest, 8-byte issuer key id) or 139 (legacy: 32-byte digest, 64-byte signature, 8-byte issuer key id; or the legacy 256 hex with the full key)' };
    }
    return {
      detached: {
        digestHex: bytesToHex(raw.subarray(0, 32)),
        sigHex: bytesToHex(raw.subarray(32, 96)),
        issuerIDHex: bytesToHex(raw.subarray(96, 104)),
      },
      source: 'url-detached-compact',
    };
  }

  // The seal's QR opens this page with a certificate reference (#cert=…&sha=…):
  // it names a certificate but carries no signature, so it is explained, never
  // verified.
  const certId = get('cert');
  if (certId) {
    return {
      certificateRef: {
        id: String(certId).trim(),
        sha: String(get('sha') || '').trim(),
        target: String(get('target') || '').trim(),
      },
      source: 'url-certificate-reference',
    };
  }

  const digest = get('digest');
  const sig = get('sig');
  const issuer = get('issuer');
  if (digest || sig || issuer) {
    if (!digest || !sig || !issuer) {
      return { error: 'detached payload needs all three of digest, sig and issuer' };
    }
    return { detached: { digestHex: digest.trim(), sigHex: sig.trim(), issuerHex: issuer.trim() }, source: 'url-detached' };
  }
  // `empty` marks a URL with no payload at all, as opposed to a malformed one:
  // the page keeps its idle verdict for an ordinary visit.
  return { error: 'URL carries no vpmp payload', empty: true };
}

function fromJson(text) {
  let v;
  try {
    v = JSON.parse(text);
  } catch (e) {
    return { error: `invalid JSON: ${e.message}` };
  }
  if (v && v.format === BUNDLE_FORMAT) {
    return { bundleText: text, samplesText: null, source: 'bundle' };
  }
  // The seal's verification QR carries a certificate *reference* (id, document
  // hash, target), not evidence: it must be explained, never "verified".
  if (v && typeof v === 'object' && v.type === 'sift.certificate') {
    return {
      certificateRef: {
        id: String(v.id || '').trim(),
        sha: String(v.sha || '').trim(),
        target: String(v.target || '').trim(),
      },
      source: 'certificate-reference',
    };
  }
  if (v && typeof v === 'object' && v.bundle) {
    const bundleText = typeof v.bundle === 'string' ? v.bundle : JSON.stringify(v.bundle);
    let samplesText = null;
    if (typeof v.samples === 'string') samplesText = v.samples;
    else if (Array.isArray(v.samples)) samplesText = v.samples.map((r) => JSON.stringify(r)).join('\n') + '\n';
    return { bundleText, samplesText, source: 'container' };
  }
  return { error: 'JSON payload is not a vpmp/v1 bundle' };
}

/* ------------------------------------------------------------------------- */
/* attestation extraction from dropped files                                  */
/* ------------------------------------------------------------------------- */

// extractAttestation is the drag-and-drop entry point. It is async only because
// PDF streams may need DecompressionStream.
export async function extractAttestation(fileName, bytes) {
  const name = String(fileName || '').toLowerCase();
  const data = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  if (name.endsWith('.json') || name.endsWith('.jsonl')) {
    const text = new TextDecoder().decode(data);
    if (name.endsWith('.jsonl')) return { samplesText: text, source: 'samples' };
    const parsed = parsePayloadText(text);
    if (parsed.bundleText || parsed.error) return parsed;
    return parsed;
  }
  if (name.endsWith('.html') || name.endsWith('.htm')) {
    return extractFromHtml(new TextDecoder().decode(data));
  }
  if (name.endsWith('.pdf')) {
    return extractFromPdf(data);
  }
  // Unknown extension: sniff the content.
  const head = new TextDecoder().decode(data.slice(0, 5));
  if (head.startsWith('%PDF')) return extractFromPdf(data);
  if (head.startsWith('<')) return extractFromHtml(new TextDecoder().decode(data));
  return { error: `unsupported file type: ${fileName}` };
}

/* ------------------------------- HTML ------------------------------------ */

export function extractFromHtml(html) {
  const s = String(html ?? '');

  // 0. A printable certificate page embeds the signed certificate JSON in its
  //    seal (<script type="application/sift-certificate+json">). The seal is
  //    outside the document hash, so the embedded copy is exactly what the
  //    verifier checks: signature, document hash and seal.
  //    One rule for every reader: the FIRST script carrying either marker
  //    wins (the id marker is the legacy form), exactly as the Go extractor
  //    does. A page with two embedded certificates must not resolve
  //    differently in Go and here.
  const certRe = /<script\b[^>]*>[\s\S]*?<\/script>/gi;
  let certMatch = null;
  for (const m of s.matchAll(certRe)) {
    const open = m[0].slice(0, m[0].indexOf('>'));
    if (/id=["']sift-certificate/i.test(open) || /type=["']application\/sift-certificate\+json["']/i.test(open)) {
      certMatch = m;
      break;
    }
  }
  if (certMatch) {
    const tag = certMatch[0].slice(0, certMatch[0].indexOf('>'));
    const closeTag = '<' + '/script>';
    let payload = certMatch[0].slice(certMatch[0].indexOf('>') + 1, certMatch[0].lastIndexOf(closeTag)).trim();
    if (payload) {
      try {
        if (/data-encoding=["']base64["']/i.test(tag)) {
          const bin = atob(payload);
          const bytes = Uint8Array.from(bin, (ch) => ch.charCodeAt(0));
          payload = new TextDecoder().decode(bytes);
        } else {
          payload = payload.replace(/\\u003c/g, '<').replace(/\\u003e/g, '>').replace(/\\u0026/g, '&');
        }
        const v = JSON.parse(payload);
        if (v && typeof v === 'object' && /^ss-cert\//.test(String(v.version || ''))) {
          // The visible body must be the signed document, exactly as in Go's
          // VerifyEmbeddedPage: an edited printout used to verify because
          // only the embedded JSON was checked.
          const stored = String(v.html || '');
          const prefix = (h) => {
            const i = h.indexOf('<div class="seal">');
            return i >= 0 ? h.slice(0, i) : h;
          };
          if (stored.trim() && prefix(s) !== prefix(stored)) {
            return { error: 'the visible page was altered after signing: its body does not match the signed document' };
          }
          return { certificate: v, source: 'html-certificate' };
        }
      } catch {
        /* not a readable certificate: fall through to the bundle paths */
      }
    }
  }

  // 1. The canonical embedding: <script type="application/vpmp+json">…
  const scriptRe = /<script\b[^>]*type=["']application\/vpmp([^"']*)["'][^>]*>([\s\S]*?)<\/script>/gi;
  let bundleText = null;
  let samplesText = null;
  for (const m of s.matchAll(scriptRe)) {
    const kind = (m[1] || '').toLowerCase();
    const body = m[2].trim();
    if (!body) continue;
    if (kind.includes('samples')) samplesText = body;
    else bundleText = body;
  }
  if (bundleText) return { bundleText, samplesText, source: 'html-script' };

  // 2. Comment markers, for generators that cannot emit a script tag:
  //    <!-- VPMP-BUNDLE-BEGIN --><base64url><!-- VPMP-BUNDLE-END -->
  const marked = extractMarkers(s);
  if (marked.bundleText) return { ...marked, source: 'html-marker' };

  // 3. Last resort: a JSON object carrying "format":"vpmp/v1" anywhere in the
  //    document (pretty-printed bundles included).
  const found = findBundleJson(s);
  if (found) return { bundleText: found, samplesText: null, source: 'html-scan' };

  return { error: 'no VPMP attestation found in the HTML' };
}

function markerBody(text, name) {
  const re = new RegExp(`${name}-BEGIN([\\s\\S]*?)${name}-END`, 'i');
  const m = text.match(re);
  return m ? m[1].trim() : null;
}

function decodeJsonish(body) {
  if (!body) return null;
  // Markers usually live inside HTML comments or PDF text operators, so the
  // captured span can carry the comment syntax around the actual payload.
  const t = String(body).replace(/<!--|-->/g, '').trim();
  if (!t) return null;
  if (t.startsWith('{')) return t;
  try {
    const decoded = decodeBase64Url(t);
    return decoded.trim().startsWith('{') ? decoded : null;
  } catch {
    return null;
  }
}

function extractMarkers(text) {
  const bundle = decodeJsonish(markerBody(text, 'VPMP-BUNDLE'));
  const samples = decodeJsonish(markerBody(text, 'VPMP-SAMPLES'));
  return { bundleText: bundle, samplesText: samples };
}

/* -------------------------------- PDF ------------------------------------ */

// extractFromPdf reads a PDF as bytes and looks for an embedded VPMP
// attestation, first in the raw file (uncompressed metadata or annotations),
// then inside every FlateDecode stream it can inflate with the browser's own
// DecompressionStream. No PDF parser and no third-party code is involved: it
// only searches for the attestation the certificate generator wrote.
export async function extractFromPdf(bytes, opts = {}) {
  const data = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const latin1 = bytesToLatin1(data);

  const rawHit = scanTextForAttestation(latin1);
  if (rawHit) return { ...rawHit, source: 'pdf-raw' };

  // The ss-cert envelope is plain ASCII in an uncompressed object, so it is
  // found without inflating anything.
  const sift = extractFromSiftEvidencePdf(latin1);
  if (sift) return { ...sift, source: 'pdf-sift-evidence' };

  if (typeof DecompressionStream === 'undefined') {
    return { error: 'no VPMP attestation in the uncompressed PDF data, and this browser cannot inflate PDF streams' };
  }

  // A PDF is attacker-supplied input and a FlateDecode stream can expand a few
  // kilobytes into gigabytes (a decompression bomb). The budget bounds both
  // the number of streams and the total inflated bytes, so searching a hostile
  // PDF can never exhaust the page's memory.
  const budget = {
    maxInflated: Number(opts.maxInflatedBytes) > 0 ? Number(opts.maxInflatedBytes) : 128 * 1024 * 1024,
    maxStreams: Number(opts.maxStreams) > 0 ? Number(opts.maxStreams) : 1024,
    inflated: 0,
    streams: 0,
  };
  for (const chunk of pdfStreams(latin1)) {
    if (budget.streams >= budget.maxStreams || budget.inflated >= budget.maxInflated) break;
    budget.streams++;
    const streamBytes = latin1ToBytes(chunk);
    for (const mode of ['deflate', 'deflate-raw']) {
      let inflated;
      try {
        inflated = await inflate(streamBytes, mode, budget.maxInflated - budget.inflated);
      } catch {
        continue;
      }
      if (!inflated) break; // over budget: stop inflating this stream
      budget.inflated += inflated.length;
      const hit = scanTextForAttestation(bytesToLatin1(inflated));
      if (hit) return { ...hit, source: 'pdf-stream' };
    }
  }
  return { error: 'no certificate or VPMP attestation found in the PDF' };
}

// extractFromSiftEvidencePdf reads the ss-cert envelope this project's PDF
// writer embeds (/SiftEvidence object, see internal/certificate/pdf_evidence.go):
// the base64 of {"version":"sift-cert-pdf/v1","certificate":{…},
// "rendered_sha256":"…"} in an uncompressed ASCII stream. No PDF parser: the
// object is located through the catalog reference, exactly like the Go
// verifier, and an unknown envelope version is refused rather than guessed at.
export function extractFromSiftEvidencePdf(text) {
  const s = String(text ?? '');
  const ref = /\/SiftEvidence\s+(\d+)\s+0\s+R/.exec(s);
  if (!ref) return null;
  const obj = new RegExp(`(?:^|\\n)${ref[1]} 0 obj([\\s\\S]*?)endobj`).exec(s);
  if (!obj) return null;
  const body = obj[1];
  const start = body.indexOf('stream');
  const end = body.indexOf('endstream', start);
  if (start < 0 || end < 0) return null;
  const payload = body.slice(start + 'stream'.length, end).replace(/^\r?\n/, '').replace(/\r?\n$/, '').trim();
  let raw;
  try {
    const bin = atob(payload);
    raw = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) raw[i] = bin.charCodeAt(i);
  } catch {
    return null;
  }
  let ev;
  try {
    ev = JSON.parse(new TextDecoder().decode(raw));
  } catch {
    return null;
  }
  if (ev?.version !== 'sift-cert-pdf/v1' || !ev.certificate || typeof ev.certificate !== 'object') return null;
  return { certificate: ev.certificate, renderedSha256: String(ev.rendered_sha256 || '') };
}

// pdfPageBindingNote states what a browser check of a sealed PDF can and
// cannot prove: the embedded certificate is verified, but binding the visible
// page text to it needs the issuer's own re-render (Go: Sift certificate
// cert.pdf). The sealed digest is shown so a reader can compare it with the
// Go report.
export function pdfPageBindingNote(renderedSha256) {
  const sha = String(renderedSha256 || '').trim().toLowerCase();
  const sealed = /^[0-9a-f]{64}$/.test(sha) ? `sealed rendering ${sha.slice(0, 16)}…` : 'no sealed rendering digest';
  return `the embedded certificate is verified; the printed page text is not re-checked here (${sealed}) - run Sift certificate cert.pdf for that`;
}

function* pdfStreams(text) {
  const re = /stream\r?\n/g;
  let m;
  while ((m = re.exec(text))) {
    const start = m.index + m[0].length;
    const end = text.indexOf('endstream', start);
    if (end === -1) return;
    yield text.slice(start, end).replace(/\r?\n$/, '');
    re.lastIndex = end + 'endstream'.length;
  }
}

// inflate returns the decompressed bytes, or null when the output would
// exceed `limit`. It reads incrementally so a bomb is stopped early instead of
// being fully materialized first.
async function inflate(bytes, mode, limit) {
  const ds = new DecompressionStream(mode);
  const reader = new Blob([bytes]).stream().pipeThrough(ds).getReader();
  const chunks = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    if (total > limit) {
      await reader.cancel();
      return null;
    }
    chunks.push(value);
  }
  const out = new Uint8Array(total);
  let at = 0;
  for (const c of chunks) {
    out.set(c, at);
    at += c.length;
  }
  return out;
}

function scanTextForAttestation(text) {
  const bundleMarker = decodeJsonish(markerBody(text, 'VPMP-BUNDLE'));
  if (bundleMarker) {
    const samplesMarker = decodeJsonish(markerBody(text, 'VPMP-SAMPLES'));
    return { bundleText: bundleMarker, samplesText: samplesMarker };
  }
  const found = findBundleJson(text);
  if (found) return { bundleText: found, samplesText: null };
  return null;
}

function bytesToLatin1(bytes) {
  let out = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    out += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
  }
  return out;
}

function latin1ToBytes(text) {
  const out = new Uint8Array(text.length);
  for (let i = 0; i < text.length; i++) out[i] = text.charCodeAt(i) & 0xff;
  return out;
}

/* ------------------------------------------------------------------------- */
/* finding a bundle JSON object inside arbitrary text                          */
/* ------------------------------------------------------------------------- */

// findBundleJson walks the text as a sequence of candidate objects. For each
// "{…}" span it parses the candidate and accepts it only when it is a JSON
// object whose format is vpmp/v1, so surrounding HTML/PDF bytes cannot change
// what gets verified.
export function findBundleJson(text, maxCandidates = 4000) {
  const s = String(text ?? '');
  if (!s.includes(BUNDLE_FORMAT)) return null;
  let i = 0;
  let tried = 0;
  while (i < s.length && tried < maxCandidates) {
    const open = s.indexOf('{', i);
    if (open === -1) return null;
    const end = matchJsonEnd(s, open);
    if (end === -1) return null;
    tried++;
    const candidate = s.slice(open, end + 1);
    if (candidate.length <= 4 * 1024 * 1024 && candidate.includes(BUNDLE_FORMAT)) {
      try {
        const v = JSON.parse(candidate);
        if (v && typeof v === 'object' && v.format === BUNDLE_FORMAT) return candidate;
      } catch {
        /* not a complete JSON object; keep scanning */
      }
    }
    i = end + 1;
  }
  return null;
}

function matchJsonEnd(s, start) {
  let depth = 0;
  let inStr = false;
  let esc = false;
  for (let i = start; i < s.length; i++) {
    const c = s[i];
    if (inStr) {
      if (esc) esc = false;
      else if (c === '\\') esc = true;
      else if (c === '"') inStr = false;
      continue;
    }
    if (c === '"') inStr = true;
    else if (c === '{') depth++;
    else if (c === '}') {
      depth--;
      if (depth === 0) return i;
    }
  }
  return -1;
}

/* ------------------------------------------------------------------------- */
/* display data that is re-derived from the signed bundle                      */
/* ------------------------------------------------------------------------- */

// digestOf recomputes the canonical bundle digest from the text. The verifier
// reports the digest it checked; this helper lets the demo show the *original*
// digest next to the tampered one, so the failure is visible and not asserted.
export function digestOf(bundleText) {
  try {
    return bundleDigestHex(parseJSONStrict(String(bundleText)));
  } catch {
    return '';
  }
}

// latencyHistogram merges the workers' committed latency histograms into one
// ascending list of {upperNs, count}. Both values are BigInt: the histogram is
// part of the signed evidence and must not lose precision in a float.
export function latencyHistogram(bundleText) {
  let b;
  try {
    b = parseJSONStrict(String(bundleText));
  } catch {
    return [];
  }
  const merged = new Map();
  for (const w of Array.isArray(b?.workers) ? b.workers : []) {
    const hist = w?.aggregate?.hist;
    if (!hist || typeof hist !== 'object') continue;
    for (const [k, v] of Object.entries(hist)) {
      let upper;
      let count;
      try {
        upper = BigInt(k);
        count = typeof v === 'bigint' ? v : BigInt(v);
      } catch {
        continue;
      }
      merged.set(upper, (merged.get(upper) || 0n) + count);
    }
  }
  return [...merged.entries()]
    .sort((a, b2) => (a[0] < b2[0] ? -1 : a[0] > b2[0] ? 1 : 0))
    .map(([upperNs, count]) => ({ upperNs, count }));
}

/* ------------------------------------------------------------------------- */
/* trust registry                                                             */
/* ------------------------------------------------------------------------- */

export function normalizeTrustStore(store) {
  if (!store || typeof store !== 'object') return [];
  const list = Array.isArray(store.issuers) ? store.issuers : [];
  const extra = ['issuer', 'status', 'not_before', 'not_after', 'lineage', 'statement'];
  return list
    .filter((e) => e && typeof e.key === 'string' && /^[0-9a-f]{64}$/i.test(e.key.trim()))
    .map((e) => {
      const out = { key: e.key.trim().toLowerCase(), label: String(e.label || ''), added_at: String(e.added_at || '') };
      // A demo pin is still a pin, but the UI must never call it verified trust.
      if (e.demo === true) out.demo = true;
      // Statement-derived fields are kept: dropping them would silently turn a
      // pinned key into an eternal hand pin.
      for (const f of extra) if (typeof e[f] === 'string' && e[f]) out[f] = e[f];
      if (e.sequence !== undefined && e.sequence !== null && Number.isSafeInteger(Number(e.sequence))) out.sequence = Number(e.sequence);
      return out;
    });
}

export function findTrustedIssuer(store, keyHex) {
  if (!keyHex) return null;
  const key = String(keyHex).trim().toLowerCase();
  return normalizeTrustStore(store).find((e) => e.key === key) || null;
}

// keyFingerprint is the display form of a public key: SHA-256 of the key bytes,
// first 16 bytes, grouped. It is a name, never a decision input — trust is
// decided by exact key equality above.
export function keyFingerprint(keyHex) {
  try {
    const digest = sha256(hexToBytes(String(keyHex).trim().toLowerCase()));
    const hex = bytesToHex(digest.subarray(0, 16));
    return hex.match(/.{1,4}/g).join(':');
  } catch {
    return '';
  }
}

/* ------------------------------------------------------------------------- */
/* comparing two certificates                                                 */
/* ------------------------------------------------------------------------- */

function jsonType(v) {
  if (v === null) return 'null';
  if (Array.isArray(v)) return 'array';
  return typeof v; // bigint for every JSON integer (parseJSONStrict)
}

function showValue(v, max = 180) {
  if (v === undefined) return '(absent)';
  let s;
  if (typeof v === 'bigint') s = v.toString();
  else if (typeof v === 'string') s = JSON.stringify(v);
  else s = JSON.stringify(v, (k, x) => (typeof x === 'bigint' ? x.toString() : x));
  s = String(s);
  return s.length > max ? `${s.slice(0, max)}…` : s;
}

// diffBundles walks two bundles and reports every leaf that differs, with its
// JSON path. It is display-only: the verdicts of both bundles come from
// verifyBundle, this just explains what changed between two signed documents.
export function diffBundles(referenceText, candidateText, limit = 100) {
  let a;
  let b;
  try {
    a = parseJSONStrict(String(referenceText));
  } catch (e) {
    return { ok: false, error: `reference bundle is not valid JSON: ${e.message}` };
  }
  try {
    b = parseJSONStrict(String(candidateText));
  } catch (e) {
    return { ok: false, error: `candidate bundle is not valid JSON: ${e.message}` };
  }

  const changes = [];
  let truncated = false;
  const push = (path, before, after) => {
    if (changes.length >= limit) {
      truncated = true;
      return;
    }
    changes.push({ path: path || '(root)', before: showValue(before), after: showValue(after) });
  };
  const walk = (x, y, path) => {
    if (changes.length >= limit) {
      truncated = true;
      return;
    }
    const tx = jsonType(x);
    const ty = jsonType(y);
    if (tx !== ty) {
      push(path, x, y);
      return;
    }
    if (tx === 'array') {
      const n = Math.max(x.length, y.length);
      for (let i = 0; i < n; i++) walk(x[i], y[i], `${path}[${i}]`);
      return;
    }
    if (tx === 'object') {
      const keys = new Set([...Object.keys(x), ...Object.keys(y)]);
      for (const k of [...keys].sort()) walk(x[k], y[k], path ? `${path}.${k}` : k);
      return;
    }
    if (x !== y) push(path, x, y);
  };
  walk(a, b, '');

  return {
    ok: true,
    same: changes.length === 0,
    digestA: digestOf(referenceText),
    digestB: digestOf(candidateText),
    changes,
    truncated,
  };
}

/* ------------------------------------------------------------------------- */
/* trust registry                                                             */
/* ------------------------------------------------------------------------- */

// mergeTrustStores folds several sift-trust/v1 documents into one, keeping the
// first non-empty label for a key. Exact key equality is the identity.
export function mergeTrustStores(...stores) {
  const byKey = new Map();
  for (const store of stores) {
    for (const entry of normalizeTrustStore(store)) {
      const prev = byKey.get(entry.key);
      if (!prev) byKey.set(entry.key, { ...entry });
      else if (!prev.label && entry.label) prev.label = entry.label;
    }
  }
  return { format: TRUST_FORMAT, issuers: [...byKey.values()] };
}

export function removeTrustedIssuer(store, key) {
  const k = String(key || '').trim().toLowerCase();
  const merged = mergeTrustStores(store);
  return { format: TRUST_FORMAT, issuers: merged.issuers.filter((e) => e.key !== k) };
}

/* ------------------------------------------------------------------------- */
/* verdicts                                                                   */
/* ------------------------------------------------------------------------- */

// bundleMeta reads only display metadata. It never decides anything: the
// verdict comes from verifyBundle, and trust from exact key equality.
export function bundleMeta(bundleText) {
  let b;
  try {
    b = JSON.parse(bundleText);
  } catch {
    return null;
  }
  if (!b || typeof b !== 'object') return null;
  const agg = b.aggregate || {};
  const integ = b.integrity || {};
  return {
    createdAt: String(b.created_at || ''),
    target: String(b.run?.target || ''),
    profile: String(b.run?.profile || ''),
    durationNs: String(b.run?.duration_ns ?? ''),
    plannedRps: String(b.run?.planned_rps ?? ''),
    tool: b.tool ? `${b.tool.name || ''} ${b.tool.version || ''}`.trim() : '',
    key: String(b.signature?.key || ''),
    alg: String(b.signature?.alg || ''),
    sig: String(b.signature?.sig || ''),
    covers: String(b.signature?.covers || ''),
    aggregate: {
      count: String(agg.count ?? ''),
      p50: String(agg.p50_ns ?? ''),
      p95: String(agg.p95_ns ?? ''),
      p99: String(agg.p99_ns ?? ''),
      rps: String(agg.rps ?? ''),
      coCorrected: agg.co_corrected === true,
      ciLow: String(agg.co_ci95_ns?.low_ns ?? ''),
      ciHigh: String(agg.co_ci95_ns?.high_ns ?? ''),
    },
    integrity: {
      scheduleAccuracyPpm: String(integ.schedule_accuracy_ppm ?? ''),
      droppedSamples: String(integ.dropped_samples ?? ''),
      achievedRps: String(integ.achieved_rps ?? ''),
      plannedRps: String(integ.planned_rps ?? ''),
    },
    workers: Array.isArray(b.workers)
      ? b.workers.map((w) => ({
          id: String(w?.id || ''),
          root: String(w?.commit?.merkle_root || ''),
          treeSize: String(w?.commit?.sample_count ?? ''),
          windowStart: String(w?.commit?.window_start_ns ?? ''),
          windowEnd: String(w?.commit?.window_end_ns ?? ''),
          hasCommitSig: !!w?.commit?.signature,
        }))
      : [],
    // vpmp/v2 carries the target's signed epoch list; a v1 bundle has no
    // witness member. Report presence honestly rather than assuming.
    // if a future version adds one instead of claiming a status we cannot check.
    witnessFields: ['witness', 'cosignature', 'cosignatures', 'transparency'].filter((k) => k in b),
  };
}

// verifyLocally is the in-thread verifier, exported so the app can fall back
// when a Web Worker is unavailable (old browsers, file:// origins).
export function verifyLocally(bundleText, samplesText = null) {
  return verifyBundle(bundleText, samplesText, {});
}

export async function evaluate({ bundleText, samplesText = null, trustStore = null, verify = verifyBundle }) {
  if (!bundleText || typeof bundleText !== 'string' || !bundleText.trim()) {
    return { kind: 'error', reason: 'no bundle was provided' };
  }
  let report;
  try {
    report = await verify(bundleText, samplesText ?? null, {});
  } catch (e) {
    // verifyBundle is total by contract; if it ever throws, fail closed.
    return { kind: 'invalid', report: null, meta: bundleMeta(bundleText), reason: `verifier error: ${e?.message || e}` };
  }
  const meta = bundleMeta(bundleText);
  const entry = meta?.key ? findTrustedIssuer(trustStore, meta.key) : null;
  const issuer = {
    key: meta?.key || '',
    label: entry?.label || '',
    fingerprint: meta?.key ? keyFingerprint(meta.key) : '',
  };
  if (report.valid && entry) return { kind: 'verified', report, meta, issuer, pinned: true };
  if (report.valid) return { kind: 'unpinned', report, meta, issuer, pinned: false };
  return { kind: 'invalid', report, meta, issuer, pinned: !!entry, reason: firstFailure(report) };
}

function firstFailure(report) {
  const e = report?.errors?.[0];
  if (!e) return 'verification failed';
  return `${e.check}${e.worker ? ` [${e.worker}]` : ''}: ${e.detail}`;
}

// evaluateDetached verifies an Ed25519 signature over a digest supplied in a
// URL (?digest=&sig=&issuer=). It proves the issuer signed that digest; it can
// never prove the digest belongs to any certificate content, so it is reported
// as a separate, weaker verdict and never as VERIFIED.
export async function evaluateDetached({ digestHex, sigHex, issuerHex, issuerIDHex, trustStore = null }) {
  const clean = (h) => String(h || '').trim().toLowerCase().replace(/^0x/, '');
  const digest = clean(digestHex);
  const sig = clean(sigHex);
  let issuer = clean(issuerHex);
  const keyID = clean(issuerIDHex);
  if (!/^[0-9a-f]{64}$/.test(digest)) return { kind: 'error', reason: 'digest must be 64 hex characters (SHA-256)' };
  if (!/^[0-9a-f]{128}$/.test(sig)) return { kind: 'error', reason: 'sig must be 128 hex characters (Ed25519)' };
  if (!issuer && !/^[0-9a-f]{16}$/.test(keyID)) return { kind: 'error', reason: 'issuer must be a 64-hex key or a 16-hex key id' };

  // A key id is only a name: resolve it against the keys that are already
  // pinned, and refuse it when it is unknown or ambiguous.
  const meta = { key: issuer, fingerprint: issuer ? keyFingerprint(issuer) : '', keyID, digest, sig };
  if (!issuer && keyID) {
    const matches = trustEntries(trustStore).filter((e) => e.key.startsWith(keyID)).map((e) => e.key);
    if (matches.length > 1) {
      return { kind: 'detached-invalid', report: null, meta, pinned: false, issuer: { key: '', label: '', fingerprint: '' },
        reason: `the key id ${keyID} matches more than one pinned issuer; refusing to guess` };
    }
    issuer = matches[0] || '';
    meta.key = issuer;
    meta.fingerprint = issuer ? keyFingerprint(issuer) : '';
  }

  const nowNs = BigInt(Date.now()) * 1_000_000n;
  const entry = issuer ? lookupTrustAt(trustStore, issuer, nowNs) : null;

  // Without a full key the signature cannot be checked at all.
  if (!issuer) {
    return {
      kind: 'detached-unpinned', report: null, meta,
      issuer: { key: '', label: '', fingerprint: '' }, pinned: false,
      reason: `no pinned issuer has the key id ${keyID || '?'}: pin the issuer first`,
    };
  }

  let ok = false;
  try {
    const key = await crypto.subtle.importKey('raw', hexToBytes(issuer), { name: 'Ed25519' }, false, ['verify']);
    ok = await crypto.subtle.verify('Ed25519', key, hexToBytes(sig), hexToBytes(digest));
  } catch (e) {
    return { kind: 'error', reason: `Ed25519 is unavailable: ${e?.message || e}`, meta };
  }
  if (!ok) {
    return {
      kind: 'detached-invalid', report: null, meta,
      issuer: { key: issuer, label: entry?.label || '', fingerprint: meta.fingerprint }, pinned: !!entry,
      reason: 'Ed25519 signature does not verify over the supplied digest',
    };
  }
  if (!entry) {
    return {
      kind: 'detached-unpinned', report: null, meta,
      issuer: { key: issuer, label: '', fingerprint: meta.fingerprint }, pinned: false,
      reason: 'the signature verifies, but the issuer key is not trusted in this store (unknown, retired, out of its window or compromised)',
    };
  }
  return {
    kind: 'detached-valid', report: null, meta,
    issuer: { key: entry.key, label: entry.label || '', fingerprint: keyFingerprint(entry.key) }, pinned: true,
    reason: 'the pinned issuer signed this digest',
  };
}

/* ------------------------------------------------------------------------- */
/* demo tampering                                                             */
/* ------------------------------------------------------------------------- */

// tamperBundle changes exactly one byte of signed content while keeping the
// document valid JSON. The signature still covers the original digest, so the
// verdict must flip to INVALID.
export function tamperBundle(bundleText) {
  const text = String(bundleText);
  const m = text.match(/"target"\s*:\s*"([^"\\]*)"/);
  if (!m || m[1].length === 0) return { text, note: 'no tamperable field found' };
  const value = m[1];
  const last = value[value.length - 1];
  const replacement = /[a-z]/i.test(last) ? (last === 'z' ? 'a' : String.fromCharCode(last.charCodeAt(0) + 1)) : (last === '9' ? '0' : '9');
  const tamperedValue = value.slice(0, -1) + replacement;
  const start = m.index + m[0].indexOf('"', m[0].indexOf(':') + 1) + 1;
  const out = text.slice(0, start) + tamperedValue + text.slice(start + value.length);
  return { text: out, note: `run.target: "${value}" -> "${tamperedValue}" (1 byte)` };
}
