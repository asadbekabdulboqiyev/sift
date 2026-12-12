// issuer.mjs — independent JavaScript verifier for Sift IssuerStatements
// (sift-issuer/v1), mirroring the single-statement half of internal/issuer.
//
// A statement declares an issuer's key set (status + validity window) and is
// signed by one of those keys. This module verifies one statement: its exact
// signed bytes, the Ed25519 signature, internal consistency, and whether a key
// may be trusted at a given instant. Chain verification (VerifyChain, PinTrust)
// is the policy layer and is not ported yet.

import { sha256, utf8, bytesToHex, hexToBytes } from '../verifier/vpmp.mjs';
import { parseRFC3339Nano, goQuote } from './certificate.mjs';

export const ISSUER_VERSION = 'sift-issuer/v1';
export const KEY_ACTIVE = 'active';
export const KEY_SUPERSEDED = 'superseded';
export const KEY_COMPROMISED = 'compromised';
const STATUSES = new Set([KEY_ACTIVE, KEY_SUPERSEDED, KEY_COMPROMISED]);
const HEX_KEY = /^[0-9a-f]{64}$/i;
const HEX_SIG = /^[0-9a-f]{128}$/i;

function big(v, what) {
  try {
    return BigInt(v);
  } catch {
    throw new Error(`issuer: ${what} is not an integer`);
  }
}

export function parseIssuerStatement(v) {
  if (!v || typeof v !== 'object') throw new Error('issuer: statement is missing');
  const s = {
    version: String(v.version || ''),
    issuer: String(v.issuer || ''),
    sequence: big(v.sequence ?? 0, 'sequence'),
    previousHash: String(v.previous_hash || ''),
    keys: Array.isArray(v.keys)
      ? v.keys.map((k) => ({
          key: String(k?.key || ''),
          status: String(k?.status || ''),
          notBefore: String(k?.not_before || ''),
          notAfter: String(k?.not_after || ''),
          note: String(k?.note || ''),
        }))
      : [],
    issuedAt: String(v.issued_at || ''),
    signerKey: String(v.signer_key || ''),
    signature: String(v.signature || ''),
  };
  if (s.version !== ISSUER_VERSION) throw new Error(`issuer: unsupported version ${JSON.stringify(s.version)}`);
  return s;
}

// issuerSignedBytes is the exact newline-joined string the signer signs:
// header, then one "key|status|not_before|not_after|note" line per key, then
// the signer key with no trailing newline.
export function issuerSignedBytes(s) {
  const lines = [ISSUER_VERSION, s.issuer, String(s.sequence), s.previousHash, s.issuedAt];
  for (const k of s.keys) lines.push([k.key, k.status, k.notBefore, k.notAfter, k.note].join('|'));
  lines.push(s.signerKey);
  return utf8(lines.join('\n'));
}

export async function verifyIssuerSignature(s) {
  if (!HEX_KEY.test(s.signerKey)) throw new Error('issuer: malformed signer key');
  if (!HEX_SIG.test(s.signature)) throw new Error('issuer: malformed signature');
  const key = await crypto.subtle.importKey('raw', hexToBytes(s.signerKey.toLowerCase()), { name: 'Ed25519' }, false, ['verify']);
  return crypto.subtle.verify('Ed25519', key, hexToBytes(s.signature.toLowerCase()), issuerSignedBytes(s));
}

// validateIssuerStatement checks one statement's internal consistency and
// throws with the first problem, exactly like Statement.Validate in Go.
export async function validateIssuerStatement(s) {
  if (s.version !== ISSUER_VERSION) throw new Error(`issuer: unsupported version ${JSON.stringify(s.version)}`);
  if (s.sequence < 0n) throw new Error('issuer: negative sequence');
  if (parseRFC3339Nano(s.issuedAt) === null) throw new Error('issuer: bad issued_at');

  const seen = new Set();
  for (const k of s.keys) {
    if (!HEX_KEY.test(k.key)) throw new Error(`issuer: malformed key ${JSON.stringify(k.key)}`);
    if (seen.has(k.key)) throw new Error(`issuer: key ${k.key.slice(0, 8)}… is listed twice`);
    seen.add(k.key);
    if (!STATUSES.has(k.status)) throw new Error(`issuer: unknown key status ${JSON.stringify(k.status)}`);
    for (const w of [k.notBefore, k.notAfter]) {
      if (w && parseRFC3339Nano(w) === null) throw new Error(`issuer: bad validity window ${JSON.stringify(w)}`);
    }
    // Go compares the window strings, not parsed times.
    if (k.notBefore && k.notAfter && k.notBefore > k.notAfter) throw new Error(`issuer: key ${k.key.slice(0, 8)}… has an empty validity window`);
  }
  if (!seen.has(s.signerKey)) throw new Error(`issuer: signer ${s.signerKey.slice(0, 8)}… is not listed in the statement`);
  if (!(await verifyIssuerSignature(s))) throw new Error('issuer: statement signature does not verify');
  if (s.sequence === 0n && s.previousHash !== '') throw new Error('issuer: the first statement cannot have a previous hash');
  if (s.sequence > 0n && s.previousHash === '') throw new Error(`issuer: statement ${s.sequence} must chain to a previous statement`);
}

export function issuerKeyStatus(s, keyHex) {
  return s.keys.find((k) => k.key === keyHex) || null;
}

export function issuerSignerUsable(s) {
  const k = issuerKeyStatus(s, s.signerKey);
  return !!k && (k.status === KEY_ACTIVE || k.status === KEY_SUPERSEDED);
}

function withinWindow(k, t) {
  if (k.notBefore) {
    const from = parseRFC3339Nano(k.notBefore);
    if (from === null || t < from) return false;
  }
  if (k.notAfter) {
    const to = parseRFC3339Nano(k.notAfter);
    if (to === null || t > to) return false;
  }
  return true;
}

// issuerKeyUsableAt reports whether key may be trusted at instant t (ns since
// the epoch). A superseded key only explains signatures made before the
// statement that retired it; a compromised key is never usable.
export function issuerKeyUsableAt(s, keyHex, t) {
  const k = issuerKeyStatus(s, keyHex);
  if (!k) return false;
  if (k.status === KEY_COMPROMISED) return false;
  if (k.status === KEY_SUPERSEDED) {
    const issued = parseRFC3339Nano(s.issuedAt);
    if (issued === null || !(t < issued)) return false;
  }
  return withinWindow(k, t);
}

/* --------------------------- chain verification --------------------------- */

// marshalIssuerStatement reproduces Go's json.Marshal of the Statement struct:
// declaration order, omitempty on previous_hash and the optional key fields.
export function marshalIssuerStatement(s) {
  const parts = [
    `"version":${goQuote(ISSUER_VERSION)}`,
    `"issuer":${goQuote(s.issuer)}`,
    `"sequence":${String(s.sequence)}`,
  ];
  if (s.previousHash) parts.push(`"previous_hash":${goQuote(s.previousHash)}`);
  const keys = s.keys
    .map((k) => {
      const kp = [`"key":${goQuote(k.key)}`, `"status":${goQuote(k.status)}`];
      if (k.notBefore) kp.push(`"not_before":${goQuote(k.notBefore)}`);
      if (k.notAfter) kp.push(`"not_after":${goQuote(k.notAfter)}`);
      if (k.note) kp.push(`"note":${goQuote(k.note)}`);
      return `{${kp.join(',')}}`;
    })
    .join(',');
  parts.push(`"keys":[${keys}]`);
  parts.push(`"issued_at":${goQuote(s.issuedAt)}`, `"signer_key":${goQuote(s.signerKey)}`, `"signature":${goQuote(s.signature)}`);
  return `{${parts.join(',')}}`;
}

// issuerDigest is the hex SHA-256 of the canonical JSON a next statement's
// previous_hash commits to.
export function issuerDigest(s) {
  return bytesToHex(sha256(utf8(marshalIssuerStatement(s))));
}

// verifyIssuerChain proves an ordered, oldest-first chain is append-only:
// every statement is valid, sequences are consecutive, each links to its
// predecessor's digest and is signed by a key the predecessor had usable, and
// key status only moves forward (compromised is terminal, superseded cannot
// become active again). It does NOT establish that the first statement is
// yours: that is an out-of-band pin, which is not ported.
export async function verifyIssuerChain(chain) {
  if (!Array.isArray(chain) || chain.length === 0) throw new Error('issuer: empty statement chain');
  const first = chain[0];
  await validateIssuerStatement(first);
  if (first.sequence !== 0n) throw new Error(`issuer: the chain must start at sequence 0, got ${first.sequence}`);
  if (!issuerSignerUsable(first)) throw new Error('issuer: statement 0 is not signed by an active key');

  const final = new Map();
  for (const k of first.keys) final.set(k.key, k.status);

  for (let i = 1; i < chain.length; i++) {
    const cur = chain[i];
    const prev = chain[i - 1];
    await validateIssuerStatement(cur);
    if (cur.sequence !== prev.sequence + 1n) {
      throw new Error(`issuer: statement ${i} has sequence ${cur.sequence}, want ${prev.sequence + 1n}`);
    }
    if (cur.previousHash !== issuerDigest(prev)) throw new Error(`issuer: statement ${i} does not chain to statement ${i - 1}`);
    const issuedAt = parseRFC3339Nano(cur.issuedAt);
    if (issuedAt === null) throw new Error(`issuer: statement ${i}: bad issued_at`);
    if (!issuerKeyUsableAt(prev, cur.signerKey, issuedAt)) {
      throw new Error(`issuer: statement ${i} is signed by a key that was not active in statement ${i - 1}`);
    }
    for (const k of cur.keys) {
      const was = final.get(k.key);
      if (was === KEY_COMPROMISED && k.status !== KEY_COMPROMISED) {
        throw new Error(`issuer: compromised key ${k.key.slice(0, 8)}… is reintroduced as ${JSON.stringify(k.status)}`);
      }
      if (was === KEY_SUPERSEDED && k.status === KEY_ACTIVE) {
        throw new Error(`issuer: superseded key ${k.key.slice(0, 8)}… is reactivated`);
      }
      final.set(k.key, k.status);
    }
  }
}

// issuerKeyUsable answers for the LAST statement of a chain VerifyChain has
// already accepted.
export function issuerKeyUsable(chain, keyHex, t) {
  if (!chain.length) return false;
  return issuerKeyUsableAt(chain[chain.length - 1], keyHex, t);
}
