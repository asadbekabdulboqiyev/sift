// issuer.mjs — independent JavaScript verifier for Sift IssuerStatements
// (sift-issuer/v1), mirroring the single-statement half of internal/issuer.
//
// A statement declares an issuer's key set (status + validity window) and is
// signed by one of those keys. This module verifies one statement: its exact
// signed bytes, the Ed25519 signature, internal consistency, and whether a key
// may be trusted at a given instant. Chain verification (VerifyChain, PinTrust)
// is the policy layer and is not ported yet.

import { utf8, hexToBytes } from '../verifier/vpmp.mjs';
import { parseRFC3339Nano } from './certificate.mjs';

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
