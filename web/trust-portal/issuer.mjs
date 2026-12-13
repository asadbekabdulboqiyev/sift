// issuer.mjs — independent JavaScript verifier for Sift IssuerStatements
// (sift-issuer/v1), mirroring the single-statement half of internal/issuer.
//
// A statement declares an issuer's key set (status + validity window) and is
// signed by one of those keys. This module verifies one statement: its exact
// signed bytes, the Ed25519 signature, internal consistency, and whether a key
// may be trusted at a given instant. It also verifies statement chains and the
// trust-policy layer (Trusted, PinTrust and the trust-store lookup rules),
// including an attached transparency-log inclusion proof when one is present.

import { sha256, utf8, bytesToHex, hexToBytes } from '../verifier/vpmp.mjs';
import { parseRFC3339Nano, goQuote } from './certificate.mjs';
import { parseTranslogBundle, verifyTranslogBundle, verifyTranslogBundlePinned } from './translog.mjs';

export const ISSUER_VERSION = 'sift-issuer/v1';
// v2 signs length-prefixed fields; v1 statements verify forever.
export const ISSUER_VERSION_V2 = 'sift-issuer/v2';
const KNOWN_ISSUER_VERSIONS = new Set([ISSUER_VERSION, ISSUER_VERSION_V2]);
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
  if (!KNOWN_ISSUER_VERSIONS.has(s.version)) throw new Error(`issuer: unsupported version ${JSON.stringify(s.version)}`);
  return s;
}

// issuerSignedBytes is the exact string the signer signs. v1 joins fields
// with newlines and pipes; v2 prefixes every field with its UTF-8 byte
// length, so free text can never be read as a delimiter.
export function issuerSignedBytes(s) {
  if (s.version === ISSUER_VERSION_V2) {
    const parts = [];
    const field = (v) => { const x = String(v ?? ''); parts.push(`${utf8(x).length}:${x}`); };
    field(s.version);
    field(s.issuer);
    field(String(s.sequence));
    field(s.previousHash);
    field(s.issuedAt);
    for (const k of s.keys) {
      field(k.key); field(k.status); field(k.notBefore); field(k.notAfter); field(k.note);
    }
    field(s.signerKey);
    return utf8(parts.join(''));
  }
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
  if (!KNOWN_ISSUER_VERSIONS.has(s.version)) throw new Error(`issuer: unsupported version ${JSON.stringify(s.version)}`);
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
    `"version":${goQuote(s.version)}`,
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

/* ----------------------------- trust policy ------------------------------ */

export const TRUST_STORE_FORMAT = 'sift-trust/v1';

// normalizeIssuerKey validates and lowercases a hex public key, accepting the
// separators a human copies from a certificate (spaces and colons), exactly
// like attest.normalizeHexKey. It returns null for anything malformed.
export function normalizeIssuerKey(v) {
  // Exactly like attest.normalizeHexKey: trim, lowercase, then drop spaces and
  // colons. Other whitespace is not silently forgiven.
  const key = String(v ?? '').trim().toLowerCase().replace(/ /g, '').replace(/:/g, '');
  return /^[0-9a-f]{64}$/.test(key) ? key : null;
}

// trustEntries returns the well-formed entries of a sift-trust/v1 store,
// preserving the optional statement-derived fields (status, window, lineage,
// sequence, statement) that a hand pin does not have.
export function trustEntries(store) {
  const list = Array.isArray(store?.issuers) ? store.issuers : [];
  const out = [];
  for (const e of list) {
    const key = normalizeIssuerKey(e?.key);
    if (!key) continue;
    // A malformed sequence must never be read as sequence 0: it is marked so
    // PinTrust refuses it as a fork instead of accepting an old statement.
    let sequence = null;
    let sequenceBad = false;
    if (e.sequence !== undefined && e.sequence !== null) {
      try {
        sequence = BigInt(e.sequence);
      } catch {
        sequenceBad = true;
      }
    }
    out.push({
      key,
      demo: e.demo === true,
      label: String(e.label || ''),
      addedAt: String(e.added_at || ''),
      issuer: String(e.issuer || ''),
      status: String(e.status || ''),
      notBefore: String(e.not_before || ''),
      notAfter: String(e.not_after || ''),
      lineage: String(e.lineage || ''),
      sequence,
      sequenceBad,
      statement: String(e.statement || ''),
    });
  }
  return out;
}

// trustStoreDocument renders entries back into the sift-trust/v1 wire format.
export function trustStoreDocument(entries) {
  return {
    format: TRUST_STORE_FORMAT,
    issuers: entries.map((e) => {
      const o = { key: e.key };
      if (e.demo) o.demo = true;
      if (e.label) o.label = e.label;
      if (e.addedAt) o.added_at = e.addedAt;
      if (e.issuer) o.issuer = e.issuer;
      if (e.status) o.status = e.status;
      if (e.notBefore) o.not_before = e.notBefore;
      if (e.notAfter) o.not_after = e.notAfter;
      if (e.lineage) o.lineage = e.lineage;
      if (e.sequence !== null && e.sequence !== undefined && e.sequence > 0n) o.sequence = Number(e.sequence);
      if (e.statement) o.statement = e.statement;
      return o;
    }),
  };
}

// truncateSecond drops sub-second precision, like Go's time.Truncate(time.Second).
function truncateSecond(ns) {
  const one = 1_000_000_000n;
  return (ns / one) * one;
}

// withinTrustWindow mirrors attest.withinTrustWindow. NotAfter is inclusive for
// an active key but exclusive (to the second) for a superseded one, because
// there it is the retirement instant: a signature made a moment after the
// rotation must not slip through the same second.
export function withinTrustWindow(e, t) {
  if (e.notBefore) {
    const from = parseRFC3339Nano(e.notBefore);
    if (from === null || t < from) return false;
  }
  if (e.notAfter) {
    const to = parseRFC3339Nano(e.notAfter);
    if (to === null) return false;
    if (e.status === 'superseded') {
      if (!(t < truncateSecond(to))) return false;
    } else if (t > to) {
      return false;
    }
  }
  return true;
}

// lookupTrustAt mirrors TrustStore.LookupAt: a hand-pinned key has no window;
// a statement-pinned key is accepted only while its status allows and t is
// inside its window. A compromised or unknown status fails closed.
export function lookupTrustAt(store, keyHex, t) {
  const key = normalizeIssuerKey(keyHex);
  if (!key) return null;
  const e = trustEntries(store).find((x) => x.key === key);
  if (!e) return null;
  if (!['', KEY_ACTIVE, KEY_SUPERSEDED].includes(e.status)) return null;
  if (!withinTrustWindow(e, t)) return null;
  return e;
}

function statementDigest(s) {
  return bytesToHex(sha256(utf8(marshalIssuerStatement(s))));
}

// trusted ports issuer.Trusted exactly: the first statement is pinned when its
// digest or one of its keys matches. Note the Go rule that configuring NO pin
// returns true ("only self-consistent" is the caller's interpretation). The UI
// deliberately does not use this default: pinDecision requires a real pin.
export function trusted(chain, pinnedDigest, pinnedKey) {
  if (!Array.isArray(chain) || chain.length === 0) return false;
  if (pinnedDigest && statementDigest(chain[0]) === pinnedDigest) return true;
  if (pinnedKey && issuerKeyStatus(chain[0], pinnedKey)) return true;
  return !pinnedDigest && !pinnedKey;
}

// pinDecision is the portal's fail-closed trust decision: unlike Go's Trusted,
// no configured pin is never "trusted". It also reports which key a key pin
// matched and its status at the statement, so a compromised key is visible.
export function pinDecision(store, chain) {
  const out = { configured: false, pinned: false, matchedBy: '', entry: null, reason: '' };
  if (!Array.isArray(chain) || chain.length === 0) return out;
  const lineage = statementDigest(chain[0]);
  const entries = trustEntries(store);
  const pinned = entries.filter((e) => e.lineage && e.lineage === lineage);
  if (pinned.length) {
    out.configured = true;
    const head = pinned.reduce((a, b) => ((b.sequence ?? -1n) > (a.sequence ?? -1n) ? b : a));
    out.entry = head;
    const headDigest = statementDigest(chain[chain.length - 1]);
    if (head.statement !== headDigest) {
      out.reason = 'the chain is not the pinned statement (rollback or fork)';
      return out;
    }
    out.pinned = true;
    out.matchedBy = 'lineage';
    return out;
  }
  const first = chain[0];
  const digest = statementDigest(first);
  out.configured = entries.some((e) => e.key || e.lineage);
  for (const e of entries) {
    if (e.statement && e.statement === digest) {
      out.pinned = true;
      out.matchedBy = 'digest';
      out.entry = e;
      return out;
    }
    const k = issuerKeyStatus(first, e.key);
    if (k) {
      out.pinned = true;
      out.matchedBy = 'key';
      out.entry = e;
      out.reason = k.status === KEY_COMPROMISED ? `pinned key is ${KEY_COMPROMISED} in statement 0` : '';
      return out;
    }
  }
  return out;
}

// earlierTime returns the earlier of two RFC 3339 bounds, ignoring empty or
// unparseable ones, exactly like issuer.earlierTime.
export function earlierTime(a, b) {
  const ta = parseRFC3339Nano(a);
  const tb = parseRFC3339Nano(b);
  if (ta !== null && tb !== null) return a && ta <= tb ? a : b;
  if (ta !== null) return a;
  if (tb !== null) return b;
  return '';
}

// pinTrust ports issuer.PinTrust: it verifies the chain, refuses a rollback or
// fork of what is already pinned for this lineage, replaces the lineage's
// entries with the head statement's keys, and stamps a superseded key's
// effective NotAfter with the retirement time. It returns a new store so the
// UI can decide where the pin lives (session or device).
export async function pinTrust(store, chain) {
  if (!store || typeof store !== 'object') throw new Error('issuer: a trust store is required');
  await verifyIssuerChain(chain);
  const head = chain[chain.length - 1];
  const lineage = statementDigest(chain[0]);
  const entries = trustEntries(store);

  for (const e of entries) {
    if (e.lineage !== lineage || !e.statement) continue;
    if (e.sequenceBad) throw new Error(`issuer: the pinned entry for ${e.key.slice(0, 8)}… has a malformed sequence (fork refused)`);
    if (e.sequence !== null && e.sequence > head.sequence) {
      throw new Error(`issuer: statement ${head.sequence} is older than the pinned statement ${e.sequence} (rollback refused)`);
    }
    // sequence 0 is omitted on the wire (Go's omitempty), so an absent
    // sequence means statement 0; the digest check still refuses a fork.
    const seq = e.sequence === null ? 0 : Number(e.sequence);
    if (seq < 0 || seq >= chain.length || statementDigest(chain[seq]) !== e.statement) {
      throw new Error(`issuer: statement ${head.sequence} does not extend the pinned statement ${e.sequence} (fork refused)`);
    }
  }

  // The store is a map keyed by key: a head entry replaces a hand pin for the
  // same key, exactly like Go's Put. Removed counts lineage entries only,
  // like Go's RemoveIf.
  const removed = entries.filter((e) => e.lineage === lineage).length;
  const kept = entries.filter((e) => e.lineage !== lineage && !head.keys.some((k) => k.key === e.key));
    const added = [];
    for (const k of head.keys) {
      const e = {
        key: k.key,
        label: head.issuer,
        addedAt: '',
        issuer: head.issuer,
        status: k.status,
        notBefore: k.notBefore,
        notAfter: k.status === KEY_SUPERSEDED ? earlierTime(k.notAfter, head.issuedAt) : k.notAfter,
        lineage,
        sequence: head.sequence,
        statement: statementDigest(head),
      };
      // Go keeps an existing entry's original AddedAt; the UI stamps new ones.
      const prev = entries.find((x) => x.key === k.key && x.addedAt);
      if (prev) e.addedAt = prev.addedAt;
      added.push(e);
    }
  return { store: trustStoreDocument([...kept, ...added]), result: { issuer: head.issuer, sequence: head.sequence, added: added.length, removed } };
}

/* ----------------------- proof verification (logged) --------------------- */

// verifyIssuerProof checks a statement and, when a transparency-log bundle is
// attached, that the bundle proves the statement is logged. It mirrors
// issuer.Proof.Verify: the artifact is the statement's canonical JSON, and the
// anchor must be an issuer anchor. logKey/witnessKey may be null to trust the
// bundle's own keys (integrity only); with requirePinned both identities must
// be supplied, so the proof cannot rely on trust-on-first-use.
export async function verifyIssuerProof(proof, { logKey = null, witnessKey = null, requirePinned = false } = {}) {
  const st = parseIssuerStatement(proof?.statement ?? proof);
  await validateIssuerStatement(st);
  const out = { statement: st, logged: false, bundle: null, checks: [] };
  if (proof?.bundle) {
    const bundle = parseTranslogBundle(proof.bundle);
    const res = requirePinned
      ? await verifyTranslogBundlePinned(bundle, utf8(marshalIssuerStatement(st)), logKey, witnessKey)
      : await verifyTranslogBundle(bundle, utf8(marshalIssuerStatement(st)), { logKey, witnessKey });
    out.bundle = res;
    if (!res.ok) throw new Error(`issuer: inclusion proof: ${res.error}`);
    if (bundle.anchor.kind !== 'issuer') throw new Error('issuer: inclusion proof is not an issuer anchor');
    out.logged = true;
    out.checks.push({ name: 'issuer-logged', ok: true, detail: `logged at leaf ${bundle.leafIndex} of ${bundle.treeHead.treeSize}` });
  }
  return out;
}
