// translog.mjs — independent JavaScript verifier for Sift transparency-log
// bundles (sift-translog-bundle/v1), mirroring internal/translog.
//
// A signed statement proves an issuer said something. A logged statement also
// proves the issuer could not later deny it or backdate it: the statement was
// published in an append-only Merkle log, and a signed tree head commits to
// its position. This module implements the RFC 6962 primitives (leaf, node,
// root, inclusion and consistency proofs), the tree-head and witness
// cosignature formats, and bundle verification.
//
// Note: the VPMP Merkle tree in ../verifier/vpmp.mjs is a different
// construction (its leaf hash binds the leaf index), so the RFC 6962
// primitives here are implemented from trustkernel's definitions rather than
// reused from it.

import { sha256, utf8, bytesToHex, hexToBytes } from '../verifier/vpmp.mjs';
import { goQuote } from './certificate.mjs';

export const BUNDLE_VERSION = 'sift-translog-bundle/v1';
const TL_HASH_SIZE = 32;
const TL_HEX_HASH = /^[0-9a-f]{64}$/i;
const TL_HEX_KEY = /^[0-9a-f]{64}$/i;
const TL_HEX_SIG = /^[0-9a-f]{128}$/i;

function tlConcat(...parts) {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

function tlBytesEqual(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

/* ------------------------- RFC 6962 Merkle tree -------------------------- */

/** rfc6962LeafHash = SHA-256(0x00 || data). */
export function rfc6962LeafHash(data) {
  return sha256(tlConcat(new Uint8Array([0x00]), data));
}

/** rfc6962NodeHash = SHA-256(0x01 || left || right). */
export function rfc6962NodeHash(left, right) {
  return sha256(tlConcat(new Uint8Array([0x01]), left, right));
}

/** rfc6962EmptyRoot = SHA-256(""), the empty-tree hash. */
export function rfc6962EmptyRoot() {
  return sha256(new Uint8Array(0));
}

function tlLargestPow2LessThan(n) {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
}

/** rfc6962Root computes the Merkle Tree Hash of leaf hashes per RFC 6962. */
export function rfc6962Root(leafHashes) {
  const n = leafHashes.length;
  if (n === 0) return rfc6962EmptyRoot();
  if (n === 1) return leafHashes[0];
  const k = tlLargestPow2LessThan(n);
  return rfc6962NodeHash(rfc6962Root(leafHashes.slice(0, k)), rfc6962Root(leafHashes.slice(k)));
}

// inclusionTrace runs the RFC 6962 PATH verifier and records every step so the
// UI can draw leaf-to-root. It is the same algorithm as verifyInclusion below.
export function inclusionTrace(index, size, leafHash, proof, rootHash) {
  if (!Number.isInteger(index) || !Number.isInteger(size) || index < 0 || size <= 0 || index >= size) {
    return { ok: false, steps: [], reason: 'leaf index is outside the tree' };
  }
  const steps = [];
  let fn = index;
  let sn = size - 1;
  let r = leafHash;
  for (const p of proof) {
    if (p.length !== TL_HASH_SIZE) return { ok: false, steps, reason: 'malformed hash in audit path' };
    const left = fn % 2 === 1 || fn === sn;
    const before = r;
    if (left) {
      r = rfc6962NodeHash(p, r);
      while (fn % 2 === 0 && fn !== 0) {
        fn >>= 1;
        sn >>= 1;
      }
    } else {
      r = rfc6962NodeHash(r, p);
    }
    steps.push({ side: left ? 'left' : 'right', sibling: p, acc: r, before });
    fn >>= 1;
    sn >>= 1;
  }
  const ok = sn === 0 && tlBytesEqual(r, rootHash);
  return { ok, steps, computedRoot: r };
}

/** verifyInclusion checks an RFC 6962 audit path against a root. */
export function verifyInclusion(index, size, leafHash, proof, rootHash) {
  if (index < 0 || size <= 0 || index >= size) return false;
  let fn = index;
  let sn = size - 1;
  let r = leafHash;
  for (const p of proof) {
    if (p.length !== TL_HASH_SIZE) return false;
    if (fn % 2 === 1 || fn === sn) {
      r = rfc6962NodeHash(p, r);
      while (fn % 2 === 0 && fn !== 0) {
        fn >>= 1;
        sn >>= 1;
      }
    } else {
      r = rfc6962NodeHash(r, p);
    }
    fn >>= 1;
    sn >>= 1;
  }
  return sn === 0 && tlBytesEqual(r, rootHash);
}

// verifyConsistencySub mirrors RFC 6962's SUBPROOF structure as a verifier,
// exactly like the Go recursive helper: it returns the reconstructed old and
// new subtree roots plus the unconsumed remainder, so extra proof elements are
// rejected rather than ignored.
function verifyConsistencySub(m, n, complete, knownOld, proof) {
  if (m === n) {
    if (complete) return { old: knownOld, newRoot: knownOld, rest: proof, ok: true };
    if (proof.length === 0) return { ok: false };
    return { old: proof[0], newRoot: proof[0], rest: proof.slice(1), ok: true };
  }
  const k = tlLargestPow2LessThan(n);
  if (m <= k) {
    if (proof.length === 0) return { ok: false };
    const rightRoot = proof[proof.length - 1];
    const sub = verifyConsistencySub(m, k, complete, knownOld, proof.slice(0, -1));
    if (!sub.ok) return { ok: false };
    return { old: sub.old, newRoot: rfc6962NodeHash(sub.newRoot, rightRoot), rest: sub.rest, ok: true };
  }
  if (proof.length === 0) return { ok: false };
  const leftRoot = proof[proof.length - 1];
  const sub = verifyConsistencySub(m - k, n - k, false, new Uint8Array(TL_HASH_SIZE), proof.slice(0, -1));
  if (!sub.ok) return { ok: false };
  return { old: rfc6962NodeHash(leftRoot, sub.old), newRoot: rfc6962NodeHash(leftRoot, sub.newRoot), rest: sub.rest, ok: true };
}

/** verifyConsistency checks that firstRoot (size m) is a prefix of secondRoot (size n). */
export function verifyConsistency(firstSize, secondSize, firstRoot, secondRoot, proof) {
  if (firstSize < 0 || secondSize < 0 || firstSize > secondSize) return false;
  if (firstSize === 0) return proof.length === 0;
  const sub = verifyConsistencySub(firstSize, secondSize, true, firstRoot, proof);
  return sub.ok && sub.rest.length === 0 && tlBytesEqual(sub.old, firstRoot) && tlBytesEqual(sub.newRoot, secondRoot);
}

/* ------------------------------ wire formats ----------------------------- */

// anchorBytes reproduces Go's json.Marshal(Anchor): declaration order with no
// omitempty, and encoding/json's string escaping.
export function anchorBytes(a) {
  return utf8(
    `{"kind":${goQuote(String(a.kind || ''))},"id":${goQuote(String(a.id || ''))},"sha256":${goQuote(
      String(a.sha256 || ''),
    )},"time":${goQuote(String(a.time || ''))}}`,
  );
}

// treeHeadSignedBytes is the exact string a log signs:
// "sift-translog/v1\n<size>\n<root>\n<timestamp>".
export function treeHeadSignedBytes(h) {
  return utf8(`sift-translog/v1\n${h.treeSize}\n${h.rootHash}\n${h.timestamp}`);
}

// cosignatureSignedBytes is the exact string a witness signs.
export function cosignatureSignedBytes(c) {
  return utf8(`sift-witness/v1\n${c.treeSize}\n${c.rootHash}\n${c.timestamp}\n${c.witnessKey}`);
}

// parseTranslogBundle normalizes the bundle fields and refuses malformed
// structure. It does not verify anything; verifyTranslogBundle does.
export function parseTranslogBundle(v) {
  if (!v || typeof v !== 'object') throw new Error('translog: bundle is missing');
  const th = v.tree_head || {};
  const b = {
    version: String(v.version || ''),
    anchor: {
      kind: String(v.anchor?.kind || ''),
      id: String(v.anchor?.id || ''),
      sha256: String(v.anchor?.sha256 || ''),
      time: String(v.anchor?.time || ''),
    },
    leafIndex: intField(v.leaf_index ?? 0, 'leaf_index'),
    auditPath: Array.isArray(v.audit_path) ? v.audit_path.map(String) : [],
    treeHead: {
      treeSize: intField(th.tree_size ?? 0, 'tree_size'),
      rootHash: String(th.root_hash || ''),
      timestamp: String(th.timestamp || ''),
      publicKey: String(th.public_key || ''),
      signature: String(th.signature || ''),
    },
    witness: null,
  };
  const w = v.witness_cosignature;
  if (w && typeof w === 'object') {
    b.witness = {
      treeSize: intField(w.tree_size ?? 0, 'witness tree_size'),
      rootHash: String(w.root_hash || ''),
      timestamp: String(w.timestamp || ''),
      witnessKey: String(w.witness_key || ''),
      signature: String(w.signature || ''),
    };
  }
  return b;
}

function tlDecodeHash(hex) {
  if (!TL_HEX_HASH.test(hex)) return null;
  return hexToBytes(hex.toLowerCase());
}

// intField accepts only what Go's json.Unmarshal into an int64 accepts from a
// JSON document: an integral number. A string or boolean is refused rather
// than coerced, so two verifiers cannot read one document differently.
function intField(v, what) {
  if (typeof v === 'bigint') return Number(v);
  if (typeof v === 'number' && Number.isSafeInteger(v)) return v;
  throw new Error(`translog: ${what} is not an integer`);
}

// verifyTreeHead checks the head's signature against the key it carries, and
// against a pinned key when one is supplied (exact equality, like Go).
export async function verifyTreeHead(h, pinnedKey = null) {
  if (!TL_HEX_KEY.test(h.publicKey) || !TL_HEX_SIG.test(h.signature)) return false;
  const keyBytes = hexToBytes(h.publicKey);
  if (bytesToHex(keyBytes) !== h.publicKey) return false; // Go's hex(pub) == PublicKey
  if (pinnedKey !== null && h.publicKey.toLowerCase() !== String(pinnedKey).toLowerCase()) return false;
  const key = await crypto.subtle.importKey('raw', keyBytes, { name: 'Ed25519' }, false, ['verify']);
  return crypto.subtle.verify('Ed25519', key, hexToBytes(h.signature.toLowerCase()), treeHeadSignedBytes(h));
}

// verifyCosignature checks a witness cosignature against the key it names, and
// against a pinned witness key when one is supplied.
export async function verifyCosignature(c, pinnedKey = null) {
  if (!TL_HEX_KEY.test(c.witnessKey) || !TL_HEX_SIG.test(c.signature)) return false;
  const keyBytes = hexToBytes(c.witnessKey);
  if (bytesToHex(keyBytes) !== c.witnessKey) return false; // Go's hex(pub) == WitnessKey
  if (pinnedKey !== null && c.witnessKey.toLowerCase() !== String(pinnedKey).toLowerCase()) return false;
  const key = await crypto.subtle.importKey('raw', keyBytes, { name: 'Ed25519' }, false, ['verify']);
  return crypto.subtle.verify('Ed25519', key, hexToBytes(c.signature.toLowerCase()), cosignatureSignedBytes(c));
}

// resolveTranslogPins decides which identity keys to hand the verifier. With
// no pins the bundle's own keys are used (trust on first use, reported as
// such). With pins the carried key must match exactly; on a mismatch the first
// pinned key is passed anyway, so the signature check fails closed against the
// user's key instead of silently falling back to TOFU.
export function resolveTranslogPins(bundle, { logPins = [], witnessPins = [] } = {}) {
  const norm = (x) => String(x || '').toLowerCase();
  const carriedLog = norm(bundle?.treeHead?.publicKey);
  const carriedWitness = norm(bundle?.witness?.witnessKey);
  const firstLog = logPins.map(norm)[0] || null;
  const firstWitness = witnessPins.map(norm)[0] || null;
  const logMatched = logPins.length ? logPins.map(norm).includes(carriedLog) : null;
  const witnessMatched = !bundle?.witness || !witnessPins.length ? null : witnessPins.map(norm).includes(carriedWitness);
  return {
    logKey: logPins.length ? (logMatched ? carriedLog : firstLog) : null,
    witnessKey: !bundle?.witness || !witnessPins.length ? null : witnessMatched ? carriedWitness : firstWitness,
    logMatched,
    witnessMatched,
  };
}

// verifyTranslogBundle mirrors translog.VerifyBundle: it proves artifact is the
// leaf at leaf_index in the tree committed by the signed head, and checks the
// witness cosignature when one is present. logKey/witnessKey pin the signers;
// null trusts the key the document carries (integrity only, never identity).
// It returns a structured result instead of throwing so the UI can explain
// exactly which link failed.
export async function verifyTranslogBundle(bundle, artifact, { logKey = null, witnessKey = null, requireWitness = false } = {}) {
  const out = {
    ok: false,
    error: '',
    detail: {
      version: bundle.version,
      anchor: bundle.anchor,
      leafIndex: bundle.leafIndex,
      treeSize: bundle.treeHead.treeSize,
      rootHash: bundle.treeHead.rootHash,
      auditPath: bundle.auditPath,
      treeHeadKey: bundle.treeHead.publicKey,
      treeHeadOk: false,
      logKeyPinned: !!logKey,
      witnessKeyPinned: !!witnessKey,
      inclusionOk: false,
      witness: bundle.witness ? 'invalid' : 'absent',
      witnessKey: bundle.witness?.witnessKey || '',
      trace: [],
    },
  };
  const fail = (error) => {
    out.error = error;
    return out;
  };

  if (bundle.version !== BUNDLE_VERSION) return fail(`unsupported bundle version ${JSON.stringify(bundle.version)}`);
  const artifactDigest = bytesToHex(sha256(artifact));
  if (bundle.anchor.sha256 !== artifactDigest) return fail('bundle anchor does not match the artifact');
  if (bundle.leafIndex < 0 || bundle.treeHead.treeSize <= 0 || bundle.leafIndex >= bundle.treeHead.treeSize) {
    return fail('bundle leaf index is outside the tree');
  }

  const path = [];
  for (const s of bundle.auditPath) {
    const h = tlDecodeHash(s);
    if (!h) return fail('malformed hash in audit path');
    path.push(h);
  }
  const rootHash = tlDecodeHash(bundle.treeHead.rootHash);
  if (!rootHash) return fail('bad root hash in tree head');

  const leaf = rfc6962LeafHash(anchorBytes(bundle.anchor));
  const trace = inclusionTrace(bundle.leafIndex, bundle.treeHead.treeSize, leaf, path, rootHash);
  out.detail.trace = trace.steps;
  out.detail.inclusionOk = trace.ok;
  if (!trace.ok) return fail('inclusion proof does not verify against the signed root');

  out.detail.treeHeadOk = await verifyTreeHead(bundle.treeHead, logKey);
  if (!out.detail.treeHeadOk) return fail(logKey ? 'tree head signature does not verify against the pinned log key' : 'tree head signature does not verify');

  if (bundle.witness) {
    const w = bundle.witness;
    if (w.treeSize !== bundle.treeHead.treeSize || w.rootHash !== bundle.treeHead.rootHash || w.timestamp !== bundle.treeHead.timestamp) {
      return fail('witness cosignature does not cover this tree head');
    }
    if (!(await verifyCosignature(w, witnessKey))) return fail('witness cosignature does not verify');
    out.detail.witness = 'verified';
  } else if (requireWitness) {
    return fail('bundle has no witness cosignature');
  }

  out.ok = true;
  return out;
}

// verifyTranslogBundlePinned is verifyTranslogBundle with trust-on-first-use
// refused: the log key must be pinned, and a witness cosignature must be
// pinned too.
export async function verifyTranslogBundlePinned(bundle, artifact, logKey, witnessKey) {
  if (!logKey) return { ok: false, error: 'unpinned bundle refused: no log key pinned (TOFU proves only self-consistency)' };
  if (bundle.witness && !witnessKey) return { ok: false, error: 'bundle carries a witness cosignature but no witness key is pinned (TOFU refused)' };
  return verifyTranslogBundle(bundle, artifact, { logKey, witnessKey });
}

// parseConsistency normalizes a Consistency document.
export function parseConsistency(v) {
  if (!v || typeof v !== 'object') throw new Error('translog: consistency proof is missing');
  const c = {
    firstSize: Number(v.first_size ?? 0),
    secondSize: Number(v.second_size ?? 0),
    firstRoot: String(v.first_root || ''),
    secondRoot: String(v.second_root || ''),
    proof: Array.isArray(v.proof) ? v.proof.map(String) : [],
  };
  if (!Number.isSafeInteger(c.firstSize) || !Number.isSafeInteger(c.secondSize)) throw new Error('translog: consistency sizes are not integers');
  return c;
}

// verifyConsistencyDocument checks a Consistency document end to end.
export function verifyConsistencyDocument(c) {
  const first = tlDecodeHash(c.firstRoot);
  const second = tlDecodeHash(c.secondRoot);
  if (!first || !second) return false;
  const proof = [];
  for (const s of c.proof) {
    const h = tlDecodeHash(s);
    if (!h) return false;
    proof.push(h);
  }
  return verifyConsistency(c.firstSize, c.secondSize, first, second, proof);
}
