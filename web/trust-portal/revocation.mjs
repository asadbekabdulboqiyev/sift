// revocation.mjs — independent JavaScript verifier for Sift revocation
// statements (sift-revocation/v1), mirroring internal/revocation.
//
// A revocation is a statement signed by the SAME key that signed the artifact:
// it binds the artifact kind, id and the SHA-256 of its canonical signed
// payload, plus a reason and time. It is decisive offline once the signature
// and the binding check out. An optional transparency-log bundle is verified
// too: when it proves this exact statement was logged, `logged` is true; a
// bundle that does not verify is reported and never counted as a proof.

import { sha256, utf8, bytesToHex, hexToBytes } from '../verifier/vpmp.mjs';
import { signedPayload, goQuote } from './certificate.mjs';
import { parseTranslogBundle, verifyTranslogBundle, verifyTranslogBundlePinned } from './translog.mjs';

export const REVOCATION_VERSION = 'sift-revocation/v1';

// parseRevocationStatement normalizes the signed fields and refuses an
// unknown version: a newer format may bind fields this verifier would ignore.
export function parseRevocationStatement(v) {
  if (!v || typeof v !== 'object') throw new Error('revocation: statement is missing');
  const s = {
    version: String(v.version || ''),
    artifactKind: String(v.artifact_kind || ''),
    artifactId: String(v.artifact_id || ''),
    artifactSha256: String(v.artifact_sha256 || ''),
    reason: String(v.reason || ''),
    revokedAt: String(v.revoked_at || ''),
    issuerKey: String(v.issuer_key || ''),
    signature: String(v.signature || ''),
  };
  if (s.version !== REVOCATION_VERSION) throw new Error(`revocation: unsupported version ${JSON.stringify(s.version)}`);
  return s;
}

// marshalRevocationStatement reproduces Go's json.Marshal of the Statement
// struct: declaration order, omitempty on reason. It is the artifact anchored
// in the transparency log (not the signed bytes).
export function marshalRevocationStatement(s) {
  const parts = [
    `"version":${goQuote(REVOCATION_VERSION)}`,
    `"artifact_kind":${goQuote(s.artifactKind)}`,
    `"artifact_id":${goQuote(s.artifactId)}`,
    `"artifact_sha256":${goQuote(s.artifactSha256)}`,
  ];
  if (s.reason) parts.push(`"reason":${goQuote(s.reason)}`);
  parts.push(`"revoked_at":${goQuote(s.revokedAt)}`, `"issuer_key":${goQuote(s.issuerKey)}`, `"signature":${goQuote(s.signature)}`);
  return `{${parts.join(',')}}`;
}

// revocationSignedBytes is the exact newline-joined string the issuer signs.
// Every decision field is bound, so none can be swapped after signing.
export function revocationSignedBytes(s) {
  return utf8([REVOCATION_VERSION, s.artifactKind, s.artifactId, s.artifactSha256, s.revokedAt, s.reason, s.issuerKey].join('\n'));
}

export function artifactDigest(bytes) {
  return bytesToHex(sha256(bytes instanceof Uint8Array ? bytes : utf8(String(bytes))));
}

export async function verifyRevocationSignature(s) {
  if (!/^[0-9a-f]{64}$/i.test(s.issuerKey)) throw new Error('revocation: malformed issuer key');
  if (!/^[0-9a-f]{128}$/i.test(s.signature)) throw new Error('revocation: malformed signature');
  const key = await crypto.subtle.importKey('raw', hexToBytes(s.issuerKey.toLowerCase()), { name: 'Ed25519' }, false, ['verify']);
  return crypto.subtle.verify('Ed25519', key, hexToBytes(s.signature.toLowerCase()), revocationSignedBytes(s));
}

// revocationMatches returns null when the statement is about exactly this
// artifact, or a human-readable reason when it is not.
export function revocationMatches(s, kind, id, artifactBytes) {
  if (s.version !== REVOCATION_VERSION) return `unsupported version ${JSON.stringify(s.version)}`;
  if (s.artifactKind !== kind) return `statement is for ${JSON.stringify(s.artifactKind)}, not ${JSON.stringify(kind)}`;
  if (s.artifactId !== id) return `statement is for ${JSON.stringify(s.artifactId)}, not ${JSON.stringify(id)}`;
  if (s.artifactSha256 !== artifactDigest(artifactBytes)) return "statement does not bind this artifact's payload";
  return null;
}

// checkAttachedRevocation inspects cert.revocation (attached after issuance, so
// outside the signed payload) and decides whether it is a valid revocation of
// THIS certificate by the issuer that signed it. An invalid or mismatched
// statement never revokes anything: it is reported, not obeyed.
export async function checkAttachedRevocation(cert, { logKey = null, witnessKey = null, requirePinned = false } = {}) {
  const proof = cert?.revocation;
  const out = { present: !!proof, revoked: false, logged: false, reason: '', revokedAt: '', checks: [] };
  if (!proof) return out;

  let s;
  try {
    s = parseRevocationStatement(proof.statement);
    out.checks.push({ name: 'revocation-version', ok: true, detail: `${s.version} statement` });
  } catch (e) {
    out.checks.push({ name: 'revocation-version', ok: false, detail: e.message });
    return out;
  }

  try {
    const ok = await verifyRevocationSignature(s);
    out.checks.push({
      name: 'revocation-signature',
      ok,
      detail: ok ? 'Ed25519 statement signature verifies' : 'statement signature does not verify',
    });
    if (!ok) return out;
  } catch (e) {
    out.checks.push({ name: 'revocation-signature', ok: false, detail: e.message });
    return out;
  }

  let payload;
  try {
    payload = signedPayload(cert);
  } catch (e) {
    out.checks.push({ name: 'revocation-binding', ok: false, detail: `certificate payload unavailable: ${e.message}` });
    return out;
  }
  const mismatch = revocationMatches(s, 'certificate', cert.certificate_id || '', utf8(payload));
  if (mismatch) {
    out.checks.push({ name: 'revocation-binding', ok: false, detail: mismatch });
    return out;
  }
  out.checks.push({ name: 'revocation-binding', ok: true, detail: 'binds this certificate id and signed payload' });

  const sameKey = s.issuerKey.toLowerCase() === String(cert.public_key || '').toLowerCase();
  out.checks.push({
    name: 'revocation-issuer',
    ok: sameKey,
    detail: sameKey ? 'signed by the certificate issuer key' : 'signed by a different key than the certificate issuer',
  });
  if (!sameKey) return out;

  out.revoked = true;
  out.reason = s.reason;
  out.revokedAt = s.revokedAt;

  if (proof.bundle) {
    try {
      const bundle = parseTranslogBundle(proof.bundle);
      const res = requirePinned
        ? await verifyTranslogBundlePinned(bundle, utf8(marshalRevocationStatement(s)), logKey, witnessKey)
        : await verifyTranslogBundle(bundle, utf8(marshalRevocationStatement(s)), { logKey, witnessKey });
      out.bundle = res;
      if (!res.ok) throw new Error(res.error);
      if (bundle.anchor.kind !== 'revocation' || bundle.anchor.id !== s.artifactId) {
        throw new Error('inclusion proof is for a different record');
      }
      out.logged = true;
      out.checks.push({
        name: 'revocation-logged',
        ok: true,
        detail: `logged at leaf ${bundle.leafIndex} of ${bundle.treeHead.treeSize}`,
      });
    } catch (e) {
      out.checks.push({ name: 'revocation-logged', ok: false, detail: `transparency bundle does not verify: ${e.message}` });
    }
  }
  return out;
}
