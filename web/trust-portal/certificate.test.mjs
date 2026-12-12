// certificate.test.mjs — unit tests for the JavaScript ss-cert verifier.
//
// Run with:  node --test web/trust-portal/certificate.test.mjs
//
// The fixtures are real certificates produced by internal/certificate's own
// Issue (see web/trust-portal/cert-tools.go); the Go<=>JS payload and verdict
// parity is asserted separately by scripts/verify-cert-parity.sh.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

import { verifyCertificate, signedPayload, documentSHA, parseGoDuration, parseRFC3339Nano } from './certificate.mjs';
import { checkAttachedRevocation, marshalRevocationStatement } from './revocation.mjs';
import {
  parseIssuerStatement, validateIssuerStatement, issuerSignerUsable, issuerKeyUsableAt,
  verifyIssuerChain, issuerDigest, marshalIssuerStatement, pinTrust, lookupTrustAt,
  pinDecision, trusted, earlierTime, verifyIssuerProof,
} from './issuer.mjs';
import {
  rfc6962LeafHash, rfc6962NodeHash, rfc6962Root, rfc6962EmptyRoot,
  verifyInclusion, inclusionTrace, verifyConsistency,
  parseTranslogBundle, verifyTranslogBundle, verifyTranslogBundlePinned,
  parseConsistency, verifyConsistencyDocument,
} from './translog.mjs';
import { utf8, bytesToHex } from '../verifier/vpmp.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const dir = join(here, 'sample', 'certificates');
const load = (name) => JSON.parse(readFileSync(join(dir, name), 'utf8'));

test('a real ss-cert/v3 certificate verifies', async () => {
  const r = await verifyCertificate(load('genuine.json'));
  assert.equal(r.valid, true, JSON.stringify(r.errors));
  assert.match(r.certificateId, /^ss-cert-[0-9a-f]{16}$/);
  assert.equal(r.version, 'ss-cert/v3');
});

test('the canonical signed payload does not depend on findings order', () => {
  // Reordering is a file-level change: the signed bytes must be identical.
  assert.equal(signedPayload(load('genuine.json')), signedPayload(load('reordered.json')));
});

test('tampered certificates fail the check their name states', async () => {
  const cases = [
    ['tampered-signature.json', 'signature'],
    ['tampered-risk.json', 'signature'],
    ['tampered-envelope.json', 'signature'],
    ['tampered-html.json', 'document'],
    ['tampered-seal.json', 'seal'],
  ];
  for (const [name, check] of cases) {
    const r = await verifyCertificate(load(name));
    assert.equal(r.valid, false, `${name} must not verify`);
    assert.ok(r.errors.some((e) => e.name === check), `${name}: expected a ${check} failure, got ${JSON.stringify(r.errors.map((e) => e.name))}`);
  }
});

test('the document hash and duration parsing follow the Go rules', () => {
  const c = load('genuine.json');
  assert.equal(documentSHA(c.html), c.assessment.document_sha);

  assert.equal(parseGoDuration('1h2m3.5s'), 3_723_500_000_000n);
  assert.equal(parseGoDuration('250ms'), 250_000_000n);
  assert.equal(parseGoDuration('1.5us'), 1500n);
  assert.equal(parseGoDuration('12s'), 12_000_000_000n);
  assert.equal(parseGoDuration('bogus'), null);
  assert.equal(parseGoDuration(''), null);
});

test('an attached revocation verifies and applies to its certificate', async () => {
  const c = load('revoked.json');
  assert.equal((await verifyCertificate(c)).valid, true, 'the unsigned revocation field must not break the seal');
  const r = await checkAttachedRevocation(c);
  assert.equal(r.present, true);
  assert.equal(r.revoked, true);
  assert.equal(r.logged, false, 'no transparency bundle was verified');
  assert.equal(r.reason, 'key compromise');
});

test('a revocation for another certificate never applies', async () => {
  const c = load('revoked.json');
  c.certificate_id = 'ss-cert-0000000000000000';
  const r = await checkAttachedRevocation(c);
  assert.equal(r.revoked, false);
  assert.ok(r.checks.some((x) => x.name === 'revocation-binding' && !x.ok));
});

test('a certificate without revocation reports none', async () => {
  const r = await checkAttachedRevocation(load('genuine.json'));
  assert.equal(r.present, false);
  assert.equal(r.revoked, false);
});

test('a signed issuer statement validates and its key windows are enforced', async () => {
  const st = parseIssuerStatement(load('issuer.json'));
  await validateIssuerStatement(st);
  assert.equal(issuerSignerUsable(st), true);

  const at = (s) => {
    const v = parseRFC3339Nano(s);
    assert.notEqual(v, null);
    return v;
  };
  const active = st.keys.find((k) => k.status === 'active');
  const superseded = st.keys.find((k) => k.status === 'superseded');
  const compromised = st.keys.find((k) => k.status === 'compromised');

  assert.equal(issuerKeyUsableAt(st, active.key, at('2026-06-01T00:00:00Z')), true);
  assert.equal(issuerKeyUsableAt(st, active.key, at('2027-06-01T00:00:00Z')), false, 'outside its window');
  assert.equal(issuerKeyUsableAt(st, superseded.key, at('2026-04-01T00:00:00Z')), true, 'before retirement');
  assert.equal(issuerKeyUsableAt(st, superseded.key, at('2026-06-01T00:00:00Z')), false, 'after retirement');
  assert.equal(issuerKeyUsableAt(st, compromised.key, at('2026-06-01T00:00:00Z')), false, 'never usable');
  assert.equal(issuerKeyUsableAt(st, 'aa'.repeat(32), at('2026-06-01T00:00:00Z')), false, 'unknown key');
});

test('an issuer chain verifies and a truncated one is refused', async () => {
  const chain = load('issuer-chain.json').map(parseIssuerStatement);
  await verifyIssuerChain(chain);
  assert.match(issuerDigest(chain[0]), /^[0-9a-f]{64}$/);

  await assert.rejects(() => verifyIssuerChain([chain[0], chain[2]]), /sequence/);

  // Status only moves forward: a compromised key cannot come back as active.
  const regressed = load('issuer-chain.json').map(parseIssuerStatement);
  regressed[2].keys[0].status = 'active';
  await assert.rejects(() => verifyIssuerChain(regressed));
});

test('a tampered issuer statement is refused', async () => {
  const st = parseIssuerStatement(load('issuer.json'));
  st.keys[0].status = 'superseded';
  await assert.rejects(() => validateIssuerStatement(st), /signature/);
});

test('an unsupported version is refused, never guessed', async () => {
  const c = load('genuine.json');
  c.version = 'ss-cert/v1';
  const r = await verifyCertificate(c);
  assert.equal(r.valid, false);
  assert.ok(r.errors.some((e) => e.name === 'version'));
});

/* ------------------------- RFC 6962 Merkle proofs ------------------------- */

const leafHex = (h) => bytesToHex(h);
const pow2 = (n) => {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
};
// Test-local proof generators, written from the RFC 6962 definitions. The
// verifier under test never generates a proof itself, so computing them here
// keeps the test independent of the implementation it checks.
function inclusionPath(m, n, leaves) {
  if (n === 1) return [];
  const k = pow2(n);
  if (m < k) return [...inclusionPath(m, k, leaves.slice(0, k)), rfc6962Root(leaves.slice(k))];
  return [...inclusionPath(m - k, n - k, leaves.slice(k)), rfc6962Root(leaves.slice(0, k))];
}
function consistencySub(m, n, leaves, complete) {
  if (m === n) return complete ? [] : [rfc6962Root(leaves.slice(0, m))];
  const k = pow2(n);
  if (m <= k) return [...consistencySub(m, k, leaves.slice(0, k), complete), rfc6962Root(leaves.slice(k))];
  return [...consistencySub(m - k, n - k, leaves.slice(k), false), rfc6962Root(leaves.slice(0, k))];
}

test('RFC 6962 roots follow the definition', () => {
  assert.equal(leafHex(rfc6962EmptyRoot()), 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
  const leaves = Array.from({ length: 5 }, (_, i) => rfc6962LeafHash(utf8(`leaf-${i}`)));
  assert.equal(leafHex(rfc6962Root([leaves[0]])), leafHex(leaves[0]));
  assert.equal(leafHex(rfc6962Root(leaves.slice(0, 2))), leafHex(rfc6962NodeHash(leaves[0], leaves[1])));
  // 3 leaves: left subtree is the largest power of two below 3.
  assert.equal(leafHex(rfc6962Root(leaves.slice(0, 3))), leafHex(rfc6962NodeHash(rfc6962Root(leaves.slice(0, 2)), leaves[2])));
});

test('every inclusion path verifies and every tampered one fails', () => {
  for (let n = 1; n <= 8; n++) {
    const leaves = Array.from({ length: n }, (_, i) => rfc6962LeafHash(utf8(`leaf-${i}`)));
    const root = rfc6962Root(leaves);
    for (let i = 0; i < n; i++) {
      const path = inclusionPath(i, n, leaves);
      assert.equal(verifyInclusion(i, n, leaves[i], path, root), true, `n=${n} i=${i}`);
      const trace = inclusionTrace(i, n, leaves[i], path, root);
      assert.equal(trace.ok, true);
      assert.equal(trace.steps.length, path.length);
      assert.equal(verifyInclusion(i, n, leaves[i], path.slice(0, -1), root), n === 1, `truncated n=${n} i=${i}`);
      if (path.length) {
        const badPath = path.slice();
        badPath[0] = rfc6962LeafHash(utf8('not a sibling'));
        assert.equal(verifyInclusion(i, n, leaves[i], badPath, root), false, `tampered path n=${n} i=${i}`);
      }
      assert.equal(verifyInclusion(i, n, leaves[i], path, rfc6962LeafHash(utf8('not the root'))), false, `tampered root n=${n} i=${i}`);
      assert.equal(verifyInclusion(i, n, rfc6962LeafHash(utf8('not the leaf')), path, root), false, `tampered leaf n=${n} i=${i}`);
    }
    assert.equal(verifyInclusion(0, 0, leaves[0], [], root), false, 'empty tree has no leaf');
    assert.equal(verifyInclusion(n, n, leaves[0], [], root), false, 'index outside the tree');
  }
});

test('every consistency proof verifies and tampering is rejected', () => {
  for (let n = 1; n <= 8; n++) {
    const leaves = Array.from({ length: n }, (_, i) => rfc6962LeafHash(utf8(`leaf-${i}`)));
    const second = rfc6962Root(leaves);
    for (let m = 0; m <= n; m++) {
      const first = rfc6962Root(leaves.slice(0, m));
      const proof = m === 0 || m === n ? [] : consistencySub(m, n, leaves, true);
      assert.equal(verifyConsistency(m, n, first, second, proof), true, `m=${m} n=${n}`);
      assert.equal(verifyConsistency(m, n, first, second, [...proof, first]), false, `extra element m=${m} n=${n}`);
      assert.equal(verifyConsistency(m, n, first, second, proof.slice(0, -1)), m === 0 ? proof.length === 0 : m === n, `truncated m=${m} n=${n}`);
      // The empty tree is trivially a prefix of anything: with m=0 and an
      // empty proof nothing binds the second root (the Go rule).
      if (m > 0) {
        assert.equal(verifyConsistency(m, n, first, rfc6962Root([...leaves, first]), proof), false, `wrong second root m=${m} n=${n}`);
      }
    }
  }
  // firstSize > secondSize and negative sizes are refused, not guessed.
  assert.equal(verifyConsistency(3, 2, rfc6962EmptyRoot(), rfc6962EmptyRoot(), []), false);
  assert.equal(verifyConsistency(-1, 2, rfc6962EmptyRoot(), rfc6962EmptyRoot(), []), false);
});

/* --------------------------- transparency bundles ------------------------ */

test('a genuine transparency bundle verifies and tampered links fail', async () => {
  const at = async (name) => {
    const proof = load(name);
    const st = parseIssuerStatement(proof.statement);
    const bundle = parseTranslogBundle(proof.bundle);
    return { bundle, artifact: utf8(marshalIssuerStatement(st)), res: await verifyTranslogBundle(bundle, utf8(marshalIssuerStatement(st))) };
  };

  const genuine = await at('translog-issuer.json');
  assert.equal(genuine.res.ok, true, genuine.res.error);
  assert.equal(genuine.res.detail.inclusionOk, true);
  assert.equal(genuine.res.detail.treeHeadOk, true);
  assert.equal(genuine.res.detail.witness, 'verified');
  assert.equal(genuine.res.detail.trace.length, genuine.bundle.auditPath.length);

  const cases = [
    ['translog-wrong-leaf.json', /anchor/],
    ['translog-wrong-root.json', /inclusion/],
    ['translog-truncated.json', /inclusion/],
    ['translog-bad-head.json', /tree head/],
    ['translog-bad-witness.json', /witness/],
  ];
  for (const [name, want] of cases) {
    const r = await at(name);
    assert.equal(r.res.ok, false, `${name} must not verify`);
    assert.match(r.res.error, want, `${name}: ${r.res.error}`);
  }

  // A pinned-key verifier refuses trust-on-first-use, and only accepts the
  // keys it was actually given.
  const g = genuine.bundle;
  assert.equal((await verifyTranslogBundlePinned(g, genuine.artifact, null, null)).ok, false);
  assert.equal((await verifyTranslogBundlePinned(g, genuine.artifact, g.treeHead.publicKey, null)).ok, false, 'witness must be pinned too');
  assert.equal((await verifyTranslogBundlePinned(g, genuine.artifact, g.treeHead.publicKey, g.witness.witnessKey)).ok, true);
  assert.equal((await verifyTranslogBundlePinned(g, genuine.artifact, 'ff'.repeat(32), g.witness.witnessKey)).ok, false);
});

test('the logged revocation bundle is accepted by the revocation checker', async () => {
  const cert = load('revoked.json');
  const proof = load('translog-revocation.json');
  cert.revocation.bundle = proof.bundle;
  const r = await checkAttachedRevocation(cert);
  assert.equal(r.revoked, true);
  assert.equal(r.logged, true);

  // A bundle that does not verify is reported, never counted as a proof.
  const bad = load('translog-bad-witness.json');
  cert.revocation.bundle = bad.bundle;
  const r2 = await checkAttachedRevocation(cert);
  assert.equal(r2.revoked, true, 'the revocation itself is still valid');
  assert.equal(r2.logged, false);
  assert.ok(r2.checks.some((c) => c.name === 'revocation-logged' && !c.ok));
});

test('the Go consistency fixture verifies and its tampered copy fails', () => {
  assert.equal(verifyConsistencyDocument(parseConsistency(load('translog-consistency.json'))), true);
  assert.equal(verifyConsistencyDocument(parseConsistency(load('translog-consistency-bad.json'))), false);
});

/* ------------------------------ trust policy ----------------------------- */

const emptyStore = () => ({ format: 'sift-trust/v1', issuers: [] });
const at = (s) => {
  const v = parseRFC3339Nano(s);
  assert.notEqual(v, null);
  return v;
};

test('PinTrust pins a chain, refuses rollback and replaces its lineage', async () => {
  const chain = load('issuer-chain.json').map(parseIssuerStatement);
  const first = await pinTrust(emptyStore(), chain);
  assert.deepEqual(first.result, { issuer: 'Sift Demo Issuer', sequence: 2n, added: 2, removed: 0 });

  // A prefix is a rollback: refused, and the store is untouched.
  await assert.rejects(() => pinTrust(first.store, chain.slice(0, -1)), /rollback refused/);

  // Re-pinning the same head is idempotent.
  const again = await pinTrust(first.store, chain);
  assert.equal(again.result.removed, 2);
  assert.equal(again.result.added, 2);

  // A fork at the pinned sequence is refused: the pinned statement is not
  // the one this chain has at that index.
  const forked = { format: 'sift-trust/v1', issuers: [{ key: chain[0].keys[0].key, lineage: issuerDigest(chain[0]), sequence: 2, statement: issuerDigest(chain[1]) }] };
  await assert.rejects(() => pinTrust(forked, chain), /fork refused/);
});

test('a superseded trust entry expires at the retirement second, exclusive', async () => {
  const chain = load('issuer-chain.json').map(parseIssuerStatement);
  const { store } = await pinTrust(emptyStore(), chain.slice(0, 2));
  const retired = chain[1].keys[0].key;
  assert.equal(chain[1].keys[0].status, 'superseded');

  assert.equal(lookupTrustAt(store, retired, at('2026-05-31T23:59:59Z'))?.status, 'superseded');
  assert.equal(lookupTrustAt(store, retired, at('2026-06-01T00:00:00Z')), null, 'retirement instant is excluded');
  assert.equal(lookupTrustAt(store, retired, at('2026-06-01T00:00:00.5Z')), null, 'the same second is excluded');

  // A compromised key is never accepted, whatever the instant.
  const head = await pinTrust(emptyStore(), chain);
  const compromised = chain[2].keys[0].key;
  assert.equal(lookupTrustAt(head.store, compromised, at('2026-01-01T00:00:00Z')), null);
});

test('Trusted matches Go exactly, and pinDecision is the fail-closed UI rule', async () => {
  const chain = load('issuer-chain.json').map(parseIssuerStatement);
  assert.equal(trusted(chain, '', ''), true, 'Go treats no configured pin as trusted');
  assert.equal(trusted(chain, issuerDigest(chain[0]), ''), true);
  assert.equal(trusted(chain, '', chain[0].keys[0].key), true);
  assert.equal(trusted(chain, 'ff'.repeat(32), ''), false);
  assert.equal(trusted(chain, '', 'ff'.repeat(32)), false);
  assert.equal(trusted([], '', ''), false);

  // The UI rule: no pin is never trusted.
  assert.equal(pinDecision(emptyStore(), chain).pinned, false);
  assert.equal(pinDecision(emptyStore(), chain).configured, false);

  const pinned = await pinTrust(emptyStore(), chain);
  assert.equal(pinDecision(pinned.store, chain).pinned, true);
  assert.equal(pinDecision(pinned.store, chain).matchedBy, 'lineage');

  // A valid chain that is not the pinned one stays unpinned.
  const shorter = pinDecision(pinned.store, chain.slice(0, 2));
  assert.equal(shorter.pinned, false);
  assert.match(shorter.reason, /rollback or fork/);

  // A hand key pin works, and a compromised key is flagged, not hidden.
  const st = parseIssuerStatement(load('issuer.json'));
  const compromised = st.keys.find((k) => k.status === 'compromised').key;
  const byKey = pinDecision({ format: 'sift-trust/v1', issuers: [{ key: st.keys[0].key }] }, [st]);
  assert.equal(byKey.pinned, true);
  assert.equal(byKey.matchedBy, 'key');
  const byCompromised = pinDecision({ format: 'sift-trust/v1', issuers: [{ key: compromised }] }, [st]);
  assert.equal(byCompromised.pinned, true);
  assert.match(byCompromised.reason, /compromised/);
  assert.equal(trusted([st], '', compromised), true, 'Go pins identity even for a compromised key');
});

test('earlierTime ignores empty and malformed bounds', () => {
  assert.equal(earlierTime('2026-01-01T00:00:00Z', '2026-02-01T00:00:00Z'), '2026-01-01T00:00:00Z');
  assert.equal(earlierTime('2026-02-01T00:00:00Z', '2026-01-01T00:00:00Z'), '2026-01-01T00:00:00Z');
  assert.equal(earlierTime('', '2026-01-01T00:00:00Z'), '2026-01-01T00:00:00Z');
  assert.equal(earlierTime('bogus', ''), '');
});

test('a logged issuer proof verifies and a broken bundle is refused', async () => {
  const ok = await verifyIssuerProof(load('translog-issuer.json'));
  assert.equal(ok.logged, true);
  await assert.rejects(() => verifyIssuerProof(load('translog-wrong-root.json')), /inclusion proof/);
});
