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
import { checkAttachedRevocation } from './revocation.mjs';
import { parseIssuerStatement, validateIssuerStatement, issuerSignerUsable, issuerKeyUsableAt, verifyIssuerChain, issuerDigest } from './issuer.mjs';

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
