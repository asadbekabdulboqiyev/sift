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

import { verifyCertificate, signedPayload, documentSHA, parseGoDuration } from './certificate.mjs';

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

test('an unsupported version is refused, never guessed', async () => {
  const c = load('genuine.json');
  c.version = 'ss-cert/v1';
  const r = await verifyCertificate(c);
  assert.equal(r.valid, false);
  assert.ok(r.errors.some((e) => e.name === 'version'));
});
