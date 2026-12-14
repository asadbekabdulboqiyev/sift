// battery.test.mjs - the adversarial battery over the 2026-12-13/14
// hardening in the JavaScript port: the detached QR statement, the v5
// seal-template and display-field bindings, and the time-aware trust lookup.
//
// Run with: node --test web/trust-portal/battery.test.mjs

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { evaluateDetached, parseUrlPayload } from './core.mjs';
import { verifyCertificate } from './certificate.mjs';
import { lookupTrustAt } from './issuer.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const dir = join(here, 'sample', 'certificates');
const load = (name) => JSON.parse(readFileSync(join(dir, name), 'utf8'));

test('battery: the detached QR is trusted only through a pinned key', async () => {
  const digest = Buffer.from('11'.repeat(32), 'hex');
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const issuerHex = publicKey.export({ type: 'spki', format: 'der' }).subarray(-32).toString('hex');
  const sig = sign(null, digest, privateKey).toString('hex');
  const det = { digestHex: digest.toString('hex'), sigHex: sig, issuerIDHex: issuerHex.slice(0, 16) };

  const pinned = { format: 'sift-trust/v1', issuers: [{ key: issuerHex, label: 'Battery' }] };
  assert.equal((await evaluateDetached({ ...det, trustStore: pinned })).kind, 'detached-valid');

  const empty = { format: 'sift-trust/v1', issuers: [] };
  assert.equal((await evaluateDetached({ ...det, trustStore: empty })).kind, 'detached-unpinned');

  // Two pinned keys sharing the 8-byte id: refuse to guess.
  const twin = issuerHex.slice(0, 16) + 'ff'.repeat(24);
  const ambiguous = { format: 'sift-trust/v1', issuers: [{ key: issuerHex }, { key: twin }] };
  assert.equal((await evaluateDetached({ ...det, trustStore: ambiguous })).kind, 'detached-invalid');

  // One flipped signature character.
  const bad = (sig[0] === '0' ? '1' : '0') + sig.slice(1);
  assert.equal((await evaluateDetached({ ...det, sigHex: bad, trustStore: pinned })).kind, 'detached-invalid');

  // The legacy 256-hex form still parses (old printed codes never brick).
  const legacy = parseUrlPayload(`#det=${digest.toString('hex')}${sig}${issuerHex}`);
  assert.equal(legacy.source, 'url-detached-compact-legacy');
  assert.equal(legacy.detached.issuerHex, issuerHex);
});

test('battery: v5 seals the seal template and the display fields', async () => {
  const c = load('v5.json');
  assert.equal((await verifyCertificate(c)).valid, true);

  const edited = { ...c, html: c.html.replace('tamper-evident', 'tamper-EVIDENT') };
  assert.notEqual(edited.html, c.html);
  const r = await verifyCertificate(edited);
  assert.equal(r.valid, false);
  assert.ok(r.errors.some((e) => e.name === 'seal-template'), JSON.stringify(r.errors));

  assert.equal((await verifyCertificate({ ...c, verify_url: 'https://evil.example/' })).valid, false);
  assert.equal((await verifyCertificate({ ...c, organization: 'Someone Else' })).valid, false);
});

test('battery: a trust entry is evaluated at the signing time', () => {
  const key = 'ab'.repeat(32);
  const store = {
    format: 'sift-trust/v1',
    issuers: [{ key, label: 'Retired', status: 'superseded', not_after: '2026-06-01T00:00:00Z' }],
  };
  const before = BigInt(Date.parse('2026-05-01T00:00:00Z')) * 1_000_000n;
  const after = BigInt(Date.parse('2026-07-01T00:00:00Z')) * 1_000_000n;
  assert.ok(lookupTrustAt(store, key, before), 'inside the window it is trusted');
  assert.equal(lookupTrustAt(store, key, after), null, 'after retirement it is not');
});
