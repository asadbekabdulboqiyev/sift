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

test('battery: the detached payload parser accepts exactly the documented forms', () => {
  const good = 'ab'.repeat(32) + 'cd'.repeat(64) + 'ef'.repeat(8);
  const current = 'ab'.repeat(32) + 'ef'.repeat(8);
  const cases = [
    ['base64url legacy statement', `#det=${Buffer.from(good, 'hex').toString('base64url')}`, 'detached'],
    ['current signature-free statement', `#det=${Buffer.from(current, 'hex').toString('base64url')}`, 'ref'],
    ['legacy hex', `#det=${good}${'ef'.repeat(24)}`, 'detached'],
    ['short', '#det=abcd', false],
    ['bad base64 length', `#det=${Buffer.from(good, 'hex').toString('base64url').slice(0, 100)}`, false],
  ];
  for (const [name, url, want] of cases) {
    const p = parseUrlPayload(url);
    if (want === 'detached') assert.ok(p.detached, `${name}: ${p.error || 'no detached'}`);
    else if (want === 'ref') assert.ok(p.certificateRef, `${name}: ${p.error || 'no reference'}`);
    else assert.match(p.error, /54 base64url/, name);
  }
  // An empty det is simply not a detached payload (no error to explain).
  assert.equal(parseUrlPayload('#det=').detached, undefined);
});

test('battery: an Ed25519 key id resolves only to a unique pinned key', async () => {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const issuerHex = publicKey.export({ type: 'spki', format: 'der' }).subarray(-32).toString('hex');
  const digest = Buffer.from('42'.repeat(32), 'hex');
  const sig = sign(null, digest, privateKey).toString('hex');
  const store = (...keys) => ({ format: 'sift-trust/v1', issuers: keys.map((key) => ({ key })) });
  const payload = { digestHex: digest.toString('hex'), sigHex: sig, issuerIDHex: issuerHex.slice(0, 16) };
  assert.equal((await evaluateDetached({ ...payload, trustStore: store(issuerHex) })).kind, 'detached-valid');
  assert.equal((await evaluateDetached({ ...payload, trustStore: store() })).kind, 'detached-unpinned');
  assert.equal((await evaluateDetached({ ...payload, trustStore: store(issuerHex, issuerHex.slice(0, 16) + '00'.repeat(24)) })).kind, 'detached-invalid');
  // A key id alone cannot verify: the full key must come from the store.
  assert.equal((await evaluateDetached({ digestHex: payload.digestHex, sigHex: sig, issuerIDHex: 'ff'.repeat(8), trustStore: store(issuerHex) })).kind, 'detached-unpinned');
});

test('battery: v5 refuses each kind of seal edit', async () => {
  const c = load('v5.json');
  const edits = [
    ['stamp', (h) => h.replace('tamper-evident', 'tamper-EVIDENT')],
    ['added text', (h) => h.replace('<div class="stamp">', '<div class="stamp">FAKE ')[0] ? h.replace('<div class="stamp">', '<div class="stamp">FAKE ') : h],
  ];
  for (const [name, edit] of edits) {
    const html = edit(c.html);
    assert.notEqual(html, c.html, name);
    const r = await verifyCertificate({ ...c, html });
    assert.equal(r.valid, false, name);
    assert.ok(r.errors.some((e) => e.name === 'seal-template'), `${name}: ${JSON.stringify(r.errors)}`);
  }
  // The QR lives outside the template on purpose: it carries the signature.
  const qrEdit = c.html.replace(/alt="Verification QR"/, 'alt="Verification QR" data-x="1"');
  assert.equal((await verifyCertificate({ ...c, html: qrEdit })).valid, true);
});
