// security_battery.test.mjs - adversarial pinning of the pure verifier
// primitives: RFC 6962 trees, statement byte encodings, key usability windows,
// trust-store normalization and the exact artifact binding of a revocation.
//
// Run with: node --test web/trust-portal/security_battery.test.mjs

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { utf8 } from '../verifier/vpmp.mjs';
import {
  rfc6962LeafHash,
  rfc6962NodeHash,
  rfc6962EmptyRoot,
  rfc6962Root,
  verifyInclusion,
  verifyConsistency,
  parseTranslogBundle,
} from './translog.mjs';
import {
  ISSUER_VERSION,
  ISSUER_VERSION_V2,
  KEY_ACTIVE,
  KEY_SUPERSEDED,
  KEY_COMPROMISED,
  issuerSignedBytes,
  issuerKeyUsableAt,
  normalizeIssuerKey,
  trustEntries,
  trustStoreDocument,
  trusted,
  issuerDigest,
} from './issuer.mjs';
import { REVOCATION_VERSION, artifactDigest, revocationMatches } from './revocation.mjs';
import { extractFromPdf, extractFromSiftEvidencePdf, pdfPageBindingNote } from './core.mjs';
import { verifyCertificate } from './certificate.mjs';

/* ------------------- independent RFC 6962 reference ---------------------- */

const sha = (b) => new Uint8Array(createHash('sha256').update(b).digest());
const cat = (...parts) => {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
};
const leafRef = (data) => sha(cat(new Uint8Array([0]), data));
const nodeRef = (l, r) => sha(cat(new Uint8Array([1]), l, r));
const largestPow2LessThan = (n) => {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
};
const mthRef = (leaves) => {
  if (leaves.length === 0) return sha(new Uint8Array(0));
  if (leaves.length === 1) return leaves[0];
  const k = largestPow2LessThan(leaves.length);
  return nodeRef(mthRef(leaves.slice(0, k)), mthRef(leaves.slice(k)));
};

/* ----------------------------- the tests -------------------------------- */

test('battery: RFC 6962 hashes match an independent implementation', () => {
  assert.deepEqual(rfc6962EmptyRoot(), sha(new Uint8Array(0)));
  for (const data of ['a', 'b', 'c', 'd', 'e']) {
    assert.deepEqual(rfc6962LeafHash(utf8(data)), leafRef(utf8(data)), `leaf ${data}`);
  }
  const leaves = ['a', 'b', 'c', 'd', 'e'].map((x) => rfc6962LeafHash(utf8(x)));
  for (let n = 0; n <= leaves.length; n++) {
    assert.deepEqual(rfc6962Root(leaves.slice(0, n)), mthRef(leaves.slice(0, n)), `root of ${n} leaves`);
  }
});

test('battery: inclusion proofs accept the real path and reject tampering', () => {
  const [l0, l1, l2, l3] = ['a', 'b', 'c', 'd'].map((x) => rfc6962LeafHash(utf8(x)));
  const n01 = rfc6962NodeHash(l0, l1);
  const n23 = rfc6962NodeHash(l2, l3);
  const root = rfc6962NodeHash(n01, n23);
  const proofs = [
    [l1, n23],
    [l0, n23],
    [l3, n01],
    [l2, n01],
  ];
  for (let i = 0; i < 4; i++) {
    assert.equal(verifyInclusion(i, 4, [l0, l1, l2, l3][i], proofs[i], root), true, `index ${i}`);
  }
  assert.equal(verifyInclusion(0, 4, l0, proofs[1], root), false, 'proof of another index');
  assert.equal(verifyInclusion(0, 4, l0, [l2, n23], root), false, 'flipped sibling');
  assert.equal(verifyInclusion(0, 4, l0, proofs[0], n01), false, 'wrong root');
  assert.equal(verifyInclusion(0, 4, l0, [...proofs[0], l3], root), false, 'extra element');
  assert.equal(verifyInclusion(0, 4, l0, [], root), false, 'missing proof');
  assert.equal(verifyInclusion(-1, 4, l0, proofs[0], root), false, 'negative index');
  assert.equal(verifyInclusion(4, 4, l0, proofs[0], root), false, 'index out of range');

  // Odd size: the last leaf's path is just the root of the complete left tree.
  const l4 = rfc6962LeafHash(utf8('e'));
  const root5 = rfc6962NodeHash(root, l4);
  assert.equal(verifyInclusion(4, 5, l4, [root], root5), true, 'odd tree, last leaf');
  assert.equal(verifyInclusion(4, 5, l4, [n23], root5), false, 'odd tree, wrong sibling');
});

test('battery: consistency proofs pin the old root as a prefix', () => {
  const [l0, l1, l2, l3] = ['a', 'b', 'c', 'd'].map((x) => rfc6962LeafHash(utf8(x)));
  const n01 = rfc6962NodeHash(l0, l1);
  const n23 = rfc6962NodeHash(l2, l3);
  const root4 = rfc6962NodeHash(n01, n23);
  assert.equal(verifyConsistency(2, 4, n01, root4, [n23]), true, 'valid 2 -> 4');
  assert.equal(verifyConsistency(0, 4, new Uint8Array(0), root4, []), true, 'empty old tree');
  assert.equal(verifyConsistency(0, 4, new Uint8Array(0), root4, [n23]), false, 'empty old tree with a proof');
  assert.equal(verifyConsistency(2, 4, n23, root4, [n23]), false, 'old root swapped');
  assert.equal(verifyConsistency(2, 4, n01, n01, [n23]), false, 'new root swapped');
  assert.equal(verifyConsistency(2, 4, n01, root4, []), false, 'missing proof');
  assert.equal(verifyConsistency(2, 4, n01, root4, [n23, n23]), false, 'extra element');
  assert.equal(verifyConsistency(5, 4, n01, root4, [n23]), false, 'first bigger than second');
});

test('battery: parseTranslogBundle refuses non-integral fields', () => {
  assert.throws(() => parseTranslogBundle(null), /bundle is missing/);
  assert.throws(() => parseTranslogBundle({ leaf_index: '1' }), /leaf_index is not an integer/);
  assert.throws(() => parseTranslogBundle({ leaf_index: 1.5 }), /leaf_index is not an integer/);
  assert.throws(() => parseTranslogBundle({ tree_head: { tree_size: true } }), /tree_size is not an integer/);

  const b = parseTranslogBundle({
    version: 'sift-translog-bundle/v1',
    leaf_index: 2,
    tree_head: { tree_size: 7, root_hash: 'ab' },
  });
  assert.equal(b.leafIndex, 2);
  assert.equal(b.treeHead.treeSize, 7);
  assert.deepEqual(b.auditPath, []);
  assert.equal(b.witness, null);

  const w = parseTranslogBundle({
    witness_cosignature: { tree_size: 3, root_hash: 'cd', timestamp: 't', witness_key: 'k', signature: 's' },
  });
  assert.equal(w.witness.treeSize, 3);
  assert.equal(w.treeHead.treeSize, 0);
});

test('battery: v2 issuer bytes are length-prefixed', () => {
  const dec = new TextDecoder();
  const stmt = (over = {}) => ({
    version: ISSUER_VERSION,
    issuer: 'TechCorp',
    sequence: 0n,
    previousHash: '',
    issuedAt: '2026-01-01T00:00:00Z',
    keys: [{ key: 'aa', status: 'active', notBefore: '', notAfter: '', note: '' }],
    signerKey: 'aa',
    ...over,
  });

  assert.equal(
    dec.decode(issuerSignedBytes(stmt())),
    ['sift-issuer/v1', 'TechCorp', '0', '', '2026-01-01T00:00:00Z', 'aa|active|||', 'aa'].join('\n'),
  );

  const v2 = dec.decode(issuerSignedBytes(stmt({ version: ISSUER_VERSION_V2 })));
  assert.ok(v2.startsWith('14:sift-issuer/v2'), v2);
  assert.ok(v2.includes('8:TechCorp'), v2);

  // A delimiter inside a value cannot impersonate another field layout.
  const injected = issuerSignedBytes(stmt({ version: ISSUER_VERSION_V2, issuer: 'a|8:b' }));
  const rearranged = issuerSignedBytes(stmt({ version: ISSUER_VERSION_V2, issuer: 'a', keys: [{ ...stmt().keys[0], status: 'b' }] }));
  assert.notDeepEqual(injected, rearranged);
});

test('battery: issuerKeyUsableAt honors windows and statuses', () => {
  const ns = (s) => BigInt(Date.parse(s)) * 1_000_000n;
  const kA = 'a'.repeat(64);
  const kB = 'b'.repeat(64);
  const kC = 'c'.repeat(64);
  const s = {
    issuedAt: '2026-06-01T00:00:00Z',
    keys: [
      { key: kA, status: KEY_ACTIVE, notBefore: '2026-01-01T00:00:00Z', notAfter: '2026-12-31T00:00:00Z' },
      { key: kB, status: KEY_SUPERSEDED, notBefore: '', notAfter: '' },
      { key: kC, status: KEY_COMPROMISED, notBefore: '', notAfter: '' },
    ],
  };
  assert.equal(issuerKeyUsableAt(s, kA, ns('2026-01-01T00:00:00Z')), true, 'notBefore is inclusive');
  assert.equal(issuerKeyUsableAt(s, kA, ns('2026-12-31T00:00:00Z')), true, 'notAfter is inclusive');
  assert.equal(issuerKeyUsableAt(s, kA, ns('2026-12-31T00:00:01Z')), false, 'after the window');
  assert.equal(issuerKeyUsableAt(s, kA, ns('2025-12-31T23:59:59Z')), false, 'before the window');
  assert.equal(issuerKeyUsableAt(s, kB, ns('2026-05-31T23:59:59Z')), true, 'superseded explains older signatures');
  assert.equal(issuerKeyUsableAt(s, kB, ns('2026-06-01T00:00:00Z')), false, 'superseded at the retirement instant');
  assert.equal(issuerKeyUsableAt(s, kC, ns('2026-01-01T00:00:00Z')), false, 'compromised is never usable');
  assert.equal(issuerKeyUsableAt(s, 'd'.repeat(64), ns('2026-01-01T00:00:00Z')), false, 'unknown key');
});

test('battery: normalizeIssuerKey accepts copied forms only', () => {
  const hex = 'a1'.repeat(32);
  assert.equal(normalizeIssuerKey(hex.toUpperCase()), hex);
  assert.equal(normalizeIssuerKey(' ' + hex.slice(0, 32) + ':' + hex.slice(32) + ' '), hex);
  assert.equal(normalizeIssuerKey(hex.slice(0, 63)), null);
  assert.equal(normalizeIssuerKey(hex + 'a'), null);
  assert.equal(normalizeIssuerKey(hex.slice(0, 32) + '\t' + hex.slice(32)), null, 'tabs are not forgiven');
  assert.equal(normalizeIssuerKey(null), null);
  assert.equal(normalizeIssuerKey('zz'.repeat(32)), null);
});

test('battery: trustEntries drops malformed keys and marks a bad sequence', () => {
  const key = 'a1'.repeat(32);
  const store = {
    format: 'sift-trust/v1',
    issuers: [
      { key, label: 'Bank', sequence: 3, status: 'active', not_before: 'n', not_after: 'm', lineage: 'L', statement: 'S' },
      { key: 'not-a-key', label: 'dropped' },
      { key: 'b2'.repeat(32), sequence: 'garbage' },
      { key: 'c3'.repeat(32), sequence: 0 },
    ],
  };
  const entries = trustEntries(store);
  assert.equal(entries.length, 3);
  assert.equal(entries[0].key, key);
  assert.equal(entries[0].sequence, 3n);
  assert.equal(entries[0].lineage, 'L');
  assert.equal(entries[1].sequenceBad, true, 'a malformed sequence must not read as 0');
  assert.equal(entries[1].sequence, null);
  assert.equal(entries[2].sequence, 0n);

  const doc = trustStoreDocument(entries);
  assert.equal(doc.format, 'sift-trust/v1');
  assert.equal(doc.issuers[0].sequence, 3);
  assert.equal(doc.issuers[2].sequence, undefined, 'a zero sequence is not written');
  assert.equal(trustEntries(doc).length, 3);
  assert.equal(trustEntries(doc)[0].notBefore, 'n');
});

test('battery: trusted() needs the pin to match', () => {
  const key = 'a1'.repeat(64);
  const stmt = {
    version: ISSUER_VERSION,
    issuer: 'TechCorp',
    sequence: 0n,
    previousHash: '',
    issuedAt: '2026-01-01T00:00:00Z',
    keys: [{ key, status: KEY_ACTIVE, notBefore: '', notAfter: '', note: '' }],
    signerKey: key,
    signature: '00',
  };
  assert.equal(trusted([], '', ''), false, 'an empty chain is never trusted');
  assert.equal(trusted([stmt], '', ''), true, 'no pins: self-consistent only');
  assert.equal(trusted([stmt], 'deadbeef', ''), false, 'a wrong digest pin is not trusted');
  assert.equal(trusted([stmt], issuerDigest(stmt), ''), true, 'the digest pin matches');
  assert.equal(trusted([stmt], '', key), true, 'a listed key pin matches');
  assert.equal(trusted([stmt], '', 'b'.repeat(64)), false, 'an unlisted key pin does not');
});

test('battery: revocationMatches binds kind, id and artifact', () => {
  const art = utf8('payload');
  const s = {
    version: REVOCATION_VERSION,
    artifactKind: 'certificate',
    artifactId: 'ss-cert-1',
    artifactSha256: artifactDigest(art),
  };
  assert.equal(revocationMatches(s, 'certificate', 'ss-cert-1', art), null);
  assert.match(revocationMatches(s, 'audit360', 'ss-cert-1', art), /statement is for "certificate"/);
  assert.match(revocationMatches(s, 'certificate', 'ss-cert-2', art), /statement is for "ss-cert-1"/);
  assert.match(revocationMatches(s, 'certificate', 'ss-cert-1', utf8('payloaD')), /does not bind/);
  assert.match(revocationMatches({ ...s, version: 'nope' }, 'certificate', 'ss-cert-1', art), /unsupported version/);

  assert.equal(artifactDigest(art), createHash('sha256').update('payload').digest('hex'));
  assert.equal(artifactDigest('payload'), artifactDigest(art), 'a string and its utf8 bytes agree');
});

test('battery: the ss-cert PDF envelope is extracted and validated', async () => {
  const cert = { version: 'ss-cert/v6', certificate_id: 'ss-cert-1', assessment: { target: 'https://x.test' } };
  const envelope = (obj) => Buffer.from(JSON.stringify(obj)).toString('base64');
  const pdf = (payload, num = 4) =>
    `%PDF-1.4\n1 0 obj\n<< /Type /Catalog /SiftEvidence ${num} 0 R >>\nendobj\n${num} 0 obj\n<< /Length ${payload.length} >>\nstream\n${payload}\nendstream\nendobj\n%%EOF`;

  const good = pdf(envelope({ version: 'sift-cert-pdf/v1', certificate: cert, rendered_sha256: 'ab'.repeat(32) }));
  const got = await extractFromPdf(new Uint8Array(Buffer.from(good, 'latin1')));
  assert.equal(got.source, 'pdf-sift-evidence');
  assert.deepEqual(got.certificate, cert);
  assert.equal(got.renderedSha256, 'ab'.repeat(32));

  // Unknown envelope version, missing certificate, bad base64 and bad JSON are
  // all refusals, never a half-read certificate.
  for (const payload of [
    envelope({ version: 'sift-cert-pdf/v2', certificate: cert }),
    envelope({ version: 'sift-cert-pdf/v1' }),
    '!!!not base64!!!',
    Buffer.from('{').toString('base64'),
  ]) {
    const r = await extractFromPdf(new Uint8Array(Buffer.from(pdf(payload), 'latin1')));
    assert.match(r.error, /no certificate or VPMP attestation/);
  }
});

test('battery: a SiftEvidence reference without its object is refused', () => {
  const text = '%PDF-1.4\n1 0 obj\n<< /SiftEvidence 9 0 R >>\nendobj\n%%EOF';
  assert.equal(extractFromSiftEvidencePdf(text), null);
  assert.equal(extractFromSiftEvidencePdf('no pdf at all'), null);
  assert.equal(extractFromSiftEvidencePdf(null), null);
});

test('battery: the PDF page-binding note states what was not checked', () => {
  const note = pdfPageBindingNote('ab'.repeat(32));
  assert.match(note, /embedded certificate is verified/);
  assert.match(note, /abababababababab/);
  assert.match(note, /Sift certificate cert\.pdf/);
  assert.match(pdfPageBindingNote(''), /no sealed rendering digest/);
  assert.match(pdfPageBindingNote('not-a-digest'), /no sealed rendering digest/);
});

test('battery: v6 seals its template and embedded certificate like Go', async () => {
  const here = dirname(fileURLToPath(import.meta.url));
  const c = JSON.parse(readFileSync(join(here, 'sample', 'certificates', 'v6-institutional.json'), 'utf8'));

  const r = await verifyCertificate(c);
  assert.equal(r.valid, true, JSON.stringify(r.errors));
  const names = r.checks.map((x) => x.name);
  assert.ok(names.includes('seal-template'), names.join(','));
  assert.ok(names.includes('seal-payload'), names.join(','));
  assert.ok(names.includes('institutional'), names.join(','));
  assert.ok(names.includes('merkle-root'), names.join(','));

  // An edit inside the seal's displayed text breaks the signed template hash.
  const edited = { ...c, html: c.html.replace('tamper-evident', 'tamper-EVIDENT') };
  assert.notEqual(edited.html, c.html);
  const er = await verifyCertificate(edited);
  assert.equal(er.valid, false);
  assert.ok(er.errors.some((e) => e.name === 'seal-template'), JSON.stringify(er.errors));

  // Rewriting the embedded certificate (normalized out of the template hash)
  // is caught by the separate payload binding.
  const block = /<script[^>]*id="sift-certificate"[^>]*>([\s\S]*?)<\/script>/.exec(c.html);
  assert.ok(block, 'the v6 fixture has no embedded certificate');
  const inner = JSON.parse(Buffer.from(block[1].trim(), 'base64').toString('utf8'));
  inner.assessment.target = 'https://evil.example/';
  const forgedHtml = c.html.replace(block[1], Buffer.from(JSON.stringify(inner)).toString('base64'));
  const fr = await verifyCertificate({ ...c, html: forgedHtml });
  assert.equal(fr.valid, false);
  assert.ok(fr.errors.some((e) => e.name === 'seal-payload'), JSON.stringify(fr.errors));
});
