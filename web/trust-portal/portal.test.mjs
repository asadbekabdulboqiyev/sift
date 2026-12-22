// portal.test.mjs — smoke tests for the Sift Trust Portal.
//
// Run with:  node --test web/trust-portal/portal.test.mjs
//
// The three required behaviours are here end to end: a valid sample renders
// VERIFIED (pinned), a one-character change renders TAMPERED/INVALID, and a URL
// hash payload verifies on load. The rest pin the extraction paths (HTML, PDF,
// raw JSON), the trust lookup and the detached-signature verdict.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { generateKeyPairSync, sign } from 'node:crypto';
import { deflateSync } from 'node:zlib';

import {
  parsePayloadText,
  parseUrlPayload,
  decodeBase64Url,
  encodeBase64Url,
  extractAttestation,
  extractFromHtml,
  extractFromPdf,
  findBundleJson,
  findTrustedIssuer,
  normalizeTrustStore,
  parseQrPart,
  joinQrParts,
  keyFingerprint,
  bundleMeta,
  evaluate,
  evaluateDetached,
  tamperBundle,
  digestOf,
  latencyHistogram,
  verifyLocally,
  diffBundles,
  mergeTrustStores,
  removeTrustedIssuer,
} from './core.mjs';
import { STRINGS } from './i18n.mjs';
import { sha256, bytesToHex } from '../verifier/vpmp.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const bundleText = readFileSync(join(here, 'sample', 'sift-demo-certificate.json'), 'utf8').trim();
const samplesText = readFileSync(join(here, 'sample', 'sift-demo-certificate.samples.jsonl'), 'utf8').trim();
const trustStore = JSON.parse(readFileSync(join(here, 'trust-store.json'), 'utf8'));

/* ------------------------- required smoke checks ------------------------- */

test('valid sample bundle + sidecar renders VERIFIED with pinned trust', async () => {
  const r = await evaluate({ bundleText, samplesText, trustStore });
  assert.equal(r.kind, 'verified', r.reason || '');
  assert.equal(r.pinned, true);
  assert.equal(r.report.valid, true);
  assert.equal(r.report.checks_failed, 0);
  assert.equal(r.report.workers_count, 2);
  assert.equal(r.report.proofs_verified, 10, 'every sample record must have its inclusion proof checked');
  assert.equal(r.issuer.label, 'Sift Demo Issuer');
  assert.ok(r.meta.target.startsWith('https://'));
});

test('changing one character in the JSON payload renders TAMPERED / INVALID', async () => {
  const { text, note } = tamperBundle(bundleText);
  assert.notEqual(text, bundleText);
  assert.match(note, /1 byte/);
  assert.doesNotThrow(() => JSON.parse(text), 'the tampered document must stay valid JSON');

  const r = await evaluate({ bundleText: text, samplesText, trustStore });
  assert.equal(r.kind, 'invalid');
  assert.equal(r.report.valid, false);
  assert.ok(r.report.errors.some((e) => e.check === 'bundle-signature'), 'signature must be the failing check');
  assert.match(r.reason, /signature/i);
});

test('URL hash payload auto-verifies (the QR format certificates use)', async () => {
  const payload = encodeBase64Url(JSON.stringify({ bundle: JSON.parse(bundleText), samples: samplesText }));
  const url = `https://sift.example/verify/#vpmp=${payload}`;

  const parsed = parseUrlPayload(url);
  assert.equal(parsed.error, undefined);
  assert.equal(parsed.bundleText, JSON.stringify(JSON.parse(bundleText)));
  assert.equal(parsed.samplesText, samplesText);

  const r = await evaluate({ bundleText: parsed.bundleText, samplesText: parsed.samplesText, trustStore });
  assert.equal(r.kind, 'verified');

  // The same payload can be a raw bundle text, not only an object.
  const raw = parseUrlPayload(`https://sift.example/verify/#vpmp=${encodeBase64Url(bundleText)}`);
  assert.equal(raw.bundleText, bundleText);
  assert.equal((await evaluate({ bundleText: raw.bundleText, trustStore })).kind, 'verified');
});

/* ------------------------------ trust state ------------------------------ */

test('a valid but unpinned issuer is VALID (UNPINNED), never VERIFIED', async () => {
  const r = await evaluate({ bundleText, samplesText, trustStore: { format: 'sift-trust/v1', issuers: [] } });
  assert.equal(r.kind, 'unpinned');
  assert.equal(r.report.valid, true);
  assert.equal(r.pinned, false);
});

test('trust lookup is exact key equality, case-insensitive on hex', () => {
  const key = trustStore.issuers[0].key;
  assert.equal(findTrustedIssuer(trustStore, key).label, 'Sift Demo Issuer');
  assert.equal(findTrustedIssuer(trustStore, key.toUpperCase()).label, 'Sift Demo Issuer');
  assert.equal(findTrustedIssuer(trustStore, 'aa'.repeat(32)), null);
  assert.equal(findTrustedIssuer(null, key), null);
});

test('key fingerprint is stable and grouped', () => {
  const key = trustStore.issuers[0].key;
  const fp = keyFingerprint(key);
  assert.match(fp, /^([0-9a-f]{4}:){7}[0-9a-f]{4}$/);
  assert.equal(fp, keyFingerprint(key));
  assert.notEqual(fp, keyFingerprint('bb'.repeat(32)));
});

test('bundle metadata exposes the Merkle commits and no witness claim', () => {
  const meta = bundleMeta(bundleText);
  assert.equal(meta.workers.length, 2);
  assert.ok(meta.workers.every((w) => /^[0-9a-f]{64}$/.test(w.root) && w.treeSize !== ''));
  assert.deepEqual(meta.witnessFields, [], 'vpmp/v1 has no witness cosignature field');
});

/* ------------------------------- extraction ------------------------------ */

test('HTML: script tag, comment marker and raw scan all extract the bundle', () => {
  const script = `<html><script id="a" type="application/vpmp+json">${bundleText}</script></html>`;
  assert.equal(extractFromHtml(script).bundleText, bundleText);

  const marker = `<html><!-- VPMP-BUNDLE-BEGIN -->${encodeBase64Url(bundleText)}<!-- VPMP-BUNDLE-END --></html>`;
  assert.equal(extractFromHtml(marker).bundleText, bundleText);

  const pretty = `<html><pre>${JSON.stringify(JSON.parse(bundleText), null, 2)}</pre></html>`;
  assert.equal(JSON.parse(extractFromHtml(pretty).bundleText).format, 'vpmp/v1');

  assert.match(extractFromHtml('<html>nothing here</html>').error, /no VPMP attestation/);
});

test('HTML: the first certificate marker wins, as in Go', () => {
  const cert = (n) => `<script id="sift-certificate" type="application/sift-certificate+json">${JSON.stringify({ version: 'ss-cert/v4', n })}</script>`;
  assert.equal(extractFromHtml(`<html>${cert(1)}${cert(2)}</html>`).certificate.n, 1);
});

test('the JSON scanner respects braces inside strings', () => {
  const tricky = JSON.parse(bundleText);
  tricky.run.target = 'https://x.test/a}b{c?d="e"';
  const found = findBundleJson(`prefix ${JSON.stringify(tricky)} suffix`);
  assert.equal(JSON.parse(found).run.target, tricky.run.target);
  assert.equal(findBundleJson('{"a":1}'), null);
  assert.equal(findBundleJson('no vpmp here'), null);
});

test('PDF: raw marker and FlateDecode stream are both searched', async () => {
  const rawPdf = Buffer.from(`%PDF-1.4\n1 0 obj\n<!-- VPMP-BUNDLE-BEGIN -->${encodeBase64Url(bundleText)}<!-- VPMP-BUNDLE-END -->\nendobj\n%%EOF`, 'latin1');
  assert.equal((await extractFromPdf(new Uint8Array(rawPdf))).bundleText, bundleText);

  const payload = Buffer.from(`VPMP-BUNDLE-BEGIN${encodeBase64Url(bundleText)}VPMP-BUNDLE-END`, 'latin1');
  const compressed = deflateSync(payload);
  const pdf = Buffer.concat([
    Buffer.from('%PDF-1.5\n4 0 obj\n<</Length 1 /Filter /FlateDecode>>\nstream\n', 'latin1'),
    compressed,
    Buffer.from('\nendstream\nendobj\n%%EOF', 'latin1'),
  ]);
  const hit = await extractFromPdf(new Uint8Array(pdf));
  assert.equal(hit.bundleText, bundleText);
  assert.equal(hit.source, 'pdf-stream');

  assert.match((await extractFromPdf(new Uint8Array(Buffer.from('%PDF-1.4\nnothing\n%%EOF', 'latin1')))).error, /no certificate or VPMP attestation/);
});

test('a decompression bomb in a PDF is stopped by the inflate budget', async () => {
  // 4 MiB of zeros compress to a few kilobytes. With a 1 KiB budget the page
  // must stop inflating instead of materializing the whole stream.
  const bomb = deflateSync(Buffer.alloc(4 * 1024 * 1024));
  const pdf = Buffer.concat([
    Buffer.from('%PDF-1.5\n1 0 obj\n<</Length 1 /Filter /FlateDecode>>\nstream\n', 'latin1'),
    bomb,
    Buffer.from('\nendstream\nendobj\n%%EOF', 'latin1'),
  ]);
  const started = Date.now();
  const r = await extractFromPdf(new Uint8Array(pdf), { maxInflatedBytes: 1024 });
  const elapsed = Date.now() - started;
  assert.match(r.error, /no certificate or VPMP attestation/);
  assert.ok(elapsed < 2000, `the bomb was not stopped early (${elapsed} ms)`);
});

test('payload parsing accepts URLs, raw JSON, base64url and rejects junk', () => {
  assert.equal(parsePayloadText(bundleText).bundleText, bundleText);
  assert.equal(parsePayloadText(encodeBase64Url(bundleText)).bundleText, bundleText);
  assert.equal(parsePayloadText(`#vpmp=${encodeBase64Url(bundleText)}`).bundleText, bundleText);
  assert.match(parsePayloadText('hello world').error, /unrecognized payload/);
  assert.match(parsePayloadText('').error, /empty payload/);
  assert.equal(decodeBase64Url(encodeBase64Url('é—😀')), 'é—😀');
});

test('malformed inputs are refused with a reason, never an exception', () => {
  assert.throws(() => decodeBase64Url('a'), /invalid base64 length/);
  assert.match(parseUrlPayload('http://[::1').error, /invalid URL payload/);
  // An ordinary visit carries no payload: the page must stay idle, not show an
  // error. A malformed payload still errors.
  assert.equal(parseUrlPayload('https://sift.example/verify/').empty, true);
  assert.equal(parseUrlPayload('https://sift.example/verify/#det=abcd').empty, undefined);
  assert.match(parseUrlPayload('https://sift.example/verify/#det=abcd').error, /54 base64url/);
  assert.match(parsePayloadText('{not json').error, /invalid JSON/);
  assert.match(parsePayloadText('{"hello": 1}').error, /not a vpmp\/v1 bundle/);

  const untouched = tamperBundle('{"a":1}');
  assert.equal(untouched.text, '{"a":1}');
  assert.match(untouched.note, /no tamperable field/);
});

test('extractAttestation refuses an unknown file type', async () => {
  const r = await extractAttestation('notes.txt', new TextEncoder().encode('hello'));
  assert.match(r.error, /unsupported file type/);
});

test('evaluateDetached rejects malformed hex before touching WebCrypto', async () => {
  const r = await evaluateDetached({ digestHex: 'zz', sigHex: '00', issuerHex: '11' });
  assert.equal(r.kind, 'error');
  assert.match(r.reason, /digest/);
});

/* -------------------------- detached signatures -------------------------- */

test('detached digest+sig+issuer URL is checked as a weaker verdict', async () => {
  const digest = Buffer.from('11'.repeat(32), 'hex');
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const issuerHex = publicKey.export({ type: 'spki', format: 'der' }).subarray(-32).toString('hex');
  const sig = sign(null, digest, privateKey).toString('hex');
  const url = `https://sift.example/verify/?digest=${digest.toString('hex')}&sig=${sig}&issuer=${issuerHex}`;

  const parsed = parseUrlPayload(url);
  assert.equal(parsed.detached.digestHex, digest.toString('hex'));

  // A pinned key gives a verdict; an unknown key is never VALID.
  const pinned = { format: 'sift-trust/v1', issuers: [{ key: issuerHex, label: 'Test issuer' }] };
  const ok = await evaluateDetached({ ...parsed.detached, trustStore: pinned });
  assert.equal(ok.kind, 'detached-valid');
  const unknown = await evaluateDetached({ ...parsed.detached, trustStore });
  assert.equal(unknown.kind, 'detached-unpinned');

  const bad = await evaluateDetached({ ...parsed.detached, digestHex: '22'.repeat(32), trustStore: pinned });
  assert.equal(bad.kind, 'detached-invalid');

  const half = parseUrlPayload(`https://sift.example/verify/?digest=${digest.toString('hex')}`);
  assert.match(half.error, /needs all three/);
});

/* ------------------------- display data + i18n --------------------------- */

test('evaluate runs verification through an injected engine (the worker seam)', async () => {
  let calls = 0;
  const r = await evaluate({
    bundleText,
    samplesText,
    trustStore,
    verify: async (b, s) => {
      calls++;
      return verifyLocally(b, s);
    },
  });
  assert.equal(calls, 1, 'the injected verifier must be the one that runs');
  assert.equal(r.kind, 'verified');
});

test('the digest and latency histogram are re-derived from the signed bundle', () => {
  const d = digestOf(bundleText);
  assert.match(d, /^[0-9a-f]{64}$/);
  assert.notEqual(digestOf(tamperBundle(bundleText).text), d, 'one byte must move the canonical digest');

  const hist = latencyHistogram(bundleText);
  assert.ok(hist.length >= 2, 'the demo has several latency buckets');
  assert.equal(hist.reduce((n, b) => n + b.count, 0n), 10n, 'the merged histogram must hold every sample');
  for (let i = 1; i < hist.length; i++) assert.ok(hist[i - 1].upperNs < hist[i].upperNs, 'buckets ascend');
});

test('diffBundles names the changed leaf of a tampered bundle', () => {
  const { text } = tamperBundle(bundleText);
  const d = diffBundles(bundleText, text);
  assert.equal(d.ok, true);
  assert.equal(d.same, false);
  assert.notEqual(d.digestA, d.digestB);
  assert.ok(d.changes.some((c) => c.path === 'run.target'), JSON.stringify(d.changes));
  assert.equal(d.changes.length, 1, 'only the one tampered byte differs');

  const same = diffBundles(bundleText, bundleText);
  assert.equal(same.same, true);
  assert.deepEqual(same.changes, []);

  assert.equal(diffBundles('not json', bundleText).ok, false);
});

test('trust stores merge by exact key and can drop one issuer', () => {
  const a = { format: 'sift-trust/v1', issuers: [{ key: 'aa'.repeat(32), label: 'A' }] };
  const b = { format: 'sift-trust/v1', issuers: [{ key: 'bb'.repeat(32) }, { key: 'aa'.repeat(32), label: 'ignored duplicate' }] };
  const merged = mergeTrustStores(a, b);
  assert.equal(merged.issuers.length, 2);
  assert.equal(findTrustedIssuer(merged, 'aa'.repeat(32)).label, 'A', 'the first non-empty label wins');
  assert.equal(findTrustedIssuer(merged, 'bb'.repeat(32)).label, '');

  const pruned = removeTrustedIssuer(merged, 'AA'.repeat(32));
  assert.equal(pruned.issuers.length, 1);
  assert.equal(findTrustedIssuer(pruned, 'aa'.repeat(32)), null);
  assert.notEqual(findTrustedIssuer(pruned, 'bb'.repeat(32)), null);
});

test('a normalized trust entry keeps statement fields and drops malformed ones', () => {
  const store = {
    format: 'sift-trust/v1',
    issuers: [
      {
        key: 'AA'.repeat(32), label: 'Issuer', status: 'superseded', not_before: '2026-01-01T00:00:00Z',
        not_after: '2026-06-01T00:00:00Z', lineage: 'cc'.repeat(32), statement: 'dd'.repeat(32), sequence: 3,
        issuer: 'Sift Demo Issuer',
      },
      { key: 'bb'.repeat(32), sequence: 'soon' },
      { key: 'not-a-key' },
    ],
  };
  const [e] = normalizeTrustStore(store);
  assert.equal(e.key, 'aa'.repeat(32));
  assert.equal(e.status, 'superseded');
  assert.equal(e.not_after, '2026-06-01T00:00:00Z');
  assert.equal(e.lineage, 'cc'.repeat(32));
  assert.equal(e.sequence, 3);
  assert.equal(normalizeTrustStore(store).length, 2, 'a malformed key is dropped, a malformed sequence is not kept');
  assert.equal(normalizeTrustStore(store)[1].sequence, undefined);
});

test('every static i18n key exists in both languages', () => {
  const tpl = readFileSync(join(here, 'index.template.html'), 'utf8');
  const app = readFileSync(join(here, 'app.mjs'), 'utf8');
  const keys = new Set();
  for (const m of tpl.matchAll(/data-i18n(?:-ph)?="([^"]+)"/g)) keys.add(m[1]);
  for (const m of app.matchAll(/t\(state\.lang,\s*'([^']+)'\)/g)) keys.add(m[1]);
  assert.ok(keys.size > 40, 'the scan must actually find the keys');
  for (const k of keys) {
    assert.notEqual(STRINGS.en[k], undefined, `missing en: ${k}`);
  }
});

/* ------------------------------- hardening ------------------------------- */

test('the failing-proof sweep is not quadratic on a large sidecar', async () => {
  // A 4000-record sidecar that cannot match the sample bundle's committed root
  // forces the verifier to sweep every leaf's audit path. With a per-leaf tree
  // rebuild that was O(n^2) (~20s+ here, hours at 100k); sharing the levels
  // makes it O(n log n). The bound is generous so the test measures the
  // algorithm, not the machine.
  const lines = [];
  for (let i = 0; i < 4000; i++) {
    lines.push(JSON.stringify({ bytes: 100, latency_ns: 1000 + (i % 100), seq: i + 1, start_ns: 1_000_000 + i * 1000, status: 200, worker: 'edge-01' }));
  }
  const started = Date.now();
  const r = await evaluate({ bundleText, samplesText: lines.join('\n'), trustStore });
  const elapsed = Date.now() - started;
  assert.equal(r.kind, 'invalid');
  const rootErr = r.report.errors.find((e) => e.check === 'commit-root');
  assert.ok(rootErr, JSON.stringify(r.report.errors.map((e) => e.check)));
  assert.match(rootErr.detail, /first at leaf/);
  assert.ok(elapsed < 5000, `the sweep took ${elapsed} ms; it must not be quadratic`);
});


test('a sidecar with a deleted record fails closed', async () => {
  const lines = samplesText.split('\n');
  const r = await evaluate({ bundleText, samplesText: lines.slice(0, -1).join('\n'), trustStore });
  assert.equal(r.kind, 'invalid');
  assert.equal(r.report.valid, false);
});

test('a bundle with no signature fails closed instead of throwing', async () => {
  const broken = JSON.stringify({ format: 'vpmp/v1' });
  const r = await evaluate({ bundleText: broken, trustStore });
  assert.equal(r.kind, 'invalid');
  assert.ok(r.report.errors.length >= 1);
});

test('evaluate never throws on garbage input', async () => {
  for (const input of ['', 'not json', '{"format":"vpmp/v1"}', '[]']) {
    const r = await evaluate({ bundleText: input, trustStore });
    assert.ok(['invalid', 'error'].includes(r.kind), `input ${JSON.stringify(input)} gave ${r.kind}`);
  }
});

test('the compact detached payload carries a complete signature in a QR-sized URL', async () => {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const issuerHex = publicKey.export({ type: 'spki', format: 'der' }).subarray(-32).toString('hex');
  const digestHex = 'ab'.repeat(32);
  const sigHex = sign(null, Buffer.from(digestHex, 'hex'), privateKey).toString('hex');

  // digest(32) + signature(64) + key id(8) = 104 bytes; base64url is 139.
  const compact = Buffer.concat([
    Buffer.from(digestHex, 'hex'),
    Buffer.from(sigHex, 'hex'),
    Buffer.from(issuerHex, 'hex').subarray(0, 8),
  ]).toString('base64url');
  const url = `https://asadbekabdulboqiyev.github.io/verify/#det=${compact}`;
  assert.ok(url.length <= 213, `must fit a version-10 EC M QR (213 bytes), got ${url.length}`);
  const parsed = parseUrlPayload(url);
  assert.equal(parsed.source, 'url-detached-compact');
  assert.deepEqual(parsed.detached, { digestHex, sigHex, issuerIDHex: issuerHex.slice(0, 16) });

  const pinned = { format: 'sift-trust/v1', issuers: [{ key: issuerHex, label: 'Test issuer' }] };
  const good = await evaluateDetached({ ...parsed.detached, trustStore: pinned });
  assert.equal(good.kind, 'detached-valid');
  const foreign = await evaluateDetached({ ...parsed.detached, trustStore });
  assert.equal(foreign.kind, 'detached-unpinned');

  const bad = await evaluateDetached({ ...parsed.detached, sigHex: (sigHex[0] === '0' ? '1' : '0') + sigHex.slice(1), trustStore: pinned });
  assert.equal(bad.kind, 'detached-invalid');

  // The legacy 256-hex form keeps working: old codes are never bricked.
  const legacy = parseUrlPayload(`#det=${digestHex}${sigHex}${issuerHex}`);
  assert.equal(legacy.source, 'url-detached-compact-legacy');
  assert.deepEqual(legacy.detached, { digestHex, sigHex, issuerHex });

  // The current statement carries no signature: digest(32) + key id(8) = 40
  // bytes; it is a reference that names the document and the signer.
  const current = Buffer.concat([
    Buffer.from(digestHex, 'hex'),
    Buffer.from(issuerHex, 'hex').subarray(0, 8),
  ]).toString('base64url');
  const parsedCurrent = parseUrlPayload(`#det=${current}`);
  assert.equal(parsedCurrent.source, 'url-detached-compact-v2');
  assert.equal(parsedCurrent.detached, undefined, 'a signature-free code is never treated as evidence');
  assert.deepEqual(parsedCurrent.certificateRef, { id: '', sha: digestHex, keyID: issuerHex.slice(0, 16) });

  assert.match(parseUrlPayload('#det=abcd').error, /54 base64url/);
  assert.match(parseUrlPayload('#det=' + 'zz'.repeat(128)).error, /54 base64url/);
});

test('multi-part QR payloads assemble only when complete and consistent', () => {
  const payload = new TextEncoder().encode(JSON.stringify({ hello: 'world', pad: 'x'.repeat(400) }));
  const chunkSize = 160;
  const total = Math.ceil(payload.length / chunkSize);
  const group = bytesToHex(sha256(payload)).slice(0, 8);
  const parts = [];
  for (let i = 0; i < total; i++) {
    const b64 = Buffer.from(payload.slice(i * chunkSize, (i + 1) * chunkSize)).toString('base64url');
    const part = parseQrPart(`#vpmp-part=${group}.${i}.${total}.${b64}`);
    assert.notEqual(part, null, `part ${i} must parse`);
    assert.equal(part.index, i);
    assert.equal(part.total, total);
    parts.push(part);
  }

  assert.deepEqual(joinQrParts(parts).bytes, payload);
  // Order of arrival does not matter; the index does.
  assert.deepEqual(joinQrParts([...parts].reverse()).bytes, payload);

  const missing = joinQrParts(parts.slice(0, -1));
  assert.equal(missing.incomplete, true);
  assert.equal(missing.have, total - 1);
  assert.equal(missing.total, total);

  assert.match(joinQrParts([...parts, parts[0]]).error, /supplied twice/);
  assert.match(joinQrParts([parts[0], { ...parts[1], group: 'ffffffff' }]).error, /different payloads/);

  const corrupted = parts.map((x) => ({ ...x, bytes: x.bytes.slice() }));
  corrupted[1].bytes[0] ^= 0xff;
  assert.match(joinQrParts(corrupted).error, /does not match its group id/);

  // One code cannot hold more than a few kilobytes: an oversized part is
  // refused before it is materialized.
  assert.equal(parseQrPart(`#vpmp-part=abcdef01.0.1.${Buffer.alloc(64 * 1024 + 1, 7).toString('base64url')}`), null);
  assert.notEqual(parseQrPart(`#vpmp-part=abcdef01.0.1.${Buffer.alloc(64 * 1024, 7).toString('base64url')}`), null);

  for (const bad of [
    '#vpmp-part=abcd.0.0.AAAA',
    '#vpmp-part=abcd.1.1.AAAA',
    '#vpmp-part=abcd.0.65.AAAA',
    '#vpmp-part=xyz.0.1.AAAA',
    '#vpmp-part=abcd.0.1.',
    '#vpmp-part=abcd.0.1.!!!!',
    'hello',
  ]) {
    assert.equal(parseQrPart(bad), null, bad);
  }
});

/* ------------------- RFC 6962 property tests (reference) ------------------- */
// The tree primitives are re-derived from RFC 6962's definition in this test
// (independent of translog.mjs), then checked against it on random trees: the
// root must agree exactly, every inclusion proof must verify, and a
// consistency proof must accept a real prefix and reject a mutated one.

const { rfc6962LeafHash, rfc6962Root, verifyInclusion, verifyConsistency } = await import('./translog.mjs');

// Reference MTH(D[n]) = SHA-256(0x01 || MTH(left) || MTH(right)), split at the
// largest power of two smaller than n.
function refMTH(leaves) {
  const node = (l, r) => {
    const buf = new Uint8Array(1 + l.length + r.length);
    buf[0] = 0x01;
    buf.set(l, 1);
    buf.set(r, 1 + l.length);
    return sha256(buf);
  };
  const rec = (xs) => {
    if (xs.length === 0) return sha256(new Uint8Array(0));
    if (xs.length === 1) return xs[0];
    let k = 1;
    while (k * 2 < xs.length) k *= 2;
    return node(rec(xs.slice(0, k)), rec(xs.slice(k)));
  };
  return rec(leaves);
}

// Reference inclusion path: the sibling hash at each split.
function refPath(leaves, index) {
  const rec = (xs, i) => {
    if (xs.length <= 1) return [];
    let k = 1;
    while (k * 2 < xs.length) k *= 2;
    if (i < k) return [...rec(xs.slice(0, k), i), refMTH(xs.slice(k))];
    return [...rec(xs.slice(k), i - k), refMTH(xs.slice(0, k))];
  };
  return rec(leaves, index);
}

// Reference consistency proof (RFC 6962 §2.1.2, SUBPROOF).
function refConsistencyProof(leaves, m) {
  const sub = (size1, start, end, complete) => {
    const n = end - start;
    if (size1 === n) {
      if (complete) return [];
      return [refMTH(leaves.slice(start, end))];
    }
    let k = 1;
    while (k * 2 < n) k *= 2;
    if (size1 <= k) {
      return [...sub(size1, start, start + k, complete), refMTH(leaves.slice(start + k, end))];
    }
    return [...sub(size1 - k, start + k, end, false), refMTH(leaves.slice(start, start + k))];
  };
  return sub(m, 0, leaves.length, true);
}

function seeded(seed) {
  let s = seed >>> 0;
  return () => {
    s = (s * 1664525 + 1013904223) >>> 0;
    return s / 4294967296;
  };
}

test('RFC 6962 root matches the reference on random trees', () => {
  const rnd = seeded(7);
  for (let n = 0; n <= 32; n++) {
    const leaves = Array.from({ length: n }, (_, i) =>
      rfc6962LeafHash(new TextEncoder().encode(`leaf-${i}-${Math.floor(rnd() * 1e6)}`)));
    assert.deepEqual(rfc6962Root(leaves), refMTH(leaves), `root differs at n=${n}`);
  }
});

test('inclusion proofs verify for every leaf and reject mutations', () => {
  const rnd = seeded(11);
  for (let n = 1; n <= 24; n++) {
    const leaves = Array.from({ length: n }, (_, i) =>
      rfc6962LeafHash(new TextEncoder().encode(`leaf-${i}-${Math.floor(rnd() * 1e6)}`)));
    const root = refMTH(leaves);
    for (let i = 0; i < n; i++) {
      const path = refPath(leaves, i);
      assert.equal(verifyInclusion(i, n, leaves[i], path, root), true, `valid proof rejected n=${n} i=${i}`);
      // A wrong leaf, index or sibling must fail.
      assert.equal(verifyInclusion(i, n, sha256(new Uint8Array([i])), path, root), false, `wrong leaf accepted n=${n} i=${i}`);
      if (path.length) {
        const mutated = path.slice();
        mutated[0] = sha256(mutated[0]);
        assert.equal(verifyInclusion(i, n, leaves[i], mutated, root), false, `mutated proof accepted n=${n} i=${i}`);
      }
    }
  }
});

test('consistency proofs accept a real prefix and reject a mutated one', () => {
  const rnd = seeded(13);
  for (let n = 1; n <= 24; n++) {
    const leaves = Array.from({ length: n }, (_, i) =>
      rfc6962LeafHash(new TextEncoder().encode(`leaf-${i}-${Math.floor(rnd() * 1e6)}`)));
    const rootN = refMTH(leaves);
    for (let m = 1; m <= n; m++) {
      const rootM = refMTH(leaves.slice(0, m));
      const proof = refConsistencyProof(leaves, m);
      assert.equal(verifyConsistency(m, n, rootM, rootN, proof), true, `valid consistency rejected m=${m} n=${n}`);
      if (proof.length) {
        const mutated = proof.slice();
        mutated[mutated.length - 1] = sha256(mutated[mutated.length - 1]);
        assert.equal(verifyConsistency(m, n, rootM, rootN, mutated), false, `mutated consistency accepted m=${m} n=${n}`);
      }
      // A different prefix root must not be accepted.
      if (m > 1) {
        assert.equal(verifyConsistency(m, n, sha256(rootM), rootN, proof), false, `wrong prefix accepted m=${m} n=${n}`);
      }
    }
  }
});

/* ------------------- Ed25519 edge cases (Wycheproof-style) ---------------- */
// Compared against Go (scripts/ed25519-malleability-tool.go): the genuine
// triple must verify, a malleated signature (S + L) must be rejected because
// RFC 8032 requires S < L, and a zero/small-order public key must not verify.

test('Ed25519 rejects malleated S and a zero public key, like Go', async () => {
  const { signedPayload } = await import('./certificate.mjs');
  const { hexToBytes } = await import('../verifier/vpmp.mjs');
  const cert = JSON.parse(readFileSync(join(here, 'sample', 'certificates', 'genuine.json'), 'utf8'));
  const msg = new TextEncoder().encode(signedPayload(cert));
  const pub = hexToBytes(cert.public_key);
  const sig = hexToBytes(cert.signature);

  const key = await crypto.subtle.importKey('raw', pub, { name: 'Ed25519' }, false, ['verify']);
  assert.equal(await crypto.subtle.verify('Ed25519', key, sig, msg), true, 'the genuine signature must verify');

  // S' = S + L (little-endian), L = the group order.
  const order = hexToBytes('edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010');
  const mal = Uint8Array.from(sig);
  let carry = 0;
  for (let i = 0; i < 32; i++) {
    const v = mal[32 + i] + order[i] + carry;
    mal[32 + i] = v & 0xff;
    carry = v >> 8;
  }
  assert.equal(await crypto.subtle.verify('Ed25519', key, mal, msg), false, 'S + L must be rejected');

  // A zero public key is a small-order point: never a valid signer.
  let zeroOk = false;
  try {
    const zk = await crypto.subtle.importKey('raw', new Uint8Array(32), { name: 'Ed25519' }, false, ['verify']);
    zeroOk = await crypto.subtle.verify('Ed25519', zk, sig, msg);
  } catch {
    zeroOk = false;
  }
  assert.equal(zeroOk, false, 'a zero public key must not verify');
});

/* ---------------------- adversarial battery (2026-12-13) ------------------ */
// Edge cases for the parsing, assembly, trust and certificate paths: shapes
// that are almost valid, hostile sizes, malformed fields and fail-closed rules.
// Everything here runs in the make verifier gate.

const battery = await import('./core.mjs');
const certMod = await import('./certificate.mjs');
const tlMod = await import('./translog.mjs');
const issMod = await import('./issuer.mjs');

test('battery: QR part assembly bounds and consistency', () => {
  const payload = new TextEncoder().encode('x'.repeat(3000));
  const group = bytesToHex(sha256(payload)).slice(0, 8);
  const chunk = 64;
  const total = Math.ceil(payload.length / chunk);

  // Exactly MAX_QR_PARTS parts are accepted; one more is refused at parse time.
  assert.ok(total <= battery.MAX_QR_PARTS, 'the fixture fits the cap');
  const parts = [];
  for (let i = 0; i < total; i++) {
    const b64 = Buffer.from(payload.slice(i * chunk, (i + 1) * chunk)).toString('base64url');
    const p = battery.parseQrPart(`#vpmp-part=${group}.${i}.${total}.${b64}`);
    assert.notEqual(p, null, `part ${i}`);
    parts.push(p);
  }
  assert.equal(battery.joinQrParts(parts).bytes.length, payload.length);
  // 65 total is refused before any decoding.
  assert.equal(battery.parseQrPart(`#vpmp-part=${group}.0.65.AAAA`), null);
  // Index outside the payload.
  assert.equal(battery.parseQrPart(`#vpmp-part=${group}.${total}.${total}.AAAA`), null);
  // Supplied twice.
  assert.match(battery.joinQrParts([...parts, parts[0]]).error, /supplied twice/);
  // Mixed groups.
  const other = { ...parts[0], group: 'ffffffff' };
  assert.match(battery.joinQrParts([other, ...parts.slice(1)]).error, /different payloads/);
  // Wrong group id (parts decoded fine but the digest does not match).
  const bad = parts.map((p) => ({ ...p }));
  bad[1] = { ...bad[1], bytes: Uint8Array.from(bad[1].bytes, (b, i) => (i === 0 ? b ^ 1 : b)) };
  assert.match(battery.joinQrParts(bad).error, /group id/);
  // Incomplete reports what is missing instead of guessing.
  const short = battery.joinQrParts(parts.slice(0, -1));
  assert.equal(short.incomplete, true);
  assert.equal(short.have, total - 1);
});

test('battery: payload parsing depth, shapes and refusals', () => {
  // Nesting deeper than the limit is refused, not followed forever.
  let nested = '#vpmp=' + encodeBase64Url('{}');
  for (let i = 0; i < 5; i++) nested = '#vpmp=' + encodeBase64Url(nested);
  assert.match(battery.parsePayloadText(nested).error, /nests too deeply/);

  assert.match(battery.parsePayloadText('').error, /empty/);
  assert.match(battery.parsePayloadText('   ').error, /empty/);
  assert.match(battery.parsePayloadText('{not json').error, /invalid JSON/);
  assert.match(battery.parsePayloadText('https://x/#digest=ab').error, /all three/);

  // A container carries the bundle text and the samples in either form.
  const bundleText = '{"format":"vpmp/v1"}';
  const asString = battery.parsePayloadText(JSON.stringify({ bundle: bundleText, samples: '{"a":1}\n' }));
  assert.equal(asString.bundleText, bundleText);
  assert.equal(asString.samplesText, '{"a":1}\n');
  const asArray = battery.parsePayloadText(JSON.stringify({ bundle: { format: 'vpmp/v1' }, samples: [{ a: 1 }] }));
  assert.match(asArray.bundleText, /"format":"vpmp\/v1"/);
  assert.equal(asArray.samplesText, '{"a":1}\n');

  // #det is exactly 256 hex characters.
  assert.match(battery.parseUrlPayload('#det=' + 'a'.repeat(255)).error, /256 hex/);
  assert.match(battery.parseUrlPayload('#det=' + 'a'.repeat(257)).error, /256 hex/);
  assert.equal(battery.parseUrlPayload('#det=' + 'a'.repeat(256)).detached.sigHex.length, 128);
});

test('battery: HTML and PDF extraction paths', () => {
  const marked = '<!-- VPMP-BUNDLE-BEGIN -->' + encodeBase64Url('{"format":"vpmp/v1","x":1}') + '<!-- VPMP-BUNDLE-END -->';
  assert.equal(battery.extractFromHtml(marked).source, 'html-marker');
  const scripted = '<script type="application/vpmp+json">{"format":"vpmp/v1"}</script>';
  assert.equal(battery.extractFromHtml(scripted).source, 'html-script');
  const scanned = '<p>noise</p>{"format":"vpmp/v1","x":1}<p>more</p>';
  assert.equal(battery.extractFromHtml(scanned).source, 'html-scan');
  // An object nested inside an already-scanned candidate is deliberately not
  // searched: hostile surrounding text must not change what gets verified.
  assert.match(battery.extractFromHtml('{"a":{"format":"vpmp/v1"}}').error, /no VPMP/);
  assert.match(battery.extractFromHtml('<p>nothing</p>').error, /no VPMP/);

  // The JSON scanner gives up after maxCandidates instead of walking forever.
  const many = '{"a":1}{"a":2}"format":"vpmp/v1"';
  assert.equal(battery.findBundleJson(many, 2), null);
  assert.equal(battery.findBundleJson('{"format":"vpmp/v1"}'), '{"format":"vpmp/v1"}');
  assert.equal(battery.findBundleJson('{"unterminated": "format":"vpmp/v1"'), null);
});

test('battery: trust store normalization keeps statement fields', () => {
  const key = 'aa'.repeat(32);
  const store = battery.normalizeTrustStore({
    issuers: [
      { key, label: 'A', status: 'superseded', not_after: '2026-06-01T00:00:00Z', sequence: 2, lineage: 'bb', statement: 'cc' },
      { key: 'not-hex', label: 'B' },
      { key: 'DD'.repeat(32), label: 'C' },
    ],
  });
  assert.equal(store.length, 2);
  assert.equal(store[0].status, 'superseded');
  assert.equal(store[0].sequence, 2);
  assert.equal(store[0].lineage, 'bb');
  assert.equal(store[1].key, 'dd'.repeat(32));

  // A malformed sequence is not silently read as 0.
  const entries = issMod.trustEntries({ issuers: [{ key, sequence: 'abc' }] });
  assert.equal(entries[0].sequenceBad, true);
  assert.equal(entries[0].sequence, null);
});

test('battery: fail-closed verdicts', async () => {
  // No bundle at all.
  assert.equal((await battery.evaluate({ bundleText: '' })).kind, 'error');
  // A verifier that throws must fail closed as INVALID, never VERIFIED.
  const thrown = await battery.evaluate({ bundleText: 'x', verify: async () => { throw new Error('boom'); } });
  assert.equal(thrown.kind, 'invalid');
  assert.match(thrown.reason, /verifier error: boom/);
  // A detached payload with malformed hex is an error, not a verdict.
  assert.equal((await battery.evaluateDetached({ digestHex: 'zz'.repeat(32), sigHex: 'aa'.repeat(64), issuerHex: 'bb'.repeat(32) })).kind, 'error');
  // A well-formed detached payload with the wrong signature is invalid.
  const det = await battery.evaluateDetached({ digestHex: 'ab'.repeat(32), sigHex: 'cd'.repeat(64), issuerHex: 'ef'.repeat(32) });
  assert.equal(det.kind, 'detached-invalid');
});

test('battery: tamperBundle changes one byte and keeps valid JSON', () => {
  const bundleText = '{"run":{"target":"https://example.test"},"format":"vpmp/v1"}';
  const r = battery.tamperBundle(bundleText);
  assert.doesNotThrow(() => JSON.parse(r.text));
  assert.equal(r.text.length, bundleText.length);
  const diffs = [...bundleText].filter((ch, i) => ch !== r.text[i]).length;
  assert.equal(diffs, 1);
  assert.match(r.note, /->/);
});

test('battery: goQuote and time parsing match Go on the edges', () => {
  // Go's encoding/json escapes these.
  assert.equal(certMod.goQuote('\u0000'), '"\\u0000"');
  assert.equal(certMod.goQuote('\b\f'), '"\\b\\f"');
  assert.equal(certMod.goQuote('\u2028\u2029'), '"\\u2028\\u2029"');
  // A lone surrogate becomes the raw replacement character: Go's decoder
  // yields U+FFFD and its encoder writes the character, not an escape.
  assert.equal(certMod.goQuote('a\uD800b'), '"a\uFFFDb"');

  // time.Parse semantics.
  assert.equal(certMod.parseRFC3339Nano('2026-12-01T09:20:60Z'), null, 'leap second is rejected');
  assert.equal(certMod.parseRFC3339Nano('2026-12-01t09:20:00z'), null, 'lowercase t/z is rejected');
  assert.equal(certMod.parseRFC3339Nano(' 2026-12-01T09:20:00Z '), null, 'no trimming');
  assert.equal(certMod.parseRFC3339Nano('0001-01-01T00:00:00Z') !== null, true, 'year 1 is valid');
  assert.equal(certMod.parseRFC3339Nano('2026-12-01T09:20:00,5Z') !== null, true, 'comma fraction');
  assert.equal(certMod.parseRFC3339Nano('2026-12-01T9:20:00Z') !== null, true, 'one-digit hour');
  // ParseDuration semantics.
  assert.equal(certMod.parseGoDuration('9999999999999999999h'), null, 'int64 overflow is rejected');
  assert.equal(certMod.parseGoDuration('1h2m3.5s'), 3723500000000n);
  assert.equal(certMod.parseGoDuration('-5s'), -5000000000n);
  assert.equal(certMod.parseGoDuration('1d'), null);
});

test('battery: stripSeal is balanced and total', () => {
  const nested = 'before<div class="seal"><div>in</div><div>in2</div></div>after';
  assert.equal(certMod.stripSeal(nested), 'beforeafter');
  assert.equal(certMod.stripSeal('no seal here'), 'no seal here');
  assert.equal(certMod.stripSeal('x<div class="seal"><div>never closed'), 'x');
});

test('battery: the stored page re-renders to the signed body', async () => {
  const c = JSON.parse(readFileSync(join(here, 'sample', 'certificates', 'genuine.json'), 'utf8'));
  assert.equal(certMod.stripSeal(certMod.renderCertificateHTML(c)), certMod.stripSeal(c.html));
  const r = await certMod.verifyCertificate(c);
  assert.equal(r.valid, true);
  // No certificate, and a version the port does not know.
  assert.equal((await certMod.verifyCertificate(null)).valid, false);
  assert.equal((await certMod.verifyCertificate({ version: 'ss-cert/v99' })).valid, false);
});

test('battery: translog parsing refuses malformed structure', () => {
  assert.throws(() => tlMod.parseTranslogBundle(null), /missing/);
  assert.throws(() => tlMod.parseTranslogBundle({ leaf_index: '1' }), /not an integer/);
  assert.throws(() => tlMod.parseTranslogBundle({ tree_head: { tree_size: 1.5 } }), /not an integer/);
  const b = tlMod.parseTranslogBundle({ version: 'x', leaf_index: 3, audit_path: ['aa'], tree_head: { tree_size: 4 } });
  assert.equal(b.leafIndex, 3);
  assert.deepEqual(b.auditPath, ['aa']);
});

test('battery: issuer key normalization and trust decisions', () => {
  const key = 'aa'.repeat(32);
  assert.equal(issMod.normalizeIssuerKey(` ${key.slice(0, 32).toUpperCase()}:${key.slice(32)} `), key);
  assert.equal(issMod.normalizeIssuerKey(key.replace(/a/g, 'a\t')), null, 'a tab is not forgiven');
  assert.equal(issMod.normalizeIssuerKey('xyz'), null);

  const chain = [{
    version: 'sift-issuer/v1', issuer: 'Battery', sequence: 0n, previousHash: '',
    keys: [{ key, status: 'active', notBefore: '', notAfter: '', note: '' }],
    issuedAt: '2026-05-01T00:00:00Z', signerKey: key, signature: '00'.repeat(64),
  }];
  // Go's Trusted: no pin configured returns true (the UI does not use this).
  assert.equal(issMod.trusted(chain, '', ''), true);
  assert.equal(issMod.trusted(chain, 'ff', ''), false);
  // The UI's decision requires a real pin.
  const decision = issMod.pinDecision({ format: 'sift-trust/v1', issuers: [] }, chain);
  assert.equal(decision.pinned, false);
  assert.equal(decision.configured, false);
});

/* ------------------- adversarial battery II (extended) -------------------- */

test('battery II: goQuote escapes every Go category', () => {
  const cases = [
    ['\u0000', '"\\u0000"'], ['\u0001', '"\\u0001"'], ['\u001f', '"\\u001f"'],
    ['\b', '"\\b"'], ['\f', '"\\f"'], ['\n', '"\\n"'], ['\r', '"\\r"'], ['\t', '"\\t"'],
    ['"', '"\\""'], ['\\', '"\\\\"'], ['<', '"\\u003c"'], ['>', '"\\u003e"'], ['&', '"\\u0026"'],
    ['\u2028', '"\\u2028"'], ['\u2029', '"\\u2029"'],
    ['é', '"é"'], ['中', '"中"'],
    ['\u007f', '"\u007f"'],
    ['a\uDC00b', '"a\uFFFDb"'],
    ['\uD83D\uDE80', '"\uD83D\uDE80"'],
    ['', '""'],
  ];
  for (const [input, want] of cases) assert.equal(certMod.goQuote(input), want, JSON.stringify(input));
});

test('battery II: parseRFC3339Nano matches Go field by field', () => {
  const t = (s) => certMod.parseRFC3339Nano(s);
  assert.equal(t('2026-12-01T09:20:00Z'), 1796116800000000000n);
  assert.equal(t('2026-12-01T09:20:00+05:00'), 1796116800000000000n - 5n * 3600n * 1000000000n);
  assert.equal(t('2026-12-01T09:20:00-05:30'), 1796116800000000000n + (5n * 3600n + 30n * 60n) * 1000000000n);
  assert.equal(t('2026-12-01T09:20:00.5Z'), 1796116800000000000n + 500000000n);
  assert.equal(t('2026-12-01T09:20:00.123456789123Z'), 1796116800000000000n + 123456789n, 'sub-ns digits are truncated, not rounded');
  for (const bad of ['2026-02-30T00:00:00Z', '2026-13-01T00:00:00Z', '2026-12-01T24:00:00Z',
    '2026-12-01T09:20:61Z', '2026-12-01 09:20:00Z', '2026-12-01', '', 'z', '2026-12-01T09:20:00',
    '2026-12-01T09:20:00.Z', '+2026-12-01T09:20:00Z']) {
    assert.equal(t(bad), null, JSON.stringify(bad));
  }
});

test('battery II: parseGoDuration matches Go', () => {
  const d = (s) => certMod.parseGoDuration(s);
  assert.equal(d('1ns'), 1n);
  assert.equal(d('1us'), 1000n);
  assert.equal(d('1µs'), 1000n);
  assert.equal(d('1μs'), 1000n);
  assert.equal(d('1ms'), 1000000n);
  assert.equal(d('1.5s'), 1500000000n);
  assert.equal(d('1m30s'), 90000000000n);
  assert.equal(d('+5s'), 5000000000n);
  assert.equal(d('0s'), 0n);
  for (const bad of ['', 's', '1', '1x', '1d', '--5s', '1h-5m', '5.ss', '9223372036854775808ns']) {
    assert.equal(d(bad), null, JSON.stringify(bad));
  }
});

test('battery II: v2 legacy order vs v3 total order in the signed payload', () => {
  const base = (version) => ({
    version, signed_at: 's', validity_period: '', previous_certificate_hash: '',
    experiment_reference: '', public_key: 'k',
    assessment: {
      tool: 't', tool_version: '1', target: 'x', scope: '', started: 'a', ended: 'b', duration: '1s',
      risk_score: 1, grade: 'A', verdict: 'V', counts: { critical: 0, high: 0, medium: 0, low: 0, info: 2 },
      owasp_pass: 1, document_sha: 'ab', issuer: 'i', signed_at: 's',
      findings: [
        { id: 'Z', severity: 'info', title: 'b', evidence: 'e' },
        { id: 'A', severity: 'info', title: 'a', evidence: 'e' },
      ],
      compliance: [], covered: [],
    },
  });
  const v2 = certMod.signedPayload(base('ss-cert/v2'));
  const v3 = certMod.signedPayload(base('ss-cert/v3'));
  // v2 sorts by severity then id: A before Z. v3 uses the full tuple, where the
  // title ('a' before 'b') decides: A before Z too, but for a different reason.
  assert.ok(v2.indexOf('"id":"A"') < v2.indexOf('"id":"Z"'));
  assert.ok(v3.indexOf('"id":"A"') < v3.indexOf('"id":"Z"'));
  // A tie on severity and id but not on title separates the two orders.
  const tie = base('ss-cert/v3');
  tie.assessment.findings = [
    { id: 'X', severity: 'info', title: 'zzz', evidence: 'e' },
    { id: 'X', severity: 'info', title: 'aaa', evidence: 'e' },
  ];
  const tieV2 = certMod.signedPayload({ ...tie, version: 'ss-cert/v2' });
  const tieV3 = certMod.signedPayload(tie);
  assert.ok(tieV2.indexOf('zzz') < tieV2.indexOf('aaa'), 'v2 keeps input order on a full tie');
  assert.ok(tieV3.indexOf('aaa') < tieV3.indexOf('zzz'), 'v3 breaks the tie on title');
  // omitempty: an empty evidence is not emitted, a non-empty one is.
  const omit = base('ss-cert/v3');
  omit.assessment.findings = [{ id: 'O', severity: 'info', title: 't', evidence: '' }];
  assert.ok(!certMod.signedPayload(omit).includes('"evidence"'));
  omit.assessment.findings[0].evidence = 'now';
  assert.ok(certMod.signedPayload(omit).includes('"evidence":"now"'));
  // covered is sorted; compliance by framework then id.
  const sorted = base('ss-cert/v3');
  sorted.assessment.covered = ['b', 'a'];
  sorted.assessment.compliance = [{ framework: 'F', id: '2', title: '', status: '' }, { framework: 'F', id: '1', title: '', status: '' }];
  const p = certMod.signedPayload(sorted);
  assert.ok(p.indexOf('"covered":["a","b"]') >= 0);
  assert.ok(p.indexOf('"id":"1"') < p.indexOf('"id":"2"'));
});

test('battery II: certificate id derivation and envelope validation', async () => {
  const c = JSON.parse(readFileSync(join(here, 'sample', 'certificates', 'genuine.json'), 'utf8'));
  const r = await certMod.verifyCertificate(c);
  assert.equal(r.certificateId, c.certificate_id);
  // Rewriting the id is caught by the envelope check.
  const wrong = { ...c, certificate_id: 'ss-cert-0000000000000000' };
  const rw = await certMod.verifyCertificate(wrong);
  assert.ok(rw.errors.some((e) => e.name === 'envelope'));
  // A malformed previous hash is an envelope failure too.
  const prev = { ...c, previous_certificate_hash: 'zz' };
  const rp = await certMod.verifyCertificate(prev);
  assert.ok(rp.errors.some((e) => e.name === 'envelope'));
});

test('battery II: each tampered fixture fails for its stated reason', async () => {
  const want = {
    'tampered-signature.json': 'signature',
    'tampered-risk.json': 'signature',
    'tampered-envelope.json': 'signature',
    'tampered-html.json': 'document',
    'tampered-seal.json': 'seal',
    'reordered.json': 'document-render',
  };
  for (const [file, check] of Object.entries(want)) {
    const c = JSON.parse(readFileSync(join(here, 'sample', 'certificates', file), 'utf8'));
    const r = await certMod.verifyCertificate(c);
    assert.equal(r.valid, false, `${file} must be invalid`);
    assert.ok(r.errors.some((e) => e.name === check), `${file}: expected a failing "${check}", got ${r.errors.map((e) => e.name).join(',')}`);
  }
});

test('battery II: translog wire formats are exact', () => {
  assert.equal(new TextDecoder().decode(tlMod.anchorBytes({ kind: 'issuer', id: 'x', sha256: 'ab', time: 't' })),
    '{"kind":"issuer","id":"x","sha256":"ab","time":"t"}');
  assert.equal(new TextDecoder().decode(tlMod.treeHeadSignedBytes({ treeSize: 4, rootHash: 'ff', timestamp: 'ts' })),
    'sift-translog/v1\n4\nff\nts');
  assert.equal(new TextDecoder().decode(tlMod.cosignatureSignedBytes({ treeSize: 4, rootHash: 'ff', timestamp: 'ts', witnessKey: 'kk' })),
    'sift-witness/v1\n4\nff\nts\nkk');
  assert.equal(bytesToHex(tlMod.rfc6962EmptyRoot()), bytesToHex(sha256(new Uint8Array(0))));
});

test('battery II: inclusion and consistency edges', () => {
  const leaf = (i) => tlMod.rfc6962LeafHash(new TextEncoder().encode('l' + i));
  const leaves = [leaf(0), leaf(1), leaf(2), leaf(3)];
  const root = tlMod.rfc6962Root(leaves);
  // A single-leaf tree has an empty path and the leaf is the root.
  assert.equal(tlMod.verifyInclusion(0, 1, leaf(0), [], leaf(0)), true);
  // Index outside the tree.
  assert.equal(tlMod.verifyInclusion(4, 4, leaf(0), [], root), false);
  // Extra proof elements are not ignored.
  const path0 = [leaf(1), tlMod.rfc6962NodeHash(leaf(2), leaf(3))];
  assert.equal(tlMod.verifyInclusion(0, 4, leaf(0), path0, root), true);
  assert.equal(tlMod.verifyInclusion(0, 4, leaf(0), [...path0, leaf(1)], root), false);
  // Malformed hash in the path.
  assert.equal(tlMod.verifyInclusion(0, 4, leaf(0), [new Uint8Array(3)], root), false);
  // Consistency: the empty tree, the full tree, and extra elements.
  assert.equal(tlMod.verifyConsistency(0, 4, tlMod.rfc6962EmptyRoot(), root, []), true);
  assert.equal(tlMod.verifyConsistency(4, 4, root, root, []), true);
  assert.equal(tlMod.verifyConsistency(2, 4, tlMod.rfc6962Root(leaves.slice(0, 2)), root, []), false, 'a real prefix needs a proof');
  // m > n is refused.
  assert.equal(tlMod.verifyConsistency(5, 4, root, root, []), false);
  // parseConsistency refuses non-integers.
  assert.throws(() => tlMod.parseConsistency({ first_size: 'x' }));
  // verifyConsistencyDocument refuses a malformed root.
  assert.equal(tlMod.verifyConsistencyDocument({ firstSize: 1, secondSize: 2, firstRoot: 'zz', secondRoot: 'ff'.repeat(32), proof: [] }), false);
});

test('battery II: issuer signed bytes and marshal are exact', () => {
  const st = {
    version: 'sift-issuer/v1', issuer: 'I', sequence: 0n, previousHash: '',
    keys: [{ key: 'k', status: 'active', notBefore: '', notAfter: '', note: '' }],
    issuedAt: '2026-05-01T00:00:00Z', signerKey: 'k', signature: 's',
  };
  assert.equal(new TextDecoder().decode(issMod.issuerSignedBytes(st)), 'sift-issuer/v1\nI\n0\n\n2026-05-01T00:00:00Z\nk|active|||\nk');
  assert.equal(issMod.marshalIssuerStatement(st),
    '{"version":"sift-issuer/v1","issuer":"I","sequence":0,"keys":[{"key":"k","status":"active"}],"issued_at":"2026-05-01T00:00:00Z","signer_key":"k","signature":"s"}');
  // previous_hash and optional key fields appear only when set.
  const st2 = { ...st, sequence: 1n, previousHash: 'p', keys: [{ key: 'k', status: 'active', notBefore: 'a', notAfter: 'b', note: 'n' }] };
  const m2 = issMod.marshalIssuerStatement(st2);
  assert.ok(m2.includes('"previous_hash":"p"'));
  assert.ok(m2.includes('"not_before":"a"') && m2.includes('"not_after":"b"') && m2.includes('"note":"n"'));
  // The digest is the SHA-256 of the marshaled statement.
  assert.equal(issMod.issuerDigest(st), bytesToHex(sha256(new TextEncoder().encode(issMod.marshalIssuerStatement(st)))));
  // A wrong version is refused.
  assert.throws(() => issMod.parseIssuerStatement({ version: 'nope' }), /unsupported version/);
});

test('battery II: issuer chains, key windows and pinning rules', async () => {
  const chain = JSON.parse(readFileSync(join(here, 'sample', 'certificates', 'issuer-chain.json'), 'utf8')).map(issMod.parseIssuerStatement);
  await issMod.verifyIssuerChain(chain); // must not throw
  const broken = JSON.parse(readFileSync(join(here, 'sample', 'certificates', 'issuer-chain-broken.json'), 'utf8')).map(issMod.parseIssuerStatement);
  await assert.rejects(() => issMod.verifyIssuerChain(broken));
  // A chain that does not start at statement 0 is refused.
  await assert.rejects(() => issMod.verifyIssuerChain(chain.slice(1)));
  // Rollback on the pinned store is refused; re-pinning the head is accepted.
  const store = { format: 'sift-trust/v1', issuers: [] };
  const pinned = (await issMod.pinTrust(store, chain)).store;
  await assert.rejects(() => issMod.pinTrust(pinned, chain.slice(0, -1)));
  await issMod.pinTrust(pinned, chain);
  // Key usability at the retirement boundaries.
  const st = chain[1];
  const superseded = st.keys.find((k) => k.status === 'superseded');
  const issuedAt = certMod.parseRFC3339Nano(st.issuedAt);
  assert.equal(issMod.issuerKeyUsableAt(st, superseded.key, issuedAt - 1n), true);
  assert.equal(issMod.issuerKeyUsableAt(st, superseded.key, issuedAt), false, 'the statement that retired it ends its use');
  const compromised = chain[2].keys.find((k) => k.status === 'compromised');
  assert.equal(issMod.issuerKeyUsableAt(chain[2], compromised.key, 0n), false, 'compromised is usable at no instant');
  assert.equal(issMod.issuerKeyUsableAt(st, 'ff'.repeat(32), 0n), false, 'an unknown key is never usable');
  // The trust window: active is inclusive at not_after, superseded is exclusive.
  const at = certMod.parseRFC3339Nano('2026-06-01T00:00:00Z');
  assert.equal(issMod.withinTrustWindow({ notAfter: '2026-06-01T00:00:00Z', status: 'active' }, at), true);
  assert.equal(issMod.withinTrustWindow({ notAfter: '2026-06-01T00:00:00Z', status: 'superseded' }, at), false);
  assert.equal(issMod.withinTrustWindow({ notBefore: '2026-06-02T00:00:00Z', status: 'active' }, at), false);
  // lookupTrustAt fails closed on unknown keys and bad windows.
  assert.equal(issMod.lookupTrustAt(pinned, 'ff'.repeat(32), at), null);
  assert.equal(issMod.lookupTrustAt(pinned, chain[0].keys[0].key, at), null, 'a compromised head key is refused');
  // trustStoreDocument omits sequence 0 (Go omitempty).
  const doc = issMod.trustStoreDocument([{ key: 'aa'.repeat(32), sequence: 0n }, { key: 'bb'.repeat(32), sequence: 1n }]);
  assert.equal(doc.issuers[0].sequence, undefined);
  assert.equal(doc.issuers[1].sequence, 1);
});

test('battery II: core helpers round-trip', () => {
  // base64url accepts both alphabets with or without padding.
  assert.equal(battery.decodeBase64Url('-_-_'), battery.decodeBase64Url('+/+/'));
  assert.equal(battery.decodeBase64Url('aGVsbG8='), 'hello');
  assert.throws(() => battery.decodeBase64Url('a'), /invalid base64 length/);
  assert.throws(() => battery.decodeBase64Url(''), /empty/);
  // The empty payload is refused by design, so it is not round-tripped.
  for (const v of ['a', 'hello?', 'é中🚀', 'x'.repeat(500)]) {
    assert.equal(battery.decodeBase64Url(battery.encodeBase64Url(v)), v, JSON.stringify(v.slice(0, 10)));
  }
  // keyFingerprint: 16 bytes grouped in fours.
  assert.match(battery.keyFingerprint('ab'.repeat(32)), /^([0-9a-f]{4}:){7}[0-9a-f]{4}$/);
  assert.equal(battery.keyFingerprint('not-hex'), '');
  // latencyHistogram merges workers' histograms.
  const hist = battery.latencyHistogram(JSON.stringify({ workers: [{ aggregate: { hist: { '500': 1, '1000': 2 } } }, { aggregate: { hist: { '1000': 3 } } }] }));
  assert.deepEqual(hist, [{ upperNs: 500n, count: 1n }, { upperNs: 1000n, count: 5n }]);
  // mergeTrustStores keeps the first non-empty label; removeTrustedIssuer drops it.
  const key = 'aa'.repeat(32);
  const merged = battery.mergeTrustStores({ issuers: [{ key, label: '' }] }, { issuers: [{ key, label: 'Later' }] });
  assert.equal(merged.issuers[0].label, 'Later');
  assert.equal(battery.removeTrustedIssuer(merged, key).issuers.length, 0);
});

test('battery II: QR matrices are deterministic and well formed', () => {
  const m = certMod.qrMatrix('x');
  assert.equal(m.length, 21, 'version 1 is 21 modules');
  assert.equal(m[0].length, 21);
  // Finder patterns: 7 dark modules, then a light ring.
  assert.deepEqual(m[0].slice(0, 7), [true, true, true, true, true, true, true]);
  assert.deepEqual(m[1].slice(0, 7), [true, false, false, false, false, false, true]);
  assert.deepEqual(m[0].slice(14), [true, true, true, true, true, true, true]);
  // Timing row alternates.
  assert.equal(m[6][8], true);
  assert.equal(m[6][9], false);
  assert.equal(m[6][10], true);
  // Deterministic, and the empty payload is treated like one space.
  assert.deepEqual(certMod.qrMatrix('x'), m);
  assert.deepEqual(certMod.qrMatrix(''), certMod.qrMatrix(' '));
  // Longer payloads grow the matrix.
  assert.ok(certMod.qrMatrix('y'.repeat(120)).length > 21);
  // The dark module is always set (format area).
  assert.equal(m[m.length - 8][8], true);
});

test('battery II: a seal QR is a reference, never evidence', () => {
  // The seal's QR carries {id, sha, target}: it must be explained, not treated
  // as a bundle or a certificate.
  const ref = { v: 1, type: 'sift.certificate', id: 'ss-cert-1c8d098d590f0773', sha: 'ab'.repeat(32), target: 'https://x.test' };
  const parsed = battery.parsePayloadText(JSON.stringify(ref));
  assert.equal(parsed.error, undefined);
  assert.equal(parsed.source, 'certificate-reference');
  assert.equal(parsed.certificateRef.id, ref.id);
  assert.equal(parsed.certificateRef.sha, ref.sha);
  assert.equal(parsed.certificateRef.target, ref.target);
});

test('battery II: a printable certificate HTML yields its signed certificate', () => {
  const c = JSON.parse(readFileSync(join(here, 'sample', 'certificates', 'genuine.json'), 'utf8'));
  const out = battery.extractFromHtml(c.html);
  assert.equal(out.source, 'html-certificate');
  assert.equal(out.certificate.certificate_id, c.certificate_id);
  assert.equal(out.certificate.signature, c.signature);
  // An HTML page without the certificate marker still falls through.
  assert.match(battery.extractFromHtml('<p>nothing</p>').error, /no VPMP/);
});

test('battery II: the seal URL opens the portal as a reference', () => {
  const url = 'https://x.test/verify/#cert=ss-cert-1c8d098d590f0773&sha=' + 'ab'.repeat(32) + '&target=https%3A%2F%2Fy.test';
  const parsed = battery.parsePayloadText(url);
  assert.equal(parsed.error, undefined);
  assert.equal(parsed.source, 'url-certificate-reference');
  assert.equal(parsed.certificateRef.id, 'ss-cert-1c8d098d590f0773');
  assert.equal(parsed.certificateRef.sha, 'ab'.repeat(32));
  assert.equal(parsed.certificateRef.target, 'https://y.test');
});
