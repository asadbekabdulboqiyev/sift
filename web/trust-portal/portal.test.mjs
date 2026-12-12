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

  assert.match((await extractFromPdf(new Uint8Array(Buffer.from('%PDF-1.4\nnothing\n%%EOF', 'latin1')))).error, /no VPMP attestation/);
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
  assert.match(r.error, /no VPMP attestation/);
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

  const ok = await evaluateDetached({ ...parsed.detached, trustStore });
  assert.equal(ok.kind, 'detached-valid');

  const bad = await evaluateDetached({ ...parsed.detached, digestHex: '22'.repeat(32), trustStore });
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
    assert.notEqual(STRINGS.uz[k], undefined, `missing uz: ${k}`);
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

  const url = `#det=${digestHex}${sigHex}${issuerHex}`;
  assert.equal(url.length, 261, 'must fit the 268-byte version-10 QR capacity');
  const parsed = parseUrlPayload(url);
  assert.equal(parsed.source, 'url-detached-compact');
  assert.deepEqual(parsed.detached, { digestHex, sigHex, issuerHex });

  const good = await evaluateDetached(parsed.detached);
  assert.equal(good.kind, 'detached-valid');

  const bad = await evaluateDetached({ ...parsed.detached, sigHex: (sigHex[0] === '0' ? '1' : '0') + sigHex.slice(1) });
  assert.equal(bad.kind, 'detached-invalid');

  assert.match(parseUrlPayload('#det=abcd').error, /256 hex/);
  assert.match(parseUrlPayload('#det=' + 'zz'.repeat(128)).error, /256 hex/);
});

test('multi-part QR payloads assemble only when complete and consistent', () => {
  const payload = new TextEncoder().encode(JSON.stringify({ hello: 'dunyo', pad: 'x'.repeat(400) }));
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
    'salom',
  ]) {
    assert.equal(parseQrPart(bad), null, bad);
  }
});
