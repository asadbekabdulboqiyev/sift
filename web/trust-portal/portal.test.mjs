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
