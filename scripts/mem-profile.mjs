#!/usr/bin/env node
//
// mem-profile.mjs — measure memory usage of the translog bundle verifier
// on large trees, and of the certificate verifier on large HTML documents.
//
// Usage:
//   node scripts/mem-profile.mjs
//
// Reports RSS before/after and peak RSS for each scenario.

import { sha256, utf8, bytesToHex, hexToBytes } from '../web/verifier/vpmp.mjs';
import {
  parseTranslogBundle,
  rfc6962LeafHash,
  rfc6962Root,
  anchorBytes,
} from '../web/trust-portal/translog.mjs';
import { renderCertificateHTML, stripSeal, documentSHA } from '../web/trust-portal/certificate.mjs';
import { readFileSync } from 'node:fs';

function rssMB() {
  return process.memoryUsage().rss / 1024 / 1024;
}

// Build a Merkle tree of `size` leaves (each leaf = sha256("leaf-i")) and
// return the audit path for `index` plus the root hash.
function buildTreeAndPath(size, index) {
  const leaves = [];
  for (let i = 0; i < size; i++) {
    leaves.push(sha256(utf8(`leaf-${i}`)));
  }
  const root = rfc6962Root(leaves);

  const path = [];
  let level = leaves.slice();
  let idx = index;
  while (level.length > 1) {
    const m = level.length;
    let pow2 = 1;
    while (pow2 * 2 < m) pow2 *= 2;
    if (idx < pow2) {
      path.push(rfc6962Root(level.slice(pow2)));
      level = level.slice(0, pow2);
    } else {
      path.push(rfc6962Root(level.slice(0, pow2)));
      level = level.slice(pow2);
      idx -= pow2;
    }
  }
  return { leaves, root, path };
}

async function scenarioTranslogBundle(treeSize) {
  console.log(`\n=== Translog bundle: treeSize=${treeSize} ===`);
  const startRss = rssMB();
  const index = Math.floor(treeSize / 2);
  const { leaves, root, path } = buildTreeAndPath(treeSize, index);
  const afterBuild = rssMB();

  const leafHash = leaves[index];
  const artifact = anchorBytes({
    kind: 'issuer',
    id: 'mem-profile-test',
    sha256: bytesToHex(leafHash),
    time: '2026-12-01T00:00:00Z',
  });
  const bundle = {
    version: 'sift-translog-bundle/v1',
    anchor: {
      kind: 'issuer',
      id: 'mem-profile-test',
      sha256: bytesToHex(sha256(artifact)),
      time: '2026-12-01T00:00:00Z',
    },
    leaf_index: index,
    audit_path: path.map((h) => bytesToHex(h)),
    tree_head: {
      tree_size: treeSize,
      root_hash: bytesToHex(root),
      timestamp: '2026-12-01T00:00:00Z',
      public_key: '00'.repeat(32),
      signature: '00'.repeat(64),
    },
  };

  const parsed = parseTranslogBundle(bundle);
  const afterParse = rssMB();

  // Replicate inclusionTrace's memory usage (the memory-intensive part)
  const leaf = rfc6962LeafHash(anchorBytes(parsed.anchor));
  const pathBytes = path;
  const rootHash = hexToBytes(parsed.treeHead.rootHash);

  const steps = [];
  let fn = index;
  let sn = treeSize - 1;
  let r = leaf;
  const prefixNode = new Uint8Array([0x01]);
  for (const p of pathBytes) {
    if (fn % 2 === 1 || fn === sn) {
      r = sha256(new Uint8Array([...prefixNode, ...p, ...r]));
    } else {
      r = sha256(new Uint8Array([...prefixNode, ...r, ...p]));
    }
    steps.push({ side: fn % 2 === 1 || fn === sn ? 'left' : 'right', sibling: p, acc: r, before: r });
    fn >>= 1;
    sn >>= 1;
  }
  const afterInclusion = rssMB();

  console.log(`  RSS after buildTree : ${afterBuild.toFixed(1)} MB (delta ${(afterBuild - startRss).toFixed(1)})`);
  console.log(`  RSS after parse     : ${afterParse.toFixed(1)} MB (delta ${(afterParse - afterBuild).toFixed(1)})`);
  console.log(`  RSS after inclusion : ${afterInclusion.toFixed(1)} MB (delta ${(afterInclusion - afterParse).toFixed(1)})`);
  console.log(`  Peak RSS            : ${Math.max(startRss, afterBuild, afterParse, afterInclusion).toFixed(1)} MB`);
  console.log(`  Audit path length   : ${path.length} hashes (log2(${treeSize}) ≈ ${Math.log2(treeSize).toFixed(1)})`);
  return { treeSize, peakRss: Math.max(startRss, afterBuild, afterParse, afterInclusion) };
}

async function scenarioCertificateHTML() {
  console.log(`\n=== Certificate HTML: genuine.json ===`);
  const cert = JSON.parse(readFileSync('web/trust-portal/sample/certificates/genuine.json', 'utf8'));
  const startRss = rssMB();
  const rendered = renderCertificateHTML(cert);
  const afterRender = rssMB();
  const stripped = stripSeal(rendered);
  const sha = documentSHA(rendered);
  const afterHash = rssMB();

  console.log(`  RSS after render    : ${afterRender.toFixed(1)} MB (delta ${(afterRender - startRss).toFixed(1)})`);
  console.log(`  RSS after hash      : ${afterHash.toFixed(1)} MB (delta ${(afterHash - afterRender).toFixed(1)})`);
  console.log(`  Peak RSS            : ${Math.max(startRss, afterRender, afterHash).toFixed(1)} MB`);
  console.log(`  Rendered size       : ${(rendered.length / 1024).toFixed(1)} KB`);
  return { label: 'genuine.json', peakRss: Math.max(startRss, afterRender, afterHash), renderedKB: rendered.length / 1024 };
}

async function main() {
  const results = [];

  // Translog bundles of increasing size
  for (const size of [1000, 10000, 50000, 100000]) {
    results.push(await scenarioTranslogBundle(size));
    if (global.gc) global.gc();
  }

  // Certificate HTML
  results.push(await scenarioCertificateHTML());

  console.log('\n=== Summary ===');
  for (const r of results) {
    const key = r.treeSize ? `tree=${r.treeSize}` : `label=${r.label}`;
    console.log(`  ${key}: peak=${r.peakRss.toFixed(1)} MB`);
  }

  const translogResults = results.filter((r) => r.treeSize);
  if (translogResults.length >= 2) {
    const first = translogResults[0];
    const last = translogResults[translogResults.length - 1];
    const ratio = last.peakRss / first.peakRss;
    const sizeRatio = last.treeSize / first.treeSize;
    console.log(`\n  Memory growth ratio: ${ratio.toFixed(2)}x for ${sizeRatio.toFixed(0)}x tree size`);
    if (ratio > sizeRatio * 2) {
      console.log('  WARNING: memory growth is super-linear — investigate for leaks');
    } else {
      console.log('  OK: memory growth is approximately linear');
    }
  }
}

main().catch((e) => {
  console.error('FATAL:', e);
  process.exit(1);
});
