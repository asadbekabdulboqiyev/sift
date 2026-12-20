#!/usr/bin/env node
// cert-verify-cli.mjs — the JavaScript side of the certificate parity check.
//
// Usage:
//   node web/trust-portal/cert-verify-cli.mjs <certificate.json>...
//   node web/trust-portal/cert-verify-cli.mjs --payload <certificate.json>
//
// The first form prints "<name> PASS|FAIL" exactly like
// `go run web/trust-portal/cert-tools.go verify ...`, so the two implementations
// can be diffed line by line. --payload prints the canonical signed payload as
// hex for a byte-for-byte comparison with the Go SignedPayload.

import { readFileSync } from 'node:fs';
import { basename } from 'node:path';
import { verifyCertificate, signedPayload, checkStatusList } from './certificate.mjs';
import { checkAttachedRevocation, marshalRevocationStatement, parseRevocationStatement } from './revocation.mjs';
import { marshalIssuerStatement, issuerDigest } from './issuer.mjs';

function issuerDigestForCli(st) {
  return issuerDigest(st);
}
import { parseIssuerStatement, validateIssuerStatement, issuerSignerUsable, issuerKeyUsableAt, verifyIssuerChain, trusted, pinTrust, lookupTrustAt, trustEntries } from './issuer.mjs';
import { parseRFC3339Nano } from './certificate.mjs';
import { parseTranslogBundle, verifyTranslogBundle, parseConsistency, verifyConsistencyDocument } from './translog.mjs';

const args = process.argv.slice(2);
if (args[0] === '--status-list') {
  // Prints the same line as `cert-tools.go status`: <name> REVOKED|ACTIVE|ERROR.
  const cert = JSON.parse(readFileSync(args[1], 'utf8'));
  const list = JSON.parse(readFileSync(args[2], 'utf8'));
  const r = await checkStatusList(cert, list);
  const verdict = r.error ? `ERROR ${r.error}` : `${r.revoked ? 'REVOKED' : 'ACTIVE'} ${r.issuedAt}`;
  console.log(`${basename(args[1])} ${verdict}`);
  process.exit(0);
}
if (args[0] === '--chain') {
  const chain = JSON.parse(readFileSync(args[1], 'utf8')).map(parseIssuerStatement);
  let verdict = 'VALID';
  try {
    await verifyIssuerChain(chain);
  } catch {
    verdict = 'INVALID';
  }
  console.log(`${basename(args[1])} ${verdict}`);
  process.exit(0);
}
if (args[0] === '--issuer') {
  const st = parseIssuerStatement(JSON.parse(readFileSync(args[1], 'utf8')));
  const at = parseRFC3339Nano(args[2]);
  if (at === null) {
    console.error(`invalid timestamp: ${args[2]}`);
    process.exit(2);
  }
  let verdict = 'VALID';
  try {
    await validateIssuerStatement(st);
  } catch {
    verdict = 'INVALID';
  }
  let line = `${basename(args[1])} ${verdict} signer=${issuerSignerUsable(st)}`;
  for (const k of st.keys) line += ` ${k.status}=${issuerKeyUsableAt(st, k.key, at)}`;
  console.log(line);
  process.exit(0);
}
if (args[0] === '--trust') {
  const parsed = JSON.parse(readFileSync(args[1], 'utf8'));
  const chain = (Array.isArray(parsed) ? parsed : [parsed]).map(parseIssuerStatement);
  const resolve = (arg, kind) => {
    if (arg === '-') return '';
    if (arg === 'auto') return kind === 'digest' ? issuerDigestForCli(chain[0]) : chain[0].keys[0].key;
    if (arg === 'compromised') return chain[0].keys.find((k) => k.status === 'compromised')?.key || 'ffff' + '0'.repeat(60);
    return arg;
  };
  const digest = resolve(args[2], 'digest');
  const key = resolve(args[3], 'key');
  let line = `trusted=${trusted(chain, digest, key)}`;
  let store = { format: 'sift-trust/v1', issuers: [] };
  try {
    const r = await pinTrust(store, chain);
    store = r.store;
    line += ` pin=ok added=${r.result.added} removed=${r.result.removed} seq=${r.result.sequence}`;
  } catch {
    line += ' pin=REFUSED';
  }
  try {
    await pinTrust(store, chain.slice(0, -1));
    line += ' rollback=accepted';
  } catch {
    line += ' rollback=refused';
  }
  try {
    const r = await pinTrust(store, chain);
    store = r.store;
    line += ' repin=ok';
  } catch {
    line += ' repin=REFUSED';
  }
  if (args[4]) {
    const at = parseRFC3339Nano(args[4]);
    if (at === null) {
      console.error(`invalid timestamp: ${args[4]}`);
      process.exit(2);
    }
    let prefixStore = { format: 'sift-trust/v1', issuers: [] };
    try {
      prefixStore = (await pinTrust(prefixStore, chain.slice(0, -1))).store;
      line += ' prefix=ok';
    } catch {
      line += ' prefix=REFUSED';
    }
    const sorted = (st) => trustEntries(st).sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
    line += ' lookup';
    for (const e of sorted(store)) line += ` ${e.key.slice(0, 8)}:${e.status}=${!!lookupTrustAt(store, e.key, at)}`;
    line += ' prefixlookup';
    for (const e of sorted(prefixStore)) line += ` ${e.key.slice(0, 8)}:${e.status}=${!!lookupTrustAt(prefixStore, e.key, at)}`;
  }
  console.log(line);
  process.exit(0);
}
if (args[0] === '--translog') {
  const proof = JSON.parse(readFileSync(args[1], 'utf8'));
  const version = String(proof?.statement?.version || '');
  const expected = version.startsWith('sift-issuer/') ? 'issuer' : version.startsWith('sift-revocation/') ? 'revocation' : '';
  let artifact = null;
  if (expected === 'issuer') {
    artifact = new TextEncoder().encode(marshalIssuerStatement(parseIssuerStatement(proof.statement)));
  } else if (expected === 'revocation') {
    artifact = new TextEncoder().encode(marshalRevocationStatement(parseRevocationStatement(proof.statement)));
  }
  let ok = false;
  let bundle = null;
  if (artifact && proof.bundle) {
    bundle = parseTranslogBundle(proof.bundle);
    const res = await verifyTranslogBundle(bundle, artifact);
    // The anchor must name this kind of record: a valid proof of some other
    // anchor proves nothing about this statement (Go's Proof.Verify checks it).
    ok = res.ok && bundle.anchor.kind === expected && (expected !== 'revocation' || bundle.anchor.id === String(proof.statement.artifact_id || ''));
  }
  let line = `logged=${ok}`;
  if (ok) line += ` leaf=${bundle.leafIndex} size=${bundle.treeHead.treeSize} root=${bundle.treeHead.rootHash} path=${bundle.auditPath.length} witness=${!!bundle.witness}`;
  console.log(line);
  process.exit(0);
}
if (args[0] === '--consistency') {
  const c = parseConsistency(JSON.parse(readFileSync(args[1], 'utf8')));
  console.log(`consistency=${verifyConsistencyDocument(c)}`);
  process.exit(0);
}
if (args[0] === '--revocation') {
  const cert = JSON.parse(readFileSync(args[1], 'utf8'));
  const r = await checkAttachedRevocation(cert);
  const status = !r.present ? 'NONE' : r.revoked ? 'REVOKED' : 'INVALID';
  console.log(`${basename(args[1])} ${status}`);
  process.exit(0);
}
if (args[0] === '--payload') {
  const cert = JSON.parse(readFileSync(args[1], 'utf8'));
  console.log(Buffer.from(signedPayload(cert), 'utf8').toString('hex'));
  process.exit(0);
}
if (args.length === 0) {
  console.error('usage: cert-verify-cli.mjs <certificate.json>... | --payload <certificate.json>');
  process.exit(2);
}

let failed = 0;
for (const file of args) {
  let r;
  try {
    r = await verifyCertificate(JSON.parse(readFileSync(file, 'utf8')));
  } catch (e) {
    r = { valid: false, errors: [{ name: 'load', detail: e?.message || String(e) }] };
  }
  console.log(`${basename(file)} ${r.valid ? 'PASS' : 'FAIL'}`);
  if (!r.valid) {
    failed++;
    for (const e of (r.errors || []).slice(0, 2)) console.error(`  ${e.name}: ${e.detail}`);
  }
}
process.exit(failed ? 1 : 0);
