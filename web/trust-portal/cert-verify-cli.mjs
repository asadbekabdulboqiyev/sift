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
import { verifyCertificate, signedPayload } from './certificate.mjs';
import { checkAttachedRevocation } from './revocation.mjs';
import { parseIssuerStatement, validateIssuerStatement, issuerSignerUsable, issuerKeyUsableAt, verifyIssuerChain } from './issuer.mjs';
import { parseRFC3339Nano } from './certificate.mjs';

const args = process.argv.slice(2);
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
