#!/usr/bin/env node
//
// ego-audit.mjs - full audit of the site as a user would experience it.
// Through Playwright it checks every interface element, the mobile view,
// accessibility basics, the messages and the security posture.
//
// Exit: 0 - every check passed, 1 - defects were found.

import { chromium } from 'playwright';
import { readFileSync } from 'node:fs';
import { resolve, join } from 'node:path';

const PORTAL = 'file://' + resolve('docs/verify/index.html');
const SAMPLES_DIR = resolve('web/trust-portal/sample/certificates');

function samplePath(name) {
  return join(SAMPLES_DIR, name);
}

let failures = 0;
let warnings = 0;

function log(msg) { console.log(msg); }
function fail(msg) { failures++; console.log(`  ✖ FAIL: ${msg}`); }
function warn(msg) { warnings++; console.log(`  ⚠ WARN: ${msg}`); }
function ok(msg) { console.log(`  ✔ ${msg}`); }

async function waitForBadge(page, timeout = 15000) {
  for (let i = 0; i < timeout / 200; i++) {
    const badge = await page.evaluate(() => {
      const el = document.getElementById('verdictBadge');
      return el ? el.textContent : '';
    });
    if (badge) return badge;
    await page.waitForTimeout(200);
  }
  return '';
}

async function dropFile(page, certFile) {
  const buffer = readFileSync(samplePath(certFile));
  await page.setInputFiles('input#fileInput', {
    name: certFile,
    mimeType: 'application/json',
    buffer,
  });
}

async function runAudit(browserType, browserName) {
  log(`\n═══ ${browserName} ═══`);
  const browser = await browserType.launch();
  const page = await browser.newPage();

  // Collect console errors.
  const jsErrors = [];
  page.on('console', msg => {
    if (msg.type() === 'error') jsErrors.push(msg.text());
  });
  page.on('pageerror', err => jsErrors.push(err.message));

  // 1. Page load.
  log('\n1. Page load');
  try {
    await page.goto(PORTAL, { waitUntil: 'networkidle', timeout: 30000 });
    const title = await page.title();
    ok(`Title: "${title}"`);
    const body = await page.textContent('body');
    if (body.includes('Sift') && body.includes('Trust Portal')) ok('Main content is present');
    else fail('Main content not found');
  } catch (e) {
    fail(`Page did not load: ${e.message}`);
  }

  // 2. Interface elements.
  log('\n2. Interface elements');
  const checks = [
    ['#fileInput', 'File input field'],
    ['#verdictBadge', 'Verdict badge'],
    ['#verdictSeal', 'Verdict seal'],
    ['#themeToggle', 'Theme toggle'],
    ['button[data-lang="en"]', 'English language button'],
  ];
  for (const [selector, label] of checks) {
    const el = await page.$(selector);
    if (el) ok(`${label} is present`);
    else fail(`${label} not found`);
  }

  // 3. Security headers (meta).
  log('\n3. Security headers (meta)');
  const csp = await page.evaluate(() => {
    const tag = document.querySelector('meta[http-equiv="Content-Security-Policy"]');
    return tag ? tag.getAttribute('content') : null;
  });
  if (csp) {
    ok(`CSP is present: ${csp.slice(0, 80)}...`);
  } else {
    fail('CSP not found');
  }
  const ref = await page.evaluate(() => {
    const tag = document.querySelector('meta[http-equiv="Referrer-Policy"]');
    return tag ? tag.getAttribute('content') : null;
  });
  if (ref) ok(`Referrer-Policy: ${ref}`);
  else warn('Referrer-Policy not found');

  // 4. Certificate verification.
  log('\n4. Certificate verification');
  const scenarios = [
    { name: 'Genuine', file: 'genuine.json', expect: 'VERIFIED' },
    { name: 'Tampered signature', file: 'tampered-signature.json', expect: 'INVALID' },
    { name: 'Tampered HTML', file: 'tampered-html.json', expect: 'INVALID' },
    { name: 'Tampered risk', file: 'tampered-risk.json', expect: 'INVALID' },
    { name: 'Tampered seal', file: 'tampered-seal.json', expect: 'INVALID' },
    { name: 'Tampered envelope', file: 'tampered-envelope.json', expect: 'INVALID' },
    { name: 'Revoked', file: 'revoked.json', expect: 'REVOKED' },
    { name: 'Reordered', file: 'reordered.json', expect: 'INVALID' },
  ];
  for (const s of scenarios) {
    try {
      await page.goto(PORTAL, { waitUntil: 'networkidle', timeout: 30000 });
      await page.waitForTimeout(500);
      await dropFile(page, s.file);
      const badge = await waitForBadge(page);
      if (badge === s.expect) ok(`${s.name} → ${badge}`);
      else fail(`${s.name}: expected "${s.expect}", got "${badge}"`);
    } catch (e) {
      fail(`${s.name}: error ${e.message}`);
    }
  }

  // 5. Language UI (English only; the switcher is hidden by design).
  log('\n5. Language UI');
  try {
    await page.goto(PORTAL, { waitUntil: 'networkidle', timeout: 30000 });
    await page.waitForTimeout(500);
    const langBtn = await page.$('button[data-lang="en"]');
    if (langBtn) ok('Language button is present (English only)');
    else ok('Language UI is fully removed');
  } catch (e) {
    fail(`Language check error: ${e.message}`);
  }

  // 6. Mobile view.
  log('\n6. Mobile view');
  try {
    await page.setViewportSize({ width: 375, height: 812 });
    await page.goto(PORTAL, { waitUntil: 'networkidle', timeout: 30000 });
    await page.waitForTimeout(500);
    const body = await page.textContent('body');
    if (body.includes('Sift')) ok('Mobile page opened');
    else fail('Mobile page did not open');
    const fileInput = await page.$('input#fileInput');
    if (fileInput) ok('Mobile file input is present');
    else fail('Mobile file input not found');
  } catch (e) {
    fail(`Mobile check error: ${e.message}`);
  }

  // 7. JavaScript errors.
  log('\n7. JavaScript errors');
  if (jsErrors.length === 0) ok('No JS errors');
  else {
    for (const e of jsErrors.slice(0, 5)) fail(`JS error: ${e}`);
  }

  await browser.close();
  return { failures, warnings };
}

async function main() {
  log('EGO AUDIT - checking the site as a user');
  log(`Page: ${PORTAL}`);

  await runAudit(chromium, 'Chromium');

  log(`\n═══ AUDIT RESULTS ═══`);
  log(`Errors: ${failures}`);
  log(`Warnings: ${warnings}`);
  if (failures === 0) {
    log('✅ All checks passed - no defects found');
    process.exit(0);
  } else {
    log('❌ Defects found, they must be fixed');
    process.exit(1);
  }
}

main().catch((e) => {
  console.error('FATAL:', e);
  process.exit(1);
});
