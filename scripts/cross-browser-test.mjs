#!/usr/bin/env node
//
// cross-browser-test.mjs — run the Trust Portal verification scenarios
// in multiple browsers (Chromium, Firefox) using Playwright.
//
// Usage:
//   node scripts/cross-browser-test.mjs
//
// Exit: 0 if all scenarios pass in all browsers, 1 otherwise.

import { chromium, firefox, webkit } from 'playwright';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

const PORTAL = 'file://' + join(process.cwd(), 'docs/verify/index.html');
const SAMPLES_DIR = join(process.cwd(), 'web/trust-portal/sample/certificates');

function samplePath(name) {
  return join(SAMPLES_DIR, name);
}

async function runScenario(browserName, page, scenario) {
  const { name, certFile, expectBadge, expectContains, expectNotContains } = scenario;

  const errors = [];
  try {
    await page.goto(PORTAL, { waitUntil: 'networkidle', timeout: 30000 });

    // Wait for the page to settle
    await page.waitForTimeout(1000);

    // Drop the certificate through the file input
    const buffer = readFileSync(samplePath(certFile));
    await page.setInputFiles('input#fileInput', {
      name: certFile,
      mimeType: 'application/json',
      buffer,
    });
    await page.waitForTimeout(2000);

    // Wait for verdict badge to appear
    let badge = '';
    for (let i = 0; i < 100; i++) {
      badge = await page.evaluate(() => {
        const el = document.getElementById('verdictBadge');
        return el ? el.textContent : '';
      });
      if (badge) break;
      await page.waitForTimeout(200);
    }

    if (!badge) {
      errors.push('no verdict badge appeared');
    } else if (expectBadge && badge !== expectBadge) {
      errors.push(`expected badge "${expectBadge}", got "${badge}"`);
    }

    if (expectContains) {
      const body = await page.textContent('body');
      for (const s of expectContains) {
        if (!body.includes(s)) {
          errors.push(`expected body to contain "${s}"`);
        }
      }
    }

    if (expectNotContains) {
      const body = await page.textContent('body');
      for (const s of expectNotContains) {
        if (body.includes(s)) {
          errors.push(`expected body NOT to contain "${s}"`);
        }
      }
    }
  } catch (e) {
    errors.push(e.message);
  }

  const status = errors.length === 0 ? 'PASS' : 'FAIL';
  console.log(`  [${browserName}] ${name}: ${status}`);
  for (const e of errors) console.log(`    - ${e}`);
  return errors.length === 0;
}

async function runBrowser(browserType, browserName) {
  console.log(`\n=== ${browserName} ===`);
  const browser = await browserType.launch();
  const page = await browser.newPage();
  let allPass = true;

  const scenarios = [
    // The fixture issuer is the demo key, whose private half is public: the
    // portal must label it DEMO, never VERIFIED. See the trust-store note.
    { name: 'genuine certificate verifies (demo issuer)', certFile: 'genuine.json', expectBadge: 'DEMO' },
    { name: 'tampered signature is INVALID', certFile: 'tampered-signature.json', expectBadge: 'INVALID' },
    { name: 'tampered HTML is INVALID', certFile: 'tampered-html.json', expectBadge: 'INVALID' },
    { name: 'tampered risk score is INVALID', certFile: 'tampered-risk.json', expectBadge: 'INVALID' },
    { name: 'tampered seal is INVALID', certFile: 'tampered-seal.json', expectBadge: 'INVALID' },
    { name: 'tampered envelope is INVALID', certFile: 'tampered-envelope.json', expectBadge: 'INVALID' },
    { name: 'revoked certificate is REVOKED', certFile: 'revoked.json', expectBadge: 'REVOKED' },
    { name: 'reordered findings is INVALID', certFile: 'reordered.json', expectBadge: 'INVALID' },
  ];

  for (const s of scenarios) {
    if (!(await runScenario(browserName, page, s))) allPass = false;
  }

  await browser.close();
  return allPass;
}

async function main() {
  let allOk = true;

  // Chromium
  const chromiumOk = await runBrowser(chromium, 'Chromium');
  if (!chromiumOk) allOk = false;

  // Firefox
  const firefoxOk = await runBrowser(firefox, 'Firefox');
  if (!firefoxOk) allOk = false;

  // WebKit (Safari's engine)
  const webkitOk = await runBrowser(webkit, 'WebKit (Safari engine)');
  if (!webkitOk) allOk = false;

  console.log(`\n=== Cross-browser test: ${allOk ? 'ALL PASS' : 'SOME FAILED'} ===`);
  process.exit(allOk ? 0 : 1);
}

main().catch((e) => {
  console.error('FATAL:', e);
  process.exit(1);
});
