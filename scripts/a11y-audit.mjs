#!/usr/bin/env node
//
// a11y-audit.mjs — accessibility (screen reader / WCAG) audit of the built
// Trust Portal with axe-core, in Chromium and WebKit.
//
// Usage:
//   node scripts/a11y-audit.mjs
//
// Exit: 0 when no serious/critical violations are found, 1 otherwise.

import { chromium, webkit } from 'playwright';
import { readFileSync } from 'node:fs';
import { resolve, join } from 'node:path';

const PORTAL = 'file://' + resolve('docs/verify/index.html');
const AXE = readFileSync(resolve('node_modules/axe-core/axe.min.js'), 'utf8');

let failed = 0;

async function audit(browserType, browserName) {
  console.log(`\n=== ${browserName} ===`);
  const browser = await browserType.launch();
  const page = await browser.newPage();
  await page.goto(PORTAL, { waitUntil: 'networkidle', timeout: 30000 });
  await page.waitForTimeout(800);
  // Evaluate axe through the debugger protocol: an injected <script> tag
  // would be blocked by the page's hash-based CSP, and the audit must test
  // the portal exactly as shipped.
  await page.evaluate(AXE);
  const results = await page.evaluate(async () => {
    return await window.axe.run(document, {
      runOnly: { type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'best-practice'] },
    });
  });
  await browser.close();

  const byImpact = { critical: [], serious: [], moderate: [], minor: [] };
  for (const v of results.violations) (byImpact[v.impact] || byImpact.minor).push(v);

  for (const impact of ['critical', 'serious', 'moderate', 'minor']) {
    for (const v of byImpact[impact]) {
      const nodes = v.nodes.length;
      console.log(`  ${impact.padEnd(8)} ${v.id}: ${v.help} (${nodes} node${nodes === 1 ? '' : 's'})`);
      for (const n of v.nodes.slice(0, 3)) {
        console.log(`           ${n.target.join(' ')}`);
      }
    }
  }
  const blocker = byImpact.critical.length + byImpact.serious.length;
  if (blocker === 0) {
    console.log(`  ✔ no serious/critical violations (${byImpact.moderate.length} moderate, ${byImpact.minor.length} minor)`);
  } else {
    console.log(`  ✖ ${blocker} serious/critical violation(s)`);
    failed += blocker;
  }
  return results;
}

const chromiumRes = await audit(chromium, 'Chromium');
await audit(webkit, 'WebKit (Safari engine)');

console.log(`\n=== A11Y RESULT: ${failed === 0 ? 'PASS' : 'FAIL'} ===`);
process.exit(failed === 0 ? 0 : 1);
