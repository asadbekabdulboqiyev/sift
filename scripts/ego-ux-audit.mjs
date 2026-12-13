#!/usr/bin/env node
//
// ego-ux-audit.mjs — deep UX/UI/logic audit of the built Trust Portal: every
// tab, button, input and state exercised in a real browser, plus keyboard
// navigation, responsive layout at three widths, overflow resilience, theme
// switching, downloads, clipboard and paste handling.
//
// Usage: node scripts/ego-ux-audit.mjs
// Exit:  0 when every check passes, 1 otherwise.

import { chromium } from 'playwright';
import { readFileSync } from 'node:fs';
import { resolve, join } from 'node:path';

const PORTAL = 'file://' + resolve('docs/verify/index.html');
const CERTS = resolve('web/trust-portal/sample/certificates');
const fixture = (name) => readFileSync(join(CERTS, name));

let failures = 0;
let warnings = 0;
function fail(msg) { failures++; console.log(`  ✖ ${msg}`); }
function warn(msg) { warnings++; console.log(`  ⚠ ${msg}`); }
function ok(msg) { console.log(`  ✔ ${msg}`); }

const browser = await chromium.launch();
const context = await browser.newContext({ acceptDownloads: true, permissions: ['clipboard-read', 'clipboard-write'] });
const page = await context.newPage();

const jsErrors = [];
page.on('console', (msg) => { if (msg.type() === 'error') jsErrors.push(msg.text()); });
page.on('pageerror', (err) => jsErrors.push(err.message));

const badge = () => page.evaluate(() => document.getElementById('verdictBadge')?.textContent || '');
const stateOf = (id) => page.evaluate((i) => document.getElementById(i)?.dataset.state || '', id);
const visible = (sel) => page.evaluate((s) => {
  const n = document.querySelector(s);
  if (!n) return false;
  const style = getComputedStyle(n);
  return style.display !== 'none' && style.visibility !== 'hidden' && n.offsetParent !== null;
}, sel);

async function waitBadge(pred, label, timeout = 20000) {
  for (let i = 0; i < timeout / 200; i++) {
    if (pred(await badge())) { ok(label); return true; }
    await page.waitForTimeout(200);
  }
  fail(`${label} (badge stayed "${await badge()}")`);
  return false;
}

async function fresh() {
  await page.goto(PORTAL, { waitUntil: 'load' });
  await page.waitForTimeout(400);
}

/* -------------------------------- 1. load -------------------------------- */
console.log('\n1. Initial load');
await fresh();
ok(`title: ${await page.title()}`);
if ((await badge()) === 'AWAITING EVIDENCE') ok('idle verdict is AWAITING EVIDENCE');
else fail(`idle verdict is "${await badge()}"`);

/* -------------------------------- 2. tabs -------------------------------- */
console.log('\n2. Tabs (click, ARIA, keyboard)');
for (const [tab, panel] of [['tabFile', 'panelFile'], ['tabDemo', 'panelDemo'], ['tabScan', 'panelScan']]) {
  await page.click(`#${tab}`);
  await page.waitForTimeout(150);
  const selected = await page.getAttribute(`#${tab}`, 'aria-selected');
  const panelShown = await visible(`#${panel}`);
  const othersHidden = await page.evaluate((p) => {
    return ['panelScan', 'panelFile', 'panelDemo'].filter((x) => x !== p).every((x) => {
      const n = document.getElementById(x);
      return n.hidden || getComputedStyle(n).display === 'none';
    });
  }, panel);
  if (selected === 'true' && panelShown && othersHidden) ok(`${tab}: selected, panel visible, others hidden`);
  else fail(`${tab}: aria-selected=${selected} panel=${panelShown} othersHidden=${othersHidden}`);
}
// Keyboard: focus the first tab, ArrowRight must move to the next tab.
await page.focus('#tabScan');
await page.keyboard.press('ArrowRight');
await page.waitForTimeout(150);
const afterArrow = await page.evaluate(() => document.activeElement?.id || '');
if (afterArrow === 'tabFile') ok('ArrowRight moves focus to the next tab');
else fail(`ArrowRight focused "${afterArrow}" instead of tabFile`);

/* ----------------------------- 3. theme toggle ---------------------------- */
console.log('\n3. Theme toggle');
const themeOf = () => page.evaluate(() => document.documentElement.dataset.theme || 'auto');
const before = await themeOf();
await page.click('#themeToggle');
await page.waitForTimeout(100);
const after = await themeOf();
if (after !== before) ok(`theme changed: ${before} -> ${after}`);
else fail(`theme did not change (${before})`);
await page.click('#themeToggle');
await page.waitForTimeout(100);
if ((await themeOf()) !== after) ok('theme toggles back');

/* ------------------------------- 4. scan tab ------------------------------ */
console.log('\n4. Scan tab (payload input)');
await page.click('#tabScan');
// Empty payload: must explain, not crash.
await page.fill('#qrInput', '');
await page.click('#qrVerify');
await page.waitForTimeout(400);
if (['ERROR', 'AWAITING EVIDENCE'].includes(await badge())) ok('empty payload is handled gracefully');
else fail(`empty payload gave "${await badge()}"`);
// Garbage text.
await page.fill('#qrInput', 'this is not a payload');
await page.click('#qrVerify');
await page.waitForTimeout(400);
if ((await badge()) === 'ERROR') ok('garbage payload -> ERROR');
else fail(`garbage payload gave "${await badge()}"`);
// Compact detached URL payload: #det=digest+sig+issuer (261 hex chars).
const det = (() => {
  const cert = JSON.parse(fixture('genuine.json'));
  return cert.public_key;
})();
await page.fill('#qrInput', `https://verify.invalid/#det=${'ab'.repeat(32)}${'cd'.repeat(64)}${det}`);
await page.click('#qrVerify');
await waitBadge((b) => b === 'SIGNATURE INVALID' || b === 'SIGNATURE VALID', 'detached payload is parsed and verified');
// #qrStop must be hidden while the camera is off.
if (!(await visible('#qrStop'))) ok('#qrStop is hidden while the camera is off');
else fail('#qrStop is visible with no camera running');

/* ------------------------------- 5. file tab ------------------------------ */
console.log('\n5. File tab (drop, bad input, size cap)');
await page.click('#tabFile');
await page.setInputFiles('input#fileInput', { name: 'genuine.json', mimeType: 'application/json', buffer: fixture('genuine.json') });
await waitBadge((b) => b === 'VERIFIED', 'genuine certificate -> VERIFIED');
await page.setInputFiles('input#fileInput', { name: 'garbage.json', mimeType: 'application/json', buffer: Buffer.from('not json at all') });
await waitBadge((b) => b === 'ERROR', 'garbage JSON -> ERROR');
await page.setInputFiles('input#fileInput', { name: 'evil.exe', mimeType: 'application/octet-stream', buffer: Buffer.from('MZ...') });
await waitBadge((b) => b === 'ERROR', 'unsupported file type -> ERROR');

/* -------------------------------- 6. demo tab ----------------------------- */
console.log('\n6. Demo tab (load, tamper, restore, certificate sample)');
await page.click('#tabDemo');
await page.click('#loadSample');
await waitBadge((b) => b === 'VERIFIED', 'sample bundle -> VERIFIED');
await page.click('label[for="tamperToggle"]');
await waitBadge((b) => b === 'INVALID', 'tampered bundle -> INVALID');
const tamperNote = await page.evaluate(() => document.getElementById('demoNote')?.textContent || '');
if (tamperNote.includes('->') || tamperNote.includes('→')) ok(`tamper note explains the change: ${tamperNote.slice(0, 60)}`);
else warn(`tamper note is not explanatory: "${tamperNote.slice(0, 60)}"`);
await page.click('label[for="tamperToggle"]');
await waitBadge((b) => b === 'VERIFIED', 'restore -> VERIFIED again');
await page.click('#loadCertSample');
await waitBadge((b) => b === 'VERIFIED', 'sample audit certificate -> VERIFIED');

/* ------------------------------ 7. facts panel ---------------------------- */
console.log('\n7. Facts panel (download, share, histogram)');
const downloadReady = await page.evaluate(() => {
  const b = document.getElementById('downloadVerdict');
  return b && !b.disabled;
});
if (downloadReady) ok('#downloadVerdict is enabled after a verdict');
else fail('#downloadVerdict is disabled after a verdict');
const [download] = await Promise.all([
  page.waitForEvent('download', { timeout: 10000 }).catch(() => null),
  page.click('#downloadVerdict'),
]);
if (download) ok(`verdict downloads as "${download.suggestedFilename()}"`);
else fail('clicking #downloadVerdict produced no download');
await page.click('#shareLink');
await page.waitForTimeout(500);
const shareNote = await page.evaluate(() => document.getElementById('shareNote')?.textContent || '');
if (shareNote.length > 0) ok(`share action reports: "${shareNote.slice(0, 50)}"`);
else warn('share action produced no note');
const histShown = await visible('#histWrap');
ok(`histogram card ${histShown ? 'is shown' : 'is hidden'} for the sample bundle`);

/* ------------------------------- 8. registry ------------------------------ */
console.log('\n8. Trust registry (import, export, rows)');
const rowsBefore = await page.evaluate(() => document.querySelectorAll('#registryList > *').length);
const trust = JSON.stringify({ format: 'sift-trust/v1', issuers: [{ key: 'aa'.repeat(32), label: 'Imported QA' }] });
await page.setInputFiles('input#trustInput', { name: 'trust.json', mimeType: 'application/json', buffer: Buffer.from(trust) });
await page.waitForTimeout(500);
const rowsAfter = await page.evaluate(() => document.querySelectorAll('#registryList > *').length);
if (rowsAfter > rowsBefore) ok(`import adds a registry row (${rowsBefore} -> ${rowsAfter})`);
else fail(`import did not add a row (${rowsBefore} -> ${rowsAfter})`);
const [exported] = await Promise.all([
  page.waitForEvent('download', { timeout: 10000 }).catch(() => null),
  page.click('#exportTrust'),
]);
if (exported) ok(`registry exports as "${exported.suggestedFilename()}"`);
else fail('clicking #exportTrust produced no download');
const removeButtons = await page.evaluate(() => document.querySelectorAll('#registryList [data-remove]').length);
if (removeButtons > 0) {
  await page.evaluate(() => document.querySelector('#registryList [data-remove]').click());
  await page.waitForTimeout(300);
  const rowsAfterRemove = await page.evaluate(() => document.querySelectorAll('#registryList > *').length);
  if (rowsAfterRemove < rowsAfter) ok('removing an entry deletes its row');
  else fail('removing an entry left the row count unchanged');
} else warn('no remove button in the registry rows');

/* ----------------------------- 9. paste intake ---------------------------- */
console.log('\n9. Paste handling');
await fresh();
const pasted = await page.evaluate(async (text) => {
  const dt = new DataTransfer();
  dt.items.add(new File([text], 'pasted.json', { type: 'application/json' }));
  const ev = new ClipboardEvent('paste', { clipboardData: dt, bubbles: true, cancelable: true });
  document.dispatchEvent(ev);
  return ev.defaultPrevented;
}, fixture('genuine.json').toString('utf8'));
await waitBadge((b) => b === 'VERIFIED', 'pasted certificate verifies');
ok(`paste event was handled (defaultPrevented=${pasted})`);

/* -------------------------- 10. responsive layout ------------------------- */
console.log('\n10. Responsive layout (no horizontal overflow)');
for (const [w, h, label] of [[375, 812, 'mobile'], [768, 1024, 'tablet'], [1440, 900, 'desktop']]) {
  await page.setViewportSize({ width: w, height: h });
  await page.waitForTimeout(300);
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  if (overflow <= 1) ok(`${label} ${w}x${h}: no horizontal overflow`);
  else fail(`${label} ${w}x${h}: horizontal overflow of ${overflow}px`);
  const tabsVisible = await visible('#tabScan');
  if (tabsVisible) ok(`${label}: tabs visible`);
  else fail(`${label}: tabs not visible`);
}
await page.setViewportSize({ width: 1440, height: 900 });

/* ------------------------- 11. long-content resilience -------------------- */
console.log('\n11. Long-content resilience');
const longCert = JSON.parse(fixture('genuine.json'));
longCert.assessment.target = 'https://' + 'sub.'.repeat(80) + 'example.com/' + 'x'.repeat(400);
longCert.assessment.issuer = 'I'.repeat(300);
longCert.assessment.findings[0].title = 'T'.repeat(600);
await page.setInputFiles('input#fileInput', { name: 'long.json', mimeType: 'application/json', buffer: Buffer.from(JSON.stringify(longCert)) });
await waitBadge((b) => b === 'VERIFIED' || b === 'INVALID', 'very long fields do not hang the verifier');
const overflowLong = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
if (overflowLong <= 1) ok('long fields do not overflow the layout');
else fail(`long fields overflow by ${overflowLong}px`);

/* ----------------------------- 12. keyboard ------------------------------- */
console.log('\n12. Keyboard navigation');
await fresh();
await page.keyboard.press('Tab');
const firstFocus = await page.evaluate(() => document.activeElement?.textContent?.trim().slice(0, 30) || document.activeElement?.id || '');
if (/skip/i.test(firstFocus)) ok(`first Tab reaches the skip link ("${firstFocus}")`);
else warn(`first Tab focused "${firstFocus}" (expected the skip link)`);
const focusVisible = await page.evaluate(() => {
  const n = document.activeElement;
  if (!n) return false;
  const s = getComputedStyle(n);
  return s.outlineStyle !== 'none' || s.boxShadow !== 'none';
});
if (focusVisible) ok('the focused element has a visible focus indicator');
else fail('the focused element has no visible focus indicator');

/* ----------------------------- 13. dark theme ----------------------------- */
console.log('\n13. Dark theme render');
await page.click('#themeToggle');
await page.waitForTimeout(300);
const darkOverflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
if (darkOverflow <= 1) ok('dark theme has no horizontal overflow');
else fail(`dark theme overflows by ${darkOverflow}px`);
const darkBg = await page.evaluate(() => getComputedStyle(document.body).backgroundColor);
ok(`dark body background: ${darkBg}`);

/* ------------------------------ 14. deep link ----------------------------- */
console.log('\n14. Deep link (#det=) on load');
const detHash = `#det=${'ab'.repeat(32)}${'cd'.repeat(64)}${'ef'.repeat(32)}`;
await page.goto(PORTAL + detHash, { waitUntil: 'load' });
await waitBadge((b) => b === 'SIGNATURE INVALID' || b === 'SIGNATURE VALID', 'deep-linked detached payload verifies on load');

/* ------------------------------- 15. console ------------------------------ */
console.log('\n15. Console errors across the whole audit');
if (jsErrors.length === 0) ok('no console errors or unhandled rejections');
else {
  for (const e of [...new Set(jsErrors)].slice(0, 6)) fail(`console: ${e}`);
}

await browser.close();

console.log(`\n═══ UX AUDIT: ${failures === 0 ? 'PASS' : 'FAIL'} ═══`);
console.log(`failures=${failures} warnings=${warnings}`);
process.exit(failures === 0 ? 0 : 1);
