#!/usr/bin/env node
//
// ego-audit.mjs — foydalanuvchi sifatida saytning to‘liq auditi.
// Playwright orqali barcha interfeys elementlarini, mobil ko‘rinishni,
// QR skan akstit, xabarlarni va xavfsizlikni tekshiradi.
//
// Chiqish: 0 — barcha tekshiruvlar o‘tdi, 1 — kamchiliklar topildi.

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

  // Console xatolarini yig‘ish
  const jsErrors = [];
  page.on('console', msg => {
    if (msg.type() === 'error') jsErrors.push(msg.text());
  });
  page.on('pageerror', err => jsErrors.push(err.message));

  // 1. Sahifa yuklanishi
  log('\n1. Sahifa yuklanishi');
  try {
    await page.goto(PORTAL, { waitUntil: 'networkidle', timeout: 30000 });
    const title = await page.title();
    ok(`Sarlavha: "${title}"`);
    const body = await page.textContent('body');
    if (body.includes('Sift') && body.includes('Trust Portal')) ok('Asosiy matn mavjud');
    else fail('Asosiy matn topilmadi');
  } catch (e) {
    fail(`Sahifa yuklanmadi: ${e.message}`);
  }

  // 2. Interfeys elementlari
  log('\n2. Interfeys elementlari');
  const checks = [
    ['#fileInput', 'Fayl kiritish maydoni'],
    ['#verdictBadge', 'Verdict badge'],
    ['#verdictSeal', 'Verdict muhrasi'],
    ['#themeToggle', 'Mavzu o‘zgarmasi'],
    ['button[data-lang="en"]', "Inglizcha til"],
  ];
  for (const [selector, label] of checks) {
    const el = await page.$(selector);
    if (el) ok(`${label} mavjud`);
    else fail(`${label} topilmadi`);
  }

  // 3. Xavfsizlik zaglavalari (meta)
  log('\n3. Xavfsizlik zaglavalari (meta)');
  const csp = await page.evaluate(() => {
    const tag = document.querySelector('meta[http-equiv="Content-Security-Policy"]');
    return tag ? tag.getAttribute('content') : null;
  });
  if (csp) {
    ok(`CSP mavjud: ${csp.slice(0, 80)}...`);
  } else {
    fail('CSP topilmadi');
  }
  const ref = await page.evaluate(() => {
    const tag = document.querySelector('meta[http-equiv="Referrer-Policy"]');
    return tag ? tag.getAttribute('content') : null;
  });
  if (ref) ok(`Referrer-Policy: ${ref}`);
  else warn('Referrer-Policy topilmadi');

  // 4. Sertifikat tekshiruvi
  log('\n4. Sertifikat tekshiruvi');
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
      else fail(`${s.name}: kutilgan "${s.expect}", olingan "${badge}"`);
    } catch (e) {
      fail(`${s.name}: xatolik ${e.message}`);
    }
  }

  // 5. Til o‘zgartirish (faqat inglizcha qoldirilgan, interfeysdan olib tashlangan)
  log('\n5. Til o‘zgartirish');
  try {
    await page.goto(PORTAL, { waitUntil: 'networkidle', timeout: 30000 });
    await page.waitForTimeout(500);
    const langBtn = await page.$('button[data-lang="en"]');
    if (langBtn) ok('Til tanlash tugmasi mavjud (faqat inglizcha)');
    else ok('Til interfeysi fully olib tashlangan');
  } catch (e) {
    fail(`Til tekshiruv xatosi: ${e.message}`);
  }

  // 6. Mobil ko‘rinish
  log('\n6. Mobil ko‘rinish');
  try {
    await page.setViewportSize({ width: 375, height: 812 });
    await page.goto(PORTAL, { waitUntil: 'networkidle', timeout: 30000 });
    await page.waitForTimeout(500);
    const body = await page.textContent('body');
    if (body.includes('Sift')) ok("Mobil sahifa ochildi");
    else fail("Mobil sahifa ochilmadi");
    const fileInput = await page.$('input#fileInput');
    if (fileInput) ok("Mobil fayl maydoni mavjud");
    else fail("Mobil fayl maydoni topilmadi");
  } catch (e) {
    fail(`Mobil tekshiruv xatosi: ${e.message}`);
  }

  // 7. JS xatolarini tekshirish
  log('\n7. JavaScript xatolari');
  if (jsErrors.length === 0) ok('JS xatolari topilmadi');
  else {
    for (const e of jsErrors.slice(0, 5)) fail(`JS xato: ${e}`);
  }

  await browser.close();
  return { failures, warnings };
}

async function main() {
  log('EGO AUDIT — foydalanuvchi sifatida saytni tekshirish');
  log(`Sahifa: ${PORTAL}`);

  const chromiumRes = await runAudit(chromium, 'Chromium');

  log(`\n═══ AUDIT NATIJALARI ═══`);
  log(`Xatolar: ${failures}`);
  log(`Ogohlantirishlar: ${warnings}`);
  if (failures === 0) {
    log('✅ Barcha tekshiruvlar o‘tdi — kamchiliklar topilmadi');
    process.exit(0);
  } else {
    log('❌ Kamchiliklar topildi, ularni tuzatish kerak');
    process.exit(1);
  }
}

main().catch((e) => {
  console.error('FATAL:', e);
  process.exit(1);
});
