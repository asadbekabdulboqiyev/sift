#!/usr/bin/env node
//
// pwa-offline-test.mjs — prove the Trust Portal keeps working offline once its
// service worker has been installed.
//
// The page registers the worker only on https (production); this test serves
// docs/verify over http://127.0.0.1 and registers it explicitly so the offline
// path is exercised in CI too.
//
// Usage: node scripts/pwa-offline-test.mjs
// Exit: 0 when the portal renders AND verifies a certificate offline, 1 otherwise.

import { chromium } from 'playwright';
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { readFileSync } from 'node:fs';
import { join, extname, normalize, sep } from 'node:path';

const docs = normalize(join(process.cwd(), 'docs', 'verify'));
const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.json': 'application/json', '.webmanifest': 'application/manifest+json' };

const server = createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://127.0.0.1');
    let file = normalize(join(docs, decodeURIComponent(url.pathname)));
    if (!file.startsWith(docs + sep) && file !== docs) {
      res.statusCode = 403;
      res.end('forbidden');
      return;
    }
    if (url.pathname.endsWith('/')) file = join(file, 'index.html');
    const data = await readFile(file);
    res.setHeader('content-type', MIME[extname(file)] || 'application/octet-stream');
    res.end(data);
  } catch {
    res.statusCode = 404;
    res.end('not found');
  }
});
await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
const origin = `http://127.0.0.1:${server.address().port}`;

const browser = await chromium.launch();
const context = await browser.newContext();
const page = await context.newPage();
let failed = 0;
const ok = (m) => console.log(`  ok   ${m}`);
const bad = (m) => { failed++; console.log(`  FAIL ${m}`); };

await page.goto(origin + '/', { waitUntil: 'load' });

// The https-only guard is deliberately not satisfied here, so register by hand.
await page.evaluate(async () => {
  await navigator.serviceWorker.register('sw.js');
  await navigator.serviceWorker.ready;
});
ok('service worker installed');

// Reload once so the page is controlled by the worker.
await page.reload({ waitUntil: 'load' });
if (await page.evaluate(() => !!navigator.serviceWorker.controller)) ok('page is controlled by the service worker');
else bad('page is not controlled by the service worker');

// Offline: the shell must render from the cache and verification must still
// work end to end (Web Crypto and the worker need no network).
await context.setOffline(true);
try {
  await page.reload({ waitUntil: 'load', timeout: 15000 });
  const title = await page.title();
  const hasApp = await page.evaluate(() => !!document.getElementById('fileInput'));
  if (title.includes('Sift') && hasApp) ok(`offline reload renders the portal ("${title}")`);
  else bad(`offline reload rendered title="${title}" app=${hasApp}`);

  const cert = readFileSync(join(process.cwd(), 'web/trust-portal/sample/certificates/genuine.json'));
  await page.setInputFiles('input#fileInput', { name: 'genuine.json', mimeType: 'application/json', buffer: cert });
  let badge = '';
  for (let i = 0; i < 150; i++) {
    badge = await page.evaluate(() => document.getElementById('verdictBadge')?.textContent || '');
    if (badge === 'DEMO') break;
    await page.waitForTimeout(200);
  }
  // The fixture issuer is the demo key, so the honest badge is DEMO.
  if (badge === 'DEMO') ok('a certificate verifies while completely offline (demo issuer)');
  else bad(`offline verification ended at badge "${badge}"`);
} finally {
  await context.setOffline(false);
}

await browser.close();
server.close();
console.log(failed === 0 ? 'pwa-offline-test: OK' : `pwa-offline-test: FAILED (${failed})`);
process.exit(failed === 0 ? 0 : 1);
