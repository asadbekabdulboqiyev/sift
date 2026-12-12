#!/usr/bin/env node
// browser-smoke.mjs — end-to-end check of the built Trust Portal page in a
// real browser.
//
// portal.test.mjs covers the logic, but it cannot prove that the DOM actually
// wires that logic together (a renamed id, a missing listener or a broken tab
// would pass every Node test). This script serves docs/ over a local HTTP
// server, opens the built page in headless Chrome and asserts what the visitor
// sees:
//
//   1. a #vpmp= URL verifies automatically on load;
//   2. "Load sample certificate" shows VERIFIED (PINNED TRUST);
//   3. the tamper toggle flips it to INVALID (TAMPERED OR UNTRUSTED);
//   4. two dropped bundles produce the batch table and the field-level diff;
//   5. importing a trust store adds a session issuer;
//   6. the EN/UZ switch changes the verdict text.
//
// Usage:  node web/trust-portal/browser-smoke.mjs
// Exit:   0 when every assertion holds (or Chrome is unavailable), 1 otherwise.

import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { existsSync, mkdtempSync, rmSync, openSync, closeSync, readFileSync } from 'node:fs';
import { spawn } from 'node:child_process';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { dirname, join, extname, normalize, sep } from 'node:path';

const here = dirname(fileURLToPath(import.meta.url));
const docs = normalize(join(here, '..', '..', 'docs'));

const CHROME_CANDIDATES = [
  process.env.CHROME,
  '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
  '/usr/bin/google-chrome',
  '/usr/bin/google-chrome-stable',
  '/usr/bin/chromium',
  '/usr/bin/chromium-browser',
].filter(Boolean);
const chrome = CHROME_CANDIDATES.find((p) => existsSync(p));
if (!chrome) {
  console.log('browser-smoke: skipped (no Chrome/Chromium found; set CHROME to its path)');
  process.exit(0);
}

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.json': 'application/json',
  '.jsonl': 'application/jsonl',
  '.js': 'text/javascript',
  '.mjs': 'text/javascript',
  '.css': 'text/css',
};

/* ------------------------------ the harness ------------------------------ */

function harness(mode, payload) {
  const urlMode = mode === 'url';
  return `<!doctype html>
<html><head><meta charset="utf-8"><title>pending</title></head>
<body>
<iframe id="f" style="width:1100px;height:700px"
  src="${urlMode ? `/verify/index.html#vpmp=${payload}` : '/verify/index.html'}"></iframe>
<script>
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
// Under --virtual-time-budget the clock races ahead of real async work, so a
// fixed sleep is a race. Poll for the condition instead: every iteration
// yields, letting pending file reads and Ed25519 checks finish.
const waitFor = async (fn, tries = 200) => {
  for (let i = 0; i < tries; i++) {
    if (fn()) return true;
    await sleep(100);
  }
  return false;
};
const f = document.getElementById('f');
f.addEventListener('load', async () => {
  const d = f.contentDocument;
  const out = {};
  try {
    const v = d.getElementById('verdict');
    if (${urlMode}) {
      await sleep(1200);
      out.auto = v.dataset.state + '|' + d.getElementById('verdictBadge').textContent;
    } else {
      d.getElementById('tabDemo').click();
      d.getElementById('loadSample').click();
      await waitFor(() => v.dataset.state === 'verified');
      out.sample = v.dataset.state + '|' + d.getElementById('verdictBadge').textContent + '|' + d.querySelectorAll('#factTable > div').length;
      d.getElementById('tamperToggle').click();
      await waitFor(() => v.dataset.state === 'invalid');
      out.tamper = v.dataset.state + '|' + d.getElementById('verdictBadge').textContent + '|hints=' + d.querySelectorAll('#verdictHints .hint-item').length;
      d.getElementById('tamperToggle').click();
      await waitFor(() => v.dataset.state === 'verified');

      const bundle = d.getElementById('sample-bundle').textContent.trim();
      const other = bundle.split('api/checkout').join('api/checkouu');
      const dt = new DataTransfer();
      dt.items.add(new File([bundle], 'cert-a.json', { type: 'application/json' }));
      dt.items.add(new File([other], 'cert-b.json', { type: 'application/json' }));
      const fi = d.getElementById('fileInput');
      fi.files = dt.files;
      fi.dispatchEvent(new Event('change', { bubbles: true }));
      await waitFor(() => !d.getElementById('batchWrap').hidden);
      out.batch = 'wrap=' + !d.getElementById('batchWrap').hidden + '|rows=' + d.querySelectorAll('.batch-row.clickable').length + '|diff=' + !d.getElementById('diffWrap').hidden + '|diffRows=' + d.querySelectorAll('.diff-row:not(.head)').length + '|files=' + fi.files.length + '|note=' + (d.getElementById('dropNote').textContent || '').slice(0, 60);

      const trust = JSON.stringify({ format: 'sift-trust/v1', issuers: [{ key: 'aa'.repeat(32), label: 'Imported QA' }] });
      const tdt = new DataTransfer();
      tdt.items.add(new File([trust], 'extra-trust.json', { type: 'application/json' }));
      const ti = d.getElementById('trustInput');
      ti.files = tdt.files;
      ti.dispatchEvent(new Event('change', { bubbles: true }));
      await waitFor(() => d.querySelectorAll('.registry-row').length === 2);
      out.registry = 'rows=' + d.querySelectorAll('.registry-row').length + '|sources=' + [...d.querySelectorAll('.registry-source')].map((x) => x.textContent).join(',');

      d.getElementById('tabDemo').click();
      d.getElementById('loadCertSample').click();
      await waitFor(() => v.dataset.state === 'verified');
      out.cert = v.dataset.state + '|' + d.getElementById('verdictBadge').textContent + '|checks=' + d.querySelectorAll('.check').length;

      const certText = d.getElementById('sample-certificate').textContent;
      const cdt = new DataTransfer();
      cdt.items.add(new File([certText], 'audit-cert.json', { type: 'application/json' }));
      const fi2 = d.getElementById('fileInput');
      fi2.files = cdt.files;
      fi2.dispatchEvent(new Event('change', { bubbles: true }));
      await waitFor(() => (d.getElementById('dropNote').textContent || '').includes('certificate'));
      out.certDrop = d.getElementById('verdict').dataset.state + '|' + d.getElementById('verdictBadge').textContent;

      d.querySelector('[data-lang="uz"]').click();
      await waitFor(() => d.getElementById('tabScan').textContent === 'Skan / havola');
      out.uz = d.getElementById('verdictTitle').textContent;
      out.uzTab = d.getElementById('tabScan').textContent;
    }
  } catch (e) {
    out.error = String((e && e.stack) || e);
  }
  document.title = Object.entries(out).map(([k, x]) => k + '=' + x).join(' || ');
});
</script>
</body></html>`;
}

/* -------------------------------- server --------------------------------- */

const server = createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://127.0.0.1');
    if (url.pathname === '/__smoke.html') {
      res.setHeader('content-type', 'text/html; charset=utf-8');
      res.end(harness(url.searchParams.get('mode') || 'interactive', url.searchParams.get('payload') || ''));
      return;
    }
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
const port = server.address().port;

/* --------------------------------- run ----------------------------------- */

function runChrome(url) {
  // Async on purpose: the HTTP server lives in this process, so blocking the
  // event loop with spawnSync would starve the page Chrome is waiting for.
  // A fresh profile per run: otherwise a Chrome already running under the
  // default profile receives the URL and exits without printing the DOM.
  const profile = mkdtempSync(join(tmpdir(), 'sift-chrome-'));
  const domPath = join(profile, 'dom.html');
  const fd = openSync(domPath, 'w');
  const args = [
    '--headless=new',
    '--disable-gpu',
    '--no-first-run',
    '--no-sandbox',
    `--user-data-dir=${profile}`,
    '--virtual-time-budget=40000',
    '--dump-dom',
    url,
  ];
  return new Promise((resolve, reject) => {
    let settled = false;
    const cleanup = () => {
      try {
        closeSync(fd);
      } catch {
        /* already closed */
      }
      rmSync(profile, { recursive: true, force: true });
    };
    const finish = (fn, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      cleanup();
      fn(value);
    };
    // stdout goes to a file, not a pipe: Chrome's helper processes inherit the
    // pipe and keep it open, so waiting for EOF can hang after the browser exits.
    const child = spawn(chrome, args, { stdio: ['ignore', fd, 'ignore'] });
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      finish(reject, new Error('chrome timed out'));
    }, 120000);
    child.on('error', (e) => finish(reject, e));
    child.on('exit', (code) => {
      if (code !== 0) {
        finish(reject, new Error(`chrome exited ${code}`));
        return;
      }
      try {
        const out = readFileSync(domPath, 'utf8');
        const m = out.match(/<title>([^<]*)<\/title>/);
        finish(resolve, m ? m[1].replace(/&gt;/g, '>').replace(/&lt;/g, '<').replace(/&amp;/g, '&') : '');
      } catch (e) {
        finish(reject, e);
      }
    });
  });
}

const bundle = JSON.parse(await readFile(join(here, 'sample', 'sift-demo-certificate.json'), 'utf8'));
const samples = (await readFile(join(here, 'sample', 'sift-demo-certificate.samples.jsonl'), 'utf8')).trim();
const payload = Buffer.from(JSON.stringify({ bundle, samples })).toString('base64url');

let failed = 0;
async function check(name, run, assertions) {
  let title = '';
  try {
    title = await run();
  } catch (e) {
    console.log(`  FAIL ${name}: ${e.message}`);
    failed++;
    return;
  }
  const bad = assertions.filter(([needle]) => !title.includes(needle)).map(([needle, why]) => `${why}: ${needle} not in "${title}"`);
  console.log(`  ${bad.length ? 'FAIL' : 'ok  '} ${name}${bad.length ? '' : `  ${title.slice(0, 110)}`}`);
  for (const b of bad) console.log(`       ${b}`);
  if (bad.length) failed++;
}

try {
  await check('url-hash auto-verify', () => runChrome(`http://127.0.0.1:${port}/__smoke.html?mode=url&payload=${payload}`), [
    ['auto=verified|VERIFIED', 'a #vpmp= URL must verify on load'],
  ]);

  await check('interactive demo', () => runChrome(`http://127.0.0.1:${port}/__smoke.html?mode=interactive`), [
    ['sample=verified|VERIFIED', 'the sample must be pinned-verified'],
    ['tamper=invalid|INVALID', 'one byte must flip the verdict'],
    ['hints=1', 'the failed check must be explained'],
    ['batch=wrap=true|rows=2', 'two dropped bundles must be listed'],
    ['diff=true|diffRows=1', 'the two bundles must be diffed'],
    ['registry=rows=2|sources=Shipped,Session', 'an imported store must appear as a session issuer'],
    ['cert=verified|VERIFIED', 'the signed certificate sample must verify as pinned'],
    ['certDrop=verified|VERIFIED', 'a dropped certificate JSON must verify'],
    ['uzTab=Skan / havola', 'the Uzbek switch must translate the interface'],
  ]);
} finally {
  server.close();
}

if (failed) {
  console.log(`browser-smoke: FAILED (${failed} scenario(s))`);
  process.exit(1);
}
console.log('browser-smoke: OK');
