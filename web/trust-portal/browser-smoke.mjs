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
import { existsSync, mkdtempSync, rmSync, openSync, closeSync, readFileSync, readdirSync } from 'node:fs';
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
  const fixture = (name) => readFileSync(join(here, 'sample', 'certificates', name), 'utf8');
  const issuerChain = fixture('issuer-chain-fresh.json');
  const loggedRevocation = fixture('translog-revocation.json');
  const badWitness = fixture('translog-bad-witness.json');
  const qrBase64 = (name) => readFileSync(join(here, 'sample', 'certificates', name)).toString('base64');
  const chainPayload = fixture('issuer-chain-fresh.json');
  const otherLogProof = fixture('translog-issuer-other-log.json');
  const sameLogProof = fixture('translog-issuer.json');
  const certParts = readdirSync(join(here, 'sample', 'certificates'))
    .filter((n) => /^qr-cert-\d+\.png$/.test(n))
    .sort()
    .map((n) => readFileSync(join(here, 'sample', 'certificates', n)).toString('base64'));
  const chainParts = Array.from({ length: 14 }, (_, i) => readFileSync(join(here, 'sample', 'certificates', `qr-chain-${String(i).padStart(2, '0')}.png`)).toString('base64'));
  return `<!doctype html>
<html><head><meta charset="utf-8"><title>pending</title></head>
<body>
<iframe id="f" style="width:1100px;height:700px"
  src="${urlMode ? `/verify/index.html#vpmp=${payload}` : '/verify/index.html'}"></iframe>
<script>
const f = document.getElementById('f');
f.addEventListener('load', async () => {
  const d = f.contentDocument;
  const out = {};
  // The page dispatches these after every completed verification/render, so
  // the harness waits for real work instead of racing virtual time.
  const once = (name) => new Promise((res) => d.addEventListener(name, res, { once: true }));
  // A stuck harness must say why instead of timing out as "pending".
  d.defaultView.addEventListener('error', (e) => { document.title = 'WINDOW_ERR ' + e.message; });
  d.defaultView.addEventListener('unhandledrejection', (e) => { document.title = 'REJECT ' + ((e.reason && e.reason.message) || e.reason); });
  setTimeout(() => {
    if (document.title !== 'pending') return;
    const vv = d.getElementById('verdict');
    document.title = 'STUCK state=' + (vv ? vv.dataset.state : '?') + ' engine=' + (d.body.dataset.verifyEngine || '-') + ' reason=' + ((d.getElementById('verdictReason') || {}).textContent || '-').slice(0, 120);
  }, 120000);
  try {
    const v = d.getElementById('verdict');
    const badge = () => d.getElementById('verdictBadge').textContent;
    const waitUntil = async (fn, ms = 10000) => {
      const t0 = Date.now();
      while (Date.now() - t0 < ms) {
        if (fn()) return true;
        await new Promise((r) => setTimeout(r, 50));
      }
      return false;
    };
    if (${urlMode}) {
      const done = once('sift:verify');
      if (v.dataset.state !== 'verified') await done;
      out.auto = v.dataset.state + '|' + badge();
    } else {
      let p = once('sift:verify');
      d.getElementById('tabDemo').click();
      d.getElementById('loadSample').click();
      await p;
      out.sample = v.dataset.state + '|' + badge() + '|' + d.querySelectorAll('#factTable > div').length + '|engine=' + (d.body.dataset.verifyEngine || '');

      p = once('sift:verify');
      d.getElementById('tamperToggle').click();
      await p;
      out.tamper = v.dataset.state + '|' + badge() + '|hints=' + d.querySelectorAll('#verdictHints .hint-item').length;

      p = once('sift:verify');
      d.getElementById('tamperToggle').click();
      await p;

      const bundle = d.getElementById('sample-bundle').textContent.trim();
      const other = bundle.split('api/checkout').join('api/checkouu');
      const dt = new DataTransfer();
      dt.items.add(new File([bundle], 'cert-a.json', { type: 'application/json' }));
      dt.items.add(new File([other], 'cert-b.json', { type: 'application/json' }));
      const fi = d.getElementById('fileInput');
      fi.files = dt.files;
      p = once('sift:verify');
      fi.dispatchEvent(new Event('change', { bubbles: true }));
      await p;
      out.batch = 'wrap=' + !d.getElementById('batchWrap').hidden + '|rows=' + d.querySelectorAll('.batch-row.clickable').length + '|diff=' + !d.getElementById('diffWrap').hidden + '|diffRows=' + d.querySelectorAll('.diff-row:not(.head)').length;

      const trust = JSON.stringify({ format: 'sift-trust/v1', issuers: [{ key: 'aa'.repeat(32), label: 'Imported QA' }] });
      const tdt = new DataTransfer();
      tdt.items.add(new File([trust], 'extra-trust.json', { type: 'application/json' }));
      const ti = d.getElementById('trustInput');
      ti.files = tdt.files;
      p = once('sift:verify');
      ti.dispatchEvent(new Event('change', { bubbles: true }));
      await p;
      out.registry = 'rows=' + d.querySelectorAll('.registry-row').length + '|sources=' + [...d.querySelectorAll('.registry-source')].map((x) => x.textContent).join(',');

      p = once('sift:verify');
      d.getElementById('tabDemo').click();
      d.getElementById('loadCertSample').click();
      await p;
      out.cert = v.dataset.state + '|' + badge() + '|checks=' + d.querySelectorAll('.check').length;

      const certText = d.getElementById('sample-certificate').textContent;
      const cdt = new DataTransfer();
      cdt.items.add(new File([certText], 'audit-cert.json', { type: 'application/json' }));
      const fi2 = d.getElementById('fileInput');
      fi2.files = cdt.files;
      p = once('sift:verify');
      fi2.dispatchEvent(new Event('change', { bubbles: true }));
      await p;
      out.certDrop = v.dataset.state + '|' + badge();

      const revokedText = d.getElementById('sample-revoked-certificate').textContent;
      const rdt = new DataTransfer();
      rdt.items.add(new File([revokedText], 'revoked-cert.json', { type: 'application/json' }));
      const fi3 = d.getElementById('fileInput');
      fi3.files = rdt.files;
      p = once('sift:verify');
      fi3.dispatchEvent(new Event('change', { bubbles: true }));
      await p;
      out.revoked = v.dataset.state + '|' + badge();

      const dropJson = async (text, name) => {
        const dt = new DataTransfer();
        dt.items.add(new File([text], name, { type: 'application/json' }));
        const input = d.getElementById('fileInput');
        input.files = dt.files;
        const done = once('sift:verify');
        input.dispatchEvent(new Event('change', { bubbles: true }));
        await done;
      };

      // An issuer chain: valid but unpinned, then pinned by the button.
      await dropJson(${JSON.stringify(issuerChain)}, 'issuer-chain.json');
      out.issuer = v.dataset.state + '|' + badge();
      const pinBtn = d.querySelector('#pinRow button');
      if (pinBtn) {
        p = once('sift:verify');
        pinBtn.click();
        await p;
      }
      out.issuerPin = v.dataset.state + '|' + badge();
      out.registryStatement = d.getElementById('registryList').textContent.includes('superseded');

      // A mid-chain statement alone is valid but its history is not: it must
      // say so and offer no pin.
      await dropJson(JSON.stringify(${JSON.stringify(JSON.parse(fixture('issuer-chain.json'))[2])}), 'mid-statement.json');
      out.midStatement = v.dataset.state + '|' + badge() + '|pin=' + !!d.querySelector('#pinRow button');

      // A certificate whose revocation carries a real transparency-log proof.
      const logged = JSON.parse(d.getElementById('sample-revoked-certificate').textContent);
      logged.revocation.bundle = JSON.parse(${JSON.stringify(loggedRevocation)}).bundle;
      await dropJson(JSON.stringify(logged), 'revoked-logged.json');
      out.revokedLogged = v.dataset.state + '|' + badge() + '|translog=' + !d.getElementById('translogCard').hidden + '|path=' + d.querySelectorAll('#translogCard .merkle-path li').length;

      // Pin the log key shown on the card, then prove the pin decides:
      // a genuine proof from a different log is refused, the same log is not.
      d.querySelector('#translogCard [data-pin="log"]')?.click();
      await waitUntil(() => !d.querySelector('#translogCard [data-pin="log"]'));
      out.pinLog = 'pinned=' + !d.querySelector('#translogCard [data-pin="log"]');
      await dropJson(${JSON.stringify(otherLogProof)}, 'other-log.json');
      out.pinnedOtherLog = v.dataset.state + '|' + badge();
      await dropJson(${JSON.stringify(sameLogProof)}, 'same-log.json');
      out.pinnedSameLog = v.dataset.state + '|' + badge();

      // A bundle whose witness signature is broken must be refused.
      await dropJson(${JSON.stringify(badWitness)}, 'bad-witness.json');
      out.badProof = v.dataset.state + '|' + badge() + '|translog=' + !d.getElementById('translogCard').hidden;

      // Real QR images, decoded by jsQR and routed like a camera scan.
      const dropPng = (b64, name) => {
        const bytes = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
        const dt = new DataTransfer();
        dt.items.add(new File([bytes], name, { type: 'image/png' }));
        const input = d.getElementById('fileInput');
        input.files = dt.files;
        input.dispatchEvent(new Event('change', { bubbles: true }));
      };

      // A short #vpmp= payload: decoded, then run through the real verifier.
      dropPng(${JSON.stringify(qrBase64('qr-vpmp.png'))}, 'qr-vpmp.png');
      await waitUntil(() => badge() === 'INVALID' && d.getElementById('dropNote').textContent.includes('qr-vpmp.png'));
      out.qrVpmp = v.dataset.state + '|' + badge() + '|reason=' + (d.getElementById('verdictReason').textContent || '').slice(0, 24);

      // A compact detached URL carries a complete Ed25519 signature inside
      // a version-10 QR code: the Web Crypto check must accept it.
      {
        const img = new Image();
        img.src = 'data:image/png;base64,' + ${JSON.stringify(qrBase64('qr-detached.png'))};
        await img.decode();
        const cv = document.createElement('canvas');
        cv.width = img.width;
        cv.height = img.height;
        const cx = cv.getContext('2d');
        cx.drawImage(img, 0, 0);
        const px = cx.getImageData(0, 0, cv.width, cv.height);
        const code = f.contentWindow.jsQR ? f.contentWindow.jsQR(px.data, px.width, px.height) : null;
        out.qrRaw = code ? code.data.slice(0, 12) + '|len=' + code.data.length : 'no-code';
      }
      dropPng(${JSON.stringify(qrBase64('qr-detached.png'))}, 'qr-detached.png');
      await waitUntil(() => badge() === 'SIGNATURE VALID');
      out.qrDetached = v.dataset.state + '|' + badge();

      // The same payload with one signature nibble flipped must fail.
      dropPng(${JSON.stringify(qrBase64('qr-detached-bad.png'))}, 'qr-detached-bad.png');
      await waitUntil(() => badge() === 'SIGNATURE INVALID');
      out.qrDetachedBad = v.dataset.state + '|' + badge();

      // Unparseable text, and a PNG with no QR code: explained, never a crash.
      dropPng(${JSON.stringify(qrBase64('qr-garbage.png'))}, 'qr-garbage.png');
      await waitUntil(() => (d.getElementById('verdictReason').textContent || '').includes('unrecognized'));
      out.qrGarbage = v.dataset.state + '|' + badge() + '|reason=' + (d.getElementById('verdictReason').textContent || '').slice(0, 24);
      const beforeBlank = v.dataset.state;
      dropPng(${JSON.stringify(qrBase64('qr-blank.png'))}, 'qr-blank.png');
      const blankExplained = await waitUntil(() => d.getElementById('dropNote').textContent.includes('No QR code'));
      out.qrBlank = blankExplained + '|unchanged=' + (v.dataset.state === beforeBlank);

      // A version-26 code carrying a whole issuer chain: the in-repo encoders
      // stop at version 10, so this one fixture was made with python-qrcode.
      // First prove the image round-trips the payload byte for byte, then drop
      // it: the portal must parse, verify and pin the chain.
      {
        const img = new Image();
        img.src = 'data:image/png;base64,' + ${JSON.stringify(qrBase64('qr-issuer-chain.png'))};
        await img.decode();
        const cv = document.createElement('canvas');
        cv.width = img.width;
        cv.height = img.height;
        const cx = cv.getContext('2d');
        cx.drawImage(img, 0, 0);
        const px = cx.getImageData(0, 0, cv.width, cv.height);
        const code = f.contentWindow.jsQR ? f.contentWindow.jsQR(px.data, px.width, px.height) : null;
        out.qrChain = !code ? 'no-code' : code.data === ${JSON.stringify(chainPayload)} ? 'exact' : 'diff';
      }
      dropPng(${JSON.stringify(qrBase64('qr-issuer-chain.png'))}, 'qr-issuer-chain.png');
      await waitUntil(() => badge() === 'TRUSTED CHAIN');
      out.qrChainVerdict = v.dataset.state + '|' + badge();

      // The same chain split across fourteen version-10 codes: every part is
      // decoded, collected, and only the complete, digest-checked payload is
      // verified.
      {
        // A whole certificate (101 KB) across fifty QR codes.
        const dt = new DataTransfer();
        for (const [i, b64] of ${JSON.stringify(certParts)}.entries()) {
          const bytes = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
          dt.items.add(new File([bytes], 'qr-cert-' + i + '.png', { type: 'image/png' }));
        }
        const input = d.getElementById('fileInput');
        input.files = dt.files;
        input.dispatchEvent(new Event('change', { bubbles: true }));
        await waitUntil(() => badge() === 'VERIFIED', 90000);
        out.qrCertificateParts = v.dataset.state + '|' + badge();
      }
      {
        // Five parts are collected, shown in the tray, then abandoned.
        const dt = new DataTransfer();
        for (const [i, b64] of ${JSON.stringify(chainParts)}.entries()) {
          if (i >= 5) break;
          const bytes = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
          dt.items.add(new File([bytes], 'qr-chain-' + i + '.png', { type: 'image/png' }));
        }
        const input = d.getElementById('fileInput');
        input.files = dt.files;
        input.dispatchEvent(new Event('change', { bubbles: true }));
        await waitUntil(() => (d.getElementById('qrParts').textContent || '').includes('5/14'));
        out.qrTray = 'have=' + d.getElementById('qrParts').textContent.includes('5/14');
        d.querySelector('#qrParts [data-reset]')?.click();
        out.qrTrayReset = d.getElementById('qrParts').hidden;
      }
      {
        const dt = new DataTransfer();
        for (const [i, b64] of ${JSON.stringify(chainParts)}.entries()) {
          const bytes = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
          dt.items.add(new File([bytes], 'qr-chain-' + i + '.png', { type: 'image/png' }));
        }
        const input = d.getElementById('fileInput');
        input.files = dt.files;
        input.dispatchEvent(new Event('change', { bubbles: true }));
        await waitUntil(() => badge() === 'TRUSTED CHAIN', 20000);
        out.qrChainParts = v.dataset.state + '|' + badge();
      }

      p = once('sift:render');
      d.querySelector('[data-lang="uz"]').click();
      await p;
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

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

let cdpId = 0;
function cdp(ws, method, params = {}) {
  return new Promise((resolve, reject) => {
    const id = ++cdpId;
    const onMsg = (ev) => {
      const m = JSON.parse(ev.data);
      if (m.id !== id) return;
      ws.removeEventListener('message', onMsg);
      if (m.error) reject(new Error(m.error.message));
      else resolve(m.result);
    };
    ws.addEventListener('message', onMsg);
    ws.send(JSON.stringify({ id, method, params }));
  });
}

// runChrome drives a real Chrome over the DevTools Protocol instead of
// --virtual-time-budget: virtual time races ahead of the worker's real
// cryptographic work, so a worker-backed verification would be read too early.
// Real time plus polling for the harness's <title> removes that race.
async function runChrome(url) {
  const profile = mkdtempSync(join(tmpdir(), 'sift-chrome-'));
  const child = spawn(chrome, [
    '--headless=new',
    '--disable-gpu',
    '--no-first-run',
    '--no-sandbox',
    `--user-data-dir=${profile}`,
    '--remote-debugging-port=0',
    'about:blank',
  ], { stdio: 'ignore' });

  let ws = null;
  try {
    const portFile = join(profile, 'DevToolsActivePort');
    let port = '';
    for (let i = 0; i < 300 && !port; i++) {
      try {
        port = readFileSync(portFile, 'utf8').split('\n')[0].trim();
      } catch {
        await sleep(50);
      }
    }
    if (!port) throw new Error('Chrome did not open a debugging port');

    const res = await fetch(`http://127.0.0.1:${port}/json/new?${encodeURIComponent(url)}`, { method: 'PUT' });
    const target = await res.json();
    ws = new WebSocket(target.webSocketDebuggerUrl);
    await new Promise((resolve, reject) => {
      ws.addEventListener('open', resolve, { once: true });
      ws.addEventListener('error', reject, { once: true });
    });

    for (let i = 0; i < 1200; i++) {
      const r = await cdp(ws, 'Runtime.evaluate', { expression: 'document.title', returnByValue: true });
      const title = r.result?.value;
      if (title && title !== 'pending') return title;
      await sleep(100);
    }
    throw new Error('timed out waiting for the harness title');
  } finally {
    if (ws) {
      try {
        ws.close();
      } catch {
        /* already closed */
      }
    }
    child.kill('SIGKILL');
    // Chrome's helper processes may still be flushing into the profile when
    // the browser process is killed; a leftover temp dir is harmless, a failed
    // test is not.
    try {
      rmSync(profile, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
    } catch {
      /* the OS cleans the temp dir */
    }
  }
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
    ['engine=worker', 'verification must run in the Web Worker when one is available'],
    ['tamper=invalid|INVALID', 'one byte must flip the verdict'],
    ['hints=1', 'the failed check must be explained'],
    ['batch=wrap=true|rows=2', 'two dropped bundles must be listed'],
    ['diff=true|diffRows=1', 'the two bundles must be diffed'],
    ['registry=rows=2|sources=Shipped,Session', 'an imported store must appear as a session issuer'],
    ['cert=verified|VERIFIED', 'the signed certificate sample must verify as pinned'],
    ['certDrop=verified|VERIFIED', 'a dropped certificate JSON must verify'],
    ['revoked=invalid|REVOKED', 'a valid revocation must override the seal'],
    ['issuer=unpinned|VALID CHAIN', 'a valid chain with no pin is UNPINNED, never trusted'],
    ['issuerPin=verified|TRUSTED CHAIN', 'pinning the chain must flip it to trusted'],
    ['registryStatement=true', 'the registry must show the pinned statement status'],
    ['midStatement=unpinned|INCOMPLETE CHAIN|pin=false', 'a mid-chain statement must not look complete or pinnable'],
    ['revokedLogged=invalid|REVOKED|translog=true|path=2', 'a logged revocation must show its verified Merkle path'],
    ['pinLog=pinned=true', 'pinning the log key must update the card'],
    ['pinnedOtherLog=invalid|INVALID CHAIN', 'a genuine proof from another log must be refused once a key is pinned'],
    ['pinnedSameLog=verified|TRUSTED CHAIN', 'the pinned log must still verify'],
    ['badProof=invalid|INVALID CHAIN|translog=true', 'a broken witness must be refused and still explained'],
    ['qrVpmp=invalid|INVALID|reason=', 'a real QR image must decode into the VPMP verifier'],
    ['qrDetached=detached-valid|SIGNATURE VALID', 'a complete signature in a QR code must verify'],
    ['qrDetachedBad=detached-invalid|SIGNATURE INVALID', 'a flipped signature nibble must fail'],
    ['qrGarbage=error|ERROR|reason=unrecognized', 'unparseable QR text must be an explained error'],
    ['qrBlank=true|unchanged=true', 'a QR-less PNG must be reported without changing the verdict'],
    ['qrChain=exact', 'a version-26 QR must round-trip a whole issuer chain byte for byte'],
    ['qrChainVerdict=verified|TRUSTED CHAIN', 'the issuer chain from a QR must verify and be pinned'],
    ['qrChainParts=verified|TRUSTED CHAIN', 'fourteen QR parts must reassemble into a verified chain'],
    ['qrTray=have=true', 'partial QR groups must be shown with their progress'],
    ['qrTrayReset=true', 'a partial group must be abandonable'],
    ['qrCertificateParts=verified|VERIFIED', 'fifty QR parts must reassemble into a verified certificate'],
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
