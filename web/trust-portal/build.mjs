// build.mjs — assembles docs/verify/index.html from the tested sources.
//
// The shipped page must contain exactly the code the test suite exercises, so
// every module is inlined verbatim (only the import statements are removed,
// because inlining puts them all in one module scope) and the verifier module's
// SHA-256 is recorded in the page footer. `--check` re-derives the page and
// fails if the file on disk drifted from the sources, which is what CI runs.
//
//   node web/trust-portal/build.mjs            # write docs/verify/index.html
//   node web/trust-portal/build.mjs --check    # fail if the page is stale

import { readFileSync, writeFileSync, existsSync, mkdtempSync, rmSync, mkdirSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { dirname, join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { execFileSync } from 'node:child_process';

const here = dirname(fileURLToPath(import.meta.url));
const repo = resolve(here, '..', '..');

const paths = {
  template: join(here, 'index.template.html'),
  css: join(here, 'styles.css'),
  module: join(here, '..', 'verifier', 'vpmp.mjs'),
  core: join(here, 'core.mjs'),
  cert: join(here, 'certificate.mjs'),
  revocation: join(here, 'revocation.mjs'),
  translog: join(here, 'translog.mjs'),
  issuer: join(here, 'issuer.mjs'),
  i18n: join(here, 'i18n.mjs'),
  app: join(here, 'app.mjs'),
  jsqr: join(here, 'vendor', 'jsQR.js'),
  workerGlue: join(here, 'worker-glue.js'),
  trust: join(here, 'trust-store.json'),
  sample: join(here, 'sample', 'sift-demo-certificate.json'),
  certSample: join(here, 'sample', 'certificates', 'genuine.json'),
  revokedSample: join(here, 'sample', 'certificates', 'revoked.json'),
  samples: join(here, 'sample', 'sift-demo-certificate.samples.jsonl'),
  out: join(repo, 'docs', 'verify', 'index.html'),
};

const sha256 = (s) => createHash('sha256').update(s).digest('hex');

// stripImports removes ES import statements. After inlining, every module
// shares one scope, so the bindings the imports would create already exist.
function stripImports(src) {
  return src.replace(/^import[\s\S]*?from\s+['"][^'"]+['"];?[ \t]*$/gm, '');
}

function fill(template, values) {
  let out = template;
  for (const [key, value] of Object.entries(values)) out = out.split(`{{${key}}}`).join(value);
  return out;
}

function noScriptBreak(name, text) {
  if (/<\/script/i.test(text)) throw new Error(`${name} contains "</script" and cannot be inlined into HTML`);
  return text;
}

function build() {
  const css = readFileSync(paths.css, 'utf8');
  const mod = readFileSync(paths.module, 'utf8');
  const core = stripImports(readFileSync(paths.core, 'utf8'));
  const cert = stripImports(readFileSync(paths.cert, 'utf8'));
  const revocation = stripImports(readFileSync(paths.revocation, 'utf8'));
  const translog = stripImports(readFileSync(paths.translog, 'utf8'));
  const issuer = stripImports(readFileSync(paths.issuer, 'utf8'));
  const i18n = stripImports(readFileSync(paths.i18n, 'utf8'));
  const workerGlue = readFileSync(paths.workerGlue, 'utf8');
  // A classic worker script cannot contain ES exports, so the worker gets the
  // verifier with the `export` keyword stripped; the module itself is unchanged.
  const workerSource = `${mod.replace(/^export\s+/gm, '')}\n${workerGlue.trim()}\n`;
  const appRaw = stripImports(readFileSync(paths.app, 'utf8'));
  const placeholder = "const WORKER_SOURCE = '';";
  if (!appRaw.includes(placeholder)) throw new Error('app.mjs lost its WORKER_SOURCE placeholder');
  const app = appRaw.replace(placeholder, `const WORKER_SOURCE = ${JSON.stringify(workerSource)};`);
  const jsqr = readFileSync(paths.jsqr, 'utf8');
  const template = readFileSync(paths.template, 'utf8');
  const trust = readFileSync(paths.trust, 'utf8').trim();
  const sample = readFileSync(paths.sample, 'utf8').trim();
  const certSample = readFileSync(paths.certSample, 'utf8').trim();
  const revokedSample = readFileSync(paths.revokedSample, 'utf8').trim();
  const samples = readFileSync(paths.samples, 'utf8').trim();

  for (const [name, text] of [['vpmp.mjs', mod], ['core.mjs', core], ['certificate.mjs', cert], ['i18n.mjs', i18n], ['app.mjs', app], ['jsQR.js', jsqr], ['worker source', workerSource]]) {
    noScriptBreak(name, text);
  }
  for (const [name, text] of [['trust-store.json', trust], ['sample bundle', sample], ['sample sidecar', samples], ['sample certificate', certSample], ['revoked certificate', revokedSample]]) {
    noScriptBreak(name, text);
  }

  const module = [mod.trim(), core.trim(), cert.trim(), revocation.trim(), translog.trim(), issuer.trim(), i18n.trim(), app.trim()].join('\n\n');
  const modHash = sha256(mod);
  const appHash = sha256(core + cert + revocation + translog + issuer + i18n + app);

  // The concatenation must be one valid module: this catches a name collision
  // between the verifier's internals and the portal's helpers at build time.
  const dir = mkdtempSync(join(tmpdir(), 'sift-portal-'));
  try {
    const probe = join(dir, 'probe.mjs');
    writeFileSync(probe, module);
    execFileSync(process.execPath, ['--check', probe], { stdio: 'pipe' });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }

  const filled = fill(template, {
    STYLE: css.trim(),
    MODULE: module,
    JQR: jsqr.trim(),
    TRUST_STORE: trust,
    SAMPLE_BUNDLE: sample,
    SAMPLE_SAMPLES: samples,
    SAMPLE_CERTIFICATE: certSample,
    SAMPLE_REVOKED_CERTIFICATE: revokedSample,
    MOD_HASH: modHash,
    APP_HASH: appHash,
  });

  // Hash every executable inline script so script-src needs no
  // 'unsafe-inline'. Data blocks (application/json) never execute.
  const hashes = [];
  for (const m of filled.matchAll(/<script(?:\s[^>]*)?>([\s\S]*?)<\/script>/g)) {
    const open = m[0].slice(0, m[0].indexOf('>') + 1);
    if (/type="application\/(json|jsonl)"/.test(open)) continue;
    hashes.push(`'sha256-${createHash('sha256').update(m[1]).digest('base64')}'`);
  }
  if (hashes.length === 0) throw new Error('build: no executable inline script found to hash');
  const html = filled.replace('@SCRIPT_HASHES@', hashes.join(' '));
  if (html.includes('@SCRIPT_HASHES@')) throw new Error('build: the CSP hash placeholder was not filled');

  return { html, modHash, appHash };
}

// ── PWA: an installable, offline copy of the same single-file page ─────────
// The manifest and the service worker live next to index.html. The worker is
// cache-first and versioned by the built page hash, so a new build replaces
// the old cache on activation and an offline visit always serves the tested page.

function pwaFiles(cacheKey) {
  const icon = 'data:image/svg+xml;base64,' + Buffer.from(
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 192 192"><rect width="192" height="192" rx="32" fill="#14171c"/><text x="96" y="128" font-family="monospace" font-size="96" font-weight="700" fill="#48e0a4" text-anchor="middle">S</text></svg>',
  ).toString('base64');
  const manifest = JSON.stringify({
    name: 'Sift Trust Portal',
    short_name: 'Sift Verify',
    description: 'Offline verifier for Sift VPMP certificates.',
    start_url: '.',
    scope: '.',
    display: 'standalone',
    background_color: '#f5f3ee',
    theme_color: '#14171c',
    icons: [{ src: icon, sizes: 'any', type: 'image/svg+xml', purpose: 'any' }],
  }, null, 2) + '\n';

  const sw = `// sw.js — Sift Trust Portal offline worker (generated by build.mjs).
// Network-first for the app shell: a deployed fix is what the next visit sees,
// so a demo never shows yesterday's verifier; the cache is the offline
// fallback. The cache name carries the verifier hash, so every new build
// installs beside the old cache and deletes it on activate.
const CACHE = 'sift-portal-${cacheKey}';
const ASSETS = ['./', 'manifest.webmanifest'];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE)
      .then((cache) => cache.addAll(ASSETS))
      .then(() => self.skipWaiting()),
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim()),
  );
});

self.addEventListener('fetch', (event) => {
  const req = event.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;
  // Only the app shell (a navigation to the portal itself) and the manifest
  // are handled here: everything else stays on the network path.
  const isShell = req.mode === 'navigate' && /(\\/|index\\.html)$/.test(url.pathname);
  const isManifest = url.pathname.endsWith('manifest.webmanifest');
  if (!isShell && !isManifest) return;
  event.respondWith(
    fetch(req).then((res) => {
      if (res.ok) {
        const copy = res.clone();
        caches.open(CACHE).then((cache) => cache.put(req, copy));
      }
      return res;
    }).catch(() => caches.match(req, { ignoreSearch: true }).then((hit) => hit || caches.match('./'))),
  );
});
`;
  return { manifest, sw };
}

const check = process.argv.includes('--check');
const { html, modHash } = build();
// The offline cache is keyed by the built page, not just the vpmp module:
// a change to certificate.mjs (or any other part) changes the page, and a
// stale cache name would keep serving the previous verifier to every
// returning visitor.
const pwa = pwaFiles(sha256(html).slice(0, 16));
const pwaPaths = {
  manifest: join(dirname(paths.out), 'manifest.webmanifest'),
  sw: join(dirname(paths.out), 'sw.js'),
};

if (check) {
  if (!existsSync(paths.out)) {
    console.error('build: docs/verify/index.html is missing; run: node web/trust-portal/build.mjs');
    process.exit(1);
  }
  if (readFileSync(paths.out, 'utf8') !== html) {
    console.error('build: docs/verify/index.html does not match the portal sources.');
    console.error('Regenerate so the shipped page is the tested code:');
    console.error('  node web/trust-portal/build.mjs');
    process.exit(1);
  }
  for (const [name, p] of [['manifest.webmanifest', pwaPaths.manifest], ['sw.js', pwaPaths.sw]]) {
    if (!existsSync(p) || readFileSync(p, 'utf8') !== pwa[name === 'sw.js' ? 'sw' : 'manifest']) {
      console.error(`build: docs/verify/${name} is missing or stale; run: node web/trust-portal/build.mjs`);
      process.exit(1);
    }
  }
  console.log(`build: docs/verify is up to date (module sha256 ${modHash.slice(0, 16)}…)`);
} else {
  mkdirSync(dirname(paths.out), { recursive: true });
  writeFileSync(paths.out, html);
  writeFileSync(pwaPaths.manifest, pwa.manifest);
  writeFileSync(pwaPaths.sw, pwa.sw);
  console.log(`build: wrote docs/verify/index.html (${html.length} bytes, module sha256 ${modHash.slice(0, 16)}…)`);
  console.log('build: wrote docs/verify/manifest.webmanifest and docs/verify/sw.js');
}
