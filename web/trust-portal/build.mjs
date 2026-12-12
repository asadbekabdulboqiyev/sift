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

  const html = fill(template, {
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

  return { html, modHash, appHash };
}

const check = process.argv.includes('--check');
const { html, modHash } = build();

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
  console.log(`build: docs/verify/index.html is up to date (module sha256 ${modHash.slice(0, 16)}…)`);
} else {
  mkdirSync(dirname(paths.out), { recursive: true });
  writeFileSync(paths.out, html);
  console.log(`build: wrote docs/verify/index.html (${html.length} bytes, module sha256 ${modHash.slice(0, 16)}…)`);
}
