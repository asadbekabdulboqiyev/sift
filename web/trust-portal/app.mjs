// app.mjs — the DOM layer. Every decision it renders comes from core.mjs;
// this file only turns a verdict into pixels, and never decides whether a
// certificate is valid by itself.

import {
  parsePayloadText,
  parseUrlPayload,
  extractAttestation,
  evaluate,
  evaluateDetached,
  tamperBundle,
  keyFingerprint,
} from './core.mjs';
import { t } from './i18n.mjs';

const $ = (id) => document.getElementById(id);

const state = {
  lang: 'en',
  bundleText: null,
  samplesText: null,
  sourceName: '',
  result: null,
  originalBundle: null,
  tampered: false,
  sessionPins: [],
  trustStore: { format: 'sift-trust/v1', issuers: [] },
  stream: null,
  scanFrame: 0,
};

/* ------------------------------- helpers -------------------------------- */

function el(tag, cls, text) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text !== undefined && text !== null) n.textContent = String(text);
  return n;
}

function shortKey(v, head = 10, tail = 6) {
  const s = String(v || '');
  if (s.length <= head + tail + 1) return s;
  return `${s.slice(0, head)}…${s.slice(-tail)}`;
}

function fmtNs(v) {
  const s = String(v ?? '');
  if (!/^\d+$/.test(s)) return s || '—';
  const n = Number(s);
  if (!Number.isSafeInteger(n)) return `${s} ns`;
  if (n < 1_000_000) return `${n} ns`;
  return `${(n / 1_000_000).toFixed(2)} ms`;
}

function readEmbedded(id) {
  const node = $(id);
  return node ? node.textContent : '';
}

function mergedTrust() {
  return {
    format: 'sift-trust/v1',
    issuers: [...state.trustStore.issuers, ...state.sessionPins],
  };
}

function hasKey(lang, key) {
  return t(lang, key) !== key;
}

/* ------------------------------- i18n ----------------------------------- */

function applyI18n() {
  document.documentElement.lang = state.lang;
  for (const node of document.querySelectorAll('[data-i18n]')) {
    node.textContent = t(state.lang, node.dataset.i18n);
  }
  for (const node of document.querySelectorAll('[data-i18n-ph]')) {
    node.placeholder = t(state.lang, node.dataset.i18nPh);
  }
  for (const b of document.querySelectorAll('[data-lang]')) {
    b.setAttribute('aria-pressed', b.dataset.lang === state.lang ? 'true' : 'false');
  }
  $('themeToggle').title = t(state.lang, 'app.theme');
}

/* ------------------------------- render --------------------------------- */

const VERDICT_STATE = {
  verified: 'verified',
  unpinned: 'unpinned',
  invalid: 'invalid',
  'detached-valid': 'detached-valid',
  'detached-invalid': 'detached-invalid',
  error: 'error',
};

const VERDICT_ICON = {
  verified: '✓',
  unpinned: '!',
  invalid: '✕',
  'detached-valid': '≈',
  'detached-invalid': '✕',
  error: '?',
};

function render(r) {
  const verdict = $('verdict');
  const kind = r?.kind || '';
  verdict.dataset.state = VERDICT_STATE[kind] || 'idle';
  $('verdictIcon').textContent = VERDICT_ICON[kind] || '◇';

  const badgeKey = kind ? `verdict.${kind}` : 'verdict.awaiting';
  const titleKey = kind ? `verdict.${kind}Title` : 'verdict.awaitingTitle';
  const subKey = kind ? `verdict.${kind}Sub` : 'verdict.awaitingSub';
  $('verdictBadge').textContent = t(state.lang, hasKey(state.lang, badgeKey) ? badgeKey : 'verdict.error');
  $('verdictTitle').textContent = t(state.lang, hasKey(state.lang, titleKey) ? titleKey : 'verdict.errorTitle');
  $('verdictSub').textContent = t(state.lang, hasKey(state.lang, subKey) ? subKey : 'verdict.errorSub');

  const reason = $('verdictReason');
  if (r && (kind === 'invalid' || kind === 'error' || kind === 'detached-invalid') && r.reason) {
    reason.textContent = r.reason;
    reason.classList.remove('hidden');
  } else {
    reason.textContent = '';
    reason.classList.add('hidden');
  }

  renderMeta(r);
  renderInspector(r);
}

function metaEntries(r) {
  const out = [];
  const issuer = r.issuer || {};
  if (issuer.key || issuer.fingerprint) {
    out.push([
      t(state.lang, 'meta.issuer'),
      issuer.label ? `${issuer.label} · ${shortKey(issuer.fingerprint || issuer.key)}` : shortKey(issuer.fingerprint || issuer.key),
    ]);
  }
  if (r.meta?.createdAt) out.push([t(state.lang, 'meta.timestamp'), r.meta.createdAt]);
  if (r.meta?.target) out.push([t(state.lang, 'meta.target'), r.meta.target]);
  if (r.report?.aggregate) {
    out.push([t(state.lang, 'meta.p99'), fmtNs(r.report.aggregate.p99_ns)]);
    out.push([t(state.lang, 'meta.samples'), r.report.samples_absent ? r.report.aggregate.count : r.report.samples_total]);
    out.push([t(state.lang, 'meta.proofs'), String(r.report.proofs_verified || 0)]);
  }
  if (r.meta?.digest) out.push([t(state.lang, 'meta.digest'), shortKey(r.meta.digest, 14, 10)]);
  if (r.report?.workers_count !== undefined) out.push([t(state.lang, 'meta.workers'), String(r.report.workers_count)]);
  if (r.kind === 'unpinned') out.push([t(state.lang, 'meta.fingerprint'), shortKey(issuer.fingerprint)]);
  return out;
}

function renderMeta(r) {
  const dl = $('verdictMeta');
  dl.textContent = '';
  const entries = r ? metaEntries(r) : [];
  if (!entries.length) {
    dl.classList.add('hidden');
    return;
  }
  for (const [k, v] of entries) {
    const box = el('div');
    box.append(el('dt', null, k), el('dd', null, v || '—'));
    dl.append(box);
  }
  dl.classList.remove('hidden');
}

/* ----------------------------- inspector -------------------------------- */

function stepShell(num, titleKey) {
  const li = el('li', 'step');
  const head = el('div', 'step-head');
  head.append(el('span', 'step-num', String(num)), el('span', 'step-title', t(state.lang, titleKey)));
  li.append(head);
  return { li, head };
}

function statusChip(kind, label) {
  return el('span', `step-status ${kind}`, label);
}

function kv(pairs) {
  const dl = el('dl', 'kv');
  for (const [k, v] of pairs) dl.append(el('dt', null, k), el('dd', null, v || '—'));
  return dl;
}

function hashLine(value) {
  const wrap = el('div', 'hash');
  wrap.append(el('code', null, value || '—'));
  if (value) {
    const b = el('button', 'copy-btn', t(state.lang, 'step.copy'));
    b.type = 'button';
    b.dataset.copy = value;
    wrap.append(b);
  }
  return wrap;
}

function findCheck(report, name) {
  const list = report?.checks || [];
  return list.find((c) => c.name === name) || null;
}

function renderSteps(r) {
  const list = $('steps');
  list.textContent = '';
  if (!r) return;
  const report = r.report || null;
  const meta = r.meta || {};

  // 1. canonical digest
  {
    const { li, head } = stepShell(1, 'step.digest');
    const digest = report?.bundle_digest || meta.digest || '';
    head.append(statusChip(digest ? 'ok' : 'na', digest ? t(state.lang, 'inspector.pass') : t(state.lang, 'inspector.na')));
    const body = el('div', 'step-body');
    body.append(el('p', 'step-hint', t(state.lang, 'step.digestHint')), hashLine(digest));
    li.append(body);
    list.append(li);
  }

  // 2. Ed25519 signature
  {
    const { li, head } = stepShell(2, 'step.signature');
    const sigCheck = findCheck(report, 'bundle-signature');
    let kind = 'na';
    let label = t(state.lang, 'inspector.na');
    if (sigCheck) {
      kind = sigCheck.ok ? 'ok' : 'bad';
      label = sigCheck.ok ? t(state.lang, 'inspector.pass') : t(state.lang, 'inspector.fail');
    } else if (r.kind === 'detached-valid' || r.kind === 'detached-invalid') {
      kind = r.kind === 'detached-valid' ? 'ok' : 'bad';
      label = kind === 'ok' ? t(state.lang, 'inspector.pass') : t(state.lang, 'inspector.fail');
    }
    head.append(statusChip(kind, label));
    const body = el('div', 'step-body');
    body.append(
      kv([
        [t(state.lang, 'step.key'), meta.key || ''],
        [t(state.lang, 'meta.fingerprint'), keyFingerprint(meta.key) || meta.fingerprint || ''],
        [t(state.lang, 'step.sig'), shortKey(meta.sig || '', 18, 10)],
      ]),
    );
    li.append(body);
    list.append(li);
  }

  // 3. Merkle commitment
  {
    const { li, head } = stepShell(3, 'step.merkle');
    const proofs = report?.proofs_verified || 0;
    const absent = !report || report.samples_absent;
    const proofsCheck = findCheck(report, 'proofs');
    let kind = 'na';
    let label = t(state.lang, 'inspector.na');
    if (proofsCheck) {
      kind = proofsCheck.ok ? 'ok' : 'bad';
      label = proofsCheck.ok ? t(state.lang, 'inspector.pass') : t(state.lang, 'inspector.fail');
    } else if (proofs > 0) {
      kind = 'ok';
      label = t(state.lang, 'inspector.pass');
    }
    head.append(statusChip(kind, label));
    const body = el('div', 'step-body');
    body.append(el('p', 'step-hint', t(state.lang, 'step.merkleHint')));
    if (absent) body.append(el('p', 'step-hint', t(state.lang, 'inspector.noSidecar')));
    else body.append(el('p', 'step-hint', `${proofs} ${t(state.lang, 'inspector.proofsOk')}`));

    const workers = meta.workers || [];
    if (workers.length) {
      const table = el('table', 'worker-table');
      const thead = el('thead');
      const hr = el('tr');
      for (const k of ['step.worker', 'step.root', 'inspector.treeSize', 'inspector.window']) {
        hr.append(el('th', null, t(state.lang, k)));
      }
      thead.append(hr);
      const tbody = el('tbody');
      for (const w of workers) {
        const tr = el('tr');
        tr.append(
          el('td', null, w.id),
          el('td', null, shortKey(w.root, 12, 8)),
          el('td', null, w.treeSize),
          el('td', null, `${w.windowStart}–${w.windowEnd}`),
        );
        tbody.append(tr);
      }
      table.append(thead, tbody);
      body.append(table);
    }
    li.append(body);
    list.append(li);
  }

  // 4. witness cosignature
  {
    const { li, head } = stepShell(4, 'step.witness');
    const hasWitnessField = (meta.witnessFields || []).length > 0;
    head.append(statusChip('na', t(state.lang, 'inspector.na')));
    const body = el('div', 'step-body');
    body.append(el('p', 'step-hint', hasWitnessField ? t(state.lang, 'step.witnessNA') : t(state.lang, 'step.witnessNA')));
    li.append(body);
    list.append(li);
  }
}

function checkLabel(name) {
  const key = `checks.${name}`;
  return hasKey(state.lang, key) ? t(state.lang, key) : name;
}

function renderInspector(r) {
  const box = $('inspector');
  if (!r || (!r.report && !r.meta)) {
    box.hidden = true;
    return;
  }
  box.hidden = false;
  renderSteps(r);

  const checks = $('checks');
  checks.textContent = '';
  for (const c of r.report?.checks || []) {
    const row = el('div', `check ${c.ok ? 'ok' : 'bad'}`);
    row.append(el('span', 'mark', c.ok ? '✓' : '✗'), el('span', 'name', checkLabel(c.name)));
    if (c.worker) row.append(el('span', 'name', `[${c.worker}]`));
    row.append(el('span', 'detail', c.detail));
    checks.append(row);
  }

  const errors = $('errors');
  errors.textContent = '';
  const errs = r.report?.errors || [];
  for (const e of errs) {
    errors.append(el('div', 'error-item', `${e.check}${e.worker ? ` [${e.worker}]` : ''}: ${e.detail}`));
  }
  $('errorsWrap').hidden = errs.length === 0;

  const warnings = $('warnings');
  warnings.textContent = '';
  const warns = r.report?.warnings || [];
  for (const w of warns) warnings.append(el('div', 'warn-item', w));
  $('warningsWrap').hidden = warns.length === 0;

  const pinRow = $('pinRow');
  pinRow.textContent = '';
  const issuerKey = r.issuer?.key || '';
  if (issuerKey && r.kind === 'unpinned') {
    const btn = el('button', 'btn', t(state.lang, 'trust.pin'));
    btn.type = 'button';
    btn.addEventListener('click', () => pinIssuer(issuerKey, r.issuer?.label));
    pinRow.append(btn, el('span', 'pin-note', t(state.lang, 'trust.sessionNote')));
    pinRow.hidden = false;
  } else if (issuerKey && r.pinned) {
    pinRow.append(el('span', 'pin-note', `${t(state.lang, 'trust.pinned')} · ${r.issuer?.label || shortKey(r.issuer?.fingerprint)}`));
    pinRow.hidden = false;
  } else {
    pinRow.hidden = true;
  }
}

/* ------------------------------ verifying -------------------------------- */

async function verifyNow() {
  if (!state.bundleText) return;
  state.result = await evaluate({
    bundleText: state.bundleText,
    samplesText: state.samplesText,
    trustStore: mergedTrust(),
  });
  render(state.result);
}

async function handlePayload(text) {
  const parsed = parsePayloadText(text);
  if (parsed.error) {
    state.result = { kind: 'error', reason: parsed.error };
    render(state.result);
    return;
  }
  if (parsed.detached) {
    state.result = await evaluateDetached({ ...parsed.detached, trustStore: mergedTrust() });
    render(state.result);
    return;
  }
  state.bundleText = parsed.bundleText;
  state.samplesText = parsed.samplesText;
  state.originalBundle = parsed.bundleText;
  state.tampered = false;
  $('tamperToggle').checked = false;
  $('demoNote').textContent = '';
  await verifyNow();
}

async function pinIssuer(key, label) {
  if (!state.sessionPins.some((p) => p.key === key)) {
    state.sessionPins.push({ key, label: label || 'Session pin', added_at: new Date().toISOString() });
  }
  await verifyNow();
}

/* -------------------------------- files --------------------------------- */

async function handleFiles(fileList) {
  const files = Array.from(fileList || []);
  if (!files.length) return;
  let foundBundle = null;
  let foundSamples = null;
  const notes = [];
  for (const f of files) {
    try {
      const bytes = new Uint8Array(await f.arrayBuffer());
      const r = await extractAttestation(f.name, bytes);
      if (r.error) {
        notes.push(`${f.name}: ${r.error}`);
        continue;
      }
      if (r.bundleText) {
        foundBundle = r.bundleText;
        foundSamples = r.samplesText || null;
        notes.push(`${f.name}: ${r.source}`);
      } else if (r.samplesText) {
        foundSamples = r.samplesText;
        notes.push(`${f.name}: samples`);
      }
    } catch (err) {
      notes.push(`${f.name}: ${err?.message || err}`);
    }
  }
  if (foundBundle) {
    state.bundleText = foundBundle;
    state.originalBundle = foundBundle;
    state.samplesText = foundSamples;
    state.tampered = false;
    $('tamperToggle').checked = false;
    $('demoNote').textContent = '';
    state.sourceName = files.map((f) => f.name).join(', ');
    $('dropNote').textContent = notes.join(' · ');
    await verifyNow();
  } else if (foundSamples) {
    state.samplesText = foundSamples;
    $('dropNote').textContent = notes.join(' · ');
    await verifyNow();
  } else {
    $('dropNote').textContent = notes.join(' · ');
  }
}

/* -------------------------------- camera -------------------------------- */

function stopCamera() {
  if (state.scanFrame) cancelAnimationFrame(state.scanFrame);
  state.scanFrame = 0;
  if (state.stream) {
    for (const track of state.stream.getTracks()) track.stop();
    state.stream = null;
  }
  $('cameraWrap').classList.remove('on');
  $('camera').srcObject = null;
}

async function startCamera() {
  if (state.stream) {
    stopCamera();
    return;
  }
  try {
    const stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: 'environment' }, audio: false });
    state.stream = stream;
    const video = $('camera');
    video.srcObject = stream;
    await video.play();
    $('cameraWrap').classList.add('on');

    let detector = null;
    if ('BarcodeDetector' in window) {
      try {
        detector = new window.BarcodeDetector({ formats: ['qr_code'] });
      } catch {
        detector = null;
      }
    }
    if (!detector && typeof window.jsQR !== 'function') {
      $('cameraNote').textContent = t(state.lang, 'qr.noDecoder');
      stopCamera();
      return;
    }

    const canvas = document.createElement('canvas');
    const ctx = canvas.getContext('2d', { willReadFrequently: true });
    const tick = async () => {
      if (!state.stream) return;
      if (video.readyState >= 2 && video.videoWidth) {
        canvas.width = video.videoWidth;
        canvas.height = video.videoHeight;
        ctx.drawImage(video, 0, 0);
        let text = null;
        try {
          if (detector) {
            const codes = await detector.detect(canvas);
            if (codes.length) text = codes[0].rawValue;
          } else {
            const img = ctx.getImageData(0, 0, canvas.width, canvas.height);
            const code = window.jsQR(img.data, img.width, img.height);
            if (code) text = code.data;
          }
        } catch {
          /* a frame that fails to decode is normal; try the next one */
        }
        if (text) {
          stopCamera();
          $('qrInput').value = text;
          $('qrStatus').textContent = t(state.lang, 'qr.decoded');
          await handlePayload(text);
          return;
        }
      }
      state.scanFrame = requestAnimationFrame(tick);
    };
    tick();
  } catch (e) {
    stopCamera();
    $('cameraNote').textContent = `${t(state.lang, 'qr.cameraError')}: ${e?.message || e}`;
    $('cameraWrap').classList.add('on');
  }
}

/* --------------------------------- theme -------------------------------- */

function applyTheme(theme) {
  if (theme) document.documentElement.dataset.theme = theme;
  else delete document.documentElement.dataset.theme;
  try {
    localStorage.setItem('sift-trust-theme', theme || '');
  } catch {
    /* private mode: the theme simply does not persist */
  }
}

/* --------------------------------- init --------------------------------- */

function init() {
  try {
    state.trustStore = JSON.parse(readEmbedded('trust-store') || '{}');
  } catch {
    state.trustStore = { format: 'sift-trust/v1', issuers: [] };
  }

  try {
    const savedLang = localStorage.getItem('sift-trust-lang');
    state.lang = savedLang === 'uz' || savedLang === 'en' ? savedLang : (navigator.language || '').toLowerCase().startsWith('uz') ? 'uz' : 'en';
    const savedTheme = localStorage.getItem('sift-trust-theme');
    if (savedTheme === 'dark' || savedTheme === 'light') document.documentElement.dataset.theme = savedTheme;
  } catch {
    /* storage is optional */
  }

  applyI18n();
  render(null);

  for (const b of document.querySelectorAll('[data-lang]')) {
    b.addEventListener('click', () => {
      state.lang = b.dataset.lang;
      try {
        localStorage.setItem('sift-trust-lang', state.lang);
      } catch {
        /* storage is optional */
      }
      applyI18n();
      render(state.result);
    });
  }

  $('themeToggle').addEventListener('click', () => {
    const cur = document.documentElement.dataset.theme;
    const prefersDark = window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches;
    const effective = cur || (prefersDark ? 'dark' : 'light');
    applyTheme(effective === 'dark' ? 'light' : 'dark');
  });

  $('qrVerify').addEventListener('click', () => {
    const value = $('qrInput').value.trim();
    if (value) handlePayload(value);
  });
  $('qrInput').addEventListener('keydown', (e) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      const value = $('qrInput').value.trim();
      if (value) handlePayload(value);
    }
  });
  $('qrScan').addEventListener('click', startCamera);
  $('qrStop').addEventListener('click', stopCamera);

  const drop = $('dropzone');
  const fileInput = $('fileInput');
  drop.addEventListener('click', () => fileInput.click());
  drop.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      fileInput.click();
    }
  });
  fileInput.addEventListener('change', () => handleFiles(fileInput.files));
  for (const ev of ['dragenter', 'dragover']) {
    drop.addEventListener(ev, (e) => {
      e.preventDefault();
      drop.classList.add('over');
    });
  }
  for (const ev of ['dragleave', 'drop']) {
    drop.addEventListener(ev, (e) => {
      e.preventDefault();
      drop.classList.remove('over');
    });
  }
  drop.addEventListener('drop', (e) => handleFiles(e.dataTransfer?.files));

  $('loadSample').addEventListener('click', async () => {
    state.bundleText = readEmbedded('sample-bundle').trim();
    state.samplesText = readEmbedded('sample-samples').trim() || null;
    state.originalBundle = state.bundleText;
    state.tampered = false;
    $('tamperToggle').checked = false;
    $('demoNote').textContent = '';
    await verifyNow();
  });

  $('tamperToggle').addEventListener('change', async (e) => {
    if (!state.originalBundle) return;
    if (e.target.checked) {
      const tainted = tamperBundle(state.originalBundle);
      state.bundleText = tainted.text;
      $('demoNote').textContent = `${t(state.lang, 'demo.tamperedNote')} ${tainted.note}`;
    } else {
      state.bundleText = state.originalBundle;
      $('demoNote').textContent = '';
    }
    await verifyNow();
  });

  $('inspectorHeader').addEventListener('click', () => {
    const box = $('inspector');
    box.dataset.open = box.dataset.open === 'true' ? 'false' : 'true';
  });

  $('inspector').addEventListener('click', async (e) => {
    const btn = e.target.closest('.copy-btn');
    if (!btn) return;
    try {
      await navigator.clipboard.writeText(btn.dataset.copy);
      const old = btn.textContent;
      btn.textContent = t(state.lang, 'step.copied');
      setTimeout(() => {
        btn.textContent = old;
      }, 1200);
    } catch {
      /* clipboard denied: the hash is still selectable text */
    }
  });

  const initial = parseUrlPayload(location.href);
  if (!initial.error && (initial.bundleText || initial.detached)) handlePayload(location.href);

  window.addEventListener('hashchange', () => {
    const p = parseUrlPayload(location.href);
    if (!p.error && (p.bundleText || p.detached)) handlePayload(location.href);
  });
}

init();
