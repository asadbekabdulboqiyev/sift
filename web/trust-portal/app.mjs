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
  digestOf,
  latencyHistogram,
  diffBundles,
  mergeTrustStores,
  removeTrustedIssuer,
  normalizeTrustStore,
  encodeBase64Url,
  findTrustedIssuer,
  verifyLocally,
} from './core.mjs';
import { verifyCertificate, signedPayload } from './certificate.mjs';
import { checkAttachedRevocation } from './revocation.mjs';
import { t } from './i18n.mjs';

const $ = (id) => document.getElementById(id);

const MAX_FILE_BYTES = 64 * 1024 * 1024;

// build.mjs replaces this empty string with the verifier source plus
// worker-glue.js. In the source tree it stays empty, so the app is valid
// JavaScript before the build and simply falls back to in-thread verification.
const WORKER_SOURCE = '';
const LS_PINS = 'sift-trust-pins';

const state = {
  lang: 'en',
  bundleText: null,
  samplesText: null,
  sourceName: '',
  result: null,
  originalBundle: null,
  originalDigest: '',
  sessionPins: [],
  rememberedPins: [],
  trustStore: { format: 'sift-trust/v1', issuers: [] },
  batch: [],
  stream: null,
  scanFrame: 0,
  lastDurationMs: 0,
  mode: 'vpmp',
  cert: null,
  worker: null,
  workerUrl: '',
  workerSeq: 0,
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
  if (!/^-?\d+$/.test(s)) return s || '—';
  const n = Number(s);
  if (!Number.isSafeInteger(n)) return `${s} ns`;
  const a = Math.abs(n);
  if (a < 1_000_000) return `${n} ns`;
  if (a < 1_000_000_000) return `${(n / 1_000_000).toFixed(2)} ms`;
  return `${(n / 1_000_000_000).toFixed(2)} s`;
}

function fmtDurationNs(v) {
  const s = String(v ?? '');
  if (!/^\d+$/.test(s)) return s || '—';
  const n = Number(s);
  if (!Number.isSafeInteger(n)) return `${s} ns`;
  return `${(n / 1_000_000_000).toFixed(2)} s`;
}

function fmtPpm(v) {
  const s = String(v ?? '');
  if (!/^-?\d+$/.test(s)) return s || '—';
  return `${(Number(s) / 10_000).toFixed(2)}%`;
}

function readEmbedded(id) {
  const node = $(id);
  return node ? node.textContent : '';
}

function allTrust() {
  return mergeTrustStores(
    state.trustStore,
    { format: 'sift-trust/v1', issuers: state.rememberedPins },
    { format: 'sift-trust/v1', issuers: state.sessionPins },
  );
}

function looksLikeCertificate(v) {
  return !!v && typeof v === 'object' && /^ss-cert\//.test(String(v.version || '')) && v.assessment && typeof v.assessment === 'object';
}

function hasKey(lang, key) {
  return t(lang, key) !== key;
}

function downloadJson(name, value) {
  const text = JSON.stringify(value, (k, v) => (typeof v === 'bigint' ? v.toString() : v), 2);
  const blob = new Blob([text], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/* ------------------------------- i18n ----------------------------------- */

function applyI18n() {
  document.documentElement.lang = state.lang;
  for (const node of document.querySelectorAll('[data-i18n]')) {
    const key = node.dataset.i18n;
    if (hasKey(state.lang, key)) node.textContent = t(state.lang, key);
  }
  for (const node of document.querySelectorAll('[data-i18n-ph]')) {
    const key = node.dataset.i18nPh;
    if (hasKey(state.lang, key)) node.placeholder = t(state.lang, key);
  }
  for (const b of document.querySelectorAll('[data-lang]')) {
    b.setAttribute('aria-pressed', b.dataset.lang === state.lang ? 'true' : 'false');
  }
  $('themeToggle').title = t(state.lang, 'app.theme');
}

function rerenderAll() {
  applyI18n();
  if (state.mode === 'cert') renderCertificate();
  else render(state.result);
  renderRegistry();
  renderBatch();
  document.dispatchEvent(new CustomEvent('sift:render'));
}

/* -------------------------------- seal ---------------------------------- */

const VERDICT_STATE = {
  verified: 'verified',
  unpinned: 'unpinned',
  invalid: 'invalid',
  'detached-valid': 'detached-valid',
  'detached-invalid': 'detached-invalid',
  error: 'error',
};

const SEAL_GLYPH = {
  verified: '✓',
  unpinned: '!',
  invalid: '✕',
  'detached-valid': '≈',
  'detached-invalid': '✕',
  error: '?',
};

function sealSvg(kind) {
  const glyph = SEAL_GLYPH[kind] || '◇';
  let ticks = '';
  for (let i = 0; i < 48; i++) {
    const a = (i / 48) * Math.PI * 2;
    const r1 = 45.5;
    const r2 = i % 4 === 0 ? 41 : 43.5;
    const x1 = (50 + r1 * Math.cos(a)).toFixed(2);
    const y1 = (50 + r1 * Math.sin(a)).toFixed(2);
    const x2 = (50 + r2 * Math.cos(a)).toFixed(2);
    const y2 = (50 + r2 * Math.sin(a)).toFixed(2);
    ticks += `<line class="seal-tick" x1="${x1}" y1="${y1}" x2="${x2}" y2="${y2}"/>`;
  }
  return `<svg viewBox="0 0 100 100" aria-hidden="true">
    <circle class="seal-ring" cx="50" cy="50" r="47"/>
    ${ticks}
    <circle class="seal-ring-inner" cx="50" cy="50" r="34"/>
    <text class="seal-glyph" x="50" y="51" text-anchor="middle">${glyph}</text>
  </svg>`;
}

/* ------------------------------- render --------------------------------- */

const FAILURE_HINTS = {
  'bundle-json': 'hint.bundleJson',
  format: 'hint.format',
  'bundle-schema': 'hint.schema',
  'bundle-signature': 'hint.signature',
  'worker-id': 'hint.workerId',
  'samples-load': 'hint.samplesLoad',
  'worker-schema': 'hint.workerSchema',
  'commit-signature': 'hint.commitSignature',
  proofs: 'hint.proofs',
  'worker-aggregate': 'hint.workerAggregate',
  'aggregate-percentiles': 'hint.percentiles',
  'aggregate-ci': 'hint.percentiles',
  'aggregate-count': 'hint.percentiles',
  'aggregate-rate': 'hint.percentiles',
  'aggregate-sum': 'hint.percentiles',
  'rate-identity': 'hint.rate',
  integrity: 'hint.integrity',
  'samples-limit': 'hint.samplesLimit',
};

function render(r) {
  const verdict = $('verdict');
  const kind = r?.kind || '';
  verdict.dataset.state = VERDICT_STATE[kind] || 'idle';
  $('verdictSeal').innerHTML = sealSvg(kind);

  const badgeKey = kind ? `verdict.${kind}` : 'verdict.awaiting';
  const titleKey = kind ? `verdict.${kind}Title` : 'verdict.awaitingTitle';
  const subKey = kind ? `verdict.${kind}Sub` : 'verdict.awaitingSub';
  $('verdictBadge').textContent = t(state.lang, hasKey(state.lang, badgeKey) ? badgeKey : 'verdict.error');
  $('verdictTitle').textContent = t(state.lang, hasKey(state.lang, titleKey) ? titleKey : 'verdict.errorTitle');
  $('verdictSub').textContent = t(state.lang, hasKey(state.lang, subKey) ? subKey : 'verdict.errorSub');

  const reason = $('verdictReason');
  if (r && (kind === 'invalid' || kind === 'error' || kind === 'detached-invalid') && r.reason) {
    reason.textContent = r.reason;
    reason.hidden = false;
  } else {
    reason.textContent = '';
    reason.hidden = true;
  }

  renderHints(r);
  renderMeta(r);
  renderInspector(r);
}

function renderHints(r) {
  const box = $('verdictHints');
  box.textContent = '';
  const errs = r?.report?.errors || [];
  const seen = new Set();
  for (const e of errs) {
    const key = FAILURE_HINTS[e.check];
    if (!key || seen.has(key)) continue;
    seen.add(key);
    const item = el('div', 'hint-item');
    item.append(el('span', 'hint-check', e.check), el('span', 'hint-text', t(state.lang, key)));
    box.append(item);
  }
  box.hidden = box.children.length === 0;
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
  if (r.report?.workers_count !== undefined) out.push([t(state.lang, 'meta.workers'), String(r.report.workers_count)]);
  if (state.lastDurationMs) out.push([t(state.lang, 'meta.verifyTime'), `${state.lastDurationMs.toFixed(1)} ms`]);
  if (r.kind === 'unpinned') out.push([t(state.lang, 'meta.fingerprint'), shortKey(issuer.fingerprint)]);
  return out;
}

function renderMeta(r) {
  fillMeta(r ? metaEntries(r) : []);
}

function fillMeta(entries) {
  const dl = $('verdictMeta');
  dl.textContent = '';
  if (!entries.length) return;
  for (const [k, v] of entries) {
    const box = el('div');
    box.append(el('dt', null, k), el('dd', null, v || '—'));
    dl.append(box);
  }
}

/* ----------------------------- inspector -------------------------------- */

function stepShell(num, titleKey) {
  const li = el('li', 'step');
  const head = el('div', 'step-head');
  head.append(el('span', 'step-num', String(num).padStart(2, '0')), el('span', 'step-title', t(state.lang, titleKey)));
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
  return (report?.checks || []).find((c) => c.name === name) || null;
}

function renderSteps(r) {
  const list = $('steps');
  list.textContent = '';
  if (!r) return;
  const report = r.report || null;
  const meta = r.meta || {};

  // 01 canonical digest
  {
    const { li, head } = stepShell(1, 'step.digest');
    const digest = report?.bundle_digest || meta.digest || '';
    li.dataset.status = digest ? 'ok' : 'na';
    head.append(statusChip(digest ? 'ok' : 'na', digest ? t(state.lang, 'inspector.pass') : t(state.lang, 'inspector.na')));
    const body = el('div', 'step-body');
    body.append(el('p', 'step-hint', t(state.lang, 'step.digestHint')), hashLine(digest));
    li.append(body);
    list.append(li);
  }

  // 02 Ed25519 signature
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
    li.dataset.status = kind;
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

  // 03 Merkle commitment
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
    li.dataset.status = kind;
    head.append(statusChip(kind, label));
    const body = el('div', 'step-body');
    body.append(el('p', 'step-hint', t(state.lang, 'step.merkleHint')));
    body.append(el('p', 'step-hint', absent ? t(state.lang, 'inspector.noSidecar') : `${proofs} ${t(state.lang, 'inspector.proofsOk')}`));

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
        tr.append(el('td', null, w.id), el('td', null, shortKey(w.root, 12, 8)), el('td', null, w.treeSize), el('td', null, `${w.windowStart}–${w.windowEnd}`));
        tbody.append(tr);
      }
      table.append(thead, tbody);
      body.append(table);
    }
    li.append(body);
    list.append(li);
  }

  // 04 witness cosignature
  {
    const { li, head } = stepShell(4, 'step.witness');
    li.dataset.status = 'na';
    head.append(statusChip('na', t(state.lang, 'inspector.na')));
    const body = el('div', 'step-body');
    body.append(el('p', 'step-hint', t(state.lang, 'step.witnessNA')));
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
  renderFacts(r);

  const checks = $('checks');
  checks.textContent = '';
  let ok = 0;
  let bad = 0;
  for (const c of r.report?.checks || []) {
    if (c.ok) ok++;
    else bad++;
    const row = el('div', `check ${c.ok ? 'ok' : 'bad'}`);
    const name = checkLabel(c.name) + (c.worker ? ` [${c.worker}]` : '');
    row.append(el('span', 'mark', c.ok ? '✓' : '✗'), el('span', 'name', name), el('span', 'detail', c.detail));
    checks.append(row);
  }
  $('ledgerSummary').textContent = r.report ? `${ok} ${t(state.lang, 'inspector.pass')} · ${bad} ${t(state.lang, 'inspector.fail')}` : '';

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
  const known = allTrust().issuers.some((x) => x.key === issuerKey);
  if (issuerKey && !known) {
    const btn = el('button', 'btn', t(state.lang, 'trust.pin'));
    btn.type = 'button';
    btn.addEventListener('click', () => pinIssuer(issuerKey, r.issuer?.label));
    const remember = el('button', 'btn ghost', t(state.lang, 'trust.remember'));
    remember.type = 'button';
    remember.addEventListener('click', () => rememberIssuer(issuerKey, r.issuer?.label));
    pinRow.append(btn, remember, el('span', 'pin-note', t(state.lang, 'trust.sessionNote')));
    pinRow.hidden = false;
  } else if (issuerKey && known) {
    pinRow.append(el('span', 'pin-note', `${t(state.lang, 'trust.pinned')} · ${r.issuer?.label || shortKey(r.issuer?.fingerprint)}`));
    pinRow.hidden = false;
  } else {
    pinRow.hidden = true;
  }
}

/* -------------------------------- facts --------------------------------- */

function factRows(r) {
  const rows = [];
  const meta = r.meta || {};
  const issuer = r.issuer || {};
  if (issuer.fingerprint) rows.push([t(state.lang, 'meta.fingerprint'), issuer.fingerprint]);
  if (issuer.key) rows.push([t(state.lang, 'facts.key'), issuer.key]);
  if (meta.createdAt) rows.push([t(state.lang, 'meta.timestamp'), meta.createdAt]);
  if (meta.target) rows.push([t(state.lang, 'meta.target'), meta.target]);
  if (meta.profile) rows.push([t(state.lang, 'facts.profile'), meta.profile]);
  if (meta.durationNs) rows.push([t(state.lang, 'facts.duration'), fmtDurationNs(meta.durationNs)]);
  if (meta.tool) rows.push([t(state.lang, 'facts.tool'), meta.tool]);
  if (r.report?.workers_count !== undefined) rows.push([t(state.lang, 'meta.workers'), String(r.report.workers_count)]);
  if (r.report?.aggregate) {
    const a = r.report.aggregate;
    rows.push([t(state.lang, 'facts.samples'), r.report.samples_absent ? a.count : String(r.report.samples_total)]);
    rows.push([t(state.lang, 'facts.p50'), fmtNs(a.p50_ns)]);
    rows.push([t(state.lang, 'facts.p95'), fmtNs(a.p95_ns)]);
    rows.push([t(state.lang, 'facts.p99'), fmtNs(a.p99_ns)]);
    if (!r.report.samples_absent) rows.push([t(state.lang, 'meta.proofs'), String(r.report.proofs_verified || 0)]);
    rows.push([t(state.lang, 'facts.co'), r.report.co_corrected ? t(state.lang, 'facts.coYes') : t(state.lang, 'facts.coNo')]);
  }
  if (meta.integrity) {
    if (meta.integrity.scheduleAccuracyPpm) rows.push([t(state.lang, 'facts.schedule'), fmtPpm(meta.integrity.scheduleAccuracyPpm)]);
    if (meta.integrity.droppedSamples !== '') rows.push([t(state.lang, 'facts.dropped'), meta.integrity.droppedSamples]);
  }
  if (state.lastDurationMs) rows.push([t(state.lang, 'meta.verifyTime'), `${state.lastDurationMs.toFixed(1)} ms`]);

  if (r.kind === 'invalid' && state.originalBundle && state.originalBundle !== state.bundleText) {
    const before = state.originalDigest || digestOf(state.originalBundle);
    const after = r.report?.bundle_digest || '';
    if (before && after && before !== after) {
      rows.push([t(state.lang, 'facts.digestShift'), `${shortKey(before, 12, 8)} → ${shortKey(after, 12, 8)}`]);
    }
  }
  return rows;
}

function renderFacts(r) {
  const empty = $('factsEmpty');
  const body = $('factsBody');
  if (!r || (!r.meta && !r.report)) {
    empty.hidden = false;
    body.hidden = true;
    return;
  }
  empty.hidden = true;
  body.hidden = false;

  const table = $('factTable');
  table.textContent = '';
  for (const [k, v] of factRows(r)) {
    const row = el('div');
    row.append(el('dt', null, k), el('dd', null, v || '—'));
    table.append(row);
  }
  renderHistogram(r);
}

function renderHistogram(r) {
  const wrap = $('histWrap');
  const agg = r.meta?.aggregate || {};
  const buckets = r.meta ? latencyHistogram(state.bundleText) : [];
  if (!buckets.length || !agg.p99) {
    wrap.hidden = true;
    return;
  }
  wrap.hidden = false;
  const hist = $('hist');
  hist.textContent = '';

  let maxCount = 0n;
  for (const b of buckets) if (b.count > maxCount) maxCount = b.count;
  const maxUpper = buckets[buckets.length - 1].upperNs;

  for (const b of buckets) {
    const bar = el('div', 'bar');
    const pct = maxCount > 0n ? Number((b.count * 100n) / maxCount) : 0;
    bar.style.height = `${Math.max(2, pct)}%`;
    bar.title = `≤ ${fmtNs(b.upperNs.toString())} · ${b.count}`;
    hist.append(bar);
  }

  for (const [name, value] of [['p50', agg.p50], ['p95', agg.p95], ['p99', agg.p99]]) {
    if (!value || maxUpper === 0n) continue;
    const pct = Number((BigInt(value) * 100n) / maxUpper);
    const marker = el('span', 'marker');
    marker.style.left = `${Math.min(97, Math.max(0, pct))}%`;
    marker.append(el('span', null, name));
    hist.append(marker);
  }

  const axis = $('histAxis');
  axis.textContent = '';
  axis.append(el('span', null, '0'), el('span', null, fmtNs(maxUpper.toString())));
}

/* ------------------------------ web worker ------------------------------- */

function ensureWorker() {
  if (state.worker) return state.worker;
  if (typeof Worker === 'undefined' || !WORKER_SOURCE) throw new Error('Web Workers are unavailable');
  const blob = new Blob([WORKER_SOURCE], { type: 'text/javascript' });
  state.workerUrl = URL.createObjectURL(blob);
  state.worker = new Worker(state.workerUrl);
  return state.worker;
}

// verifyInWorker runs verifyBundle off the main thread so a large bundle never
// freezes the page. The worker verifies; the trust decision stays here.
function verifyInWorker(bundleText, samplesText) {
  return new Promise((resolve, reject) => {
    let worker;
    try {
      worker = ensureWorker();
    } catch (e) {
      reject(e);
      return;
    }
    const id = ++state.workerSeq;
    const cleanup = () => {
      worker.removeEventListener('message', onMessage);
      worker.removeEventListener('error', onError);
    };
    const onMessage = (event) => {
      const data = event.data || {};
      if (data.id !== id) return;
      cleanup();
      if (data.ok) resolve(data.report);
      else reject(new Error(data.error || 'worker verification failed'));
    };
    const onError = (event) => {
      cleanup();
      reject(new Error(event.message || 'worker error'));
    };
    worker.addEventListener('message', onMessage);
    worker.addEventListener('error', onError);
    worker.postMessage({ id, bundleText, samplesText });
  });
}

/* --------------------------- certificates -------------------------------- */

async function handleCertificate(cert) {
  const result = await verifyCertificate(cert);
  // A revocation is attached outside the signed payload: an invalid one is
  // reported but never obeyed, a valid one overrides the seal.
  const revocation = await checkAttachedRevocation(cert);
  result.checks.push(...revocation.checks);
  if (revocation.revoked) {
    const detail = `${t(state.lang, 'cert.revokedAt')} ${revocation.revokedAt}${revocation.reason ? ` · ${revocation.reason}` : ''}`;
    result.checks.push({ name: 'revoked', ok: false, detail });
    result.valid = false;
    result.revoked = true;
    result.errors.push({ name: 'revoked', detail });
  }
  const entry = findTrustedIssuer(allTrust(), cert.public_key || '');
  state.cert = { cert, result, pinned: !!entry, trustLabel: entry?.label || '' };
  state.mode = 'cert';
  renderCertificate();
}

function certCheck(result, name) {
  return result.checks.find((c) => c.name === name) || null;
}

function certChip(result, name) {
  const c = certCheck(result, name);
  if (!c) return statusChip('na', t(state.lang, 'inspector.na'));
  return statusChip(c.ok ? 'ok' : 'bad', c.ok ? t(state.lang, 'inspector.pass') : t(state.lang, 'inspector.fail'));
}

function renderCertificate() {
  const s = state.cert;
  if (!s) return;
  const { cert, result } = s;
  const stateName = result.valid ? (s.pinned ? 'verified' : 'unpinned') : 'invalid';
  const revoked = !!result.revoked;
  const verdict = $('verdict');
  verdict.dataset.state = stateName;
  $('verdictSeal').innerHTML = sealSvg(stateName);
  $('verdictBadge').textContent = t(state.lang, revoked ? 'cert.revoked' : `cert.${stateName}`);
  $('verdictTitle').textContent = t(state.lang, revoked ? 'cert.revokedTitle' : `cert.${stateName}Title`);
  $('verdictSub').textContent = t(state.lang, revoked ? 'cert.revokedSub' : `cert.${stateName}Sub`);

  const reason = $('verdictReason');
  if (!result.valid && result.errors.length) {
    reason.textContent = `${result.errors[0].name}: ${result.errors[0].detail}`;
    reason.hidden = false;
  } else {
    reason.textContent = '';
    reason.hidden = true;
  }
  $('verdictHints').hidden = true;
  $('shareLink').hidden = true;

  const a = cert.assessment || {};
  fillMeta([
    [t(state.lang, 'meta.issuer'), s.trustLabel || a.issuer || ''],
    [t(state.lang, 'meta.target'), a.target || ''],
    [t(state.lang, 'cert.risk'), `${a.risk_score ?? '—'}/100 · ${a.grade || '—'} ${a.verdict || ''}`.trim()],
    [t(state.lang, 'meta.timestamp'), cert.signed_at || ''],
    [t(state.lang, 'cert.id'), cert.certificate_id || ''],
  ]);

  renderCertSteps(s);
  renderCertFacts(s);
  renderCertChecks(result);
  renderCertPinRow(s);
  document.dispatchEvent(new CustomEvent('sift:verify', { detail: { mode: 'cert', valid: !!result.valid } }));
}

function renderCertSteps({ cert, result }) {
  const list = $('steps');
  list.textContent = '';

  // 01 the exact bytes the signature covers
  {
    const { li, head } = stepShell(1, 'cert.step.payload');
    let payload = '';
    try {
      payload = signedPayload(cert);
    } catch {
      payload = '';
    }
    li.dataset.status = payload ? 'ok' : 'bad';
    head.append(statusChip(payload ? 'ok' : 'bad', payload ? t(state.lang, 'inspector.pass') : t(state.lang, 'inspector.fail')));
    const body = el('div', 'step-body');
    body.append(el('p', 'step-hint', t(state.lang, 'cert.step.payloadHint')));
    body.append(kv([
      [t(state.lang, 'cert.version'), cert.version || ''],
      [t(state.lang, 'cert.payloadBytes'), payload ? `${new TextEncoder().encode(payload).length} B` : '—'],
    ]));
    li.append(body);
    list.append(li);
  }

  // 02 Ed25519 over those bytes
  {
    const { li, head } = stepShell(2, 'step.signature');
    const c = certCheck(result, 'signature');
    li.dataset.status = c ? (c.ok ? 'ok' : 'bad') : 'na';
    head.append(certChip(result, 'signature'));
    const body = el('div', 'step-body');
    body.append(kv([
      [t(state.lang, 'step.key'), cert.public_key || ''],
      [t(state.lang, 'meta.fingerprint'), keyFingerprint(cert.public_key) || ''],
      [t(state.lang, 'step.sig'), shortKey(cert.signature || '', 18, 10)],
    ]));
    li.append(body);
    list.append(li);
  }

  // 03 the rendered page is the signed one
  {
    const { li, head } = stepShell(3, 'cert.step.document');
    const c = certCheck(result, 'document');
    li.dataset.status = c ? (c.ok ? 'ok' : 'bad') : 'na';
    head.append(certChip(result, 'document'));
    const body = el('div', 'step-body');
    body.append(el('p', 'step-hint', t(state.lang, 'cert.step.documentHint')));
    body.append(hashLine(cert.assessment?.document_sha || ''));
    li.append(body);
    list.append(li);
  }

  // 04 semantics: assessment consistency, envelope identity, displayed seal
  {
    const { li, head } = stepShell(4, 'cert.step.semantics');
    const names = ['assessment', 'envelope', 'seal'];
    const states = names.map((n) => certCheck(result, n)).filter(Boolean);
    const bad = states.some((c) => !c.ok);
    const all = states.length === names.length && states.every((c) => c.ok);
    li.dataset.status = bad ? 'bad' : all ? 'ok' : 'na';
    head.append(statusChip(bad ? 'bad' : all ? 'ok' : 'na', bad ? t(state.lang, 'inspector.fail') : all ? t(state.lang, 'inspector.pass') : t(state.lang, 'inspector.na')));
    const body = el('div', 'step-body');
    for (const [name, key] of [['assessment', 'cert.check.assessment'], ['envelope', 'cert.check.envelope'], ['seal', 'cert.check.seal']]) {
      const c = certCheck(result, name);
      if (!c) continue;
      const row = el('div', `check ${c.ok ? 'ok' : 'bad'}`);
      row.append(el('span', 'mark', c.ok ? '✓' : '✗'), el('span', 'name', t(state.lang, key)), el('span', 'detail', c.detail));
      body.append(row);
    }
    li.append(body);
    list.append(li);
  }
}

function renderCertFacts({ cert, pinned, trustLabel }) {
  $('factsEmpty').hidden = true;
  $('factsBody').hidden = false;
  $('histWrap').hidden = true;
  const a = cert.assessment || {};
  const c = a.counts || {};
  const table = $('factTable');
  table.textContent = '';
  const rows = [
    [t(state.lang, 'cert.version'), cert.version || ''],
    [t(state.lang, 'cert.id'), cert.certificate_id || ''],
    [t(state.lang, 'meta.issuer'), trustLabel || a.issuer || ''],
    [t(state.lang, 'meta.fingerprint'), keyFingerprint(cert.public_key) || ''],
    [t(state.lang, 'meta.target'), a.target || ''],
    [t(state.lang, 'cert.risk'), `${a.risk_score ?? '—'}/100`],
    [t(state.lang, 'cert.grade'), `${a.grade || '—'} · ${a.verdict || '—'}`],
    [t(state.lang, 'cert.counts'), `C${c.critical || 0} H${c.high || 0} M${c.medium || 0} L${c.low || 0} I${c.info || 0}`],
    [t(state.lang, 'meta.timestamp'), cert.signed_at || ''],
    [t(state.lang, 'cert.validity'), cert.validity_period || ''],
    [t(state.lang, 'cert.trust'), pinned ? t(state.lang, 'trust.pinned') : t(state.lang, 'meta.unpinned')],
  ];
  for (const [k, v] of rows) {
    const row = el('div');
    row.append(el('dt', null, k), el('dd', null, v || '—'));
    table.append(row);
  }
}

function renderCertChecks(result) {
  const checks = $('checks');
  checks.textContent = '';
  let ok = 0;
  for (const c of result.checks) {
    if (c.ok) ok++;
    const row = el('div', `check ${c.ok ? 'ok' : 'bad'}`);
    const label = hasKey(state.lang, `cert.check.${c.name}`) ? t(state.lang, `cert.check.${c.name}`) : c.name;
    row.append(el('span', 'mark', c.ok ? '✓' : '✗'), el('span', 'name', label), el('span', 'detail', c.detail));
    checks.append(row);
  }
  $('ledgerSummary').textContent = `${ok} ${t(state.lang, 'inspector.pass')} · ${result.checks.length - ok} ${t(state.lang, 'inspector.fail')}`;

  const errors = $('errors');
  errors.textContent = '';
  for (const e of result.errors) errors.append(el('div', 'error-item', `${e.name}: ${e.detail}`));
  $('errorsWrap').hidden = result.errors.length === 0;
  $('warningsWrap').hidden = true;
}

function renderCertPinRow({ cert, pinned, trustLabel }) {
  const pinRow = $('pinRow');
  pinRow.textContent = '';
  const key = cert.public_key || '';
  if (key && !pinned) {
    const btn = el('button', 'btn', t(state.lang, 'trust.pin'));
    btn.type = 'button';
    btn.addEventListener('click', () => pinIssuer(key, cert.assessment?.issuer));
    const remember = el('button', 'btn ghost', t(state.lang, 'trust.remember'));
    remember.type = 'button';
    remember.addEventListener('click', () => rememberIssuer(key, cert.assessment?.issuer));
    pinRow.append(btn, remember, el('span', 'pin-note', t(state.lang, 'trust.sessionNote')));
    pinRow.hidden = false;
  } else if (key && pinned) {
    pinRow.append(el('span', 'pin-note', `${t(state.lang, 'trust.pinned')} · ${trustLabel || shortKey(keyFingerprint(key))}`));
    pinRow.hidden = false;
  } else {
    pinRow.hidden = true;
  }
}

/* ------------------------------ verifying -------------------------------- */

async function verifyNow() {
  if (!state.bundleText) return;
  state.mode = 'vpmp';
  $('verdict').setAttribute('aria-busy', 'true');
  const started = performance.now();
  try {
    let usedWorker = false;
    const verify = async (bText, sText) => {
      try {
        const report = await verifyInWorker(bText, sText);
        usedWorker = true;
        return report;
      } catch {
        // No Worker (or it failed): the same module runs on this thread.
        return verifyLocally(bText, sText);
      }
    };
    state.result = await evaluate({
      bundleText: state.bundleText,
      samplesText: state.samplesText,
      trustStore: allTrust(),
      verify,
    });
    document.body.dataset.verifyEngine = usedWorker ? 'worker' : 'main';
  } finally {
    state.lastDurationMs = performance.now() - started;
    $('verdict').removeAttribute('aria-busy');
  }
  render(state.result);
  document.dispatchEvent(new CustomEvent('sift:verify', { detail: { mode: 'vpmp', kind: state.result?.kind || '' } }));
}

async function handlePayload(text) {
  const parsed = parsePayloadText(text);
  if (parsed.error) {
    state.result = { kind: 'error', reason: parsed.error };
    render(state.result);
    return;
  }
  if (parsed.detached) {
    state.result = await evaluateDetached({ ...parsed.detached, trustStore: allTrust() });
    render(state.result);
    return;
  }
  state.bundleText = parsed.bundleText;
  state.samplesText = parsed.samplesText;
  state.originalBundle = parsed.bundleText;
  state.originalDigest = digestOf(parsed.bundleText);
  state.batch = [];
  renderBatch();
  $('tamperToggle').checked = false;
  $('demoNote').textContent = '';
  await verifyNow();
}

/* --------------------------------- trust -------------------------------- */

function loadRememberedPins() {
  try {
    const raw = JSON.parse(localStorage.getItem(LS_PINS) || '[]');
    return Array.isArray(raw) ? raw.filter((p) => p && /^[0-9a-f]{64}$/i.test(String(p.key || ''))) : [];
  } catch {
    return [];
  }
}

function saveRememberedPins() {
  try {
    localStorage.setItem(LS_PINS, JSON.stringify(state.rememberedPins));
  } catch {
    /* storage is optional */
  }
}

async function pinIssuer(key, label) {
  if (!state.sessionPins.some((p) => p.key === key)) {
    state.sessionPins.push({ key, label: label || 'Session pin', added_at: new Date().toISOString() });
  }
  await retrust();
}

async function rememberIssuer(key, label) {
  if (!state.rememberedPins.some((p) => p.key === key)) {
    state.rememberedPins.push({ key, label: label || 'Remembered pin', added_at: new Date().toISOString() });
    saveRememberedPins();
  }
  await retrust();
}

async function removePin(key, source) {
  if (source === 'session') state.sessionPins = state.sessionPins.filter((p) => p.key !== key);
  if (source === 'remembered') {
    state.rememberedPins = state.rememberedPins.filter((p) => p.key !== key);
    saveRememberedPins();
  }
  await retrust();
}

// retrust re-renders whichever artifact is on screen after the registry moved.
async function retrust() {
  renderRegistry();
  await refreshBatch();
  if (state.mode === 'cert' && state.cert) {
    const entry = findTrustedIssuer(allTrust(), state.cert.cert.public_key || '');
    state.cert.pinned = !!entry;
    state.cert.trustLabel = entry?.label || '';
    renderCertificate();
  } else if (state.bundleText) {
    await verifyNow();
  }
}

function renderRegistry() {
  const list = $('registryList');
  list.textContent = '';
  const rows = [
    ...normalizeTrustStore(state.trustStore).map((e) => ({ ...e, source: 'shipped' })),
    ...state.rememberedPins.map((e) => ({ ...e, source: 'remembered' })),
    ...state.sessionPins.map((e) => ({ ...e, source: 'session' })),
  ];
  if (!rows.length) {
    list.append(el('div', 'registry-empty', t(state.lang, 'registry.empty')));
    return;
  }
  for (const e of rows) {
    const row = el('div', 'registry-row');
    const main = el('div', 'registry-main');
    main.append(el('span', 'registry-label', e.label || t(state.lang, 'registry.unlabelled')), el('code', 'registry-key', keyFingerprint(e.key) || shortKey(e.key)));
    row.append(main, el('span', `registry-source ${e.source}`, t(state.lang, `registry.source.${e.source}`)));
    if (e.source !== 'shipped') {
      const rm = el('button', 'copy-btn', t(state.lang, 'registry.remove'));
      rm.type = 'button';
      rm.addEventListener('click', () => removePin(e.key, e.source));
      row.append(rm);
    }
    list.append(row);
  }
}

function importTrustStore() {
  const input = $('trustInput');
  const f = input.files?.[0];
  if (!f) return;
  f.text()
    .then((text) => {
      const doc = JSON.parse(text);
      if (!doc || doc.format !== 'sift-trust/v1' || !Array.isArray(doc.issuers)) {
        throw new Error(t(state.lang, 'registry.badFormat'));
      }
      const merged = mergeTrustStores({ format: 'sift-trust/v1', issuers: state.sessionPins }, doc);
      const shipped = new Set(normalizeTrustStore(state.trustStore).map((e) => e.key));
      state.sessionPins = merged.issuers.filter((e) => !shipped.has(e.key));
      $('registryNote').textContent = `${t(state.lang, 'registry.imported')} ${f.name} (${doc.issuers.length})`;
      renderRegistry();
      verifyNow();
      refreshBatch();
    })
    .catch((e) => {
      $('registryNote').textContent = `${f.name}: ${e.message}`;
    })
    .finally(() => {
      input.value = '';
    });
}

/* -------------------------------- files --------------------------------- */

function isImage(name, mime) {
  return String(mime || '').startsWith('image/') || /\.(png|jpe?g|gif|webp|bmp|avif)$/i.test(name);
}

async function decodeQrImage(bytes, mime) {
  const blob = new Blob([bytes], { type: mime || 'image/png' });
  let bitmap;
  try {
    bitmap = await createImageBitmap(blob);
  } catch {
    return null;
  }
  try {
    if ('BarcodeDetector' in window) {
      try {
        const det = new window.BarcodeDetector({ formats: ['qr_code'] });
        const codes = await det.detect(bitmap);
        if (codes.length) return codes[0].rawValue;
      } catch {
        /* fall through to jsQR */
      }
    }
    if (typeof window.jsQR === 'function') {
      const canvas = document.createElement('canvas');
      canvas.width = bitmap.width;
      canvas.height = bitmap.height;
      const ctx = canvas.getContext('2d', { willReadFrequently: true });
      ctx.drawImage(bitmap, 0, 0);
      const img = ctx.getImageData(0, 0, canvas.width, canvas.height);
      const code = window.jsQR(img.data, img.width, img.height);
      return code ? code.data : null;
    }
  } finally {
    bitmap.close?.();
  }
  return null;
}

async function handleFiles(fileList) {
  const files = Array.from(fileList || []);
  if (!files.length) return;
  const parsed = [];
  for (const f of files) {
    if (f.size > MAX_FILE_BYTES) {
      parsed.push({ name: f.name, error: t(state.lang, 'drop.tooBig') });
      continue;
    }
    try {
      const bytes = new Uint8Array(await f.arrayBuffer());
      if (isImage(f.name, f.type)) {
        const text = await decodeQrImage(bytes, f.type);
        if (text) {
          $('qrInput').value = text;
          await handlePayload(text);
          parsed.push({ name: f.name, source: 'qr-image' });
        } else {
          parsed.push({ name: f.name, error: t(state.lang, 'qr.noCodeInImage') });
        }
        continue;
      }
      const r = await extractAttestation(f.name, bytes);
      if (r.error && /\.json$/i.test(f.name)) {
        try {
          const v = JSON.parse(new TextDecoder().decode(bytes));
          if (looksLikeCertificate(v)) {
            parsed.push({ name: f.name, certificate: v });
            continue;
          }
        } catch {
          /* not JSON: keep the extraction error */
        }
      }
      parsed.push({ name: f.name, ...r });
    } catch (err) {
      parsed.push({ name: f.name, error: String(err?.message || err) });
    }
  }

  // Pair a sidecar with its bundle by base name (run.json + run.samples.jsonl),
  // falling back to the first unclaimed sidecar.
  const sidecars = parsed.filter((p) => !p.bundleText && p.samplesText);
  const bundles = parsed.filter((p) => p.bundleText);
  for (const b of bundles) {
    if (b.samplesText) continue;
    const base = b.name.replace(/\.[^.]+$/, '');
    const match = sidecars.find((s) => s.name.startsWith(base)) || sidecars[0];
    if (match && !match.claimed) {
      match.claimed = true;
      b.samplesText = match.samplesText;
    }
  }

  const notes = parsed.map((p) => `${p.name}: ${p.certificate ? 'certificate' : p.error || p.source || 'ok'}`);
  $('dropNote').textContent = notes.join(' · ');

  const certs = parsed.filter((p) => p.certificate);
  if (certs.length) {
    await handleCertificate(certs[certs.length - 1].certificate);
    return;
  }

  if (!bundles.length) {
    const solo = sidecars[0];
    if (solo) {
      state.samplesText = solo.samplesText;
      await verifyNow();
    }
    return;
  }

  const entries = [];
  for (const b of bundles) {
    const result = await evaluate({ bundleText: b.bundleText, samplesText: b.samplesText || null, trustStore: allTrust() });
    entries.push({ name: b.name, bundleText: b.bundleText, samplesText: b.samplesText || null, result });
  }
  state.batch = entries;
  renderBatch();

  const last = entries[entries.length - 1];
  state.bundleText = last.bundleText;
  state.samplesText = last.samplesText;
  state.originalBundle = last.bundleText;
  state.originalDigest = digestOf(last.bundleText);
  $('tamperToggle').checked = false;
  $('demoNote').textContent = '';
  await verifyNow();
}

async function refreshBatch() {
  if (!state.batch.length) return;
  for (const e of state.batch) {
    e.result = await evaluate({ bundleText: e.bundleText, samplesText: e.samplesText, trustStore: allTrust() });
  }
  renderBatch();
}

function renderBatch() {
  const wrap = $('batchWrap');
  const entries = state.batch;
  if (entries.length < 2) {
    wrap.hidden = true;
    $('diffWrap').hidden = true;
    return;
  }
  wrap.hidden = false;
  const table = $('batchTable');
  table.textContent = '';
  const head = el('div', 'batch-row head');
  for (const k of ['batch.file', 'batch.verdict', 'batch.issuer', 'batch.digest', 'batch.checks']) {
    head.append(el('span', null, t(state.lang, k)));
  }
  table.append(head);

  for (const e of entries) {
    const row = el('div', 'batch-row clickable');
    row.tabIndex = 0;
    const st = e.result.kind;
    row.append(
      el('span', 'batch-file', e.name),
      el('span', `batch-verdict ${st}`, t(state.lang, hasKey(state.lang, `verdict.${st}`) ? `verdict.${st}` : 'verdict.error')),
      el('span', 'batch-issuer', e.result.issuer?.label || shortKey(e.result.issuer?.fingerprint || '—')),
      el('span', 'batch-digest', shortKey(e.result.report?.bundle_digest || '', 10, 6)),
      el('span', 'batch-checks', e.result.report ? `${e.result.report.checks_run} / ${e.result.report.checks_failed}` : '—'),
    );
    const open = () => loadEntry(e);
    row.addEventListener('click', open);
    row.addEventListener('keydown', (ev) => {
      if (ev.key === 'Enter' || ev.key === ' ') {
        ev.preventDefault();
        open();
      }
    });
    table.append(row);
  }

  const diffWrap = $('diffWrap');
  if (entries.length === 2) {
    const d = diffBundles(entries[0].bundleText, entries[1].bundleText);
    if (d.ok) {
      diffWrap.hidden = false;
      const dt = $('diffTable');
      dt.textContent = '';
      if (d.same) {
        dt.append(el('div', 'diff-row same', t(state.lang, 'batch.noDiff')));
      } else {
        const h = el('div', 'diff-row head');
        for (const k of ['batch.path', 'batch.before', 'batch.after']) h.append(el('span', null, t(state.lang, k)));
        dt.append(h);
        for (const c of d.changes) {
          const row = el('div', 'diff-row');
          row.append(el('code', 'diff-path', c.path), el('span', 'diff-before', c.before), el('span', 'diff-after', c.after));
          dt.append(row);
        }
      }
      $('diffNote').textContent = `digest ${shortKey(d.digestA, 12, 8)} → ${shortKey(d.digestB, 12, 8)}${d.truncated ? ` · ${t(state.lang, 'batch.truncated')}` : ''}`;
    } else {
      diffWrap.hidden = true;
    }
  } else {
    diffWrap.hidden = true;
  }
}

async function loadEntry(e) {
  state.bundleText = e.bundleText;
  state.samplesText = e.samplesText;
  state.originalBundle = e.bundleText;
  state.originalDigest = digestOf(e.bundleText);
  $('tamperToggle').checked = false;
  $('demoNote').textContent = '';
  await verifyNow();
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
  $('qrStop').classList.add('hidden');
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
    $('qrStop').classList.remove('hidden');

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
  }
}

/* --------------------------------- tabs --------------------------------- */

const TABS = { scan: 'Scan', file: 'File', demo: 'Demo' };

function selectTab(name) {
  for (const [key, suffix] of Object.entries(TABS)) {
    const tab = $(`tab${suffix}`);
    tab.setAttribute('aria-selected', key === name ? 'true' : 'false');
    tab.tabIndex = key === name ? 0 : -1;
    $(`panel${suffix}`).classList.toggle('hidden', key !== name);
  }
}

/* -------------------------------- export -------------------------------- */

function downloadVerdict() {
  if (state.mode === 'cert' && state.cert) {
    const { cert, result, pinned, trustLabel } = state.cert;
    downloadJson(`sift-cert-verdict-${String(cert.certificate_id || 'cert').slice(0, 20)}.json`, {
      format: 'sift-trust-portal-cert-verdict/v1',
      generated_at: new Date().toISOString(),
      pinned,
      trust_label: trustLabel,
      certificate: cert,
      verdict: result,
    });
    return;
  }
  const r = state.result;
  if (!r) return;
  downloadJson(`sift-verdict-${(r.report?.bundle_digest || 'detached').slice(0, 12)}.json`, {
    format: 'sift-trust-portal-verdict/v1',
    generated_at: new Date().toISOString(),
    kind: r.kind,
    pinned: !!r.pinned,
    issuer: r.issuer || null,
    meta: r.meta || null,
    reason: r.reason || '',
    report: r.report || null,
  });
}

async function shareProof() {
  if (!state.bundleText) {
    $('shareNote').textContent = t(state.lang, 'share.noBundle');
    return;
  }
  const container = { bundle: JSON.parse(state.bundleText) };
  if (state.samplesText) container.samples = state.samplesText;
  const payload = encodeBase64Url(JSON.stringify(container));
  const base = location.origin && location.origin !== 'null' ? location.origin + location.pathname : location.href.split('#')[0];
  const url = `${base}#vpmp=${payload}`;
  if (url.length > 60000) {
    $('shareNote').textContent = `${t(state.lang, 'share.tooLong')} (${url.length})`;
    return;
  }
  try {
    await navigator.clipboard.writeText(url);
    $('shareNote').textContent = `${t(state.lang, 'share.copied')} · ${url.length} ${t(state.lang, 'share.chars')}`;
  } catch {
    $('shareNote').textContent = url;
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
  state.rememberedPins = loadRememberedPins();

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
  renderRegistry();
  renderBatch();
  selectTab('scan');

  for (const b of document.querySelectorAll('[data-lang]')) {
    b.addEventListener('click', () => {
      state.lang = b.dataset.lang;
      try {
        localStorage.setItem('sift-trust-lang', state.lang);
      } catch {
        /* storage is optional */
      }
      rerenderAll();
    });
  }

  $('themeToggle').addEventListener('click', () => {
    const cur = document.documentElement.dataset.theme;
    const prefersDark = window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches;
    const effective = cur || (prefersDark ? 'dark' : 'light');
    applyTheme(effective === 'dark' ? 'light' : 'dark');
  });

  const tablist = document.querySelector('.tabs');
  for (const tab of document.querySelectorAll('[data-tab]')) {
    tab.addEventListener('click', () => selectTab(tab.dataset.tab));
  }
  tablist.addEventListener('keydown', (e) => {
    const tabs = [...tablist.querySelectorAll('[data-tab]')];
    const i = tabs.indexOf(document.activeElement);
    if (i === -1) return;
    let j = i;
    if (e.key === 'ArrowRight') j = (i + 1) % tabs.length;
    else if (e.key === 'ArrowLeft') j = (i - 1 + tabs.length) % tabs.length;
    else if (e.key === 'Home') j = 0;
    else if (e.key === 'End') j = tabs.length - 1;
    else return;
    e.preventDefault();
    tabs[j].focus();
    selectTab(tabs[j].dataset.tab);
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

  // Files can be dropped anywhere, and a certificate can be pasted in.
  document.addEventListener('dragover', (e) => e.preventDefault());
  document.addEventListener('drop', (e) => {
    if (e.defaultPrevented) return;
    e.preventDefault();
    selectTab('file');
    handleFiles(e.dataTransfer?.files);
  });
  document.addEventListener('paste', (e) => {
    const tag = (e.target?.tagName || '').toLowerCase();
    if (tag === 'input' || tag === 'textarea') return;
    const files = Array.from(e.clipboardData?.files || []);
    if (files.length) {
      e.preventDefault();
      handleFiles(files);
      return;
    }
    const text = e.clipboardData?.getData('text');
    if (text && text.trim()) {
      e.preventDefault();
      handlePayload(text.trim());
    }
  });

  $('loadSample').addEventListener('click', async () => {
    state.bundleText = readEmbedded('sample-bundle').trim();
    state.samplesText = readEmbedded('sample-samples').trim() || null;
    state.originalBundle = state.bundleText;
    state.originalDigest = digestOf(state.bundleText);
    state.batch = [];
    renderBatch();
    $('tamperToggle').checked = false;
    $('demoNote').textContent = '';
    await verifyNow();
  });

  $('loadCertSample').addEventListener('click', async () => {
    try {
      await handleCertificate(JSON.parse(readEmbedded('sample-certificate')));
    } catch (e) {
      $('demoNote').textContent = String(e?.message || e);
    }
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

  $('downloadVerdict').addEventListener('click', downloadVerdict);
  $('shareLink').addEventListener('click', shareProof);

  $('importTrust').addEventListener('click', () => $('trustInput').click());
  $('trustInput').addEventListener('change', importTrustStore);
  $('exportTrust').addEventListener('click', () => {
    downloadJson('sift-trust-store.json', allTrust());
    $('registryNote').textContent = t(state.lang, 'registry.exported');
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

// A runtime failure must be visible, not a silently dead page.
window.addEventListener('error', (event) => {
  const title = document.getElementById('verdictTitle');
  if (!title) return;
  title.textContent = `Runtime error: ${event.message || event.error || 'unknown'}`;
  const verdict = document.getElementById('verdict');
  if (verdict) verdict.dataset.state = 'error';
});
window.addEventListener('unhandledrejection', (event) => {
  const title = document.getElementById('verdictTitle');
  if (!title) return;
  const reason = event.reason;
  title.textContent = `Unhandled rejection: ${(reason && reason.message) || reason}`;
  const verdict = document.getElementById('verdict');
  if (verdict) verdict.dataset.state = 'error';
});

init();
