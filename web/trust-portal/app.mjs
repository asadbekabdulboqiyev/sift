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
  parseQrPart,
  joinQrParts,
  pdfPageBindingNote,
} from './core.mjs';
import { verifyCertificate, signedPayload, parseRFC3339Nano, renderInstitutionalCardHTML, certificateLifecycle } from './certificate.mjs';
import { checkAttachedRevocation } from './revocation.mjs';
import {
  parseIssuerStatement, validateIssuerStatement, verifyIssuerChain, pinDecision,
  pinTrust, trustEntries, trustStoreDocument, lookupTrustAt, issuerDigest,
  issuerKeyUsableAt, marshalIssuerStatement,
} from './issuer.mjs';
import { parseTranslogBundle, verifyTranslogBundle, resolveTranslogPins } from './translog.mjs';
import { utf8, bytesToHex, verifyRedactedProof, REDACTED_FORMAT } from '../verifier/vpmp.mjs';
import { t } from './i18n.mjs';

const $ = (id) => document.getElementById(id);

const MAX_FILE_BYTES = 64 * 1024 * 1024;

// build.mjs replaces this empty string with the verifier source plus
// worker-glue.js. In the source tree it stays empty, so the app is valid
// JavaScript before the build and simply falls back to in-thread verification.
const WORKER_SOURCE = '';
const LS_PINS = 'sift-trust-pins';
const LS_TRANSLOG = 'sift-translog-pins';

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
  // The last scanned QR reference, kept so a loaded certificate can be
  // checked against it (the QR carries only the id and document hash).
  qrRef: null,
  // The last detached statement scanned, for the same comparison.
  detRef: null,
  // Set when the loaded certificate came out of a sealed PDF: the printed
  // page text is bound by the issuer seal but not re-checked in this page.
  pdfNote: '',
  issuer: null,
  issuerAt: '',
  qrParts: new Map(),
  logPins: [],
  witnessPins: [],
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

function looksLikeIssuer(v) {
  // v1 and v2 statements are both accepted; the parser rejects anything else.
  return !!v && typeof v === 'object' && /^sift-issuer\/v[12]$/.test(String(v.version || '')) && typeof v.issuer === 'string';
}

function looksLikeIssuerChain(v) {
  return looksLikeIssuer(v) || (Array.isArray(v) && v.length > 0 && v.every(looksLikeIssuer));
}

// An issuer proof is a statement plus a transparency-log bundle.
function looksLikeIssuerProof(v) {
  return !!v && typeof v === 'object' && looksLikeIssuer(v.statement) && !!v.bundle;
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
  else if (state.mode === 'issuer') renderIssuerChain();
  else render(state.result);
  renderRegistry();
  renderBatch();
  renderQrParts();
  document.dispatchEvent(new CustomEvent('sift:render'));
}

/* -------------------------------- seal ---------------------------------- */

const VERDICT_STATE = {
  verified: 'verified',
  unpinned: 'unpinned',
  invalid: 'invalid',
  'detached-valid': 'detached-valid',
  'detached-invalid': 'detached-invalid',
  'detached-unpinned': 'detached-unpinned',
  reference: 'unpinned',
  error: 'error',
};

const SEAL_GLYPH = {
  verified: '✓',
  demo: '◇',
  unpinned: '!',
  invalid: '✕',
  'detached-valid': '≈',
  'detached-invalid': '✕',
  'detached-unpinned': '!',
  reference: '≡',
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
  if (r && (kind === 'invalid' || kind === 'error' || kind === 'detached-invalid' || kind === 'detached-unpinned') && r.reason) {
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
  if (r.redacted) {
    const v = r.redacted;
    out.push([t(state.lang, 'v7.format'), v.format]);
    out.push([t(state.lang, 'v7.issuer'), v.issuer]);
    out.push([t(state.lang, 'v7.grade'), v.grade]);
    out.push([t(state.lang, 'v7.created'), v.created_at]);
    out.push([t(state.lang, 'v7.leaves'), `${v.leaf_count} · ${v.disclosed.length} ${t(state.lang, 'v7.disclosed')}`]);
    out.push([t(state.lang, 'v7.root'), groupedHex(v.root)]);
    const claims = v.disclosed.map((d) => `${d.name} = ${d.value}`);
    const shown = claims.slice(0, 8);
    if (claims.length > shown.length) shown.push(`+${claims.length - shown.length} more`);
    out.push([t(state.lang, 'v7.claims'), shown.join(' · ')]);
  }
  if (r.report?.aggregate) {
    out.push([t(state.lang, 'meta.p99'), fmtNs(r.report.aggregate.p99_ns)]);
    out.push([t(state.lang, 'meta.samples'), r.report.samples_absent ? r.report.aggregate.count : r.report.samples_total]);
    out.push([t(state.lang, 'meta.proofs'), String(r.report.proofs_verified || 0)]);
  }
  if (r.report?.workers_count !== undefined) out.push([t(state.lang, 'meta.workers'), String(r.report.workers_count)]);
  if (state.lastDurationMs) out.push([t(state.lang, 'meta.verifyTime'), `${state.lastDurationMs.toFixed(1)} ms`]);
  if (r.kind === 'unpinned') out.push([t(state.lang, 'meta.fingerprint'), shortKey(issuer.fingerprint)]);
  if (String(r.kind || '').startsWith('detached') && r.meta?.digest) {
    out.push([t(state.lang, 'det.digest'), groupedHex(r.meta.digest)]);
    out.push([t(state.lang, 'det.compare'), t(state.lang, 'det.compareHint')]);
  }
  if (r.reference) {
    if (r.reference.id) out.push([t(state.lang, 'cert.id'), r.reference.id]);
    if (r.reference.sha) out.push([t(state.lang, 'ref.document'), r.reference.sha]);
    if (r.reference.target) out.push([t(state.lang, 'meta.target'), r.reference.target]);
    const loaded = state.cert;
    if (loaded && r.reference.id && loaded.certificate_id === r.reference.id) {
      out.push([t(state.lang, 'ref.loaded'), t(state.lang, 'ref.loadedMatch')]);
    }
  }
  return out;
}

function renderMeta(r) {
  fillMeta(r ? metaEntries(r) : []);
}

// groupedHex is the same grouping the certificate prints for its SHA-256.
function groupedHex(v, n = 8) {
  const s = String(v || '').trim().toLowerCase();
  if (!s) return '—';
  const out = [];
  for (let i = 0; i < s.length; i += n) out.push(s.slice(i, i + n));
  return out.join(' ');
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
  if (!r || r.v7) return; // a v7 proof has no VPMP pipeline; its checks are the ledger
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
  // reported but never obeyed, a valid one overrides the seal. If the bundle's
  // log identity is pinned, the proof is verified against that pin.
  let revPins = null;
  try {
    if (cert.revocation?.bundle) {
      revPins = resolveTranslogPins(parseTranslogBundle(cert.revocation.bundle), { logPins: state.logPins, witnessPins: state.witnessPins });
    }
  } catch {
    revPins = null;
  }
  const revocation = await checkAttachedRevocation(cert, revPins ? { logKey: revPins.logKey, witnessKey: revPins.witnessKey } : {});
  result.checks.push(...revocation.checks);
  if (revocation.revoked) {
    const detail = `${t(state.lang, 'cert.revokedAt')} ${revocation.revokedAt}${revocation.reason ? ` · ${revocation.reason}` : ''}`;
    result.checks.push({ name: 'revoked', ok: false, detail });
    result.valid = false;
    result.revoked = true;
    result.errors.push({ name: 'revoked', detail });
  }
  const lifecycle = certificateLifecycle(cert);
  if (lifecycle.badge === 'EXPIRED') {
    const detail = `certificate expired at ${lifecycle.expiresAt || cert?.institutional?.not_after || 'end of validity window'}`;
    result.checks.push({ name: 'expired', ok: false, detail });
    result.valid = false;
    result.expired = true;
    result.errors.push({ name: 'expired', detail });
  } else if (lifecycle.badge === 'EXPIRING SOON') {
    result.checks.push({ name: 'expired', ok: true, detail: `not expired (${lifecycle.daysLeft} days left)` });
  } else if (lifecycle.expiresAt) {
    result.checks.push({ name: 'expired', ok: true, detail: `not expired (ends ${lifecycle.expiresAt})` });
  }
  // Mirror Go's VerifyWithTrust: evaluate the store at the certificate's own
  // signing time (now when signed_at does not parse), so a retired or
  // out-of-window key is not shown as trust.
  const atNs = parseRFC3339Nano(String(cert.signed_at || '').trim()) ?? (BigInt(Date.now()) * 1_000_000n);
  const entry = lookupTrustAt(allTrust(), cert.public_key || '', atNs);
  state.cert = { cert, result, revocation, pinned: !!entry, demo: !!entry?.demo, trustLabel: entry?.label || '' };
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
  const lifecycle = certificateLifecycle(cert);
  const expired = lifecycle.badge === 'EXPIRED';
  const revoked = !!result.revoked || lifecycle.badge === 'REVOKED';
  const stateName = (result.valid && !expired) ? (s.pinned ? (s.demo ? 'demo' : 'verified') : 'unpinned') : 'invalid';
  const verdict = $('verdict');
  verdict.dataset.state = revoked ? 'revoked' : (expired ? 'expired' : stateName);
  $('verdictSeal').innerHTML = sealSvg((revoked || expired) ? 'invalid' : stateName);
  if (revoked) {
    $('verdictBadge').textContent = t(state.lang, 'cert.revoked');
    $('verdictTitle').textContent = t(state.lang, 'cert.revokedTitle');
    $('verdictSub').textContent = t(state.lang, 'cert.revokedSub');
  } else if (expired) {
    $('verdictBadge').textContent = 'EXPIRED';
    $('verdictTitle').textContent = 'CERTIFICATE EXPIRED';
    $('verdictSub').textContent = 'This certificate is outside its signed validity window and must not be trusted as current.';
  } else {
    $('verdictBadge').textContent = t(state.lang, `cert.${stateName}`);
    $('verdictTitle').textContent = t(state.lang, `cert.${stateName}Title`);
    $('verdictSub').textContent = t(state.lang, `cert.${stateName}Sub`);
  }
  if (lifecycle.badge === 'EXPIRING SOON') {
    $('verdictSub').textContent += ` · ${t(state.lang, 'cert.expiring')} (${lifecycle.daysLeft} days left)`;
  }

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
    [t(state.lang, 'cert.risk'), `${a.risk_score ?? '—'}/100 · ${cert.institutional?.assurance_grade || a.grade || '—'} ${a.verdict || ''}`.trim()],
    [t(state.lang, 'meta.timestamp'), cert.signed_at || ''],
    [t(state.lang, 'cert.id'), cert.certificate_id || ''],
  ]);

  // The certificate has its own inspector content (steps, facts, pin row);
  // the section itself is shared with bundle results and must be opened here.
  $('inspector').hidden = false;
  $('errorsWrap').hidden = true;
  $('warningsWrap').hidden = true;
  renderCertSteps(s);
  renderCertFacts(s);
  renderCertChecks(result);
  renderCertPinRow(s);
  renderIssuerCard(s);
  renderTranslogCard(s.revocation?.bundle, 'revocation');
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

  // 05 the revocation's transparency-log proof, when one is attached
  const bundle = state.cert?.revocation?.bundle;
  if (bundle) {
    const { li, head } = stepShell(5, 'translog.title');
    li.dataset.status = bundle.ok ? 'ok' : 'bad';
    head.append(statusChip(bundle.ok ? 'ok' : 'bad', t(state.lang, bundle.ok ? 'inspector.pass' : 'inspector.fail')));
    const body = el('div', 'step-body');
    body.append(translogRows(bundle));
    li.append(body);
    list.append(li);
  }
}

// validityEndsNs mirrors certificate.ValidityEndsAt: signed_at plus the
// human-readable period ("90 days"). Null when either is unreadable.
function validityEndsNs(period, signedAt) {
  const fields = String(period || '').trim().toLowerCase().split(/\s+/);
  if (fields.length !== 2) return null;
  const n = Number(fields[0]);
  if (!Number.isInteger(n) || n <= 0) return null;
  const unit = { hour: 3600, day: 86400, week: 604800, month: 2592000, year: 31536000 }[fields[1].replace(/s$/, '')];
  if (!unit) return null;
  const at = parseRFC3339Nano(String(signedAt || '').trim());
  if (at === null) return null;
  return at + BigInt(n) * BigInt(unit) * 1_000_000_000n;
}

function renderCertFacts({ cert, pinned, trustLabel }) {
  $('factsEmpty').hidden = true;
  $('factsBody').hidden = false;
  $('histWrap').hidden = true;
  const a = cert.assessment || {};
  const c = a.counts || {};
  const table = $('factTable');
  table.textContent = '';
  // The lifecycle is stated, never assumed: an absent revocation proof is
  // "unconfirmed", not "active", and an expired window is not hidden.
  const expNs = validityEndsNs(cert.validity_period, cert.signed_at || cert.assessment?.signed_at);
  let validityText = cert.validity_period || '';
  if (expNs !== null) {
    const expired = BigInt(Date.now()) * 1_000_000n > expNs;
    const when = new Date(Number(expNs / 1_000_000n)).toISOString().replace(/\.\d{3}Z$/, 'Z');
    validityText += ` · ${expired ? t(state.lang, 'cert.expired') : t(state.lang, 'cert.inside')} · ${t(state.lang, 'cert.ends')} ${when}`;
  }
  const lifecycle = certificateLifecycle(cert);
  if (lifecycle.badge === 'EXPIRING SOON') {
    validityText += ` · ${t(state.lang, 'cert.expiring')} (${lifecycle.daysLeft} days left)`;
  }
  const rows = [
    [t(state.lang, 'cert.version'), cert.version || ''],
    [t(state.lang, 'cert.id'), cert.certificate_id || ''],
    [t(state.lang, 'meta.issuer'), trustLabel || a.issuer || ''],
    [t(state.lang, 'meta.fingerprint'), keyFingerprint(cert.public_key) || ''],
    [t(state.lang, 'meta.target'), a.target || ''],
    [t(state.lang, 'cert.risk'), `${a.risk_score ?? '—'}/100`],
    [t(state.lang, 'cert.grade'), `${cert.institutional?.assurance_grade || a.grade || '—'} · ${a.verdict || '—'}`],
    [t(state.lang, 'cert.counts'), `C${c.critical || 0} H${c.high || 0} M${c.medium || 0} L${c.low || 0} I${c.info || 0}`],
    [t(state.lang, 'meta.timestamp'), cert.signed_at || ''],
    [t(state.lang, 'cert.validity'), validityText],
    [t(state.lang, 'cert.revocation'), cert.revocation ? t(state.lang, 'cert.revAttached') : t(state.lang, 'cert.revUnconfirmed')],
    [t(state.lang, 'cert.trust'), pinned ? t(state.lang, 'trust.pinned') : t(state.lang, 'meta.unpinned')],
  ];
  if (state.detRef) {
    const detDigest = String(state.detRef.digestHex || '').toLowerCase();
    const certDigest = String(cert.assessment?.document_sha || '').toLowerCase();
    const match = detDigest && certDigest ? detDigest === certDigest : null;
    const label = match === null ? t(state.lang, 'det.unknown') : match ? t(state.lang, 'det.match') : t(state.lang, 'det.mismatch');
    rows.push([t(state.lang, 'det.loaded'), label]);
  }
  if (state.pdfNote) {
    rows.push([t(state.lang, 'meta.pdfPage'), state.pdfNote]);
  }
  if (state.qrRef) {
    const qr = state.qrRef;
    const idMatch = !qr.id || cert.certificate_id === qr.id;
    const loadedSha = String(cert.assessment?.document_sha || '').trim().toLowerCase();
    const qrSha = String(qr.sha || '').trim().toLowerCase();
    const shaMatch = !qr.sha || !loadedSha ? null : loadedSha === qrSha;
    let label = t(state.lang, 'ref.loadedIdMismatch');
    if (idMatch) label = shaMatch === false ? t(state.lang, 'ref.loadedShaMismatch') : t(state.lang, 'ref.loadedMatch');
    rows.push([t(state.lang, 'ref.loaded'), label]);
  }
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
  if (result.version === 'ss-cert/v6' && result.institutional) {
    const card = document.createElement('div');
    card.innerHTML = renderInstitutionalCardHTML({ institutional: result.institutional });
    checks.append(card);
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

// renderQrParts shows partially collected multi-code payloads, so a scan
// session can be inspected and abandoned without reloading the page.
function renderQrParts() {
  const box = $('qrParts');
  if (!box) return;
  box.textContent = '';
  const groups = [...state.qrParts.entries()];
  if (!groups.length) {
    box.hidden = true;
    return;
  }
  box.hidden = false;
  for (const [group, g] of groups) {
    const row = el('div', 'qr-part-row');
    row.append(el('span', 'qr-part-label', `${shortKey(group, 8, 0)} · ${g.parts.size}/${g.total}`));
    const reset = el('button', 'copy-btn', t(state.lang, 'qr.reset'));
    reset.type = 'button';
    reset.dataset.reset = group;
    reset.addEventListener('click', () => {
      state.qrParts.delete(group);
      renderQrParts();
    });
    row.append(reset);
    box.append(row);
  }
  const all = el('button', 'copy-btn', t(state.lang, 'qr.resetAll'));
  all.type = 'button';
  all.dataset.reset = 'all';
  all.addEventListener('click', () => {
    state.qrParts.clear();
    renderQrParts();
  });
  box.append(all);
}

/* -------------------------- issuer statements ---------------------------- */

// trustSource names where a pinned key came from. Exact key equality is the
// identity; the label is display only.
function trustSource(entry) {
  if (!entry) return 'none';
  if (normalizeTrustStore(state.trustStore).some((e) => e.key === entry.key)) return 'shipped';
  if (state.rememberedPins.some((e) => e.key === entry.key)) return 'remembered';
  if (state.sessionPins.some((e) => e.key === entry.key)) return 'session';
  return 'none';
}

async function handleIssuerChain(value) {
  let chain;
  let translog = null;
  try {
    if (looksLikeIssuerProof(value)) {
      chain = [parseIssuerStatement(value.statement)];
      const bundle = parseTranslogBundle(value.bundle);
      const pins = resolveTranslogPins(bundle, { logPins: state.logPins, witnessPins: state.witnessPins });
      translog = await verifyTranslogBundle(bundle, utf8(marshalIssuerStatement(chain[0])), { logKey: pins.logKey, witnessKey: pins.witnessKey });
      if (translog.ok && bundle.anchor.kind !== 'issuer') {
        translog.ok = false;
        translog.error = 'the inclusion proof is not an issuer anchor';
      }
    } else {
      chain = (Array.isArray(value) ? value : [value]).map(parseIssuerStatement);
    }
  } catch (e) {
    state.result = { kind: 'error', reason: e?.message || String(e) };
    render(state.result);
    return;
  }

  const result = { valid: true, checks: [], errors: [] };
  try {
    // A single mid-chain statement cannot prove its history: validate it, and
    // say so, rather than pretending the chain was checked.
    if (chain.length === 1 && chain[0].sequence > 0n) await validateIssuerStatement(chain[0]);
    else await verifyIssuerChain(chain);
  } catch (e) {
    result.valid = false;
    result.errors.push({ name: 'chain', detail: e.message });
  }
  if (chain.length === 1 && chain[0].sequence > 0n) {
    result.checks.push({ name: 'chain-history', ok: false, detail: `statement ${chain[0].sequence}: the earlier statements were not supplied, so the history is not verified` });
  }
  for (let i = 0; i < chain.length; i++) {
    const st = chain[i];
    result.checks.push({ name: `statement-${i}`, ok: true, detail: `#${st.sequence} · ${st.issuedAt} · ${st.keys.length} keys · signer ${shortKey(st.signerKey)}` });
  }
  if (translog) {
    if (!translog.ok) result.errors.push({ name: 'inclusion', detail: translog.error });
    result.checks.push({ name: 'issuer-logged', ok: translog.ok, detail: translog.ok ? `included at leaf ${translog.detail.leafIndex} of ${translog.detail.treeSize}` : translog.error });
    if (!translog.ok) result.valid = false;
  }

  const incomplete = chain.length === 1 && chain[0].sequence > 0n;
  state.issuer = { chain, result, translog, incomplete, proof: looksLikeIssuerProof(value) ? value : null, decision: pinDecision(allTrust(), chain) };
  state.mode = 'issuer';
  if (!state.issuerAt && chain.length) state.issuerAt = chain[chain.length - 1].issuedAt;
  renderIssuerChain();
}

function renderIssuerChain() {
  const s = state.issuer;
  if (!s) return;
  const { chain, result, decision, incomplete } = s;
  const head = chain[chain.length - 1];
  const stateName = result.valid ? (incomplete ? 'incomplete' : decision.pinned ? 'verified' : 'unpinned') : 'invalid';
  const sealState = stateName === 'incomplete' ? 'unpinned' : stateName;

  const verdict = $('verdict');
  verdict.dataset.state = sealState;
  $('verdictSeal').innerHTML = sealSvg(sealState);
  $('verdictBadge').textContent = t(state.lang, `issuer.${stateName}`);
  $('verdictTitle').textContent = t(state.lang, `issuer.${stateName}Title`);
  $('verdictSub').textContent = t(state.lang, `issuer.${stateName}Sub`);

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

  fillMeta([
    [t(state.lang, 'meta.issuer'), head.issuer || ''],
    [t(state.lang, 'issuer.headSequence'), String(head.sequence)],
    [t(state.lang, 'issuer.headDigest'), shortKey(issuerDigest(head))],
    [t(state.lang, 'meta.timestamp'), head.issuedAt || ''],
    [t(state.lang, 'issuer.lineage'), shortKey(issuerDigest(chain[0]))],
  ]);

  renderIssuerSteps(s);
  renderIssuerFacts(s);
  renderIssuerChecks(s);
  renderIssuerPinRow(s);
  $('issuerCard').hidden = true;
  renderTranslogCard(s.translog, 'issuer');
  document.dispatchEvent(new CustomEvent('sift:verify', { detail: { mode: 'issuer', valid: !!result.valid } }));
}

function renderIssuerSteps({ chain, result, decision }) {
  const list = $('steps');
  list.textContent = '';
  const head = chain[chain.length - 1];

  // 01 the append-only chain
  {
    const { li, head: h } = stepShell(1, 'issuer.step.chain');
    li.dataset.status = result.valid ? 'ok' : 'bad';
    h.append(statusChip(result.valid ? 'ok' : 'bad', t(state.lang, result.valid ? 'inspector.pass' : 'inspector.fail')));
    const body = el('div', 'step-body');
    body.append(el('p', 'step-hint', t(state.lang, 'issuer.step.chainHint')));
    body.append(kv([
      [t(state.lang, 'issuer.statementCount'), String(chain.length)],
      [t(state.lang, 'issuer.headSequence'), String(head.sequence)],
      [t(state.lang, 'issuer.headDigest'), shortKey(issuerDigest(head), 18, 12)],
      [t(state.lang, 'issuer.lineage'), shortKey(issuerDigest(chain[0]), 18, 12)],
    ]));
    li.append(body);
    list.append(li);
  }

  // 02 Ed25519 over every statement
  {
    const { li, head: h } = stepShell(2, 'issuer.step.signatures');
    li.dataset.status = result.valid ? 'ok' : 'bad';
    h.append(statusChip(result.valid ? 'ok' : 'bad', t(state.lang, result.valid ? 'inspector.pass' : 'inspector.fail')));
    const body = el('div', 'step-body');
    body.append(kv([
      [t(state.lang, 'issuer.algorithm'), 'Ed25519'],
      [t(state.lang, 'step.key'), head.signerKey],
      [t(state.lang, 'meta.fingerprint'), keyFingerprint(head.signerKey) || ''],
      [t(state.lang, 'step.sig'), shortKey(head.signature || '', 18, 10)],
    ]));
    li.append(body);
    list.append(li);
  }

  // 03 key history and the user-chosen instant
  {
    const { li, head: h } = stepShell(3, 'issuer.step.keys');
    const atNs = parseRFC3339Nano(state.issuerAt);
    li.dataset.status = atNs === null ? 'na' : 'ok';
    h.append(statusChip(atNs === null ? 'na' : 'ok', t(state.lang, atNs === null ? 'inspector.na' : 'inspector.pass')));
    const body = el('div', 'step-body');
    body.append(el('p', 'step-hint', t(state.lang, 'issuer.step.keysHint')));
    const input = document.createElement('input');
    input.type = 'text';
    input.className = 'at-input';
    input.value = state.issuerAt;
    input.setAttribute('aria-label', t(state.lang, 'issuer.atLabel'));
    input.addEventListener('change', () => {
      state.issuerAt = input.value;
      renderIssuerChain();
    });
    body.append(input);
    for (const k of head.keys) {
      const usable = atNs === null ? null : issuerKeyUsableAt(head, k.key, atNs);
      const row = el('div', `check ${usable ? 'ok' : 'bad'}`);
      row.append(
        el('span', 'mark', usable === null ? '?' : usable ? '✓' : '✗'),
        el('span', 'name', `${k.status} · ${shortKey(k.key)}`),
        el('span', 'detail', `${k.notBefore || '…'} → ${k.notAfter || '…'}`),
      );
      body.append(row);
    }
    li.append(body);
    list.append(li);
  }

  // 04 identity pin, separate from chain validity
  {
    const { li, head: h } = stepShell(4, 'issuer.step.pin');
    li.dataset.status = decision.pinned ? 'ok' : 'na';
    h.append(statusChip(decision.pinned ? 'ok' : 'na', t(state.lang, decision.pinned ? 'inspector.pass' : 'inspector.na')));
    const body = el('div', 'step-body');
    body.append(el('p', 'step-hint', t(state.lang, 'issuer.step.pinHint')));
    body.append(kv([
      [t(state.lang, 'issuer.check.pin'), t(state.lang, decision.pinned ? 'issuer.yes' : 'issuer.no')],
      [t(state.lang, 'issuer.matchedBy'), decision.matchedBy || '—'],
      [t(state.lang, 'issuer.pinReason'), decision.reason || '—'],
    ]));
    li.append(body);
    list.append(li);
  }
}

function renderIssuerFacts({ chain, decision }) {
  $('factsEmpty').hidden = true;
  $('factsBody').hidden = false;
  $('histWrap').hidden = true;
  const head = chain[chain.length - 1];
  const table = $('factTable');
  table.textContent = '';
  const rows = [
    [t(state.lang, 'meta.issuer'), head.issuer || ''],
    [t(state.lang, 'issuer.statementCount'), String(chain.length)],
    [t(state.lang, 'issuer.headSequence'), String(head.sequence)],
    [t(state.lang, 'issuer.headDigest'), shortKey(issuerDigest(head), 16, 12)],
    [t(state.lang, 'issuer.lineage'), shortKey(issuerDigest(chain[0]), 16, 12)],
    [t(state.lang, 'meta.timestamp'), head.issuedAt || ''],
    [t(state.lang, 'issuer.trustSource'), decision.pinned ? t(state.lang, 'trust.pinned') : t(state.lang, 'issuer.notPinned')],
  ];
  for (const [k, v] of rows) {
    const row = el('div');
    row.append(el('dt', null, k), el('dd', null, v || '—'));
    table.append(row);
  }
}

function renderIssuerChecks({ result }) {
  const checks = $('checks');
  checks.textContent = '';
  let ok = 0;
  for (const c of result.checks) {
    if (c.ok) ok++;
    const row = el('div', `check ${c.ok ? 'ok' : 'bad'}`);
    const label = hasKey(state.lang, `issuer.check.${c.name}`) ? t(state.lang, `issuer.check.${c.name}`) : c.name;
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

function renderIssuerPinRow({ decision, incomplete }) {
  const pinRow = $('pinRow');
  pinRow.textContent = '';
  if (incomplete) {
    pinRow.append(el('span', 'pin-note', t(state.lang, 'issuer.incompletePin')));
    pinRow.hidden = false;
    return;
  }
  if (!decision.pinned) {
    const btn = el('button', 'btn', t(state.lang, 'issuer.pinSession'));
    btn.type = 'button';
    btn.addEventListener('click', () => pinChain('session'));
    const remember = el('button', 'btn ghost', t(state.lang, 'issuer.pinDevice'));
    remember.type = 'button';
    remember.addEventListener('click', () => pinChain('remembered'));
    pinRow.append(btn, remember, el('span', 'pin-note', t(state.lang, 'issuer.pinNote')));
    pinRow.hidden = false;
    return;
  }
  const source = trustSource(decision.entry);
  pinRow.append(el('span', 'pin-note', `${t(state.lang, 'trust.pinned')} · ${source === 'none' ? 'session' : t(state.lang, `registry.source.${source}`)} · #${decision.entry?.sequence ?? 0}`));
  pinRow.hidden = false;
}

// pinChain records the whole verified chain in the chosen registry layer. The
// head is authoritative: old entries of this lineage are replaced, never merged.
async function pinChain(dest) {
  const s = state.issuer;
  if (!s) return;
  const lineage = issuerDigest(s.chain[0]);
  const shipped = new Set(normalizeTrustStore(state.trustStore).map((e) => e.key));
  const keep = (e) => shipped.has(e.key) || e.lineage !== lineage;
  state.sessionPins = state.sessionPins.filter(keep);
  state.rememberedPins = state.rememberedPins.filter(keep);
  try {
    const { store } = await pinTrust(allTrust(), s.chain);
    const fresh = trustStoreDocument(trustEntries(store).filter((e) => e.lineage === lineage && !shipped.has(e.key))).issuers;
    if (dest === 'remembered') {
      state.rememberedPins.push(...fresh);
      saveRememberedPins();
    } else {
      state.sessionPins.push(...fresh);
    }
    $('registryNote').textContent = t(state.lang, 'issuer.pinnedNote');
  } catch (e) {
    $('registryNote').textContent = e?.message || String(e);
  }
  await retrust();
}

/* ---------------------- issuer & translog inspector ---------------------- */

function renderIssuerCard({ cert }) {
  const card = $('issuerCard');
  const body = $('issuerCardBody');
  if (!card || !body) return;
  card.hidden = false;
  body.textContent = '';

  const key = String(cert.public_key || '').toLowerCase();
  const entry = trustEntries(allTrust()).find((e) => e.key === key) || null;
  const source = trustSource(entry);
  const signedAt = parseRFC3339Nano(cert.signed_at || '');
  const usable = entry && signedAt !== null ? !!lookupTrustAt(allTrust(), key, signedAt) : null;
  const rows = [
    [t(state.lang, 'meta.fingerprint'), keyFingerprint(key) || '—'],
    [t(state.lang, 'facts.key'), key || '—'],
    [t(state.lang, 'issuer.algorithm'), 'Ed25519'],
    [t(state.lang, 'issuer.trustSource'), source === 'none' ? t(state.lang, 'issuer.notPinned') : t(state.lang, `registry.source.${source}`)],
    [
      t(state.lang, 'issuer.pinnedStatement'),
      entry?.statement
        ? `#${entry.sequence ?? 0} · ${entry.status || 'active'} · ${entry.notBefore || '…'} → ${entry.notAfter || '…'}`
        : t(state.lang, 'issuer.noStatement'),
    ],
    [t(state.lang, 'issuer.lineage'), entry?.lineage ? shortKey(entry.lineage) : '—'],
    [t(state.lang, 'issuer.usableAtSigning'), usable === null ? t(state.lang, 'issuer.na') : t(state.lang, usable ? 'issuer.yes' : 'issuer.no')],
  ];
  const dl = el('dl', 'fact-table');
  for (const [k, v] of rows) {
    const row = el('div');
    row.append(el('dt', null, k), el('dd', null, v));
    dl.append(row);
  }
  body.append(dl);
}

// translogRows renders a bundle verification result: the commitment fields
// first, then the Merkle path from the leaf to the signed root.
function translogRows(bundle) {
  const frag = document.createDocumentFragment();
  const d = bundle.detail || {};
  const rows = [
    [t(state.lang, 'translog.anchor'), `${d.anchor?.kind || '—'}${d.anchor?.id ? ` · ${d.anchor.id}` : ''}`],
    [t(state.lang, 'translog.leaf'), `${d.leafIndex} / ${d.treeSize}`],
    [t(state.lang, 'translog.root'), shortKey(d.rootHash, 16, 12)],
    [t(state.lang, 'translog.inclusion'), t(state.lang, d.inclusionOk ? 'issuer.yes' : 'issuer.no')],
    [t(state.lang, 'translog.head'), `${t(state.lang, d.treeHeadOk ? 'issuer.yes' : 'issuer.no')} · ${shortKey(d.treeHeadKey)}`],
    [
      t(state.lang, 'translog.witness'),
      d.witness === 'verified' ? t(state.lang, 'translog.witnessVerified') : d.witness === 'absent' ? t(state.lang, 'translog.witnessAbsent') : t(state.lang, 'translog.witnessInvalid'),
    ],
  ];
  const dl = el('dl', 'fact-table');
  for (const [k, v] of rows) {
    const row = el('div');
    row.append(el('dt', null, k), el('dd', null, v));
    dl.append(row);
  }
  frag.append(dl);

  if (!d.logKeyPinned) frag.append(el('p', 'micro-note', t(state.lang, 'translog.tofuNote')));
  if (d.trace?.length) {
    frag.append(el('div', 'micro-label', t(state.lang, 'translog.step')));
    frag.append(el('p', 'micro-note', t(state.lang, 'translog.stepHint')));
    const list = el('ol', 'merkle-path');
    for (let i = 0; i < d.trace.length; i++) {
      const st = d.trace[i];
      const li = el('li');
      li.append(
        el('span', 'merkle-pos', `#${i} ${st.side}`),
        el('code', 'merkle-hash', shortKey(bytesToHex(st.sibling))),
        el('span', 'merkle-arrow', '→'),
        el('code', 'merkle-hash', shortKey(bytesToHex(st.acc))),
      );
      list.append(li);
    }
    frag.append(list);
    frag.append(el('p', 'micro-note', `${t(state.lang, 'translog.computedRoot')}: ${shortKey(bytesToHex(d.trace[d.trace.length - 1].acc), 16, 12)}`));
  }
  if (!bundle.ok && bundle.error) frag.append(el('div', 'error-item', bundle.error));
  return frag;
}

function renderTranslogCard(bundle, kind) {
  const card = $('translogCard');
  if (!card) return;
  if (!bundle || !bundle.detail) {
    card.hidden = true;
    card.textContent = '';
    return;
  }
  card.hidden = false;
  card.textContent = '';
  const head = el('div', 'card-head');
  head.append(
    el('span', 'micro-label', t(state.lang, 'translog.title')),
    statusChip(bundle.ok ? 'ok' : 'bad', t(state.lang, bundle.ok ? 'translog.verified' : 'translog.unverified')),
  );
  card.append(head, translogRows(bundle));

  const d = bundle.detail;
  const bar = el('div', 'pin-row');
  const norm = (x) => String(x || '').toLowerCase();
  const keyPin = (role, carried) => {
    const key = norm(carried);
    if (!key) return;
    const pins = role === 'log' ? state.logPins : state.witnessPins;
    const label = role === 'log' ? 'translog.pinLog' : 'translog.pinWitness';
    if (pins.map(norm).includes(key)) {
      bar.append(el('span', 'pin-note', `${t(state.lang, 'translog.keyPinned')} · ${role} ${shortKey(key)}`));
      return;
    }
    const btn = el('button', 'btn ghost', t(state.lang, label));
    btn.type = 'button';
    btn.dataset.pin = role;
    btn.addEventListener('click', () => pinTranslogKey(role, key));
    bar.append(btn, el('span', 'pin-note', t(state.lang, pins.length ? 'translog.keyMismatch' : 'translog.keyTofu')));
  };
  keyPin('log', d.treeHeadKey);
  if (d.witness !== 'absent') keyPin('witness', d.witnessKey);
  if (state.logPins.length || state.witnessPins.length) {
    const clear = el('button', 'copy-btn', t(state.lang, 'translog.clearPins'));
    clear.type = 'button';
    clear.addEventListener('click', async () => {
      state.logPins = [];
      state.witnessPins = [];
      saveTranslogPins();
      await reverifyCurrent();
    });
    bar.append(clear);
  }
  if (bar.childNodes.length) card.append(bar);
}

function loadTranslogPins() {
  try {
    const v = JSON.parse(localStorage.getItem(LS_TRANSLOG) || '{}');
    const list = (x) => (Array.isArray(x) ? x.filter((k) => /^[0-9a-f]{64}$/i.test(String(k))) : []);
    return { log: list(v.log), witness: list(v.witness) };
  } catch {
    return { log: [], witness: [] };
  }
}

function saveTranslogPins() {
  try {
    localStorage.setItem(LS_TRANSLOG, JSON.stringify({ log: state.logPins, witness: state.witnessPins }));
  } catch {
    /* storage is optional */
  }
}

async function pinTranslogKey(role, key) {
  const pins = role === 'log' ? state.logPins : state.witnessPins;
  if (!pins.some((k) => k.toLowerCase() === key)) pins.push(key);
  saveTranslogPins();
  await reverifyCurrent();
}

// reverifyCurrent re-runs whichever artifact is on screen after a pin moved.
async function reverifyCurrent() {
  if (state.mode === 'cert' && state.cert) await handleCertificate(state.cert.cert);
  else if (state.mode === 'issuer' && state.issuer) {
    if (state.issuer.proof) await handleIssuerChain(state.issuer.proof);
    else renderIssuerChain();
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
  // One part of a multi-code artifact: collect it and verify only when the
  // whole payload is present and matches its group digest.
  const part = parseQrPart(text);
  if (part) {
    const group = state.qrParts.get(part.group) || { total: part.total, parts: new Map() };
    if (group.total !== part.total) {
      $('qrStatus').textContent = t(state.lang, 'qr.partsMismatch');
      return;
    }
    group.parts.set(part.index, part);
    state.qrParts.set(part.group, group);
    renderQrParts();
    const joined = joinQrParts([...group.parts.values()]);
    if (joined.bytes) {
      state.qrParts.delete(part.group);
      renderQrParts();
      $('qrStatus').textContent = `${t(state.lang, 'qr.decoded')} · ${group.parts.size}/${group.total}`;
      await handlePayload(new TextDecoder().decode(joined.bytes));
      return;
    }
    if (!joined.incomplete) {
      state.qrParts.delete(part.group);
      renderQrParts();
      $('qrStatus').textContent = joined.error;
      return;
    }
    $('qrStatus').textContent = `${t(state.lang, 'qr.parts')} ${group.parts.size}/${group.total}`;
    return;
  }
  try {
    const v = JSON.parse(text);
    if (v && typeof v === 'object' && String(v.format || '') === REDACTED_FORMAT) {
      await handleRedacted(v);
      return;
    }
    if (looksLikeCertificate(v)) {
      await handleCertificate(v);
      return;
    }
    if (looksLikeIssuerChain(v) || looksLikeIssuerProof(v)) {
      await handleIssuerChain(v);
      return;
    }
  } catch {
    /* not JSON: the normal payload path explains it */
  }
  const parsed = parsePayloadText(text);
  if (parsed.error) {
    state.result = { kind: 'error', reason: parsed.error };
    render(state.result);
    return;
  }
  if (parsed.certificateRef) {
    state.qrRef = parsed.certificateRef;
    state.result = { kind: 'reference', reference: parsed.certificateRef };
    render(state.result);
    return;
  }
  if (parsed.detached) {
    state.detRef = parsed.detached;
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

// handleRedacted verifies an ss-cert/v7 selective-disclosure proof. The
// verdict is the verifier's own: a disclosure is VALID only when its proof
// recomputes the signed root, and it is VERIFIED only when the embedded key is
// a pinned issuer.
async function handleRedacted(bundle) {
  state.mode = 'redacted';
  const started = performance.now();
  const res = await verifyRedactedProof(bundle);
  state.lastDurationMs = performance.now() - started;
  const key = String(bundle?.public_key || '').trim().toLowerCase();
  const entry = key ? lookupTrustAt(allTrust(), key, BigInt(Date.now()) * 1_000_000n) : null;
  render({
    kind: res.valid ? (entry ? 'verified' : 'unpinned') : 'invalid',
    v7: true,
    redacted: bundle,
    reason: res.valid ? '' : (res.checks.filter((c) => c.status !== 'PASS').map((c) => `${c.check}: ${c.detail}`)[0] || 'verification failed'),
    issuer: { key, label: entry?.label || '', fingerprint: key ? keyFingerprint(key) : '' },
    meta: { createdAt: String(bundle?.created_at || '') },
    report: { checks: res.checks.map((c) => ({ name: c.check, ok: c.status === 'PASS', detail: c.detail })) },
  });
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
    const certAt = parseRFC3339Nano(String(state.cert.cert.signed_at || '').trim()) ?? (BigInt(Date.now()) * 1_000_000n);
    const entry = lookupTrustAt(allTrust(), state.cert.cert.public_key || '', certAt);
    state.cert.pinned = !!entry;
    state.cert.trustLabel = entry?.label || '';
    renderCertificate();
  } else if (state.mode === 'issuer' && state.issuer) {
    state.issuer.decision = pinDecision(allTrust(), state.issuer.chain);
    renderIssuerChain();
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
    const note = [
      e.statement ? `#${e.sequence ?? 0}` : '',
      e.status || '',
      e.not_before || e.not_after ? `${e.not_before || '…'} → ${e.not_after || '…'}` : '',
    ]
      .filter(Boolean)
      .join(' · ');
    if (note) main.append(el('span', 'registry-note', note));
    row.append(main, el('span', `registry-source ${e.source}`, t(state.lang, `registry.source.${e.source}`)));
    if (e.source !== 'shipped') {
      const rm = el('button', 'copy-btn', t(state.lang, 'registry.remove'));
      rm.type = 'button';
      rm.dataset.remove = e.key;
      rm.setAttribute('aria-label', `${t(state.lang, 'registry.remove')} ${shortKey(keyFingerprint(e.key) || e.key)}`);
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
      if (/\.json$/i.test(f.name)) {
        try {
          const v = JSON.parse(new TextDecoder().decode(bytes));
          // A certificate or issuer artifact is identified by its own shape,
          // even when the generic extractor thought it saw something else.
          if (v && typeof v === 'object' && String(v.format || '') === REDACTED_FORMAT) {
            parsed.push({ name: f.name, redacted: v });
            continue;
          }
          if (looksLikeCertificate(v)) {
            parsed.push({ name: f.name, certificate: v });
            continue;
          }
          if (looksLikeIssuerChain(v) || looksLikeIssuerProof(v)) {
            parsed.push({ name: f.name, issuerChain: v });
            continue;
          }
        } catch {
          /* not JSON: keep the extraction result */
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

  const notes = parsed.map((p) => `${p.name}: ${p.certificate ? 'certificate' : p.issuerChain ? 'issuer statement' : p.error || p.source || 'ok'}`);
  $('dropNote').textContent = notes.join(' · ');

  const certs = parsed.filter((p) => p.certificate);
  if (certs.length) {
    const last = certs[certs.length - 1];
    state.pdfNote = last.source === 'pdf-sift-evidence' ? pdfPageBindingNote(last.renderedSha256) : '';
    await handleCertificate(last.certificate);
    return;
  }
  const issuers = parsed.filter((p) => p.issuerChain);
  if (issuers.length) {
    await handleIssuerChain(issuers[issuers.length - 1].issuerChain);
    return;
  }

  const redacted = parsed.filter((p) => p.redacted);
  if (redacted.length) {
    await handleRedacted(redacted[redacted.length - 1].redacted);
    return;
  }

  if (!bundles.length) {
    const solo = sidecars[0];
    if (solo) {
      state.samplesText = solo.samplesText;
      await verifyNow();
      return;
    }
    // A decoded QR image already rendered its own verdict (handlePayload), so
    // keep it: multi-part reassembly ends in VERIFIED here, with no bundle in
    // this drop to re-verify.
    if (parsed.some((p) => p.source === 'qr-image')) return;
    // Nothing usable in the drop: never leave the previous verdict standing,
    // or a rejected file would look like it had passed.
    render({ kind: 'error', reason: notes.join(' · ') });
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
  if (state.mode === 'issuer' && state.issuer) {
    const { chain, result, decision, translog } = state.issuer;
    downloadJson(`sift-issuer-verdict-${issuerDigest(chain[chain.length - 1]).slice(0, 12)}.json`, {
      format: 'sift-trust-portal-issuer-verdict/v1',
      generated_at: new Date().toISOString(),
      pinned: decision.pinned,
      matched_by: decision.matchedBy,
      pin_reason: decision.reason,
      chain,
      verdict: result,
      translog: translog || null,
    });
    return;
  }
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
  const translogPins = loadTranslogPins();
  state.logPins = translogPins.log;
  state.witnessPins = translogPins.witness;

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

  const loadValidDemoBtn = $('loadValidDemo');
  if (loadValidDemoBtn) loadValidDemoBtn.addEventListener('click', async () => {
    const tgl = $('tamperToggle'); if (tgl) tgl.checked = false;
    const b = $('loadSample'); if (b) b.click();
  });
  const loadTamperedDemoBtn = $('loadTamperedDemo');
  if (loadTamperedDemoBtn) loadTamperedDemoBtn.addEventListener('click', async () => {
    const b = $('loadSample'); if (b) b.click();
    setTimeout(() => {
      const tgl = $('tamperToggle');
      if (tgl && !tgl.checked) { tgl.checked = true; tgl.dispatchEvent(new Event('change')); }
    }, 250);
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

  // A malformed payload in the URL must replace the verdict with an error:
  // leaving the previous one on screen could show an old PASS for a bad code.
  const applyUrlPayload = () => {
    const p = parseUrlPayload(location.href);
    if (p.error) {
      // A plain visit has no payload at all: keep the idle verdict. Only a
      // malformed payload replaces it with an error.
      if (!p.empty) {
        state.result = { kind: 'error', reason: p.error };
        render(state.result);
      }
      return;
    }
    if (p.bundleText || p.detached || p.certificateRef) handlePayload(location.href);
  };
  applyUrlPayload();

  window.addEventListener('hashchange', applyUrlPayload);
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

// Register the offline worker at the published https location only. file://
// and local test servers have no service-worker support (or no sw.js), and the
// page must work identically without one: verification never needs it.
if (typeof navigator !== 'undefined' && 'serviceWorker' in navigator && location.protocol === 'https:') {
  navigator.serviceWorker.register('sw.js').catch(() => {});
}
