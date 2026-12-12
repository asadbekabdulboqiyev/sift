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
  originalDigest: '',
  sessionPins: [],
  trustStore: { format: 'sift-trust/v1', issuers: [] },
  stream: null,
  scanFrame: 0,
  lastDurationMs: 0,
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

function mergedTrust() {
  return { format: 'sift-trust/v1', issuers: [...state.trustStore.issuers, ...state.sessionPins] };
}

function hasKey(lang, key) {
  return t(lang, key) !== key;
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
  if (r.report?.workers_count !== undefined) out.push([t(state.lang, 'meta.workers'), String(r.report.workers_count)]);
  if (state.lastDurationMs) out.push([t(state.lang, 'meta.verifyTime'), `${state.lastDurationMs.toFixed(1)} ms`]);
  if (r.kind === 'unpinned') out.push([t(state.lang, 'meta.fingerprint'), shortKey(issuer.fingerprint)]);
  return out;
}

function renderMeta(r) {
  const dl = $('verdictMeta');
  dl.textContent = '';
  const entries = r ? metaEntries(r) : [];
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

  // The tamper demo: show both real digests, not just the failure.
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

  const marks = [
    ['p50', agg.p50],
    ['p95', agg.p95],
    ['p99', agg.p99],
  ];
  for (const [name, value] of marks) {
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

/* ------------------------------ verifying -------------------------------- */

async function verifyNow() {
  if (!state.bundleText) return;
  const started = performance.now();
  state.result = await evaluate({
    bundleText: state.bundleText,
    samplesText: state.samplesText,
    trustStore: mergedTrust(),
  });
  state.lastDurationMs = performance.now() - started;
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
  state.originalDigest = digestOf(parsed.bundleText);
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
    state.originalDigest = digestOf(foundBundle);
    state.samplesText = foundSamples;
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
    $(`tab${suffix}`).setAttribute('aria-selected', key === name ? 'true' : 'false');
    $(`panel${suffix}`).classList.toggle('hidden', key !== name);
  }
}

/* -------------------------------- export -------------------------------- */

function downloadVerdict() {
  const r = state.result;
  if (!r) return;
  const payload = {
    format: 'sift-trust-portal-verdict/v1',
    generated_at: new Date().toISOString(),
    kind: r.kind,
    pinned: !!r.pinned,
    issuer: r.issuer || null,
    meta: r.meta || null,
    reason: r.reason || '',
    report: r.report || null,
  };
  const text = JSON.stringify(payload, (k, v) => (typeof v === 'bigint' ? v.toString() : v), 2);
  const blob = new Blob([text], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `sift-verdict-${(r.report?.bundle_digest || 'detached').slice(0, 12)}.json`;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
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

  for (const tab of document.querySelectorAll('[data-tab]')) {
    tab.addEventListener('click', () => selectTab(tab.dataset.tab));
  }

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
    state.originalDigest = digestOf(state.bundleText);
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

  $('downloadVerdict').addEventListener('click', downloadVerdict);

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
