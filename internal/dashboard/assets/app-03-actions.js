/* ==========================================================================
   app-03-actions.js — part 03 of 16 of the dashboard bundle.

   ACTIONS — run control over the control API

   Every file in this directory is concatenated, in name order, into the
   single /app.js the page loads. They share one global scope, so a
   function declared here is visible to later parts — order matters.
   Keep one feature per file: a part that grows past ~900 lines is a
   signal to split it, not to let it grow (see assets_test.go).
   ========================================================================== */

/* ==========================================================================
   ACTIONS
   ========================================================================== */
function collectConfig() {
  return {
    target_url: elementValue('inpUrl').trim() || 'http://localhost:8080/health',
    users: parseInt(elementValue('inpUsers', '10'), 10) || 10,
    duration_seconds: parseInt(elementValue('inpDuration', '30'), 10) || 30,
    method: elementValue('inpMethod', 'GET') || 'GET',
    rate_limit: parseInt(elementValue('inpRate', '0'), 10) || 0,
    profile: elementValue('inpProfile', 'steady') || 'steady',
    steps: elementValue('inpSteps', '').split(',').map(function(v) { return parseInt(v, 10); }).filter(function(n) { return n > 0; }),
    step_duration: parseInt(elementValue('inpStepDuration', '10'), 10) || 10,
    stages: parseInt(elementValue('inpStages', '8'), 10) || 8,
    find_limit: !!(document.getElementById('inpFindLimit') && document.getElementById('inpFindLimit').checked),
    tls_fingerprint: elementValue('inpFingerprint'),
    protocol: elementValue('inpProtocol') || '',
    insecure_skip_verify: !!(document.getElementById('inpInsecureSkipVerify') && document.getElementById('inpInsecureSkipVerify').checked)
  };
}

function startRun() {
  if (S.starting) return;
  if (S.locked) return;
  if (S.run && S.run.status === 'running') {
    toast('A run is already in progress', 'info');
    return;
  }
  var url = (elementValue('inpUrl') || '').trim();
  if (!url) {
    setUrlError('Target URL is required. Example: ' + DEMO_URL);
    document.getElementById('inpUrl').focus();
    return;
  }
  if (!validUrl(url)) {
    setUrlError('Enter a full http(s) URL, e.g. ' + DEMO_URL);
    document.getElementById('inpUrl').focus();
    return;
  }
  if (elementValue('inpProtocol') === 'http3' && url.indexOf('https://') !== 0) {
    setUrlError('HTTP/3 needs an https:// target URL (QUIC is TLS-only).');
    document.getElementById('inpUrl').focus();
    return;
  }
  setUrlError('');

  var cfg = collectConfig();
  S.starting = true;
  updateStartButton();

  fetch(API + '/api/run/start', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(cfg)
  }).then(function(r) {
    if (guardStatus(r)) throw new Error('authentication required');
    return r.json().catch(function() { return {}; }).then(function(body) {
      if (!r.ok) {
        var msg = (body && (body.error || body.reason || body.message)) || ('server returned ' + r.status);
        throw new Error(msg);
      }
      return body;
    });
  }).then(function() {
    toast('Run started!', 'info');
    saveLastConfig(cfg);
    dismissOnboarding(); // first run started -> guide hides automatically
    hideSummary();
  }).catch(function(err) {
    // guardStatus already raised the lock overlay; don't double-toast.
    if (!S.locked) {
      toast('Failed to start run' + (err && err.message ? ': ' + err.message : ''), 'error');
    }
  }).then(function() {
    // Runs in both success and error paths (ES5-friendly "finally").
    S.starting = false;
    updateStartButton();
  });
}

function stopRun() {
  if (S.stopping) return;
  S.stopping = true;
  fetch(API + '/api/run/stop', { method: 'POST' }).then(function(r) {
    if (guardStatus(r)) throw new Error('authentication required');
    if (!r.ok) throw new Error('server returned ' + r.status);
    return r.json();
  }).then(function() { toast('Run stopped', 'error'); })
    .catch(function() { if (!S.locked) toast('Failed to stop run', 'error'); })
    .then(function() { S.stopping = false; });
}

/* Two-step stop: first press arms the button, a second press (within 3s)
   actually stops the run. Escape or the run finishing disarms it. */
function requestStop() {
  if (S.locked) return;
  if (!S.run || S.run.status !== 'running') return;
  if (S.stopArmed) {
    disarmStop();
    stopRun();
    return;
  }
  S.stopArmed = true;
  var b = document.getElementById('btnStop');
  var l = document.getElementById('btnStopLabel');
  if (b) {
    b.classList.add('armed');
    b.setAttribute('aria-label', 'Confirm stop: press again to stop the run');
  }
  if (l) l.textContent = 'Confirm stop';
  S.stopArmTimer = setTimeout(disarmStop, 3000);
}

function disarmStop() {
  if (!S.stopArmed && !S.stopArmTimer) return;
  S.stopArmed = false;
  if (S.stopArmTimer) { clearTimeout(S.stopArmTimer); S.stopArmTimer = null; }
  var b = document.getElementById('btnStop');
  var l = document.getElementById('btnStopLabel');
  if (b) {
    b.classList.remove('armed');
    b.setAttribute('aria-label', 'Stop the current run. Press twice to confirm.');
  }
  if (l) l.textContent = 'Stop';
}

function updateStartButton() {
  var b = document.getElementById('btnStart');
  if (!b) return;
  var running = S.run && S.run.status === 'running';
  b.disabled = running || S.starting;
  b.setAttribute('aria-disabled', b.disabled ? 'true' : 'false');
  b.classList.toggle('loading', !!S.starting);
  b.setAttribute('aria-busy', S.starting ? 'true' : 'false');
}

/* Remember the last run so the next visit starts pre-filled. */
function saveLastConfig(cfg) {
  lsSet(CFG_KEY, JSON.stringify({
    target_url: cfg.target_url,
    users: cfg.users,
    duration_seconds: cfg.duration_seconds,
    method: cfg.method,
    rate_limit: cfg.rate_limit,
    profile: cfg.profile,
    steps: cfg.steps,
    step_duration: cfg.step_duration,
    stages: cfg.stages,
    find_limit: cfg.find_limit,
    tls_fingerprint: cfg.tls_fingerprint,
    protocol: cfg.protocol || '',
    insecure_skip_verify: !!cfg.insecure_skip_verify
  }));
}
function restoreLastConfig() {
  var raw = lsGet(CFG_KEY);
  if (!raw) return;
  var c;
  try { c = JSON.parse(raw); } catch (e) { return; }
  if (!c || typeof c !== 'object') return;
  function setVal(id, v) { var el = document.getElementById(id); if (el) el.value = v; }
  if (typeof c.target_url === 'string' && validUrl(c.target_url)) {
    setVal('inpUrl', c.target_url);
  }
  if (typeof c.users === 'number' && c.users > 0) {
    setVal('inpUsers', c.users);
    setVal('rngUsers', clampSlider('rngUsers', c.users));
  }
  if (typeof c.duration_seconds === 'number' && c.duration_seconds > 0) {
    setVal('inpDuration', c.duration_seconds);
    setVal('rngDuration', clampSlider('rngDuration', c.duration_seconds));
  }
  if (typeof c.method === 'string' && selectHasOption('inpMethod', c.method)) {
    setVal('inpMethod', c.method);
  }
  if (typeof c.protocol === 'string' && selectHasOption('inpProtocol', c.protocol)) {
    setVal('inpProtocol', c.protocol);
  }
  var insEl = document.getElementById('inpInsecureSkipVerify');
  if (insEl) insEl.checked = !!c.insecure_skip_verify;
  if (typeof c.rate_limit === 'number' && c.rate_limit >= 0) {
    setVal('inpRate', c.rate_limit);
  }
  if (typeof c.profile === 'string' && selectHasOption('inpProfile', c.profile)) {
    setVal('inpProfile', c.profile);
  }
  if (Array.isArray(c.steps) && c.steps.length) {
    setVal('inpSteps', c.steps.join(','));
  }
  if (typeof c.step_duration === 'number' && c.step_duration > 0) {
    setVal('inpStepDuration', c.step_duration);
  }
  if (typeof c.stages === 'number' && c.stages > 0) {
    setVal('inpStages', c.stages);
    syncStageChips();
  }
  var fl = document.getElementById('inpFindLimit');
  if (fl) fl.checked = !!c.find_limit;
  if (typeof c.tls_fingerprint === 'string' && selectHasOption('inpFingerprint', c.tls_fingerprint)) {
    setVal('inpFingerprint', c.tls_fingerprint);
  }
  updateFieldHints();
}
function clampSlider(id, v) {
  var s = document.getElementById(id);
  if (!s) return v;
  var min = parseInt(s.min, 10) || 0, max = parseInt(s.max, 10) || 100;
  v = parseInt(v, 10);
  if (isNaN(v)) return s.value;
  if (v < min) return min;
  if (v > max) return max;
  return v;
}
function selectHasOption(id, val) {
  var s = document.getElementById(id);
  if (!s) return false;
  for (var i = 0; i < s.options.length; i++) {
    if (s.options[i].value === val || s.options[i].text === val) return true;
  }
  return false;
}

/* ---- find-limit stages: number input + quick-pick chips ----
   The stage count is optional (8 by default); the chips are a checklist of
   common counts that lift when selected, so the operator never has to type. */
var _stagesInput = document.getElementById('inpStages');
var _stageChips = document.getElementById('stageChips');

function syncStageChips() {
  if (!_stageChips || !_stagesInput) return;
  var v = String(parseInt(_stagesInput.value, 10) || 8);
  Array.prototype.forEach.call(_stageChips.children, function(chip) {
    var on = chip.getAttribute('data-stages') === v;
    chip.classList.toggle('active', on);
    chip.setAttribute('aria-pressed', on ? 'true' : 'false');
  });
}
if (_stageChips && _stagesInput) {
  _stageChips.addEventListener('click', function(ev) {
    var chip = ev.target;
    while (chip && chip !== _stageChips && !chip.classList.contains('stage-chip')) {
      chip = chip.parentNode;
    }
    if (!chip || chip === _stageChips) return;
    _stagesInput.value = chip.getAttribute('data-stages');
    syncStageChips();
  });
  _stagesInput.addEventListener('input', syncStageChips);
  syncStageChips();
}

/* --------------------------------------------------------------------------
   Operator runner tools: CLI preview + direct report export.
   The preview is derived from the same collectConfig() the start button uses,
   so what is shown is exactly what would run. Exports serialize the latest
   completed run from S.history - JSON verbatim, HTML as a self-contained
   report - and say so instead of inventing a result when nothing has finished.
-------------------------------------------------------------------------- */
function shQuote(v) {
  v = String(v);
  if (/^[A-Za-z0-9_@%+=:,.\/~-]+$/.test(v)) return v;
  return "'" + v.replace(/'/g, "'\\''") + "'";
}

function cliCommand() {
  var c = collectConfig();
  var parts = ['sift run', '--url', shQuote(c.target_url)];
  parts.push('--users', String(c.users));
  parts.push('--duration', String(c.duration_seconds));
  if (c.method && c.method !== 'GET') parts.push('--method', c.method);
  if (c.profile && c.profile !== 'steady') parts.push('--profile', c.profile);
  if (c.rate_limit > 0) parts.push('--rps', String(c.rate_limit));
  if (c.tls_fingerprint) parts.push('--tls-fingerprint', c.tls_fingerprint);
  if (c.protocol === 'http3') parts.push('--http3');
  if (c.insecure_skip_verify) parts.push('--insecure-skip-verify');
  if (c.profile === 'step' && c.steps && c.steps.length) {
    parts.push('--steps', c.steps.join(','));
    parts.push('--step-duration', String(c.step_duration));
  }
  if (c.find_limit) {
    parts.push('--find-limit');
    parts.push('--stages', String(c.stages));
  }
  return parts.join(' ');
}

function updateCliPreview() {
  var el = document.getElementById('cliPreview');
  if (el) el.textContent = cliCommand();
}

function latestRunEntry() {
  var h = S.history || [];
  return h.length ? h[h.length - 1] : null;
}

function downloadText(name, type, text) {
  var blob = new Blob([text], { type: type });
  var a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = name;
  document.body.appendChild(a);
  a.click();
  setTimeout(function () { URL.revokeObjectURL(a.href); a.remove(); }, 0);
}

function exportRunJSON() {
  var entry = latestRunEntry();
  if (!entry) { toast('No completed run to export yet', 'info'); return; }
  downloadText('sift-run-' + (entry.id || 'latest') + '.json', 'application/json', JSON.stringify(entry, null, 2));
}

function htmlEscape(v) {
  return String(v === undefined || v === null ? '' : v)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

function exportRunHTML() {
  var entry = latestRunEntry();
  if (!entry) { toast('No completed run to export yet', 'info'); return; }
  var cfg = entry.config || {};
  var res = entry.result || {};
  var codes = res.status_codes || {};
  var rows = Object.keys(codes).map(function (k) {
    return '<tr><td>' + htmlEscape(k) + '</td><td>' + htmlEscape(codes[k]) + '</td></tr>';
  }).join('');
  var html = '<!doctype html><html lang="en"><head><meta charset="utf-8">' +
    '<title>Sift run ' + htmlEscape(entry.id || '') + '</title>' +
    '<style>body{font-family:ui-monospace,Menlo,monospace;margin:2rem;color:#111827}' +
    'h1{font-size:18px}h2{font-size:14px;margin-top:1.5rem}' +
    'table{border-collapse:collapse;margin:1rem 0}td,th{border:1px solid #d1d5db;padding:4px 10px;text-align:left}' +
    '.k{color:#6b7280}</style></head><body>' +
    '<h1>Sift run report</h1>' +
    '<p class="k">' + htmlEscape(entry.timestamp || '') + ' &middot; ' + htmlEscape(entry.id || '') + '</p>' +
    '<table>' +
    '<tr><th>Target</th><td>' + htmlEscape(cfg.target_url) + '</td></tr>' +
    '<tr><th>Users</th><td>' + htmlEscape(cfg.users) + '</td></tr>' +
    '<tr><th>Duration</th><td>' + htmlEscape(cfg.duration_seconds) + 's</td></tr>' +
    '<tr><th>Method</th><td>' + htmlEscape(cfg.method) + '</td></tr>' +
    '<tr><th>Total requests</th><td>' + htmlEscape(res.total_requests) + '</td></tr>' +
    '<tr><th>Total errors</th><td>' + htmlEscape(res.total_errors) + '</td></tr>' +
    '<tr><th>RPS</th><td>' + htmlEscape(res.rps) + '</td></tr>' +
    '<tr><th>P50</th><td>' + htmlEscape(res.p50_latency) + ' ms</td></tr>' +
    '<tr><th>P95</th><td>' + htmlEscape(res.p95_latency) + ' ms</td></tr>' +
    '<tr><th>P99</th><td>' + htmlEscape(res.p99_latency) + ' ms</td></tr>' +
    '<tr><th>Avg</th><td>' + htmlEscape(res.avg_latency) + ' ms</td></tr>' +
    '<tr><th>Max</th><td>' + htmlEscape(res.max_latency) + ' ms</td></tr>' +
    '</table>' +
    (rows ? '<h2>Status codes</h2><table><tr><th>Code</th><th>Count</th></tr>' + rows + '</table>' : '') +
    '</body></html>';
  downloadText('sift-run-' + (entry.id || 'latest') + '.html', 'text/html', html);
}

(function initRunnerTools() {
  var form = document.getElementById('controlsForm');
  if (form) {
    ['input', 'change'].forEach(function (ev) { form.addEventListener(ev, updateCliPreview); });
  }
  var copy = document.getElementById('btnCopyCli');
  if (copy) {
    copy.addEventListener('click', function () {
      var text = cliCommand();
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(function () { toast('CLI command copied', 'success'); },
          function () { window.prompt('Copy:', text); });
      } else {
        window.prompt('Copy:', text);
      }
    });
  }
  var ej = document.getElementById('btnExportJSON');
  if (ej) ej.addEventListener('click', exportRunJSON);
  var eh = document.getElementById('btnExportHTML');
  if (eh) eh.addEventListener('click', exportRunHTML);
  updateCliPreview();
})();
