/* ==========================================================================
   app-05-render.js — part 05 of 16 of the dashboard bundle.

   RENDER — live metrics, status codes, workers, history

   Every file in this directory is concatenated, in name order, into the
   single /app.js the page loads. They share one global scope, so a
   function declared here is visible to later parts — order matters.
   Keep one feature per file: a part that grows past ~900 lines is a
   signal to split it, not to let it grow (see assets_test.go).
   ========================================================================== */

/* ==========================================================================
   RENDER
   ========================================================================== */
function logRenderError(e) {
  try { console.error('[Sift] render error:', e); } catch (_) {}
}
function render() {
  var s = S.snapshot || {};
  var r = S.run || {};
  var running = r.status === 'running';
  var elapsed = r.elapsed || 0;
  var duration = (r.config && r.config.duration_seconds) || (S.run.duration || 30);
  if (typeof elapsed === 'number') elapsed = elapsed / 1e9; // nanoseconds to seconds
  var elapsedNum = parseFloat(elapsed) || 0;
  var progress = r.progress || 0;

  // Status badge
  var badge = document.getElementById('statusBadge');
  if (badge && badge.getAttribute('data-status') !== (r.status || 'idle')) {
    badge.setAttribute('data-status', r.status || 'idle');
    badge.className = 'badge badge-' + (r.status || 'idle');
    badge.textContent = (r.status || 'idle');
  }

  // Buttons
  updateStartButton();
  var btnStop = document.getElementById('btnStop');
  if (btnStop) btnStop.disabled = !running;
  if (!running) disarmStop();
  var cf = document.getElementById('controlsForm');
  if (cf) cf.classList.toggle('is-running', !!running);

  // Progress
  var pf = document.getElementById('progressFill');
  if (pf) {
    pf.style.width = progress + '%';
    pf.className = 'progress-fill' + (running ? ' active' : '');
  }
  var remain = Math.max(0, duration - elapsedNum);
  var ptext = progress.toFixed(0) + '% | ' + formatDuration(elapsedNum) + ' / ' + formatDuration(duration) + ' | ' + formatDuration(remain) + ' left';
  var pt = document.getElementById('progressText');
  if (pt && pt.textContent !== ptext) pt.textContent = ptext;
  var pbar = document.getElementById('progressBar');
  if (pbar) {
    pbar.setAttribute('aria-valuenow', String(Math.round(progress)));
    pbar.setAttribute('aria-valuetext', formatDuration(elapsedNum) + ' of ' + formatDuration(duration));
  }

  // Populate inputs from config when running (guards: skip the field the user
  // is actively editing, including the linked sliders)
  if (r.config) {
    var inpUrl = document.getElementById('inpUrl');
    if (inpUrl && document.activeElement.id !== 'inpUrl') inpUrl.value = r.config.target_url || '';
    var inpUsers = document.getElementById('inpUsers');
    if (inpUsers && document.activeElement.id !== 'inpUsers' && document.activeElement.id !== 'rngUsers') inpUsers.value = r.config.users || 10;
    var inpDuration = document.getElementById('inpDuration');
    if (inpDuration && document.activeElement.id !== 'inpDuration' && document.activeElement.id !== 'rngDuration') inpDuration.value = r.config.duration_seconds || 30;
    var inpMethod = document.getElementById('inpMethod');
    if (inpMethod && document.activeElement.id !== 'inpMethod') inpMethod.value = r.config.method || 'GET';
    var inpRate = document.getElementById('inpRate');
    if (inpRate && document.activeElement.id !== 'inpRate') inpRate.value = r.config.rate_limit || 0;
    var inpProfile = document.getElementById('inpProfile');
    if (inpProfile && document.activeElement.id !== 'inpProfile' && r.config.profile) inpProfile.value = r.config.profile;
    var inpFingerprint = document.getElementById('inpFingerprint');
    if (inpFingerprint && document.activeElement.id !== 'inpFingerprint' && r.config.tls_fingerprint) inpFingerprint.value = r.config.tls_fingerprint;
  }
  updateFieldHints();

  // Config meta + live latency strip
  var metaProfile = document.getElementById('metaProfile');
  if (metaProfile) metaProfile.textContent = (r.config && r.config.profile) || '\u2014';
  var metaRate = document.getElementById('metaRate');
  if (metaRate) metaRate.textContent = (r.config && r.config.rate_limit) ? r.config.rate_limit + ' req/s' : '\u2014';
  var metaFingerprint = document.getElementById('metaFingerprint');
  if (metaFingerprint) metaFingerprint.textContent = (r.config && r.config.tls_fingerprint) || '\u2014';
  var metaP50 = document.getElementById('metaP50');
  if (metaP50) metaP50.textContent = (s.p50_latency_ms || 0).toFixed(1) + ' ms';
  var metaP95 = document.getElementById('metaP95');
  if (metaP95) metaP95.textContent = (s.p95_latency_ms || 0).toFixed(1) + ' ms';
  var metaP99 = document.getElementById('metaP99');
  if (metaP99) metaP99.textContent = (s.p99_latency_ms || 0).toFixed(1) + ' ms';
  var metaAvg = document.getElementById('metaAvg');
  if (metaAvg) metaAvg.textContent = (s.avg_latency_ms || 0).toFixed(1) + ' ms';
  var metaMax = document.getElementById('metaMax');
  if (metaMax) metaMax.textContent = (s.max_latency_ms || 0).toFixed(1) + ' ms';

  // Metric cards
  var rps = s.rps || 0;
  var valRPS = document.getElementById('valRPS');
  if (valRPS) valRPS.textContent = Math.round(rps);
  var subRPS = document.getElementById('subRPS');
  if (subRPS) subRPS.textContent = fmt(s.total_requests || 0) + ' total requests';

  var avg = s.avg_latency_ms || 0;
  var valAvg = document.getElementById('valAvg');
  if (valAvg) valAvg.textContent = avg.toFixed(1) + ' ms';
  var subLatency = document.getElementById('subLatency');
  if (subLatency) subLatency.textContent =
    'P50: ' + (s.p50_latency_ms || 0).toFixed(1) + ' \u00b7 P95: ' + (s.p95_latency_ms || 0).toFixed(1) + ' \u00b7 P99: ' + (s.p99_latency_ms || 0).toFixed(1) + ' ms';

  var errRate = s.error_rate || 0;
  var errEl = document.getElementById('valErrors');
  if (errEl) {
    errEl.style.color = errRate > 5 ? 'var(--red)' : errRate > 1 ? 'var(--yellow)' : 'var(--green)';
    errEl.textContent = errRate.toFixed(2) + ' %';
  }
  var subErrors = document.getElementById('subErrors');
  if (subErrors) subErrors.textContent = fmt(s.total_errors || 0) + ' errors / ' + fmt(s.total_requests || 0) + ' total';

  var valUsers = document.getElementById('valUsers');
  if (valUsers) valUsers.textContent = s.active_users || 0;

  // Latency detail cards
  var latP50 = document.getElementById('latP50');
  if (latP50) latP50.textContent = (s.p50_latency_ms || 0).toFixed(1);
  var latP95 = document.getElementById('latP95');
  if (latP95) latP95.textContent = (s.p95_latency_ms || 0).toFixed(1);
  var latP99 = document.getElementById('latP99');
  if (latP99) latP99.textContent = (s.p99_latency_ms || 0).toFixed(1);

  // Status codes
  renderStatusCodes(s.status_codes || {});

  // Workers
  renderWorkers(s.workers || []);

  // Charts
  drawSparkline('sparkRPS', S.rpsHist, 'var(--tint-pass)');
  drawSparkline('sparkLatency', S.latAvgHist, 'var(--tint-accent)');
  drawSparkline('sparkErrors', S.errHist, errRate > 5 ? 'var(--tint-crit)' : 'var(--tint-pass)');
  drawSparkline('sparkUsers', S.userHist, 'var(--tint-warn)');
  drawTimelineChart('chartRPS', [
    { data: S.rpsHist, color: 'var(--status-pass)', label: 'RPS' }
  ]);
  drawTimelineChart('chartLatency', [
    { data: S.latP50Hist, color: 'var(--status-pass)', label: 'P50' },
    { data: S.latP95Hist, color: 'var(--status-warn)', label: 'P95' },
    { data: S.latP99Hist, color: 'var(--status-crit)', label: 'P99' }
  ]);
  drawMiniLine('chartP50', S.latP50Hist, 'var(--status-pass)');
  drawMiniLine('chartP95', S.latP95Hist, 'var(--status-warn)');
  drawMiniLine('chartP99', S.latP99Hist, 'var(--status-crit)');

  syncOnboarding();
}

/* ==========================================================================
   STATUS CODES (DOM-built — CSP-safe, no style="" attributes)
   ========================================================================== */
function emptyNote(text) {
  var d = document.createElement('div');
  d.className = 'empty-note';
  d.textContent = text;
  return d;
}
function renderStatusCodes(codes) {
  var el = document.getElementById('statusBars');
  if (!el) return;
  var keys = Object.keys(codes).sort();
  el.textContent = '';
  if (keys.length === 0) {
    el.appendChild(emptyNote('No data yet'));
    return;
  }
  var total = 0, k;
  for (var i = 0; i < keys.length; i++) { total += codes[keys[i]]; }
  keys.forEach(function(kStr) {
    var kn = parseInt(kStr, 10);
    var v = codes[kStr];
    var pct = total > 0 ? (v / total * 100) : 0;
    var cls = kn < 300 ? 'c2xx' : kn < 400 ? 'c3xx' : kn < 500 ? 'c4xx' : 'c5xx';
    var row = document.createElement('div'); row.className = 'status-row';
    var code = document.createElement('span');
    code.className = 'status-code ' + cls;
    code.textContent = kStr;
    var bg = document.createElement('div'); bg.className = 'status-bar-bg';
    var bar = document.createElement('div');
    bar.className = 'status-bar ' + cls;
    bar.style.width = pct + '%';
    bg.appendChild(bar);
    var cnt = document.createElement('span');
    cnt.className = 'status-count';
    cnt.textContent = fmt(v) + ' (' + pct.toFixed(1) + '%)';
    row.appendChild(code); row.appendChild(bg); row.appendChild(cnt);
    el.appendChild(row);
  });
}

/* ==========================================================================
   WORKERS (DOM-built, textContent-escaped)
   ========================================================================== */
function renderWorkers(workers) {
  var section = document.getElementById('workersSection');
  if (!section) return;
  if (!workers || workers.length === 0) {
    section.classList.add('hidden');
    return;
  }
  section.classList.remove('hidden');
  var body = document.getElementById('workersBody');
  if (!body) return;
  body.textContent = '';
  workers.forEach(function(w) {
    var isActive = w.status === 'running' || w.status === 'active';
    var tr = document.createElement('tr');
    var tdId = document.createElement('td');
    var strong = document.createElement('strong');
    strong.textContent = w.id;
    tdId.appendChild(strong);
    var tdAddr = document.createElement('td');
    tdAddr.className = 't-dim';
    tdAddr.textContent = w.address;
    var tdStatus = document.createElement('td');
    var span = document.createElement('span'); span.className = 'worker-status';
    var dot = document.createElement('span');
    dot.className = 'worker-dot ' + (isActive ? 'active' : 'idle');
    var st = document.createTextNode(String(w.status));
    span.appendChild(dot); span.appendChild(st);
    tdStatus.appendChild(span);
    var tdRps = document.createElement('td'); tdRps.textContent = (w.rps || 0).toFixed(0);
    var tdLat = document.createElement('td'); tdLat.textContent = (w.latency_ms || 0).toFixed(1) + ' ms';
    var tdErr = document.createElement('td'); tdErr.textContent = fmt(w.errors || 0);
    tr.appendChild(tdId); tr.appendChild(tdAddr); tr.appendChild(tdStatus);
    tr.appendChild(tdRps); tr.appendChild(tdLat); tr.appendChild(tdErr);
    body.appendChild(tr);
  });
}

/* ==========================================================================
   REPORT (latest run, rendered inline)
   ========================================================================== */
function renderHistory() {
  var section = document.getElementById('historySection');
  if (!section) return;
  var body = document.getElementById('historyBody');
  var tableBody = document.getElementById('runsTableBody');
  if (!body) return;

  var hist = S.history || [];
  if (!hist.length) {
    S.reportIndex = -1;
    section.classList.remove('hidden');
    if (tableBody) tableBody.innerHTML = '<tr><td colspan="5" class="empty-note">No runs yet — start a run from Overview.</td></tr>';
    body.innerHTML = '<div class="empty-note">Select a run to see details.</div>';
    return;
  }

  section.classList.remove('hidden');
  var idx = (typeof S.reportIndex === 'number') ? S.reportIndex : -1;
  if (idx < 0 || idx >= hist.length) idx = hist.length - 1;
  S.reportIndex = idx;

  function esc(v){ return String(v == null ? '' : v).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;'); }
  function isNum(n){ return typeof n === 'number' && isFinite(n); }
  function fmtMs(n){ return isNum(n) ? (Math.round(n*100)/100 + ' ms') : '—'; }
  function fmtNum(n){ return isNum(n) ? String(Math.round(n*100)/100) : '—'; }
  function fmtPct(rate){ return isNum(rate) ? ((Math.round(rate*10000)/100) + '%') : '—'; }
  function gradeForRisk(risk){
    risk = Math.max(0, Math.min(100, Math.round(isNum(risk)?risk:0)));
    if (risk <= 5) return 'A+';
    if (risk <= 15) return 'A';
    if (risk <= 30) return 'B';
    if (risk <= 50) return 'C';
    if (risk <= 75) return 'D';
    return 'F';
  }
  function runGradeRisk(hh){
    var rr = (hh && hh.result) ? hh.result : {};
    var total = isNum(rr.total_requests) ? rr.total_requests : 0;
    var errs = isNum(rr.total_errors) ? rr.total_errors : 0;
    if (!total && !isNum(rr.rps)) return {grade:'—', risk:'—'};
    var errRate = total > 0 ? (errs/total) : 0;
    var risk = Math.max(0, Math.min(100, Math.round(errRate*100)));
    if (isNum(rr.p99_latency) && rr.p99_latency > 1000) risk = Math.min(100, risk + Math.min(20, Math.round((rr.p99_latency-1000)/500)));
    return {grade: gradeForRisk(risk), risk: risk};
  }

  if (tableBody) {
    var rows = '';
    for (var i = hist.length - 1; i >= 0; i--) {
      var item = hist[i] || {};
      var cfg = (item.config && typeof item.config === 'object') ? item.config : {};
      var res = (item.result && typeof item.result === 'object') ? item.result : {};
      var total = isNum(res.total_requests) ? res.total_requests : 0;
      var errs = isNum(res.total_errors) ? res.total_errors : 0;
      var status = (total === 0 && !isNum(res.rps)) ? 'unknown' : ((total > 0 && errs === total) ? 'FAIL' : 'DONE');
      var statusCls = status === 'FAIL' ? 'status-crit' : (status === 'DONE' ? 'status-pass' : 'status-warn');
      var gr = runGradeRisk(item);
      var tgt = String(cfg.target_url || '—');
      if (tgt.length > 44) tgt = tgt.slice(0,41) + '...';
      var active = (i === idx) ? ' class="is-active"' : '';
      rows += '<tr data-run-idx="'+i+'"'+active+'>'
        + '<td title="'+esc(cfg.target_url||'')+'">'+esc(tgt)+'</td>'
        + '<td><span class="'+statusCls+'">'+esc(status)+'</span></td>'
        + '<td>'+esc(fmtNum(res.rps))+' / '+esc(fmtMs(res.p99_latency))+'</td>'
        + '<td>'+esc(gr.grade)+' / '+esc(String(gr.risk))+'</td>'
        + '<td class="runs-actions">'
          + '<button class="btn btn-ghost btn-xs" data-run-action="json" data-run-idx="'+i+'" type="button">JSON</button> '
          + '<button class="btn btn-ghost btn-xs" data-run-action="html" data-run-idx="'+i+'" type="button">HTML</button> '
          + '<button class="btn btn-ghost btn-xs" data-run-action="pdf" data-run-idx="'+i+'" type="button">PDF</button> '
          + '<button class="btn btn-ghost btn-xs" data-run-action="verify" data-run-idx="'+i+'" type="button">Verify</button>'
        + '</td></tr>';
    }
    tableBody.innerHTML = rows;
    tableBody.onclick = function(ev){
      var btn = ev.target && ev.target.closest ? ev.target.closest('[data-run-action]') : null;
      if (btn) {
        var action = btn.getAttribute('data-run-action');
        var ridx = parseInt(btn.getAttribute('data-run-idx'), 10);
        if (isNaN(ridx) || ridx < 0 || ridx >= hist.length) return;
        var entry = hist[ridx] || {};
        if (action === 'json') {
          try {
            var blob = new Blob([JSON.stringify(entry, null, 2)], { type: 'application/json' });
            var url = URL.createObjectURL(blob);
            var a = document.createElement('a');
            var safeId = String(entry.id || ('run-' + (ridx + 1))).replace(/[^a-zA-Z0-9._-]+/g, '-');
            a.href = url; a.download = 'sift-report-' + safeId + '.json';
            document.body.appendChild(a); a.click();
            setTimeout(function(){ URL.revokeObjectURL(url); if (a.parentNode) a.parentNode.removeChild(a); }, 0);
          } catch (e) { if (typeof toast === 'function') toast('Download failed', 'error'); }
          return;
        }
        if (action === 'html' || action === 'pdf') {
          var cid = (typeof certState !== 'undefined' && certState && (certState.certId || (certState.cert && certState.cert.certificate_id))) || '';
          if (action === 'pdf' && typeof certDownloadOrFallback === 'function' && typeof certState !== 'undefined' && certState && certState.cert) {
            certDownloadOrFallback(cid, 'pdf');
            return;
          }
          if (cid) { window.open(API + '/api/certificate/download/' + encodeURIComponent(cid) + '?format=' + encodeURIComponent(action), '_blank'); }
          else if (typeof toast === 'function') { toast('No certificate available for download yet', 'error'); }
          return;
        }
        if (action === 'verify') {
          S.reportIndex = ridx; renderHistory();
          var sec = document.getElementById('certificateSection') || document.getElementById('certVerifyDrop');
          if (sec && sec.scrollIntoView) sec.scrollIntoView({behavior:'smooth', block:'start'});
          return;
        }
        return;
      }
      var row = ev.target && ev.target.closest ? ev.target.closest('tr[data-run-idx]') : null;
      if (!row) return;
      var v = parseInt(row.getAttribute('data-run-idx'), 10);
      if (isNaN(v)) return;
      S.reportIndex = v; renderHistory();
    };
  }

  var h = hist[idx] || {};
  var hasConfig = h && h.config && typeof h.config === 'object';
  var hasResult = h && h.result && typeof h.result === 'object';
  var cfg = hasConfig ? h.config : {};
  var res = hasResult ? h.result : {};
  var codes = (hasResult && res.status_codes && typeof res.status_codes === 'object') ? res.status_codes : {};
  var codeKeys = Object.keys(codes).sort(function(a,b){ return Number(a)-Number(b); });
  var codesText = codeKeys.length ? codeKeys.map(function(k){ return k + ': ' + codes[k]; }).join(', ') : (hasResult ? '—' : 'unavailable');
  var total = isNum(res.total_requests) ? res.total_requests : 0;
  var errors = isNum(res.total_errors) ? res.total_errors : 0;
  var errRate = total > 0 ? (errors / total) : (isNum(res.rps) ? 0 : NaN);
  var gr = runGradeRisk(h);

  var html = '';
  html += '<div class="ins-summary">';
  html += '<span>Selected run <code>' + esc(h.id || ('#' + (idx+1))) + '</code></span>';
  html += '<span>Grade/Risk: <code>' + esc(gr.grade) + ' / ' + esc(String(gr.risk)) + '</code></span>';
  html += '<span class="spacer"></span>';
  html += '<button class="btn btn-xs" id="btnReportCopyJson" type="button">Copy JSON</button>';
  html += '<button class="btn btn-xs" id="btnReportDownloadJson" type="button">Download JSON</button>';
  html += '</div>';
  html += '<div class="report-grid">';
  function row(label, value){ return '<div class="report-row"><span class="k">' + esc(label) + '</span><span class="v">' + value + '</span></div>'; }
  html += row('Target', hasConfig ? ('<code>' + esc(cfg.target_url || '—') + '</code>') : 'unavailable');
  html += row('Status', (total > 0 && errors === total) ? 'FAIL' : (isNum(res.rps) || total>0 ? 'DONE' : 'unknown'));
  html += row('RPS / p99', fmtNum(res.rps) + ' / ' + fmtMs(res.p99_latency));
  html += row('Latency (p50 / p95 / p99 / avg / max)', hasResult ? (fmtMs(res.p50_latency) + ' / ' + fmtMs(res.p95_latency) + ' / ' + fmtMs(res.p99_latency) + ' / ' + fmtMs(res.avg_latency) + ' / ' + fmtMs(res.max_latency)) : 'unavailable');
  html += row('Requests / Errors', hasResult ? (String(total) + ' / ' + String(errors) + ' (' + fmtPct(errRate) + ')') : 'unavailable');
  html += row('Status codes', esc(codesText));
  html += '</div>';
  if (!hasResult) html += '<div class="ins-note" style="margin-top:8px">Evidence note: result metrics are unavailable for this entry.</div>';
  html += '<details class="ins-details"><summary>Full report JSON</summary><pre>' + esc(JSON.stringify(h, null, 2)) + '</pre></details>';
  body.innerHTML = html;

  var copyBtn = document.getElementById('btnReportCopyJson');
  if (copyBtn) {
    copyBtn.addEventListener('click', function() {
      var text = JSON.stringify(h, null, 2);
      function done(msg, type){ if (typeof toast === 'function') toast(msg, type); }
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(function(){ done('Report JSON copied', 'success'); }, function(){
          var ok = fallbackCopyText(text); done(ok ? 'Report JSON copied' : 'Copy failed', ok ? 'success' : 'error');
        });
      } else { var ok = fallbackCopyText(text); done(ok ? 'Report JSON copied' : 'Copy failed', ok ? 'success' : 'error'); }
    });
  }
  var dlBtn = document.getElementById('btnReportDownloadJson');
  if (dlBtn) {
    dlBtn.addEventListener('click', function() {
      try {
        var blob = new Blob([JSON.stringify(h, null, 2)], { type: 'application/json' });
        var url = URL.createObjectURL(blob); var a = document.createElement('a');
        var safeId = String(h.id || ('run-' + (idx + 1))).replace(/[^a-zA-Z0-9._-]+/g, '-');
        a.href = url; a.download = 'sift-report-' + safeId + '.json';
        document.body.appendChild(a); a.click();
        setTimeout(function(){ URL.revokeObjectURL(url); if (a.parentNode) a.parentNode.removeChild(a); }, 0);
        if (typeof toast === 'function') toast('Report JSON downloaded', 'success');
      } catch (e) { if (typeof toast === 'function') toast('Download failed', 'error'); }
    });
  }
}

function fallbackCopyText(text) {
  try {
    var ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    var ok = document.execCommand('copy');
    if (ta.parentNode) ta.parentNode.removeChild(ta);
    return !!ok;
  } catch (e) { return false; }
}

/* ---------- Evidence Gate History ---------- */
async function renderGateHistory() {
  var body = document.getElementById('gateHistoryBody');
  var section = document.getElementById('gateHistorySection');
  if (!body || !section) return;
  section.classList.remove('hidden');
  try {
    var resp = await fetch('/api/evidence/gate/history?limit=50', { cache: 'no-store', credentials: 'same-origin' });
    var data = await resp.json().catch(function () { return { ok: false, history: [] }; });
    var hist = data && data.history ? data.history : [];
    if (!hist.length) {
      body.innerHTML = '<tr><td colspan="7" class="empty-note">No gate evaluations yet — run Executive Snapshot to evaluate.</td></tr>';
      return;
    }
    var rows = [];
    for (var i = hist.length - 1; i >= 0; i--) {
      var e = hist[i] || {};
      var when = e.evaluated_at || '';
      try { if (when) when = new Date(when).toLocaleString(); } catch (_) { when = String(when || '—'); }
      var p = e.policy || {};
      var reasons = (e.reasons || []).join(' | ');
      if (!reasons) reasons = '—';
      var passCls = e.pass ? 'text-good' : 'text-bad';
      rows.push('<tr>' +
        '<td class="mono small">' + esc(when) + '</td>' +
        '<td class="mono small">' + esc(e.preset || '—') + '</td>' +
        '<td class="mono small ' + passCls + '">' + esc(e.pass ? 'PASS' : 'FAIL') + '</td>' +
        '<td class="mono small">' + (p.min_audit_score != null ? p.min_audit_score : '—') + '</td>' +
        '<td class="mono small">' + esc(p.max_audit_risk || '—') + '</td>' +
        '<td class="mono small">' + esc(String(p.disallow_risky_url)) + '</td>' +
        '<td class="small">' + esc(reasons) + '</td>' +
        '</tr>');
    }
    body.innerHTML = rows.join('');
  } catch (err) {
    body.innerHTML = '<tr><td colspan="7" class="empty-note">Error loading gate history: ' + esc(String(err)) + '</td></tr>';
  }
}

/* esc helper (shared) */
function esc(v) { return String(v == null ? '' : v).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/\x22/g, '&quot;'); }
