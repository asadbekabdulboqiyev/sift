/* app-18-breaking.js — part 18 of 22
 *
 * The automatic breaking-point forecast. Every completed run carries a
 * `breaking_point` block in its report (computed by internal/report), so this
 * file only renders it: big numbers, the bottleneck signal and the projected
 * load-to-crash curve. No manual fitting, no inputs.
 */

function bpEsc(v) {
  return String(v == null ? '' : v).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/\x22/g, '&quot;');
}

function bpNum(v, digits) {
  if (typeof v !== 'number' || !isFinite(v)) return '—';
  return digits == null ? String(Math.round(v)) : v.toFixed(digits);
}

// bpCurveSVG draws the projected response curve with the safe, warning and
// crash zones, the tested point and the predicted crash threshold.
function bpCurveSVG(bp) {
  // The report is JSON: numbers can be missing or of the wrong type in an
  // older or partial block, and a NaN coordinate would make the SVG invalid.
  function num(v) { return typeof v === 'number' && isFinite(v) ? v : 0; }
  var curve = ((bp && bp.curve) || []).filter(function(p) {
    return p && typeof p.users === 'number' && isFinite(p.users) && p.users > 0 &&
      typeof p.p99_ms === 'number' && isFinite(p.p99_ms) && p.p99_ms >= 0;
  });
  if (!curve.length) return '';
  var W = 620, H = 190, padL = 44, padR = 14, padT = 14, padB = 26;
  var maxUsers = 0, maxP99 = 0;
  curve.forEach(function(p) {
    if (p.users > maxUsers) maxUsers = p.users;
    if (p.p99_ms > maxP99) maxP99 = p.p99_ms;
  });
  if (maxUsers <= 0) return '';
  if (maxP99 < 2000) maxP99 = 2000;
  var iw = W - padL - padR, ih = H - padT - padB;
  function x(u) { return padL + (u / maxUsers) * iw; }
  function y(ms) { return padT + ih - Math.min(ms, maxP99) / maxP99 * ih; }
  var crashX = x(Math.max(0, num(bp.estimated_crash_users)));
  var safeX = x(Math.max(0, num(bp.max_safe_users)));
  var curX = x(Math.max(0, num(bp.current_users)));
  var pts = curve.map(function(p) { return x(p.users) + ',' + y(p.p99_ms); }).join(' ');
  var svg = '<svg class="bp-svg" viewBox="0 0 ' + W + ' ' + H + '" role="img" aria-label="Projected load-to-crash curve">';
  svg += '<rect x="' + padL + '" y="' + padT + '" width="' + Math.max(0, safeX - padL) + '" height="' + ih + '" fill="var(--tint-pass)"></rect>';
  svg += '<rect x="' + safeX + '" y="' + padT + '" width="' + Math.max(0, crashX - safeX) + '" height="' + ih + '" fill="var(--tint-warn)"></rect>';
  svg += '<rect x="' + crashX + '" y="' + padT + '" width="' + Math.max(0, padL + iw - crashX) + '" height="' + ih + '" fill="var(--tint-crit)"></rect>';
  // threshold guides
  [500, 2000].forEach(function(ms) {
    if (ms > maxP99) return;
    svg += '<line x1="' + padL + '" x2="' + (padL + iw) + '" y1="' + y(ms) + '" y2="' + y(ms) + '" stroke="var(--text-secondary)" stroke-dasharray="3 3" stroke-width="1"></line>';
    svg += '<text x="' + (padL + 4) + '" y="' + (y(ms) - 3) + '" font-size="9" fill="var(--text-muted)">' + ms + ' ms</text>';
  });
  svg += '<polyline points="' + pts + '" fill="none" stroke="var(--bg-canvas)" stroke-width="2.4"></polyline>';
  svg += '<line x1="' + curX + '" x2="' + curX + '" y1="' + padT + '" y2="' + (padT + ih) + '" stroke="var(--accent-primary)" stroke-width="2"></line>';
  svg += '<text x="' + (curX + 4) + '" y="' + (padT + 12) + '" font-size="9" fill="var(--accent-primary)">tested ' + bpNum(bp.current_users) + '</text>';
  svg += '<line x1="' + crashX + '" x2="' + crashX + '" y1="' + padT + '" y2="' + (padT + ih) + '" stroke="var(--status-crit)" stroke-width="2" stroke-dasharray="4 3"></line>';
  svg += '<text x="' + Math.max(padL, crashX - 60) + '" y="' + (padT + ih - 4) + '" font-size="9" fill="var(--status-crit)">crash ~' + bpNum(bp.estimated_crash_users) + '</text>';
  svg += '<text x="' + padL + '" y="' + (H - 6) + '" font-size="9" fill="var(--text-muted)">concurrent users</text>';
  svg += '</svg>';
  return svg;
}

// bpCardHTML renders the forecast card. It is used inline in the report view
// and injected into the run summary and the Insights card.
function bpCardHTML(bp) {
  if (!bp) {
    return '<div class="bp-card"><div class="bp-head">Breaking Point &amp; Crash Forecast</div><div class="bp-empty">No forecast yet — complete a load test and it appears here automatically.</div></div>';
  }
  var html = '<div class="bp-card">';
  html += '<div class="bp-head">Breaking Point &amp; Crash Forecast <span class="bp-badge">' + (bp.measured ? 'measured' : 'automatic') + '</span></div>';
  if (bp.status !== 'measurable') {
    html += '<div class="bp-empty"><strong>Not measurable.</strong> ' + bpEsc(bp.reason || 'insufficient samples') + '</div>';
    html += '</div>';
    return html;
  }
  if (bp.verdict) html += '<div class="bp-verdict">' + bpEsc(bp.verdict) + '</div>';
  html += '<div class="bp-numbers">';
  html += '<div class="bp-num bp-safe"><div class="bp-n">' + bpNum(bp.max_safe_users) + '</div><div class="bp-l">Safe limit · users</div><div class="bp-s">' + bpNum(bp.max_safe_rps, 1) + ' req/s</div></div>';
  html += '<div class="bp-num bp-crash"><div class="bp-n">' + bpNum(bp.estimated_crash_users) + '</div><div class="bp-l">Crash point · users</div><div class="bp-s">' + bpNum(bp.estimated_crash_rps, 1) + ' req/s</div></div>';
  html += '<div class="bp-num bp-headroom"><div class="bp-n">' + bpNum(bp.headroom_multiplier, 1) + 'x</div><div class="bp-l">Headroom</div><div class="bp-s">' + bpEsc(bp.headroom_label || '') + '</div></div>';
  html += '</div>';
  html += '<div class="bp-meta">Bottleneck signal: <strong>' + bpEsc(bp.bottleneck_signal || 'unknown') + '</strong> · tested at ' + bpNum(bp.current_users) + ' users, p99 ' + bpNum(bp.p99_ms, 0) + ' ms, errors ' + bpNum(bp.error_rate_pct, 1) + '%</div>';
  if (bp.stages && bp.stages.length) {
    html += '<table class="bp-table"><thead><tr><th>Stage</th><th>Users</th><th>Req/s</th><th>p99</th><th>Errors</th><th>Verdict</th></tr></thead><tbody>';
    bp.stages.forEach(function(st) {
      html += '<tr class="bp-v-' + bpEsc(st.verdict) + '"><td>' + bpNum(st.stage) + '</td><td>' + bpNum(st.users) + '</td><td>' + bpNum(st.rps, 1) + '</td><td>' + bpNum(st.p99_ms) + ' ms</td><td>' + bpNum(st.error_rate_pct, 1) + '%</td><td>' + bpEsc(st.verdict) + '</td></tr>';
    });
    html += '</tbody></table>';
    if (bp.measured) {
      html += '<div class="bp-measured">Measured: the target crossed the crash threshold at stage ' + bpNum(bp.measured_crash_stage) + ' — ' + bpNum(bp.measured_crash_users) + ' users / ' + bpNum(bp.measured_crash_rps, 1) + ' req/s.</div>';
    } else if (bp.no_crash_up_to_users) {
      html += '<div class="bp-measured bp-measured-ok">Measured: no crash up to ' + bpNum(bp.no_crash_up_to_users) + ' users in this staircase.</div>';
    }
  }
  html += bpCurveSVG(bp);
  html += '<div class="bp-legend"><span class="bp-lg bp-lg-safe">Safe zone</span><span class="bp-lg bp-lg-warn">Warning</span><span class="bp-lg bp-lg-crash">Crash</span><span class="bp-lg bp-lg-cur">Projected p99</span></div>';
  html += '<div class="bp-note">Model-based estimate (' + bpEsc(bp.model || 'tail approximation') + '), not a guarantee. Thresholds: p99 500 ms / 1% errors = safe, p99 2000 ms / 5% errors = crash.</div>';
  html += '</div>';
  return html;
}

// xrayCardHTML renders the deep X-Ray root-cause verdict of a run: the
// ranked kernel/host causes and the plain-language verdict produced by
// internal/xray. It reuses the breaking-point card styles.
function xrayCardHTML(x) {
  if (!x) return '';
  var html = '<div class="bp-card">';
  var sensor = x.sensor || 'EBPF: FALLBACK';
  html += '<div class="bp-head">Deep X-Ray &middot; Root Cause <span class="bp-badge">' + bpEsc(sensor) + '</span></div>';
  if (x.sensor_reason) html += '<div class="bp-meta">' + bpEsc(x.sensor_reason) + '</div>';
  if (x.iast && x.iast.length) {
    html += '<div class="bp-verdict">IAST &middot; runtime exploit signals</div>';
    html += '<table class="bp-table"><thead><tr><th>Severity</th><th>PID</th><th>Kind</th><th>Path</th><th>Why</th></tr></thead><tbody>';
    x.iast.forEach(function(a) {
      html += '<tr class="bp-v-crash"><td>' + bpEsc(a.severity) + '</td><td>' + bpNum(a.pid) + '</td><td>' + bpEsc(a.kind) + '</td><td>' + bpEsc(a.path) + '</td><td>' + bpEsc(a.why) + '</td></tr>';
    });
    html += '</tbody></table>';
  }
  if (x.available) {
    if (x.verdict) html += '<div class="bp-verdict">' + bpEsc(x.verdict) + '</div>';
    if (x.causes && x.causes.length) {
      html += '<table class="bp-table"><thead><tr><th>Metric</th><th>Spearman</th><th>Pearson</th></tr></thead><tbody>';
      x.causes.forEach(function(c) {
        html += '<tr><td>' + bpEsc(c.metric) + '</td><td>' + bpNum(c.spearman, 2) + '</td><td>' + bpNum(c.pearson, 2) + '</td></tr>';
      });
      html += '</tbody></table>';
    }
  } else {
    html += '<div class="bp-empty">' + bpEsc(x.note || x.verdict || 'No kernel evidence for this run.') + '</div>';
  }
  if (x.attribution && x.attribution.length) {
    html += '<table class="bp-table"><thead><tr><th>PID</th><th>Process</th><th>Probe</th><th>Port</th><th>Events</th><th>Max</th></tr></thead><tbody>';
    x.attribution.forEach(function(a) {
      var port = a.port ? ((a.service ? a.service + ' ' : '') + ':' + a.port) : '\u2014';
      html += '<tr><td>' + bpNum(a.pid) + '</td><td>' + bpEsc(a.comm || '') + '</td><td>' + bpEsc(a.kind) + '</td><td>' + bpEsc(port) + '</td><td>' + bpNum(a.events) + '</td><td>' + bpNum((a.max_latency_ns || 0) / 1e6, 1) + ' ms</td></tr>';
    });
    html += '</tbody></table>';
  }
  html += '<div class="bp-note">Deterministic correlation of per-second p99 with /proc counters (' + bpNum(x.samples) + ' paired samples). No model, no sampling heuristic.</div>';
  html += '</div>';
  return html;
}

function bpLatestEntry() {
  var hist = (typeof S !== 'undefined' && S && S.history) || [];
  return hist.length ? hist[hist.length - 1] : null;
}

function bpRenderLatest(containerId) {
  var el = document.getElementById(containerId);
  if (!el) return;
  var h = bpLatestEntry();
  var bp = h && h.result && h.result.breaking_point;
  el.innerHTML = bpCardHTML(bp);
  el.style.display = 'block';
}

// The run console, the audit view and the insights view all call this hook
// after a run completes. It replaces the old manual twin fit: the forecast is
// already in the report, so there is nothing to configure.
window.__siftAutoTwinPredict = function() {
  try {
    bpRenderLatest('runTwinPrediction');
    bpRenderLatest('bpOut');
  } catch (e) {}
  return Promise.resolve();
};

(function() {
  if (document.getElementById('bpOut')) bpRenderLatest('bpOut');
})();

// autopilotCardHTML renders the war-room timeline of a `sift autopilot` run
// (discover -> confirm -> virtual-patch -> remediate -> attest).
function autopilotCardHTML(ap) {
  if (!ap || !ap.events || !ap.events.length) return '';
  var html = '<div class="bp-card"><div class="bp-head">Autopilot War-Room <span class="bp-badge">' + bpEsc(ap.outcome || 'running') + '</span></div>';
  html += '<table class="bp-table"><thead><tr><th>#</th><th>Phase</th><th>Status</th><th>Detail</th></tr></thead><tbody>';
  ap.events.forEach(function(e) {
    var cls = e.status === 'FAIL' ? 'bp-v-crash' : (e.status === 'SKIP' ? 'bp-v-warning' : 'bp-v-safe');
    html += '<tr class="' + cls + '"><td>' + bpNum(e.seq) + '</td><td>' + bpEsc(e.phase) + '</td><td>' + bpEsc(e.status) + '</td><td>' + bpEsc(e.detail || '') + '</td></tr>';
  });
  html += '</tbody></table>';
  html += '<div class="bp-note">Deterministic closed loop: every skipped or failed action is recorded with its reason.</div></div>';
  return html;
}

// ---------------------------------------------------------------------------
// System Health & Support drawer: a floating button opens a panel backed by
// /api/support/diagnose, /api/support/watchdog and the /api/support/bundle
// download. It injects itself, so no page markup changes are needed.
// ---------------------------------------------------------------------------

function supportDrawerInit() {
  if (document.getElementById('supportFab')) return;
  var fab = document.createElement('button');
  fab.id = 'supportFab';
  fab.type = 'button';
  fab.textContent = 'System Health';
  fab.style.cssText = 'position:fixed;right:16px;bottom:16px;z-index:9000;padding:8px 12px;border-radius:6px;border:0;background:#1f6feb;color:#fff;font:600 12px system-ui;cursor:pointer';
  var panel = document.createElement('div');
  panel.id = 'supportPanel';
  panel.setAttribute('role', 'dialog');
  panel.setAttribute('aria-label', 'System Health and Support');
  panel.style.cssText = 'position:fixed;right:16px;bottom:56px;z-index:9000;width:540px;max-height:70vh;overflow:auto;background:#0d1117;color:#c9d1d9;border:1px solid #30363d;border-radius:8px;padding:12px;font:12px/1.45 ui-monospace,monospace;display:none';
  fab.onclick = function() {
    var open = panel.style.display === 'block';
    panel.style.display = open ? 'none' : 'block';
    if (!open) supportDrawerLoad(panel);
  };
  document.body.appendChild(fab);
  document.body.appendChild(panel);
}

function supportDrawerLoad(panel) {
  panel.innerHTML = '<b>System Health &amp; Support</b><div id="supportBody">loading\u2026</div>' +
    '<div style="margin-top:8px"><a id="supportBundle" href="/api/support/bundle" download>Download sanitized support bundle (.tar.gz)</a></div>';
  fetch('/api/support/diagnose', {credentials: 'same-origin'}).then(function(r) {
    if (!r.ok) throw new Error('diagnose: HTTP ' + r.status);
    return r.json();
  }).then(function(d) {
    var body = document.getElementById('supportBody');
    if (!body) return null;
    var ds = d.diagnoses || [];
    var html = '<div style="margin-bottom:4px"><b>Diagnostics</b> (' + ds.length + ')</div>';
    ds.forEach(function(x) {
      html += '<div style="margin:4px 0">[' + bpEsc(String(x.severity || '').toUpperCase()) + '] ' + bpEsc(x.title || '') +
        ' <span style="color:#8b949e">(' + bpEsc(x.id || '') + ')</span></div>';
      if (x.advice) html += '<div style="color:#8b949e;white-space:pre-wrap;margin:0 0 6px 12px">' + bpEsc(x.advice) + '</div>';
    });
    if (!ds.length) html += '<div style="color:#3fb950">no known failure pattern</div>';
    body.innerHTML = html + '<div style="margin-top:8px"><b>Watchdog</b></div>';
    return fetch('/api/support/watchdog', {credentials: 'same-origin'}).then(function(r) { return r.ok ? r.json() : null; });
  }).then(function(wd) {
    var body = document.getElementById('supportBody');
    if (!body || !wd) return;
    var events = wd.events || [];
    if (!events.length) { body.innerHTML += '<div style="color:#8b949e">no recovery events</div>'; return; }
    events.slice(0, 20).forEach(function(e) {
      body.innerHTML += '<div>' + bpEsc(e.at || '') + ' <b>' + bpEsc(e.process || '') + '</b> ' +
        bpEsc(e.action || '') + ' <span style="color:#8b949e">' + bpEsc(e.reason || '') + '</span></div>';
    });
  }).catch(function(err) {
    var body = document.getElementById('supportBody');
    if (body) body.innerHTML = '<span style="color:#f85149">' + bpEsc(String(err)) + '</span>';
  });
}

// Only in a real browser page: the JS test harness has no DOM factory.
if (typeof document !== 'undefined' && document.body && typeof document.createElement === 'function') {
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', supportDrawerInit);
  else supportDrawerInit();
}
