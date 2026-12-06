/* app-18-breaking.js — part 18 of 22
 *
 * The automatic breaking-point forecast. Every completed run carries a
 * `breaking_point` block in its report (computed by internal/report), so this
 * file only renders it: big numbers, the bottleneck signal and the projected
 * load-to-crash curve. No manual fitting, no inputs.
 */

// bpT translates a label when the i18n part is loaded, and falls back to the
// English text so the card never renders a raw key.
function bpT(key, fallback) {
  return (typeof t === 'function') ? t(key, fallback) : fallback;
}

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
  var curve = (bp && bp.curve) || [];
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
  var crashX = x(bp.estimated_crash_users || 0);
  var safeX = x(bp.max_safe_users || 0);
  var curX = x(bp.current_users || 0);
  var pts = curve.map(function(p) { return x(p.users) + ',' + y(p.p99_ms); }).join(' ');
  var svg = '<svg class="bp-svg" viewBox="0 0 ' + W + ' ' + H + '" role="img" aria-label="Projected load-to-crash curve">';
  svg += '<rect x="' + padL + '" y="' + padT + '" width="' + Math.max(0, safeX - padL) + '" height="' + ih + '" fill="#dcfce7"></rect>';
  svg += '<rect x="' + safeX + '" y="' + padT + '" width="' + Math.max(0, crashX - safeX) + '" height="' + ih + '" fill="#fef3c7"></rect>';
  svg += '<rect x="' + crashX + '" y="' + padT + '" width="' + Math.max(0, padL + iw - crashX) + '" height="' + ih + '" fill="#fee2e2"></rect>';
  // threshold guides
  [500, 2000].forEach(function(ms) {
    if (ms > maxP99) return;
    svg += '<line x1="' + padL + '" x2="' + (padL + iw) + '" y1="' + y(ms) + '" y2="' + y(ms) + '" stroke="#94a3b8" stroke-dasharray="3 3" stroke-width="1"></line>';
    svg += '<text x="' + (padL + 4) + '" y="' + (y(ms) - 3) + '" font-size="9" fill="#64748b">' + ms + ' ms</text>';
  });
  svg += '<polyline points="' + pts + '" fill="none" stroke="#0f172a" stroke-width="2.4"></polyline>';
  svg += '<line x1="' + curX + '" x2="' + curX + '" y1="' + padT + '" y2="' + (padT + ih) + '" stroke="#2563eb" stroke-width="2"></line>';
  svg += '<text x="' + (curX + 4) + '" y="' + (padT + 12) + '" font-size="9" fill="#2563eb">tested ' + bpNum(bp.current_users) + '</text>';
  svg += '<line x1="' + crashX + '" x2="' + crashX + '" y1="' + padT + '" y2="' + (padT + ih) + '" stroke="#dc2626" stroke-width="2" stroke-dasharray="4 3"></line>';
  svg += '<text x="' + Math.max(padL, crashX - 60) + '" y="' + (padT + ih - 4) + '" font-size="9" fill="#dc2626">crash ~' + bpNum(bp.estimated_crash_users) + '</text>';
  svg += '<text x="' + padL + '" y="' + (H - 6) + '" font-size="9" fill="#64748b">concurrent users</text>';
  svg += '</svg>';
  return svg;
}

// bpCardHTML renders the forecast card. It is used inline in the report view
// and injected into the run summary and the Insights card.
function bpCardHTML(bp) {
  if (!bp) {
    return '<div class="bp-card"><div class="bp-head">' + bpEsc(bpT('bp.title', 'Breaking Point & Crash Forecast')) + '</div><div class="bp-empty">' + bpEsc(bpT('bp.noForecast', 'No forecast yet — complete a load test and it appears here automatically.')) + '</div></div>';
  }
  var html = '<div class="bp-card">';
  html += '<div class="bp-head">' + bpEsc(bpT('bp.title', 'Breaking Point & Crash Forecast')) + ' <span class="bp-badge">' + bpEsc(bpT('bp.auto', 'automatic')) + '</span></div>';
  if (bp.status !== 'measurable') {
    html += '<div class="bp-empty"><strong>' + bpEsc(bpT('bp.notMeasurable', 'Not measurable.')) + '</strong> ' + bpEsc(bp.reason || 'insufficient samples') + '</div>';
    html += '</div>';
    return html;
  }
  html += '<div class="bp-numbers">';
  html += '<div class="bp-num bp-safe"><div class="bp-n">' + bpNum(bp.max_safe_users) + '</div><div class="bp-l">' + bpEsc(bpT('bp.safe', 'Safe limit · users')) + '</div><div class="bp-s">' + bpNum(bp.max_safe_rps, 1) + ' req/s</div></div>';
  html += '<div class="bp-num bp-crash"><div class="bp-n">' + bpNum(bp.estimated_crash_users) + '</div><div class="bp-l">' + bpEsc(bpT('bp.crash', 'Crash point · users')) + '</div><div class="bp-s">' + bpNum(bp.estimated_crash_rps, 1) + ' req/s</div></div>';
  html += '<div class="bp-num bp-headroom"><div class="bp-n">' + bpNum(bp.headroom_multiplier, 1) + 'x</div><div class="bp-l">' + bpEsc(bpT('bp.headroom', 'Headroom')) + '</div><div class="bp-s">' + bpEsc(bp.headroom_label || '') + '</div></div>';
  html += '</div>';
  html += '<div class="bp-meta">' + bpEsc(bpT('bp.signal', 'Bottleneck signal')) + ': <strong>' + bpEsc(bp.bottleneck_signal || 'unknown') + '</strong> · ' + bpEsc(bpT('bp.testedAt', 'tested at')) + ' ' + bpNum(bp.current_users) + ' users, p99 ' + bpNum(bp.p99_ms, 0) + ' ms, errors ' + bpNum(bp.error_rate_pct, 1) + '%</div>';
  html += bpCurveSVG(bp);
  html += '<div class="bp-legend"><span class="bp-lg bp-lg-safe">' + bpEsc(bpT('bp.safeZone', 'Safe zone')) + '</span><span class="bp-lg bp-lg-warn">' + bpEsc(bpT('bp.warnZone', 'Warning')) + '</span><span class="bp-lg bp-lg-crash">' + bpEsc(bpT('bp.crashZone', 'Crash')) + '</span><span class="bp-lg bp-lg-cur">' + bpEsc(bpT('bp.projected', 'Projected p99')) + '</span></div>';
  html += '<div class="bp-note">' + bpEsc(bpT('bp.modelNote', 'Model-based estimate, not a guarantee. Thresholds: p99 500 ms / 1% errors = safe, p99 2000 ms / 5% errors = crash.')) + ' (' + bpEsc(bp.model || 'tail approximation') + ')</div>';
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
  // Re-render the card in the new language without a page reload.
  document.addEventListener('sift:lang', function() {
    bpRenderLatest('bpOut');
    bpRenderLatest('runTwinPrediction');
  });
})();
