/* ==========================================================================
   app-14-insights.js — part 14 of 15 of the dashboard bundle.

   INSIGHTS — Digital Twin, Host X-Ray, and Bounty triage helpers

   Every file in this directory is concatenated, in name order, into the
   single /app.js the page loads. They share one global scope, so a
   function declared here is visible to later parts — order matters.
   Keep one feature per file: a part that grows past ~900 lines is a
   signal to split it, not to let it grow (see assets_test.go).
   ========================================================================== */

/* app-14-insights.js — Insights view (twin/xray/bounty helpers) */

(function () {
  function esc(s) {
    return String(s == null ? '' : s)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/\x22/g, '&quot;');
  }

  function setOut(id, html, cls) {
    var el = document.getElementById(id);
    if (!el) return;
    el.className = 'ins-out' + (cls ? ' ' + cls : '');
    el.innerHTML = html;
  }

  function setText(id, text, cls) {
    var el = document.getElementById(id);
    if (!el) return;
    el.className = 'ins-out' + (cls ? ' ' + cls : '');
    el.textContent = text;
  }

  async function api(path, opts) {
    if (window.S && S.locked) throw new Error('locked');
    var resp = await fetch(path, opts || {});
    var text = await resp.text();
    var data;
    try { data = JSON.parse(text); } catch (_) { data = { ok: false, error: text || ('HTTP ' + resp.status) }; }
    if (!resp.ok && data && !data.error) data.error = 'HTTP ' + resp.status;
    return data;
  }

  function parseJSONFrom(id) {
    var ta = document.getElementById(id);
    if (!ta) throw new Error('missing field #' + id);
    var raw = ta.value.trim();
    if (!raw) throw new Error('empty input');
    return JSON.parse(raw);
  }

  // trustedHTML marks a string that is already safe to insert as markup. Only
  // badge() creates one, and it escapes the text it interpolates. kv() unwraps
  // it so a badge renders as a real <span> instead of showing literal tags.
  function trustedHTML(html) { return { __html: html }; }

  function kv(k, v) {
    var val = (v == null || v === '') ? '—' : v;
    var html = (val && typeof val === 'object' && typeof val.__html === 'string') ? val.__html : esc(val);
    return '<div class="ins-kv-row"><span class="k">' + esc(k) + '</span><span class="v">' + html + '</span></div>';
  }
  function pct(v) { return (v == null || !isFinite(v)) ? '—' : (Number(v).toFixed(2) + '%'); }
  function num(v) {
    if (v == null || !isFinite(v)) return '—';
    var n = Number(v);
    return Math.abs(n) >= 100 ? n.toFixed(1) : n.toFixed(2);
  }
  function fmtInterval(iv) {
    if (!iv || (iv.low == null && iv.high == null)) return '—';
    return num(iv.low) + ' – ' + num(iv.high);
  }
  function badge(text, tone) {
    var cls = tone === 'good' ? 'ok' : (tone === 'bad' ? 'err' : (tone === 'warn' ? 'warn' : ''));
    return trustedHTML('<span class="ins-badge ' + cls + '">' + esc(text) + '</span>');
  }
  function renderList(items, cls) {
    items = items || [];
    if (!items.length) return '';
    return '<ul class="ins-notes' + (cls ? ' ' + cls : '') + '">' + items.map(function (x) { return '<li>' + esc(x) + '</li>'; }).join('') + '</ul>';
  }

  function getConf(m) { return (m && (m.confidence_assessment || m.confidence_v2 || m.ConfidenceV2 || m.confidenceAssessment)) || null; }
  function getCap(m) { return (m && (m.capacity_assessment || m.capacity || m.Capacity || m.capacityAssessment)) || null; }
  function getModelInfo(m) { return (m && (m.model_info || m.ModelInfo || m.modelInfo)) || null; }

  function renderConfidence(m) {
    var c = getConf(m);
    if (!c) {
      return '<div class="ins-kv">' + kv('Confidence (legacy)', (m && m.confidence) || '—') + '</div>' +
        '<p class="ins-note warn">Structured evidence-based confidence assessment unavailable. Confidence must not be treated as high without sufficient evidence.</p>';
    }
    var level = c.level || c.Level || '—';
    var score = (c.score != null ? c.score : c.Score);
    var sufficient = !!(c.sufficient_evidence != null ? c.sufficient_evidence : c.Sufficient);
    var tone = level === 'HIGH' ? (sufficient ? 'good' : 'bad') : (level === 'MEDIUM' ? 'warn' : 'bad');
    var explanation = c.summary || c.Summary || c.explanation || c.Explanation || '';
    var html = '<div class="ins-kv">' +
      kv('Confidence score', (score != null ? num(score) : '—') + '/100') +
      kv('Level', badge(level, tone)) +
      kv('Sufficient evidence', sufficient ? badge('yes', 'good') : badge('no', 'bad')) +
      kv('Data quality', c.data_quality || c.DataQuality || '—') +
      '</div>';
    if (explanation) html += '<p class="ins-note">' + esc(explanation) + '</p>';
    if (level === 'HIGH' && !sufficient) {
      html += '<p class="ins-note err">Integrity: HIGH confidence must not be assigned without sufficient evidence. Treat as unreliable if shown.</p>';
    }
    var factors = c.factors || c.Factors || [];
    if (factors.length) {
      html += '<table class="ins-table"><thead><tr><th>Factor</th><th>Score</th><th>Weight</th><th>Status</th><th>Evidence</th><th>Impact/Uncertainty</th></tr></thead><tbody>' +
        factors.map(function (f) {
          var impact = (f.impact || f.Impact || '');
          var unc = (f.uncertainty || f.Uncertainty || '');
          var detail = impact + (unc ? (impact ? ' | ' : '') + 'Uncertainty: ' + unc : '');
          return '<tr><td>' + esc(f.name || f.Name || '') + '</td><td>' + esc(num(f.score != null ? f.score : f.Score)) + '</td><td>' + esc(num(f.weight != null ? f.weight : f.Weight)) + '</td><td>' + esc(f.status || f.Status || '') + '</td><td>' + esc(f.evidence || f.Evidence || '') + '</td><td>' + esc(detail) + '</td></tr>';
        }).join('') + '</tbody></table>';
    }
    var missing = c.missing_data || c.MissingData || [];
    var uncertainties = c.uncertainties || c.Uncertainties || [];
    if (missing.length) html += '<p class="ins-note warn"><strong>Missing data (explicit):</strong> ' + esc(missing.join('; ')) + '</p>';
    if (uncertainties.length) html += '<p class="ins-note"><strong>Uncertainties (not missing):</strong> ' + esc(uncertainties.join('; ')) + '</p>';
    return html;
  }

  function renderCapacity(m) {
    var cap = getCap(m);
    var curve = (m && (m.curve || m.service_curve || m.ServiceCurve)) || {};
    var workload = (m && (m.workload || m.Workload)) || {};
    var observed = (cap && (cap.observed_rps != null ? cap.observed_rps : cap.ObservedRPS));
    if (observed == null) observed = workload.rps != null ? workload.rps : workload.RPS;
    if (!cap) {
      var low = curve.capacity_low_rps != null ? curve.capacity_low_rps : curve.CapacityLowRPS;
      var high = curve.capacity_high_rps != null ? curve.capacity_high_rps : curve.CapacityHighRPS;
      var est = curve.capacity_rps != null ? curve.capacity_rps : curve.CapacityRPS;
      return '<div class="ins-kv">' +
        kv('Observed RPS (measured)', num(observed)) +
        kv('Modeled capacity RPS (legacy est.)', num(est)) +
        kv('Capacity interval (legacy)', (low != null || high != null) ? (num(low) + ' – ' + num(high)) : '—') +
        kv('Sustainable capacity status', badge('LEGACY', 'warn')) +
        '</div>' + '<p class="ins-note warn">Observed vs sustainable evidence unavailable in legacy schema. Values are model-based estimates, never guarantees and observed load is never a maximum.</p>';
    }
    var status = cap.status || cap.Status || '—';
    var sustainable = (cap.sustainable_rps != null ? cap.sustainable_rps : cap.SustainableRPS);
    var interval = cap.sustainable_interval || cap.SustainableInterval || cap.interval || cap.Interval;
    var observedIsMax = !!(cap.observed_is_max != null ? cap.observed_is_max : cap.ObservedIsMax);
    var tone = status === 'INSUFFICIENT_DATA' ? 'bad' : (status === 'DEGRADED_EVIDENCE' ? 'warn' : 'good');

    var safeRps = (status !== 'INSUFFICIENT_DATA' && sustainable != null) ? sustainable : null;
    var lowB = interval && (interval.low != null ? interval.low : interval.Low);
    var highB = interval && (interval.high != null ? interval.high : interval.High);
    var html = '';
    html += '<div style="padding:12px;border:1px solid rgba(99,102,241,.25);border-radius:12px;background:rgba(79,70,229,.08);margin-bottom:10px">' +
      '<div style="font-size:12px;color:#94a3b8;text-transform:uppercase;letter-spacing:.06em">Plain answer (model-based estimate)</div>' +
      '<div style="font-size:18px;font-weight:800;margin-top:6px;color:#e5e7eb">' +
      (safeRps != null ? ('Estimated safe load: ~' + num(safeRps) + ' RPS') : 'Safe load: INSUFFICIENT DATA') +
      '</div>' +
      '<div style="font-size:13px;color:#cbd5e1;margin-top:6px;line-height:1.6">' +
      'Measured in this run: <strong>' + num(observed) + ' RPS</strong> (measured, not the maximum).' +
      (lowB != null && highB != null ? ' Estimated sustainable range: <strong>' + num(lowB) + ' – ' + num(highB) + ' RPS</strong>.' : '') +
      '</div>' +
      '<div style="font-size:12px;color:#94a3b8;margin-top:6px">To see when failures/latency become likely, run "Compare best/likely/worst" or "Predict from latest load test".</div>' +
      '</div>';

    html += '<div class="ins-kv">' +
      kv('Observed RPS (measured evidence)', num(observed)) +
      kv('Sustainable RPS (model estimate)', (status === 'INSUFFICIENT_DATA' || sustainable == null) ? badge('INSUFFICIENT_DATA', 'bad') : num(sustainable)) +
      kv('Sustainable interval', (status === 'INSUFFICIENT_DATA' || !interval) ? '—' : fmtInterval(interval)) +
      kv('Capacity status', badge(status, tone)) +
      kv('Observed treated as max?', observedIsMax ? badge('true (invalid)', 'bad') : badge('false', 'good')) +
      '</div>';
    if (cap.uncertainty || cap.Uncertainty) html += '<p class="ins-note"><strong>Uncertainty:</strong> ' + esc(cap.uncertainty || cap.Uncertainty) + '</p>';
    var signals = cap.degradation_signals || cap.DegradationSignals || [];
    if (signals.length) html += '<p class="ins-note warn"><strong>Degradation/saturation/error signals:</strong> ' + esc(signals.join('; ')) + '</p>';
    var notes = cap.notes || cap.Notes || [];
    if (notes.length) html += renderList(notes);
    html += '<p class="ins-note">Sustainable capacity and intervals are model-based estimates from available evidence, not guarantees. Observed throughput is never treated as maximum capacity.</p>';
    return html;
  }

  function renderModelMeta(m, res) {
    var mi = getModelInfo(m) || {};
    var resSeed = res && (res.simulation_seed != null ? res.simulation_seed : (res.seed != null ? res.seed : (res.SimulationSeed != null ? res.SimulationSeed : (res.scenario && res.scenario.seed))));
    var simulated = res ? (res.simulated != null ? res.simulated : res.Simulated) : null;
    var estType = res ? (res.estimate_type || res.EstimateType || '') : '';
    var html = '<div class="ins-kv">' +
      kv('Model version', mi.version || mi.Version || (m && (m.schema_version || m.SchemaVersion)) || '—') +
      kv('Algorithm', mi.algorithm || mi.Algorithm || '—') +
      kv('Simulation seed', resSeed != null ? String(resSeed) : '—') +
      kv('Output type', res ? ((simulated === false) ? 'unexpected: not marked simulated' : (estType || 'MODEL_ESTIMATE / simulated')) : '—') +
      '</div>';
    var params = mi.parameters || mi.Parameters || {};
    if (params && Object.keys(params).length) html += '<details class="ins-details"><summary>Model parameters</summary><pre>' + esc(JSON.stringify(params, null, 2)) + '</pre></details>';
    var assumptions = mi.assumptions || mi.Assumptions || [];
    if (assumptions.length) html += '<p class="ins-note"><strong>Assumptions:</strong> ' + esc(assumptions.join('; ')) + '</p>';
    var vstatus = mi.backtest_status || mi.BacktestStatus || mi.validation_status || mi.ValidationStatus || '';
    var dstatus = mi.drift_status || mi.DriftStatus || '';
    if (vstatus || dstatus) html += '<p class="ins-note"><strong>Validation status:</strong> ' + esc(vstatus || '—') + (dstatus ? ' | <strong>Drift:</strong> ' + esc(dstatus) : '') + '</p>';
    return html;
  }

  function renderBreach(b, label) {
    if (!b || !b.status) return '';
    var tone = b.status === 'NOT_CONFIGURED' ? 'warn' : ((b.probability || 0) >= 0.5 ? 'bad' : ((b.probability || 0) >= 0.05 ? 'warn' : 'good'));
    var prob = b.status === 'NOT_CONFIGURED' ? 'NOT_CONFIGURED' : pct((b.probability || 0) * 100);
    var ci = b.status === 'NOT_CONFIGURED' ? '—' : (pct((b.confidence_interval && b.confidence_interval.low || 0) * 100) + ' – ' + pct((b.confidence_interval && b.confidence_interval.high || 0) * 100));
    var detail = b.status === 'NOT_CONFIGURED' ? (b.note || 'No threshold configured') : ((b.breaches || 0) + '/' + (b.trials || 0) + ' iterations; threshold ' + num(b.threshold));
    return '<tr><td>' + esc(label) + '</td><td>' + badge(b.status, tone).__html + '</td><td>' + esc(prob) + '</td><td>' + esc(ci) + '</td><td>' + esc(detail) + '</td></tr>';
  }

  function renderBreachSummary(sum) {
    sum = sum || {};
    var rows = '';
    rows += renderBreach(sum.breach_p95, 'p95 latency');
    rows += renderBreach(sum.breach_p99, 'p99 latency');
    rows += renderBreach(sum.breach_error_rate, 'Error rate');
    rows += renderBreach(sum.breach_throughput, 'Throughput (min)');
    var html = '<div class="ins-kv">' +
      kv('Thresholds configured', sum.thresholds_configured ? 'yes' : 'no') +
      kv('Overall breach probability', sum.sla_breach_probability == null ? '—' : pct(sum.sla_breach_probability * 100)) +
      kv('Overall breach CI', fmtInterval(sum.overall_breach_confidence_interval) === '—' ? '—' : (pct((sum.overall_breach_confidence_interval.low || 0) * 100) + ' – ' + pct((sum.overall_breach_confidence_interval.high || 0) * 100))) +
      kv('Risk level', badge(sum.risk_level || '—', sum.risk_level === 'high' ? 'bad' : (sum.risk_level === 'elevated' ? 'warn' : 'good'))) +
      '</div>';
    if (rows) html += '<table class="ins-table"><thead><tr><th>Metric</th><th>Status</th><th>Probability</th><th>CI</th><th>Detail</th></tr></thead><tbody>' + rows + '</tbody></table>';
    if (!sum.thresholds_configured) html += '<p class="ins-note warn">Breach probability is NOT_CONFIGURED when no thresholds are provided; risk is never reported as LOW in that case.</p>';
    return html;
  }

  async function loadXrayCaps() {
    setOut('xrayCapsOut', 'Loading…');
    try {
      var d = await api('/api/insights/xray/capabilities');
      var c = d.capabilities || {};
      var rows = [
        ['X-Ray available', c.available ? 'yes' : 'no'],
        ['Platform', c.platform || '—'],
        ['eBPF kernel tracing', c.ebpf_available ? 'yes' : 'no (opt-in aggregate sampling only)'],
        ['Privileged mode', c.privileged ? 'yes' : 'no'],
        ['CPU sample', c.cpu_sample ? 'yes' : 'no'],
        ['Memory sample', c.mem_sample ? 'yes' : 'no'],
        ['Network sample', c.net_sample ? 'yes' : 'no'],
      ];
      var html = '<table class="ins-table"><tbody>' + rows.map(function (r) {
        return '<tr><th>' + esc(r[0]) + '</th><td>' + esc(String(r[1])) + '</td></tr>';
      }).join('') + '</tbody></table>';
      if (c.notes && c.notes.length) html += renderList(c.notes);
      if (d.note) html += '<p class="ins-note">' + esc(d.note) + '</p>';
      setOut('xrayCapsOut', html, c.available ? 'ok' : 'warn');
    } catch (e) {
      if (e && e.message === 'locked') return;
      setText('xrayCapsOut', 'Failed to load capabilities: ' + e.message, 'err');
    }
  }

  async function doTwinFit() {
    setOut('twinFitOut', 'Fitting…');
    try {
      var report = parseJSONFrom('twinReportJson');
      var tp = parseFloat((document.getElementById('twinTargetP99') || {}).value || '0');
      var payload = { report: report };
      if (isFinite(tp) && tp > 0) payload.target_p99_ms = tp;
      var d = await api('/api/insights/twin/fit', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) });
      if (!d || d.ok === false) throw new Error((d && d.error) || 'fit failed');
      var m = d.model || {};
      var html = '<div class="ins-subtitle">Confidence (evidence-based)</div>' + renderConfidence(m) +
        '<div class="ins-subtitle" style="margin-top:10px">Capacity (observed vs sustainable)</div>' + renderCapacity(m) +
        '<div class="ins-subtitle" style="margin-top:10px">Model metadata</div>' + renderModelMeta(m, null);
      if (d.note) html += '<p class="ins-note">' + esc(d.note) + '</p>';
      html += '<p class="ins-note">Sustainable capacity and intervals are model-based estimates (simulated evidence), not guarantees or measured maxima.</p>';
      html += '<details class="ins-details"><summary>Model JSON</summary><pre>' + esc(JSON.stringify(m, null, 2)) + '</pre></details>';
      setOut('twinFitOut', html, 'ok');
      window.__twinLastModel = m;
      window.__twinLastReport = report;
      var modelTa = document.getElementById('twinModelJson');
      if (modelTa && !String(modelTa.value || '').trim()) modelTa.value = JSON.stringify(m, null, 2);
    } catch (e) {
      if (e && e.message === 'locked') return;
      setText('twinFitOut', 'Error: ' + (e && e.message ? e.message : String(e)), 'err');
    }
  }

  async function doTwinSim() {
    setOut('twinSimOut', 'Simulating…');
    try {
      var model = parseJSONFrom('twinModelJson');
      var scenario = (document.getElementById('twinScenario') || {}).value || 'normal';
      var rps = parseFloat((document.getElementById('twinRps') || {}).value || '0') || 0;
      var iters = parseInt((document.getElementById('twinIters') || {}).value || '200', 10) || 200;
      var p95t = parseFloat((document.getElementById('twinP95Thr') || {}).value || '0') || 0;
      var p99t = parseFloat((document.getElementById('twinP99Thr') || {}).value || '0') || 0;
      var errt = parseFloat((document.getElementById('twinErrThr') || {}).value || '0') || 0;
      var thrt = parseFloat((document.getElementById('twinThrRps') || {}).value || '0') || 0;
      var payload = { model: model, scenario: scenario, iterations: iters, seed: 42 };
      if (rps > 0) payload.target_rps = rps;
      if (p95t > 0) { payload.sla_p95_ms = p95t; payload.p95_ms = p95t; }
      if (p99t > 0) { payload.sla_p99_ms = p99t; payload.p99_ms = p99t; }
      if (errt > 0) payload.max_error_rate_pct = errt;
      if (thrt > 0) payload.min_throughput_rps = thrt;
      var d = await api('/api/insights/twin/simulate', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) });
      if (!d || (d.ok === false && !d.result)) throw new Error((d && d.error) || 'simulation failed');
      var res = d.result || {};
      var sum = res.summary || {};
      window.__twinLastResult = res;
      var achieved = sum.achieved_rps || sum.AchievedRPS || {};
      var errBand = sum.error_rate_pct || sum.ErrorRatePct || {};
      var p99Band = sum.p99_ms || sum.P99MS || {};
      var risk = sum.risk_level || sum.RiskLevel || '—';
      var satP = ((sum.saturation_probability != null ? sum.saturation_probability : sum.SaturationProbability) || 0) * 100;
      var p99Bad = (p99Band.p95 != null ? p99Band.p95 : p99Band.P95);
      var errBad = (errBand.p95 != null ? errBand.p95 : errBand.P95);
      var achP95 = (achieved.p95 != null ? achieved.p95 : achieved.P95);
      var targetTxt = (res.scenario && (res.scenario.target_rps || res.scenario.TargetRPS)) ? (num(res.scenario.target_rps || res.scenario.TargetRPS) + ' RPS') : ((res.scenario && (res.scenario.target_users || res.scenario.TargetUsers)) ? (num(res.scenario.target_users || res.scenario.TargetUsers) + ' users') : 'selected load');
      var plain = 'At ' + targetTxt + ', estimated p99 is ~' + num(p99Bad) + ' ms (bad-case draw), error rate ~' + pct(errBad || 0) + ', saturation probability ~' + pct(satP) + '.';
      if (risk === 'high') plain += ' This scenario is likely to fail or degrade badly.';
      else if (risk === 'elevated') plain += ' This scenario shows warning signs; validate with a real load test.';
      else plain += ' This scenario looks stable in the model estimate.';

      var html = '<div class="ins-subtitle">Scenario result (model-based simulation)</div>' +
        '<div style="padding:12px;border:1px solid rgba(99,102,241,.25);border-radius:12px;background:rgba(79,70,229,.08);margin-bottom:10px">' +
        '<div style="font-size:12px;color:#94a3b8;text-transform:uppercase;letter-spacing:.06em">Plain answer</div>' +
        '<div style="font-size:15px;font-weight:700;margin-top:6px;color:#e5e7eb;line-height:1.6">' + esc(plain) + '</div>' +
        '</div>' +
        '<div class="ins-kv">' +
        kv('Scenario', (res.scenario && (res.scenario.name || res.scenario.scenario_type || res.scenario.ScenarioType)) || scenario) +
        kv('Risk', badge(risk, risk === 'high' ? 'bad' : (risk === 'elevated' ? 'warn' : 'good'))) +
        kv('p99 (p95 of draws)', num(p99Bad) + ' ms') +
        kv('Achieved RPS (p95 of draws)', num(achP95)) +
        kv('Error rate % (p95 of draws)', pct(errBad || 0)) +
        kv('Saturation probability', pct(satP)) +
        '</div>' +
        '<div class="ins-subtitle" style="margin-top:10px">Breach probability & confidence intervals</div>' + renderBreachSummary(sum) +
        '<div class="ins-subtitle" style="margin-top:10px">Model metadata</div>' + renderModelMeta(model, res);
      if (d.breach_gate) html += '<p class="ins-note err">Breach-probability gate tripped by configured threshold.</p>';
      if (d.note) html += '<p class="ins-note">' + esc(d.note) + '</p>';
      html += '<p class="ins-note">All simulated metrics are model-based estimates derived from collected evidence; they are not direct measurements and not guarantees.</p>';
      html += '<details class="ins-details"><summary>Result JSON</summary><pre>' + esc(JSON.stringify(res, null, 2)) + '</pre></details>';
      setOut('twinSimOut', html, risk === 'high' ? 'warn' : 'ok');
    } catch (e) {
      if (e && e.message === 'locked') return;
      setText('twinSimOut', 'Error: ' + (e && e.message ? e.message : String(e)), 'err');
    }
  }

  async function doTwinCompare() {
    setOut('twinCompareOut', 'Comparing prediction vs actual…');
    try {
      var model = null;
      try { model = parseJSONFrom('twinModelJson'); } catch (_) { model = window.__twinLastModel || null; }
      var actual = parseJSONFrom('twinActualJson');
      var scenario = (document.getElementById('twinScenario') || {}).value || 'normal';
      var payload = { actual: actual, scenario: scenario };
      if (window.__twinLastResult) payload.result = window.__twinLastResult;
      else if (model) payload.model = model; else throw new Error('provide model JSON or run a simulation first');
      var d = await api('/api/insights/twin/compare', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) });
      if (!d || d.ok === false) throw new Error((d && d.error) || 'compare failed');
      var c = d.comparison || {};
      function row(name, unit, pred, act, errPct, mae) {
        var valid = (pred != null && act != null && isFinite(pred) && isFinite(act));
        var val = valid ? (num(act) + unit + ' actual vs ' + num(pred) + unit + ' predicted (error ' + pct(errPct) + (mae != null && isFinite(mae) ? ', MAE ' + num(mae) + unit : '') + ')') : 'INSUFFICIENT_DATA / not comparable';
        return '<tr><td>' + esc(name) + '</td><td>' + esc(val) + '</td></tr>';
      }
      var vStatus = d.derived_validation_status || '—';
      var drift = d.derived_drift_status || '—';
      var vTone = vStatus === 'OK' ? 'good' : ((vStatus === 'INSUFFICIENT_DATA' || vStatus === 'DRIFT' || vStatus === 'OOD') ? 'bad' : 'warn');
      var html = '<div class="ins-kv">' + kv('Derived validation status', badge(vStatus, vTone)) + kv('Derived drift status', badge(drift, drift === 'DETECTED' ? 'bad' : (drift === 'NONE' ? 'good' : 'warn'))) + '</div>';
      html += '<table class="ins-table"><thead><tr><th>Metric</th><th>Prediction vs actual (measured evidence)</th></tr></thead><tbody>' +
        row('RPS', '', c.predicted_rps, c.actual_rps, c.rps_error_pct, null) +
        row('p95 latency', ' ms', c.predicted_p95_ms, c.actual_p95_ms, c.p95_error_pct, c.p95_mae_ms) +
        row('p99 latency', ' ms', c.predicted_p99_ms, c.actual_p99_ms, c.p99_error_pct, c.p99_mae_ms) +
        '</tbody></table>';
      if (d.derived_note) html += '<p class="ins-note"><strong>Derived note:</strong> ' + esc(d.derived_note) + '</p>';
      if (c.notes && c.notes.length) html += renderList(c.notes);
      var leak = d.leakage || d.leakage_guard || null;
      if (leak) {
        var lStatus = leak.status || leak.Status || ((leak.verified || leak.proven) ? 'verified_no_leakage' : 'unverified');
        var lTone = lStatus === 'verified_no_leakage' ? 'good' : (lStatus === 'leakage_detected' ? 'bad' : 'warn');
        html += '<div class="ins-subtitle" style="margin-top:10px">Leakage / provenance (honesty check)</div>' +
          '<div class="ins-kv">' + kv('Leakage status', badge(lStatus, lTone)) + kv('Enforced', (leak.enforced ? 'yes' : 'no')) + kv('Proven/verified', ((leak.proven || leak.verified) ? 'yes' : 'no')) + kv('Method/source', (leak.method || leak.Method || leak.verification_source || leak.VerificationSource || '—')) + '</div>';
        if (leak.reason || leak.Reason) html += '<p class="ins-note">' + esc(leak.reason || leak.Reason) + '</p>';
      }
      if (d.verification) html += '<details class="ins-details"><summary>Manifest/leakage verification</summary><pre>' + esc(JSON.stringify(d.verification, null, 2)) + '</pre></details>';
      if (d.validation_record) html += '<details class="ins-details"><summary>Validation record (provenance)</summary><pre>' + esc(JSON.stringify(d.validation_record, null, 2)) + '</pre></details>';
      if (d.note) html += '<p class="ins-note">' + esc(d.note) + '</p>';
      html += '<details class="ins-details"><summary>Comparison JSON</summary><pre>' + esc(JSON.stringify(c, null, 2)) + '</pre></details>';
      setOut('twinCompareOut', html, vStatus === 'OK' ? 'ok' : 'warn');
    } catch (e) {
      if (e && e.message === 'locked') return;
      setText('twinCompareOut', 'Error: ' + (e && e.message ? e.message : String(e)), 'err');
    }
  }

  async function doTwinSensitivity() {
    setOut('twinSensitivityOut', 'Analyzing sensitivity…');
    try {
      var model = parseJSONFrom('twinModelJson');
      var scenario = (document.getElementById('twinScenario') || {}).value || 'normal';
      var payload = { model: model, scenario: scenario, seed: 42 };
      var d = await api('/api/insights/twin/sensitivity', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) });
      if (!d || d.ok === false) throw new Error((d && d.error) || 'sensitivity failed');
      var s = d.sensitivity || {};
      var points = s.points || s.Points || [];
      var base = s.baseline || s.Baseline || {};
      var html = '<div class="ins-kv">' +
        kv('Baseline scenario', base.name || base.Name || scenario) +
        kv('Baseline mode', base.mode || base.Mode || '—') +
        kv('Baseline target RPS', num(base.target_rps != null ? base.target_rps : base.TargetRPS)) +
        kv('Baseline target users', num(base.target_users != null ? base.target_users : base.TargetUsers)) +
        kv('Seed', s.seed != null ? String(s.seed) : (s.Seed != null ? String(s.Seed) : '—')) +
        '</div>';
      if (points.length) {
        html += '<table class="ins-table"><thead><tr><th>Parameter</th><th>Value</th><th>Delta</th><th>p99 (p50 draw, ms)</th><th>Breach probability</th><th>Risk</th><th>Note</th></tr></thead><tbody>' +
          points.map(function (it) {
            var breach = (it.breach != null ? it.breach : it.Breach);
            var risk = it.risk || it.Risk || '—';
            return '<tr><td>' + esc(it.parameter || it.Parameter || '') + '</td><td>' + esc(num(it.value != null ? it.value : it.Value)) + '</td><td>' + esc(num(it.delta != null ? it.delta : it.Delta)) + '</td><td>' + esc(num(it.p99_ms != null ? it.p99_ms : (it.p99_ms_p50 != null ? it.p99_ms_p50 : it.P99MS))) + '</td><td>' + esc(breach == null ? '—' : pct(Number(breach) * 100)) + '</td><td>' + badge(risk, risk === 'high' ? 'bad' : (risk === 'elevated' ? 'warn' : 'good')).__html + '</td><td>' + esc(it.note || it.Note || '') + '</td></tr>';
          }).join('') + '</tbody></table>';
      } else {
        html += '<p class="ins-note warn">No sensitivity points returned (insufficient data or simulation failure).</p>';
      }
      var notes = s.notes || s.Notes || [];
      if (notes.length) html += renderList(notes);
      if (d.note) html += '<p class="ins-note">' + esc(d.note) + '</p>';
      html += '<details class="ins-details"><summary>Sensitivity JSON</summary><pre>' + esc(JSON.stringify(s, null, 2)) + '</pre></details>';
      setOut('twinSensitivityOut', html, 'ok');
    } catch (e) {
      if (e && e.message === 'locked') return;
      setText('twinSensitivityOut', 'Error: ' + (e && e.message ? e.message : String(e)), 'err');
    }
  }

  async function doTwinBacktest() {
    setOut('twinBacktestOut', 'Computing backtest metrics…');
    try {
      var payload = parseJSONFrom('twinBacktestJson');
      var d = await api('/api/insights/twin/backtest', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) });
      if (!d || d.ok === false) throw new Error((d && d.error) || 'backtest failed');
      var b = d.backtest || {};
      var dStatus = d.derived_backtest_status || '—';
      var drift = d.derived_drift_status || b.drift || b.drift_status || b.Drift || '—';
      var ood = !!(b.out_of_domain != null ? b.out_of_domain : b.OutOfDomain);
      var tone = dStatus === 'OK' ? 'good' : ((dStatus === 'INSUFFICIENT_DATA' || dStatus === 'OOD' || dStatus === 'DRIFT') ? 'bad' : 'warn');
      var html = '<div class="ins-kv">' +
        kv('Derived backtest status', badge(dStatus, tone)) + kv('Derived drift status', badge(drift, drift === 'DETECTED' ? 'bad' : (drift === 'NONE' ? 'good' : 'warn'))) +
        kv('Samples', b.samples != null ? b.samples : b.Samples) + kv('MAE', num(b.mae != null ? b.mae : b.MAE)) + kv('RMSE', num(b.rmse != null ? b.rmse : b.RMSE)) + kv('MAPE %', num(b.mape_pct != null ? b.mape_pct : b.MAPE)) +
        kv('Drift detected', drift === 'DETECTED' ? badge('yes', 'bad') : (drift === 'NONE' ? badge('no', 'good') : badge('unknown', 'warn'))) +
        kv('Out-of-domain', ood ? badge('yes', 'warn') : badge('no', 'good')) +
        '</div>';
      if (b.calibration || b.Calibration) html += '<p class="ins-note"><strong>Calibration:</strong> ' + esc(b.calibration || b.Calibration) + '</p>';
      var notes = b.notes || b.Notes || [];
      if (notes.length) html += renderList(notes);
      var vr = d.validation_record || d.ValidationRecord || {};
      var leak = d.leakage || vr.leakage || null;
      if (leak) {
        var lStatus = leak.status || leak.Status || 'unverified';
        var lTone = lStatus === 'verified_no_leakage' ? 'good' : (lStatus === 'leakage_detected' ? 'bad' : 'warn');
        html += '<div class="ins-subtitle" style="margin-top:10px">Leakage/provenance verification</div>' +
          '<div class="ins-kv">' + kv('Leakage status', badge(lStatus, lTone)) + kv('Enforced', leak.enforced ? 'yes' : 'no') + kv('Proven/verified', (leak.proven || leak.verified) ? 'yes' : 'no') + kv('Method/source', (leak.method || leak.verification_source || '—')) + '</div>';
        if (leak.reason) html += '<p class="ins-note">' + esc(leak.reason) + '</p>';
      }
      if (vr.assumptions && vr.assumptions.length) html += '<p class="ins-note"><strong>Assumptions:</strong> ' + esc(vr.assumptions.join('; ')) + '</p>';
      if (d.verification) html += '<details class="ins-details"><summary>Manifest verification</summary><pre>' + esc(JSON.stringify(d.verification, null, 2)) + '</pre></details>';
      if (d.note) html += '<p class="ins-note">' + esc(d.note) + '</p>';
      html += '<details class="ins-details"><summary>Backtest JSON</summary><pre>' + esc(JSON.stringify(d, null, 2)) + '</pre></details>';
      setOut('twinBacktestOut', html, (drift === 'DETECTED' || ood || dStatus === 'INSUFFICIENT_DATA') ? 'warn' : 'ok');
    } catch (e) {
      if (e && e.message === 'locked') return;
      setText('twinBacktestOut', 'Error: ' + (e && e.message ? e.message : String(e)), 'err');
    }
  }

  async function doResourceAssess() {
    setOut('resourceAssessOut', 'Assessing resource evidence…');
    try {
      var payload = {};
      try { payload = parseJSONFrom('resourceAssessJson'); } catch (_) { payload = {}; }
      var d = await api('/api/insights/resources/assess', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) });
      if (!d || d.ok === false) throw new Error((d && d.error) || 'resource assessment failed');
      var r = d.resource_monitoring || d.ResourceMonitoring || {};
      var detail = r.metrics_detail || r.MetricsDetail || {};
      var values = r.values || r.Values || {};
      var missing = r.missing || r.Missing || [];
      var defs = [
        { key: 'cpu', label: 'CPU utilization', unit: 'percent' },
        { key: 'memory', label: 'Memory utilization', unit: 'percent' },
        { key: 'network', label: 'Network utilization', unit: 'percent' },
        { key: 'connections', label: 'Active connections', unit: 'count' },
        { key: 'server_response_time', label: 'Server response time', unit: 'ms' },
        { key: 'memory_growth', label: 'Memory growth', unit: 'percent' },
        { key: 'cpu_utilization_pct', label: 'CPU utilization', unit: 'percent' },
        { key: 'memory_utilization_pct', label: 'Memory utilization', unit: 'percent' },
        { key: 'network_utilization', label: 'Network utilization', unit: 'percent' },
        { key: 'active_connections', label: 'Active connections', unit: 'count' },
        { key: 'server_response_time_ms', label: 'Server response time', unit: 'ms' },
        { key: 'memory_growth_pct', label: 'Memory growth', unit: 'percentage_points' }
      ];
      var seen = {};
      var rows = [];
      function addRow(key, label, fallbackUnit) {
        if (seen[key]) return;
        var det = detail[key] || null;
        // remap common aliases
        if (!det) {
          var alias = null;
          if (key === 'cpu_utilization_pct') alias = detail['cpu'];
          else if (key === 'memory_utilization_pct') alias = detail['memory'];
          else if (key === 'network_utilization') alias = detail['network'];
          else if (key === 'active_connections') alias = detail['connections'];
          else if (key === 'server_response_time_ms') alias = detail['server_response_time'];
          else if (key === 'memory_growth_pct') alias = detail['memory_growth'];
          if (alias) { det = alias; seen[key] = true; }
        }
        if (!det && values[key] == null && missing.indexOf(key) === -1) return;
        seen[key] = true;
        det = det || {};
        var val = (det.value != null ? det.value : det.Value);
        if (val == null && values[key] != null) val = values[key];
        var status = det.status || det.Status || (val == null ? 'unavailable' : 'available');
        var unit = det.unit || det.Unit || fallbackUnit || '';
        var source = det.source || det.Source || r.source || r.Source || '—';
        var reason = det.reason || det.Reason || (val == null ? 'not collected/provided' : '');
        var notes = det.notes || det.Notes || [];
        var obs = det.observed_window_start || det.ObservedWindowStart || '';
        var obsEnd = det.observed_window_end || det.ObservedWindowEnd || '';
        var obsAt = det.observed_at || det.ObservedAt || '';
        var samp = det.observation_sample_count || det.ObservationSampleCount || 0;
        var meta = 'status=' + status + '; source=' + source + (unit ? '; unit=' + unit : '');
        if (reason) meta += '; reason=' + reason;
        if (obs || obsEnd) meta += '; window=' + (obs || '?') + ' .. ' + (obsEnd || '?');
        else if (obsAt) meta += '; observed_at=' + obsAt;
        if (samp) meta += '; samples=' + samp;
        if (notes.length) meta += '; notes=' + notes.join(' | ');
        var isPct = (unit === 'percent' || unit === 'percentage_points' || unit === '%');
        var valText = (val == null || !isFinite(Number(val))) ? ('— (' + status + ')') : (isPct ? pct(val) : (num(val) + (unit ? ' ' + unit : '')));
        rows.push('<tr><td>' + esc(label) + '</td><td>' + esc(valText) + '</td><td class="st-' + esc(status) + '">' + esc(meta) + '</td></tr>');
      }
      defs.forEach(function (mdef) { addRow(mdef.key, mdef.label, mdef.unit); });
      Object.keys(detail).sort().forEach(function (k) { if (!seen[k]) addRow(k, k, detail[k] && (detail[k].unit || detail[k].Unit) || ''); });
      var html = '<div class="ins-kv">' + kv('Evidence available', (r.available || r.Available) ? 'yes' : 'no') + kv('Source', r.source || r.Source || '—') + kv('Schema', r.schema_version || r.SchemaVersion || '—') + kv('Samples', (r.sample_count != null ? r.sample_count : r.SampleCount)) + '</div>';
      html += '<table class="ins-table"><thead><tr><th>Metric</th><th>Value</th><th>Status / unit / source / reason</th></tr></thead><tbody>' + (rows.length ? rows.join('') : '<tr><td colspan="3">No standardized resource metrics reported.</td></tr>') + '</tbody></table>';
      if (missing.length) html += '<p class="ins-note warn"><strong>Unavailable/insufficient metrics (explicit, never fabricated):</strong> ' + esc(missing.join(', ')) + '</p>';
      var notes = r.notes || r.Notes || [];
      if (notes.length) html += renderList(notes);
      if (d.note) html += '<p class="ins-note">' + esc(d.note) + '</p>';
      html += '<details class="ins-details"><summary>Resource assessment JSON</summary><pre>' + esc(JSON.stringify(r, null, 2)) + '</pre></details>';
      var warn = !!(missing.length || !(r.available || r.Available));
      setOut('resourceAssessOut', html, warn ? 'warn' : 'ok');
    } catch (e) {
      if (e && e.message === 'locked') return;
      setText('resourceAssessOut', 'Error: ' + (e && e.message ? e.message : String(e)), 'err');
    }
  }

  async function doBountyValidate() {
    setOut('bountyValidateOut', 'Validating…');
    try {
      var manifest = parseJSONFrom('bountyManifestJson');
      var d = await api('/api/insights/bounty/validate', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ manifest: manifest }) });
      if (!d || d.ok === false) throw new Error((d && d.error) || 'validation failed');
      var checks = d.checks || d.manifest_checks || [];
      var html = '<div class="ins-kv">' + kv('Verdict', d.verdict) + kv('Package ID', d.package_id) + '</div>';
      if (checks && checks.length) html += renderChecks(checks);
      if (d.reasons && d.reasons.length) html += '<ul class="ins-notes err">' + d.reasons.map(function(x){return '<li>'+esc(x)+'</li>';}).join('') + '</ul>';
      if (d.notes && d.notes.length) html += renderList(d.notes);
      var cls = d.verdict === 'failed' ? 'err' : (d.verdict === 'verified' ? 'ok' : 'warn');
      setOut('bountyValidateOut', html, cls);
    } catch (e) {
      if (e && e.message === 'locked') return;
      setText('bountyValidateOut', 'Error: ' + (e && e.message ? e.message : String(e)), 'err');
    }
  }

  async function doBountyStatus() {
    setOut('bountyStatusOut', 'Replaying…');
    try {
      var events = parseJSONFrom('bountyEventsJson');
      if (!Array.isArray(events)) throw new Error('events must be a JSON array');
      var d = await api('/api/insights/bounty/status', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ events: events }) });
      if (!d || d.ok === false) throw new Error((d && d.error) || 'failed');
      var html = '<div class="ins-kv">' + kv('Current state', d.state) + kv('Events', d.events) + '</div>';
      if (d.last) html += '<div class="ins-kv" style="margin-top:8px">' + kv('Last actor', (d.last.actor || '') + ' (' + (d.last.role || '') + ')') + kv('Reason', d.last.reason || '—') + '</div>';
      if (d.note) html += '<p class="ins-note">' + esc(d.note) + '</p>';
      setOut('bountyStatusOut', html, 'ok');
    } catch (e) {
      if (e && e.message === 'locked') return;
      setText('bountyStatusOut', 'Error: ' + (e && e.message ? e.message : String(e)), 'err');
    }
  }

  function renderChecks(checks) {
    checks = checks || [];
    if (!checks.length) return '';
    return '<table class="ins-table"><thead><tr><th>Check</th><th>Status</th><th>Detail</th></tr></thead><tbody>' +
      checks.map(function (c) { return '<tr><td>' + esc(c.name) + '</td><td class="st-' + esc(c.status) + '">' + esc(c.status) + '</td><td>' + esc(c.detail || '') + '</td></tr>'; }).join('') +
      '</tbody></table>';
  }

  async function doBountyVerifyUpload() {
    setOut('bountyValidateOut', 'Uploading and verifying…');
    try {
      var manifestInput = document.getElementById('bountyManifestFile');
      var filesInput = document.getElementById('bountyArtifactFiles');
      var target = (document.getElementById('bountyTarget') || {}).value || '';
      var key = (document.getElementById('bountyKey') || {}).value || '';
      var skipCI = !!((document.getElementById('bountySkipCI') || {}).checked);
      var form = new FormData();
      if (manifestInput && manifestInput.files && manifestInput.files.length) form.append('manifest_file', manifestInput.files[0], manifestInput.files[0].name);
      else { var ta = document.getElementById('bountyManifestJson'); if (ta && ta.value.trim()) form.append('manifest', ta.value.trim()); }
      if (filesInput && filesInput.files) { for (var i = 0; i < filesInput.files.length; i++) form.append('files', filesInput.files[i], filesInput.files[i].name); }
      if (target) form.append('target', target);
      if (key) form.append('public_key', key);
      if (skipCI) form.append('skip_ci_check', '1');
      var resp = await fetch('/api/insights/bounty/verify-upload', { method: 'POST', body: form });
      var text = await resp.text();
      var d; try { d = JSON.parse(text); } catch (_) { d = { ok: false, error: text }; }
      if (!resp.ok && d && !d.error) d.error = 'HTTP ' + resp.status;
      if (!d || d.ok === false) throw new Error((d && d.error) || 'verification failed');
      var report = d.report || {};
      var verdict = d.verdict || report.verdict || 'unknown';
      var checks = report.checks || report.manifest_checks || d.checks || [];
      var html = '<div class="ins-kv">' + kv('Verdict', verdict) + kv('Package ID', report.package_id || d.package_id) + kv('Uploaded files', d.uploaded_artifacts) + '</div>';
      if (checks && checks.length) html += renderChecks(checks);
      if (report.reasons && report.reasons.length) html += '<ul class="ins-notes err">' + report.reasons.map(function(x){return '<li>'+esc(x)+'</li>';}).join('') + '</ul>';
      var notes = [].concat(report.notes || d.notes || []);
      if (notes.length) html += renderList(notes);
      if (report.attest) html += '<details class="ins-details"><summary>Attestation summary</summary><pre>' + esc(JSON.stringify(report.attest, null, 2)) + '</pre></details>';
      html += '<details class="ins-details"><summary>Verification report JSON</summary><pre>' + esc(JSON.stringify(report, null, 2)) + '</pre></details>';
      var cls = verdict === 'failed' ? 'err' : (verdict === 'verified' ? 'ok' : 'warn');
      setOut('bountyValidateOut', html, cls);
    } catch (e) {
      if (e && e.message === 'locked') return;
      setText('bountyValidateOut', 'Error: ' + (e && e.message ? e.message : String(e)), 'err');
    }
  }

  function parseDurationToNs(s) {
    if (s == null) return 0;
    if (typeof s === 'number' && isFinite(s)) return Math.round(s * 1e9);
    s = String(s).trim();
    if (!s) return 0;
    var re = /(\d+(?:\.\d+)?)(ns|us|µs|μs|ms|s|m|h)/g, m, total = 0, found = false;
    while ((m = re.exec(s)) !== null) {
      found = true; var v = parseFloat(m[1]); var u = m[2]; var mul = 1;
      if (u === 'ns') mul = 1; else if (u === 'us' || u === 'µs' || u === 'μs') mul = 1e3; else if (u === 'ms') mul = 1e6; else if (u === 's') mul = 1e9; else if (u === 'm') mul = 60e9; else if (u === 'h') mul = 3600e9;
      total += v * mul;
    }
    if (found) return Math.round(total);
    var n = parseFloat(s);
    if (isFinite(n)) return Math.round(n * 1e9);
    return 0;
  }

  function historyToReport(h) {
    h = h || {};
    var cfg = h.config || {};
    var res = h.result || {};
    var durSec = Number(cfg.duration_seconds || 0);
    var durNs = durSec > 0 ? Math.round(durSec * 1e9) : parseDurationToNs(h.duration);
    if (durNs <= 0) durNs = 1e9;
    var total = Number(res.total_requests || 0);
    var errs = Number(res.total_errors || 0);
    var rps = Number(res.rps || 0);
    if (rps <= 0 && total > 0) rps = total / (durNs / 1e9);
    var errPct = total > 0 ? (errs / total * 100) : 0;
    function msToNs(v) { v = Number(v || 0); return Math.round(v * 1e6); }
    var p50 = msToNs(res.p50_latency); var p95 = msToNs(res.p95_latency); var p99 = msToNs(res.p99_latency);
    var avg = msToNs(res.avg_latency); var min = msToNs(res.min_latency || res.p50_latency); var max = msToNs(res.max_latency);
    if (!(total > 0) || !(p50 > 0) || !(p95 > 0) || !(p99 > 0)) {
      throw new Error('latest run has no usable latency percentile evidence (need positive p50/p95/p99 and completed requests). Use a successful run report for Digital Twin fit.');
    }
    if (!(avg > 0)) avg = p50; if (!(min > 0)) min = p50; if (!(max > 0)) max = p99;
    if (p95 < p50) p95 = p50; if (p99 < p95) p99 = p95; if (max < p99) max = p99;
    var ts = h.timestamp ? String(h.timestamp) : new Date().toISOString();
    return {
      name: h.id || cfg.target_url || 'run', base_url: cfg.target_url || '', load_profile: cfg.profile || 'steady', target_rps: cfg.rate_limit || 0,
      started_at: ts, ended_at: ts, duration: durNs, active_users: cfg.users || 0, total_requests: total, total_errors: errs, error_rate_pct: errPct, rps: rps,
      status_codes: res.status_codes || {}, errors: {}, gate: false,
      overall: { name: 'overall', requests: total, errors: errs, status_codes: res.status_codes || {}, error_types: {}, min: min, avg: avg, max: max, p50: p50, p95: p95, p99: p99 },
      steps: []
    };
  }

  async function doTwinLoadLatest() {
    setOut('twinFitOut', 'Loading latest run…');
    try {
      var d = await api('/api/history');
      var hist = Array.isArray(d) ? d : (d && d.history ? d.history : (S && S.history ? S.history : []));
      if (!hist || !hist.length) throw new Error('no completed runs found in history');
      var latest = hist[hist.length - 1];
      var rep = historyToReport(latest);
      var ta = document.getElementById('twinReportJson');
      if (ta) ta.value = JSON.stringify(rep, null, 2);
      setOut('twinFitOut', 'Latest run loaded into Report JSON. Click <strong>Fit model</strong> to build a capacity model.', 'ok');
    } catch (e) {
      if (e && e.message === 'locked') return;
      setText('twinFitOut', 'Error: ' + (e && e.message ? e.message : String(e)), 'err');
    }
  }

  async function doXrayCorrelate() {
    setOut('xrayCorrelateOut', 'Correlating…');
    try {
      var samples = parseJSONFrom('xraySamplesJson');
      var signals = parseJSONFrom('xraySignalsJson');
      if (!Array.isArray(samples)) throw new Error('samples must be a JSON array');
      if (!Array.isArray(signals)) throw new Error('signals must be a JSON array');
      var win = (document.getElementById('xrayWindow') || {}).value || '';
      var payload = { samples: samples, signals: signals };
      if (String(win).trim()) payload.window = String(win).trim();
      var d = await api('/api/insights/xray/correlate', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) });
      if (!d || d.ok === false) throw new Error((d && d.error) || 'correlation failed');
      var indicators = d.indicators || [];
      var html = '<div class="ins-kv">' + kv('Indicators', indicators.length) + kv('Samples', samples.length) + kv('Signals', signals.length) + '</div>';
      if (indicators.length) {
        html += '<table class="ins-table"><thead><tr><th>Indicator</th><th>Severity</th><th>Confidence</th><th>Summary</th></tr></thead><tbody>' +
          indicators.map(function (it) {
            var summary = it.title || it.summary || it.detail || it.message || '';
            if (it.explanation) summary += (summary ? ' — ' : '') + it.explanation;
            return '<tr><td>' + esc(it.id || it.kind || it.type || '') + '</td><td>' + esc(it.severity || '') + '</td><td>' + esc(it.confidence || '') + '</td><td>' + esc(summary || JSON.stringify(it)) + '</td></tr>';
          }).join('') + '</tbody></table>';
      } else {
        html += '<p class="ins-note">No indicators produced for the provided window/data.</p>';
      }
      if (d.note) html += '<p class="ins-note">' + esc(d.note) + '</p>';
      html += '<details class="ins-details"><summary>Indicators JSON</summary><pre>' + esc(JSON.stringify(indicators, null, 2)) + '</pre></details>';
      setOut('xrayCorrelateOut', html, 'ok');
    } catch (e) {
      if (e && e.message === 'locked') return;
      setText('xrayCorrelateOut', 'Error: ' + (e && e.message ? e.message : String(e)), 'err');
    }
  }

  function renderUrlCheck(d) {
    var verdict = d.verdict || '—';
    var tone = verdict === 'SAFE' ? 'ok' : (verdict === 'CAUTION' ? 'warn' : (verdict === 'RISKY' || verdict === 'INVALID' ? 'err' : 'muted'));
    var checks = d.checks || [];
    var rows = checks.map(function(c){
      var st = c.status || 'info';
      var b = st === 'pass' ? badge('PASS','good') : (st === 'warn' ? badge('WARN','warn') : (st === 'fail' ? badge('FAIL','bad') : badge('INFO','muted')));
      return '<tr><td>'+esc(c.name||'')+'</td><td>'+b.__html+'</td><td>'+esc(c.detail||'')+'</td></tr>';
    }).join('');
    var recs = (d.recommendations||[]).map(function(x){ return '<li>'+esc(x)+'</li>'; }).join('');
    var signals = (d.signals||[]).map(function(x){ return '<li>'+esc(x)+'</li>'; }).join('');
    var chain = (d.redirect_chain||[]);
    var chainHtml = '';
    if (chain.length > 1) {
      chainHtml = '<div class="ins-subtitle" style="margin-top:10px">Redirect chain</div><ul class="ins-notes">' + chain.map(function(h,i){
        return '<li>' + esc((i===0?'Start: ':'Final: ')) + '<code>' + esc(h.url||'') + '</code>' + (h.status_code ? ' (HTTP '+esc(String(h.status_code))+')' : '') + '</li>';
      }).join('') + '</ul>';
    }
    var passCount = 0, warnCount = 0, failCount = 0;
    checks.forEach(function(c){ if(c.status==='pass') passCount++; else if(c.status==='warn') warnCount++; else if(c.status==='fail') failCount++; });
    var html = '';
    html += '<div style="padding:12px;border:1px solid rgba(99,102,241,.25);border-radius:12px;background:rgba(79,70,229,.08);margin-bottom:10px">';
    html += '<div style="font-size:12px;color:#94a3b8;text-transform:uppercase;letter-spacing:.06em">Result</div>';
    html += '<div style="font-size:20px;font-weight:900;margin-top:6px;color:#e5e7eb">'+badge(verdict, tone === 'ok' ? 'good' : (tone==='warn'?'warn':(tone==='err'?'bad':'muted'))).__html+' <span style="margin-left:8px;font-size:14px;color:#cbd5e1">Risk score: '+esc(String(d.risk_score!=null?d.risk_score:'—'))+'/100 ('+esc(d.risk_level||'—')+')</span></div>';
    html += '<div style="font-size:12px;color:#94a3b8;margin-top:6px">Checks: '+passCount+' passed, '+warnCount+' warnings, '+failCount+' failed.</div>';
    html += '<div style="font-size:13px;color:#cbd5e1;margin-top:8px;line-height:1.6">'+esc(d.summary||'')+'</div>';
    if (d.simple_summary) html += '<div style="margin-top:8px;padding:10px;border-radius:10px;background:rgba(255,255,255,.04);border:1px solid rgba(148,163,184,.18)"><strong>Simple explanation:</strong> '+esc(d.simple_summary)+'</div>';
    if (d.normalized_url) html += '<div style="font-size:12px;color:#94a3b8;margin-top:6px">Checked URL: <code>'+esc(d.normalized_url)+'</code></div>';
    if (d.final_url && d.final_url !== d.normalized_url) html += '<div style="font-size:12px;color:#94a3b8;margin-top:4px">Final URL: <code>'+esc(d.final_url)+'</code></div>';
    html += '<div style="margin-top:10px;display:flex;gap:8px;flex-wrap:wrap"><button class="btn btn-ghost btn-sm" id="btnUrlCheckCopySummary" type="button">Copy summary</button><button class="btn btn-ghost btn-sm" id="btnUrlCheckCopyWarning" type="button">Copy warning message</button><button class="btn btn-ghost btn-sm" id="btnUrlCheckCopy" type="button">Copy JSON</button><button class="btn btn-ghost btn-sm" id="btnUrlCheckDownload" type="button">Download JSON</button><button class="btn btn-ghost btn-sm" id="btnUrlCheckDownloadHtml" type="button">Download report (HTML)</button><button class="btn btn-primary btn-sm" id="btnUrlCheckSign" type="button">Sign verdict</button><button class="btn btn-ghost btn-sm" id="btnUrlCheckVerifyVerdict" type="button">Verify signed verdict</button></div>';
    html += '<div id="urlVerdictOut" style="margin-top:10px"></div>';
    html += '</div>';
    var actionTitle = verdict === 'RISKY' ? 'Do not open / do not login' : (verdict === 'CAUTION' ? 'Be careful before opening' : 'Looks okay, but still verify');
    var actionText = verdict === 'RISKY' ? 'Do not enter password, code, or card details. Open the official website manually.' : (verdict === 'CAUTION' ? 'Check the domain spelling and sender. If unexpected, do not trust it.' : 'No strong phishing signs found. For important accounts, open the site from bookmark/manual typing.');
    html += '<div style="padding:12px;border:1px solid rgba(148,163,184,.2);border-radius:12px;background:rgba(255,255,255,.03);margin-bottom:10px"><div style="font-size:12px;color:#94a3b8;text-transform:uppercase;letter-spacing:.06em">What to do now</div><div style="font-size:15px;font-weight:700;margin-top:6px;color:#e5e7eb">'+esc(actionTitle)+'</div><div style="font-size:13px;color:#cbd5e1;margin-top:6px">'+esc(actionText)+'</div></div>';
    if (d.impersonated_brand || d.official_domain) {
      html += '<div style="padding:12px;border:1px solid rgba(245,158,11,.25);border-radius:12px;background:rgba(245,158,11,.06);margin-bottom:10px">';
      html += '<div style="font-size:12px;color:#94a3b8;text-transform:uppercase;letter-spacing:.06em">Possible impersonation</div>';
      html += '<div style="font-size:14px;color:#e5e7eb;margin-top:6px;line-height:1.7">This link may look related to <strong>'+esc(d.impersonated_brand||'a known brand')+'</strong>, but the domain is <code>'+esc(d.host||d.normalized_url||'')+'</code>.';
      if (d.official_domain) html += ' Official domain: <code>'+esc(d.official_domain)+'</code>.';
      html += '</div></div>';
    }
    if (signals) html += '<div class="ins-subtitle">Detected warning signals</div><ul class="ins-notes warn">'+signals+'</ul>';
    html += chainHtml;
    html += '<div class="ins-subtitle" style="margin-top:10px">Checks</div><table class="ins-table"><thead><tr><th>Check</th><th>Status</th><th>Detail</th></tr></thead><tbody>'+rows+'</tbody></table>';
    if (recs) html += '<div class="ins-subtitle" style="margin-top:10px">Recommendations</div><ul class="ins-notes">'+recs+'</ul>';
    var apiCurl = "curl -s http://127.0.0.1:8787/api/insights/url-check -H 'Content-Type: application/json' -d '{\"url\":\""+String(d.normalized_url||d.url||"").replace(/"/g,'')+"\"}'";
    html += '<details style="margin-top:10px"><summary style="cursor:pointer;color:#94a3b8;font-size:12px">For IT specialists (API / automation)</summary><pre style="margin-top:8px;white-space:pre-wrap;font-size:12px;color:#cbd5e1;line-height:1.7">'+esc(apiCurl)+'</pre></details>';
    html += '<p class="ins-note">Checked: HTTPS, domain/typosquat, URL tricks, DNS, domain age (RDAP), redirects, HTTP response, and TLS certificate. This is a local signal-based check and cannot guarantee a website is safe or malicious.</p>';
    return {html:html, tone:tone};
  }

  function extractFirstURL(text) {
    var t = String(text || '').trim();
    if (!t) return '';
    var m = t.match(/https?:\/\/[^\s"'<>]+/i);
    if (m && m[0]) return m[0].replace(/[),.;\]]+$/, '');
    if (/^[a-z0-9.-]+\.[a-z]{2,}(\/.*)?$/i.test(t)) return t;
    var m2 = t.match(/\b([a-z0-9.-]+\.[a-z]{2,}(?:\/[^\s"'<>]*)?)/i);
    if (m2 && m2[1]) return m2[1].replace(/[),.;\]]+$/, '');
    return '';
  }

  function loadUrlCheckHistory() {
    try { return JSON.parse(localStorage.getItem('sift_urlcheck_history') || '[]') || []; } catch (_) { return []; }
  }
  function saveUrlCheckHistory(item) {
    try {
      var list = loadUrlCheckHistory();
      list.unshift(item);
      var out = [];
      var seen = {};
      for (var i=0;i<list.length;i++) {
        var k = String((list[i]&&list[i].url)||'') + '|' + String((list[i]&&list[i].verdict)||'');
        if (seen[k]) continue; seen[k]=true; out.push(list[i]); if (out.length>=5) break;
      }
      localStorage.setItem('sift_urlcheck_history', JSON.stringify(out));
    } catch (_) {}
  }
  function renderUrlCheckHistory() {
    var el = document.getElementById('urlCheckHistory');
    if (!el) return;
    var list = loadUrlCheckHistory();
    if (!list.length) { el.innerHTML = '<div class="ins-note">No recent checks yet.</div>'; return; }
    el.innerHTML = '<ul class="ins-notes">' + list.map(function(it){
      var v = it.verdict || '—';
      var tone = v==='SAFE'?'good':(v==='CAUTION'?'warn':(v==='RISKY'||v==='INVALID'?'bad':'muted'));
      return '<li>'+badge(v,tone).__html+' <code>'+esc(it.url||'')+'</code> <span style="color:#94a3b8">(' + esc(String(it.score!=null?it.score:0)) + '/100)</span></li>';
    }).join('') + '</ul>';
  }

  async function doURLCheck() {
    var inp = document.getElementById('urlCheckInput');
    var raw = inp ? String(inp.value||'').trim() : '';
    var url = extractFirstURL(raw);
    if (!url) { setText('urlCheckOut', 'Enter a URL or paste a message that contains a link.', 'warn'); return; }
    if (inp && url !== raw) inp.value = url;
    setOut('urlCheckOut', 'Checking URL safety signals…');
    try {
      var d = await api('/api/insights/url-check', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({url:url}) });
      if (!d) throw new Error('empty response');
      if (d.ok === false && d.verdict !== 'INVALID') throw new Error(d.error || 'url check failed');
      window.__urlCheckLast = d;
      saveUrlCheckHistory({url: d.normalized_url || url, verdict: d.verdict || '—', score: d.risk_score || 0, at: d.checked_at || ''});
      renderUrlCheckHistory();
      var r = renderUrlCheck(d);
      var quickActions = '<div style="margin-top:10px;display:flex;gap:8px;flex-wrap:wrap">' +
        '<button class="btn btn-ghost btn-sm" id="btnUrlCheckUse360" type="button">Use this URL in 360° Audit</button>' +
        '<button class="btn btn-ghost btn-sm" id="btnUrlCheckUsePentest" type="button">Use this URL in Pentest</button>' +
      '</div>';
      var lvlHtml = '';
      try { if (window.__siftEvidenceLevel) { var lv=window.__siftEvidenceLevel(); lvlHtml = '<div style="margin-top:8px;font-size:12px;color:#94a3b8">Trust Evidence Level: <strong style="color:#fde68a">Level '+lv.level+'/'+lv.max+'</strong> (build Executive Snapshot for full picture)</div>'; } } catch(_){}
      setOut('urlCheckOut', r.html + quickActions + lvlHtml, r.tone === 'ok' ? 'ok' : (r.tone === 'warn' ? 'warn' : 'err'));
      var copySummaryBtn = document.getElementById('btnUrlCheckCopySummary');
      if (copySummaryBtn) copySummaryBtn.addEventListener('click', function(){
        var rep = window.__urlCheckLast || d;
        var txt = 'URL Safety Check\nVerdict: ' + (rep.verdict||'') + ' (' + (rep.risk_level||'') + ', score ' + (rep.risk_score||0) + '/100)\nURL: ' + (rep.normalized_url||'') + (rep.final_url && rep.final_url!==rep.normalized_url ? '\nFinal URL: '+rep.final_url : '') + '\n\n' + (rep.simple_summary||rep.summary||'') + '\n\nWhat to do now: ' + (rep.verdict==='RISKY' ? 'Do not enter password/code/card details. Open the official website manually.' : (rep.verdict==='CAUTION' ? 'Check domain spelling and sender before trusting it.' : 'No strong phishing signs found. For important accounts, open the site manually.'));
        copyText(txt, copySummaryBtn, 'Copied');
      });
      var copyWarnBtn = document.getElementById('btnUrlCheckCopyWarning');
      if (copyWarnBtn) copyWarnBtn.addEventListener('click', function(){
        var r = window.__urlCheckLast || d;
        var brand = r.impersonated_brand ? (' It may be pretending to be ' + r.impersonated_brand + '.') : '';
        var official = r.official_domain ? (' Official domain: ' + r.official_domain + '.') : '';
        var msg = ((r.verdict||'') === 'RISKY' || (r.verdict||'') === 'CAUTION')
          ? ('Warning: this link looks suspicious (' + (r.verdict||'') + ', score ' + String(r.risk_score||0) + '/100). Do not enter passwords or codes. Link: ' + (r.normalized_url||'') + '.' + brand + official + ' Open the official website manually instead.')
          : ('Sift URL check: ' + (r.verdict||'') + ' (score ' + String(r.risk_score||0) + '/100). Link: ' + (r.normalized_url||'') + '. ' + (r.simple_summary || r.summary || ''));
        copyText(msg, copyWarnBtn, 'Copied');
      });
      var copyBtn = document.getElementById('btnUrlCheckCopy');
      if (copyBtn) copyBtn.addEventListener('click', function(){ copyText(JSON.stringify(window.__urlCheckLast||d, null, 2), copyBtn, 'Copied'); });
      var use360 = document.getElementById('btnUrlCheckUse360');
      if (use360) use360.addEventListener('click', function(){
        var rep = window.__urlCheckLast || d; var u = rep.normalized_url || rep.final_url || '';
        var inp = document.getElementById('a360Target'); if (inp && u) inp.value = u;
        if (typeof showView === 'function') showView('viewOverview');
        setTimeout(function(){ var el=document.getElementById('audit360Hero'); if(el) el.scrollIntoView({behavior:'smooth',block:'start'}); },120);
      });
      var usePent = document.getElementById('btnUrlCheckUsePentest');
      if (usePent) usePent.addEventListener('click', function(){
        var rep = window.__urlCheckLast || d; var u = rep.normalized_url || rep.final_url || '';
        var inp = document.getElementById('pentestTarget'); if (inp && u) inp.value = u;
        if (typeof showView === 'function') showView('viewOverview');
        setTimeout(function(){ var el=document.getElementById('pentestSection'); if(el) el.scrollIntoView({behavior:'smooth',block:'start'}); },120);
      });
      var dlBtn = document.getElementById('btnUrlCheckDownload');
      if (dlBtn) dlBtn.addEventListener('click', function(){
        try {
          var blob = new Blob([JSON.stringify(window.__urlCheckLast||d, null, 2)], {type:'application/json'});
          var a = document.createElement('a');
          var host = (d.host || 'url-check').replace(/[^a-z0-9.-]/gi,'_');
          a.href = URL.createObjectURL(blob); a.download = 'url-safety-'+host+'.json';
          document.body.appendChild(a); a.click(); a.remove();
          setTimeout(function(){ URL.revokeObjectURL(a.href); }, 1000);
        } catch (_) {}
      });
      var dlHtml = document.getElementById('btnUrlCheckDownloadHtml');
      if (dlHtml) dlHtml.addEventListener('click', function(){
        try {
          var rep = window.__urlCheckLast || d;
          var host = (rep.host || 'url-check').replace(/[^a-z0-9.-]/gi,'_');
          var rows = (rep.checks||[]).map(function(c){ return '<tr><td>'+esc(c.name||'')+'</td><td>'+esc(c.status||'')+'</td><td>'+esc(c.detail||'')+'</td></tr>'; }).join('');
          var recs = (rep.recommendations||[]).map(function(x){ return '<li>'+esc(x)+'</li>'; }).join('');
          var verdict = String(rep.verdict||'UNKNOWN');
          var vcol = verdict==='RISKY' ? '#dc2626' : verdict==='CAUTION' ? '#d97706' : verdict==='SAFE' ? '#16a34a' : '#64748b';
          var vbg = verdict==='RISKY' ? '#fef2f2' : verdict==='CAUTION' ? '#fffbeb' : verdict==='SAFE' ? '#f0fdf4' : '#f8fafc';
          var html = '<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'+
            '<title>Sift URL Safety Report</title>'+
            '<style>'+
            'body{font-family:ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,Arial,sans-serif;max-width:980px;margin:0 auto;padding:24px;color:#0f172a;background:#f8fafc;line-height:1.55}'+
            '.hero{background:linear-gradient(135deg,#0f172a,#1e293b);color:#fff;border-radius:18px;padding:24px 24px 20px;margin-bottom:18px;box-shadow:0 10px 30px rgba(15,23,42,.12)}'+
            '.brand{font-size:13px;letter-spacing:.08em;text-transform:uppercase;color:#93c5fd;font-weight:700}'+
            'h1{margin:6px 0 6px;font-size:28px;line-height:1.2} .sub{color:#cbd5e1;font-size:14px}'+
            '.grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin:16px 0}'+
            '.card{background:#fff;border:1px solid #e2e8f0;border-radius:14px;padding:14px;box-shadow:0 1px 2px rgba(15,23,42,.04)}'+
            '.k{font-size:11px;color:#64748b;text-transform:uppercase;letter-spacing:.06em;margin-bottom:6px;font-weight:700}'+
            '.v{font-size:14px;font-weight:600;word-break:break-word}'+
            '.verdict{display:inline-block;padding:6px 12px;border-radius:999px;font-weight:800;font-size:14px;background:'+vbg+';color:'+vcol+';border:1px solid '+vcol+'33}'+
            '.box{background:#fff;border:1px solid #e2e8f0;border-radius:14px;padding:16px;margin:14px 0}'+
            'h2{font-size:16px;margin:0 0 10px} table{border-collapse:collapse;width:100%;background:#fff;border:1px solid #e2e8f0;border-radius:12px;overflow:hidden}'+
            'td,th{border-bottom:1px solid #e2e8f0;padding:10px 10px;vertical-align:top;font-size:13px} th{background:#f8fafc;text-align:left;color:#334155} tr:last-child td{border-bottom:none}'+
            '.pill{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700} .p-pass{background:#ecfdf5;color:#166534} .p-warn{background:#fffbeb;color:#92400e} .p-fail{background:#fef2f2;color:#991b1b} .p-info{background:#eff6ff;color:#1d4ed8}'+
            'ul{margin:8px 0 0 18px;padding:0} li{margin:6px 0} .muted{color:#64748b;font-size:12px;margin-top:16px} code{background:#f1f5f9;padding:2px 6px;border-radius:6px}'+
            '@media (max-width:800px){.grid{grid-template-columns:repeat(2,minmax(0,1fr));}} @media (max-width:520px){.grid{grid-template-columns:1fr;} body{padding:14px;}}'+
            '</style></head><body>'+
            '<div class="hero"><div class="brand">Sift</div><h1>URL Safety Report</h1><div class="sub">Local signal-based anti-phishing check (not a guarantee).</div></div>'+
            '<div class="grid">'+
              '<div class="card"><div class="k">Verdict</div><div class="v"><span class="verdict">'+esc(verdict)+'</span></div></div>'+
              '<div class="card"><div class="k">Risk score</div><div class="v">'+esc(String(rep.risk_score||0))+'/100 ('+esc(rep.risk_level||'')+')</div></div>'+
              '<div class="card"><div class="k">Checked at</div><div class="v">'+esc(rep.checked_at||'')+'</div></div>'+
              '<div class="card"><div class="k">Host</div><div class="v"><code>'+esc(rep.host||'')+'</code></div></div>'+
            '</div>'+
            '<div class="box"><h2>Checked URL</h2><div class="v"><code>'+esc(rep.normalized_url||'')+'</code></div>'+
            (rep.final_url?'<div style="margin-top:8px"><span class="k">Final URL</span><div class="v"><code>'+esc(rep.final_url)+'</code></div></div>':'')+
            '</div>'+
            '<div class="box"><h2>Summary</h2><p style="margin:0 0 8px">'+esc(rep.summary||'')+'</p><p style="margin:0"><strong>Simple explanation:</strong> '+esc(rep.simple_summary||'')+'</p></div>'+
            ((rep.impersonated_brand||rep.official_domain)?'<div class="box" style="border-color:#fde68a;background:#fffbeb"><h2>Possible impersonation</h2><p style="margin:0">This link may look related to <strong>'+esc(rep.impersonated_brand||'a known brand')+'</strong>.'+(rep.official_domain?' Official domain: <code>'+esc(rep.official_domain)+'</code>.':'')+' The checked domain is <code>'+esc(rep.host||'')+'</code>.</p></div>':'')+
            '<div class="box"><h2>Checks</h2><table><thead><tr><th>Check</th><th>Status</th><th>Detail</th></tr></thead><tbody>'+((rep.checks||[]).map(function(c){ var st=String(c.status||'').toLowerCase(); var cls=st==='pass'?'p-pass':st==='warn'?'p-warn':st==='fail'?'p-fail':'p-info'; return '<tr><td>'+esc(c.name||'')+'</td><td><span class="pill '+cls+'">'+esc(c.status||'')+'</span></td><td>'+esc(c.detail||'')+'</td></tr>'; }).join(''))+'</tbody></table></div>'+
            (recs?'<div class="box"><h2>Recommendations</h2><ul>'+recs+'</ul></div>':'')+
            '<p class="muted">Sift URL Safety Report • Local signal-based anti-phishing check. No guarantee of safety or maliciousness.</p>'+
            '</body></html>';
          var blob = new Blob([html], {type:'text/html'});
          var a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = 'url-safety-'+host+'.html';
          document.body.appendChild(a); a.click(); a.remove(); setTimeout(function(){ URL.revokeObjectURL(a.href); }, 1000);
        } catch (_) {}
      });

      var signBtn = document.getElementById('btnUrlCheckSign');
      if (signBtn) signBtn.addEventListener('click', async function(){
        var out = document.getElementById('urlVerdictOut');
        if (out) out.innerHTML = '<div class="ins-note">Signing verdict…</div>';
        try {
          var sd = await api('/api/insights/url-check/sign', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({result: window.__urlCheckLast || d}) });
          if (!sd || sd.ok === false) throw new Error((sd && sd.error) || 'sign failed');
          window.__urlSignedVerdict = sd.signed_verdict;
          var v = sd.signed_verdict || {};
          var jsonText = JSON.stringify(v, null, 2);
          var verifyPayload = encodeURIComponent(btoa(unescape(encodeURIComponent(jsonText))));
          var verifyLink = (sd.verify_id || v.verdict_id)
            ? (location.origin + '/verify?urlverdict_id=' + encodeURIComponent(sd.verify_id || v.verdict_id))
            : (location.origin + '/verify?urlverdict=' + verifyPayload);
          if (out) out.innerHTML = '<div style="padding:12px;border:1px solid rgba(34,197,94,.25);border-radius:12px;background:rgba(34,197,94,.06)">' +
            '<div style="font-weight:800;color:#e5e7eb">Signed verdict created</div>' +
            '<div style="font-size:12px;color:#94a3b8;margin-top:6px">Verdict ID: <code>'+esc(v.verdict_id||'')+'</code></div>' +
            '<div style="margin-top:8px;display:flex;gap:8px;flex-wrap:wrap">' +
            '<button class="btn btn-ghost btn-sm" id="btnCopySignedVerdict" type="button">Copy signed JSON</button>' +
            '<button class="btn btn-ghost btn-sm" id="btnCopyVerdictLink" type="button">Copy verify link</button>' +
            '<a class="btn btn-ghost btn-sm" href="'+esc(verifyLink)+'" target="_blank" rel="noopener">Open verify link</a>' +
            '</div>' +
            '<div style="margin-top:10px;display:flex;gap:14px;align-items:flex-start;flex-wrap:wrap">' +
              '<canvas id="urlVerdictQr" width="140" height="140" style="background:#fff;border-radius:10px;padding:6px"></canvas>' +
              '<div style="font-size:12px;color:#94a3b8;max-width:420px;line-height:1.7">Scan to verify this verdict on another device. If someone edits the verdict (for example changes RISKY to SAFE), verification will fail.</div>' +
            '</div>' +
            '<div style="margin-top:8px;font-size:12px;color:#94a3b8">Anyone can verify this signed verdict. If it is changed, verification fails.</div>' +
          '</div>';
          var copySV = document.getElementById('btnCopySignedVerdict');
          if (copySV) copySV.addEventListener('click', function(){ copyText(jsonText, copySV, 'Copied'); });
          var copyVL = document.getElementById('btnCopyVerdictLink');
          if (copyVL) copyVL.addEventListener('click', function(){ copyText(verifyLink, copyVL, 'Copied'); });
          try {
            var c = document.getElementById('urlVerdictQr');
            if (c && window.SiftQRCode && typeof window.SiftQRCode.drawToCanvas === 'function') {
              window.SiftQRCode.drawToCanvas(c, verifyLink, { ecLevel: 'M', margin: 4, dark: '#111827', light: '#ffffff' });
            }
          } catch (_) {}
        } catch (e) {
          if (out) out.innerHTML = '<div class="ins-note err">Sign error: '+esc(e && e.message ? e.message : String(e))+'</div>';
        }
      });

      var verifyVBtn = document.getElementById('btnUrlCheckVerifyVerdict');
      if (verifyVBtn) verifyVBtn.addEventListener('click', async function(){
        var out = document.getElementById('urlVerdictOut');
        var v = window.__urlSignedVerdict;
        if (!v) { if (out) out.innerHTML = '<div class="ins-note warn">Sign a verdict first.</div>'; return; }
        if (out) out.innerHTML = '<div class="ins-note">Verifying signed verdict…</div>';
        try {
          var vr = await api('/api/insights/url-check/verify', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(v) });
          var ok = !!(vr && vr.ok);
          if (out) out.innerHTML = '<div style="padding:12px;border:1px solid '+(ok?'rgba(34,197,94,.35)':'rgba(239,68,68,.35)')+';border-radius:12px;background:'+(ok?'rgba(34,197,94,.06)':'rgba(239,68,68,.06)')+'">' +
            '<div style="font-weight:900;color:'+(ok?'#86efac':'#fca5a5')+'">'+(ok?'VERIFIED':'NOT VERIFIED')+'</div>' +
            '<div style="font-size:13px;color:#cbd5e1;margin-top:6px">'+esc(ok ? 'Signature is valid. This verdict was not modified.' : ((vr && vr.errors && vr.errors[0]) || 'Verification failed.'))+'</div>' +
          '</div>';
        } catch (e) {
          if (out) out.innerHTML = '<div class="ins-note err">Verify error: '+esc(e && e.message ? e.message : String(e))+'</div>';
        }
      });
    } catch (e) {
      if (e && e.message === 'locked') return;
      setText('urlCheckOut', 'Error: ' + (e && e.message ? e.message : String(e)), 'err');
    }
  }

  async function doTwinCompare360() {
    setOut('twinSimOut', 'Comparing prediction with latest 360° measured result…');
    try {
      var report = window.__audit360LastReport || null;
      if (!report) throw new Error('No 360° audit report found in this dashboard session. Run Sift 360° first, then compare.');
      var model = window.__twinLastModel || null;
      if (!model) {
        // try fit from latest run
        var d = await api('/api/history');
        var hist = Array.isArray(d) ? d : (d && d.history ? d.history : (S && S.history ? S.history : []));
        if (hist && hist.length) {
          var rep = historyToReport(hist[hist.length - 1]);
          var fit = await api('/api/insights/twin/fit', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({report: rep}) });
          if (fit && fit.model) { model = fit.model; window.__twinLastModel = model; }
        }
      }
      var cap = model ? (getCap(model) || {}) : {};
      var predictedSafe = (cap.sustainable_rps != null ? cap.sustainable_rps : cap.SustainableRPS);
      var interval = cap.sustainable_interval || cap.SustainableInterval || cap.interval || cap.Interval;
      var lowB = interval && (interval.low != null ? interval.low : interval.Low);
      var highB = interval && (interval.high != null ? interval.high : interval.High);

      var measuredBreakUsers = report.breaking_point_users || 0;
      var measuredMaxSafeRps = report.max_safe_rps || 0;
      var measuredPeakRps = report.max_observed_rps || 0;
      var measuredPeakUsers = report.max_observed_users || 0;
      var reached = !!report.breaking_point_reached;
      var blocked = !!report.capacity_blocked;
      var limited = !!report.capacity_measurement_limited;

      var measuredText = '';
      if (blocked) measuredText = 'Capacity measurement blocked by target access control (HTTP ' + (report.blocked_status||'') + '). No breaking point claimed.';
      else if (limited) measuredText = 'Capacity measurement limited. Peak observed: ' + num(measuredPeakRps) + ' RPS, peak users: ' + num(measuredPeakUsers) + ', peak p99: ' + num(report.peak_p99_ms) + ' ms, peak error: ' + pct(report.peak_error_rate_pct||0) + '.';
      else if (reached) measuredText = 'Measured breaking point reached at ~' + num(measuredBreakUsers) + ' users. Max safe RPS (measured): ' + num(measuredMaxSafeRps) + '. Peak observed RPS: ' + num(measuredPeakRps) + '.';
      else measuredText = 'Breaking point not reached within test limits. Peak observed: ' + num(measuredPeakRps) + ' RPS at ~' + num(measuredPeakUsers) + ' users. Max safe RPS (measured): ' + num(measuredMaxSafeRps) + '.';

      var gapText = '—';
      if (!blocked && predictedSafe != null && measuredMaxSafeRps > 0) {
        var diff = ((predictedSafe - measuredMaxSafeRps) / measuredMaxSafeRps) * 100;
        gapText = (diff >= 0 ? '+' : '') + num(diff) + '% (predicted vs measured safe RPS)';
      } else if (!model) {
        gapText = 'Prediction unavailable (no fitted model). Run "Predict from latest load test" first.';
      } else if (predictedSafe == null) {
        gapText = 'Prediction unavailable (insufficient model evidence).';
      } else {
        gapText = 'Measured safe RPS unavailable for direct comparison.';
      }

      var html = '<div class="ins-subtitle">Predicted vs Measured (360° audit)</div>';
      html += '<div style="padding:12px;border:1px solid rgba(99,102,241,.25);border-radius:12px;background:rgba(79,70,229,.08);margin-bottom:10px">' +
        '<div style="font-size:12px;color:#94a3b8;text-transform:uppercase;letter-spacing:.06em">Plain answer</div>' +
        '<div style="font-size:16px;font-weight:800;margin-top:6px;color:#e5e7eb;line-height:1.6">' + esc(measuredText) + '</div>' +
        '<div style="font-size:13px;color:#cbd5e1;margin-top:8px">Predicted safe load (model): <strong>' + (predictedSafe != null ? ('~' + num(predictedSafe) + ' RPS') : 'INSUFFICIENT DATA') + '</strong>' +
        ((lowB != null && highB != null) ? (' (range ' + num(lowB) + ' – ' + num(highB) + ' RPS)') : '') + '.</div>' +
        '<div style="font-size:12px;color:#94a3b8;margin-top:6px">Gap: ' + esc(gapText) + '</div>' +
      '</div>';
      html += '<table class="ins-table"><thead><tr><th>Source</th><th>Metric</th><th>Value</th></tr></thead><tbody>' +
        '<tr><td>Prediction (model)</td><td>Estimated safe RPS</td><td>' + esc(predictedSafe != null ? num(predictedSafe) : 'INSUFFICIENT_DATA') + '</td></tr>' +
        '<tr><td>Measured (360°)</td><td>Max safe RPS</td><td>' + esc(measuredMaxSafeRps > 0 ? num(measuredMaxSafeRps) : '—') + '</td></tr>' +
        '<tr><td>Measured (360°)</td><td>Peak observed RPS</td><td>' + esc(measuredPeakRps > 0 ? num(measuredPeakRps) : '—') + '</td></tr>' +
        '<tr><td>Measured (360°)</td><td>Breaking point users</td><td>' + esc((reached && measuredBreakUsers>0) ? String(measuredBreakUsers) : (measuredBreakUsers>0 ? String(measuredBreakUsers)+' (not confirmed reached)' : 'Not reached / unavailable')) + '</td></tr>' +
        '<tr><td>Measured (360°)</td><td>Peak p99 / error</td><td>' + esc((report.peak_p99_ms?num(report.peak_p99_ms)+' ms':'—') + ' / ' + ((report.peak_error_rate_pct!=null)?pct(report.peak_error_rate_pct):'—')) + '</td></tr>' +
      '</tbody></table>';
      html += '<p class="ins-note">Measured values come from the 360° audit evidence. Predicted values are model-based estimates. A difference is expected; use measured breaking point for go/no-go decisions.</p>';
      html += '<div style="margin-top:10px;display:flex;gap:8px;flex-wrap:wrap"><button class="btn btn-ghost btn-sm" id="btnTwinGo360b" type="button">Open 360° Audit</button><button class="btn btn-ghost btn-sm" id="btnTwinGoRunb" type="button">Open Run (load test)</button></div>';
      setOut('twinSimOut', html, 'ok');
      bind('btnTwinGo360b', function(){ if(typeof showView==='function') showView('viewOverview'); setTimeout(function(){ var el=document.getElementById('audit360Hero'); if(el) el.scrollIntoView({behavior:'smooth',block:'start'}); }, 120); });
      bind('btnTwinGoRunb', function(){ if(typeof showView==='function') showView('viewOverview'); setTimeout(function(){ var el=document.getElementById('btnRunAgain')||document.getElementById('targetUrl'); if(el) el.scrollIntoView({behavior:'smooth',block:'center'}); }, 120); });
    } catch (e) {
      if (e && e.message === 'locked') return;
      setText('twinSimOut', 'Error: ' + (e && e.message ? e.message : String(e)), 'err');
    }
  }

  async function doTwinPredictLatest() {
    setOut('twinFitOut', 'Loading latest load test and building prediction…');
    setOut('twinSimOut', '');
    try {
      var d = await api('/api/history');
      var hist = Array.isArray(d) ? d : (d && d.history ? d.history : (S && S.history ? S.history : []));
      if (!hist || !hist.length) throw new Error('no completed runs found in history. Run a load test first.');
      var latest = hist[hist.length - 1];
      var rep = historyToReport(latest);
      var ta = document.getElementById('twinReportJson');
      if (ta) ta.value = JSON.stringify(rep, null, 2);
      var tp = parseFloat((document.getElementById('twinTargetP99') || {}).value || '0');
      var payload = { report: rep };
      if (isFinite(tp) && tp > 0) payload.target_p99_ms = tp;
      var fit = await api('/api/insights/twin/fit', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) });
      if (!fit || fit.ok === false) throw new Error((fit && fit.error) || 'fit failed');
      var m = fit.model || {};
      window.__twinLastModel = m;
      window.__twinLastReport = rep;
      var modelTa = document.getElementById('twinModelJson');
      if (modelTa) modelTa.value = JSON.stringify(m, null, 2);

      var cap = getCap(m) || {};
      var observed = (cap.observed_rps != null ? cap.observed_rps : cap.ObservedRPS);
      if (observed == null) observed = rep.rps || 0;
      var sustainable = (cap.sustainable_rps != null ? cap.sustainable_rps : cap.SustainableRPS);
      var interval = cap.sustainable_interval || cap.SustainableInterval || cap.interval || cap.Interval;
      var lowB = interval && (interval.low != null ? interval.low : interval.Low);
      var highB = interval && (interval.high != null ? interval.high : interval.High);
      var fitHtml = '<div class="ins-subtitle">Prediction from latest load test (model-based estimate)</div>' +
        '<div style="padding:12px;border:1px solid rgba(34,197,94,.25);border-radius:12px;background:rgba(34,197,94,.06);margin-bottom:10px">' +
        '<div style="font-size:12px;color:#94a3b8;text-transform:uppercase;letter-spacing:.06em">Quick answer</div>' +
        '<div style="font-size:20px;font-weight:900;margin-top:6px;color:#e5e7eb">' + (sustainable != null ? ('Estimated safe load: ~' + num(sustainable) + ' RPS') : 'Safe load: insufficient data') + '</div>' +
        '<div style="font-size:13px;color:#cbd5e1;margin-top:6px;line-height:1.6">' +
          'Measured load: <strong>' + num(observed) + ' RPS</strong>. ' +
          ((lowB != null && highB != null) ? ('Estimated sustainable range: <strong>' + num(lowB) + ' – ' + num(highB) + ' RPS</strong>. ') : '') +
          'This is an estimate from measured evidence, not a guarantee.' +
        '</div></div>' +
        '<div class="ins-subtitle" style="margin-top:10px">Capacity (observed vs sustainable)</div>' + renderCapacity(m) +
        '<div class="ins-subtitle" style="margin-top:10px">Confidence (evidence-based)</div>' + renderConfidence(m) +
        '<div class="ins-subtitle" style="margin-top:10px">Model metadata</div>' + renderModelMeta(m, null);
      setOut('twinFitOut', fitHtml, 'ok');

      // auto compare best/likely/worst
      setOut('twinSimOut', 'Running failure-scenario prediction (best/likely/worst)…');
      var names = ['best', 'likely', 'worst'];
      var results = [];
      for (var i = 0; i < names.length; i++) {
        var sp = { model: m, scenario: names[i], iterations: 200, seed: 42 };
        var sim = await api('/api/insights/twin/simulate', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(sp) });
        if (!sim || (sim.ok === false && !sim.result)) throw new Error((sim && sim.error) || ('simulation failed: ' + names[i]));
        results.push({ name: names[i], result: sim.result || {} });
      }
      window.__twinLastPresetCompare = results;
      var rows = results.map(function (r) {
        var sum = r.result.summary || {};
        var sc = r.result.scenario || {};
        var errBand = sum.error_rate_pct || sum.ErrorRatePct || {};
        var p99Band = sum.p99_ms || sum.P99MS || {};
        var risk = sum.risk_level || sum.RiskLevel || '—';
        var sat = (sum.saturation_probability != null ? sum.saturation_probability : sum.SaturationProbability) || 0;
        var breach = (sum.sla_probability_breach != null ? sum.sla_probability_breach : sum.SLABreachProbability) || 0;
        var target = sc.target_rps ? (num(sc.target_rps) + ' rps') : (sc.target_users ? (num(sc.target_users) + ' users') : '—');
        return '<tr><td>' + esc(r.name) + '</td><td>' + esc(target) + '</td><td>' + num(p99Band.p95 != null ? p99Band.p95 : p99Band.P95) + ' ms</td><td>' + pct((errBand.p95 != null ? errBand.p95 : errBand.P95) || 0) + '</td><td>' + pct(sat * 100) + '</td><td>' + pct(breach * 100) + '</td><td>' + badge(risk, risk === 'high' ? 'bad' : (risk === 'elevated' ? 'warn' : (risk === 'low' ? 'good' : 'muted'))).__html + '</td></tr>';
      }).join('');
      var worst = results[2] && results[2].result && results[2].result.summary || {};
      var worstSat = ((worst.saturation_probability != null ? worst.saturation_probability : worst.SaturationProbability) || 0) * 100;
      var worstP99 = (worst.p99_ms && (worst.p99_ms.p95 != null ? worst.p99_ms.p95 : worst.p99_ms.P95)) || 0;
      var worstErr = (worst.error_rate_pct && (worst.error_rate_pct.p95 != null ? worst.error_rate_pct.p95 : worst.error_rate_pct.P95)) || 0;
      var html = '<div class="ins-subtitle">Failure prediction (best / likely / worst)</div>';
      html += '<div style="padding:12px;border:1px solid rgba(245,158,11,.25);border-radius:12px;background:rgba(245,158,11,.06);margin-bottom:10px">' +
        '<div style="font-size:12px;color:#94a3b8;text-transform:uppercase;letter-spacing:.06em">Simple answer</div>' +
        '<div style="font-size:16px;font-weight:800;margin-top:6px;color:#e5e7eb">' +
          (sustainable != null ? ('Estimated safe limit: ~' + num(sustainable) + ' RPS. ') : '') +
          'If traffic grows, worst-case estimate shows p99 ~' + num(worstP99) + ' ms, error ~' + pct(worstErr) + ', saturation probability ~' + pct(worstSat) + '.' +
        '</div>' +
        '<div style="font-size:12px;color:#94a3b8;margin-top:6px">Above this range the system may slow down, freeze, or return errors (estimate). Validate with a real load test before production decisions.</div>' +
      '</div>';
      html += '<table class="ins-table"><thead><tr><th>Scenario</th><th>Target load</th><th>p99 (bad-case draw)</th><th>Error % (bad-case)</th><th>Saturation probability</th><th>SLA breach probability</th><th>Risk</th></tr></thead><tbody>' + rows + '</tbody></table>';
      var recP99 = (likelyP99 && likelyP99>0) ? Math.round(likelyP99*1.5) : null;
      var recErr = (likelyErr!=null) ? Math.max(2, +(likelyErr*2).toFixed(2)) : 2;
      var recRps = (sustainable!=null && sustainable>0) ? Math.round(sustainable) : null;
      html += '<div style="margin-top:10px;padding:10px 12px;border:1px solid rgba(56,189,248,.22);border-radius:10px;background:rgba(56,189,248,.05)">' +
        '<div style="font-size:12px;color:#94a3b8;text-transform:uppercase;letter-spacing:.06em">Recommended monitoring alerts (starting point)</div>' +
        '<div style="font-size:12px;color:#94a3b8;margin-top:6px">Simple meaning: if numbers go above these limits, your system may be getting overloaded.</div>' +
        '<div style="font-size:13px;color:#e5e7eb;margin-top:6px;line-height:1.7">' +
        (recRps!=null ? ('• Alert when sustained traffic exceeds <strong>~'+num(recRps)+' RPS</strong>.<br>') : '') +
        (recP99!=null ? ('• Alert when p99 latency exceeds <strong>~'+num(recP99)+' ms</strong>.<br>') : '') +
        '• Alert when error rate exceeds <strong>~'+pct(recErr)+'</strong>.<br>' +
        '• If alerts fire, scale/check DB/cache and re-run load test. (Estimates, not guarantees.)' +
        '</div></div>';
      var prom = [];
      prom.push('# Sift Digital Twin alert starting points (estimates, validate before production)');
      if (recRps!=null) prom.push('- alert: SiftTrafficAboveSafeRPS\n  expr: app_rps > '+recRps+'\n  for: 5m\n  labels: {severity: "warning"}\n  annotations: {summary: "Traffic above estimated safe RPS ('+recRps+')"}');
      if (recP99!=null) prom.push('- alert: SiftLatencyP99High\n  expr: histogram_quantile(0.99, rate(http_request_duration_seconds_bucket[5m])) > '+(recP99/1000).toFixed(3)+'\n  for: 5m\n  labels: {severity: "warning"}\n  annotations: {summary: "p99 latency above estimated threshold ('+recP99+'ms)"}');
      prom.push('- alert: SiftErrorRateHigh\n  expr: (rate(http_requests_total{status=~"5.."}[5m]) / rate(http_requests_total[5m])) * 100 > '+recErr+'\n  for: 5m\n  labels: {severity: "critical"}\n  annotations: {summary: "Error rate above estimated threshold ('+recErr+'%)"}');
      window.__twinAlertRules = prom.join('\n\n');
      html += '<div style="margin-top:8px;display:flex;gap:8px;flex-wrap:wrap"><button class="btn btn-ghost btn-sm" id="btnCopyTwinAlerts" type="button">Copy alert rules (Prometheus)</button><button class="btn btn-ghost btn-sm" id="btnCopyTwinJSON" type="button">Copy prediction JSON</button></div>';
      html += '<p class="ins-note">Deterministic seeded simulation (seed=42). All values are model estimates, not guarantees.</p>';
      html += '<div style="margin-top:10px;display:flex;gap:8px;flex-wrap:wrap"><button class="btn btn-ghost btn-sm" id="btnTwinGo360" type="button">Open 360° Audit</button><button class="btn btn-ghost btn-sm" id="btnTwinGoRun" type="button">Open Run (load test)</button><button class="btn btn-primary btn-sm" id="btnTwinCompare360Now" type="button">Compare with 360° result</button></div>';
      setOut('twinSimOut', html, 'ok');
      try {
        var rp = document.getElementById('runTwinPrediction');
        if (rp) { rp.style.display='block'; rp.innerHTML = '<div class="ins-subtitle">Auto prediction (Digital Twin)</div>' + fitHtml + html; }
        var compact = '<div style="font-size:12px;color:#94a3b8;text-transform:uppercase;letter-spacing:.06em">Auto capacity prediction (Digital Twin)</div>' +
          '<div style="font-size:16px;font-weight:800;margin-top:6px;color:#e5e7eb">' + (sustainable != null ? ('Estimated safe limit: ~' + num(sustainable) + ' RPS') : 'Safe limit: insufficient data') + '</div>' +
          '<div style="font-size:13px;color:#cbd5e1;margin-top:6px">Worst-case estimate: p99 ~' + num(worstP99) + ' ms, error ~' + pct(worstErr) + ', saturation probability ~' + pct(worstSat) + '.</div>' +
          '<div style="font-size:12px;color:#94a3b8;margin-top:6px">Estimate from latest load-test evidence. Above this range the system may slow down, freeze, or return errors.</div>';
        var a360p = document.getElementById('a360TwinPrediction');
        if (a360p) { a360p.style.display='block'; a360p.innerHTML = compact; }
        var pnote = document.getElementById('pentestCapacityNote');
        if (pnote) { pnote.innerHTML = '<strong>Capacity prediction (from latest load test / Digital Twin):</strong> estimated safe load ~' + (sustainable!=null?Math.round(sustainable):'—') + ' RPS' + (observed!=null?' (measured '+Math.round(observed)+' RPS)':'') + '. Worst-case: p99 ~' + num(worstP99) + ' ms, error ~' + pct(worstErr) + ', saturation ~' + pct(worstSat) + '. <span style="color:#94a3b8">Estimate only — validate with 360° Audit/load test.</span>'; }
      } catch(_){}
      bind('btnTwinGo360', function(){ if(typeof showView==='function') showView('viewOverview'); setTimeout(function(){ var el=document.getElementById('audit360Hero'); if(el) el.scrollIntoView({behavior:'smooth',block:'start'}); }, 120); });
      bind('btnTwinGoRun', function(){ if(typeof showView==='function') showView('viewOverview'); setTimeout(function(){ var el=document.getElementById('btnRunAgain')||document.getElementById('runForm')||document.getElementById('targetUrl'); if(el) el.scrollIntoView({behavior:'smooth',block:'center'}); if(el && el.focus) try{el.focus();}catch(_){} }, 120); });
      bind('btnTwinCompare360Now', doTwinCompare360);
      bind('btnCopyTwinAlerts', function(){ var b=document.getElementById('btnCopyTwinAlerts'); copyText(window.__twinAlertRules||'', b, 'Copied'); });
      bind('btnCopyTwinJSON', function(){ var b=document.getElementById('btnCopyTwinJSON'); copyText(JSON.stringify(window.__twinLastModel||model||{}, null, 2), b, 'Copied'); });
    } catch (e) {
      if (e && e.message === 'locked') return;
      setText('twinFitOut', 'Error: ' + (e && e.message ? e.message : String(e)), 'err');
      setText('twinSimOut', '');
    }
  }

  async function doTwinComparePresets() {
    setOut('twinSimOut', 'Comparing best/likely/worst scenarios…');
    try {
      var model = null;
      try { model = parseJSONFrom('twinModelJson'); } catch (_) { model = window.__twinLastModel || null; }
      if (!model) throw new Error('Model JSON is required (fit a model first or paste twin-model.json)');
      var names = ['best', 'likely', 'worst'];
      var iterations = parseInt((document.getElementById('twinIters') || {}).value || '200', 10) || 200;
      var p95t = parseFloat((document.getElementById('twinP95Thr') || {}).value || '0') || 0;
      var p99t = parseFloat((document.getElementById('twinP99Thr') || {}).value || '0') || 0;
      var errt = parseFloat((document.getElementById('twinErrThr') || {}).value || '0') || 0;
      var thrt = parseFloat((document.getElementById('twinThrRps') || {}).value || '0') || 0;
      var results = [];
      for (var i = 0; i < names.length; i++) {
        var payload = { model: model, scenario: names[i], iterations: iterations, seed: 42 };
        if (p95t > 0) { payload.sla_p95_ms = p95t; payload.p95_ms = p95t; }
        if (p99t > 0) { payload.sla_p99_ms = p99t; payload.p99_ms = p99t; }
        if (errt > 0) payload.max_error_rate_pct = errt;
        if (thrt > 0) payload.min_throughput_rps = thrt;
        var d = await api('/api/insights/twin/simulate', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) });
        if (!d || (d.ok === false && !d.result)) throw new Error((d && d.error) || ('simulation failed: ' + names[i]));
        results.push({ name: names[i], result: d.result || {}, note: d.note || '' });
      }
      window.__twinLastPresetCompare = results;
      var rows = results.map(function (r) {
        var sum = r.result.summary || {};
        var sc = r.result.scenario || {};
        var achieved = sum.achieved_rps || sum.AchievedRPS || {};
        var errBand = sum.error_rate_pct || sum.ErrorRatePct || {};
        var p99Band = sum.p99_ms || sum.P99MS || {};
        var risk = sum.risk_level || sum.RiskLevel || '—';
        var sat = (sum.saturation_probability != null ? sum.saturation_probability : sum.SaturationProbability) || 0;
        var breach = (sum.sla_probability_breach != null ? sum.sla_probability_breach : sum.SLABreachProbability) || 0;
        var target = sc.target_rps ? (num(sc.target_rps) + ' rps') : (sc.target_users ? (num(sc.target_users) + ' users') : '—');
        return '<tr>' +
          '<td>' + esc(r.name) + '</td>' +
          '<td>' + esc((sc.mode || sc.Mode || '—')) + '</td>' +
          '<td>' + esc(target) + '</td>' +
          '<td>' + num(p99Band.p50 != null ? p99Band.p50 : p99Band.P50) + ' ms</td>' +
          '<td>' + num(p99Band.p95 != null ? p99Band.p95 : p99Band.P95) + ' ms</td>' +
          '<td>' + pct((errBand.p95 != null ? errBand.p95 : errBand.P95) || 0) + '</td>' +
          '<td>' + pct(breach * 100) + '</td>' +
          '<td>' + pct(sat * 100) + '</td>' +
          '<td>' + badge(risk, risk === 'high' ? 'bad' : (risk === 'elevated' ? 'warn' : (risk === 'low' ? 'good' : 'muted'))) + '</td>' +
        '</tr>';
      }).join('');
      var summary = results.map(function(r){
        var sum=r.result.summary||{}; var risk=sum.risk_level||sum.RiskLevel||'unknown';
        var breach=((sum.sla_probability_breach!=null?sum.sla_probability_breach:sum.SLABreachProbability)||0)*100;
        var sat=((sum.saturation_probability!=null?sum.saturation_probability:sum.SaturationProbability)||0)*100;
        var label=r.name==='best'?'Best case':(r.name==='likely'?'Likely case':'Worst case');
        return label + ': risk ' + risk + ', SLA breach probability ' + pct(breach) + ', saturation ' + pct(sat) + '.';
      }).join(' ');
      var html = '<div class="ins-subtitle">Best / Likely / Worst comparison (model-based estimate)</div>';
      html += '<p class="ins-note"><strong>Plain summary:</strong> ' + esc(summary) + '</p>';
      var recP99 = (likelyP99 && likelyP99>0) ? Math.round(likelyP99*1.5) : null;
      var recErr = (likelyErr!=null) ? Math.max(2, +(likelyErr*2).toFixed(2)) : 2;
      var recRps = (sustainable!=null && sustainable>0) ? Math.round(sustainable) : null;
      html += '<div style="margin-top:10px;padding:10px 12px;border:1px solid rgba(56,189,248,.22);border-radius:10px;background:rgba(56,189,248,.05)">' +
        '<div style="font-size:12px;color:#94a3b8;text-transform:uppercase;letter-spacing:.06em">Recommended monitoring alerts (starting point)</div>' +
        '<div style="font-size:12px;color:#94a3b8;margin-top:6px">Simple meaning: if numbers go above these limits, your system may be getting overloaded.</div>' +
        '<div style="font-size:13px;color:#e5e7eb;margin-top:6px;line-height:1.7">' +
        (recRps!=null ? ('• Alert when sustained traffic exceeds <strong>~'+num(recRps)+' RPS</strong>.<br>') : '') +
        (recP99!=null ? ('• Alert when p99 latency exceeds <strong>~'+num(recP99)+' ms</strong>.<br>') : '') +
        '• Alert when error rate exceeds <strong>~'+pct(recErr)+'</strong>.<br>' +
        '• If alerts fire, scale/check DB/cache and re-run load test. (Estimates, not guarantees.)' +
        '</div></div>';
      var prom = [];
      prom.push('# Sift Digital Twin alert starting points (estimates, validate before production)');
      if (recRps!=null) prom.push('- alert: SiftTrafficAboveSafeRPS\n  expr: app_rps > '+recRps+'\n  for: 5m\n  labels: {severity: "warning"}\n  annotations: {summary: "Traffic above estimated safe RPS ('+recRps+')"}');
      if (recP99!=null) prom.push('- alert: SiftLatencyP99High\n  expr: histogram_quantile(0.99, rate(http_request_duration_seconds_bucket[5m])) > '+(recP99/1000).toFixed(3)+'\n  for: 5m\n  labels: {severity: "warning"}\n  annotations: {summary: "p99 latency above estimated threshold ('+recP99+'ms)"}');
      prom.push('- alert: SiftErrorRateHigh\n  expr: (rate(http_requests_total{status=~"5.."}[5m]) / rate(http_requests_total[5m])) * 100 > '+recErr+'\n  for: 5m\n  labels: {severity: "critical"}\n  annotations: {summary: "Error rate above estimated threshold ('+recErr+'%)"}');
      window.__twinAlertRules = prom.join('\n\n');
      html += '<div style="margin-top:8px;display:flex;gap:8px;flex-wrap:wrap"><button class="btn btn-ghost btn-sm" id="btnCopyTwinAlerts" type="button">Copy alert rules (Prometheus)</button><button class="btn btn-ghost btn-sm" id="btnCopyTwinJSON" type="button">Copy prediction JSON</button></div>';
      html += '<p class="ins-note">Deterministic seeded simulation (seed=42). All values are model estimates, not guarantees.</p>';
      html += '<table class="ins-table"><thead><tr><th>Scenario</th><th>Mode</th><th>Target load</th><th>Response time p99 (median)</th><th>Response time p99 (bad case)</th><th>Error % (bad case)</th><th>SLA breach probability</th><th>Saturation probability</th><th>Risk</th></tr></thead><tbody>' + rows + '</tbody></table>';
      html += '<details class="ins-details"><summary>Compare JSON</summary><pre>' + esc(JSON.stringify(results, null, 2)) + '</pre></details>';
      setOut('twinSimOut', html, 'ok');
    } catch (e) {
      if (e && e.message === 'locked') return;
      setText('twinSimOut', 'Error: ' + (e && e.message ? e.message : String(e)), 'err');
    }
  }

  function bind(id, fn) {
    try {
      var b = document.getElementById(id);
      if (!b || b.dataset.insWired === '1' || typeof fn !== 'function') return;
      b.addEventListener('click', fn);
      b.dataset.insWired = '1';
    } catch (_) { /* ignore */ }
  }

  async function buildTrustSnapshot() {
    var out = document.getElementById('trustSnapshotOut');
    if (out) out.innerHTML = '<p class="ins-empty">Building snapshot…</p>';
    try {
      var a360 = window.__audit360LastReport || null;
      var pent = null;
      try { pent = await api('/api/pentest/latest'); } catch(_) {}
      var url = window.__urlCheckLast || null;
      if (!url) { try { var h=loadUrlCheckHistory(); url = h && h[0] ? h[0] : null; } catch(_){} }
      var twin = window.__twinLastModel || null;
      var lines = [];
      lines.push('<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:12px">');
      // 360
      lines.push('<div style="padding:12px;border:1px solid rgba(148,163,184,.18);border-radius:12px;background:rgba(255,255,255,.03)">');
      lines.push('<div style="font-size:12px;color:#94a3b8;text-transform:uppercase">360° Audit</div>');
      if (a360) {
        lines.push('<div style="font-size:20px;font-weight:800;margin-top:6px">'+esc(String(a360.risk_level||'—'))+' · '+num(a360.resilience_score)+'/100</div>');
        lines.push('<div style="font-size:12px;color:#cbd5e1;margin-top:6px">'+esc(a360.capacity_summary||'Capacity summary unavailable.')+'</div>');
        if (a360.certificate_id) lines.push('<div style="font-size:12px;color:#94a3b8;margin-top:6px">Certificate: <code>'+esc(a360.certificate_id)+'</code></div>');
      } else {
        lines.push('<div style="font-size:13px;color:#94a3b8;margin-top:8px">No 360° audit report loaded yet.</div>');
      }
      lines.push('</div>');
      // Pentest
      lines.push('<div style="padding:12px;border:1px solid rgba(148,163,184,.18);border-radius:12px;background:rgba(255,255,255,.03)">');
      lines.push('<div style="font-size:12px;color:#94a3b8;text-transform:uppercase">Pentest</div>');
      if (pent && (pent.target || pent.report || pent.score !== undefined)) {
        var p = pent.report || pent;
        var pscore = (p.score!=null?p.score:(p.summary&&p.summary.score));
        var pgrade = (p.grade|| (p.summary&&p.summary.grade) || '—');
        lines.push('<div style="font-size:20px;font-weight:800;margin-top:6px">Score '+esc(String(pscore!=null?pscore:'—'))+'/100 ('+esc(String(pgrade))+')</div>');
        lines.push('<div style="font-size:12px;color:#cbd5e1;margin-top:6px">Target: '+esc(String(p.target||pent.target||'—'))+'</div>');
        lines.push('<div style="font-size:12px;color:#94a3b8;margin-top:6px">Includes security checks; freeze/overload limit comes from Load Test/360°.</div>');
      } else {
        lines.push('<div style="font-size:13px;color:#94a3b8;margin-top:8px">No pentest report found yet.</div>');
      }
      lines.push('</div>');
      // URL safety
      lines.push('<div style="padding:12px;border:1px solid rgba(148,163,184,.18);border-radius:12px;background:rgba(255,255,255,.03)">');
      lines.push('<div style="font-size:12px;color:#94a3b8;text-transform:uppercase">URL Safety</div>');
      if (url) {
        var uv = url.verdict || url.Verdict || '—';
        var us = (url.risk_score!=null?url.risk_score:url.score);
        lines.push('<div style="font-size:20px;font-weight:800;margin-top:6px">'+esc(String(uv))+' ('+esc(String(us!=null?us:'—'))+'/100)</div>');
        lines.push('<div style="font-size:12px;color:#cbd5e1;margin-top:6px">'+esc(String(url.normalized_url||url.url||'—'))+'</div>');
      } else {
        lines.push('<div style="font-size:13px;color:#94a3b8;margin-top:8px">No URL safety check yet.</div>');
      }
      lines.push('</div>');
      // Twin
      lines.push('<div style="padding:12px;border:1px solid rgba(148,163,184,.18);border-radius:12px;background:rgba(255,255,255,.03)">');
      lines.push('<div style="font-size:12px;color:#94a3b8;text-transform:uppercase">Capacity Prediction (Digital Twin)</div>');
      if (twin) {
        var cap = twin.capacity || twin.Capacity || {};
        var safe = (cap.sustainable_rps != null ? cap.sustainable_rps : cap.SustainableRPS);
        var p95 = twin.p95_ms_curve || twin.P95MSCurve || {};
        var ecurve = twin.error_rate_pct_curve || twin.ErrorRatePctCurve || {};
        var k = String(Math.round((twin.fit && (twin.fit.reference_rps||twin.fit.ReferenceRPS)) || 0));
        var worst = ecurve[k] || ecurve[''+(Object.keys(ecurve).pop()||'')] || {};
        var worstP95 = (p95[k] && (p95[k].p95!=null?p95[k].p95:p95[k].P95));
        var worstErr = (worst.p95!=null?worst.p95:worst.P95);
        lines.push('<div style="font-size:20px;font-weight:800;margin-top:6px">'+(safe!=null?('~'+num(safe)+' RPS safe'):'Model ready')+'</div>');
        lines.push('<div style="font-size:12px;color:#cbd5e1;margin-top:6px">Worst-case estimate: p95 '+num(worstP95)+' ms, error '+pct(worstErr)+'%.</div>');
        lines.push('<div style="font-size:12px;color:#94a3b8;margin-top:6px">Estimate only; validate with 360°/load test.</div>');
      } else {
        lines.push('<div style="font-size:13px;color:#94a3b8;margin-top:8px">No prediction yet. Run a load test then predict.</div>');
      }
      lines.push('</div>');
      lines.push('</div>');
      // executive text
      var summary = [];
      if (a360) summary.push('360°: '+(a360.risk_level||'—')+' '+(a360.resilience_score!=null?a360.resilience_score:'—')+'/100.');
      if (pent && (pent.report||pent.score!==undefined)) { var pp=pent.report||pent; summary.push('Pentest: '+(pp.score!=null?pp.score:'—')+'/100.'); }
      if (url) summary.push('URL safety: '+(url.verdict||'—')+' '+((url.risk_score!=null?url.risk_score:url.score)!=null?(url.risk_score!=null?url.risk_score:url.score):'—')+'/100.');
      if (twin) { var cap2=twin.capacity||{}; var safe2=(cap2.sustainable_rps!=null?cap2.sustainable_rps:cap2.SustainableRPS); if(safe2!=null) summary.push('Estimated safe capacity: ~'+Math.round(safe2)+' RPS.'); }
      var verifyCmd = a360 && a360.certificate_id ? ('sift audit360 verify report.json') : '';
      var snap = { generated_at: new Date().toISOString(), tool:'sift', evidence_level: level, evidence_level_max: 20, summary: summary.join(' '), sources: { audit360: a360 ? {target:a360.target_url,risk:a360.risk_level,score:a360.resilience_score,certificate_id:a360.certificate_id,vpmp_signature:a360.vpmp_signature,raw_evidence_hash:a360.raw_evidence_hash,capacity_summary:a360.capacity_summary,verify_command:verifyCmd} : null, pentest: (pent?(pent.report||pent):null), url_safety: url || null, digital_twin: twin ? {sustainable_rps:(twin.capacity&&(twin.capacity.sustainable_rps!=null?twin.capacity.sustainable_rps:twin.capacity.SustainableRPS)), observed_rps:(twin.capacity&&(twin.capacity.observed_rps!=null?twin.capacity.observed_rps:twin.capacity.ObservedRPS)), p99_ms_at_ref:(twin.p99_ms_curve?null:null)} : null } };
      window.__trustSnapshot = snap;
      var gatePreset = 'balanced';
      var gate = null;
      try {
        gate = await api('/api/evidence/gate', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({preset:gatePreset,audit360:a360, pentest:(pent?(pent.report||pent):null), url:url})});
        snap.gate = gate;
      } catch(_){}
      if (gate) {
        lines.push('<div style="margin-top:12px;padding:12px;border:1px solid '+(gate.pass?'rgba(34,197,94,.28)':'rgba(239,68,68,.28)')+';border-radius:12px;background:'+(gate.pass?'rgba(34,197,94,.06)':'rgba(239,68,68,.06)')+'">');
        lines.push('<div style="font-size:12px;color:#94a3b8;text-transform:uppercase;letter-spacing:.06em">Release/Evidence Gate (CI-ready)</div>');
        lines.push('<div style="margin-top:6px;font-size:18px;font-weight:800;color:'+(gate.pass?'#86efac':'#fca5a5')+'">'+(gate.pass?'PASS':'FAIL')+'</div>');
        lines.push('<div style="margin-top:6px;font-size:12px;color:#94a3b8">Preset: <strong>'+esc(gatePreset)+'</strong> &nbsp;|&nbsp; Policy: min score '+gate.policy.min_audit_score+' / max risk '+gate.policy.max_audit_risk+' &nbsp;|&nbsp; disallow risky URL: '+gate.policy.disallow_risky_url+'</div>');
        if (gate.reasons && gate.reasons.length) lines.push('<div style="margin-top:6px;font-size:12px;color:#cbd5e1">Reasons: '+esc(gate.reasons.join(' | '))+'</div>');
        if (gate.checks && gate.checks.length) lines.push('<div style="margin-top:6px;font-size:12px;color:#94a3b8">Checks: '+esc(gate.checks.join(' | '))+'</div>');
        lines.push('<div style="margin-top:8px;font-size:11px;color:#64748b">CI: curl -s -X POST http://127.0.0.1:8787/api/evidence/gate -H "Content-Type: application/json" -d \'{"preset":"'+gatePreset+'","audit360":{...},"pentest":{...},"url":{...}}\'</div>');
        lines.push('<div style="margin-top:6px;font-size:12px;color:#94a3b8">History: GET /api/evidence/gate/history</div>');
        lines.push('</div>');
      }
      lines.push('<div style="margin-top:12px;padding:12px;border:1px solid rgba(56,189,248,.2);border-radius:12px;background:rgba(2,132,199,.06)">');
      lines.push('<div style="font-size:12px;color:#94a3b8;text-transform:uppercase;letter-spacing:.06em">Executive summary</div>');
      lines.push('<div style="margin-top:6px;font-size:14px;color:#e5e7eb;line-height:1.7">'+esc(summary.join(' ') || 'No evidence available yet. Run URL Safety, Pentest, Load Test, and 360° Audit.')+'</div>');
      var checks = [
        ['URL safety checked', !!url],
        ['URL verdict SAFE/CAUTION/RISKY known', !!(url && (url.verdict||url.Verdict))],
        ['Pentest completed', !!pent],
        ['Pentest capacity note present', !!(pent && ((pent.report||pent).capacity_note || (pent.report||pent).capacity_note_simple))],
        ['Load test evidence exists', !!(twin && twin.fit && (twin.fit.samples_count||twin.fit.SamplesCount))],
        ['Digital twin model ready', !!twin],
        ['Safe RPS estimated', !!(twin && twin.capacity && ((twin.capacity.sustainable_rps!=null)||(twin.capacity.SustainableRPS!=null)))],
        ['Failure/bottleneck scenario simulated', !!(twin && (twin.failure_simulation||twin.FailureSimulation))],
        ['360° audit completed', !!a360],
        ['360° risk level assigned', !!(a360 && a360.risk_level)],
        ['360° capacity summary generated', !!(a360 && a360.capacity_summary)],
        ['360° breaking point/safe capacity measured', !!(a360 && (a360.max_safe_rps||a360.max_observed_rps||a360.breaking_point_users))],
        ['360° signed (VPMP signature)', !!(a360 && a360.vpmp_signature)],
        ['360° certificate ID issued', !!(a360 && a360.certificate_id)],
        ['Raw evidence hash present', !!(a360 && a360.raw_evidence_hash)],
        ['Verification command available', !!(a360 && a360.certificate_id)],
        ['Executive snapshot built', true],
        ['Snapshot downloadable (JSON)', true],
        ['Monitoring alert thresholds suggested', !!twin],
        ['Operator/CI commands ready', true]
      ];
      var level = 0; checks.forEach(function(c){ if(c[1]) level++; });
      var pctLevel = Math.round((level/20)*100);
      var ready = [];
      ready.push('<span style="padding:4px 8px;border-radius:999px;border:1px solid rgba(148,163,184,.2);font-size:12px">'+(a360?'✅':'⬜')+' 360° Audit</span>');
      ready.push('<span style="padding:4px 8px;border-radius:999px;border:1px solid rgba(148,163,184,.2);font-size:12px">'+(pent?'✅':'⬜')+' Pentest</span>');
      ready.push('<span style="padding:4px 8px;border-radius:999px;border:1px solid rgba(148,163,184,.2);font-size:12px">'+(url?'✅':'⬜')+' URL Safety</span>');
      ready.push('<span style="padding:4px 8px;border-radius:999px;border:1px solid rgba(148,163,184,.2);font-size:12px">'+(twin?'✅':'⬜')+' Capacity Prediction</span>');
      ready.push('<span style="padding:4px 8px;border-radius:999px;border:1px solid rgba(148,163,184,.2);font-size:12px">'+((a360 && a360.vpmp_signature)?'✅':'⬜')+' Signed 360°</span>');
      var missing = checks.filter(function(c){ return !c[1]; }).map(function(c){ return c[0]; });
      var next3 = missing.slice(0,3);
      var actionHints = [];
      if (!url) actionHints.push('Run URL Safety check');
      if (!pent) actionHints.push('Run Pentest');
      if (!(twin && twin.fit)) actionHints.push('Run Load Test');
      if (!twin) actionHints.push('Predict from latest load test');
      if (!a360) actionHints.push('Run 360° Audit');
      if (a360 && !a360.vpmp_signature) actionHints.push('Re-run 360° to seal signed report');
      lines.push('<div style="margin-top:12px;padding:12px;border:1px solid rgba(250,204,21,.25);border-radius:12px;background:rgba(250,204,21,.06)">' +
        '<div style="display:flex;justify-content:space-between;gap:12px;align-items:center;flex-wrap:wrap"><div style="font-size:12px;color:#94a3b8;text-transform:uppercase;letter-spacing:.06em">Trust Evidence Level</div><div style="font-size:18px;font-weight:900;color:#fde68a">Level '+level+' / 20</div></div>' +
        '<div style="margin-top:8px;height:10px;border-radius:999px;background:rgba(148,163,184,.18);overflow:hidden"><div style="height:100%;width:'+pctLevel+'%;background:linear-gradient(90deg,#22c55e,#38bdf8);border-radius:999px"></div></div>' +
        '<div style="margin-top:8px;font-size:12px;color:#cbd5e1">Progress: '+pctLevel+'%. '+(level>=20?'Max level reached — evidence pack is complete.':'Next: '+esc(next3.join(' | ')))+'</div>' +
        (actionHints.length?('<div style="margin-top:8px;font-size:12px;color:#94a3b8">Quick actions: '+esc(actionHints.slice(0,4).join(' → '))+'</div>'):'') +
        '<div style="margin-top:10px;display:flex;gap:8px;flex-wrap:wrap">' +
          '<button class="btn btn-ghost btn-sm" id="lvlGoUrl" type="button">URL Safety</button>' +
          '<button class="btn btn-ghost btn-sm" id="lvlGoPentest" type="button">Pentest</button>' +
          '<button class="btn btn-ghost btn-sm" id="lvlGoRun" type="button">Load Test</button>' +
          '<button class="btn btn-ghost btn-sm" id="lvlGoTwin" type="button">Predict</button>' +
          '<button class="btn btn-ghost btn-sm" id="lvlGo360" type="button">360° Audit</button>' +
        '</div>' +
      '</div>');
      lines.push('<div style="margin-top:10px;display:flex;gap:8px;flex-wrap:wrap;align-items:center">'+ready.join('')+'</div>');
      var cmdLines = [];
      if (a360 && a360.certificate_id) cmdLines.push('sift audit360 verify &lt;report.json&gt;');
      cmdLines.push('sift pentest --help');
      cmdLines.push('curl -s http://127.0.0.1:8787/api/insights/url-check -H "Content-Type: application/json" -d "{\"url\":\"https://example.com\"}"');
      cmdLines.push('curl -s http://127.0.0.1:8787/api/evidence/gate -H "Content-Type: application/json" -d "{\"preset\":\"balanced\"}"');
      var simple = [];
      if (a360) {
        if (String(a360.risk_level||'').toLowerCase().indexOf('low')>=0) simple.push('Website/security check: overall risk looks low based on this scan.');
        else simple.push('Website/security check: there are risks that should be reviewed.');
        if (a360.capacity_summary) simple.push('Capacity: ' + a360.capacity_summary);
      }
      if (url) {
        if (url.verdict==='RISKY') simple.push('Link check: this link looks dangerous. Do not enter password/code.');
        else if (url.verdict==='CAUTION') simple.push('Link check: be careful. Check the domain before logging in.');
        else if (url.verdict==='SAFE') simple.push('Link check: no strong scam signs found.');
      }
      if (twin) { simple.push('Load prediction: this is an estimate of when the system may slow down or freeze under more traffic.'); }
      if (!simple.length) simple.push('No results yet. Start with URL Safety check, then run Pentest/360 Audit.');
      lines.push('<div style="margin-top:10px;padding:10px 12px;border:1px solid rgba(34,197,94,.18);border-radius:10px;background:rgba(34,197,94,.05)">' +
        '<div style="font-size:12px;color:#94a3b8;text-transform:uppercase;letter-spacing:.06em">Simple explanation (for everyone)</div>' +
        '<div style="margin-top:6px;font-size:13px;color:#e5e7eb;line-height:1.7">' + esc(simple.join(' ')) + '</div></div>');
      lines.push('<div style="margin-top:10px;padding:10px 12px;border:1px solid rgba(148,163,184,.18);border-radius:10px;background:rgba(255,255,255,.02)">' +
        '<div style="font-size:12px;color:#94a3b8;text-transform:uppercase;letter-spacing:.06em">Operator / CI quick commands</div>' +
        '<pre style="margin:8px 0 0;white-space:pre-wrap;font-size:12px;color:#cbd5e1;line-height:1.7">'+cmdLines.join('\n')+'</pre>' +
        '<div style="margin-top:10px;font-size:12px;color:#94a3b8">CI gate suggestion: fail release when 360° risk is Critical, pentest has High/Critical, or URL verdict is RISKY for production domains.</div>' +
      '</div>');
      lines.push('<div style="margin-top:10px;display:flex;gap:8px;flex-wrap:wrap"><button class="btn btn-ghost btn-sm" id="btnCopyTrustSnapshot" type="button">Copy summary</button><button class="btn btn-ghost btn-sm" id="btnCopyTrustSnapshotSimple" type="button">Copy simple explanation</button><button class="btn btn-ghost btn-sm" id="btnCopyTrustSnapshotCmds" type="button">Copy commands</button></div>');
      lines.push('</div>');
      window.__trustSnapshotCommands = cmdLines.join('\n').replace(/&lt;/g,'<').replace(/&gt;/g,'>');
      if (out) out.innerHTML = lines.join('');
      var copyBtn = document.getElementById('btnCopyTrustSnapshot');
      if (copyBtn) copyBtn.addEventListener('click', function(){ copyText('Sift Executive Trust Snapshot\n' + summary.join('\n'), copyBtn, 'Copied'); });
      var copyCmd = document.getElementById('btnCopyTrustSnapshotCmds');
      if (copyCmd) copyCmd.addEventListener('click', function(){ copyText(window.__trustSnapshotCommands || '', copyCmd, 'Copied'); });
      var copySimple = document.getElementById('btnCopyTrustSnapshotSimple');
      if (copySimple) copySimple.addEventListener('click', function(){ copyText(simple.join(' '), copySimple, 'Copied'); });
      bind('lvlGoUrl', function(){ var el=document.getElementById('urlCheckInput'); if(el){ if(typeof showView==='function') showView('viewInsights'); setTimeout(function(){ el.scrollIntoView({behavior:'smooth',block:'center'}); try{el.focus();}catch(_){} },120);} });
      bind('lvlGoPentest', function(){ if(typeof showView==='function') showView('viewOverview'); setTimeout(function(){ var el=document.getElementById('pentestSection'); if(el) el.scrollIntoView({behavior:'smooth',block:'start'}); },120); });
      bind('lvlGoRun', function(){ if(typeof showView==='function') showView('viewOverview'); setTimeout(function(){ var el=document.getElementById('targetUrl'); if(el) el.scrollIntoView({behavior:'smooth',block:'center'}); try{el.focus();}catch(_){} },120); });
      bind('lvlGoTwin', function(){ if(typeof showView==='function') showView('viewInsights'); setTimeout(function(){ var el=document.getElementById('twinScenarioTable'); if(el) el.scrollIntoView({behavior:'smooth',block:'start'}); },120); if(window.__siftAutoTwinPredict) window.__siftAutoTwinPredict().catch(function(){}); });
      bind('lvlGo360', function(){ if(typeof showView==='function') showView('viewOverview'); setTimeout(function(){ var el=document.getElementById('audit360Hero'); if(el) el.scrollIntoView({behavior:'smooth',block:'start'}); },120); });
    } catch(e) {
      if (out) out.innerHTML = '<p class="ins-empty" style="color:#fca5a5">Snapshot error: '+esc(e && e.message ? e.message : String(e))+'</p>';
    }
  }

  function computeEvidenceLevel(){
    var a360 = window.__audit360LastReport || null;
    var url = window.__urlCheckLast || null;
    if (!url) { try { var h=loadUrlCheckHistory(); url = h && h[0] ? h[0] : null; } catch(_){} }
    var twin = window.__twinLastModel || null;
    var pent = window.__pentestLast || null; // may be unset
    var checks = [!!url, !!(url && (url.verdict||url.Verdict)), !!pent, !!(pent && ((pent.report||pent).capacity_note || (pent.report||pent).capacity_note_simple)), !!(twin && twin.fit), !!twin, !!(twin && twin.capacity && ((twin.capacity.sustainable_rps!=null)||(twin.capacity.SustainableRPS!=null))), !!(twin && (twin.failure_simulation||twin.FailureSimulation)), !!a360, !!(a360 && a360.risk_level), !!(a360 && a360.capacity_summary), !!(a360 && (a360.max_safe_rps||a360.max_observed_rps||a360.breaking_point_users)), !!(a360 && a360.vpmp_signature), !!(a360 && a360.certificate_id), !!(a360 && a360.raw_evidence_hash), !!(a360 && a360.certificate_id), true, true, !!twin, true];
    var level=0; checks.forEach(function(c){if(c) level++;}); return {level:level,max:20};
  }
  window.__siftEvidenceLevel = computeEvidenceLevel;

  function wire() {
    window.__siftAutoTwinPredict = doTwinPredictLatest;
    function precheckURLSafetyFromInput(inputId){
      try {
        var t = document.getElementById(inputId);
        var u = t && t.value ? t.value.trim() : '';
        var inp = document.getElementById('urlCheckInput');
        if (inp && u) inp.value = u;
        if (typeof showView === 'function') showView('viewInsights');
        setTimeout(function(){
          var card = document.getElementById('urlCheckInput');
          if (card && card.scrollIntoView) card.scrollIntoView({behavior:'smooth', block:'center'});
          if (card && card.focus) try{ card.focus(); }catch(_){}
          if (u) { doURLCheck().catch(function(){}); }
          else { setOut('urlCheckOut', '<p class="ins-empty">Enter a target URL first, then run URL safety check.</p>', 'warn'); }
        }, 120);
      } catch(e) { console.error(e); }
    }
    bind('btnBuildTrustSnapshot', buildTrustSnapshot);
    function downloadTrustSnapshotJSON(){
      var snap = window.__trustSnapshot;
      if (!snap) { return buildTrustSnapshot().then(function(){ downloadTrustSnapshotJSON(); }); }
      try { var blob = new Blob([JSON.stringify(snap,null,2)], {type:'application/json'}); var a=document.createElement('a'); a.href=URL.createObjectURL(blob); a.download='sift-trust-snapshot.json'; document.body.appendChild(a); a.click(); a.remove(); setTimeout(function(){URL.revokeObjectURL(a.href);},1000); } catch(_){}
    }
    function downloadTrustSnapshotHTML(){
      var snap = window.__trustSnapshot;
      if (!snap) { return buildTrustSnapshot().then(function(){ downloadTrustSnapshotHTML(); }); }
      try {
        var html = '<!doctype html><html><head><meta charset="utf-8"><title>Sift Trust Snapshot</title><style>body{font-family:Arial,sans-serif;max-width:900px;margin:24px auto;padding:0 16px;color:#111} .card{border:1px solid #ddd;border-radius:10px;padding:14px;margin:12px 0} .muted{color:#555} code,pre{background:#f6f8fa;padding:2px 4px;border-radius:4px}</style></head><body>' +
          '<h1>Sift Executive Trust Snapshot</h1>' +
          '<p class="muted">Generated: '+esc(String(snap.generated_at||''))+' | Evidence Level: '+esc(String(snap.evidence_level||''))+'/'+esc(String(snap.evidence_level_max||20))+'</p>' +
          '<div class="card"><h2>Executive summary</h2><p>'+esc(String(snap.summary||''))+'</p></div>' +
          '<div class="card"><h2>Sources (JSON)</h2><pre>'+esc(JSON.stringify(snap.sources||{},null,2))+'</pre></div>' +
          '<p class="muted">Sift report. Verify signed audit reports via Sift verify flow.</p></body></html>';
        var blob = new Blob([html], {type:'text/html'}); var a=document.createElement('a'); a.href=URL.createObjectURL(blob); a.download='sift-trust-snapshot.html'; document.body.appendChild(a); a.click(); a.remove(); setTimeout(function(){URL.revokeObjectURL(a.href);},1000);
      } catch(_){}
    }
    bind('btnDownloadTrustSnapshot', downloadTrustSnapshotJSON);
    bind('btnDownloadTrustSnapshotHtml', downloadTrustSnapshotHTML);
    bind('btnToggleSnapshotTech', function(){
      var out = document.getElementById('trustSnapshotOut'); if(!out) return;
      var pres = out.querySelectorAll('pre');
      var hide = out.getAttribute('data-hide-tech') === '1';
      pres.forEach(function(p){ var box=p.closest('div'); if(box && box.textContent.indexOf('Operator / CI quick commands')>=0) box.style.display = hide ? '' : 'none'; });
      out.setAttribute('data-hide-tech', hide ? '0':'1');
    });
    bind('btnA360OpenTrustSnapshot', function(){ if(typeof showView==='function') showView('viewInsights'); setTimeout(function(){ buildTrustSnapshot(); var el=document.getElementById('trustSnapshotOut'); if(el) el.scrollIntoView({behavior:'smooth',block:'start'}); },120); });
    bind('btnRunBuildSnapshot', function(){ if(typeof showView==='function') showView('viewInsights'); setTimeout(function(){ buildTrustSnapshot(); var el=document.getElementById('trustSnapshotOut'); if(el) el.scrollIntoView({behavior:'smooth',block:'start'}); },120); });
    bind('btnA360CheckURLSafety', function(){ precheckURLSafetyFromInput('a360Target'); });
    bind('btnPentestCheckURLSafety', function(){ precheckURLSafetyFromInput('pentestTarget'); });

    var __urlSafetyCache = Object.create(null);
    async function softUrlSafetyWarn(inputId, warnId){
      var inp = document.getElementById(inputId);
      var warn = document.getElementById(warnId);
      if (!inp || !warn) return;
      var raw = String(inp.value||'').trim();
      if (!raw) { warn.style.display='none'; warn.textContent=''; return; }
      var u = extractFirstURL(raw) || raw;
      if (!/^https?:\/\/[^\s]+/i.test(u)) { warn.style.display='none'; warn.textContent=''; return; }
      var key = u.toLowerCase();
      try {
        var d = __urlSafetyCache[key];
        if (!d) {
          d = await api('/api/insights/url-check', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({url:u}) });
          __urlSafetyCache[key] = d || {verdict:'UNKNOWN'};
        }
        if (!d || (d.verdict !== 'RISKY' && d.verdict !== 'CAUTION')) { warn.style.display='none'; warn.textContent=''; return; }
        warn.style.display='block';
        var msg = 'URL Safety precheck: ' + (d.verdict||'') + ' (score ' + (d.risk_score||0) + '/100). ' + (d.simple_summary || d.summary || 'Check before testing.');
        warn.textContent = msg + ' ';
        var btn = document.createElement('button');
        btn.type='button'; btn.className='btn btn-ghost btn-sm'; btn.style.marginLeft='8px'; btn.textContent='Open URL Safety';
        btn.addEventListener('click', function(){ precheckURLSafetyFromInput(inputId); });
        warn.appendChild(btn);
      } catch(_) { /* silent */ }
    }
    function bindSoftWarn(inputId, warnId){
      var inp = document.getElementById(inputId); if(!inp) return;
      var t=null;
      inp.addEventListener('blur', function(){ clearTimeout(t); t=setTimeout(function(){ softUrlSafetyWarn(inputId,warnId); }, 150); });
      inp.addEventListener('change', function(){ clearTimeout(t); t=setTimeout(function(){ softUrlSafetyWarn(inputId,warnId); }, 150); });
    }
    bindSoftWarn('a360Target','a360UrlSafetyWarn');
    bindSoftWarn('pentestTarget','pentestUrlSafetyWarn');
    bind('btnXrayCaps', loadXrayCaps);
    bind('btnTwinFit', doTwinFit);
    bind('btnTwinLoadLatest', doTwinLoadLatest);
    bind('btnTwinPredictLatest', doTwinPredictLatest);
    bind('btnTwinUse360', doTwinCompare360);
    bind('btnTwinSim', doTwinSim);
    bind('btnUrlCheck', doURLCheck);
    bind('btnUrlCheckClear', function(){ var inp=document.getElementById('urlCheckInput'); if(inp) inp.value=''; setOut('urlCheckOut',''); window.__urlCheckLast=null; });
    bind('btnUrlExampleSafe', function(){ var inp=document.getElementById('urlCheckInput'); if(inp) inp.value='https://github.com'; doURLCheck(); });
    bind('btnUrlExampleRisky', function(){ var inp=document.getElementById('urlCheckInput'); if(inp) inp.value='http://accounts-google.com.verify-login.xyz/signin'; doURLCheck(); });
    bind('btnUrlExampleMsg', function(){ var inp=document.getElementById('urlCheckInput'); if(inp) inp.value='Your account will be blocked. Verify now: http://accounts-google.com.verify-login.xyz/signin'; doURLCheck(); });
    bind('btnGoUrlSafety', function(){ if (typeof showView === 'function') { showView('viewInsights'); setTimeout(function(){ var inp=document.getElementById('urlCheckInput'); if(inp){ inp.focus(); inp.scrollIntoView({behavior:'smooth', block:'center'}); } }, 120); } });
    bind('btnSystemCheck', async function(){
      setOut('systemCheckOut', 'Running checks…');
      try {
        var d = await api('/api/insights/system-check', { method:'POST', headers:{'Content-Type':'application/json'}, body:'{}' });
        var rows = (d.checks||[]).map(function(c){ var st=c.status==='pass'?badge('PASS','good'):c.status==='warn'?badge('WARN','warn'):badge('FAIL','bad'); return '<tr><td>'+esc(c.name||'')+'</td><td>'+st.__html+'</td><td>'+esc(c.detail||'')+'</td></tr>'; }).join('');
        var head = '<div style="margin-bottom:8px"><strong>' + esc(d.summary||'') + '</strong>' + (d.ready ? ' ' + badge('READY','good').__html : ' ' + badge('NOT READY','bad').__html) + '</div>';
        setOut('systemCheckOut', head + '<table class="ins-table"><thead><tr><th>Check</th><th>Status</th><th>Detail</th></tr></thead><tbody>'+rows+'</tbody></table>', d.ready ? 'ok' : 'warn');
      } catch(e) { setText('systemCheckOut', 'Error: ' + (e && e.message ? e.message : String(e)), 'err'); }
    });
    renderUrlCheckHistory();
    var u = document.getElementById('urlCheckInput');
    if (u) u.addEventListener('keydown', function(ev){ if(ev.key==='Enter'){ ev.preventDefault(); doURLCheck(); } });
    bind('btnTwinComparePresets', doTwinComparePresets);
    bind('btnTwinCompare', doTwinCompare);
    bind('btnTwinSensitivity', doTwinSensitivity);
    bind('btnTwinBacktest', doTwinBacktest);
    bind('btnResourceAssess', doResourceAssess);
    bind('btnBountyValidate', doBountyValidate);
    bind('btnBountyVerifyUpload', doBountyVerifyUpload);
    bind('btnBountyStatus', doBountyStatus);
    bind('btnXrayCorrelate', doXrayCorrelate);
    bind('btnTwinUseModel', function () {
      if (window.__twinLastModel) {
        var ta = document.getElementById('twinModelJson');
        if (ta) ta.value = JSON.stringify(window.__twinLastModel, null, 2);
        setText('twinSimOut', 'Fitted model copied. Configure scenario/thresholds and click Simulate.', 'ok');
      } else {
        setText('twinFitOut', 'Fit a model first.', 'warn');
      }
    });
    bind('btnTwinLoadActualFromLatest', async function () {
      try {
        var d = await api('/api/history');
        var hist = Array.isArray(d) ? d : (d && d.history ? d.history : (S && S.history ? S.history : []));
        if (!hist || !hist.length) throw new Error('no completed runs found in history');
        var rep = historyToReport(hist[hist.length - 1]);
        var ta = document.getElementById('twinActualJson');
        if (ta) ta.value = JSON.stringify(rep, null, 2);
        setText('twinCompareOut', 'Latest run loaded as actual report evidence.', 'ok');
      } catch (e) { if (!(e && e.message === 'locked')) setText('twinCompareOut', 'Error: ' + e.message, 'err'); }
    });
    wired = true;
  }

  var wired = false;
  var capsLoaded = false;
  function onShow() {
    wire();
    if (!capsLoaded) { capsLoaded = true; try { loadXrayCaps(); } catch (_) { capsLoaded = false; } }
  }

  if (typeof showView === 'function') {
    var _origShowView = showView;
    showView = function (id, opts) {
      var r = _origShowView(id, opts);
      if (id === 'viewInsights') onShow();
      return r;
    };
    window.showView = showView;
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', wire);
  else wire();
})();
