/* ==========================================================================
   app-14b-insights.js — part 14b of 16 of the dashboard bundle.

   INSIGHTS (continued) — URL check history rendering and the remaining
   Insights helpers and wiring.

   This part continues the same IIFE opened in app-14-insights.js: the two
   files are concatenated back to back, so every function declared above stays
   in scope here. The IIFE is closed at the end of this file.
   ========================================================================== */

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
      html += '<div style="padding:12px;border:1px solid var(--tint-accent);border-radius:12px;background:var(--tint-accent);margin-bottom:10px">' +
        '<div style="font-size:12px;color:var(--text-secondary);text-transform:uppercase;letter-spacing:.06em">Plain answer</div>' +
        '<div style="font-size:16px;font-weight:800;margin-top:6px;color:var(--text-primary);line-height:1.6">' + esc(measuredText) + '</div>' +
        '<div style="font-size:13px;color:var(--text-primary);margin-top:8px">Predicted safe load (model): <strong>' + (predictedSafe != null ? ('~' + num(predictedSafe) + ' RPS') : 'INSUFFICIENT DATA') + '</strong>' +
        ((lowB != null && highB != null) ? (' (range ' + num(lowB) + ' – ' + num(highB) + ' RPS)') : '') + '.</div>' +
        '<div style="font-size:12px;color:var(--text-secondary);margin-top:6px">Gap: ' + esc(gapText) + '</div>' +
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
      bind('btnTwinGoRunb', function(){ if(typeof showView==='function') showView('viewOverview'); setTimeout(function(){ var el=document.getElementById('btnRunAgain')||document.getElementById('inpUrl'); if(el) el.scrollIntoView({behavior:'smooth',block:'center'}); }, 120); });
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
        '<div style="padding:12px;border:1px solid var(--tint-pass);border-radius:12px;background:var(--tint-pass);margin-bottom:10px">' +
        '<div style="font-size:12px;color:var(--text-secondary);text-transform:uppercase;letter-spacing:.06em">Quick answer</div>' +
        '<div style="font-size:20px;font-weight:900;margin-top:6px;color:var(--text-primary)">' + (sustainable != null ? ('Estimated safe load: ~' + num(sustainable) + ' RPS') : 'Safe load: insufficient data') + '</div>' +
        '<div style="font-size:13px;color:var(--text-primary);margin-top:6px;line-height:1.6">' +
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
      html += '<div style="padding:12px;border:1px solid var(--tint-warn);border-radius:12px;background:var(--tint-warn);margin-bottom:10px">' +
        '<div style="font-size:12px;color:var(--text-secondary);text-transform:uppercase;letter-spacing:.06em">Simple answer</div>' +
        '<div style="font-size:16px;font-weight:800;margin-top:6px;color:var(--text-primary)">' +
          (sustainable != null ? ('Estimated safe limit: ~' + num(sustainable) + ' RPS. ') : '') +
          'If traffic grows, worst-case estimate shows p99 ~' + num(worstP99) + ' ms, error ~' + pct(worstErr) + ', saturation probability ~' + pct(worstSat) + '.' +
        '</div>' +
        '<div style="font-size:12px;color:var(--text-secondary);margin-top:6px">Above this range the system may slow down, freeze, or return errors (estimate). Validate with a real load test before production decisions.</div>' +
      '</div>';
      html += '<table class="ins-table"><thead><tr><th>Scenario</th><th>Target load</th><th>p99 (bad-case draw)</th><th>Error % (bad-case)</th><th>Saturation probability</th><th>SLA breach probability</th><th>Risk</th></tr></thead><tbody>' + rows + '</tbody></table>';
      var recP99 = (likelyP99 && likelyP99>0) ? Math.round(likelyP99*1.5) : null;
      var recErr = (likelyErr!=null) ? Math.max(2, +(likelyErr*2).toFixed(2)) : 2;
      var recRps = (sustainable!=null && sustainable>0) ? Math.round(sustainable) : null;
      html += '<div style="margin-top:10px;padding:10px 12px;border:1px solid var(--tint-accent);border-radius:10px;background:var(--tint-accent)">' +
        '<div style="font-size:12px;color:var(--text-secondary);text-transform:uppercase;letter-spacing:.06em">Recommended monitoring alerts (starting point)</div>' +
        '<div style="font-size:12px;color:var(--text-secondary);margin-top:6px">Simple meaning: if numbers go above these limits, your system may be getting overloaded.</div>' +
        '<div style="font-size:13px;color:var(--text-primary);margin-top:6px;line-height:1.7">' +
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
        var compact = '<div style="font-size:12px;color:var(--text-secondary);text-transform:uppercase;letter-spacing:.06em">Auto capacity prediction (Digital Twin)</div>' +
          '<div style="font-size:16px;font-weight:800;margin-top:6px;color:var(--text-primary)">' + (sustainable != null ? ('Estimated safe limit: ~' + num(sustainable) + ' RPS') : 'Safe limit: insufficient data') + '</div>' +
          '<div style="font-size:13px;color:var(--text-primary);margin-top:6px">Worst-case estimate: p99 ~' + num(worstP99) + ' ms, error ~' + pct(worstErr) + ', saturation probability ~' + pct(worstSat) + '.</div>' +
          '<div style="font-size:12px;color:var(--text-secondary);margin-top:6px">Estimate from latest load-test evidence. Above this range the system may slow down, freeze, or return errors.</div>';
        var a360p = document.getElementById('a360TwinPrediction');
        if (a360p) { a360p.style.display='block'; a360p.innerHTML = compact; }
        var pnote = document.getElementById('pentestCapacityNote');
        if (pnote) { pnote.innerHTML = '<strong>Capacity prediction (from latest load test / Digital Twin):</strong> estimated safe load ~' + (sustainable!=null?Math.round(sustainable):'—') + ' RPS' + (observed!=null?' (measured '+Math.round(observed)+' RPS)':'') + '. Worst-case: p99 ~' + num(worstP99) + ' ms, error ~' + pct(worstErr) + ', saturation ~' + pct(worstSat) + '. <span style="color:var(--text-secondary)">Estimate only — validate with 360° Audit/load test.</span>'; }
      } catch(_){}
      bind('btnTwinGo360', function(){ if(typeof showView==='function') showView('viewOverview'); setTimeout(function(){ var el=document.getElementById('audit360Hero'); if(el) el.scrollIntoView({behavior:'smooth',block:'start'}); }, 120); });
      bind('btnTwinGoRun', function(){ if(typeof showView==='function') showView('viewOverview'); setTimeout(function(){ var el=document.getElementById('btnRunAgain')||document.getElementById('controlsForm')||document.getElementById('inpUrl'); if(el) el.scrollIntoView({behavior:'smooth',block:'center'}); if(el && el.focus) try{el.focus();}catch(_){} }, 120); });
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
      html += '<div style="margin-top:10px;padding:10px 12px;border:1px solid var(--tint-accent);border-radius:10px;background:var(--tint-accent)">' +
        '<div style="font-size:12px;color:var(--text-secondary);text-transform:uppercase;letter-spacing:.06em">Recommended monitoring alerts (starting point)</div>' +
        '<div style="font-size:12px;color:var(--text-secondary);margin-top:6px">Simple meaning: if numbers go above these limits, your system may be getting overloaded.</div>' +
        '<div style="font-size:13px;color:var(--text-primary);margin-top:6px;line-height:1.7">' +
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
      lines.push('<div style="padding:12px;border:1px solid var(--tint-neutral);border-radius:12px;background:var(--tint-raised)">');
      lines.push('<div style="font-size:12px;color:var(--text-secondary);text-transform:uppercase">360° Audit</div>');
      if (a360) {
        lines.push('<div style="font-size:20px;font-weight:800;margin-top:6px">'+esc(String(a360.risk_level||'—'))+' · '+num(a360.resilience_score)+'/100</div>');
        lines.push('<div style="font-size:12px;color:var(--text-primary);margin-top:6px">'+esc(a360.capacity_summary||'Capacity summary unavailable.')+'</div>');
        if (a360.certificate_id) lines.push('<div style="font-size:12px;color:var(--text-secondary);margin-top:6px">Certificate: <code>'+esc(a360.certificate_id)+'</code></div>');
      } else {
        lines.push('<div style="font-size:13px;color:var(--text-secondary);margin-top:8px">No 360° audit report loaded yet.</div>');
      }
      lines.push('</div>');
      // Pentest
      lines.push('<div style="padding:12px;border:1px solid var(--tint-neutral);border-radius:12px;background:var(--tint-raised)">');
      lines.push('<div style="font-size:12px;color:var(--text-secondary);text-transform:uppercase">Pentest</div>');
      if (pent && (pent.target || pent.report || pent.score !== undefined)) {
        var p = pent.report || pent;
        var pscore = (p.score!=null?p.score:(p.summary&&p.summary.score));
        var pgrade = (p.grade|| (p.summary&&p.summary.grade) || '—');
        lines.push('<div style="font-size:20px;font-weight:800;margin-top:6px">Score '+esc(String(pscore!=null?pscore:'—'))+'/100 ('+esc(String(pgrade))+')</div>');
        lines.push('<div style="font-size:12px;color:var(--text-primary);margin-top:6px">Target: '+esc(String(p.target||pent.target||'—'))+'</div>');
        lines.push('<div style="font-size:12px;color:var(--text-secondary);margin-top:6px">Includes security checks; freeze/overload limit comes from Load Test/360°.</div>');
      } else {
        lines.push('<div style="font-size:13px;color:var(--text-secondary);margin-top:8px">No pentest report found yet.</div>');
      }
      lines.push('</div>');
      // URL safety
      lines.push('<div style="padding:12px;border:1px solid var(--tint-neutral);border-radius:12px;background:var(--tint-raised)">');
      lines.push('<div style="font-size:12px;color:var(--text-secondary);text-transform:uppercase">URL Safety</div>');
      if (url) {
        var uv = url.verdict || url.Verdict || '—';
        var us = (url.risk_score!=null?url.risk_score:url.score);
        lines.push('<div style="font-size:20px;font-weight:800;margin-top:6px">'+esc(String(uv))+' ('+esc(String(us!=null?us:'—'))+'/100)</div>');
        lines.push('<div style="font-size:12px;color:var(--text-primary);margin-top:6px">'+esc(String(url.normalized_url||url.url||'—'))+'</div>');
      } else {
        lines.push('<div style="font-size:13px;color:var(--text-secondary);margin-top:8px">No URL safety check yet.</div>');
      }
      lines.push('</div>');
      // Twin
      lines.push('<div style="padding:12px;border:1px solid var(--tint-neutral);border-radius:12px;background:var(--tint-raised)">');
      lines.push('<div style="font-size:12px;color:var(--text-secondary);text-transform:uppercase">Capacity Prediction (Digital Twin)</div>');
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
        lines.push('<div style="font-size:12px;color:var(--text-primary);margin-top:6px">Worst-case estimate: p95 '+num(worstP95)+' ms, error '+pct(worstErr)+'%.</div>');
        lines.push('<div style="font-size:12px;color:var(--text-secondary);margin-top:6px">Estimate only; validate with 360°/load test.</div>');
      } else {
        lines.push('<div style="font-size:13px;color:var(--text-secondary);margin-top:8px">No prediction yet. Run a load test then predict.</div>');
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
        lines.push('<div style="margin-top:12px;padding:12px;border:1px solid '+(gate.pass?'var(--tint-pass)':'var(--tint-crit)')+';border-radius:12px;background:'+(gate.pass?'var(--tint-pass)':'var(--tint-crit)')+'">');
        lines.push('<div style="font-size:12px;color:var(--text-secondary);text-transform:uppercase;letter-spacing:.06em">Release/Evidence Gate (CI-ready)</div>');
        lines.push('<div style="margin-top:6px;font-size:18px;font-weight:800;color:'+(gate.pass?'var(--pass-soft)':'var(--crit-soft)')+'">'+(gate.pass?'PASS':'FAIL')+'</div>');
        lines.push('<div style="margin-top:6px;font-size:12px;color:var(--text-secondary)">Preset: <strong>'+esc(gatePreset)+'</strong> &nbsp;|&nbsp; Policy: min score '+gate.policy.min_audit_score+' / max risk '+gate.policy.max_audit_risk+' &nbsp;|&nbsp; disallow risky URL: '+gate.policy.disallow_risky_url+'</div>');
        if (gate.reasons && gate.reasons.length) lines.push('<div style="margin-top:6px;font-size:12px;color:var(--text-primary)">Reasons: '+esc(gate.reasons.join(' | '))+'</div>');
        if (gate.checks && gate.checks.length) lines.push('<div style="margin-top:6px;font-size:12px;color:var(--text-secondary)">Checks: '+esc(gate.checks.join(' | '))+'</div>');
        lines.push('<div style="margin-top:8px;font-size:11px;color:var(--text-muted)">CI: curl -s -X POST http://127.0.0.1:8787/api/evidence/gate -H "Content-Type: application/json" -d \'{"preset":"'+gatePreset+'","audit360":{...},"pentest":{...},"url":{...}}\'</div>');
        lines.push('<div style="margin-top:6px;font-size:12px;color:var(--text-secondary)">History: GET /api/evidence/gate/history</div>');
        lines.push('</div>');
      }
      lines.push('<div style="margin-top:12px;padding:12px;border:1px solid var(--tint-accent);border-radius:12px;background:var(--tint-accent)">');
      lines.push('<div style="font-size:12px;color:var(--text-secondary);text-transform:uppercase;letter-spacing:.06em">Executive summary</div>');
      lines.push('<div style="margin-top:6px;font-size:14px;color:var(--text-primary);line-height:1.7">'+esc(summary.join(' ') || 'No evidence available yet. Run URL Safety, Pentest, Load Test, and 360° Audit.')+'</div>');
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
      ready.push('<span class="ev-chip">'+(a360?'✓':'·')+' 360° Audit</span>');
      ready.push('<span class="ev-chip">'+(pent?'✓':'·')+' Pentest</span>');
      ready.push('<span class="ev-chip">'+(url?'✓':'·')+' URL Safety</span>');
      ready.push('<span class="ev-chip">'+(twin?'✓':'·')+' Capacity Prediction</span>');
      ready.push('<span class="ev-chip">'+((a360 && a360.vpmp_signature)?'✓':'·')+' Signed 360°</span>');
      var missing = checks.filter(function(c){ return !c[1]; }).map(function(c){ return c[0]; });
      var next3 = missing.slice(0,3);
      var actionHints = [];
      if (!url) actionHints.push('Run URL Safety check');
      if (!pent) actionHints.push('Run Pentest');
      if (!(twin && twin.fit)) actionHints.push('Run Load Test');
      if (!twin) actionHints.push('Predict from latest load test');
      if (!a360) actionHints.push('Run 360° Audit');
      if (a360 && !a360.vpmp_signature) actionHints.push('Re-run 360° to seal signed report');
      lines.push('<div style="margin-top:12px;padding:12px;border:1px solid var(--tint-warn);border-radius:12px;background:var(--tint-warn)">' +
        '<div style="display:flex;justify-content:space-between;gap:12px;align-items:center;flex-wrap:wrap"><div style="font-size:12px;color:var(--text-secondary);text-transform:uppercase;letter-spacing:.06em">Trust Evidence Level</div><div style="font-size:18px;font-weight:900;color:var(--warn-soft)">Level '+level+' / 20</div></div>' +
        '<div style="margin-top:8px;height:10px;border-radius:999px;background:var(--tint-neutral);overflow:hidden"><div style="height:100%;width:'+pctLevel+'%;background:linear-gradient(90deg,var(--status-pass),var(--accent-soft));border-radius:999px"></div></div>' +
        '<div style="margin-top:8px;font-size:12px;color:var(--text-primary)">Progress: '+pctLevel+'%. '+(level>=20?'Max level reached — evidence pack is complete.':'Next: '+esc(next3.join(' | ')))+'</div>' +
        (actionHints.length?('<div style="margin-top:8px;font-size:12px;color:var(--text-secondary)">Quick actions: '+esc(actionHints.slice(0,4).join(' → '))+'</div>'):'') +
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
      lines.push('<div style="margin-top:10px;padding:10px 12px;border:1px solid var(--tint-pass);border-radius:10px;background:var(--tint-pass)">' +
        '<div style="font-size:12px;color:var(--text-secondary);text-transform:uppercase;letter-spacing:.06em">Simple explanation (for everyone)</div>' +
        '<div style="margin-top:6px;font-size:13px;color:var(--text-primary);line-height:1.7">' + esc(simple.join(' ')) + '</div></div>');
      lines.push('<div style="margin-top:10px;padding:10px 12px;border:1px solid var(--tint-neutral);border-radius:10px;background:var(--tint-raised)">' +
        '<div style="font-size:12px;color:var(--text-secondary);text-transform:uppercase;letter-spacing:.06em">Operator / CI quick commands</div>' +
        '<pre style="margin:8px 0 0;white-space:pre-wrap;font-size:12px;color:var(--text-primary);line-height:1.7">'+cmdLines.join('\n')+'</pre>' +
        '<div style="margin-top:10px;font-size:12px;color:var(--text-secondary)">CI gate suggestion: fail release when 360° risk is Critical, pentest has High/Critical, or URL verdict is RISKY for production domains.</div>' +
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
      bind('lvlGoPentest', function(){ if(typeof showView==='function') showView('viewOverview'); setTimeout(function(){ var el=document.getElementById('pentestSection'); if(el) el.scrollIntoView({behavior:'smooth',block:'start'}); },120); });
      bind('lvlGoRun', function(){ if(typeof showView==='function') showView('viewOverview'); setTimeout(function(){ var el=document.getElementById('inpUrl'); if(el) el.scrollIntoView({behavior:'smooth',block:'center'}); try{el.focus();}catch(_){} },120); });
      bind('lvlGoTwin', function(){ if(typeof showView==='function') showView('viewInsights'); setTimeout(function(){ var el=document.getElementById('twinScenario'); if(el) el.scrollIntoView({behavior:'smooth',block:'start'}); },120); if(window.__siftAutoTwinPredict) window.__siftAutoTwinPredict().catch(function(){}); });
      bind('lvlGo360', function(){ if(typeof showView==='function') showView('viewOverview'); setTimeout(function(){ var el=document.getElementById('audit360Hero'); if(el) el.scrollIntoView({behavior:'smooth',block:'start'}); },120); });
    } catch(e) {
      if (out) out.innerHTML = '<p class="ins-empty" style="color:var(--crit-soft)">Snapshot error: '+esc(e && e.message ? e.message : String(e))+'</p>';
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
        var html = '<!doctype html><html><head><meta charset="utf-8"><title>Sift Trust Snapshot</title><style>body{font-family:Arial,sans-serif;max-width:900px;margin:24px auto;padding:0 16px;color:var(--text-primary)} .card{border:1px solid var(--border-strong);border-radius:10px;padding:14px;margin:12px 0} .muted{color:var(--text-secondary)} code,pre{background:var(--bg-elevated);padding:2px 4px;border-radius:4px}</style></head><body>' +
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

    bind('btnXrayCaps', loadXrayCaps);
    bind('btnTwinFit', doTwinFit);
    bind('btnTwinLoadLatest', doTwinLoadLatest);
    bind('btnTwinPredictLatest', doTwinPredictLatest);
    bind('btnTwinUse360', doTwinCompare360);
    bind('btnTwinSim', doTwinSim);
    bind('btnSystemCheck', async function(){
      setOut('systemCheckOut', 'Running checks…');
      try {
        var d = await api('/api/insights/system-check', { method:'POST', headers:{'Content-Type':'application/json'}, body:'{}' });
        var rows = (d.checks||[]).map(function(c){ var st=c.status==='pass'?badge('PASS','good'):c.status==='warn'?badge('WARN','warn'):badge('FAIL','bad'); return '<tr><td>'+esc(c.name||'')+'</td><td>'+st.__html+'</td><td>'+esc(c.detail||'')+'</td></tr>'; }).join('');
        var head = '<div style="margin-bottom:8px"><strong>' + esc(d.summary||'') + '</strong>' + (d.ready ? ' ' + badge('READY','good').__html : ' ' + badge('NOT READY','bad').__html) + '</div>';
        setOut('systemCheckOut', head + '<table class="ins-table"><thead><tr><th>Check</th><th>Status</th><th>Detail</th></tr></thead><tbody>'+rows+'</tbody></table>', d.ready ? 'ok' : 'warn');
      } catch(e) { setText('systemCheckOut', 'Error: ' + (e && e.message ? e.message : String(e)), 'err'); }
    });
    bind('btnTwinComparePresets', doTwinComparePresets);
    bind('btnTwinCompare', doTwinCompare);
    bind('btnTwinSensitivity', doTwinSensitivity);
    bind('btnTwinBacktest', doTwinBacktest);
    bind('btnResourceAssess', doResourceAssess);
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
