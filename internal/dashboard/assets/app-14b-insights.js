/* ==========================================================================
   app-14b-insights.js — part 14b of 16 of the dashboard bundle.

   INSIGHTS (continued) — URL check history rendering and the remaining
   Insights helpers and wiring.

   This part continues the same IIFE opened in app-14-insights.js: the two
   files are concatenated back to back, so every function declared above stays
   in scope here. The IIFE is closed at the end of this file.
   ========================================================================== */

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
