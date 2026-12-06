package dashboard

const verifyPageHTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sift — Verify Report</title>
<style>
:root{--bg:#0b1220;--card:#121b2f;--line:#24314f;--ink:#eef3ff;--muted:#9fb0d0;--ok:#22c55e;--bad:#ef4444;--warn:#f59e0b;--brand:#4f8cff}
*{box-sizing:border-box}body{margin:0;font-family:ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,Arial,sans-serif;background:radial-gradient(1200px 500px at 20% -10%,#1a2b52 0%,transparent 60%),var(--bg);color:var(--ink)}
.wrap{max-width:980px;margin:0 auto;padding:24px}
.top{display:flex;gap:14px;align-items:center;justify-content:space-between;flex-wrap:wrap;margin-bottom:18px}
.brand{font-size:20px;font-weight:800;letter-spacing:.2px}.brand span{color:var(--brand)}
.badge{font-size:12px;color:var(--muted);border:1px solid var(--line);padding:6px 10px;border-radius:999px}
.hero{background:linear-gradient(180deg,rgba(255,255,255,.04),rgba(255,255,255,.01));border:1px solid var(--line);border-radius:20px;padding:24px;margin-bottom:16px}
.status{font-size:42px;font-weight:900;line-height:1;margin:8px 0}.status.ok{color:var(--ok)}.status.bad{color:var(--bad)}.status.warn{color:var(--warn)}
.sub{color:var(--muted);font-size:15px;line-height:1.6;max-width:760px}
.grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin-top:18px}
.card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:14px;min-width:0}
.k{font-size:11px;color:var(--muted);text-transform:uppercase;letter-spacing:.6px;margin-bottom:6px}
.v{font-size:15px;font-weight:650;word-break:break-word}
.v.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;color:#d6e3ff}
.actions{display:flex;gap:10px;flex-wrap:wrap;margin-top:18px}
button,.btn{appearance:none;border:1px solid var(--line);background:#17223a;color:var(--ink);padding:10px 14px;border-radius:10px;font-weight:700;cursor:pointer;text-decoration:none;font-size:14px}
button.primary{background:var(--brand);border-color:var(--brand);color:white}
button.danger{border-color:#7f1d1d;background:#2a1215;color:#fecaca}
.note{margin-top:14px;color:var(--muted);font-size:13px;line-height:1.6}
.box{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:16px;margin-top:16px}
pre{margin:0;white-space:pre-wrap;word-break:break-word;color:#d6e3ff;font-size:12px;line-height:1.6}
.pill{display:inline-block;padding:4px 8px;border-radius:999px;font-size:11px;font-weight:800}
.pill.ok{background:rgba(34,197,94,.12);color:#86efac;border:1px solid rgba(34,197,94,.35)}
.pill.bad{background:rgba(239,68,68,.12);color:#fca5a5;border:1px solid rgba(239,68,68,.35)}
.lang-switch{display:inline-flex;border:1px solid var(--line);border-radius:999px;padding:2px;gap:2px}
.lang-btn{border:0;background:transparent;color:var(--muted);font-size:12px;font-weight:800;padding:4px 10px;border-radius:999px;cursor:pointer}
.lang-btn.active{background:var(--brand);color:#fff}
@media (max-width:800px){.grid{grid-template-columns:repeat(2,minmax(0,1fr))}.status{font-size:34px}}
@media (max-width:520px){.grid{grid-template-columns:1fr}.wrap{padding:16px}}
</style>
</head>
<body>
<div class="wrap">
  <div class="top">
    <div class="brand">Sift <span data-i18n="v.brand">Verification</span></div>
    <div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap">
      <div class="lang-switch" role="group" aria-label="Language / Til">
        <button type="button" class="lang-btn" data-lang-btn="uz">UZ</button>
        <button type="button" class="lang-btn" data-lang-btn="en">EN</button>
      </div>
      <div class="badge" data-i18n="v.badge">Independent verification • SHA-256 + Ed25519 signature</div>
    </div>
  </div>

  <div class="hero">
    <div id="pill" class="pill">CHECKING</div>
    <div id="status" class="status warn">Checking…</div>
    <div id="sub" class="sub">Verifying certificate integrity and cryptographic signature.</div>

    <div class="grid">
      <div class="card"><div class="k" data-i18n="v.id">Certificate ID</div><div class="v mono" id="f_id">—</div></div>
      <div class="card"><div class="k" data-i18n="v.target">Target</div><div class="v" id="f_target">—</div></div>
      <div class="card"><div class="k" data-i18n="v.score">Score / Risk</div><div class="v" id="f_score">—</div></div>
      <div class="card"><div class="k" data-i18n="v.time">Signed At</div><div class="v" id="f_time">—</div></div>
      <div class="card"><div class="k" data-i18n="v.grade">Grade / Verdict</div><div class="v" id="f_grade">—</div></div>
      <div class="card"><div class="k" data-i18n="v.findings">Findings</div><div class="v" id="f_findings">—</div></div>
      <div class="card"><div class="k" data-i18n="v.sha">Document SHA-256</div><div class="v mono" id="f_sha">—</div></div>
      <div class="card"><div class="k" data-i18n="v.sig">Signature</div><div class="v" id="f_sig">—</div></div>
    </div>
    <div id="gateBox" style="margin-top:14px;padding:12px 14px;border-radius:12px;border:1px solid #24314f;background:#0f172a">
      <div class="k" data-i18n="v.gate">CI/CD Gate (default policy)</div>
      <div id="gateVerdict" style="font-size:18px;font-weight:900;margin-top:4px;color:#f59e0b">CHECKING</div>
      <div id="gateReason" class="note" style="margin-top:6px">Policy: signature valid AND score >= 80 AND risk <= moderate.</div>
    </div>
    <div id="proofNote" class="note" style="margin-top:10px"></div>

    <div class="actions">
      <button class="primary" id="btnTamper" type="button" data-i18n="v.tamper">Run Tamper Check</button>
      <button id="btnRestore" type="button" style="display:none" data-i18n="v.restore">Restore Original</button>
      <a class="btn" id="btnJson" href="#" target="_blank" rel="noopener" data-i18n="v.json">Download JSON</a>
      <a class="btn" id="btnPdf" href="#" target="_blank" rel="noopener" data-i18n="v.pdf">Download PDF</a>
      <button id="btnCopyGate" type="button" data-i18n="v.copyGate">Copy CI gate command</button>
      <button id="btnCopyLink" type="button" data-i18n="v.copyLink">Copy verify link</button>
    </div>
    <div class="note" id="note">This page verifies the signed payload. If any signed field is changed, verification fails. CI gate example: <code id="gateCmd">sift audit360 gate report.json --min-score 80 --max-risk moderate</code></div>
  </div>

  <div class="box">
    <div class="k" data-i18n="v.proof">Integrity proof chain</div>
    <pre style="margin-top:8px">1) Document SHA-256 binds report content.
2) Ed25519 signature binds the hash and issuer identity.
3) Certificate ID is derived from the document hash.
4) Any signed-field change fails verification (Tamper Check).
5) CI/CD gate can enforce release policy: sift audit360 gate report.json --min-score 80 --max-risk moderate</pre>
  </div>

  <div class="box">
    <div class="k" data-i18n="v.anyFile">Verify any file (independent check)</div>
    <div class="note" style="margin-top:0;margin-bottom:10px">Upload a signed Sift certificate/audit report JSON (or signed PDF) to verify it here.</div>
    <input id="fileInput" type="file" accept=".json,.pdf,.html,application/json,application/pdf,text/html" style="color:var(--muted)" />
    <div class="actions" style="margin-top:10px"><button id="btnVerifyFile" type="button" data-i18n="v.verifyFile">Verify uploaded file</button></div>
  </div>

  <div class="box">
    <div class="k" data-i18n="v.compare">Before / After comparison (evidence delta)</div>
    <div class="note" style="margin-top:0;margin-bottom:10px">Select two signed JSON reports (before and after). Sift verifies both and shows score/risk/findings delta.</div>
    <div style="display:flex;gap:10px;flex-wrap:wrap">
      <label style="font-size:12px;color:var(--muted)">Before JSON<input id="cmpBefore" type="file" accept=".json,application/json" style="display:block;margin-top:6px;color:var(--muted)"></label>
      <label style="font-size:12px;color:var(--muted)">After JSON<input id="cmpAfter" type="file" accept=".json,application/json" style="display:block;margin-top:6px;color:var(--muted)"></label>
    </div>
    <div class="actions" style="margin-top:10px"><button id="btnCompare" type="button" data-i18n="v.compareBtn">Compare reports</button></div>
    <pre id="cmpOut" style="margin-top:10px">No comparison yet.</pre>
  </div>

  <div class="box">
    <div class="k" data-i18n="v.details">Verification details</div>
    <pre id="details">Loading…</pre>
  </div>
</div>
<script>
(function(){
  var params = new URLSearchParams(location.search);
  var id = params.get('id') || '';
  var original = null;
  var tampered = false;
  var $ = function(x){ return document.getElementById(x); };

  var V_LANG_KEY = 'sift_lang';
  var V_I18N = {
    en: {
      'v.brand':'Verification','v.badge':'Independent verification • SHA-256 + Ed25519 signature',
      'v.id':'Certificate ID','v.target':'Target','v.score':'Score / Risk','v.time':'Signed At',
      'v.grade':'Grade / Verdict','v.findings':'Findings','v.sha':'Document SHA-256','v.sig':'Signature',
      'v.gate':'CI/CD Gate (default policy)','v.tamper':'Run Tamper Check','v.restore':'Restore Original',
      'v.json':'Download JSON','v.pdf':'Download PDF','v.copyGate':'Copy CI gate command','v.copyLink':'Copy verify link',
      'v.proof':'Integrity proof chain','v.anyFile':'Verify any file (independent check)','v.verifyFile':'Verify uploaded file',
      'v.compare':'Before / After comparison (evidence delta)','v.compareBtn':'Compare reports','v.details':'Verification details',
      'v.verified':'VERIFIED','v.notVerified':'NOT VERIFIED','v.revoked':'REVOKED','v.tampered':'TAMPERED',
      'v.checking':'CHECKING','v.partial':'PARTIAL','v.unexpected':'UNEXPECTED'
    },
    uz: {
      'v.brand':'Tekshiruv','v.badge':'Mustaqil tekshiruv • SHA-256 + Ed25519 imzo',
      'v.id':'Sertifikat ID','v.target':'Maqsad','v.score':'Ball / Xavf','v.time':'Imzolangan vaqt',
      'v.grade':'Baho / Xulosa','v.findings':'Topilmalar','v.sha':'Hujjat SHA-256','v.sig':'Imzo',
      'v.gate':'CI/CD darvoza (standart siyosat)','v.tamper':'Soxtalashtirishni tekshirish','v.restore':'Asl holatini tiklash',
      'v.json':'JSON yuklab olish','v.pdf':'PDF yuklab olish','v.copyGate':'CI darvoza buyrug‘ini nusxalash','v.copyLink':'Tekshiruv havolasini nusxalash',
      'v.proof':'Butunlik isbot zanjiri','v.anyFile':'Istalgan faylni tekshirish (mustaqil)','v.verifyFile':'Yuklangan faylni tekshirish',
      'v.compare':'Oldin / keyin taqqoslash (dalil farqi)','v.compareBtn':'Hisobotlarni taqqoslash','v.details':'Tekshiruv tafsilotlari',
      'v.verified':'TASDIQLANGAN','v.notVerified':'TASDIQLANMAGAN','v.revoked':'BEKOR QILINGAN','v.tampered':'SOXTALASHTIRILGAN',
      'v.checking':'TEKSHIRILMOQDA','v.partial':'QISMAN','v.unexpected':'KUTILMAGAN'
    }
  };
  function vLang(){ try { var v=localStorage.getItem(V_LANG_KEY); if(v==='en'||v==='uz') return v; } catch(_){} return 'uz'; }
  function tr(key, fallback){
    var d = V_I18N[vLang()] || {};
    if (d[key] != null) return d[key];
    if (V_I18N.en[key] != null) return V_I18N.en[key];
    return fallback != null ? fallback : key;
  }
  function applyVLang(lang){
    if (lang !== 'en' && lang !== 'uz') lang = 'uz';
    try { localStorage.setItem(V_LANG_KEY, lang); } catch(_){}
    document.documentElement.lang = lang;
    var n = document.querySelectorAll('[data-i18n]');
    for (var i=0;i<n.length;i++) n[i].textContent = tr(n[i].getAttribute('data-i18n'));
    var b = document.querySelectorAll('[data-lang-btn]');
    for (var j=0;j<b.length;j++){ var on=b[j].getAttribute('data-lang-btn')===lang; b[j].classList.toggle('active', on); b[j].setAttribute('aria-pressed', on?'true':'false'); }
  }
  document.addEventListener('click', function(e){
    var b = e.target && e.target.closest ? e.target.closest('[data-lang-btn]') : null;
    if (!b) return;
    applyVLang(b.getAttribute('data-lang-btn'));
  });
  applyVLang(vLang());

  function setStatus(kind, title, sub){
    var s=$('status'), p=$('pill');
    s.className='status ' + (kind||'warn'); s.textContent=title;
    p.className='pill ' + (kind||''); p.textContent = kind==='ok'?tr('v.verified','VERIFIED'):(kind==='bad'?tr('v.notVerified','NOT VERIFIED'):tr('v.checking','CHECKING'));
    var titleKey = {'VERIFIED':'v.verified','NOT VERIFIED':'v.notVerified','REVOKED':'v.revoked','CHECKING':'v.checking','PARTIAL':'v.partial','Unexpected':'v.unexpected'}[title];
    if (!titleKey && String(title).indexOf('NOT VERIFIED (Tampered)') === 0) titleKey = 'v.tampered';
    if (titleKey) title = tr(titleKey, title);
    $('sub').textContent=sub||'';
  }
  function riskRank(v){
    var s=String(v||'').toLowerCase().trim().replace(/ risk$/,'').trim();
    if(s==='low') return 1; if(s==='moderate'||s==='medium') return 2; if(s==='high') return 3; if(s==='critical') return 4; return 0;
  }
  function updateGate(valid, cert, extra){
    var a=(cert&&cert.assessment)||{};
    var score = Number(a.risk_score);
    if(!isFinite(score)) score = -1;
    var risk = a.risk_level || a.verdict || a.grade || '';
    var rr = riskRank(risk);
    var max = 2; // moderate
    var minScore = 80;
    var ok = !!valid && score >= minScore && (rr>0 ? rr<=max : true);
    var gv=$('gateVerdict'), gr=$('gateReason'), box=$('gateBox');
    if(gv){ gv.textContent = ok ? 'PASS' : 'FAIL'; gv.style.color = ok ? '#22c55e' : '#ef4444'; }
    if(box){ box.style.borderColor = ok ? 'rgba(34,197,94,.35)' : 'rgba(239,68,68,.35)'; box.style.background = ok ? 'rgba(34,197,94,.06)' : 'rgba(239,68,68,.06)'; }
    if(gr){
      var reasons=[];
      reasons.push('signature=' + (valid?'valid':'invalid'));
      reasons.push('score=' + (score>=0?score:'n/a') + ' (min ' + minScore + ')');
      reasons.push('risk=' + (risk||'n/a') + ' (max moderate)');
      if(extra && extra.transparency){
        var t = extra.transparency;
        reasons.push('log=' + (t.verified ? ('anchored #' + t.index + ' (inclusion verified)') : (t.anchored ? 'anchored #' + t.index + ' (proof FAILED)' : 'not anchored')) + (t.required ? ' [required]' : ''));
      }
      if(!valid) reasons.push('reason: signature/hash verification failed');
      if(score>=0 && score<minScore) reasons.push('reason: score below threshold');
      if(rr>max && max>0) reasons.push('reason: risk above threshold');
      gr.textContent = 'Policy: signature valid AND score >= 80 AND risk <= moderate. ' + reasons.join(' • ');
    }
  }
  function showCert(cert, extra){
    setLabels('cert');
    var box=$('gateBox'); if(box){ box.style.display='block'; }
    var btnJson=$('btnJson'), btnPdf=$('btnPdf'); if(btnJson) btnJson.style.display=''; if(btnPdf) btnPdf.style.display='';
    $('f_id').textContent = cert.certificate_id || id || '—';
    var a = cert.assessment || {};
    $('f_target').textContent = a.target || '—';
    $('f_score').textContent = (a.risk_score!=null ? a.risk_score : '—') + '/100' + (a.risk_level ? (' • '+a.risk_level) : (a.grade ? (' • Grade '+a.grade) : ''));
    $('f_time').textContent = cert.signed_at || a.signed_at || '—';
    $('f_grade').textContent = (a.grade || '—') + (a.verdict ? (' • '+a.verdict) : '');
    var c = a.counts || {}; var total = (c.critical||0)+(c.high||0)+(c.medium||0)+(c.low||0)+(c.info||0);
    $('f_findings').textContent = total + ' (C'+(c.critical||0)+' H'+(c.high||0)+' M'+(c.medium||0)+' L'+(c.low||0)+')';
    $('f_sha').textContent = a.document_sha || '—';
    $('f_sig').textContent = cert.signature ? ('Ed25519 • ' + String(cert.signature).slice(0,16) + '…') : (extra && extra.signer_key ? ('Ed25519 • key ' + String(extra.signer_key).slice(0,16) + '…') : '—');
    $('details').textContent = JSON.stringify(extra || cert, null, 2);
    var valid = !!(extra && (extra.valid || extra.ok));
    updateGate(valid, cert, extra);
  }

  async function verifyRaw(raw){
    var r = await fetch('/api/certificate/verify', {method:'POST', headers:{'Content-Type':'application/json'}, body: raw});
    var t = await r.text();
    try { return {ok:r.ok, status:r.status, data: JSON.parse(t)}; } catch(e){ return {ok:r.ok, status:r.status, data:{raw:t}}; }
  }

    async function loadAuditJob(jobId){
    $('btnJson').href = '/api/audit-360/download?format=json&job_id=' + encodeURIComponent(jobId);
    $('btnPdf').href = '/api/audit-360/download?format=pdf&job_id=' + encodeURIComponent(jobId);
    setStatus('warn','Checking…','Loading signed audit report and verifying VPMP seal…');
    var r = await fetch('/api/audit-360/status?job_id=' + encodeURIComponent(jobId), {cache:'no-store'});
    if(!r.ok){ setStatus('bad','Report not found','Could not load audit job ' + jobId + '.'); $('details').textContent='HTTP '+r.status; return; }
    var st = await r.json();
    var report = st.report || (st.status && st.status.report) || st;
    if(!report || !report.certificate_id){ setStatus('bad','Report not ready','Audit report is not available yet.'); $('details').textContent=JSON.stringify(st,null,2); return; }
    // normalize to verify page shape
    var obj = {certificate_id: report.certificate_id, signed_at: report.timestamp, signature: report.vpmp_signature, assessment: {target: report.target_url, risk_score: report.resilience_score, grade: (report.scores&&report.scores.overall!=null)?('Score '+report.scores.overall):'', verdict: report.risk_level, risk_level: report.risk_level, signed_at: report.timestamp, document_sha: report.raw_evidence_hash, counts: {critical:0,high:0,medium:0,low:0,info:0}, findings: report.findings||[]}};
    // count severities
    (report.findings||[]).forEach(function(f){ var s=String(f.severity||'').toLowerCase(); if(obj.assessment.counts[s]!=null) obj.assessment.counts[s]++; else obj.assessment.counts.info++; });
    original = JSON.stringify({report: report});
    window.__auditReport = report;
    var v = await fetch('/api/audit-360/verify', {method:'POST', headers:{'Content-Type':'application/json'}, body: original});
    var vd = await v.json().catch(function(){return {};});
    showCert(obj, vd);
    renderEmbeddedProof(report.transparency);
    renderEmbeddedRevocation(report);
    renderIssuerStatement(obj, vd);
    if(vd && (vd.valid || vd.ok)){
      var amsg = 'VPMP signature and certificate ID match the sealed audit report. This report was not modified after signing.';
      var at = vd.transparency;
      if(at && at.verified){ amsg += ' Logged at leaf ' + at.index + ' (inclusion proof verified).'; }
      setStatus('ok','VERIFIED',amsg);
    } else {
      setStatus('bad','NOT VERIFIED',(vd && (vd.error||vd.reason)) || 'Verification failed.');
    }
  }

  function b64DecodeUnicode(str){
    try {
      var b = String(str||'').replace(/-/g,'+').replace(/_/g,'/');
      while (b.length % 4) b += '=';
      return decodeURIComponent(Array.prototype.map.call(atob(b), function(c){ return '%' + ('00'+c.charCodeAt(0).toString(16)).slice(-2); }).join(''));
    } catch(e) { return atob(str); }
  }
  function setLabels(mode){
    var labels = {
      cert: ['Certificate ID','Target','Score / Risk','Signed At','Grade / Verdict','Findings','Document SHA-256','Signature'],
      url:  ['Verdict ID','Checked URL','Risk / Verdict','Issued At','Verdict / Brand','Signals','Checks Digest (SHA-256)','Signature']
    };
    var l = labels[mode] || labels.cert;
    var keys=['f_id','f_target','f_score','f_time','f_grade','f_findings','f_sha','f_sig'];
    for(var i=0;i<keys.length;i++){ var el=$(keys[i]); if(el && el.previousElementSibling) el.previousElementSibling.textContent = l[i]; }
    var h = document.querySelector('.hero .note#note'); // no-op
  }
  function showUrlVerdict(v, extra){
    setLabels('url');
    $('f_id').textContent = v.verdict_id || '—';
    $('f_target').textContent = v.normalized_url || v.final_url || v.host || '—';
    $('f_score').textContent = (v.risk_score!=null ? v.risk_score : '—') + '/100' + (v.risk_level ? (' • ' + v.risk_level) : (v.verdict ? (' • ' + v.verdict) : ''));
    $('f_time').textContent = v.issued_at || '—';
    $('f_grade').textContent = (v.verdict || '—') + (v.impersonated_brand ? (' • looks like ' + v.impersonated_brand) : '');
    $('f_findings').textContent = (v.signals && v.signals.length) ? (v.signals.length + ' signal(s)') : '—';
    $('f_sha').textContent = v.checks_digest || '—';
    $('f_sig').textContent = v.signature ? ('Ed25519 • ' + String(v.signature).slice(0,16) + '…') : '—';
    $('details').textContent = JSON.stringify(extra || v, null, 2);
    var box=$('gateBox'); if(box){ box.style.display='none'; }
    var btnJson=$('btnJson'), btnPdf=$('btnPdf'); if(btnJson) btnJson.style.display='none'; if(btnPdf) btnPdf.style.display='none';
    var gc=$('gateCmd'); if(gc) gc.textContent='Signed URL verdict (Ed25519). Verify by opening this link or uploading the signed JSON.';
  }
  async function loadUrlVerdict(){
    var id = params.get('urlverdict_id') || '';
    var rawB64 = params.get('urlverdict') || '';
    if(!id && !rawB64) return false;
    setStatus('warn','Checking…','Verifying signed URL safety verdict…');
    try {
      var v = null;
      if(id){
        var gr = await fetch('/api/insights/url-check/verdict?id=' + encodeURIComponent(id), {cache:'no-store'});
        var gd = await gr.json().catch(function(){return {};});
        if(!gr.ok || !gd || !gd.signed_verdict) throw new Error((gd && gd.error) || 'Signed verdict not found');
        v = gd.signed_verdict;
      } else {
        var raw = b64DecodeUnicode(rawB64);
        v = JSON.parse(raw);
      }
      original = JSON.stringify(v);
      window.__urlVerdict = v;
      var r = await fetch('/api/insights/url-check/verify', {method:'POST', headers:{'Content-Type':'application/json'}, body: original});
      var vr = await r.json().catch(function(){return {};});
      showUrlVerdict(v, vr);
      if(vr && vr.ok){
        var extra = (v.impersonated_brand ? (' Possible impersonation: ' + v.impersonated_brand + (v.official_domain ? (' (official: ' + v.official_domain + ')') : '') + '.') : '');
        setStatus('ok','VERIFIED','Signed URL verdict is authentic. This result was not modified after signing.' + extra);
      } else {
        setStatus('bad','NOT VERIFIED',(vr && vr.errors && vr.errors[0]) || 'Verification failed.');
      }
      $('btnTamper').style.display='inline-block'; $('btnRestore').style.display='none';
      $('note').textContent = 'This page verifies a signed URL safety verdict. If any signed field is changed, verification fails.';
      return true;
    } catch(e) {
      setStatus('bad','Invalid verdict link', String(e));
      $('details').textContent = String(e);
      return true;
    }
  }

  async function load(){
    var hasUrlVerdict = await loadUrlVerdict();
    if(hasUrlVerdict) return;
    var jobId = params.get('audit360_job') || params.get('job') || '';
    if(jobId){ return loadAuditJob(jobId); }
    var certId = params.get('cert') || id || '';
    if(!certId){ setStatus('bad','Missing certificate ID','Open this page from a QR code or add ?id=<certificate_id>. You can also upload a signed URL verdict JSON below.'); return; }
    id = certId;
    $('btnJson').href = '/api/certificate/download/' + encodeURIComponent(id) + '?format=json';
    $('btnPdf').href = '/api/certificate/download/' + encodeURIComponent(id) + '?format=pdf';
    var gc=$('gateCmd'); if(gc) gc.textContent='sift audit360 gate report.json --min-score 80 --max-risk moderate  # (certificate verify uses: sift certificate verify cert.json)';
    setStatus('warn','Checking…','Loading signed certificate and verifying signature…');
    var r = await fetch('/api/certificate/download/' + encodeURIComponent(id) + '?format=json', {cache:'no-store'});
    if(!r.ok){ setStatus('bad','Certificate not found','Could not load certificate ' + id + '. Make sure this QR was opened on the same Sift dashboard host.'); $('details').textContent='HTTP '+r.status; return; }
    original = await r.text();
    var obj = JSON.parse(original);
    var v = await verifyRaw(original);
    showCert(obj, v.data);
    renderEmbeddedProof(obj.transparency);
    renderEmbeddedRevocation(obj);
    renderIssuerStatement(obj, v.data);
    if(v.data && v.data.valid){
      var tmsg = 'Signature and document hash match. This certificate was not modified after signing.';
      var t = v.data.transparency;
      if(t && t.verified){ tmsg += ' Logged at leaf ' + t.index + ' (inclusion proof verified).'; }
      else if(t && t.required){ tmsg += ' Transparency is required but this certificate is not anchored.'; }
      setStatus('ok','VERIFIED',tmsg);
    } else {
      setStatus('bad','NOT VERIFIED',(v.data && (v.data.error||v.data.reason)) || 'Verification failed.');
    }
    // Cross-link with the source 360° audit report (same certificate ID).
    try {
      var certId = obj && obj.certificate_id ? String(obj.certificate_id) : '';
      if(certId){
        var ar = await fetch('/api/audit-360/by-certificate?certificate_id=' + encodeURIComponent(certId), {cache:'no-store'});
        if(ar.ok){
          var ad = await ar.json().catch(function(){return {};});
          if(ad && ad.ok && ad.report){
            var report = ad.report;
            var orig = JSON.stringify({report: report});
            var vr = await fetch('/api/audit-360/verify', {method:'POST', headers:{'Content-Type':'application/json'}, body: orig});
            var vd = await vr.json().catch(function(){return {};});
            var box = $('gateBox');
            if(box){ box.style.display='block'; }
            var gv = $('gateVerdict'), gr = $('gateReason');
            var aok = !!(vd && (vd.valid||vd.ok));
            if(gv){ gv.textContent = aok ? 'PASS' : 'FAIL'; gv.style.color = aok ? '#22c55e' : '#ef4444'; }
            if(box){ box.style.borderColor = aok ? 'rgba(34,197,94,.35)' : 'rgba(239,68,68,.35)'; box.style.background = aok ? 'rgba(34,197,94,.06)' : 'rgba(239,68,68,.06)'; }
            var reasons=[];
            reasons.push('certificate=' + (v.data && v.data.valid ? 'valid':'invalid'));
            reasons.push('audit360=' + (aok ? 'signed':'unsigned'));
            reasons.push('target=' + (report.target_url||obj.assessment&&obj.assessment.target||'—'));
            reasons.push('score=' + (report.resilience_score!=null?report.resilience_score:'—') + '/100');
            reasons.push('risk=' + (report.risk_level||obj.assessment&&obj.assessment.risk_level||'—'));
            if(gr){ gr.textContent = 'Combined gate: certificate signature AND audit360 seal must both be valid. ' + reasons.join(' • '); }
            $('details').textContent = JSON.stringify({certificate: v.data, audit360: vd, report: report}, null, 2);
            if(aok && (v.data && v.data.valid)){
              setStatus('ok','VERIFIED','Certificate + 360° audit report both cryptographically verified. This release is attested and untampered.');
            } else if(!aok){
              setStatus('warn','PARTIAL','Certificate verified, but no signed 360° audit report found for this certificate ID.');
            }
          }
        }
      }
    } catch(e){
      // Non-fatal: certificate verification result stands on its own.
    }
  }

  function tamper(){
    if(!original) return;
    try {
      var payload = JSON.parse(original);
      if(payload && payload.kind === 'sift-url-safety-verdict'){
        var v = JSON.parse(JSON.stringify(payload));
        v.verdict = 'SAFE';
        v.risk_level = 'LOW';
        v.risk_score = 5;
        v.summary = 'This link looks safe. (TAMPERED DEMO)';
        var raw = JSON.stringify(v);
        fetch('/api/insights/url-check/verify', {method:'POST', headers:{'Content-Type':'application/json'}, body: raw}).then(function(r){return r.json();}).then(function(vr){
          showUrlVerdict(v, vr);
          if(vr && vr.ok) setStatus('warn','Unexpected','Tampered sample still verified (unexpected).');
          else setStatus('bad','NOT VERIFIED (Tampered)','Tamper check: the verdict was changed from RISKY to SAFE, but the signature no longer matches. Sift rejects this verdict.');
          $('btnTamper').style.display='none'; $('btnRestore').style.display='inline-block';
          $('note').textContent = 'Tamper check runs locally in this page. The original signed verdict remains unchanged.';
        }).catch(function(e){ setStatus('bad','Verify error', String(e)); });
        return;
      }
      if(payload.report){
        var report = JSON.parse(JSON.stringify(payload.report));
        if(typeof report.resilience_score === 'number') report.resilience_score = Math.max(0, report.resilience_score - 13);
        report.risk_level = (report.risk_level || 'RISK') + ' (TAMPERED DEMO)';
        if(Array.isArray(report.findings) && report.findings.length>0){ report.findings[0].title = (report.findings[0].title||'Finding') + ' [tampered]'; }
        var raw = JSON.stringify({report: report});
        fetch('/api/audit-360/verify', {method:'POST', headers:{'Content-Type':'application/json'}, body: raw}).then(function(r){return r.json();}).then(function(vr2){
          var obj = {certificate_id: report.certificate_id, signed_at: report.timestamp, signature: report.vpmp_signature, assessment: {target: report.target_url, risk_score: report.resilience_score, verdict: report.risk_level, risk_level: report.risk_level, signed_at: report.timestamp, document_sha: report.raw_evidence_hash, counts:{critical:0,high:0,medium:0,low:0,info:0}, findings: report.findings||[]}};
          (report.findings||[]).forEach(function(f){ var s=String(f.severity||'').toLowerCase(); if(obj.assessment.counts[s]!=null) obj.assessment.counts[s]++; else obj.assessment.counts.info++; });
          showCert(obj, vr2);
          if(vr2 && (vr2.valid||vr2.ok)) setStatus('warn','Unexpected','Tampered sample still verified (unexpected).');
          else setStatus('bad','NOT VERIFIED (Tampered)','Tamper check: signed report fields were changed. Signature/hash no longer match, so Sift rejects this report.');
          $('btnTamper').style.display='none'; $('btnRestore').style.display='inline-block';
          $('note').textContent = 'Tamper check runs locally in this page. The original signed report remains unchanged.';
        });
        return;
      }
      var obj = JSON.parse(original);
      if(obj.assessment){
        if(typeof obj.assessment.risk_score === 'number') obj.assessment.risk_score = Math.max(0, obj.assessment.risk_score - 13);
        obj.assessment.verdict = (obj.assessment.verdict || 'VERDICT') + ' (TAMPERED DEMO)';
        if(Array.isArray(obj.assessment.findings) && obj.assessment.findings.length>0){ obj.assessment.findings[0].title = (obj.assessment.findings[0].title||'Finding') + ' [tampered]'; }
      }
      var raw2 = JSON.stringify(obj);
      verifyRaw(raw2).then(function(vr3){
        showCert(obj, vr3.data);
        if(vr3.data && vr3.data.valid){ setStatus('warn','Unexpected','Tampered sample still verified (unexpected).'); }
        else { setStatus('bad','NOT VERIFIED (Tampered)','Tamper check: signed fields were changed. Signature/hash no longer match, so Sift rejects this report.'); }
        $('btnTamper').style.display='none'; $('btnRestore').style.display='inline-block';
        $('note').textContent = 'Tamper check runs locally in this page. The original signed file remains unchanged.';
      }).catch(function(e){ setStatus('bad','Verify error', String(e)); });
    } catch(e){ setStatus('bad','Tamper error', String(e)); }
  }

  function restore(){
    if(!original) return;
    try {
      var payload = JSON.parse(original);
      if(payload && payload.kind === 'sift-url-safety-verdict'){
        (async function(){
          var v = JSON.parse(original);
          var r = await fetch('/api/insights/url-check/verify', {method:'POST', headers:{'Content-Type':'application/json'}, body: original});
          var vr = await r.json().catch(function(){return {};});
          showUrlVerdict(v, vr);
          if(vr && vr.ok) setStatus('ok','VERIFIED','Original signed URL verdict restored. Signature matches.');
          else setStatus('bad','NOT VERIFIED',(vr && vr.errors && vr.errors[0]) || 'Verification failed.');
        })().catch(function(e){ setStatus('bad','Error', String(e)); });
        $('btnTamper').style.display='inline-block'; $('btnRestore').style.display='none';
        $('note').textContent = 'This page verifies a signed URL safety verdict. If any signed field is changed, verification fails.';
        return;
      }
      if(payload.report){
        (async function(){
          var report = payload.report;
          var obj = {certificate_id: report.certificate_id, signed_at: report.timestamp, signature: report.vpmp_signature, assessment: {target: report.target_url, risk_score: report.resilience_score, grade: (report.scores&&report.scores.overall!=null)?('Score '+report.scores.overall):'', verdict: report.risk_level, risk_level: report.risk_level, signed_at: report.timestamp, document_sha: report.raw_evidence_hash, counts:{critical:0,high:0,medium:0,low:0,info:0}, findings: report.findings||[]}};
          (report.findings||[]).forEach(function(f){ var ss=String(f.severity||'').toLowerCase(); if(obj.assessment.counts[ss]!=null) obj.assessment.counts[ss]++; else obj.assessment.counts.info++; });
          var v = await fetch('/api/audit-360/verify', {method:'POST', headers:{'Content-Type':'application/json'}, body: original});
          var vd = await v.json().catch(function(){return {};});
          showCert(obj, vd);
          if(vd && (vd.valid||vd.ok)) setStatus('ok','VERIFIED','Original report restored. Signature and evidence hash match.');
          else setStatus('bad','NOT VERIFIED',(vd && (vd.error||vd.reason)) || 'Verification failed.');
        })().catch(function(e){ setStatus('bad','Error', String(e)); });
      } else {
        (async function(){
          var obj = JSON.parse(original);
          var v = await verifyRaw(original);
          showCert(obj, v.data);
          if(v.data && v.data.valid) setStatus('ok','VERIFIED','Original certificate restored. Signature and document hash match.');
          else setStatus('bad','NOT VERIFIED',(v.data && (v.data.error||v.data.reason)) || 'Original could not be verified.');
        })().catch(function(e){ setStatus('bad','Error', String(e)); });
      }
    } catch(e) { setStatus('bad','Error', String(e)); }
    $('btnTamper').style.display='inline-block'; $('btnRestore').style.display='none';
    $('note').textContent = 'This page verifies the signed payload. If any signed field is changed, verification fails.';
  }

  async function verifyUploadedFile(){
    var inp=$('fileInput'); if(!inp.files || !inp.files[0]){ setStatus('bad','No file selected','Choose a signed JSON/PDF/HTML file first.'); return; }
    var f=inp.files[0];
    setStatus('warn','Checking…','Verifying uploaded file: ' + f.name);
    var buf = await f.arrayBuffer();
    var bytes = new Uint8Array(buf);
    var isPdf = f.name.toLowerCase().endsWith('.pdf') || (bytes.length>=4 && bytes[0]===0x25 && bytes[1]===0x50 && bytes[2]===0x44 && bytes[3]===0x46);
    var isHtml = f.name.toLowerCase().endsWith('.html') || f.name.toLowerCase().endsWith('.htm');
    var bodyText = (!isPdf) ? new TextDecoder().decode(buf) : '';

    if(!isPdf){
      try {
        var obj = JSON.parse(bodyText);
        if(obj && obj.kind === 'sift-url-safety-verdict'){
          original = JSON.stringify(obj);
          window.__urlVerdict = obj;
          var vr = await fetch('/api/insights/url-check/verify', {method:'POST', headers:{'Content-Type':'application/json'}, body: original});
          var vrd = await vr.json().catch(function(){return {};});
          showUrlVerdict(obj, vrd);
          if(vrd && vrd.ok) setStatus('ok','VERIFIED','Uploaded URL safety verdict is authentic. Signature matches.');
          else setStatus('bad','NOT VERIFIED',(vrd && vrd.errors && vrd.errors[0]) || 'Verification failed.');
          $('btnTamper').style.display='inline-block'; $('btnRestore').style.display='none';
          return;
        }
        var report = pickAudit360Report(obj);
        if(report){
          original = JSON.stringify({report: report});
          var v = await fetch('/api/audit-360/verify', {method:'POST', headers:{'Content-Type':'application/json'}, body: original});
          var vd = await v.json().catch(function(){return {};});
          var certObj = {certificate_id: report.certificate_id, signed_at: report.timestamp, signature: report.vpmp_signature, assessment: {target: report.target_url, risk_score: report.resilience_score, grade: (report.scores&&report.scores.overall!=null)?('Score '+report.scores.overall):'', verdict: report.risk_level, risk_level: report.risk_level, signed_at: report.timestamp, document_sha: report.raw_evidence_hash, counts:{critical:0,high:0,medium:0,low:0,info:0}, findings: report.findings||[]}};
          (report.findings||[]).forEach(function(ff){ var ss=String(ff.severity||'').toLowerCase(); if(certObj.assessment.counts[ss]!=null) certObj.assessment.counts[ss]++; else certObj.assessment.counts.info++; });
          showCert(certObj, vd);
          if(vd && (vd.valid||vd.ok)) setStatus('ok','VERIFIED','Uploaded audit report is authentic. Signature/hash match.');
          else setStatus('bad','NOT VERIFIED',(vd && (vd.error||vd.reason)) || 'Verification failed.');
          $('btnTamper').style.display='inline-block'; $('btnRestore').style.display='none';
          return;
        }
        if(obj && obj.certificate_id && (obj.signature || obj.assessment)){
          original = JSON.stringify(obj);
          var v2 = await verifyRaw(original);
          showCert(obj, v2.data);
          if(v2.data && v2.data.valid) setStatus('ok','VERIFIED','Uploaded certificate is authentic. Signature/hash match.');
          else setStatus('bad','NOT VERIFIED',(v2.data && (v2.data.error||v2.data.reason)) || 'Verification failed.');
          $('btnTamper').style.display='inline-block'; $('btnRestore').style.display='none';
          return;
        }
      } catch(e) {
        // not JSON; fall through (HTML/PDF handled below)
      }
    }

    var headers = {'Content-Type': isPdf ? 'application/pdf' : (isHtml ? 'text/html' : 'application/json')};
    var body = isPdf ? buf : bodyText;
    var r = await fetch('/api/certificate/verify', {method:'POST', headers: headers, body: body});
    var t = await r.text(); var vd2={}; try{vd2=JSON.parse(t);}catch(e){vd2={raw:t};}
    $('details').textContent = JSON.stringify(vd2,null,2);
    if(vd2 && vd2.valid){ setStatus('ok','VERIFIED','Uploaded file is authentic. Signature/hash match.'); $('f_id').textContent=vd2.certificate_id||'—'; $('f_target').textContent=vd2.target||'—'; $('f_score').textContent=(vd2.risk_score!=null?vd2.risk_score:'—')+'/100'; $('f_grade').textContent=(vd2.grade||'—') + (vd2.verdict?(' • '+vd2.verdict):''); $('f_sig').textContent='Verified'; }
    else { setStatus('bad','NOT VERIFIED',(vd2 && (vd2.error||vd2.reason)) || 'Verification failed.'); }
  }

  async function readJsonFile(inputId){
    var inp=$(inputId); if(!inp.files||!inp.files[0]) throw new Error('Select both before/after JSON files.');
    return JSON.parse(await inp.files[0].text());
  }
  function pickAudit360Report(obj){
    if(!obj || typeof obj !== 'object') return null;
    if(obj.report && obj.report.certificate_id && (obj.report.vpmp_signature || obj.report.raw_evidence_hash)) return obj.report;
    if(obj.certificate_id && (obj.vpmp_signature || obj.raw_evidence_hash) && (obj.resilience_score != null || obj.risk_level)) return obj;
    // status payload shape: {job_id, state, report:{...}}
    if(obj.state && obj.report && obj.report.certificate_id) return obj.report;
    return null;
  }
  function summarizeReport(obj){
    var report = pickAudit360Report(obj);
    if(report){
      var counts={critical:0,high:0,medium:0,low:0,info:0};
      (report.findings||[]).forEach(function(f){ var s=String(f.severity||'').toLowerCase(); if(counts[s]==null) counts[s]=0; counts[s]++; });
      return {kind:'audit360', id:report.certificate_id, target:report.target_url||'', score:Number(report.resilience_score||0), risk:report.risk_level||'', counts:counts, raw:report};
    }
    var cert = obj || {};
    var a=cert.assessment||{};
    return {kind:'certificate', id:cert.certificate_id||'', target:a.target||'', score:Number(a.risk_score||0), risk:a.risk_level||a.grade||'', counts:a.counts||{}, raw:cert};
  }
  async function verifyAny(obj){
    var report = pickAudit360Report(obj);
    if(report){
      var r=await fetch('/api/audit-360/verify',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({report:report})});
      return await r.json().catch(function(){return {ok:false,valid:false,error:'bad json'};});
    }
    var r2=await fetch('/api/certificate/verify',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(obj)});
    return await r2.json().catch(function(){return {ok:false,valid:false,error:'bad json'};});
  }
  async function compareReports(){
    var before=await readJsonFile('cmpBefore');
    var after=await readJsonFile('cmpAfter');
    $('cmpOut').textContent='Verifying both reports…';
    var [vb,va]=await Promise.all([verifyAny(before), verifyAny(after)]);
    var B=summarizeReport(before), A=summarizeReport(after);
    var dScore=A.score-B.score;
    var lines=[];
    lines.push('BEFORE: ' + B.id + ' | score=' + B.score + ' | risk=' + B.risk + ' | valid=' + !!(vb.valid||vb.ok));
    lines.push('AFTER:  ' + A.id + ' | score=' + A.score + ' | risk=' + A.risk + ' | valid=' + !!(va.valid||va.ok));
    lines.push('');
    lines.push('DELTA: score ' + (dScore>=0?'+':'') + dScore + ' (' + B.score + ' -> ' + A.score + ')');
    lines.push('RISK:  ' + (B.risk||'-') + ' -> ' + (A.risk||'-'));
    function c(x,k){ return Number((x.counts&&x.counts[k])||0); }
    ['critical','high','medium','low','info'].forEach(function(k){
      var delta=c(A,k)-c(B,k);
      if(c(B,k)||c(A,k)||delta) lines.push(k.toUpperCase()+': ' + c(B,k) + ' -> ' + c(A,k) + ' (' + (delta>=0?'+':'') + delta + ')');
    });
    if(!(vb.valid||vb.ok) || !(va.valid||va.ok)){
      lines.push('');
      lines.push('WARNING: one or both reports failed verification. Delta is shown, but trust it only after fixing verification.');
      if(!(vb.valid||vb.ok)) lines.push('Before verify error: ' + (vb.error||vb.reason||'invalid'));
      if(!(va.valid||va.ok)) lines.push('After verify error: ' + (va.error||va.reason||'invalid'));
    } else {
      lines.push('');
      lines.push('Both reports are cryptographically verified. Delta is based on signed evidence.');
    }
    $('cmpOut').textContent=lines.join('\n');
  }

  $('btnTamper').addEventListener('click', tamper);
  $('btnRestore').addEventListener('click', restore);
  $('btnVerifyFile').addEventListener('click', function(){ verifyUploadedFile().catch(function(e){ setStatus('bad','Error', String(e)); }); });
  var cmpBtn=$('btnCompare'); if(cmpBtn) cmpBtn.addEventListener('click', function(){ compareReports().catch(function(e){ $('cmpOut').textContent='Compare error: '+String(e); }); });
  var gateBtn=$('btnCopyGate'); if(gateBtn) gateBtn.addEventListener('click', function(){
    var txt = ($('gateCmd') && $('gateCmd').textContent) || 'sift audit360 gate report.json --min-score 80 --max-risk moderate';
    if(navigator.clipboard && navigator.clipboard.writeText){ navigator.clipboard.writeText(txt).then(function(){ gateBtn.textContent='Copied'; setTimeout(function(){ gateBtn.textContent='Copy CI gate command'; },1200); }); }
    else { $('details').textContent = txt + '\n\n' + $('details').textContent; }
  });
  var copyLinkBtn=$('btnCopyLink'); if(copyLinkBtn) copyLinkBtn.addEventListener('click', function(){
    var txt = window.location.href;
    if(navigator.clipboard && navigator.clipboard.writeText){ navigator.clipboard.writeText(txt).then(function(){ copyLinkBtn.textContent='Copied'; setTimeout(function(){ copyLinkBtn.textContent='Copy verify link'; },1200); }); }
    else { $('details').textContent = txt + '\n\n' + $('details').textContent; }
  });
  load().catch(function(e){ setStatus('bad','Error', String(e)); $('details').textContent=String(e); });
})();

/* ---- Embedded transparency proof: independent browser verification ----
   The Merkle math and (when the browser exposes Ed25519 in WebCrypto) the
   signatures are re-checked here, sharing no code with the Go verifier. The
   artifact-to-anchor binding needs Go's canonical serialization and is done by
   the server; this proves the proof itself is internally sound. */

function hexToBytesJS(hex) {
  var out = new Uint8Array(hex.length / 2);
  for (var i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
  return out;
}

function sha256JS(bytes) {
  return crypto.subtle.digest('SHA-256', bytes).then(function(d) { return new Uint8Array(d); });
}

function nodeHashJS2(left, right) {
  var buf = new Uint8Array(1 + left.length + right.length);
  buf[0] = 1;
  buf.set(left, 1);
  buf.set(right, 1 + left.length);
  return sha256JS(buf);
}

function verifyInclusionJS2(index, size, leaf, proof, root) {
  var fn = index, sn = size - 1, r = leaf;
  var chain = Promise.resolve();
  proof.forEach(function(p) {
    chain = chain.then(function() {
      if (fn % 2 === 1 || fn === sn) {
        return nodeHashJS2(p, r).then(function(nr) {
          r = nr;
          while (fn % 2 === 0 && fn !== 0) { fn >>= 1; sn >>= 1; }
        });
      }
      return nodeHashJS2(r, p).then(function(nr) { r = nr; });
    }).then(function() {
      fn >>= 1; sn >>= 1;
    });
  });
  return chain.then(function() {
    var a = r, b = root, ok = a.length === b.length;
    for (var i = 0; ok && i < a.length; i++) if (a[i] !== b[i]) ok = false;
    return ok && sn === 0;
  });
}

// goJSONString mirrors Go's encoding/json string escaping, so the anchor's
// canonical bytes match what the log hashed.
function goJSONString(s) {
  var out = '"';
  for (var i = 0; i < s.length; i++) {
    var c = s.charCodeAt(i);
    if (c === 0x22) out += '\\"';
    else if (c === 0x5c) out += '\\\\';
    else if (c === 0x0a) out += '\\n';
    else if (c === 0x0d) out += '\\r';
    else if (c === 0x09) out += '\\t';
    else if (c === 0x3c) out += '\\u003c';
    else if (c === 0x3e) out += '\\u003e';
    else if (c === 0x26) out += '\\u0026';
    else if (c === 0x2028) out += '\\u2028';
    else if (c === 0x2029) out += '\\u2029';
    else if (c < 0x20) out += '\\u' + ('000' + c.toString(16)).slice(-4);
    else out += s.charAt(i);
  }
  return out + '"';
}

function anchorBytesJS(a) {
  return new TextEncoder().encode('{"kind":' + goJSONString(a.kind) +
    ',"id":' + goJSONString(a.id) + ',"sha256":' + goJSONString(a.sha256) +
    ',"time":' + goJSONString(a.time) + '}');
}

async function ed25519VerifyJS(pubHex, msg, sigHex) {
  try {
    var key = await crypto.subtle.importKey('raw', hexToBytesJS(pubHex), {name: 'Ed25519'}, false, ['verify']);
    return await crypto.subtle.verify('Ed25519', key, hexToBytesJS(sigHex), msg);
  } catch (e) {
    return null; // this browser does not expose Ed25519 in WebCrypto
  }
}

async function verifyEmbeddedProof(b) {
  var leaf = await sha256JS((function() {
    var ab = anchorBytesJS(b.anchor);
    var buf = new Uint8Array(1 + ab.length);
    buf[0] = 0; buf.set(ab, 1); return buf;
  })());
  var proof = (b.audit_path || []).map(hexToBytesJS);
  var inclusion = await verifyInclusionJS2(b.leaf_index, b.tree_head.tree_size, leaf, proof, hexToBytesJS(b.tree_head.root_hash));
  var headMsg = new TextEncoder().encode('sift-translog/v1\n' + b.tree_head.tree_size + '\n' +
    b.tree_head.root_hash + '\n' + b.tree_head.timestamp);
  var head = await ed25519VerifyJS(b.tree_head.public_key, headMsg, b.tree_head.signature);
  var witness = null;
  if (b.witness_cosignature) {
    var c = b.witness_cosignature;
    var wMsg = new TextEncoder().encode('sift-witness/v1\n' + c.tree_size + '\n' + c.root_hash + '\n' +
      c.timestamp + '\n' + c.witness_key);
    witness = await ed25519VerifyJS(c.witness_key, wMsg, c.signature);
  }
  return {inclusion: inclusion, head: head, witness: witness};
}

/* ---- Embedded revocation ---- */

function revocationMsgJS(st) {
  return new TextEncoder().encode(st.version + '\n' + st.artifact_kind + '\n' + st.artifact_id + '\n' +
    st.artifact_sha256 + '\n' + st.revoked_at + '\n' + (st.reason || '') + '\n' + st.issuer_key);
}

function bytesToHexJS(b) {
  var out = '';
  for (var i = 0; i < b.length; i++) out += ('0' + b[i].toString(16)).slice(-2);
  return out;
}

function statementBytesJS(st) {
  var out = '{"version":' + goJSONString(st.version) +
    ',"artifact_kind":' + goJSONString(st.artifact_kind) +
    ',"artifact_id":' + goJSONString(st.artifact_id) +
    ',"artifact_sha256":' + goJSONString(st.artifact_sha256);
  if (st.reason) out += ',"reason":' + goJSONString(st.reason);
  out += ',"revoked_at":' + goJSONString(st.revoked_at) +
    ',"issuer_key":' + goJSONString(st.issuer_key) +
    ',"signature":' + goJSONString(st.signature) + '}';
  return new TextEncoder().encode(out);
}

async function verifyRevocationProofJS(rev, cert) {
  var st = rev.statement;
  var signature = await ed25519VerifyJS(st.issuer_key, revocationMsgJS(st), st.signature);
  var matches = (!cert.certificate_id || st.artifact_id === cert.certificate_id) &&
    (!cert.public_key || st.issuer_key === cert.public_key);
  var logged = null;
  if (rev.bundle && rev.bundle.tree_head) {
    // The log anchors the ANCHOR RECORD, whose sha256 commits to the statement.
    var stmtHash = bytesToHexJS(await sha256JS(statementBytesJS(st)));
    var anchorOK = rev.bundle.anchor.kind === 'revocation' &&
      rev.bundle.anchor.id === st.artifact_id && rev.bundle.anchor.sha256 === stmtHash;
    var leaf = await sha256JS((function() {
      var ab = anchorBytesJS(rev.bundle.anchor);
      var buf = new Uint8Array(1 + ab.length);
      buf[0] = 0; buf.set(ab, 1); return buf;
    })());
    var included = await verifyInclusionJS2(rev.bundle.leaf_index, rev.bundle.tree_head.tree_size, leaf,
      (rev.bundle.audit_path || []).map(hexToBytesJS), hexToBytesJS(rev.bundle.tree_head.root_hash));
    logged = anchorOK && included;
  }
  return {signature: signature, matches: matches, logged: logged};
}

function renderEmbeddedRevocation(cert) {
  var rev = cert && cert.revocation;
  if (!rev || !rev.statement) return;
  var st = rev.statement;
  verifyRevocationProofJS(rev, cert).then(function(r) {
    var msg = 'Revocation: signature ' + (r.signature ? 'OK' : 'FAIL') +
      ', ' + (r.matches ? 'matches this artifact' : 'DOES NOT match this artifact') +
      (rev.bundle ? ', logged: ' + (r.logged ? 'PASS' : 'FAIL') : ', not logged');
    if (r.signature && r.matches) {
      setStatus('bad', 'REVOKED', 'This artifact was revoked at ' + st.revoked_at +
        (st.reason ? (' (' + st.reason + ')') : '') + '. ' + msg);
      var pill = document.getElementById('pill');
      if (pill) { pill.className = 'pill bad'; pill.textContent = tr('v.revoked','REVOKED'); }
    }
    var el = document.getElementById('proofNote');
    if (el) el.textContent = (el.textContent ? el.textContent + ' · ' : '') + msg;
  }).catch(function(e) {
    var el = document.getElementById('proofNote');
    if (el) el.textContent += ' · revocation check failed: ' + e;
  });
}

/* ---- Issuer statement ---- */

function issuerMsgJS(st) {
  var out = st.version + '\n' + st.issuer + '\n' + st.sequence + '\n' + (st.previous_hash || '') + '\n' + st.issued_at + '\n';
  (st.keys || []).forEach(function(k) {
    out += k.key + '|' + k.status + '|' + (k.not_before || '') + '|' + (k.not_after || '') + '|' + (k.note || '') + '\n';
  });
  return new TextEncoder().encode(out + st.signer_key);
}

// issuerAt is the time to judge a key at: the artifact's own signing time when
// it has one, so a certificate signed before a rotation is not refused just
// because it is verified later.
function issuerAt(cert) {
  var s = cert && cert.signed_at;
  if (s) { var t = Date.parse(s); if (!isNaN(t)) return t; }
  return Date.now();
}

// issuerKeyUsable mirrors the Go trust-store rule in the browser: a
// compromised key never, an expired key never, a retired key only for
// signatures made before retirement (exclusive, because certificate
// timestamps have second precision), and an unreadable window fails closed.
function issuerKeyUsable(entry, at) {
  if (!entry) return {usable: false, why: 'not listed'};
  if (entry.status === 'compromised') return {usable: false, why: 'compromised'};
  if (entry.not_before) {
    var nb = Date.parse(entry.not_before);
    if (isNaN(nb) || at < nb) return {usable: false, why: 'before its validity window'};
  }
  if (entry.not_after) {
    var na = Date.parse(entry.not_after);
    if (isNaN(na)) return {usable: false, why: 'unreadable validity window'};
    if (entry.status === 'superseded') {
      na = Math.floor(na / 1000) * 1000;
      if (at >= na) return {usable: false, why: 'retired before this signature'};
    } else if (at > na) {
      return {usable: false, why: 'expired'};
    }
  }
  return {usable: true, why: entry.status || 'listed'};
}

async function verifyIssuerStatementJS(st, cert) {
  var signature = await ed25519VerifyJS(st.signer_key, issuerMsgJS(st), st.signature);
  var entry = null;
  (st.keys || []).forEach(function(k) { if (k.key === cert.public_key) entry = k; });
  var use = issuerKeyUsable(entry, issuerAt(cert));
  return {signature: signature, listed: entry !== null, status: entry ? entry.status : 'unknown', usable: use.usable, why: use.why};
}

function renderIssuerStatement(cert, extra) {
  var st = extra && extra.issuer_statement;
  if (!st) return;
  verifyIssuerStatementJS(st, cert).then(function(r) {
    var msg = 'Issuer statement ' + st.sequence + ': signature ' + (r.signature ? 'OK' : 'FAIL') +
      ', signer key ' + (r.listed ? (r.status || 'listed') : 'NOT LISTED');
    if (r.listed && !r.usable) {
      msg += ' (' + r.why + '; do not trust)';
    } else if (r.listed && r.status === 'superseded') {
      msg += ' (retired after this signature)';
    }
    var el = document.getElementById('proofNote');
    if (el) el.textContent += ' · ' + msg;
  }).catch(function(e) {
    var el = document.getElementById('proofNote');
    if (el) el.textContent += ' · issuer check failed: ' + e;
  });
}

function renderEmbeddedProof(b) {
  var el = document.getElementById('proofNote');
  if (!el) return;
  if (!b) { el.textContent = 'No embedded transparency proof in this file.'; return; }
  el.textContent = 'Checking the embedded transparency proof in this browser…';
  verifyEmbeddedProof(b).then(function(r) {
    var parts = ['inclusion: ' + (r.inclusion ? 'PASS' : 'FAIL')];
    parts.push('head signature: ' + (r.head === null ? 'not checked (browser has no Ed25519; server checked)' : (r.head ? 'PASS' : 'FAIL')));
    if (b.witness_cosignature) {
      parts.push('witness: ' + (r.witness === null ? 'not checked (browser has no Ed25519; server checked)' : (r.witness ? 'PASS' : 'FAIL')));
    }
    el.textContent = 'Embedded proof (leaf ' + b.leaf_index + ', tree ' + b.tree_head.tree_size + ') — ' + parts.join(' · ');
  }).catch(function(e) { el.textContent = 'Embedded proof check failed: ' + e; });
}
</script>
</body>
</html>`
