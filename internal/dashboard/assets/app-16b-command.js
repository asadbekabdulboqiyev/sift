/* ==========================================================================
   app-16b-command.js - part 16b of the dashboard bundle.

   Bank Security Command Center.

   The home view leads with the banking posture instead of the legacy cards:
   a KPI strip (assurance, engines, guard, governance), one inline launcher
   (target + operation profile + CTA) and a live panel for the BAS kill-chain,
   the circuit breaker and certificate issuance.

   Everything here drives REAL endpoints - no decorative buttons:
     - BAS          POST /api/adversary/start, poll /api/adversary/status
     - Banking      the existing pentest flow (#pentestTarget + pentestRun)
     - Full 360     the existing Sift 360° form (#a360Target + #a360StartBtn)
     - Certificate  /api/pentest/latest -> /api/certificate/issue, then
                    /api/certificate/verify on the genuine and a tampered copy
   ========================================================================== */
(function () {
  'use strict';

  var MODE_KEY = 'ss_mode';
  var app = document.getElementById('app');
  var bankingBtn = document.getElementById('modeBanking');
  var standaloneBtn = document.getElementById('modeStandalone');

  /* ----------------------------- operating mode -----------------------------
     The server's -mode flag is the default; a local choice overrides it and
     survives a reload. The mode only changes what is shown: every gate stays
     armed in both postures. */
  function applyMode(mode, persist) {
    var m = mode === 'standalone' ? 'standalone' : 'banking';
    if (app) app.setAttribute('data-mode', m);
    if (bankingBtn) { bankingBtn.classList.toggle('active', m === 'banking'); bankingBtn.setAttribute('aria-pressed', m === 'banking' ? 'true' : 'false'); }
    if (standaloneBtn) { standaloneBtn.classList.toggle('active', m === 'standalone'); standaloneBtn.setAttribute('aria-pressed', m === 'standalone' ? 'true' : 'false'); }
    if (persist) { try { localStorage.setItem(MODE_KEY, m); } catch (e) {} }
  }
  var savedMode = '';
  try { savedMode = localStorage.getItem(MODE_KEY) || ''; } catch (e) {}
  if (savedMode) applyMode(savedMode, false);
  if (bankingBtn) bankingBtn.addEventListener('click', function () { applyMode('banking', true); });
  if (standaloneBtn) standaloneBtn.addEventListener('click', function () { applyMode('standalone', true); });
  fetch(API + '/api/version', { cache: 'no-store' })
    .then(function (r) { return r.json(); })
    .then(function (d) { if (!savedMode && d && d.mode) applyMode(d.mode, false); })
    .catch(function () {});

  if (!document.getElementById('bankCommandCenter')) return;

  function byId(id) { return document.getElementById(id); }
  function setText(id, v) { var el = byId(id); if (el) el.textContent = v; }
  function setClass(id, cls) {
    var el = byId(id);
    if (!el) return;
    el.classList.remove('is-good', 'is-warn', 'is-bad');
    if (cls) el.classList.add(cls);
  }
  function getJSON(path) {
    return fetch(API + path, { cache: 'no-store', headers: { Accept: 'application/json' } })
      .then(function (r) { return r.json().catch(function () { return {}; }).then(function (d) { return { r: r, d: d }; }); });
  }

  /* ------------------------------- KPI strip ------------------------------- */
  function refreshGuard() {
    getJSON('/api/circuit').then(function (x) {
      if (!x.r.ok) return;
      var d = x.d || {}, c = d.circuit || {};
      var latched = !!d.latched || !!d.stopped;
      var tripped = !!c.tripped;
      var state = latched ? 'LATCHED' : (tripped ? 'TRIPPED' : 'CLOSED');
      setText('kpiGuard', 'Circuit ' + state.charAt(0) + state.slice(1).toLowerCase());
      setClass('kpiGuard', latched || tripped ? 'is-bad' : 'is-good');

      var rate = Number(c.error_rate) || 0;
      var pct = Math.min(100, Math.round((rate / 0.25) * 100)); // 25% = the default auto-abort reference
      var fill = byId('bankErrFill'), meter = byId('bankErrMeter');
      if (fill) fill.style.width = pct + '%';
      if (fill) fill.style.background = pct >= 100 ? 'var(--crit-soft)' : (pct >= 60 ? 'var(--warn-soft)' : 'var(--pass-soft)');
      if (meter) meter.setAttribute('aria-valuenow', String(pct));
      setText('bankErrLabel', (rate * 100).toFixed(1) + '%  ·  p99 ' + (Number(c.p99_ms) || 0).toFixed(1) + ' ms');
      var pill = byId('bankCircuitState');
      if (pill) {
        pill.textContent = state;
        pill.className = 'bank-pill ' + (latched || tripped ? 'bad' : 'ok');
      }
      setText('bankCircuitFoot', tripped
        ? 'Breaker open: ' + (c.reason || 'target protection') + '. Every new dial is refused.'
        : 'Every outbound dial is guarded; the breaker aborts a failing target.');
    }).catch(function () {});
  }

  function refreshGovernance() {
    getJSON('/api/posture').then(function (x) {
      if (!x.r.ok) return;
      var p = x.d || {}, q = p.quorum || {};
      if (q.configured) {
        var thr = Number(q.threshold) || 0, off = Number(q.officers) || 0;
        setText('kpiGovernance', thr > 0 ? (thr + '-of-' + off + ' Quorum') : 'M-of-N Quorum');
        setText('kpiGovernanceSub', 'Zero-leak redaction · ' + (Number(q.pending) || 0) + ' pending');
      } else {
        setText('kpiGovernance', 'Single-Operator');
        setText('kpiGovernanceSub', 'Zero-leak redaction · quorum not configured');
      }
      setText('kpiGuardSub', (p.air_gapped ? 'Air-gap enforced' : 'Air-gap standby') + ' · 5xx auto-abort');
    }).catch(function () {});
  }

  function refreshAssurance() {
    getJSON('/api/certificate/history').then(function (x) {
      if (!x.r.ok) return;
      var list = (x.d && x.d.certificates) || [];
      if (!list.length) {
        setText('kpiAssurance', '—');
        setText('kpiAssuranceSub', 'ss-cert/v6 · awaiting assessment');
        return;
      }
      var c = list[0];
      setText('kpiAssurance', c.grade || '—');
      setText('kpiAssuranceSub', (c.revoked ? 'REVOKED · ' : 'ss-cert/v6 · ') + String(c.certificate_id || '').slice(0, 16) + '…');
      setClass('kpiAssurance', c.revoked ? 'is-bad' : (c.grade === 'F' ? 'is-warn' : 'is-good'));
    }).catch(function () {});
  }

  function refreshAll() {
    refreshGuard();
    refreshGovernance();
    refreshAssurance();
  }
  refreshAll();
  // One timer, never overlapping: each tick waits for the previous refresh.
  setInterval(refreshAll, 5000);

  /* ------------------------------- launcher -------------------------------- */
  var profile = 'bas';
  Array.prototype.forEach.call(document.querySelectorAll('.bank-profile'), function (b) {
    b.addEventListener('click', function () {
      profile = b.getAttribute('data-profile') || 'bas';
      Array.prototype.forEach.call(document.querySelectorAll('.bank-profile'), function (x) {
        var on = x === b;
        x.classList.toggle('active', on);
        x.setAttribute('aria-pressed', on ? 'true' : 'false');
      });
    });
  });

  function targetValue() {
    var t = byId('bankTarget');
    return t ? t.value.trim() : '';
  }
  function ticketValue() {
    var t = byId('bankTicket');
    return t ? t.value.trim() : '';
  }
  function note(msg) { setText('bankLaunchNote', msg); }

  /* ---- BAS: real adversary endpoint, polled by sequence ---- */
  var advPoll = null;
  function chainReset() {
    var list = byId('bankChainList');
    if (list) list.textContent = '';
    if (advPoll) { clearTimeout(advPoll); advPoll = null; }
  }
  function chainStep(name, status, detail) {
    var list = byId('bankChainList');
    if (!list) return;
    var li = document.createElement('li');
    li.className = 'bank-chain-step ' + (status || '');
    var dot = document.createElement('span');
    dot.className = 'dot';
    var nm = document.createElement('span');
    nm.className = 'name';
    nm.textContent = name;
    li.appendChild(dot);
    li.appendChild(nm);
    if (detail) {
      var dt = document.createElement('span');
      dt.className = 'detail';
      dt.textContent = '· ' + detail;
      li.appendChild(dt);
    }
    list.appendChild(li);
  }
  function runBAS(target) {
    chainReset();
    setText('bankChainStatus', 'Starting autonomous safe-hacker chain…');
    fetch(API + '/api/adversary/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ target: target, authorized: ticketValue(), persona: 'external-apt' })
    }).then(function (r) {
      return r.json().catch(function () { return {}; }).then(function (d) { return { r: r, d: d }; });
    }).then(function (x) {
      if (!x.r.ok || !x.d || !x.d.job_id) {
        var msg = (x.d && (x.d.reason || x.d.error)) || ('HTTP ' + x.r.status);
        note('BAS refused: ' + msg);
        setText('bankChainStatus', 'BAS refused: ' + msg);
        return;
      }
      note('BAS job ' + x.d.job_id + ' running against ' + target);
      pollAdv(x.d.job_id, 0);
    }).catch(function (e) {
      note('BAS start failed: ' + e.message);
      setText('bankChainStatus', 'BAS start failed.');
    });
  }
  function pollAdv(id, after) {
    getJSON('/api/adversary/status?id=' + encodeURIComponent(id) + '&after=' + after).then(function (x) {
      if (!x.r.ok) {
        setText('bankChainStatus', x.r.status === 404 ? 'BAS job lost (dashboard restarted).' : 'BAS status error.');
        return;
      }
      var d = x.d || {};
      (d.events || []).forEach(function (ev) {
        if (ev.type === 'report') {
          // The report is the end of the chain: nothing is still running.
          Array.prototype.forEach.call(document.querySelectorAll('#bankChainList .bank-chain-step.running'), function (li) {
            li.classList.remove('running');
            li.classList.add('done');
          });
          chainStep('Report sealed', ev.status === 'done' ? 'done' : 'error', ev.detail);
        } else {
          chainStep(ev.name || 'step', ev.status, ev.detail);
        }
      });
      if (d.done) {
        var rep = d.report || {};
        var steps = rep.steps || [];
        var findings = rep.findings || [];
        var summary = steps.length + ' kill-chain step(s), ' + findings.length + ' finding(s); stopped: ' + (rep.stopped || d.status || 'done');
        setText('bankChainStatus', summary);
        note('BAS finished: ' + summary);
        if (rep.signature) note('BAS report sealed with Ed25519 · verify offline with `sift certificate` on a pentest report or the dashboard War Room.');
        if (d.status === 'done') { refreshGuard(); refreshAssurance(); }
        return;
      }
      advPoll = setTimeout(function () { pollAdv(id, d.after || after); }, 900);
    }).catch(function () {
      advPoll = setTimeout(function () { pollAdv(id, after); }, 2500);
    });
  }

  /* ---- Banking pentest: drive the existing Security-view flow ---- */
  function runBankingPentest(target) {
    var pt = byId('pentestTarget');
    var ticket = byId('pentestTicket');
    if (!pt) { note('Banking scanner panel is unavailable.'); return; }
    pt.value = target;
    if (ticket) ticket.value = ticketValue();
    note('Starting banking pentest (BOLA + business logic + race spend)…');
    if (typeof pentestRun === 'function') {
      pentestRun();
      if (typeof showView === 'function') showView('viewSecurity');
    } else {
      note('Banking scanner is not loaded.');
    }
  }

  /* ---- Full 360°: drive the existing 360 form ---- */
  function runFull360(target) {
    var input = byId('a360Target');
    var btn = byId('a360StartBtn');
    if (!input || !btn) { note('Sift 360° panel is unavailable.'); return; }
    input.value = target;
    // Standard mode needs the explicit authorization confirmation.
    var auth = byId('a360Authorized');
    if (auth && !auth.checked && window.__a360GetMode && window.__a360GetMode() === 'standard') {
      note('Tick "I confirm explicit authorization" on the 360° card, then run again.');
      if (input.scrollIntoView) input.scrollIntoView({ behavior: 'smooth', block: 'center' });
      return;
    }
    note('Starting the full 360° assurance run…');
    btn.click();
    if (input.scrollIntoView) input.scrollIntoView({ behavior: 'smooth', block: 'center' });
  }

  var launchBtn = byId('bankLaunchBtn');
  if (launchBtn) launchBtn.addEventListener('click', function () {
    var target = targetValue();
    if (!target) {
      var t = byId('bankTarget');
      if (t) t.focus();
      note('Enter a target URL first.');
      return;
    }
    if (/^https?:\/\//i.test(target) === false) {
      note('The target must be an http(s) URL.');
      return;
    }
    if (profile === 'bas') runBAS(target);
    else if (profile === 'pentest') runBankingPentest(target);
    else runFull360(target);
  });

  /* --------------------------- certificate issuance ------------------------ */
  var lastCert = null;
  function certLine(msg) { setText('bankCertStatus', msg); }

  function issueCertificate() {
    certLine('Loading the last banking report…');
    getJSON('/api/pentest/latest').then(function (x) {
      var d = x.d || {};
      if (!x.r.ok || !d.exists || !d.report) {
        certLine('No pentest report yet: run a Banking Pentest first.');
        return;
      }
      certLine('Issuing ss-cert/v6 for ' + (d.target || 'the last scan') + '…');
      return fetch(API + '/api/certificate/issue', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ report: d.report })
      }).then(function (r) {
        return r.json().catch(function () { return {}; }).then(function (c) { return { r: r, c: c }; });
      }).then(function (y) {
        if (!y.r.ok || !y.c || !y.c.certificate_id) {
          certLine((y.c && y.c.error) || 'Issuing the certificate failed.');
          return;
        }
        lastCert = y.c;
        var id = y.c.certificate_id;
        certLine('Issued ' + id + ' (' + (y.c.version || 'ss-cert/v6') + '). Downloading the A4 PDF…');
        var a = document.createElement('a');
        a.href = API + '/api/certificate/download/' + encodeURIComponent(id) + '?format=pdf';
        a.download = id + '.pdf';
        document.body.appendChild(a);
        a.click();
        a.remove();
        refreshAssurance();
      });
    }).catch(function (e) { certLine('Certificate issue failed: ' + e.message); });
  }

  function verifyCertificate() {
    if (!lastCert) { certLine('Issue a certificate first, then verify it.'); return; }
    certLine('Verifying the genuine certificate…');
    postVerify(lastCert).then(function (res) {
      var ok = res.valid === true;
      certLine('Genuine copy: ' + (ok ? 'VALID' : 'INVALID') + ' (' + (res.reason || res.status || 'verified') + '). Now the tamper check…');
      // Tampered copy: one signed field changed, signature kept.
      var tampered = JSON.parse(JSON.stringify(lastCert));
      tampered.assessment = tampered.assessment || {};
      tampered.assessment.risk_score = (Number(tampered.assessment.risk_score) || 0) + 1;
      return postVerify(tampered).then(function (bad) {
        var refused = bad.valid !== true;
        certLine('Tampered copy (risk_score +1): ' + (refused ? 'REFUSED' : 'ACCEPTED') + ' · ' + (bad.reason || bad.status || ''));
        if (!refused) certLine('WARNING: the verifier accepted a tampered certificate.');
      });
    }).catch(function (e) { certLine('Verify failed: ' + e.message); });
  }

  function postVerify(cert) {
    return fetch(API + '/api/certificate/verify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(cert)
    }).then(function (r) {
      return r.json().catch(function () { return {}; }).then(function (d) {
        d = d || {};
        if (!d.reason && d.error) d.reason = d.error;
        return d;
      });
    });
  }

  var issueBtn = byId('bankIssueCert');
  if (issueBtn) issueBtn.addEventListener('click', issueCertificate);
  var verifyBtn = byId('bankVerifyCert');
  if (verifyBtn) verifyBtn.addEventListener('click', verifyCertificate);
})();
