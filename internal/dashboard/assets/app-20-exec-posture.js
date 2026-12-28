/* ==========================================================================
   app-20-exec-posture.js — part 20 of 21 of the dashboard bundle.

   EXECUTIVE POSTURE — theme toggle, posture bar, CISO overview

   Owns:
   - Theme toggle (dark default, light "Swiss Banking"), persisted in
     localStorage "sift.theme", updates data-theme/meta theme-color/label.
   - Executive posture bar: GET /api/posture on load + every 30s.
   - CISO Executive Overview: /api/posture + /api/certificate/history +
     /api/snapshot (+ /api/audit-360/status when a job exists), same cadence.
   All values come from real endpoints; unknown => "—" (never fabricated).
   ========================================================================== */
(function () {
  'use strict';

  var THEME_KEY = 'sift.theme';
  var REFRESH_MS = 30000;
  var postureTimer = null;
  var lastPosture = null;

  function byId(id) { return document.getElementById(id); }
  function text(el, v) { if (el) el.textContent = v; }
  function setClass(el, cls, on) { if (el) el.classList.toggle(cls, !!on); }

  function safeGet(key) {
    try { return localStorage.getItem(key); } catch (e) { return null; }
  }
  function safeSet(key, val) {
    try { localStorage.setItem(key, val); } catch (e) {}
  }

  /* ----- Theme ----- */
  function normalizeTheme(v) { return v === 'light' ? 'light' : 'dark'; }

  function applyTheme(theme, persist) {
    var t = normalizeTheme(theme);
    document.documentElement.setAttribute('data-theme', t);
    // color-scheme meta helps native form controls match.
    var metaCS = byId('metaColorScheme');
    if (metaCS) metaCS.setAttribute('content', t === 'light' ? 'light dark' : 'dark light');
    var metaTC = byId('metaThemeColor');
    if (metaTC) {
      var canvas = getComputedStyle(document.documentElement).getPropertyValue('--bg-canvas').trim();
      if (canvas) metaTC.setAttribute('content', canvas);
    }

    var btn = byId('btnThemeToggle');
    if (btn) {
      var isLight = t === 'light';
      btn.setAttribute('aria-pressed', isLight ? 'true' : 'false');
      btn.setAttribute('aria-label', isLight ? 'Switch to dark theme' : 'Switch to light theme');
      btn.title = isLight ? 'Switch to dark theme' : 'Switch to light theme';
    }
    var label = byId('themeToggleLabel');
    if (label) label.textContent = t === 'light' ? 'Dark' : 'Light';
    var icon = byId('btnThemeToggle') ? byId('btnThemeToggle').querySelector('.theme-toggle-icon') : null;
    if (icon) icon.classList.toggle('is-light', t === 'light');

    if (persist) safeSet(THEME_KEY, t);
    return t;
  }

  function initTheme() {
    var stored = normalizeTheme(safeGet(THEME_KEY));
    applyTheme(stored, false);
    var btn = byId('btnThemeToggle');
    if (btn) {
      btn.addEventListener('click', function () {
        var cur = document.documentElement.getAttribute('data-theme') === 'light' ? 'light' : 'dark';
        applyTheme(cur === 'light' ? 'dark' : 'light', true);
      });
    }
  }

  /* ----- Helpers ----- */
  function dash(v) {
    if (v === null || v === undefined) return '—';
    if (typeof v === 'number' && !isFinite(v)) return '—';
    var s = String(v).trim();
    return s === '' ? '—' : s;
  }
  function upper(v) {
    var s = dash(v);
    return s === '—' ? s : s.toUpperCase();
  }

  function fetchJSON(url) {
    return fetch(url, { headers: { 'Accept': 'application/json' }, credentials: 'same-origin' })
      .then(function (r) {
        if (!r.ok) throw new Error('http ' + r.status);
        return r.json();
      });
  }

  /* ----- Posture bar ----- */
  function renderPosture(p) {
    lastPosture = p || null;
    var posture = p ? upper(p.posture) : '—';
    var crypto = p ? upper(p.crypto) : '—';
    var signer = p ? upper(p.signer) : '—';
    var ws = p ? upper(p.workspace) : '—';

    var quorumText = '—';
    if (p && p.quorum) {
      if (p.quorum.configured) {
        var th = Number(p.quorum.threshold);
        var of = Number(p.quorum.officers);
        // Compact pill: the CISO tile carries the long form.
        if (isFinite(th) && isFinite(of) && th > 0 && of > 0) {
          quorumText = th + '/' + of;
        } else {
          quorumText = 'ON';
        }
        var pending = Number(p.quorum.pending);
        if (isFinite(pending) && pending > 0) {
          quorumText += ' +' + pending;
        }
      } else {
        quorumText = 'UNSET';
      }
    }

    text(byId('posturePosture'), posture);
    text(byId('postureCrypto'), crypto);
    text(byId('postureSigner'), signer);
    text(byId('postureQuorum'), quorumText);
    text(byId('postureWorkspace'), ws);

    var pillP = byId('posturePillPosture');
    setClass(pillP, 'is-airgap', posture === 'AIR-GAPPED');
    setClass(pillP, 'is-info', posture === 'ENTERPRISE');
    setClass(pillP, 'is-ok', posture === 'STANDALONE');

    var pillS = byId('posturePillSigner');
    setClass(pillS, 'is-ok', signer !== '—' && signer !== 'LOCAL');
    setClass(pillS, 'is-warn', signer === 'LOCAL');

    var pillQ = byId('posturePillQuorum');
    var qConfigured = p && p.quorum && p.quorum.configured;
    var qPending = qConfigured ? Number(p.quorum.pending) : 0;
    setClass(pillQ, 'is-ok', !!qConfigured && !(qPending > 0));
    setClass(pillQ, 'is-warn', !!qConfigured && qPending > 0);
  }

  /* ----- Circuit pill ----- */
  function renderCircuit(c) {
    var el = byId('postureCircuit');
    if (!el) return;
    var pill = byId('posturePillCircuit');
    var latched = !!(c && c.latched);
    var tripped = !!(c && c.circuit && c.circuit.tripped);
    var label = '—';
    if (c) label = latched ? 'LATCHED' : (tripped ? 'OPEN' : 'CLOSED');
    text(el, label);
    if (pill) {
      pill.classList.toggle('is-danger', latched || tripped);
      pill.classList.toggle('is-ok', !!c && !latched && !tripped);
    }
  }

  function loadCircuit() {
    return fetchJSON('/api/circuit').then(function (c) {
      renderCircuit(c);
      return c;
    }).catch(function () {
      renderCircuit(null);
      return null;
    });
  }

  function loadPosture() {
    return fetchJSON('/api/posture').then(function (p) {
      renderPosture(p);
      return p;
    }).catch(function () {
      renderPosture(null);
      return null;
    });
  }

  /* ----- CISO Overview ----- */
  function shortId(id) {
    var s = String(id || '');
    if (!s) return '—';
    if (s.length <= 18) return s;
    return s.slice(0, 8) + '…' + s.slice(-6);
  }

  function setTileValue(id, value, tone) {
    var el = byId(id);
    if (!el) return;
    el.textContent = dash(value);
    el.classList.remove('is-good', 'is-bad', 'is-warn', 'is-info');
    if (tone) el.classList.add(tone);
  }

  function renderCisoFromPosture(p) {
    // Quorum
    if (p && p.quorum) {
      if (!p.quorum.configured) {
        setTileValue('cisoQuorum', 'Not configured', 'is-warn');
        text(byId('cisoQuorumSub'), 'Quorum policy not configured');
      } else {
        var pending = Number(p.quorum.pending);
        var pendingN = (isFinite(pending) && pending >= 0) ? pending : null;
        if (pendingN === null) {
          setTileValue('cisoQuorum', '—', null);
          text(byId('cisoQuorumSub'), 'Pending count unavailable');
        } else if (pendingN > 0) {
          setTileValue('cisoQuorum', pendingN + ' PENDING', 'is-warn');
          text(byId('cisoQuorumSub'), 'Awaiting officer approval');
        } else {
          setTileValue('cisoQuorum', '0 PENDING', 'is-good');
          text(byId('cisoQuorumSub'), 'No approvals waiting');
        }
      }
    } else {
      setTileValue('cisoQuorum', '—', null);
      text(byId('cisoQuorumSub'), 'Posture unavailable');
    }

    // SIEM
    if (p && typeof p.siem === 'boolean') {
      setTileValue('cisoSiem', p.siem ? 'WIRED' : 'NOT WIRED', p.siem ? 'is-good' : 'is-warn');
      text(byId('cisoSiemSub'), p.siem ? 'Events forwarding configured' : 'No SIEM dispatcher wired');
    } else {
      setTileValue('cisoSiem', '—', null);
      text(byId('cisoSiemSub'), 'Posture unavailable');
    }
  }

  function renderCisoScore(snapshot) {
    // Try to find the latest sealed audit score from snapshot data.
    // /api/snapshot returns {snapshot:..., run:..., ...} shape; audit score is not a first-class field
    // in base snapshot. We show "—" unless we can find a real score.
    var score = null;
    var label = 'Latest sealed audit score';
    try {
      if (snapshot && snapshot.latest_audit_score !== undefined && snapshot.latest_audit_score !== null) {
        score = Number(snapshot.latest_audit_score);
      } else if (snapshot && snapshot.audit && snapshot.audit.resilience_score !== undefined) {
        score = Number(snapshot.audit.resilience_score);
      }
    } catch (e) { score = null; }

    if (score !== null && isFinite(score)) {
      var tone = score >= 80 ? 'is-good' : (score >= 60 ? 'is-warn' : 'is-bad');
      setTileValue('cisoScore', Math.round(score) + ' / 100', tone);
      text(byId('cisoScoreSub'), label);
    } else {
      // No score in snapshot; leave as em dash, do not invent.
      setTileValue('cisoScore', '—', null);
      text(byId('cisoScoreSub'), 'No sealed audit score available');
    }

    // SLA from the snapshot's last report summary, when the build carries it.
    var sla = null;
    if (snapshot && snapshot.last_report && typeof snapshot.last_report.sla_pass === 'boolean') {
      sla = snapshot.last_report.sla_pass;
    } else if (snapshot && snapshot.report && typeof snapshot.report.sla_pass === 'boolean') {
      sla = snapshot.report.sla_pass;
    }

    if (sla === true) {
      setTileValue('cisoSla', 'PASS', 'is-good');
      text(byId('cisoSlaSub'), 'Last report: SLA met');
    } else if (sla === false) {
      setTileValue('cisoSla', 'FAIL', 'is-bad');
      text(byId('cisoSlaSub'), 'Last report: SLA missed');
    } else {
      setTileValue('cisoSla', '—', null);
      text(byId('cisoSlaSub'), 'No report SLA data');
    }
  }

  function renderCisoCerts(history) {
    var items = [];
    if (Array.isArray(history)) items = history;
    else if (history && Array.isArray(history.certificates)) items = history.certificates;
    else if (history && Array.isArray(history.items)) items = history.items;

    if (!items.length) {
      // Could be genuinely none or unavailable. If endpoint returned an array, "NONE" is honest.
      if (Array.isArray(history) || (history && (Array.isArray(history.certificates) || Array.isArray(history.items)))) {
        setTileValue('cisoCerts', 'NONE', null);
        text(byId('cisoCertsSub'), 'No sealed certificates found');
      } else {
        setTileValue('cisoCerts', '—', null);
        text(byId('cisoCertsSub'), 'Certificate history unavailable');
      }
      return;
    }

    var latest = items[0] || {};
    var id = latest.certificate_id || latest.id || latest.cert_id || '';
    setTileValue('cisoCerts', String(items.length), 'is-info');
    text(byId('cisoCertsSub'), id ? ('Latest: ' + shortId(id)) : 'Latest certificate available');
  }

  function loadCisoOverview() {
    var p = loadPosture();
    var circuit = loadCircuit();
    var snap = fetchJSON('/api/snapshot').then(function (s) { return s; }).catch(function () { return null; });
    var certs = fetchJSON('/api/certificate/history').then(function (h) { return h; }).catch(function () { return null; });

    return Promise.all([p, circuit, snap, certs]).then(function (vals) {
      var posture = vals[0];
      var snapshot = vals[2];
      var history = vals[3];
      renderCisoFromPosture(posture);
      renderCisoScore(snapshot);
      renderCisoCerts(history);
      var stamp = new Date();
      var hh = String(stamp.getHours()).padStart(2, '0');
      var mm = String(stamp.getMinutes()).padStart(2, '0');
      var ss = String(stamp.getSeconds()).padStart(2, '0');
      text(byId('cisoOverviewUpdated'), 'Updated ' + hh + ':' + mm + ':' + ss);
    }).catch(function () {
      text(byId('cisoOverviewUpdated'), 'Update failed');
    });
  }

  /* ----- Emergency stop ----- */
  function syncEmergencyStopState() {
    var btn = byId('btnEmergencyStop');
    if (!btn) return;
    if (btn.classList.contains('is-latched')) { btn.disabled = false; btn.classList.remove('is-idle'); return; }
    fetchJSON('/api/run').then(function (st) {
      var active = !!(st && (st.status === 'running' || st.status === 'starting'));
      btn.disabled = !active;
      btn.classList.toggle('is-idle', !active);
      btn.title = active ? 'Stop the active run immediately' : 'No active run';
    }).catch(function () {
      if (!btn.classList.contains('is-latched')) { btn.disabled = true; btn.classList.add('is-idle'); btn.title = 'No active run'; }
    });
  }

  function initEmergencyStop() {
    var btn = byId('btnEmergencyStop');
    if (!btn) return;
    btn.disabled = true;
    btn.classList.add('is-idle');
    btn.title = 'No active run';
    btn.addEventListener('click', function () {
      if (btn.disabled) return;
      // While latched the same button is the explicit operator reset.
      var latched = btn.classList.contains('is-latched');
      var method = latched ? 'DELETE' : 'POST';
      btn.disabled = true;
      fetch('/api/emergency-stop', {
        method: method,
        headers: { 'Accept': 'application/json' },
        credentials: 'same-origin'
      }).then(function (r) {
        if (!r.ok) throw new Error('http ' + r.status);
        return r.json();
      }).then(function (st) {
        btn.disabled = false;
        if (latched) {
          btn.textContent = 'EMERGENCY STOP';
          btn.classList.remove('is-latched');
          btn.title = 'Emergency stop cleared by the operator';
          return;
        }
        btn.textContent = 'RESET STOP';
        btn.classList.add('is-latched');
        btn.title = 'Latched. Click again to reset.';
        if (st && st.circuit && st.circuit.reason) btn.title = 'Circuit open: ' + st.circuit.reason + ' (click to reset)';
      }).catch(function () {
        btn.disabled = false;
        btn.textContent = latched ? 'RESET STOP' : 'EMERGENCY STOP';
        btn.title = 'Emergency stop failed: the dashboard did not confirm it';
      });
    });
    syncEmergencyStopState();
    setInterval(syncEmergencyStopState, 2000);
  }

  function start() {
    initTheme();
    initEmergencyStop();
    loadCisoOverview();
    if (postureTimer) clearInterval(postureTimer);
    postureTimer = setInterval(function () {
      loadCisoOverview();
    }, REFRESH_MS);
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', start);
  } else {
    start();
  }
})();
