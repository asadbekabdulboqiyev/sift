/* ==========================================================================
   app-16b-command.js - part 16b of the dashboard bundle.

   Institutional CISO Overview.

   The home view leads with the banking posture: a posture strip
   (assurance, verification suite, inline gateway, governance), one inline
   assessment bar (target + profile + Start Assessment) and the structured
   audit stream with the certificate controls.

   Everything here drives REAL endpoints - no decorative buttons:
     - BAS            POST /api/adversary/start, poll /api/adversary/status
     - Banking audit  the existing pentest flow (#pentestTarget + pentestRun)
     - Full 360       the existing Sift 360 form (#a360Target + #a360StartBtn)
     - Shield         GET /api/shield/status (inline gateway counters)
     - Circuit        GET /api/circuit
     - Certificate    /api/pentest/latest -> /api/certificate/issue, then
                      /api/certificate/verify on the genuine and a tampered copy
   ========================================================================== */
(function () {
  'use strict';

  var MODE_KEY = 'ss_mode';
  var VIBE_KEY = 'ss_vibe';
  var app = document.getElementById('app');
  var roleTrigger = document.getElementById('roleTrigger');
  var roleTriggerSeal = document.getElementById('roleTriggerSeal');
  var roleTriggerLabel = document.getElementById('roleTriggerLabel');
  var rolePicker = document.getElementById('rolePicker');
  var roleCards = Array.prototype.slice.call(document.querySelectorAll('.role-card'));
  var roleCloseBtn = document.getElementById('rolePickerClose');
  var roleContinueBtn = document.getElementById('rolePickerContinue');
  var roleBackdrop = document.getElementById('rolePickerBackdrop');
  var roleIdentity = document.getElementById('rolePickerIdentity');
  var lastRoleFocus = null;
  var roleDismissedThisSession = false;
  var roleMeState = { loaded: false, rbacEnabled: false, permissions: [] };

  // The operator seat leads with the direct runner: remember where the run
  // console lives so switching back to the institution restores it exactly.
  var overviewView = document.getElementById('viewOverview');
  var runConsole = document.querySelector('.run-console');
  var runConsoleHome = runConsole ? runConsole.parentNode : null;
  var runConsoleNext = runConsole ? runConsole.nextSibling : null;

  function placeRunner(m) {
    if (!overviewView || !runConsole || !runConsoleHome) return;
    if (m === 'standalone') {
      if (overviewView.firstChild !== runConsole) {
        overviewView.insertBefore(runConsole, overviewView.firstChild);
      }
      return;
    }
    if (runConsole.parentNode === overviewView) {
      runConsoleHome.insertBefore(runConsole, runConsoleNext);
    }
  }

  /* ----------------------------- operating mode -----------------------------
     Two postures: institutional banking (default) and standalone engineering.
     The server's -mode flag is the default; a local choice overrides it and
     survives a reload. The role only changes what is shown and which vibe the
     console wears: every gate stays armed in both postures. */
  function modeFromRole(role) { return role === 'standalone' ? 'standalone' : 'banking'; }
  function vibeFromMode(m) { return m === 'standalone' ? 'standalone' : 'institutional'; }

  function seatName(mode) { return mode === 'standalone' ? 'Operator' : 'Institution'; }

  function currentRoleMode() {
    var sel = rolePicker ? rolePicker.querySelector('.role-card.selected') : null;
    if (sel) return modeFromRole(sel.getAttribute('data-role'));
    return app && app.getAttribute('data-mode') === 'standalone' ? 'standalone' : 'banking';
  }

  function updateContinueLabel() {
    if (!roleContinueBtn) return;
    roleContinueBtn.textContent = 'Continue as ' + seatName(currentRoleMode());
  }

  function applyMode(mode, persist) {
    var m = mode === 'standalone' ? 'standalone' : 'banking';
    var vibe = vibeFromMode(m);
    if (app) {
      app.setAttribute('data-mode', m);
      app.setAttribute('data-vibe', vibe);
    }
    if (roleTriggerSeal) roleTriggerSeal.textContent = m === 'standalone' ? 'II' : 'I';
    if (roleTriggerLabel) roleTriggerLabel.textContent = m === 'standalone' ? 'Operator' : 'Institution';
    roleCards.forEach(function (c) {
      var on = c.getAttribute('data-role') === m;
      c.classList.toggle('selected', on);
      c.setAttribute('aria-pressed', on ? 'true' : 'false');
    });
    placeRunner(m);
    updateContinueLabel();
    if (persist) {
      try {
        localStorage.setItem(MODE_KEY, m);
        localStorage.setItem(VIBE_KEY, vibe);
      } catch (e) {}
    }
  }

  function selectRoleCard(card, persist) {
    if (!card) return;
    var m = modeFromRole(card.getAttribute('data-role'));
    applyMode(m, !!persist);
  }

  function rolePickerOpen() { return !!rolePicker && !rolePicker.hidden; }

  function roleInputFocused(target) {
    var t = target || document.activeElement;
    if (!t || !t.tagName) return false;
    var tag = t.tagName.toUpperCase();
    return tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || !!t.isContentEditable;
  }

  function openRolePicker(opts) {
    opts = opts || {};
    if (!rolePicker || rolePickerOpen()) return;
    if (roleDismissedThisSession && !opts.manual) return;
    lastRoleFocus = document.activeElement;
    rolePicker.hidden = false;
    document.body.classList.add('role-open');
    // The first-run onboarding panel must not compete with the seat choice.
    if (typeof syncOnboarding === 'function') syncOnboarding();
    var sel = rolePicker.querySelector('.role-card.selected') || roleCards[0];
    if (sel) sel.focus();
    updateContinueLabel();
  }

  function closeRolePicker(opts) {
    opts = opts || {};
    if (!rolePickerOpen()) return;
    roleDismissedThisSession = true;
    rolePicker.hidden = true;
    document.body.classList.remove('role-open');
    // A dismissed picker gives the onboarding panel its chance back.
    if (typeof syncOnboarding === 'function') syncOnboarding();
    var focusBack = opts.focusBack !== false;
    if (focusBack && lastRoleFocus && lastRoleFocus.focus) lastRoleFocus.focus();
  }

  function chooseRole(card) {
    if (!card) return;
    selectRoleCard(card, true);
    closeRolePicker();
  }

  function confirmRoleSelection() {
    if (!rolePickerOpen()) return;
    var sel = rolePicker.querySelector('.role-card.selected') || roleCards[0];
    if (sel) selectRoleCard(sel, true);
    closeRolePicker();
  }

  roleCards.forEach(function (card) {
    card.addEventListener('click', function () { chooseRole(card); });
    card.addEventListener('keydown', function (ev) {
      if (ev.key === 'Enter' || ev.key === ' ' || ev.key === 'Spacebar') {
        ev.preventDefault();
        chooseRole(card);
      }
    });
    card.addEventListener('focus', function () { selectRoleCard(card, false); });
  });
  if (roleTrigger) roleTrigger.addEventListener('click', function () { openRolePicker({ manual: true }); });
  if (roleCloseBtn) roleCloseBtn.addEventListener('click', function () { closeRolePicker(); });
  if (roleContinueBtn) roleContinueBtn.addEventListener('click', confirmRoleSelection);
  if (roleBackdrop) roleBackdrop.addEventListener('click', function () { closeRolePicker(); });
  document.addEventListener('keydown', function (ev) {
    // Alt+M toggles the role picker; Escape dismisses it.
    if (ev.altKey && !ev.ctrlKey && !ev.metaKey && (ev.key === 'm' || ev.key === 'M')) {
      ev.preventDefault();
      if (rolePickerOpen()) closeRolePicker(); else openRolePicker({ manual: true });
      return;
    }
    if (!rolePickerOpen()) return;
    if (ev.key === 'Escape') {
      ev.preventDefault();
      ev.stopPropagation();
      closeRolePicker();
      return;
    }
    if (ev.altKey || ev.ctrlKey || ev.metaKey) return;
    if (roleInputFocused(ev.target)) return;
    if (ev.key === '1') {
      ev.preventDefault();
      ev.stopPropagation();
      selectRoleCard(roleCards[0], true);
      if (roleCards[0] && roleCards[0].focus) roleCards[0].focus();
      return;
    }
    if (ev.key === '2') {
      ev.preventDefault();
      ev.stopPropagation();
      selectRoleCard(roleCards[1], true);
      if (roleCards[1] && roleCards[1].focus) roleCards[1].focus();
      return;
    }
    if (ev.key === 'Enter') {
      ev.preventDefault();
      ev.stopPropagation();
      confirmRoleSelection();
    }
  }, true);

  function roleText(s) { return String(s == null ? '' : s); }

  function pageRbacEnabled() { return document.body.getAttribute('data-rbac-enabled') === 'true'; }

  function renderRoleIdentity() {
    if (!roleIdentity) return;
    if (!roleMeState.loaded) {
      roleIdentity.textContent = '';
      roleIdentity.hidden = true;
      return;
    }
    roleIdentity.hidden = false;
    if (!roleMeState.rbacEnabled) {
      roleIdentity.textContent = 'Local session - RBAC is not configured.';
      roleIdentity.className = 'role-modal-identity';
      return;
    }
    var subject = roleText(roleMeState.subject || 'unknown');
    var roles = Array.isArray(roleMeState.roles) ? roleMeState.roles.filter(Boolean) : [];
    var rolesText = roles.length ? roles.join(', ') : 'no roles - most actions will be denied';
    roleIdentity.textContent = 'Signed in as ' + subject + ' - roles: ' + rolesText + '. Permissions are enforced server-side.';
    roleIdentity.className = 'role-modal-identity' + (!roles.length ? ' is-warn' : '');
  }

  function applyRolePermissions() {
    var adminLink = document.getElementById('navAdmin');
    if (!adminLink) return;
    // Until /api/me answers, mirror the RBAC posture the server rendered into
    // the page: when roles are enforced but the caller's permissions are still
    // unknown, keep the admin entry disabled (fail closed).
    var rbacEnabled = roleMeState.loaded ? roleMeState.rbacEnabled : pageRbacEnabled();
    var deny = rbacEnabled && roleMeState.permissions.indexOf('admin:access') < 0;
    if (deny) {
      adminLink.setAttribute('aria-disabled', 'true');
      adminLink.setAttribute('title', roleMeState.loaded ? 'Admin access requires the admin role.' : 'Admin access requires a signed-in session with admin:access.');
      adminLink.classList.add('is-disabled');
      adminLink.tabIndex = -1;
    } else {
      adminLink.removeAttribute('aria-disabled');
      adminLink.removeAttribute('title');
      adminLink.classList.remove('is-disabled');
      adminLink.tabIndex = 0;
    }
  }

  function fetchRoleIdentity() {
    return fetch(API + '/api/me', { cache: 'no-store', headers: { Accept: 'application/json' } })
      .then(function (r) {
        if (!r.ok) return null;
        return r.json().catch(function () { return null; });
      })
      .then(function (d) {
        if (!d || typeof d !== 'object') { applyRolePermissions(); return; }
        roleMeState.loaded = true;
        roleMeState.rbacEnabled = !!d.rbac_enabled;
        roleMeState.subject = d.subject || '';
        roleMeState.roles = Array.isArray(d.roles) ? d.roles : [];
        roleMeState.permissions = Array.isArray(d.permissions) ? d.permissions : [];
        renderRoleIdentity();
        applyRolePermissions();
      })
      .catch(function () { applyRolePermissions(); });
  }

  var savedMode = '';
  try {
    savedMode = localStorage.getItem(MODE_KEY) || '';
  } catch (e) {}
  // `sift ui --mode ...` opens http://host/#mode=banking: the fragment is a
  // one-shot seat hint that wins over a stored choice.
  var hashMatch = /(?:^|[#&])mode=(banking|standalone)(?:&|$)/.exec(location.hash || '');
  if (hashMatch) {
    savedMode = hashMatch[1];
    try { localStorage.setItem(MODE_KEY, savedMode); } catch (e) {}
  }
  if (savedMode) {
    applyMode(savedMode, false);
  }
  // Open seat picker only on first run (no saved choice). Saved choice is
  // restored silently; user can reopen anytime via Alt+M / role trigger.
  if (!savedMode) {
    openRolePicker();
  }
  applyRolePermissions();
  fetchRoleIdentity();
  fetch(API + '/api/version', { cache: 'no-store' })
    .then(function (r) { return r.json(); })
    .then(function (d) {
      // The server's -mode is only the default behind the picker.
      if (!savedMode && d && d.mode) applyMode(d.mode, false);
    })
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
  function clock(ts) {
    var d = ts ? new Date(ts) : new Date();
    if (isNaN(d.getTime())) d = new Date();
    return d.toTimeString().slice(0, 8);
  }

  /* ------------------------------ audit stream -----------------------------
     One monospace table. syncRows are rebuilt from the endpoints on every
     refresh (deduplicated by key); liveRows are appended by actions (BAS
     stages, certificate issue/verify) and survive refreshes. */
  var syncRows = [];
  var liveRows = [];
  var liveSeq = 0;
  var MAX_ROWS = 30;

  function row(key, ts, source, event, status, cls) {
    return { key: key, ts: ts || Date.now(), source: source, event: event, status: status, cls: cls || '' };
  }
  function addLive(source, event, status, cls) {
    liveSeq++;
    liveRows.unshift(row('live-' + liveSeq, Date.now(), source, event, status, cls));
    if (liveRows.length > MAX_ROWS) liveRows.length = MAX_ROWS;
    renderAudit();
  }
  function renderAudit() {
    var body = byId('bankAuditBody');
    if (!body) return;
    var seen = {}, all = [];
    syncRows.concat(liveRows).forEach(function (r) {
      if (!r || seen[r.key]) return;
      seen[r.key] = 1;
      all.push(r);
    });
    all.sort(function (a, b) { return (b.ts || 0) - (a.ts || 0); });
    all = all.slice(0, MAX_ROWS);

    body.textContent = '';
    all.forEach(function (r) {
      var tr = document.createElement('tr');
      var tdT = document.createElement('td'); tdT.className = 'bank-audit-t'; tdT.textContent = clock(r.ts);
      var tdS = document.createElement('td'); tdS.className = 'bank-audit-s'; tdS.textContent = r.source;
      var tdE = document.createElement('td'); tdE.textContent = r.event;
      var tdSt = document.createElement('td');
      var pill = document.createElement('span');
      pill.className = 'bank-pill ' + (r.cls || 'ok');
      pill.textContent = r.status;
      tdSt.appendChild(pill);
      tr.appendChild(tdT); tr.appendChild(tdS); tr.appendChild(tdE); tr.appendChild(tdSt);
      body.appendChild(tr);
    });
    setText('bankAuditCount', all.length + (all.length === 1 ? ' event' : ' events'));
    if (all.length) setText('bankAuditFoot', 'Newest first · retained for this session only.');
  }

  /* ------------------------------- posture strip --------------------------- */
  function refreshGuard() {
    return getJSON('/api/circuit').then(function (x) {
      if (!x.r.ok) return;
      var d = x.d || {}, c = d.circuit || {};
      var latched = !!d.latched || !!d.stopped;
      var tripped = !!c.tripped;
      var state = latched ? 'LATCHED' : (tripped ? 'TRIPPED' : 'CLOSED');
      var pill = byId('kpiGuard');
      if (pill) {
        pill.textContent = state;
        pill.className = 'bank-pill ' + (latched || tripped ? 'bad' : 'ok');
      }

      var rate = Number(c.error_rate) || 0;
      var pct = Math.min(100, Math.round((rate / 0.25) * 100)); // 25% = the default auto-abort reference
      var fill = byId('bankErrFill'), meter = byId('bankErrMeter');
      if (fill) {
        fill.style.width = pct + '%';
        fill.style.background = pct >= 100 ? 'var(--crit-soft)' : (pct >= 60 ? 'var(--warn-soft)' : 'var(--pass-soft)');
      }
      if (meter) meter.setAttribute('aria-valuenow', String(pct));
      setText('bankErrLabel', (rate * 100).toFixed(1) + '%  ·  p99 ' + (Number(c.p99_ms) || 0).toFixed(1) + ' ms');
      var statePill = byId('bankCircuitState');
      if (statePill) {
        statePill.textContent = state;
        statePill.className = 'bank-pill ' + (latched || tripped ? 'bad' : 'ok');
      }
      setText('bankCircuitFoot', tripped
        ? 'Breaker open: ' + (c.reason || 'target protection') + '. Every new dial is refused.'
        : 'Every outbound dial is guarded; the breaker aborts a failing target.');
      syncRows = syncRows.filter(function (r) { return r.key !== 'circuit'; });
      syncRows.push(row('circuit', Date.now(), 'CIRCUIT', 'Circuit breaker · ' + state, state, latched || tripped ? 'bad' : 'ok'));
    }).catch(function () {});
  }

  function refreshGovernance() {
    return getJSON('/api/posture').then(function (x) {
      if (!x.r.ok) return;
      var p = x.d || {}, q = p.quorum || {};
      if (q.configured) {
        var thr = Number(q.threshold) || 0, off = Number(q.officers) || 0;
        setText('kpiGovernance', thr > 0 ? (thr + '-of-' + off + ' Quorum') : 'M-of-N Quorum');
      } else {
        setText('kpiGovernance', 'M-of-N Quorum');
      }
      setText('kpiGovernanceSub', (p.air_gapped ? 'Air-gap enforced' : 'Air-gap standby') + ' · O\u2019RQ-547');
      setText('kpiGuardSub', (p.air_gapped ? 'Air-gap enforced' : 'Air-gap standby') + ' · 38ms auto-abort');
    }).catch(function () {});
  }

  function refreshAssurance() {
    return getJSON('/api/certificate/history').then(function (x) {
      if (!x.r.ok) return;
      var list = (x.d && x.d.certificates) || [];
      if (!list.length) {
        setText('kpiAssurance', '\u2014');
        setText('kpiAssuranceSub', 'ss-cert/v6 · PKCS#7 + X.509 active');
        return;
      }
      var c = list[0];
      setText('kpiAssurance', c.grade || '\u2014');
      setClass('kpiAssurance', c.revoked ? 'is-bad' : (c.grade === 'F' ? 'is-warn' : 'is-good'));
      setText('kpiAssuranceSub', 'ss-cert/v6 · ' + (c.revoked ? 'REVOKED · ' : 'PKCS#7 + X.509 · ') + String(c.certificate_id || '').slice(0, 12));
      list.slice(0, 5).forEach(function (cert, i) {
        var id = String(cert.certificate_id || 'cert-' + i);
        syncRows = syncRows.filter(function (r) { return r.key !== 'cert-' + id; });
        syncRows.push(row('cert-' + id, Date.parse(cert.signed_at) || Date.now(), 'CERTIFICATE',
          'ss-cert/v6 · ' + id.slice(0, 16), cert.revoked ? 'REVOKED' : (cert.status || 'VALID'),
          cert.revoked ? 'bad' : 'ok'));
      });
    }).catch(function () {});
  }

  function refreshShield() {
    return getJSON('/api/shield/status').then(function (x) {
      var d = (!x.r.ok || !x.d) ? null : x.d;
      var running = !!(d && d.running);
      var threats = d ? Number(d.threats_blocked) || 0 : 0;
      var bursts = d ? Number(d.race_bursts_blocked) || 0 : 0;
      var inspected = d ? Number(d.requests_inspected) || 0 : 0;
      var swallowed = d ? Number(d.attacks_swallowed) || 0 : 0;
      var mode = running ? String((d && d.mode) || 'inline').toUpperCase() : 'OFFLINE';
      var protectedPct = d && isFinite(Number(d.upstream_protected_pct)) ? Number(d.upstream_protected_pct) : 100;
      setText('bankShieldMode', mode);
      setText('kpiShieldMode', running ? mode : 'OFF');
      setText('bankShieldSwallowed', swallowed + ' \u00b7 upstream ' + protectedPct.toFixed(1) + '%');
      setText('bankShieldSummary', running
        ? (threats + ' blocked · ' + bursts + ' burst' + (bursts === 1 ? '' : 's'))
        : 'offline');
      syncRows = syncRows.filter(function (r) { return r.key !== 'shield'; });
      syncRows.push(row('shield', Date.now(), 'SHIELD',
        running ? ('Inline gateway · ' + mode + ' · ' + inspected + ' inspected · ' + threats + ' blocked · ' + swallowed + ' swallowed') : 'Inline gateway · not running',
        running ? (threats ? 'BLOCKED ' + threats : 'CLEAN') : 'OFFLINE', running ? (threats ? 'warn' : 'ok') : ''));
    }).catch(function () {});
  }

  function refreshAll() {
    Promise.all([refreshGuard(), refreshGovernance(), refreshAssurance(), refreshShield()]).then(renderAudit);
  }
  refreshAll();
  setInterval(refreshAll, 5000);

  /* ------------------------------- assessment bar -------------------------- */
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
  function runBAS(target) {
    if (advPoll) { clearTimeout(advPoll); advPoll = null; }
    setText('bankAuditFoot', 'Starting the read-only BAS verification…');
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
        addLive('BAS', 'Verification refused · ' + msg, 'REFUSED', 'bad');
        return;
      }
      note('BAS job ' + x.d.job_id + ' running against ' + target);
      addLive('BAS', 'Verification started · ' + target, 'RUNNING', 'warn');
      pollAdv(x.d.job_id, 0);
    }).catch(function (e) {
      note('BAS start failed: ' + e.message);
      addLive('BAS', 'Verification failed · ' + e.message, 'ERROR', 'bad');
    });
  }
  function pollAdv(id, after) {
    getJSON('/api/adversary/status?id=' + encodeURIComponent(id) + '&after=' + after).then(function (x) {
      if (!x.r.ok) {
        addLive('BAS', x.r.status === 404 ? 'Job lost (dashboard restarted)' : 'Status error', 'ERROR', 'bad');
        return;
      }
      var d = x.d || {};
      (d.events || []).forEach(function (ev) {
        if (ev.type === 'report') {
          addLive('BAS', 'Report sealed · ' + (ev.detail || ''), ev.status === 'done' ? 'SEALED' : 'ERROR', ev.status === 'done' ? 'ok' : 'bad');
        } else {
          addLive('BAS', (ev.name || 'step') + (ev.detail ? ' · ' + ev.detail : ''), String(ev.status || '').toUpperCase(), ev.status === 'error' ? 'bad' : (ev.status === 'running' ? 'warn' : 'ok'));
        }
      });
      if (d.done) {
        var rep = d.report || {};
        var steps = rep.steps || [];
        var findings = rep.findings || [];
        var summary = steps.length + ' step(s), ' + findings.length + ' finding(s); stopped: ' + (rep.stopped || d.status || 'done');
        // The topology graph colours nodes from the sealed kill-chain report.
        document.dispatchEvent(new CustomEvent('sift:bas', { detail: rep }));
        note('BAS finished: ' + summary);
        addLive('BAS', 'Verification complete · ' + summary, d.status === 'done' ? 'DONE' : 'ERROR', d.status === 'done' ? 'ok' : 'bad');
        refreshGuard();
        refreshAssurance();
        return;
      }
      advPoll = setTimeout(function () { pollAdv(id, d.after || after); }, 900);
    }).catch(function () {
      advPoll = setTimeout(function () { pollAdv(id, after); }, 2500);
    });
  }

  /* ---- Banking API & race audit: drive the existing scanner flow ---- */
  function runBankingPentest(target) {
    var pt = byId('pentestTarget');
    var ticket = byId('pentestTicket');
    if (!pt) { note('The banking scanner panel is unavailable.'); return; }
    pt.value = target;
    if (ticket) ticket.value = ticketValue();
    note('Starting the banking API and race-spend audit…');
    addLive('ASSESS', 'Banking API & race audit · ' + target, 'RUNNING', 'warn');
    if (typeof pentestRun === 'function') {
      pentestRun();
      if (typeof showView === 'function') showView('viewSecurity');
    } else {
      note('The banking scanner is not loaded.');
    }
  }

  /* ---- Full 360: drive the existing 360 form ---- */
  function runFull360(target) {
    var input = byId('a360Target');
    var btn = byId('a360StartBtn');
    if (!input || !btn) { note('The Sift 360 panel is unavailable.'); return; }
    input.value = target;
    // Standard mode needs the explicit authorization confirmation.
    var auth = byId('a360Authorized');
    if (auth && !auth.checked && window.__a360GetMode && window.__a360GetMode() === 'standard') {
      note('Confirm authorization on the 360 card, then start again.');
      if (input.scrollIntoView) input.scrollIntoView({ behavior: 'smooth', block: 'center' });
      return;
    }
    note('Starting the full 360 assurance assessment…');
    addLive('ASSESS', 'Full 360 assurance · ' + target, 'RUNNING', 'warn');
    btn.click();
    if (input.scrollIntoView) input.scrollIntoView({ behavior: 'smooth', block: 'center' });
  }

  /* ------------------------------ quick presets --------------------------- */
  var presetChips = document.querySelectorAll('[data-preset]');
  Array.prototype.forEach.call(presetChips, function (chip) {
    chip.addEventListener('click', function () {
      var p = chip.getAttribute('data-preset');
      Array.prototype.forEach.call(presetChips, function (x) {
        var on = x === chip;
        x.classList.toggle('active', on);
        x.setAttribute('aria-pressed', on ? 'true' : 'false');
      });
      if (p === 'gql-dlp' || p === 'race-fapi' || p === 'full360') {
        var prof = p === 'full360' ? 'full360' : 'pentest';
        var pb = document.querySelector('.bank-profile[data-profile="' + prof + '"]');
        if (pb) pb.click();
        var target = byId('bankTarget');
        if (target) {
          target.placeholder = p === 'gql-dlp' ? 'https://bank.example/graphql'
            : p === 'race-fapi' ? 'https://bank.example/api/v1/transfer'
            : 'https://bank.example';
        }
        note(p === 'gql-dlp' ? 'Preset: mobile-banking GraphQL attack + response DLP.'
          : p === 'race-fapi' ? 'Preset: payment-gateway race-spend + FAPI/JWT audit.'
          : 'Preset: full 360° sovereign audit (read-only BAS, headers, TLS, WAF, load).');
        return;
      }
      var cmd = {
        latency50: 'sift run --url http://localhost:8080/health --users 50 --duration 30 --profile steady',
        stress500: 'sift run --url http://localhost:8080/health --users 500 --duration 60 --profile linear-ramp',
        readonly: 'sift scan --url http://localhost:8080 --passive'
      }[p];
      var preview = byId('cliPreview');
      if (cmd && preview) preview.textContent = cmd;
    });
  });

  var launchBtn = byId('bankLaunchBtn');
  if (launchBtn) launchBtn.addEventListener('click', function () {
    var target = targetValue();
    if (!target) {
      var t = byId('bankTarget');
      if (t) t.focus();
      note('Enter a target endpoint first.');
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

  /* --------------------------- certificate controls ------------------------ */
  var lastCert = null;
  function certLine(msg) { setText('bankCertStatus', msg); }

  function issueCertificate() {
    certLine('Loading the last assessment report…');
    getJSON('/api/pentest/latest').then(function (x) {
      var d = x.d || {};
      if (!x.r.ok || !d.exists || !d.report) {
        certLine('No assessment report yet: run a banking assessment first.');
        return;
      }
      certLine('Generating ss-cert/v6 for ' + (d.target || 'the last assessment') + '…');
      return fetch(API + '/api/certificate/issue', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ report: d.report })
      }).then(function (r) {
        return r.json().catch(function () { return {}; }).then(function (c) { return { r: r, c: c }; });
      }).then(function (y) {
        if (!y.r.ok || !y.c || !y.c.certificate_id) {
          certLine((y.c && y.c.error) || 'Generating the certificate failed.');
          addLive('CERTIFICATE', 'Issue failed', 'ERROR', 'bad');
          return;
        }
        lastCert = y.c;
        var id = y.c.certificate_id;
        certLine('Issued ' + id + ' (' + (y.c.version || 'ss-cert/v6') + '). Downloading the A4 PDF…');
        addLive('CERTIFICATE', 'ss-cert/v6 issued · ' + id, 'ISSUED', 'ok');
        var a = document.createElement('a');
        a.href = API + '/api/certificate/download/' + encodeURIComponent(id) + '?format=pdf';
        a.download = id + '.pdf';
        document.body.appendChild(a);
        a.click();
        a.remove();
        refreshAssurance();
      });
    }).catch(function (e) {
      certLine('Certificate generation failed: ' + e.message);
      addLive('CERTIFICATE', 'Issue failed · ' + e.message, 'ERROR', 'bad');
    });
  }

  function verifyCertificate() {
    if (!lastCert) { certLine('Generate a certificate first, then verify it.'); return; }
    certLine('Verifying the genuine certificate…');
    postVerify(lastCert).then(function (res) {
      var ok = res.valid === true;
      certLine('Genuine copy: ' + (ok ? 'VALID' : 'INVALID') + ' (' + (res.reason || res.status || 'verified') + '). Now the tamper check…');
      addLive('CERTIFICATE', 'Verify genuine · ' + (ok ? 'valid' : 'invalid'), ok ? 'VALID' : 'INVALID', ok ? 'ok' : 'bad');
      // Tampered copy: one signed field changed, signature kept.
      var tampered = JSON.parse(JSON.stringify(lastCert));
      tampered.assessment = tampered.assessment || {};
      tampered.assessment.risk_score = (Number(tampered.assessment.risk_score) || 0) + 1;
      return postVerify(tampered).then(function (bad) {
        var refused = bad.valid !== true;
        certLine('Tampered copy (risk_score +1): ' + (refused ? 'REFUSED' : 'ACCEPTED') + ' · ' + (bad.reason || bad.status || ''));
        addLive('CERTIFICATE', 'Tamper check · ' + (refused ? 'refused (signature invalid)' : 'ACCEPTED - investigate'), refused ? 'REFUSED' : 'ACCEPTED', refused ? 'ok' : 'bad');
        if (!refused) certLine('WARNING: the verifier accepted a tampered certificate.');
      });
    }).catch(function (e) {
      certLine('Verify failed: ' + e.message);
      addLive('CERTIFICATE', 'Verify failed · ' + e.message, 'ERROR', 'bad');
    });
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
  var bundleBtn = byId('bankBundleCert');
  if (bundleBtn) bundleBtn.addEventListener('click', function () {
    function downloadBundle(id) {
      var a = document.createElement('a');
      a.href = API + '/api/certificate/download/' + encodeURIComponent(id) + '?format=bundle';
      a.download = id + '-evidence.zip';
      document.body.appendChild(a);
      a.click();
      a.remove();
      certLine('Evidence bundle downloaded: PDF + JSON + W3C VC + X.509 PEM.');
      addLive('CERTIFICATE', 'Evidence bundle · ' + id, 'EXPORTED', 'ok');
    }
    if (lastCert) { downloadBundle(lastCert.certificate_id); return; }
    // This session has not issued a certificate, but one may already exist
    // (issued from the Certificates page, earlier session or another tab):
    // ask the store instead of claiming there is nothing to download.
    fetch(API + '/api/certificate/history', { cache: 'no-store' })
      .then(function (r) { return r.ok ? r.json() : null; })
      .then(function (j) {
        var certs = (j && j.certificates) || [];
        if (!certs.length) { certLine('Generate a certificate first, then download its evidence bundle.'); return; }
        downloadBundle(certs[0].certificate_id);
      })
      .catch(function () { certLine('Could not load the certificate history.'); });
  });
  var verifyBtn = byId('bankVerifyCert');
  if (verifyBtn) verifyBtn.addEventListener('click', verifyCertificate);
})();
