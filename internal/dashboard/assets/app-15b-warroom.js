/* ==========================================================================
   app-15b-warroom.js - part 15b of the dashboard bundle.

   LIVE CYBER-AUDIT WAR ROOM - the live view of a Sift 360 degree run.

   app-15-audit360.js owns the audit form and the SSE connection; this file
   owns only the war-room DOM: the growing threat feed/attack graph, the load
   pulse and breaking-point meter, and the three-step cryptographic seal.

   It exports one object, window.__a360WarRoom, so the 360 code stays small:
     reset()        clear the room for a new run
     show(bool)     show or hide it
     addWeakness(w) append one discovered path
     addLoad(p)     append one load-ramp point
     sealStep(st)   update one seal step
     setVerifyUrl() enable the Inspect / Verify button
     finish(ok)     final status (SEALED / ABORTED)
   ========================================================================== */
(function () {
  'use strict';

// ------------------------------------------------------------- war room
// The live view consumes the fine-grained SSE events (weakness, load, seal)
// alongside the stage status. Everything here is textContent-based: a
// finding title comes from the target and is never parsed as HTML.
var warRoomEl = document.getElementById('a360WarRoom');
var wrStatusEl = document.getElementById('wrStatus');
var wrFeedEl = document.getElementById('wrFeed');
var wrGraphEl = document.getElementById('wrGraph');
var wrThreatCountEl = document.getElementById('wrThreatCount');
var wrLoadCountEl = document.getElementById('wrLoadCount');
var wrSparkP99 = document.getElementById('wrSparkP99');
var wrSparkRps = document.getElementById('wrSparkRps');
var wrSparkLimit = document.getElementById('wrSparkLimit');
var wrP99El = document.getElementById('wrP99');
var wrP99Bar = document.getElementById('wrP99Bar');
var wrErrEl = document.getElementById('wrErr');
var wrErrBar = document.getElementById('wrErrBar');
var wrRpsEl = document.getElementById('wrRps');
var wrRpsBar = document.getElementById('wrRpsBar');
var wrUsersEl = document.getElementById('wrUsers');
var wrUsersBar = document.getElementById('wrUsersBar');
var wrBpEl = document.getElementById('wrBp');
var wrSealEl = document.getElementById('wrSeal');
var wrInspectEl = document.getElementById('wrInspect');
var wrFocusDetailEl = document.getElementById('wrFocusDetail');
var wrFocusTitleEl = document.getElementById('wrFocusTitle');
var wrFocusBodyEl = document.getElementById('wrFocusBody');
var wrFocusCloseEl = document.getElementById('wrFocusClose');
var wrPlainEl = document.getElementById('wrPlainSummary');
var wrPanels = [];
try { wrPanels = Array.prototype.slice.call(document.querySelectorAll('[data-wr-panel]') || []); } catch (e) { wrPanels = []; }

var WR_SEV = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };
var wr = { weaknesses: [], points: [], maxRps: 1, breached: false, verifyUrl: '', seq: 0, seenIdx: {}, focus: null, seal: {}, bpUsers: 0 };

function wrSeverity(v) { v = String(v || 'info').toLowerCase(); return WR_SEV[v] ? v : 'info'; }
function wrShow(on) { if (warRoomEl) warRoomEl.classList.toggle('hidden', !on); }

function wrReset() {
  wr = { weaknesses: [], points: [], maxRps: 1, breached: false, verifyUrl: '', seq: 0, seenIdx: {}, focus: null, seal: {}, bpUsers: 0 };
  if (wrFeedEl) wrFeedEl.textContent = '';
  if (wrGraphEl) wrGraphEl.textContent = '';
  if (wrThreatCountEl) wrThreatCountEl.textContent = '0 paths';
  if (wrLoadCountEl) wrLoadCountEl.textContent = '0 pts';
  if (wrSparkP99) wrSparkP99.setAttribute('points', '');
  if (wrSparkRps) wrSparkRps.setAttribute('points', '');
  [wrP99Bar, wrErrBar, wrRpsBar, wrUsersBar].forEach(function (b) { if (b) { b.style.width = '0%'; } });
  if (wrP99El) wrP99El.textContent = '0 ms';
  if (wrErrEl) wrErrEl.textContent = '0%';
  if (wrRpsEl) wrRpsEl.textContent = '0';
  if (wrUsersEl) wrUsersEl.textContent = '0';
  if (wrBpEl) { wrBpEl.textContent = 'Breaking point: not reached'; wrBpEl.className = 'wr-bp'; }
  if (wrSealEl) {
    Array.prototype.forEach.call(wrSealEl.querySelectorAll('li'), function (li) {
      li.className = 'wr-seal-step';
      var small = li.querySelector('small');
      if (small) small.textContent = 'Pending';
    });
  }
  wrUpdateInspect();
  wrApplyFocus();
  wrPlainSummary();
  if (wrStatusEl) { wrStatusEl.textContent = 'LIVE'; wrStatusEl.className = 'wr-status wr-status--live'; }
}

function wrFinish(ok) {
  wrPlainSummary();
  if (!wrStatusEl) return;
  wrStatusEl.textContent = ok ? 'SEALED' : 'ABORTED';
  wrStatusEl.className = 'wr-status ' + (ok ? 'wr-status--done' : 'wr-status--fail');
}

function wrAddWeakness(w) {
  if (!w) return;
  // The SSE stream and the polling fallback can both deliver the same event
  // (and a reconnect replays it); the path index makes it idempotent.
  if (w.index && wr.seenIdx[w.index]) return;
  if (w.index) wr.seenIdx[w.index] = true;
  wr.weaknesses.push(w);
  var sev = wrSeverity(w.severity);
  if (wrThreatCountEl) wrThreatCountEl.textContent = wr.weaknesses.length + ' path' + (wr.weaknesses.length === 1 ? '' : 's');
  if (wrFeedEl) {
    var li = document.createElement('li');
    li.className = 'wr-feed-item wr-sev-' + sev;
    var head = document.createElement('div');
    head.className = 'wr-feed-head';
    var idx = document.createElement('span');
    idx.className = 'wr-feed-idx';
    idx.textContent = '#' + (w.index || wr.weaknesses.length);
    var title = document.createElement('span');
    title.className = 'wr-feed-title';
    title.textContent = w.title || 'Finding';
    var score = document.createElement('span');
    score.className = 'wr-feed-score';
    score.textContent = (typeof w.score === 'number' ? w.score.toFixed(1) : '0.0');
    head.appendChild(idx); head.appendChild(title); head.appendChild(score);
    li.appendChild(head);
    var tags = document.createElement('div');
    tags.className = 'wr-feed-tags';
    [w.severity, w.attack_tactic, w.attack_technique, w.owasp, w.impact].forEach(function (v) {
      if (!v) return;
      var tag = document.createElement('span');
      tag.textContent = v;
      tags.appendChild(tag);
    });
    li.appendChild(tags);
    wrFeedEl.appendChild(li);
  }
  wrInsertChain(w, sev);
  if (wr.focus === 'threat') wrRenderFocus();
  wrPlainSummary();
}

function wrInsertChain(w, sev) {
  if (!wrGraphEl) return;
  var row = document.createElement('div');
  row.className = 'wr-chain wr-sev-' + sev;
  row.setAttribute('data-score', String(w.score || 0));
  var entry = document.createElement('span');
  entry.className = 'wr-node wr-node--entry';
  entry.textContent = 'TARGET';
  var l1 = document.createElement('i');
  l1.className = 'wr-link';
  var weak = document.createElement('span');
  weak.className = 'wr-node wr-node--weak';
  weak.textContent = w.title || 'Finding';
  weak.title = w.vector || '';
  var l2 = document.createElement('i');
  l2.className = 'wr-link';
  var impact = document.createElement('span');
  impact.className = 'wr-node wr-node--impact';
  impact.textContent = w.impact || 'Risk';
  row.appendChild(entry); row.appendChild(l1); row.appendChild(weak); row.appendChild(l2); row.appendChild(impact);
  var before = null;
  Array.prototype.forEach.call(wrGraphEl.children, function (child) {
    if (!before && Number(child.getAttribute('data-score')) < Number(w.score || 0)) before = child;
  });
  wrGraphEl.insertBefore(row, before);
}

function wrAddLoad(p) {
  if (!p) return;
  wr.points.push(p);
  if (wr.points.length > 60) wr.points.shift();
  if (Number(p.rps) > wr.maxRps) wr.maxRps = Number(p.rps);
  if (p.breached && !wr.breached) {
    wr.breached = true;
    wr.bpUsers = p.users || 0;
    if (wrBpEl) { wrBpEl.textContent = 'BREAKING POINT at ' + p.users + ' users'; wrBpEl.className = 'wr-bp wr-bp--breached'; }
  }
  if (wrLoadCountEl) wrLoadCountEl.textContent = wr.points.length + ' pts';
  var p99 = Number(p.p99_ms) || 0, err = Number(p.error_pct) || 0, rps = Number(p.rps) || 0, users = Number(p.users) || 0;
  if (wrP99El) wrP99El.textContent = p99.toFixed(0) + ' ms';
  if (wrP99Bar) {
    wrP99Bar.style.width = Math.min(100, p99 / 2000 * 100) + '%';
    wrP99Bar.style.background = p99 > 2000 ? 'var(--status-crit)' : (p99 > 1000 ? 'var(--status-warn)' : 'var(--pass-soft)');
  }
  if (wrErrEl) wrErrEl.textContent = err.toFixed(1) + '%';
  if (wrErrBar) {
    wrErrBar.style.width = Math.min(100, err / 5 * 100) + '%';
    wrErrBar.style.background = err > 5 ? 'var(--status-crit)' : (err > 2.5 ? 'var(--status-warn)' : 'var(--pass-soft)');
  }
  if (wrRpsEl) wrRpsEl.textContent = rps.toFixed(0);
  if (wrRpsBar) wrRpsBar.style.width = Math.min(100, rps / (wr.maxRps || 1) * 100) + '%';
  if (wrUsersEl) wrUsersEl.textContent = String(users);
  if (wrUsersBar) wrUsersBar.style.width = Math.min(100, users / 100 * 100) + '%';
  wrDrawSpark();
  if (wr.focus === 'load') wrRenderFocus();
  wrPlainSummary();
}

function wrDrawSpark() {
  if (!wrSparkP99 || !wrSparkRps) return;
  var pts = wr.points;
  if (!pts.length) return;
  var W = 300, H = 80, top = 5, n = Math.max(2, pts.length);
  var maxP99 = 2000;
  pts.forEach(function (p) { if (Number(p.p99_ms) > maxP99) maxP99 = Number(p.p99_ms); });
  var x = function (i) { return 10 + i / (n - 1) * W; };
  var y = function (v, max) { return H - Math.min(1, v / (max || 1)) * (H - 10) + top; };
  wrSparkP99.setAttribute('points', pts.map(function (p, i) { return x(i) + ',' + y(Number(p.p99_ms) || 0, maxP99); }).join(' '));
  wrSparkRps.setAttribute('points', pts.map(function (p, i) { return x(i) + ',' + y(Number(p.rps) || 0, wr.maxRps || 1); }).join(' '));
  if (wrSparkLimit) {
    var ly = y(2000, maxP99);
    wrSparkLimit.setAttribute('y1', String(ly));
    wrSparkLimit.setAttribute('y2', String(ly));
  }
}

function wrSealStep(st) {
  if (!st || !wrSealEl) return;
  var li = wrSealEl.querySelector('li[data-step="' + st.step + '"]');
  if (!li) return;
  li.className = 'wr-seal-step wr-seal--' + (st.status || 'pending');
  var small = li.querySelector('small');
  if (small) small.textContent = st.detail || st.status || 'Pending';
  wr.seal[st.step] = { status: st.status || 'pending', detail: st.detail || '' };
  if (st.step === 'signed' && st.status === 'completed') wrUpdateInspect();
  if (wr.focus === 'seal') wrRenderFocus();
  wrPlainSummary();
}

function wrSetVerifyUrl(u) { wr.verifyUrl = u || ''; wrUpdateInspect(); }

// One dispatcher for live events from either transport.
function wrHandleLive(lv) {
  if (!lv) return;
  if (lv.seq && lv.seq > wr.seq) wr.seq = lv.seq;
  if (lv.type === 'weakness') wrAddWeakness(lv.weakness);
  else if (lv.type === 'load') wrAddLoad(lv.load);
  else if (lv.type === 'seal') wrSealStep(lv.seal);
}

function wrLastSeq() { return wr.seq; }

function wrUpdateInspect() {
  if (!wrInspectEl) return;
  var ready = !!wr.verifyUrl;
  wrInspectEl.classList.toggle('hidden', !ready);
  wrInspectEl.disabled = !ready;
}



// Plain-words summary: one sentence a non-expert can follow, rebuilt from the
// same live state the panels show. Numbers only, no jargon without a gloss.
function wrPlainSummary() {
  if (!wrPlainEl) return;
  var parts = [];
  if (!wr.weaknesses.length && !wr.points.length) {
    wrPlainEl.textContent = 'Watching live — problems we find and how the site copes under load will appear here in plain words.';
    return;
  }
  if (wr.weaknesses.length) {
    var serious = 0;
    wr.weaknesses.forEach(function (w) {
      var s = wrSeverity(w.severity);
      if (s === 'critical' || s === 'high') serious++;
    });
    parts.push('Found ' + wr.weaknesses.length + ' problem' + (wr.weaknesses.length === 1 ? '' : 's') +
      (serious ? ' (' + serious + ' serious)' : '') + '.');
  } else {
    parts.push('No problems found yet.');
  }
  var last = wr.points[wr.points.length - 1];
  if (last) {
    var rps = String(Math.round(Number(last.rps) || 0)).replace(/\B(?=(\d{3})+(?!\d))/g, ',');
    parts.push('Handling about ' + rps + ' requests/sec' +
      (last.users ? ' with ' + last.users + ' visitors' : '') +
      ', errors at ' + (Number(last.error_pct) || 0).toFixed(1) + '%.');
    parts.push(wr.breached
      ? 'It breaks at about ' + (wr.bpUsers || last.users) + ' visitors.'
      : 'Breaking point not reached yet.');
  }
  var proof = [];
  if (wr.seal.signed && wr.seal.signed.status === 'completed') proof.push('signed');
  if (wr.seal.merkle && wr.seal.merkle.status === 'completed') proof.push('written into a public log');
  if (wr.seal.witness && wr.seal.witness.status === 'completed') proof.push('witnessed');
  if (proof.length) parts.push('Report proof: ' + proof.join(', ') + ' — it cannot be altered later.');
  wrPlainEl.textContent = parts.join(' ');
}

// ------------------------------------------------------------- focus mode
// Click a panel (or its Focus pill) to expand it across the room while the
// others dim back, and watch that panel's live processes in the detail strip
// below: discovered paths, load-ramp samples, or seal-step states. Esc, the
// ✕ button, or clicking the focused panel again exits. Everything is
// textContent-built, like the rest of the room.
var WR_FOCUS_TITLES = {
  threat: 'Threat feed — live processes',
  load: 'Load pulse — live processes',
  seal: 'Cryptographic seal — live processes'
};

function wrPanelKey(p) {
  return p && p.getAttribute ? p.getAttribute('data-wr-panel') : '';
}

function wrSetFocus(name) {
  if (!name || !WR_FOCUS_TITLES[name]) {
    wr.focus = null;
  } else {
    wr.focus = (wr.focus === name) ? null : name;
  }
  wrApplyFocus();
  if (wr.focus) {
    wrRenderFocus();
    if (wrFocusDetailEl && wrFocusDetailEl.scrollIntoView) {
      try { wrFocusDetailEl.scrollIntoView({ behavior: 'smooth', block: 'nearest' }); } catch (e) { /* decorative */ }
    }
  }
}

function wrApplyFocus() {
  if (warRoomEl) warRoomEl.classList.toggle('wr-focus-mode', !!wr.focus);
  wrPanels.forEach(function (p) {
    var key = wrPanelKey(p);
    p.classList.toggle('wr-panel--focused', !!wr.focus && key === wr.focus);
  });
  try {
    Array.prototype.forEach.call(document.querySelectorAll('[data-wr-focus]') || [], function (b) {
      if (b.setAttribute) b.setAttribute('aria-pressed', String(!!wr.focus && b.getAttribute('data-wr-focus') === wr.focus));
    });
  } catch (e) { /* decorative only */ }
  if (wrFocusDetailEl) wrFocusDetailEl.classList.toggle('hidden', !wr.focus);
}

function wrFocusEmpty(text) {
  var d = document.createElement('div');
  d.className = 'wr-focus-empty';
  d.textContent = text;
  return d;
}

function wrRenderFocus() {
  if (!wr.focus || !wrFocusBodyEl) return;
  if (wrFocusTitleEl) wrFocusTitleEl.textContent = WR_FOCUS_TITLES[wr.focus] || 'Focus';
  wrFocusBodyEl.textContent = '';
  if (wr.focus === 'threat') {
    if (!wr.weaknesses.length) {
      wrFocusBodyEl.appendChild(wrFocusEmpty('No weaknesses yet — discovered paths appear here as the scan finds them.'));
      return;
    }
    wr.weaknesses.forEach(function (w, i) {
      var row = document.createElement('div');
      row.className = 'wr-focus-row wr-sev-' + wrSeverity(w.severity);
      var idx = document.createElement('span');
      idx.className = 'wr-feed-idx';
      idx.textContent = '#' + (w.index || (i + 1));
      var title = document.createElement('span');
      title.className = 'wr-feed-title';
      title.textContent = w.title || 'Finding';
      var score = document.createElement('span');
      score.className = 'wr-feed-score';
      score.textContent = (typeof w.score === 'number' ? w.score.toFixed(1) : '0.0');
      row.appendChild(idx); row.appendChild(title); row.appendChild(score);
      [w.severity, w.attack_tactic, w.attack_technique, w.owasp, w.cwe, w.impact].forEach(function (v) {
        if (!v) return;
        var tag = document.createElement('span');
        tag.className = 'wr-focus-tag';
        tag.textContent = v;
        row.appendChild(tag);
      });
      wrFocusBodyEl.appendChild(row);
    });
    return;
  }
  if (wr.focus === 'load') {
    if (!wr.points.length) {
      wrFocusBodyEl.appendChild(wrFocusEmpty('No load samples yet — ramp points appear here as the load stage climbs.'));
      return;
    }
    var table = document.createElement('table');
    table.className = 'wr-focus-table';
    var head = document.createElement('tr');
    ['Users', 'RPS', 'p99 ms', 'Err %'].forEach(function (h) {
      var th = document.createElement('th');
      th.textContent = h;
      head.appendChild(th);
    });
    var thead = document.createElement('thead');
    thead.appendChild(head);
    table.appendChild(thead);
    var tbody = document.createElement('tbody');
    wr.points.slice(-15).forEach(function (p) {
      var tr = document.createElement('tr');
      [String(p.users || 0), (Number(p.rps) || 0).toFixed(0), (Number(p.p99_ms) || 0).toFixed(0), (Number(p.error_pct) || 0).toFixed(1)].forEach(function (v) {
        var td = document.createElement('td');
        td.textContent = v;
        tr.appendChild(td);
      });
      tbody.appendChild(tr);
    });
    table.appendChild(tbody);
    wrFocusBodyEl.appendChild(table);
    if (wrBpEl) {
      var bp = document.createElement('div');
      bp.className = 'wr-focus-bp';
      bp.textContent = wrBpEl.textContent;
      wrFocusBodyEl.appendChild(bp);
    }
    return;
  }
  // seal
  [['signed', 'Signed'], ['merkle', 'Merkle Logged'], ['witness', 'Witness Cosigned']].forEach(function (pair) {
    var st = wr.seal[pair[0]] || {};
    var row = document.createElement('div');
    row.className = 'wr-focus-row';
    var name = document.createElement('strong');
    name.textContent = pair[1];
    var detail = document.createElement('span');
    detail.className = 'wr-feed-title';
    detail.textContent = (st.detail || st.status || 'Pending');
    row.appendChild(name); row.appendChild(detail);
    wrFocusBodyEl.appendChild(row);
  });
  var ready = document.createElement('div');
  ready.className = 'wr-focus-empty';
  ready.textContent = wr.verifyUrl ? 'Certificate sealed — Inspect / Verify Certificate is ready.' : 'Waiting for the certificate to be sealed…';
  wrFocusBodyEl.appendChild(ready);
}

try {
  wrPanels.forEach(function (p) {
    if (!p.addEventListener) return;
    p.addEventListener('click', function (ev) {
      var t = ev && ev.target;
      if (t && t.closest && t.closest('button') && !t.closest('.wr-focus-btn')) return;
      wrSetFocus(wrPanelKey(p));
    });
  });
  Array.prototype.forEach.call(document.querySelectorAll('[data-wr-focus]') || [], function (b) {
    if (!b.addEventListener) return;
    b.addEventListener('click', function (ev) {
      if (ev && ev.stopPropagation) ev.stopPropagation();
      wrSetFocus(b.getAttribute('data-wr-focus'));
    });
  });
  if (wrFocusCloseEl && wrFocusCloseEl.addEventListener) {
    wrFocusCloseEl.addEventListener('click', function () { wrSetFocus(null); });
  }
  if (document.addEventListener) {
    document.addEventListener('keydown', function (ev) {
      if (ev && ev.key === 'Escape' && wr.focus) wrSetFocus(null);
    });
  }
} catch (e) { /* focus mode is decorative; the room works without it */ }

try {
  if (warRoomEl && warRoomEl.addEventListener) {
    // Clicking the blurred backdrop (anywhere outside the panels) exits focus.
    warRoomEl.addEventListener('click', function (ev) {
      if (!wr.focus || !ev || !ev.target || !ev.target.closest) return;
      if (!ev.target.closest('.wr-panel') && !ev.target.closest('.wr-focus-detail') && !ev.target.closest('button')) {
        wrSetFocus(null);
      }
    });
  }
} catch (e) { /* decorative */ }

if (wrInspectEl) wrInspectEl.addEventListener('click', function () {
  if (wr.verifyUrl) window.open(wr.verifyUrl, '_blank', 'noopener');
});
  window.__a360WarRoom = {
    reset: wrReset,
    show: wrShow,
    addWeakness: wrAddWeakness,
    addLoad: wrAddLoad,
    sealStep: wrSealStep,
    setVerifyUrl: wrSetVerifyUrl,
    handleLive: wrHandleLive,
    lastSeq: wrLastSeq,
    finish: wrFinish,
    setFocus: wrSetFocus,
    focus: function () { return wr.focus; }
  };
})();
