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

var WR_SEV = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };
var wr = { weaknesses: [], points: [], maxRps: 1, breached: false, verifyUrl: '', seq: 0, seenIdx: {} };

function wrSeverity(v) { v = String(v || 'info').toLowerCase(); return WR_SEV[v] ? v : 'info'; }
function wrShow(on) { if (warRoomEl) warRoomEl.classList.toggle('hidden', !on); }

function wrReset() {
  wr = { weaknesses: [], points: [], maxRps: 1, breached: false, verifyUrl: '', seq: 0, seenIdx: {} };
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
  if (wrStatusEl) { wrStatusEl.textContent = 'LIVE'; wrStatusEl.className = 'wr-status wr-status--live'; }
}

function wrFinish(ok) {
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
    if (wrBpEl) { wrBpEl.textContent = 'BREAKING POINT at ' + p.users + ' users'; wrBpEl.className = 'wr-bp wr-bp--breached'; }
  }
  if (wrLoadCountEl) wrLoadCountEl.textContent = wr.points.length + ' pts';
  var p99 = Number(p.p99_ms) || 0, err = Number(p.error_pct) || 0, rps = Number(p.rps) || 0, users = Number(p.users) || 0;
  if (wrP99El) wrP99El.textContent = p99.toFixed(0) + ' ms';
  if (wrP99Bar) {
    wrP99Bar.style.width = Math.min(100, p99 / 2000 * 100) + '%';
    wrP99Bar.style.background = p99 > 2000 ? '#ef4444' : (p99 > 1000 ? '#f59e0b' : '#22c55e');
  }
  if (wrErrEl) wrErrEl.textContent = err.toFixed(1) + '%';
  if (wrErrBar) {
    wrErrBar.style.width = Math.min(100, err / 5 * 100) + '%';
    wrErrBar.style.background = err > 5 ? '#ef4444' : (err > 2.5 ? '#f59e0b' : '#22c55e');
  }
  if (wrRpsEl) wrRpsEl.textContent = rps.toFixed(0);
  if (wrRpsBar) wrRpsBar.style.width = Math.min(100, rps / (wr.maxRps || 1) * 100) + '%';
  if (wrUsersEl) wrUsersEl.textContent = String(users);
  if (wrUsersBar) wrUsersBar.style.width = Math.min(100, users / 100 * 100) + '%';
  wrDrawSpark();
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
  if (st.step === 'signed' && st.status === 'completed') wrUpdateInspect();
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
    finish: wrFinish
  };
})();
