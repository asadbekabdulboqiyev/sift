/* app-17-trust.js — part 17 of 21
 *
 * Trust store management and the unified lifecycle timeline. Both are thin
 * views over the API: /api/trust (pinned issuers with status and windows) and
 * /api/timeline (issued -> anchored -> witness -> trust -> active/revoked).
 */

function trustStatus(msg, cls) {
  var el = document.getElementById('trustStatus');
  if (!el) return;
  el.textContent = msg;
  el.className = 'cert-status' + (cls ? (' ' + cls) : '');
}

function trustRender(data) {
  var facts = document.getElementById('trustFacts');
  if (!facts) return;
  certClear(facts);
  var issuers = (data && data.issuers) || [];
  if (!issuers.length) {
    facts.appendChild(certFact('Pinned issuers', 'none yet'));
    return;
  }
  issuers.forEach(function(e) {
    var label = e.label || e.issuer || '(no label)';
    var bits = [e.status || 'manual'];
    if (e.not_after) bits.push('until ' + e.not_after);
    if (e.sequence) bits.push('statement ' + e.sequence);
    bits.push(e.accepted ? 'accepted now' : 'not accepted now');
    facts.appendChild(certFact(label, String(e.fingerprint).slice(0, 24) + '… · ' + bits.join(' · ')));
  });
}

function trustLoad() {
  fetch(API + '/api/trust', {credentials: 'same-origin'})
    .then(function(r) {
      if (typeof guardStatus === 'function' && guardStatus(r)) return null;
      return r.json();
    })
    .then(function(d) { if (d) trustRender(d); })
    .catch(function() {});
}

var trustBusy = false;

function trustPost(path) {
  if (trustBusy) return;
  var box = document.getElementById('trustStatement');
  // Sync follows the server's published chain, so it needs no pasted text.
  var isSync = path.indexOf('sync') >= 0;
  var statement = box ? String(box.value || '').trim() : '';
  if (!statement && !isSync) { trustStatus('Paste an issuer statement first.', 'bad'); return; }
  trustBusy = true;
  trustStatus(path.indexOf('sync') >= 0 ? 'Following the rotation…' : 'Verifying and pinning…', 'busy');
  fetch(API + path, {
    method: 'POST', credentials: 'same-origin',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify(statement ? {statement: statement} : {})
  }).then(function(r) {
    return r.json().catch(function() { return {}; }).then(function(b) {
      if (!r.ok) throw new Error(b.error || ('HTTP ' + r.status));
      return b;
    });
  }).then(function(d) {
    trustStatus('Pinned ' + d.issuer + ' at sequence ' + d.sequence + ' (' + d.added + ' keys).', 'ok');
    if (box) box.value = '';
    trustLoad();
  }).catch(function(e) { trustStatus('Could not pin: ' + e.message, 'bad'); })
    .then(function() { trustBusy = false; });
}

function timelineRender(data) {
  var list = document.getElementById('timelineList');
  if (!list) return;
  certClear(list);
  ((data && data.stages) || []).forEach(function(st) {
    var li = document.createElement('li');
    li.className = 'timeline-item tl-' + String(st.state || 'pending');
    var name = document.createElement('span');
    name.className = 'timeline-name';
    name.textContent = st.name;
    var state = document.createElement('span');
    state.className = 'timeline-state';
    state.textContent = st.state;
    li.appendChild(name);
    li.appendChild(state);
    var detail = st.detail || {};
    var keys = Object.keys(detail);
    if (keys.length) {
      var d = document.createElement('div');
      d.className = 'timeline-detail';
      d.textContent = keys.map(function(k) { return k + ': ' + detail[k]; }).join(' · ');
      li.appendChild(d);
    }
    list.appendChild(li);
  });
}

function timelineLoad() {
  var input = document.getElementById('timelineId');
  var id = input ? String(input.value || '').trim() : '';
  var status = document.getElementById('timelineStatus');
  if (!id) { if (status) status.textContent = 'Enter a certificate ID.'; return; }
  fetch(API + '/api/timeline?id=' + encodeURIComponent(id), {credentials: 'same-origin'})
    .then(function(r) {
      if (!r.ok) throw new Error('HTTP ' + r.status);
      return r.json();
    })
    .then(function(d) {
      if (status) status.textContent = '';
      timelineRender(d);
    })
    .catch(function(e) { if (status) status.textContent = 'Could not load timeline: ' + e.message; });
}

(function() {
  var imp = document.getElementById('btnTrustImport');
  if (imp) imp.addEventListener('click', function() { trustPost('/api/trust/import'); });
  var sync = document.getElementById('btnTrustSync');
  if (sync) sync.addEventListener('click', function() { trustPost('/api/trust/sync'); });
  var tl = document.getElementById('btnTimelineLoad');
  if (tl) tl.addEventListener('click', timelineLoad);
  if (document.getElementById('trustFacts')) trustLoad();
})();
