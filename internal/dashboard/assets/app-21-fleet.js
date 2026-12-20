/* ==========================================================================
   app-21-fleet.js - part 21 of 21 of the dashboard bundle.

   The Bank Microservice Fleet matrix: GET /api/fleet/status renders the
   five-service posture table and POST /api/fleet/audit runs the bounded
   read-only audit. Badges restate their colour in words, and unknown values
   stay "-" - the console never invents a pass.
   ========================================================================== */

(function () {
  'use strict';

  // Bank Microservice Fleet matrix: GET /api/fleet/status renders the rows,
  // the button POSTs /api/fleet/audit (one bounded read-only GET per service)
  // and then reloads the posture. Unknown values stay "-".

  var rows = document.getElementById('fleetRows');
  if (!rows) return;
  var out = document.getElementById('fleetOut');
  var btn = document.getElementById('btnFleetAudit');

  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }

  function gradeClass(g) {
    if (!g || g === '-') return 'none';
    if (g === 'F') return 'f';
    if (g === 'C' || g === 'D') return 'c';
    return 'a';
  }

  function badge(cls, value, state) {
    return '<span class="' + cls + ' ' + esc(state) + '">' + esc(value || '-') + '</span>';
  }

  function render(data) {
    var svcs = (data && data.services) || [];
    if (!svcs.length) {
      rows.innerHTML = '<tr><td colspan="5" class="fleet-empty">No services registered.</td></tr>';
      return;
    }
    rows.innerHTML = svcs.map(function (s) {
      var kind = String(s.kind || '').toUpperCase();
      if (s.endpoint) kind += ' · ' + s.endpoint;
      return '<tr data-service="' + esc(s.id) + '">' +
        '<td><div class="fleet-svc"><span class="fleet-name">' + esc(s.name) + '</span>' +
          '<span class="fleet-kind">' + esc(kind) + '</span></div></td>' +
        '<td>' + badge('fleet-grade', s.grade, gradeClass(s.grade)) + '</td>' +
        '<td class="fleet-mono">' + esc(s.shield || '-') + '</td>' +
        '<td>' + badge('fleet-dlp', s.dlp, String(s.dlp || '').toLowerCase()) + '</td>' +
        '<td>' + badge('fleet-status', s.status, String(s.status || '').toLowerCase()) + '</td>' +
        '</tr>';
    }).join('');
  }

  function load() {
    return fetch('/api/fleet/status', { cache: 'no-store', credentials: 'same-origin' })
      .then(function (r) { if (!r.ok) throw new Error('http ' + r.status); return r.json(); })
      .then(render)
      .catch(function () {
        rows.innerHTML = '<tr><td colspan="5" class="fleet-empty">Fleet registry unavailable.</td></tr>';
      });
  }

  if (btn) {
    btn.addEventListener('click', function () {
      if (btn.disabled) return;
      btn.disabled = true;
      if (out) out.textContent = 'Auditing the fleet: one read-only GET per configured service…';
      fetch('/api/fleet/audit', { method: 'POST', headers: { 'Accept': 'application/json' }, credentials: 'same-origin' })
        .then(function (r) { if (!r.ok) throw new Error('http ' + r.status); return r.json(); })
        .then(function (d) {
          var a = (d && d.audit) || {};
          if (out) out.textContent = 'Audit complete: ' + (a.audited || 0) + ' audited, ' + (a.skipped || 0) + ' unconfigured service(s).';
          return load();
        })
        .catch(function (e) {
          if (out) out.textContent = 'Fleet audit failed: ' + e.message;
        })
        .then(function () { btn.disabled = false; });
    });
  }

  load();
})();
