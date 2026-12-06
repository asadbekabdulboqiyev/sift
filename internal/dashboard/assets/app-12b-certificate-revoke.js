/* ==========================================================================
   app-12b-certificate-revoke.js — part 12b of 20 of the dashboard bundle.

   The "latest certificate" renderer and revocation action, split out of
   app-12 so each part stays under the reviewable-size ceiling. Functions are
   global in the concatenated bundle, so app-12 still calls them by name.
   ========================================================================== */

function certRenderLatest(d) {
  var facts = document.getElementById('certLatestFacts');
  var note = document.getElementById('certLatestNote');
  if (facts) {
    certClear(facts);
    facts.appendChild(certFact('Target', d.target));
    facts.appendChild(certFact('Scanned', d.scanned_at));
    facts.appendChild(certFact('Grade', (d.grade || '\u2014') + ' \u00b7 risk ' + (d.risk_score || 0) + '/100'));
    facts.appendChild(certFact('Coverage', (d.tested || 0) + ' of ' + (d.total || 0) + ' categories'));
    facts.appendChild(certFact('Findings', (d.findings || 0) + ' \u2014 ' +
      (d.critical || 0) + ' critical, ' + (d.high || 0) + ' high, ' +
      (d.medium || 0) + ' medium, ' + (d.low || 0) + ' low, ' + (d.info || 0) + ' info'));
    facts.appendChild(certFact('Certificate', d.certificate_id || 'not issued'));
  }
  if (note) {
    note.textContent = d.certificate_note ||
      (d.dry_run ? 'This was a dry run \u2014 nothing was sent, so there is no evidence to certify.' : '');
  }

  var issued = !!d.certificate_id;
  var issue = document.getElementById('btnCertLatestIssue');
  var view = document.getElementById('btnCertLatestView');
  var pdf = document.getElementById('btnCertLatestPdf');
  var html = document.getElementById('btnCertLatestHtml');
  var revoke = document.getElementById('btnCertLatestRevoke');
  if (revoke) revoke.classList.toggle('hidden', !issued);
  if (issue) issue.classList.toggle('hidden', issued);
  if (view) view.classList.toggle('hidden', !issued);
  if (pdf) pdf.classList.toggle('hidden', !issued);
  if (html) html.classList.toggle('hidden', !issued);
}

/* Revoke the latest certificate: signs a portable statement, anchors it when
   transparency is on, and stores it so downloads carry the proof. */
function certRevokeLatest() {
  if (!certLatest || !certLatest.certificate_id) return;
  var reason = window.prompt('Reason for revoking ' + certLatest.certificate_id + '?', '');
  if (reason === null) return;
  certLatestStatus('Revoking ' + certLatest.certificate_id + '\u2026', 'busy');
  fetch(API + '/api/certificate/revoke', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    credentials: 'same-origin',
    body: JSON.stringify({ certificate_id: certLatest.certificate_id, reason: reason })
  }).then(function(r) {
    if (typeof guardStatus === 'function' && guardStatus(r)) return null;
    return r.json().catch(function() { return {}; }).then(function(body) {
      if (!r.ok) throw new Error(body.error || ('HTTP ' + r.status));
      return body;
    });
  }).then(function(d) {
    if (!d) return;
    certLatestStatus(d.revocation_logged ? 'Revoked and anchored in the transparency log.' : 'Revoked.', 'ok');
    certLoadLatest();
  }).catch(function(e) {
    certLatestStatus('Could not revoke: ' + e.message, 'bad');
  });
}

