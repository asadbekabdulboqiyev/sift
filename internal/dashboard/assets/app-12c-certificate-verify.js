/* ==========================================================================
   app-12c-certificate-verify.js — part 12c of 21 of the dashboard bundle.

   The certificate verify-tab flow (file drop -> POST /api/certificate/verify
   -> verdict panel), split out of app-12 so each part stays under the
   reviewable-size ceiling. Functions are global in the concatenated
   bundle, so app-12 still wires and calls them by name.
   ========================================================================== */

/* ---- Verify: POST /api/certificate/verify ---- */
function certVerifyFile(file) {
  if (!file) return;
  var name = String(file.name || '').toLowerCase();
  var isPDF = name.endsWith('.pdf') || file.type === 'application/pdf';
  var isHTML = name.endsWith('.html') || name.endsWith('.htm') || file.type === 'text/html';
  var reader = new FileReader();
  reader.onload = function() {
    var raw = reader.result, contentType = 'application/json', body = raw;
    if (isPDF) { contentType = 'application/pdf'; }
    else {
      var text = String(raw || ''), trimmed = text.trim();
      if (isHTML || trimmed.charAt(0) === '<') { contentType = 'text/html'; body = text; }
      else { try { JSON.parse(text); } catch (e) { certVerifyStatusMsg('Unsupported file. Upload signed certificate JSON, PDF, or Sift HTML.', 'bad'); return; } body = text; }
    }
    fetch(API + '/api/certificate/verify', { method: 'POST', headers: { 'Content-Type': contentType }, body: body }).then(function(r) {
      if (typeof guardStatus === 'function' && guardStatus(r)) return null;
      return r.json().catch(function() { return null; }).then(function(j) {
        return { ok: r.ok, status: r.status, body: j };
      });
    }).then(function(resWrap) {
      if (!resWrap) return;
      var res = resWrap.body;
      if (!res) {
        certVerifyStatusMsg('Verify failed' + (resWrap.status ? ' (HTTP ' + resWrap.status + ')' : '') + ': unexpected server response.', 'bad');
        return;
      }
      var wrap = document.getElementById('certVerifyResult');
      var verdict = document.getElementById('certVerifyVerdict');
      var facts = document.getElementById('certVerifyFacts');
      var chain = document.getElementById('certVerifyChain');
      if (!wrap || !verdict || !facts) return;
      while (facts.firstChild) facts.removeChild(facts.firstChild);
      while (chain && chain.firstChild) chain.removeChild(chain.firstChild);
      wrap.classList.remove('hidden');
      var qrWrap = document.getElementById('certVerifyQrWrap');
      if (qrWrap) qrWrap.classList.add('hidden');
      if (res.valid) {
        verdict.className = 'cert-verdict ok';
        var trust = res.issuer_trust || res.trust || '';
        var badge = (trust === 'pinned' || trust === 'TRUSTED') ? 'VALID (PINNED)' : 'VALID';
        verdict.textContent = badge + ' — signature and bound document hash match (certificate not edited after signing).';
        certAppendFact(facts, 'Certificate ID', res.certificate_id);
        certAppendFact(facts, 'Target', res.target);
        certAppendFact(facts, 'Grade', res.grade);
        certAppendFact(facts, 'Verdict', res.verdict);
        certAppendFact(facts, 'Risk score', (res.risk_score === 0 || res.risk_score ? res.risk_score : '—') + '/100');
        certAppendFact(facts, 'Signed at', res.signed_at);
        certAppendFact(facts, 'Format', res.version || '—');
        certAppendFact(facts, 'Document SHA-256', res.document_sha || (res.assessment && res.assessment.document_sha) || '—');
        certAppendFact(facts, 'Experiment', res.experiment_reference || '—');
        certAppendFact(facts, 'Findings', res.findings_count);
        certAppendFact(facts, 'Covered', (res.covered || []).join(', ') || '—');
        certState.certId = res.certificate_id || '';
        if (chain) {
          var chainEl = document.createElement('div');
          chainEl.className = res.chain_intact ? 'chain-ok' : 'chain-bad';
          chainEl.textContent = 'Local store hash chain: ' + (res.chain_intact ? 'INTACT' : 'BROKEN') + ' (global integrity of stored certificates)';
          chain.appendChild(chainEl);
        }
        var qrCert = { certificate_id: res.certificate_id, version: res.version, assessment: { document_sha: res.document_sha } };
        certDrawQr('certVerifyQr', 'certVerifyQrHint', qrCert);
        certVerifyStatusMsg('Certificate is valid.', 'ok');
        toast('Certificate verified — VALID', 'ok');
      } else if (res.revoked) {
        verdict.className = 'cert-verdict bad';
        verdict.textContent = 'REVOKED — ' + (res.reason || 'certificate has been revoked');
        certAppendFact(facts, 'Certificate ID', res.certificate_id);
        certAppendFact(facts, 'Status', 'REVOKED');
        if (res.revoked_at) certAppendFact(facts, 'Revoked at', res.revoked_at);
        certVerifyStatusMsg('Certificate is revoked.', 'bad');
        toast('Certificate revoked', 'error');
      } else if (res.expired) {
        verdict.className = 'cert-verdict bad';
        verdict.textContent = 'EXPIRED \u2014 the signed validity period ended' + (res.expires_at ? ' (' + res.expires_at + ')' : '') + '.';
        certAppendFact(facts, 'Certificate ID', res.certificate_id);
        certAppendFact(facts, 'Signed at', res.signed_at);
        if (res.expires_at) certAppendFact(facts, 'Expired at', res.expires_at);
        certVerifyStatusMsg('Certificate is expired.', 'bad');
        toast('Certificate expired', 'error');
      } else if (!resWrap.ok && res.valid !== false) {
        var msg = res.error || res.reason || res.message || ('HTTP ' + resWrap.status);
        verdict.className = 'cert-verdict bad';
        verdict.textContent = 'VERIFY ERROR — ' + msg;
        certVerifyStatusMsg('Verify failed: ' + msg, 'bad');
        toast('Certificate verify failed: ' + msg, 'error');
      } else {
        verdict.className = 'cert-verdict bad';
        verdict.textContent = 'INVALID — ' + (res.reason || 'verification failed.');
        certVerifyStatusMsg('Certificate is invalid.', 'bad');
        toast('Certificate verification failed', 'error');
      }
    }).catch(function() {
      certVerifyStatusMsg('Could not reach the dashboard API.', 'bad');
    });
  };
  if (isPDF) reader.readAsArrayBuffer(file);
  else reader.readAsText(file);
}

function certVerifyStatusMsg(msg, cls) {
  var el = document.getElementById('certVerifyStatus');
  if (!el) return;
  el.textContent = msg || '';
  el.className = 'cert-status' + (cls ? ' ' + cls : '');
}
