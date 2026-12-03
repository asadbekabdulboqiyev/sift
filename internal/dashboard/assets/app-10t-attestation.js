/* ==========================================================================
   app-10t-attestation.js — part 10t of 16 of the dashboard bundle.

   ATTESTATION card UI

   Split from app-10-scanners.js to keep each bundle part reviewable.
   Concatenated in name order into /app.js (shared global scope).
   ========================================================================== */

/* ---- Attestation ---- */
function fetchAttestation() {
  fetch(API + '/api/attestation').then(function(r) {
    if (guardStatus && guardStatus(r)) return null;
    return r.json();
  }).then(function(d) {
    if (!d) return;
    renderAttestation(d);
  }).catch(function() {});
}

function renderAttestation(d) {
  S.attestation = d || null;
  var card = document.getElementById('attestationCard');
  var fp = document.getElementById('attestFingerprint');
  var bs = document.getElementById('attestBundleStatus');
  var st = document.getElementById('attestVerifyStatus');
  if (!d.exists) {
    if (card) card.classList.add('hidden');
    if (typeof renderHistory === 'function') { try { renderHistory(); } catch (e) {} }
    return;
  }
  if (card) card.classList.remove('hidden');
  if (fp) fp.textContent = d.fingerprint || d.pubKeyHex || '—';
  if (bs) bs.textContent = 'exists';
  var pc = document.getElementById('attestPercentiles');
  if (pc) pc.textContent = d.coCorrected ? 'coordinated-omission corrected' : 'raw (uncorrected)';
  if (st) { st.textContent = '—'; st.className = 'attest-status'; }
  function downloadAttestation(type) {
    var url = API + '/api/attestation/download?type=' + encodeURIComponent(type);
    fetch(url, { credentials: 'same-origin' }).then(function(r) {
      if (typeof guardStatus === 'function' && guardStatus(r)) return null;
      if (!r.ok) {
        return r.text().catch(function() { return ''; }).then(function(t) {
          var msg = '';
          try { var j = JSON.parse(t); msg = j.error || j.reason || j.message || ''; } catch (_) { msg = t; }
          throw new Error(msg || ('HTTP ' + r.status));
        });
      }
      return r.blob();
    }).then(function(blob) {
      if (!blob) return;
      var a = document.createElement('a');
      var href = URL.createObjectURL(blob);
      a.href = href;
      a.download = type === 'samples' ? 'samples.jsonl' : 'attestation-bundle.json';
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      setTimeout(function() { URL.revokeObjectURL(href); }, 2000);
    }).catch(function(err) {
      if (typeof toast === 'function') toast('Attestation download failed: ' + (err && err.message ? err.message : 'unknown error'), 'error');
    });
  }
  var b = document.getElementById('btnAttestDownloadBundle');
  var sbtn = document.getElementById('btnAttestDownloadSamples');
  if (b) { b.disabled = false; b.onclick = function() { downloadAttestation('bundle'); }; }
  if (sbtn) { sbtn.disabled = false; sbtn.onclick = function() { downloadAttestation('samples'); }; }
  if (typeof renderHistory === 'function') { try { renderHistory(); } catch (e) {} }
}

function refreshAttestation() {
  if (document.hidden) return; // background tabs do not need a 2s poll
  fetchAttestation();
}

var _btnAttestVerify = document.getElementById('btnAttestVerify');
if (_btnAttestVerify) {
  _btnAttestVerify.addEventListener('click', function() {
    var st = document.getElementById('attestVerifyStatus');
    if (st) { st.textContent = 'Verifying...'; st.className = 'attest-status'; }
    fetch(API + '/api/attestation/verify', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({})
    }).then(function(r) {
      if (guardStatus && guardStatus(r)) return null;
      return r.text().then(function(t) {
        var body = null;
        try { body = JSON.parse(t); } catch (_) {}
        return { ok: r.ok, status: r.status, body: body, text: t };
      });
    }).then(function(resWrap) {
      if (!resWrap) return;
      var st = document.getElementById('attestVerifyStatus');
      if (!st) return;
      var res = resWrap.body || {};
      if (!resWrap.ok && res.valid !== false) {
        var msg = res.reason || res.error || res.message || resWrap.text || ('HTTP ' + resWrap.status);
        st.textContent = 'verify error: ' + msg;
        st.className = 'attest-status attest-bad';
        return;
      }
      if (res.valid) {
        // F-03: valid=true only means the bundle is self-consistent. The
        // backend has no trust store on this endpoint, so issuerTrusted=false
        // is the honest signal that nobody verified WHO signed it. Fail closed
        // when the signal is absent too (an older/cached backend).
        if (res.issuerTrusted !== true) {
          st.textContent = 'VALID (UNPINNED) — signer identity not verified';
          st.className = 'attest-status attest-bad';
        } else {
          st.textContent = 'valid';
          st.className = 'attest-status attest-ok';
        }
      } else {
        var reason = res.reason || res.error || 'invalid';
        st.textContent = 'invalid: ' + reason;
        st.className = 'attest-status attest-bad';
      }
    }).catch(function(err) {
      var st = document.getElementById('attestVerifyStatus');
      if (st) { st.textContent = 'verify error: ' + (err && err.message ? err.message : 'unknown'); st.className = 'attest-status attest-bad'; }
    });
  });
}

setInterval(refreshAttestation, 2000);
