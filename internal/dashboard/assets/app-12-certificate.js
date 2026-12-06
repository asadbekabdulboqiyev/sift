/* ==========================================================================
   app-12-certificate.js — part 12 of 15 of the dashboard bundle.

   CERTIFICATE page — issue, verify, history

   Every file in this directory is concatenated, in name order, into the
   single /app.js the page loads. They share one global scope, so a
   function declared here is visible to later parts — order matters.
   Keep one feature per file: a part that grows past ~900 lines is a
   signal to split it, not to let it grow (see assets_test.go).
   ========================================================================== */

/* ==========================================================================
   CERTIFICATE PAGE — drop one file, issue or verify
   ========================================================================== */
var certState = { cert: null, html: '', kind: '', fileName: '' };

function certStatus(msg, cls) {
  var el = document.getElementById('certStatus');
  if (!el) return;
  el.textContent = msg || '';
  el.className = 'cert-status' + (cls ? ' ' + cls : '');
}

function certClear(node) { while (node && node.firstChild) node.removeChild(node.firstChild); }

function certFact(label, value) {
  var box = document.createElement('div');
  box.className = 'cert-fact';
  var l = document.createElement('span');
  l.className = 'cert-fact-label';
  l.textContent = label;
  var v = document.createElement('span');
  v.className = 'cert-fact-value';
  v.textContent = value === undefined || value === null || value === '' ? '—' : String(value);
  box.appendChild(l);
  box.appendChild(v);
  return box;
}

function certRefreshReset() {
  if (certState.cert || certState.html) return;
  certStatus('Waiting for a file — a pentest report or a certificate.', '');
}

function certQrPayload(cert) {
  if (!cert) return '';
  var id = String(cert.certificate_id || '');
  if (id) {
    return window.location.origin + '/verify?id=' + encodeURIComponent(id);
  }
  var a = cert.assessment || {};
  var payload = JSON.stringify({
    v: 1,
    type: 'sift.certificate',
    id: id,
    sha: String(a.document_sha || ''),
    ver: String(cert.version || '')
  });
  if (payload.length > 240) {
    payload = JSON.stringify({ v: 1, type: 'sift.certificate', id: id, sha: String(a.document_sha || '') });
  }
  return payload;
}

function certDrawQr(canvasId, hintId, cert) {
  var canvas = document.getElementById(canvasId);
  var wrap = canvas ? canvas.closest('.cert-qr') : document.getElementById(canvasId + 'Wrap');
  var hint = document.getElementById(hintId);
  if (!canvas) return;
  if (!wrap) wrap = document.getElementById(canvasId === 'certQr' ? 'certQrWrap' : 'certVerifyQrWrap');
  var payload = certQrPayload(cert);
  var canDraw = cert && cert.certificate_id && payload;
  if (!canDraw) {
    if (wrap) wrap.classList.add('hidden');
    return;
  }
  if (wrap) wrap.classList.remove('hidden');
  var verifyLink = document.getElementById('certVerifyLink');
  if (verifyLink) {
    var id = cert && cert.certificate_id ? String(cert.certificate_id) : '';
    if (id) { verifyLink.href = window.location.origin + '/verify?id=' + encodeURIComponent(id); verifyLink.style.display='inline-flex'; }
    else { verifyLink.style.display='none'; }
  }
  try {
    if (window.SiftQRCode && typeof window.SiftQRCode.drawToCanvas === 'function') {
      var ok = window.SiftQRCode.drawToCanvas(canvas, payload, { ecLevel: 'M', margin: 4, dark: '#111827', light: '#ffffff' });
      if (ok) {
        if (hint) {
          var isUrl = String(payload||'').indexOf('/verify?id=') >= 0;
          hint.textContent = isUrl ? 'Scan to open live verify page (VERIFIED / NOT VERIFIED).' : 'Scannable QR: certificate ID and bound document hash (verification reference).';
        }
        return;
      }
    }
  } catch (e) {}
  var ctx = canvas.getContext('2d');
  if (ctx) {
    ctx.fillStyle = '#ffffff';
    ctx.fillRect(0, 0, canvas.width, canvas.height);
    ctx.fillStyle = '#111827';
    ctx.font = '10px sans-serif';
    ctx.fillText('QR unavailable', 18, 68);
  }
  if (hint) hint.textContent = 'QR preview unavailable for this payload.';
}

function certShowResult(kind, cert, rawText) {
  var wrap = document.getElementById('certResult');
  var title = document.getElementById('certResultTitle');
  var verdict = document.getElementById('certVerdict');
  var facts = document.getElementById('certFacts');
  if (!wrap || !verdict || !facts) return;

  certClear(facts);
  var a = (cert && cert.assessment) || null;

  if (kind === 'verify-valid') {
    verdict.className = 'cert-verdict ok';
    verdict.textContent = 'VALID — signature and bound document hash match (certificate not edited after signing).';
    if (title) title.textContent = 'Verified certificate';
  } else if (kind === 'verify-invalid') {
    verdict.className = 'cert-verdict bad';
    verdict.textContent = 'INVALID — ' + (certState.reason || 'verification failed.');
    if (title) title.textContent = 'Verification failed';
  } else if (kind === 'issued') {
    verdict.className = 'cert-verdict ok';
    verdict.textContent = 'ISSUED — sealed with the host signing key (Ed25519).';
    if (title) title.textContent = 'New certificate';
  } else {
    verdict.className = 'cert-verdict';
    verdict.textContent = kind;
    if (title) title.textContent = 'Result';
  }

  if (a) {
    facts.appendChild(certFact('Target', a.target));
    facts.appendChild(certFact('Grade', a.grade));
    facts.appendChild(certFact('Verdict', a.verdict));
    facts.appendChild(certFact('Risk', (a.risk_score === 0 || a.risk_score ? a.risk_score : '—') + '/100'));
    var c = a.counts || {};
    facts.appendChild(certFact('Findings', [c.critical || 0, c.high || 0, c.medium || 0, c.low || 0, c.info || 0].join(' · ')));
    facts.appendChild(certFact('Signer key', (cert.public_key || '').slice(0, 16) + (cert.public_key ? '…' : '')));
    facts.appendChild(certFact('Signed at', cert.signed_at || a.signed_at));
    if (a.covered && a.covered.length) facts.appendChild(certFact('Coverage', a.covered.join(', ')));
  }
  if (cert) {
    if (cert.certificate_id) facts.appendChild(certFact('Certificate ID', cert.certificate_id));
    if (cert.version) facts.appendChild(certFact('Format', cert.version));
    if (a && a.document_sha) facts.appendChild(certFact('Document SHA-256', a.document_sha));
    if (cert.experiment_reference) facts.appendChild(certFact('Experiment', cert.experiment_reference));
    if (cert.validity_period) facts.appendChild(certFact('Validity period', cert.validity_period));
    if (cert.previous_certificate_hash !== undefined) facts.appendChild(certFact('Previous cert hash', cert.previous_certificate_hash || '(first in chain)'));
  }

  var findingsWrap = document.getElementById('certFindingsWrap');
  var findings = document.getElementById('certFindings');
  if (findings) certClear(findings);
  var list = (a && a.findings) || [];
  if (findingsWrap && findings) {
    if (list.length) {
      findingsWrap.classList.remove('hidden');
      list.forEach(function(f) {
        var li = document.createElement('li');
        var sev = document.createElement('span');
        sev.className = 'cert-sev cert-sev--' + String(f.severity || 'info').toLowerCase();
        sev.textContent = f.severity || 'info';
        var txt = document.createElement('span');
        txt.textContent = (f.id ? f.id + ' · ' : '') + (f.title || '');
        li.appendChild(sev);
        li.appendChild(txt);
        findings.appendChild(li);
      });
    } else {
      findingsWrap.classList.add('hidden');
    }
  }

  var htmlWrap = document.getElementById('certHtmlWrap');
  var frame = document.getElementById('certHtmlFrame');
  var html = certState.html || (cert && cert.html) || '';
  if (htmlWrap && frame) {
    if (html) {
      htmlWrap.classList.remove('hidden');
      frame.srcdoc = html;
    } else {
      htmlWrap.classList.add('hidden');
      frame.removeAttribute('srcdoc');
    }
  }

  certDrawQr('certQr', 'certQrHint', cert);

  var actions = document.getElementById('certActions');
  if (actions) {
    if (certState.cert || certState.html) actions.classList.remove('hidden');
    else actions.classList.add('hidden');
  }
  wrap.classList.remove('hidden');
}

function certReset() {
  certState = { cert: null, html: '', kind: '', fileName: '' };
  certStatus('Waiting for a file — a pentest report or a certificate.', '');
  var wrap = document.getElementById('certResult');
  if (wrap) wrap.classList.add('hidden');
  var actions = document.getElementById('certActions');
  if (actions) actions.classList.add('hidden');
  var qr = document.getElementById('certQrWrap');
  if (qr) qr.classList.add('hidden');
  var input = document.getElementById('certFile');
  if (input) input.value = '';
}

function certEnv(err) {
  certStatus(err && err.error ? err.error : 'Request failed.', 'bad');
}

function certVerify(raw, obj) {
  certStatus('Checking the signature and bound document…', 'busy');
  fetch(API + '/api/certificate/verify', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: raw
  }).then(function(r) {
    if (typeof guardStatus === 'function' && guardStatus(r)) return null;
    return r.json().catch(function() { return null; }).then(function(j) {
      return { ok: r.ok, status: r.status, body: j };
    });
  }).then(function(resWrap) {
    if (!resWrap) return;
    var res = resWrap.body;
    if (!res) {
      certStatus('Verify failed' + (resWrap.status ? ' (HTTP ' + resWrap.status + ')' : '') + ': unexpected server response.', 'bad');
      return;
    }
    certState.cert = obj;
    certState.html = obj.html || '';
    certState.certId = res.certificate_id || obj.certificate_id || '';
    certState.inStore = false; // uploaded/external unless we know otherwise
    if (res.valid === true || String(res.valid) === 'true') {
      certStatus('Valid certificate.', 'ok');
      certShowResult('verify-valid', obj);
      toast('Certificate is valid', 'ok');
    } else if (!resWrap.ok && res.valid !== false) {
      var msg = res.error || res.reason || res.detail || ('HTTP ' + resWrap.status);
      certStatus('Verify failed: ' + msg, 'bad');
      toast('Certificate verify failed: ' + msg, 'error');
    } else {
      certState.reason = res.reason || res.detail || 'verification failed';
      certStatus('Invalid: ' + certState.reason, 'bad');
      certShowResult('verify-invalid', obj);
    }
  }).catch(function(err) {
    certStatus('Could not reach the dashboard API.' + (err && err.message ? ' (' + err.message + ')' : ''), 'bad');
  });
}

// Verifies a load-run attestation bundle (the JSON the Overview card hands
// out). The bundle carries the coordinator signature, the per-worker commit
// signatures and the aggregates, so it can be audited on its own; without the
// sample sidecar the per-record replay is skipped and reported as such.
function certVerifyAttestation(raw) {
  certStatus('Checking the bundle signature…', 'busy');
  fetch(API + '/api/attestation/verify-upload', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: raw
  }).then(function(r) {
    if (typeof guardStatus === 'function' && guardStatus(r)) return null;
    return r.text().then(function(t) {
      var body = null;
      try { body = JSON.parse(t); } catch (_) {}
      if (!r.ok) throw (body || { reason: t || ('HTTP ' + r.status) });
      return body || {};
    });
  }).then(function(res) {
    if (!res) return;
    certShowAttestation(res);
  }).catch(function(err) {
    certStatus((err && (err.reason || err.error || err.message)) || 'Could not verify this bundle.', 'bad');
  });
}

function certShowAttestation(res) {
  var wrap = document.getElementById('certResult');
  var title = document.getElementById('certResultTitle');
  var verdict = document.getElementById('certVerdict');
  var facts = document.getElementById('certFacts');
  if (!wrap || !verdict || !facts) return;

  certClear(facts);
  var ok = !!res.valid;
  // F-03: no trust store is configured on this endpoint, so a valid bundle is
  // only self-consistent. issuerTrusted=false (or missing on an older backend)
  // must be shown explicitly instead of implying the signer was identified.
  var trusted = res.issuerTrusted === true;
  verdict.className = 'cert-verdict ' + ((ok && trusted) ? 'ok' : 'bad');
  if (ok && !trusted) {
    verdict.textContent = 'VALID (UNPINNED) — signer identity not verified. The bundle signature and internal cross-sums check out, but no trust anchor was configured.';
    certStatus('Bundle verified (unpinned): signer identity not verified.', 'bad');
  } else if (ok) {
    verdict.textContent = 'VALID — the bundle signature and its internal cross-sums check out.';
    certStatus('Attestation bundle verified.', 'ok');
  } else {
    verdict.textContent = 'INVALID — ' + (res.reason || 'verification failed.');
    certStatus('Attestation bundle failed verification.', 'bad');
  }
  if (title) title.textContent = 'Attestation bundle';

  var s = res.summary || {};
  facts.appendChild(certFact('Workers', (s.workers || res.workers || 0) + ' · ' + (s.workersOK || 0) + ' verified, ' + (s.workersFailed || 0) + ' failed'));
  facts.appendChild(certFact('Checks', (s.checksRun || 0) + ' run · ' + (s.checksFailed || 0) + ' failed'));
  facts.appendChild(certFact('Bundle digest', res.bundleDigest ? String(res.bundleDigest).slice(0, 32) + '…' : '\u2014'));
  if (res.samplesAbsent) {
    facts.appendChild(certFact('Sample evidence', 'not supplied — per-record replay skipped'));
  }

  var findingsWrap = document.getElementById('certFindingsWrap');
  if (findingsWrap) findingsWrap.classList.add('hidden');
  var htmlWrap = document.getElementById('certHtmlWrap');
  if (htmlWrap) htmlWrap.classList.add('hidden');
  var actions = document.getElementById('certActions');
  if (actions) actions.classList.add('hidden');

  wrap.classList.remove('hidden');
  // F-03: keep the toast consistent with the verdict above.
  toast(ok ? (trusted ? 'Attestation bundle is valid' : 'Bundle valid (unpinned) — signer identity not verified') : 'Attestation bundle is invalid',
    (ok && trusted) ? 'ok' : 'error');
}

/* --------------------------------------------------------------------------
   Latest pentest -> certificate.

   The dashboard seals a certificate as soon as a pentest finishes, and
   remembers the scan. This card puts that result one click away on the
   Certificate page: no file to hunt for, no JSON to export first.
   -------------------------------------------------------------------------- */
var certLatest = null;

function certLatestStatus(msg, cls) {
  var el = document.getElementById('certLatestStatus');
  if (!el) return;
  el.textContent = msg || '';
  el.className = 'cert-status' + (cls ? ' ' + cls : '');
}

function certLoadLatest() {
  var wrap = document.getElementById('certLatest');
  if (!wrap) return;
  fetch(API + '/api/pentest/latest', { headers: { 'Accept': 'application/json' } })
    .then(function(r) { return r.json(); })
    .then(function(d) {
      if (!d || !d.exists) {
        certLatest = null;
        wrap.classList.add('hidden');
        return;
      }
      certLatest = d;
      certRenderLatest(d);
      wrap.classList.remove('hidden');
    })
    .catch(function() {
      certLatest = null;
      wrap.classList.add('hidden');
    });
}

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
  if (issue) issue.classList.toggle('hidden', issued);
  if (view) view.classList.toggle('hidden', !issued);
  if (pdf) pdf.classList.toggle('hidden', !issued);
  if (html) html.classList.toggle('hidden', !issued);
}

/* Issue a certificate from the remembered scan. The report travels as the
   request body, exactly like a dropped file would. */
function certIssueLatest() {
  if (!certLatest || !certLatest.report) {
    certLatestStatus('There is no pentest report to certify.', 'bad');
    return;
  }
  var issuer = document.getElementById('certIssuer') ? document.getElementById('certIssuer').value : '';
  var experimentRef = document.getElementById('certExperiment') ? document.getElementById('certExperiment').value : '';
  certLatestStatus('Issuing a certificate for the last pentest\u2026', 'busy');
  certIssueApi(JSON.stringify(certLatest.report), issuer, experimentRef);
}

/* Open the certificate that belongs to the last pentest in the result panel. */
function certViewLatest() {
  if (!certLatest || !certLatest.certificate_id) return;
  var id = certLatest.certificate_id;
  certLatestStatus('Loading certificate ' + id + '\u2026', 'busy');
  fetch(API + '/api/certificate/download/' + encodeURIComponent(id) + '?format=json')
    .then(function(r) {
      return r.json().catch(function() { return {}; }).then(function(body) {
        if (!r.ok) {
          var msg = (body && (body.error || body.reason || body.message)) || ('HTTP ' + r.status);
          throw new Error(msg);
        }
        return body;
      });
    })
    .then(function(cert) {
      certState.cert = cert;
      certState.certId = cert.certificate_id || id;
      certState.html = cert.html || '';
      certState.fileName = id + '.json';
      certState.inStore = true;
      certLatestStatus('Certificate ' + id + ' issued from the last pentest.', 'ok');
      certStatus('Certificate issued from the last pentest.', 'ok');
      certShowResult('issued', cert);
      var actions = document.getElementById('certActions');
      if (actions) actions.classList.remove('hidden');
    })
    .catch(function() {
      certLatestStatus('Could not load the certificate.', 'bad');
    });
}

function certHandleFile(file) {
  if (!file) return;
  certState.fileName = file.name || 'certificate';
  certStatus('Reading ' + certState.fileName + '…', 'busy');
  var reader = new FileReader();
  reader.onload = function() {
    var raw = String(reader.result || '');
    var obj;
    try {
      obj = JSON.parse(raw);
    } catch (e) {
      certStatus('That file is not JSON — expected a pentest report or a certificate.', 'bad');
      return;
    }
    if (!obj || typeof obj !== 'object') {
      certStatus('That file is not a pentest report or a certificate.', 'bad');
      return;
    }
    if (obj.assessment && obj.signature) {
      certVerify(raw, obj);
      return;
    }
    // The Overview Attestation card downloads a signed load-run bundle. It is
    // not a certificate, but it is verifiable evidence — check it here instead
    // of telling the operator their own file is "not a certificate".
    if (obj.format === 'vpmp/v1' || (obj.workers && obj.aggregate && obj.signature && obj.signature.sig)) {
      certVerifyAttestation(raw);
      return;
    }
    if (obj.target) {
      var issuer = document.getElementById('certIssuer') ? document.getElementById('certIssuer').value : 'Sift Security Lab — Asadbek Abdulboqiyev';
      var experimentRef = document.getElementById('certExperiment') ? document.getElementById('certExperiment').value : '';
      certIssueApi(raw, issuer, experimentRef);
      return;
    }
    certStatus('JSON, but not a file we can verify — expected a pentest report ("target"), a certificate ("assessment" + "signature"), or an attestation bundle ("format": "vpmp/v1").', 'bad');
  };
  reader.onerror = function() { certStatus('Could not read the file.', 'bad'); };
  reader.readAsText(file);
}

function certDownload(name, text, type) {
  var blob = new Blob([text], { type: type || 'application/octet-stream' });
  var url = URL.createObjectURL(blob);
  var a = document.createElement('a');
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  setTimeout(function() { URL.revokeObjectURL(url); }, 2000);
}

function wireCertificate() {
  var drop = document.getElementById('certDrop');
  var input = document.getElementById('certFile');
  var pick = document.getElementById('btnCertPick');
  if (!drop || !input) return;
  if (drop.dataset.wired === '1') return;
  drop.dataset.wired = '1';

  var openPicker = function(ev) {
    if (ev) { ev.preventDefault(); ev.stopPropagation(); }
    input.click();
  };
  drop.addEventListener('click', openPicker);
  drop.addEventListener('keydown', function(ev) {
    if (ev.key === 'Enter' || ev.key === ' ') openPicker(ev);
  });
  if (pick) pick.addEventListener('click', openPicker);
  input.addEventListener('change', function() {
    if (input.files && input.files[0]) certHandleFile(input.files[0]);
  });

  ['dragenter', 'dragover'].forEach(function(name) {
    drop.addEventListener(name, function(ev) {
      ev.preventDefault();
      drop.classList.add('is-over');
    });
  });
  ['dragleave', 'drop'].forEach(function(name) {
    drop.addEventListener(name, function(ev) {
      ev.preventDefault();
      drop.classList.remove('is-over');
    });
  });
  drop.addEventListener('drop', function(ev) {
    var files = ev.dataTransfer && ev.dataTransfer.files;
    if (files && files[0]) certHandleFile(files[0]);
  });

  var dlJson = document.getElementById('btnCertDownloadJson');
  if (dlJson) dlJson.addEventListener('click', function() {
    if (!certState.certId && !certState.cert) return;
    certDownloadOrFallback(certState.certId, 'json');
  });
  var dlHtml = document.getElementById('btnCertDownloadHtml');
  if (dlHtml) dlHtml.addEventListener('click', function() {
    if (!certState.certId && !certState.cert) return;
    certDownloadOrFallback(certState.certId, 'html');
  });
  var dlPdf = document.getElementById('btnCertDownloadPdf');
  if (dlPdf) dlPdf.addEventListener('click', function() {
    if (!certState.certId && !certState.cert) return;
    certDownloadOrFallback(certState.certId, 'pdf');
  });
  var reset = document.getElementById('btnCertReset');
  if (reset) reset.addEventListener('click', certReset);

  /* ---- Latest pentest ---- */
  var latestIssue = document.getElementById('btnCertLatestIssue');
  if (latestIssue) latestIssue.addEventListener('click', certIssueLatest);
  var latestView = document.getElementById('btnCertLatestView');
  if (latestView) latestView.addEventListener('click', certViewLatest);
  var latestPdf = document.getElementById('btnCertLatestPdf');
  if (latestPdf) latestPdf.addEventListener('click', function() {
    if (certLatest && certLatest.certificate_id) certDownloadApi(certLatest.certificate_id, 'pdf');
  });
  var latestHtml = document.getElementById('btnCertLatestHtml');
  if (latestHtml) latestHtml.addEventListener('click', function() {
    if (certLatest && certLatest.certificate_id) certDownloadApi(certLatest.certificate_id, 'html');
  });

  /* ---- Tabs ---- */
  var tabs = document.querySelectorAll('.cert-tab');
  var panels = document.querySelectorAll('.cert-panel');
  function showTab(name) {
    tabs.forEach(function(t) {
      t.classList.toggle('active', t.id === 'tabCert' + name);
    });
    panels.forEach(function(p) {
      var on = p.id === 'panelCert' + name;
      p.classList.toggle('active', on);
      p.classList.toggle('hidden', !on);
    });
    if (name === 'History') certLoadHistory();
  }
  tabs.forEach(function(t) {
    t.addEventListener('click', function() {
      showTab(t.id.replace('tabCert', ''));
    });
  });

  /* ---- Verify drop zone ---- */
  var vdrop = document.getElementById('certVerifyDrop');
  var vinput = document.getElementById('certVerifyFile');
  var vpick = document.getElementById('btnCertVerifyPick');
  if (vdrop && vinput) {
    var vopen = function(ev) {
      if (ev) { ev.preventDefault(); ev.stopPropagation(); }
      vinput.click();
    };
    vdrop.addEventListener('click', vopen);
    vdrop.addEventListener('keydown', function(ev) {
      if (ev.key === 'Enter' || ev.key === ' ') vopen(ev);
    });
    if (vpick) vpick.addEventListener('click', vopen);
    vinput.addEventListener('change', function() {
      if (vinput.files && vinput.files[0]) certVerifyFile(vinput.files[0]);
    });
    ['dragenter', 'dragover'].forEach(function(name) {
      vdrop.addEventListener(name, function(ev) {
        ev.preventDefault();
        vdrop.classList.add('is-over');
      });
    });
    ['dragleave', 'drop'].forEach(function(name) {
      vdrop.addEventListener(name, function(ev) {
        ev.preventDefault();
        vdrop.classList.remove('is-over');
      });
    });
    vdrop.addEventListener('drop', function(ev) {
      var files = ev.dataTransfer && ev.dataTransfer.files;
      if (files && files[0]) certVerifyFile(files[0]);
    });
  }
}

/* ---- Issue: POST /api/certificate/generate ---- */
function certIssueApi(raw, issuer, experimentRef) {
  certStatus('Issuing signed certificate…', 'busy');
  var reportObj;
  try {
    reportObj = (typeof raw === 'string') ? JSON.parse(raw) : raw;
  } catch (e) {
    certStatus('That file is not valid JSON.', 'bad');
    return;
  }
  var body = JSON.stringify({ report: reportObj, issuer: issuer, experiment_reference: experimentRef });
  fetch(API + '/api/certificate/generate', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: body
  }).then(function(r) {
    if (typeof guardStatus === 'function' && guardStatus(r)) return null;
    return r.json().catch(function() { return {}; }).then(function(j) { return { ok: r.ok, body: j }; });
  }).then(function(res) {
    if (!res) return;
    if (!res.ok) {
      certStatus((res.body && res.body.error) || 'Could not issue certificate.', 'bad');
      return;
    }
    if (!res.body || !res.body.certificate_id) {
      certStatus('Server returned no certificate.', 'bad');
      return;
    }
    certState.cert = res.body;
    certState.certId = res.body.certificate_id;
    certState.html = res.body.html || '';
    certState.inStore = true;
    certStatus('Certificate issued.', 'ok');
    certShowResult('issued', res.body);
    toast('Certificate issued', 'ok');
    // The latest-pentest card may now have a certificate to show.
    certLoadLatest();
    var actions = document.getElementById('certActions');
    if (actions) actions.classList.remove('hidden');

    // Do not auto-trigger multiple downloads: browsers block them and users
    // report "download error". The issued certificate is shown with explicit
    // download buttons.
  }).catch(function() {
    certStatus('Could not reach the dashboard API.', 'bad');
  });
}

function certDownloadOrFallback(id, format) {
  var cert = certState.cert;
  if (id) {
    // If we only have an uploaded/verified cert that may not be in the local store,
    // fall back to client-side download when server download is unavailable.
    if (!certState.inStore && cert) {
      certDownloadClient(cert, format);
      return;
    }
    // Try server download; for unknown external certs this may 404, but that is
    // expected and better than fabricating content.
    certDownloadApi(id, format);
    return;
  }
  if (cert) certDownloadClient(cert, format);
}

function certDownloadClient(cert, format) {
  var id = (cert && cert.certificate_id) || 'certificate';
  if (format === 'json') {
    certDownload(id + '.json', JSON.stringify(cert, null, 2), 'application/json');
    return;
  }
  if (format === 'html') {
    var html = (cert && cert.html) || '';
    if (!html) { toast('No HTML content available for this certificate', 'error'); return; }
    certDownload(id + '.html', html, 'text/html');
    return;
  }
  if (format === 'pdf') {
    // PDF rendering is server-side; prefer API when possible.
    if (certState.certId) {
      certDownloadApi(certState.certId, 'pdf');
      return;
    }
    toast('PDF download requires a stored certificate ID', 'error');
  }
}

/* ---- Download: GET /api/certificate/download/:id?format=json|html|pdf ---- */
function certDownloadApi(id, format) {
  var url = API + '/api/certificate/download/' + encodeURIComponent(id) + '?format=' + encodeURIComponent(format);
  fetch(url, { credentials: 'same-origin' })
    .then(function(r) {
      if (typeof guardStatus === 'function' && guardStatus(r)) return null;
      if (!r.ok) {
        return r.text().catch(function() { return ''; }).then(function(t) {
          var msg = '';
          try { var j = JSON.parse(t); msg = j.error || j.reason || j.message || ''; } catch (_) { msg = t; }
          throw new Error(msg || ('HTTP ' + r.status));
        });
      }
      return r.blob();
    })
    .then(function(blob) {
      if (!blob) return;
      var a = document.createElement('a');
      var href = URL.createObjectURL(blob);
      a.href = href;
      a.download = id + '.' + format;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      setTimeout(function() { URL.revokeObjectURL(href); }, 2000);
    })
    .catch(function(err) {
      if (typeof toast === 'function') toast('Certificate download failed: ' + (err && err.message ? err.message : 'unknown error'), 'error');
    });
}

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
        verdict.textContent = 'VALID — signature and bound document hash match (certificate not edited after signing).';
        certAppendFact(facts, 'Certificate ID', res.certificate_id);
        certAppendFact(facts, 'Target', res.target);
        certAppendFact(facts, 'Grade', res.grade);
        certAppendFact(facts, 'Verdict', res.verdict);
        certAppendFact(facts, 'Risk score', (res.risk_score === 0 || res.risk_score ? res.risk_score : '—') + '/100');
        certAppendFact(facts, 'Signed at', res.signed_at);
        certAppendFact(facts, 'Format', res.version || '—');
        certAppendFact(facts, 'Document SHA-256', res.document_sha || (obj.assessment && obj.assessment.document_sha) || '—');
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

function certAppendFact(parent, label, value) {
  var row = document.createElement('div');
  row.style.display = 'flex';
  row.style.justifyContent = 'space-between';
  row.style.borderBottom = '1px solid var(--border)';
  row.style.padding = '6px 0';
  var lb = document.createElement('span');
  lb.textContent = label;
  lb.style.color = 'var(--text-2)';
  lb.style.fontFamily = 'var(--font-mono)';
  lb.style.fontSize = '12px';
  var vb = document.createElement('span');
  vb.textContent = value === undefined || value === null ? '—' : String(value);
  vb.style.color = 'var(--text-0)';
  vb.style.fontFamily = 'var(--font-mono)';
  vb.style.fontSize = '12px';
  row.appendChild(lb);
  row.appendChild(vb);
  parent.appendChild(row);
}

/* ---- History: GET /api/certificate/history ---- */
function certLoadHistory() {
  var body = document.getElementById('certHistoryBody');
  var chainStatus = document.getElementById('certChainStatus');
  if (!body) return;
  body.textContent = '';
  if (chainStatus) chainStatus.textContent = 'Loading…';
  fetch(API + '/api/certificate/history', { cache: 'no-store' })
    .then(function(r) {
      if (typeof guardStatus === 'function' && guardStatus(r)) return null;
      return r.json().catch(function() { return null; }).then(function(j) {
        return { ok: r.ok, status: r.status, body: j };
      });
    })
    .then(function(res) {
      if (!res) return;
      if (!res.ok || !res.body) {
        if (chainStatus) chainStatus.textContent = 'Failed to load history' + (res.status ? ' (HTTP ' + res.status + ')' : '') + '.';
        return;
      }
      var certs = res.body.certificates || [];
      if (chainStatus) chainStatus.textContent = 'Certificates: ' + (res.body.count != null ? res.body.count : certs.length);
      certs.forEach(function(c) {
        var tr = document.createElement('tr');
        var tdId = document.createElement('td'); tdId.textContent = c.certificate_id || '';
        var tdTarget = document.createElement('td'); tdTarget.textContent = c.target || '';
        var tdGrade = document.createElement('td'); tdGrade.textContent = c.grade || '';
        var tdVerdict = document.createElement('td'); tdVerdict.textContent = c.verdict || '';
        var tdRisk = document.createElement('td'); tdRisk.textContent = (c.risk_score != null ? c.risk_score : '—') + '/100';
        var tdSigned = document.createElement('td'); tdSigned.textContent = c.signed_at || '';
        var tdDl = document.createElement('td');
        ['json', 'html', 'pdf'].forEach(function(fmt) {
          var btn = document.createElement('button');
          btn.className = 'btn btn-ghost';
          btn.type = 'button';
          btn.textContent = fmt.toUpperCase();
          btn.addEventListener('click', (function(cid, f) {
            return function() { if (cid) certDownloadApi(cid, f); };
          })(c.certificate_id, fmt));
          tdDl.appendChild(btn);
        });
        tr.appendChild(tdId); tr.appendChild(tdTarget); tr.appendChild(tdGrade);
        tr.appendChild(tdVerdict); tr.appendChild(tdRisk); tr.appendChild(tdSigned);
        tr.appendChild(tdDl);
        body.appendChild(tr);
      });
    }).catch(function() {
      if (chainStatus) chainStatus.textContent = 'Failed to load history.';
    });
}
