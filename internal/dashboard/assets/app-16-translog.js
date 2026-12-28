/* ==========================================================================
   app-16-translog.js — part 16 of 16 of the dashboard bundle.

   TRANSPARENCY LOG panel.

   Shows the signed tree head and lets an operator append evidence and verify
   an inclusion proof entirely in the browser. The Merkle verification here is
   an independent reimplementation of RFC 6962 in JavaScript: if the Go engine
   ever produced a wrong path, this panel would say FAIL, because it shares no
   code with internal/translog. That independence is the point.
   ========================================================================== */

function fetchTranslog() {
  fetch(API + '/api/translog/sth').then(function(r) {
    if (guardStatus && guardStatus(r)) return null;
    return r.json();
  }).then(function(h) {
    if (h) renderTranslog(h);
  }).catch(function() {});
}

function renderTranslog(h) {
  var size = document.getElementById('translogSize');
  var root = document.getElementById('translogRoot');
  var sig = document.getElementById('translogSig');
  if (size) size.textContent = String(h.tree_size);
  if (root) root.textContent = h.root_hash || '—';
  if (sig) {
    var s = h.signature || '';
    sig.textContent = s ? s.slice(0, 32) + '…' : '—';
  }
}

function setTranslogStatus(msg, ok) {
  var el = document.getElementById('translogStatus');
  if (!el) return;
  el.textContent = msg;
  el.className = 'attest-status ' + (ok ? 'attest-ok' : 'attest-bad');
}

/* ---- Browser-side RFC 6962 verification (independent of the Go code) ---- */

function hexToBytes(hex) {
  var out = new Uint8Array(hex.length / 2);
  for (var i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.substr(i * 2, 2), 16);
  }
  return out;
}

function bytesEqual(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  for (var i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

function sha256Bytes(bytes) {
  return crypto.subtle.digest('SHA-256', bytes).then(function(d) {
    return new Uint8Array(d);
  });
}

function nodeHashJS(left, right) {
  var buf = new Uint8Array(1 + left.length + right.length);
  buf[0] = 1;
  buf.set(left, 1);
  buf.set(right, 1 + left.length);
  return sha256Bytes(buf);
}

// verifyInclusionJS mirrors VerifyInclusion in internal/translog/merkle.go.
function verifyInclusionJS(index, size, leaf, proof, root) {
  var fn = index, sn = size - 1, r = leaf;
  var chain = Promise.resolve();
  proof.forEach(function(p) {
    chain = chain.then(function() {
      if (fn % 2 === 1 || fn === sn) {
        return nodeHashJS(p, r).then(function(nr) {
          r = nr;
          while (fn % 2 === 0 && fn !== 0) { fn >>= 1; sn >>= 1; }
        });
      }
      return nodeHashJS(r, p).then(function(nr) { r = nr; });
    }).then(function() {
      fn >>= 1;
      sn >>= 1;
    });
  });
  return chain.then(function() {
    return sn === 0 && bytesEqual(r, root);
  });
}

/* ---- Actions ---- */

function appendTranslog() {
  var el = document.getElementById('translogEvidence');
  if (!el) return;
  var text = el.value;
  if (!text) { setTranslogStatus('Enter evidence to append', false); return; }
  fetch(API + '/api/translog/append', {
    method: 'POST',
    headers: { 'Content-Type': 'text/plain' },
    body: text,
    credentials: 'same-origin'
  }).then(function(r) {
    if (!r.ok) throw new Error('append failed (' + r.status + ')');
    return r.json();
  }).then(function(d) {
    el.value = '';
    setTranslogStatus('Appended index ' + d.index + ' (tree size ' + d.tree_size + ')', true);
    fetchTranslog();
  }).catch(function(e) {
    setTranslogStatus('FAIL  ' + e.message, false);
  });
}

function proveTranslog() {
  var idxEl = document.getElementById('translogIndex');
  if (!idxEl) return;
  var index = parseInt(idxEl.value, 10);
  if (isNaN(index) || index < 0) { setTranslogStatus('Enter a leaf index', false); return; }
  fetch(API + '/api/translog/inclusion?index=' + index).then(function(r) {
    if (!r.ok) throw new Error('leaf ' + index + ' is not in the log');
    return r.json();
  }).then(function(p) {
    var leaf = hexToBytes(p.leaf_hash);
    var root = hexToBytes(p.root_hash);
    var proof = (p.audit_path || []).map(hexToBytes);
    return verifyInclusionJS(p.leaf_index, p.tree_size, leaf, proof, root).then(function(ok) {
      setTranslogStatus(ok ? 'PASS  inclusion verified in the browser' : 'FAIL  proof does not verify', ok);
    });
  }).catch(function(e) {
    setTranslogStatus('FAIL  ' + e.message, false);
  });
}

(function bindTranslog() {
  var a = document.getElementById('btnTranslogAppend');
  var p = document.getElementById('btnTranslogProve');
  var an = document.getElementById('btnTranslogAnchor');
  var va = document.getElementById('btnTranslogVerifyAnchor');
  if (a) a.addEventListener('click', appendTranslog);
  if (p) p.addEventListener('click', proveTranslog);
  if (an) an.addEventListener('click', anchorTranslog);
  if (va) va.addEventListener('click', verifyAnchoredTranslog);
  var bu = document.getElementById('btnTranslogBundle');
  if (bu) bu.addEventListener('click', exportTranslogBundle);
  var wi = document.getElementById('btnTranslogWitness');
  if (wi) wi.addEventListener('click', witnessTranslog);
  fetchTranslog();
  fetchWitnessState();
})();

/* ---- Witness cosigning ---- */

function setWitnessStatus(msg, ok) {
  var el = document.getElementById('translogWitnessStatus');
  if (!el) return;
  el.textContent = msg;
  el.className = 'attest-status ' + (ok ? 'attest-ok' : 'attest-bad');
}

function fetchWitnessState() {
  fetch(API + '/api/translog/witness').then(function(r) {
    if (guardStatus && guardStatus(r)) return null;
    return r.json();
  }).then(function(d) {
    if (!d) return;
    if (!d.cosigned) {
      setWitnessStatus('Witness ' + String(d.witness_key || '').slice(0, 16) + '… has not cosigned yet', true);
      return;
    }
    setWitnessStatus('Cosigned head: size ' + d.state.tree_head.tree_size +
      ' root ' + String(d.state.tree_head.root_hash).slice(0, 16) + '…', true);
  }).catch(function() {});
}

function witnessTranslog() {
  fetch(API + '/api/translog/witness/cosign', {
    method: 'POST',
    credentials: 'same-origin'
  }).then(function(r) {
    if (r.status === 409) {
      return r.text().then(function(t) { throw new Error(t.trim() || 'witness refused'); });
    }
    if (!r.ok) throw new Error('cosign failed (' + r.status + ')');
    return r.json();
  }).then(function(c) {
    setWitnessStatus('Cosigned size ' + c.tree_size + ' root ' + String(c.root_hash).slice(0, 16) + '…', true);
  }).catch(function(e) {
    setWitnessStatus('FAIL  ' + e.message, false);
  });
}

/* ---- Artifact anchoring ---- */

function setAnchorStatus(msg, ok) {
  var el = document.getElementById('translogAnchorStatus');
  if (!el) return;
  el.textContent = msg;
  el.className = 'attest-status ' + (ok ? 'attest-ok' : 'attest-bad');
}

function bytesToBase64(bytes) {
  var bin = '';
  for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

// readArtifact invokes cb(base64, byteLength) with the selected file's exact
// bytes, so the anchored digest matches what the user will later verify.
function readArtifact(cb) {
  var input = document.getElementById('translogArtifact');
  if (!input || !input.files || input.files.length === 0) {
    setAnchorStatus('Choose an artifact file first', false);
    return;
  }
  var file = input.files[0];
  var reader = new FileReader();
  reader.onload = function() {
    var bytes = new Uint8Array(reader.result);
    cb(bytesToBase64(bytes), bytes.length);
  };
  reader.onerror = function() { setAnchorStatus('FAIL  could not read the file', false); };
  reader.readAsArrayBuffer(file);
}

function postAnchorJSON(path, payload, onOK) {
  fetch(API + path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
    credentials: 'same-origin'
  }).then(function(r) {
    if (!r.ok) throw new Error('request failed (' + r.status + ')');
    return r.json();
  }).then(onOK).catch(function(e) {
    setAnchorStatus('FAIL  ' + e.message, false);
  });
}

function anchorTranslog() {
  readArtifact(function(b64, n) {
    var kindEl = document.getElementById('translogKind');
    var idEl = document.getElementById('translogId');
    postAnchorJSON('/api/translog/anchor', {
      kind: (kindEl && kindEl.value) || 'artifact',
      id: (idEl && idEl.value) || '',
      artifact: b64
    }, function(d) {
      setAnchorStatus('Anchored ' + n + ' bytes at leaf ' + d.index +
        ' (sha256 ' + d.anchor.sha256.slice(0, 16) + '…)', true);
      fetchTranslog();
    });
  });
}

// exportTranslogBundle downloads a portable proof for the leaf index in the
// input above. Index-addressed on purpose: a certificate is anchored by its
// canonical signed payload, whose digest differs from the file's bytes, so a
// digest lookup from the selected file would miss it.
function exportTranslogBundle() {
  var idxEl = document.getElementById('translogIndex');
  var raw = idxEl ? String(idxEl.value || '').trim() : '';
  if (!/^\d+$/.test(raw)) {
    setAnchorStatus('Enter a leaf index first', false);
    return;
  }
  fetch(API + '/api/translog/bundle?index=' + raw + '&witness=1', {credentials: 'same-origin'})
    .then(function(r) {
      if (!r.ok) throw new Error('bundle request failed (' + r.status + ')');
      return r.json();
    })
    .then(function(b) {
      var blob = new Blob([JSON.stringify(b, null, 2)], {type: 'application/json'});
      var a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = 'sift-bundle-' + b.leaf_index + '.json';
      document.body.appendChild(a);
      a.click();
      a.remove();
      setAnchorStatus('Bundle exported: leaf ' + b.leaf_index + ' of tree ' +
        b.tree_head.tree_size + (b.witness_cosignature ? ' · witness cosigned' : ''), true);
    })
    .catch(function(e) { setAnchorStatus('FAIL  ' + e.message, false); });
}

function verifyAnchoredTranslog() {
  readArtifact(function(b64) {
    postAnchorJSON('/api/translog/verify-anchor', { artifact: b64 }, function(st) {
      if (!st.anchored) {
        setAnchorStatus('FAIL  artifact is not anchored in the log', false);
        return;
      }
      setAnchorStatus((st.verified ? 'PASS  ' : 'FAIL  ') + 'anchored at leaf ' +
        st.index + ', tree size ' + st.tree_head.tree_size +
        (st.verified ? ' (inclusion verified)' : ' (proof did not verify)'), st.verified);
    });
  });
}
