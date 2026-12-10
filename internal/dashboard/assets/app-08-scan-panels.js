/* ==========================================================================
   app-08-scan-panels.js — part 08 of 16 of the dashboard bundle.

   Scan panels — OWASP Top 10, demo store

   Every file in this directory is concatenated, in name order, into the
   single /app.js the page loads. They share one global scope, so a
   function declared here is visible to later parts — order matters.
   Keep one feature per file: a part that grows past ~900 lines is a
   signal to split it, not to let it grow (see assets_test.go).
   ========================================================================== */

/* ---- Controls wired via addEventListener (strict CSP: no inline handlers) ---- */
var _cf = document.getElementById('controlsForm');
if (_cf) _cf.addEventListener('submit', function(e) { e.preventDefault(); startRun(); });
var _btnStart = document.getElementById('btnStart');
if (_btnStart) _btnStart.addEventListener('click', startRun);
var _btnStop = document.getElementById('btnStop');
if (_btnStop) _btnStop.addEventListener('click', requestStop);
var _inpUrl = document.getElementById('inpUrl');
if (_inpUrl) _inpUrl.addEventListener('input', function() { setUrlError(''); });

/* ---- Onboarding ---- */
var _obForm = document.getElementById('onboardingForm');
if (_obForm) _obForm.addEventListener('submit', obSubmit);
var _obClose = document.getElementById('onboardingClose');
if (_obClose) _obClose.addEventListener('click', dismissOnboarding);
var _obDemo = document.getElementById('btnLoadDemo');
if (_obDemo) _obDemo.addEventListener('click', loadDemoUrl);

/* ---- Demo store launcher (bundled VoltStore + VeriGate) ---- */
var _btnDemoStore = document.getElementById('btnDemoStore');
var _btnDemoLabel = document.getElementById('btnDemoLabel');

function refreshDemoStore() {
  if (!_btnDemoStore) return;
  fetch(API + '/api/demo-store/status').then(function(r) {
    if (guardStatus(r)) return null;
    return r.json();
  }).then(function(d) {
    if (!d || S.locked) return;
    if (d && d.running) {
      _btnDemoLabel.textContent = 'Open Demo Store';
      _btnDemoStore.classList.add('demo-running');
      _btnDemoStore.title = 'VoltStore demo is running — open it in a new tab.';
    } else {
      _btnDemoLabel.textContent = 'Launch Demo Store';
      _btnDemoStore.classList.remove('demo-running');
      _btnDemoStore.title = 'Launch the bundled VoltStore demo (protection OFF by default; toggle in /admin) and open it in a new tab.';
    }
  }).catch(function() {});
}

function demoStoreClick() {
  if (!_btnDemoStore) return;
  _btnDemoStore.classList.add('loading');
  // Open the tab synchronously inside the user gesture so popup blockers
  // allow it; it is pointed at the store URL once the launcher confirms
  // the store is up (Start only returns when the store accepts requests).
  var win = null;
  try { win = window.open('', '_blank'); } catch (e) { win = null; }
  fetch(API + '/api/demo-store/start', { method: 'POST' })
    .then(function(r) {
      return r.json().then(function(d) { return { status: r.status, data: d }; });
    })
    .then(function(res) {
      _btnDemoStore.classList.remove('loading');
      if (guardStatus({ status: res.status })) {
        if (win) { try { win.close(); } catch (e) {} }
        return;
      }
      if (res.status !== 200 || !res.data.ok) {
        toast('Demo store: ' + ((res.data && res.data.error) || 'failed to start'), 'error');
        if (win) { try { win.close(); } catch (e) {} }
        return;
      }
      toast('VoltStore demo ' + (res.data.already_running ? 'already running — ' : 'launched — ') + res.data.url, 'success');
      if (win) {
        win.location = res.data.url;
      } else {
        var fallback = window.open(res.data.url, '_blank', 'noopener');
        if (!fallback) toast('Popup blocked — open ' + res.data.url + ' manually', 'info');
      }
      refreshDemoStore();
    })
    .catch(function() {
      _btnDemoStore.classList.remove('loading');
      toast('Demo store: request failed', 'error');
      if (win) { try { win.close(); } catch (e) {} }
    });
}

if (_btnDemoStore) _btnDemoStore.addEventListener('click', demoStoreClick);

/* ---- OWASP Top 10 security scan ---- */
var _owaspForm     = document.getElementById('owaspForm');
var _owaspBtn      = document.getElementById('btnOwaspRun');
var _owaspStatus   = document.getElementById('owaspStatus');
var _owaspResults  = document.getElementById('owaspResults');
var _owaspBody     = document.getElementById('owaspBody');
var _owaspMeta     = document.getElementById('owaspMeta');
var _owaspFindWrap = document.getElementById('owaspFindingsWrap');
var _owaspFindings = document.getElementById('owaspFindings');
/* Structural sibling of the list, never recreated - see owaspRender(). */
var _owaspSubtitle = document.querySelector('#owaspFindingsWrap > .owasp-subtitle');
var _owaspGate     = document.getElementById('owaspGate');
var _owaspNotes    = document.getElementById('owaspNotes');

function owaspClear(node) { while (node && node.firstChild) node.removeChild(node.firstChild); }

function owaspSplitList(v) {
  return String(v || '').split(',').map(function(s) { return s.trim(); }).filter(Boolean);
}

function owaspStatusSet(msg, cls) {
  if (!_owaspStatus) return;
  _owaspStatus.textContent = msg || '';
  _owaspStatus.className = 'owasp-status' + (cls ? ' ' + cls : '');
}

function owaspStatusClass(st) {
  if (st === 'PASS') return 'ok';
  if (st === 'FAIL') return 'bad';
  if (st === 'WARNING') return 'warn';
  return 'skip'; /* NOT TESTED is not a pass */
}

function owaspAddRow(cat) {
  var tr = document.createElement('tr');

  var tdId = document.createElement('td');
  tdId.className = 'owasp-id';
  tdId.textContent = cat.id || '';

  var tdName = document.createElement('td');
  tdName.textContent = cat.name || '';

  var tdStatus = document.createElement('td');
  var badge = document.createElement('span');
  badge.className = 'owasp-badge owasp-badge--' + owaspStatusClass(cat.status);
  badge.textContent = String(cat.status || '');
  tdStatus.appendChild(badge);

  var tdSeen = document.createElement('td');
  var seen = cat.findings || [];
  var detail = cat.findings_detail || [];
  var byTitle = {};
  detail.forEach(function(d){ byTitle[d.title] = d; });
  if (seen.length) {
    var ul = document.createElement('ul');
    ul.className = 'owasp-cell-list';
    seen.slice(0, 4).forEach(function(f) {
      var li = document.createElement('li');
      var d = byTitle[f];
      var conf = d && d.confidence ? (' ['+String(d.confidence)+']') : '';
      var ev = d && d.evidence ? (' — '+String(d.evidence)) : '';
      li.textContent = f + conf + ev;
      ul.appendChild(li);
    });
    if (seen.length > 4) {
      var more = document.createElement('li');
      more.className = 'owasp-more';
      more.textContent = '+' + (seen.length - 4) + ' more';
      ul.appendChild(more);
    }
    tdSeen.appendChild(ul);
  } else {
    tdSeen.textContent = '\u2014';
  }

  tr.appendChild(tdId);
  tr.appendChild(tdName);
  tr.appendChild(tdStatus);
  tr.appendChild(tdSeen);
  _owaspBody.appendChild(tr);
}

/* Evidence and titles come from the target server, so everything is written
   with textContent — never innerHTML. */
function owaspAddFinding(f) {
  var li = document.createElement('li');
  li.className = 'owasp-finding owasp-finding--' + String(f.severity || 'info').toLowerCase();

  var head = document.createElement('div');
  head.className = 'owasp-finding-head';
  head.textContent = [f.id, f.severity, f.parameter ? 'param ' + f.parameter : '']
    .filter(Boolean).join(' \u00b7 ');

  var title = document.createElement('div');
  title.className = 'owasp-finding-title';
  title.textContent = f.title || '';

  var body = document.createElement('div');
  body.className = 'owasp-finding-body';
  body.textContent = (f.confidence ? 'confidence: ' + f.confidence + ' \u2014 ' : '') +
    (f.evidence || '') + (f.cwe ? ' [' + f.cwe + ']' : '');

  li.appendChild(head);
  li.appendChild(title);
  li.appendChild(body);
  _owaspFindings.appendChild(li);
}

function owaspChip(text) {
  var s = document.createElement('span');
  s.className = 'owasp-chip';
  s.textContent = text;
  _owaspMeta.appendChild(s);
}

function owaspRender(d) {
  owaspStatusSet('Scan complete.', 'ok');
  _owaspResults.classList.remove('hidden');

  owaspClear(_owaspBody);
  (d.categories || []).forEach(owaspAddRow);

  owaspClear(_owaspMeta);
  owaspChip('Target: ' + d.target);
  owaspChip('Scope: ' + (d.scope || []).join(', '));
  owaspChip('Score: ' + d.score + '/100 (grade ' + (d.grade || '\u2014') + ')');
  owaspChip('Covered ' + d.tested + ' of ' + d.total + ' categories');

  var g = d.gate || {};
  owaspChip('Requests sent: ' + (g.requests_sent || 0));

  /* The wrap owns two structural children - the subtitle and #owaspFindings -
     so it is never cleared. Clearing it detaches the list that owaspAddFinding
     appends to, and every finding afterwards is written into an orphaned node:
     the panel then shows a heading and no findings, on the first scan and on
     every scan after it. Only the list is cleared; the subtitle is updated in
     place. */
  var fs = d.findings || [];
  if (fs.length) {
    _owaspFindWrap.classList.remove('hidden');
    _owaspSubtitle.textContent = 'Findings (' + fs.length + ')';
  } else {
    _owaspFindWrap.classList.add('hidden');
    _owaspSubtitle.textContent = 'Findings';
  }
  owaspClear(_owaspFindings);
  fs.forEach(owaspAddFinding);

  // Attack Surface Graph & Safe PoC Inspector (built server-side).
  try {
    if (window.__siftRenderAttackSurface) {
      window.__siftRenderAttackSurface(d.attack_surface,
        { wrap: 'owaspGraphWrap', host: 'owaspGraph', drawer: 'owaspPocDrawer' });
    }
  } catch (_) {}

  _owaspGate.textContent = 'Gate: ' + (g.requests_sent || 0) + ' sent \u00b7 ' +
    (g.requests_refused || 0) + ' refused (out-of-scope ' + (g.refused_out_of_scope || 0) +
    ', intrusive off ' + (g.refused_intrusive || 0) +
    ', budget ' + (g.refused_budget || 0) +
    ', rate ' + (g.refused_rate || 0) +
    ', dry-run ' + (g.refused_dry_run || 0) + ')';

  owaspClear(_owaspNotes);
  (d.notes || []).forEach(function(n) {
    var li = document.createElement('li');
    li.textContent = n;
    _owaspNotes.appendChild(li);
  });

  toast('OWASP scan finished \u2014 ' + d.tested + '/' + d.total + ' categories covered', 'ok');
}

function owaspRun(ev) {
  if (ev) ev.preventDefault();
  if (!_owaspForm || _owaspBtn.classList.contains('loading')) return;

  var target = document.getElementById('owaspTarget').value.trim();
  if (!target) {
    owaspStatusSet('Enter a target URL first.', 'err');
    return;
  }

  function owaspToggleOn(id) {
    var el = document.getElementById(id);
    return !!(el && (el.classList.contains('active') || el.getAttribute('aria-pressed') === 'true' || el.checked));
  }
  var payload = {
    target: target,
    paths: owaspSplitList(document.getElementById('owaspPaths').value),
    passive: owaspToggleOn('owaspPassive'),
    intrusive: owaspToggleOn('owaspIntrusive'),
    dryRun: owaspToggleOn('owaspDryRun')
  };

  _owaspBtn.classList.add('loading');
  _owaspResults.classList.add('hidden');
  owaspStatusSet('Scanning ' + target + ' \u2014 every probe passes the scope gate.', '');

  fetch(API + '/api/owasp/scan', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload)
  }).then(function(r) {
    /* A 401 is a session problem. A 403 here is the authorization policy
       refusing this target, which is an answer, not a lockout. */
    if (r.status === 401) { setLocked(); throw new Error('locked'); }
    return r.json().then(function(d) { return { r: r, d: d }; });
  }).then(function(x) {
    if (!x) return;
    if (!x.r.ok) {
      var msg = (x.d && (x.d.reason || x.d.error)) || ('HTTP ' + x.r.status);
      owaspStatusSet(msg, x.d && x.d.denied ? 'warn' : 'err');
      toast('OWASP scan refused: ' + msg, 'error');
      return;
    }
    owaspRender(x.d);
  }).catch(function(e) {
    if (String(e) === 'Error: locked') return;
    owaspStatusSet('Scan failed: ' + e, 'err');
    toast('OWASP scan failed', 'error');
  }).then(function() {
    _owaspBtn.classList.remove('loading');
  });
}

function initScanToggles(ids) {
  // Toggle clicks are handled by delegated handler for reliability.
  ids.forEach(function(id) {
    var el = document.getElementById(id);
    if (el && el.tagName === 'BUTTON' && !el.hasAttribute('aria-pressed')) {
      el.setAttribute('aria-pressed', el.classList.contains('active') ? 'true' : 'false');
    }
  });
}
initScanToggles(['owaspPassive', 'owaspIntrusive', 'owaspDryRun']);
if (_owaspForm) _owaspForm.addEventListener('submit', owaspRun);

/* ---- Nuclei templates (POST /api/templates/run) ----
   One operator-supplied YAML template runs through the authorization gate.
   The run response is itself a templates report, so the certificate flow can
   post it straight to /api/certificate/generate: the certificate then covers
   these findings only (the server marks the assessment profile "templates"). */
var _tmplForm       = document.getElementById('templatesForm');
var _tmplBtn        = document.getElementById('btnTmplRun');
var _tmplStatus     = document.getElementById('tmplStatus');
var _tmplResults    = document.getElementById('tmplResults');
var _tmplMeta       = document.getElementById('tmplMeta');
var _tmplFindingsEl = document.getElementById('tmplFindings');
var _tmplCertBtn    = document.getElementById('btnTmplCertIssue');
var _tmplCertStatus = document.getElementById('tmplCertStatus');
var _tmplCertActions= document.getElementById('tmplCertActions');
var _tmplLast       = null;
var _tmplCertId     = '';

function tmplClear(node) { while (node && node.firstChild) node.removeChild(node.firstChild); }

function tmplStatusSet(msg, cls) {
  if (!_tmplStatus) return;
  _tmplStatus.textContent = msg || '';
  _tmplStatus.className = 'fuzz-status' + (cls ? ' ' + cls : '');
}

function tmplChip(text) {
  var s = document.createElement('span');
  s.className = 'fuzz-chip';
  s.textContent = text;
  _tmplMeta.appendChild(s);
}

function tmplNote(text) {
  var li = document.createElement('li');
  li.textContent = text;
  _tmplFindingsEl.appendChild(li);
}

function tmplRender(d) {
  tmplStatusSet('Template complete.', 'ok');
  _tmplResults.classList.remove('hidden');
  tmplClear(_tmplFindingsEl);
  (d.findings || []).forEach(function(f) {
    tmplNote('[' + String(f.severity || 'info').toUpperCase() + '] ' + (f.title || f.id) +
      (f.url ? ' · ' + f.url : '') + (f.evidence ? ' — ' + f.evidence : ''));
  });
  if (!(d.findings || []).length) tmplNote('No findings for this template.');
  tmplClear(_tmplMeta);
  tmplChip('Target: ' + d.target);
  tmplChip('Template: ' + d.template);
  tmplChip('Found: ' + d.found);
  tmplChip('Duration: ' + (d.duration ? (d.duration < 1e9 ? Math.round(d.duration / 1e6) + 'ms' : (d.duration / 1e9).toFixed(2) + 's') : 'n/a'));
  (d.errors || []).forEach(function(e) { tmplChip('Error: ' + e); });

  _tmplLast = d;
  _tmplCertId = '';
  if (_tmplCertStatus) _tmplCertStatus.textContent = '';
  if (_tmplCertActions) _tmplCertActions.classList.add('hidden');
  toast('Template finished — ' + d.found + ' finding(s)', 'ok');
}

function tmplRun(ev) {
  if (ev) ev.preventDefault();
  if (!_tmplForm || _tmplBtn.classList.contains('loading')) return;
  var target = document.getElementById('tmplTarget').value.trim();
  var yaml = document.getElementById('tmplYAML').value;
  if (!target) { tmplStatusSet('Enter a target URL first.', 'err'); return; }
  if (!yaml.trim()) { tmplStatusSet('Paste a template YAML first.', 'err'); return; }
  _tmplBtn.classList.add('loading');
  _tmplResults.classList.add('hidden');
  tmplStatusSet('Running the template against ' + target + '…', '');
  fetch(API + '/api/templates/run', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      target: target,
      authorized: document.getElementById('tmplAuthorized').value.trim(),
      template: yaml
    })
  }).then(function(r) {
    if (r.status === 401) { setLocked(); throw new Error('locked'); }
    return r.json().then(function(d) { return { r: r, d: d }; });
  }).then(function(x) {
    if (!x) return;
    if (!x.r.ok) {
      var msg = (x.d && (x.d.reason || x.d.error)) || ('HTTP ' + x.r.status);
      tmplStatusSet(msg, x.d && x.d.denied ? 'warn' : 'err');
      toast('Template refused: ' + msg, 'error');
      return;
    }
    tmplRender(x.d);
  }).catch(function(e) {
    if (String(e) === 'Error: locked') return;
    tmplStatusSet('Template failed: ' + e, 'err');
    toast('Template failed', 'error');
  }).then(function() { _tmplBtn.classList.remove('loading'); });
}

function tmplCertIssue() {
  if (!_tmplLast) return;
  if (typeof certIssueApi !== 'function') {
    if (_tmplCertStatus) _tmplCertStatus.textContent = 'Certificate UI is not loaded.';
    return;
  }
  if (_tmplCertStatus) _tmplCertStatus.textContent = 'Issuing…';
  certIssueApi(_tmplLast, '', 'templates-findings-only').then(function(cert) {
    if (!cert || !cert.certificate_id) {
      if (_tmplCertStatus) _tmplCertStatus.textContent = 'Not issued (see Certificate status).';
      return;
    }
    _tmplCertId = cert.certificate_id;
    if (_tmplCertStatus) _tmplCertStatus.textContent = 'Issued ' + cert.certificate_id;
    if (_tmplCertActions) _tmplCertActions.classList.remove('hidden');
    if (typeof showView === 'function') showView('viewCertificate');
  });
}

if (_tmplForm) _tmplForm.addEventListener('submit', tmplRun);
if (_tmplCertBtn) _tmplCertBtn.addEventListener('click', tmplCertIssue);
if (_tmplCertActions) {
  [['btnTmplCertJson', 'json'], ['btnTmplCertHtml', 'html'], ['btnTmplCertPdf', 'pdf']].forEach(function(pair) {
    var el = document.getElementById(pair[0]);
    if (el) el.addEventListener('click', function() {
      if (_tmplCertId && typeof certDownloadOrFallback === 'function') certDownloadOrFallback(_tmplCertId, pair[1]);
    });
  });
}

/* ---- Nuclei templates: example gallery + YAML file loading ----
   Writing YAML by hand is the barrier, so the panel offers ready examples and
   reads any template file from the local corpus client-side (FileReader): the
   file never leaves the browser except as the YAML the operator runs. */
var TMPL_EXAMPLES = {
  'missing-csp': [
    'id: example-missing-csp',
    'info:',
    '  name: Example - missing Content-Security-Policy',
    '  severity: low',
    '  cwe: CWE-693',
    'requests:',
    '  - path: /',
    '    matchers:',
    '      - type: word',
    '        words: ["content-security-policy"]',
    '        part: header',
    '        negative: true',
  ].join('\n'),
  'missing-hsts': [
    'id: example-missing-hsts',
    'info:',
    '  name: Example - missing Strict-Transport-Security',
    '  severity: low',
    '  cwe: CWE-319',
    'requests:',
    '  - path: /',
    '    matchers:',
    '      - type: word',
    '        words: ["strict-transport-security"]',
    '        part: header',
    '        negative: true',
  ].join('\n'),
  'health-check': [
    'id: example-health-check',
    'info:',
    '  name: Example - health endpoint responds',
    '  severity: info',
    'requests:',
    '  - path: /health',
    '    matchers:',
    '      - type: status',
    '        status: [200]',
  ].join('\n'),
  'security-txt': [
    'id: example-security-txt',
    'info:',
    '  name: Example - security.txt published',
    '  severity: info',
    'requests:',
    '  - path: /.well-known/security.txt',
    '    matchers:',
    '      - type: status',
    '        status: [200]',
  ].join('\n'),
  'admin-exposed': [
    'id: example-admin-exposed',
    'info:',
    '  name: Example - admin panel answers',
    '  severity: medium',
    '  cwe: CWE-284',
    'requests:',
    '  - path: /admin',
    '    matchers:',
    '      - type: status',
    '        status: [200]',
  ].join('\n'),
  'server-banner': [
    'id: example-server-banner',
    'info:',
    '  name: Example - Server header disclosed',
    '  severity: info',
    'requests:',
    '  - path: /',
    '    matchers:',
    '      - type: regex',
    '        regex: ["(?i)^server: .+"]',
    '        part: header',
  ].join('\n'),
};

var _tmplExample    = document.getElementById('tmplExample');
var _tmplExampleBtn = document.getElementById('btnTmplExampleLoad');
var _tmplFileBtn    = document.getElementById('btnTmplFilePick');
var _tmplFile       = document.getElementById('tmplFile');
var _tmplYAML       = document.getElementById('tmplYAML');

function tmplLoadExample() {
  var key = _tmplExample ? _tmplExample.value : '';
  var yaml = TMPL_EXAMPLES[key];
  if (!yaml || !_tmplYAML) return;
  _tmplYAML.value = yaml;
  toast('Example loaded: ' + key, 'ok');
}
if (_tmplExample) _tmplExample.addEventListener('change', tmplLoadExample);
if (_tmplExampleBtn) _tmplExampleBtn.addEventListener('click', tmplLoadExample);
if (_tmplFileBtn && _tmplFile) {
  _tmplFileBtn.addEventListener('click', function() { _tmplFile.click(); });
}
if (_tmplFile) {
  _tmplFile.addEventListener('change', function() {
    var f = _tmplFile.files && _tmplFile.files[0];
    if (!f || !_tmplYAML) return;
    var reader = new FileReader();
    reader.onload = function() {
      _tmplYAML.value = String(reader.result || '');
      toast('Loaded ' + f.name, 'ok');
    };
    reader.onerror = function() { toast('Could not read ' + f.name, 'error'); };
    reader.readAsText(f);
  });
}
