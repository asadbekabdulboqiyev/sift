/* ==========================================================================
   app-08b-templates.js - part 08b of 16 of the dashboard bundle.

   Nuclei templates panel: example gallery + YAML file loading.

   Every file in this directory is concatenated, in name order, into the
   single /app.js the page loads. They share one global scope, so a
   function declared here is visible to later parts - order matters.
   ========================================================================== */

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
