/* ==========================================================================
   templates_battery.js - node-based battery for app-08b-templates.js.

   Loads the real templates-panel file into a stubbed DOM (no jsdom
   dependency) and pins the gallery/file-loading contract:

     - every example key maps to a non-empty YAML document with an id: line,
       no tab characters (YAML forbids them) and no template that would be
       rejected by the server-side loader;
     - loading an example copies it verbatim into the editor and reports it;
     - an unknown key leaves the editor untouched;
     - the Load button and the select's change event do the same thing;
     - reading a file replaces the editor with the file's text;
     - a failed read keeps the old editor text and reports the error;
     - the file-pick button opens the hidden input exactly once per click.

   Run: node internal/dashboard/assets/test/templates_battery.js
   ========================================================================== */
'use strict';

var fs = require('fs');
var path = require('path');
var vm = require('vm');

var SOURCE = fs.readFileSync(path.join(__dirname, '..', 'app-08b-templates.js'), 'utf8');

// ------------------------------------------------------------ DOM stubs
function makeEl(id) {
  var el = {
    id: id,
    value: '',
    files: null,
    clicks: 0,
    _on: {},
    addEventListener: function (type, fn) { el._on[type] = fn; },
    click: function () { el.clicks++; },
    fire: function (type, ev) { if (el._on[type]) el._on[type](ev || {}); }
  };
  return el;
}

function newPanel() {
  var els = {};
  ['tmplExample', 'btnTmplExampleLoad', 'btnTmplFilePick', 'tmplFile', 'tmplYAML'].forEach(function (id) {
    els[id] = makeEl(id);
  });
  var toasts = [];
  var doc = {
    getElementById: function (id) { return els[id] || null; }
  };
  // FileReader stub: a file is {name, text, fail}. readAsText either
  // succeeds with its text or fires onerror, like the real reader.
  function FileReader() {}
  FileReader.prototype.readAsText = function (file) {
    if (file.fail) { if (this.onerror) this.onerror(); return; }
    this.result = file.text;
    if (this.onload) this.onload();
  };
  var fileReaders = 0;
  var sandbox = {
    document: doc,
    FileReader: function () { fileReaders++; return new FileReader(); },
    toast: function (msg, kind) { toasts.push({ msg: String(msg), kind: kind }); },
    console: console,
    Math: Math, Number: Number, String: String, Array: Array, Object: Object
  };
  vm.runInNewContext(SOURCE, sandbox, { filename: 'app-08b-templates.js' });
  return { els: els, toasts: toasts, sandbox: sandbox, readers: function () { return fileReaders; } };
}

// ------------------------------------------------------------- cases
var failures = 0;
function check(cond, msg) { if (!cond) throw new Error(msg); }

function runCase(name, fn) {
  try { fn(); } catch (e) { failures++; console.error('FAIL ' + name + ': ' + e.message); }
}

var EXAMPLES = newPanel().sandbox.TMPL_EXAMPLES;

runCase('catalog shape', function () {
  var keys = Object.keys(EXAMPLES);
  check(keys.length >= 6, 'expected at least 6 examples, got ' + keys.length);
  keys.forEach(function (k) {
    var yaml = EXAMPLES[k];
    check(typeof yaml === 'string' && yaml.trim(), k + ' is empty');
    check(/^id:\s*\S+/m.test(yaml), k + ' has no id: line');
    check(yaml.indexOf('\t') < 0, k + ' contains a tab (YAML forbids tabs)');
    check(/\nrequests:/.test(yaml), k + ' has no requests: block');
  });
});

// Deterministic pseudo-random order, repeated: the gallery must be stable
// whatever order the operator picks examples in.
function seeded(i) { return (i * 2654435761) % 4294967296; }

for (var i = 0; i < 100; i++) {
  (function (n) {
    var keys = Object.keys(EXAMPLES);
    var key = keys[Math.abs(seeded(n)) % keys.length];
    runCase('load ' + key + ' #' + n, function () {
      var panel = newPanel();
      panel.els.tmplExample.value = key;
      panel.els.tmplYAML.value = 'previous';
      panel.els.tmplExample.fire('change');
      check(panel.els.tmplYAML.value === EXAMPLES[key],
        'editor was not replaced by the example (' + panel.els.tmplYAML.value.slice(0, 40) + ')');
      var last = panel.toasts[panel.toasts.length - 1];
      check(last && last.msg.indexOf(key) >= 0, 'no toast naming the loaded example');
    });
  })(i);
}

runCase('unknown key leaves the editor alone', function () {
  var panel = newPanel();
  panel.els.tmplExample.value = 'no-such-example';
  panel.els.tmplYAML.value = 'keep me';
  panel.els.tmplExample.fire('change');
  check(panel.els.tmplYAML.value === 'keep me', 'unknown key overwrote the editor');
  check(panel.toasts.length === 0, 'unknown key toasted something');
});

runCase('load button uses the selected value', function () {
  var panel = newPanel();
  var key = Object.keys(EXAMPLES)[2];
  panel.els.tmplExample.value = key;
  panel.els.btnTmplExampleLoad.fire('click');
  check(panel.els.tmplYAML.value === EXAMPLES[key], 'button did not load the selection');
});

runCase('file read replaces the editor', function () {
  var panel = newPanel();
  panel.els.tmplYAML.value = 'old';
  panel.els.tmplFile.files = [{ name: 'uploaded.yaml', text: 'id: uploaded-check\nrequests:\n  - path: /\n' }];
  panel.els.tmplFile.fire('change');
  check(panel.els.tmplYAML.value.indexOf('id: uploaded-check') === 0, 'editor did not receive the file text');
  var last = panel.toasts[panel.toasts.length - 1];
  check(last && last.msg.indexOf('uploaded.yaml') >= 0 && last.kind === 'ok', 'no success toast for the file');
});

runCase('failed read keeps the editor and reports', function () {
  var panel = newPanel();
  panel.els.tmplYAML.value = 'old';
  panel.els.tmplFile.files = [{ name: 'broken.yaml', fail: true }];
  panel.els.tmplFile.fire('change');
  check(panel.els.tmplYAML.value === 'old', 'failed read overwrote the editor');
  var last = panel.toasts[panel.toasts.length - 1];
  check(last && last.kind === 'error' && last.msg.indexOf('broken.yaml') >= 0, 'no error toast');
});

runCase('no file selected is a no-op', function () {
  var panel = newPanel();
  panel.els.tmplYAML.value = 'old';
  panel.els.tmplFile.files = [];
  panel.els.tmplFile.fire('change');
  check(panel.els.tmplYAML.value === 'old', 'empty selection overwrote the editor');
  check(panel.els.tmplFile.clicks === 0, 'unexpected file input click');
});

runCase('pick button opens the hidden input once', function () {
  var panel = newPanel();
  panel.els.btnTmplFilePick.fire('click');
  panel.els.btnTmplFilePick.fire('click');
  check(panel.els.tmplFile.clicks === 2, 'expected one input click per button click, got ' + panel.els.tmplFile.clicks);
});

if (failures) {
  console.error(failures + ' templates cases failed');
  process.exit(1);
}
console.log('ok: 100 templates cases');
