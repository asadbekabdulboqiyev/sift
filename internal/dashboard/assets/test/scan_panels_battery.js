/* ==========================================================================
   scan_panels_battery.js - node-based battery for app-08-scan-panels.js.

   Loads the real scan-panel asset into a stubbed DOM and pins the OWASP
   renderer, which writes target-derived strings into the page:

     - owaspStatusClass: PASS/FAIL/WARNING map to ok/bad/warn, everything
       else (including NOT TESTED) is skip - never a pass;
     - owaspSplitList trims, splits and drops empties;
     - owaspAddRow: four cells, the status badge class, at most four
       findings plus a "+N more" row, and evidence only for a title that
       has detail;
     - owaspAddFinding and owaspRender use textContent only: a hostile
       payload never becomes markup, and the findings wrap keeps its
       structural children across renders;
     - the gate line reports sent/refused counts.

   Run: node internal/dashboard/assets/test/scan_panels_battery.js
   ========================================================================== */
'use strict';

var fs = require('fs');
var path = require('path');
var vm = require('vm');

var SOURCE = fs.readFileSync(path.join(__dirname, '..', 'app-08-scan-panels.js'), 'utf8');

// ------------------------------------------------------------ DOM stubs
var innerHTMLSets = 0;

function makeEl(tag) {
  var el = {
    tagName: String(tag || 'div'),
    className: '',
    children: [],
    style: {},
    textContent: '',
    appendChild: function (c) { el.children.push(c); return c; },
    removeChild: function (c) {
      var i = el.children.indexOf(c);
      if (i >= 0) el.children.splice(i, 1);
      return c;
    },
    addEventListener: function () {},
    setAttribute: function () {}
  };
  Object.defineProperty(el, 'firstChild', {
    get: function () { return el.children.length ? el.children[0] : null; }
  });
  Object.defineProperty(el, 'classList', {
    get: function () {
      return {
        add: function () {},
        remove: function () {},
        toggle: function () {},
        contains: function (c) { return (' ' + el.className + ' ').indexOf(' ' + c + ' ') >= 0; }
      };
    }
  });
  Object.defineProperty(el, 'innerHTML', {
    get: function () { return ''; },
    set: function () { innerHTMLSets++; }
  });
  return el;
}

var registry = {};
var sandbox = {
  document: {
    getElementById: function (id) {
      if (!registry[id]) registry[id] = makeEl('div');
      return registry[id];
    },
    querySelector: function () {
      if (!registry.__query) registry.__query = makeEl('div');
      return registry.__query;
    },
    createElement: function (tag) { return makeEl(tag); }
  },
  window: {},
  toast: function () {},
  // Bundle-global handlers that app-08 only binds at load time.
  startRun: function () {},
  requestStop: function () {},
  setUrlError: function () {},
  obSubmit: function () {},
  dismissOnboarding: function () {},
  loadDemoUrl: function () {},
  Math: Math,
  JSON: JSON,
  String: String,
  Number: Number,
  Array: Array,
  Object: Object,
  parseInt: parseInt
};
vm.runInNewContext(SOURCE, sandbox, { filename: 'app-08-scan-panels.js' });

var owaspStatusClass = sandbox.owaspStatusClass;
var owaspSplitList = sandbox.owaspSplitList;
var owaspAddRow = sandbox.owaspAddRow;
var owaspAddFinding = sandbox.owaspAddFinding;
var owaspRender = sandbox.owaspRender;

// ------------------------------------------------------------- helpers
var failures = 0;

function check(cond, msg) {
  if (!cond) {
    failures++;
    console.error('FAIL: ' + msg);
  }
}

var PAYLOAD = '"><img src=x onerror=alert(1)>';

// Flatten an element tree into its text, in order.
function textOf(node) {
  if (!node) return '';
  var out = node.textContent || '';
  node.children.forEach(function (c) {
    var t = textOf(c);
    if (t) out += (out && !/\s$/.test(out) ? ' ' : '') + t;
  });
  return out;
}

function allText() {
  return textOf(registry.owaspBody) + '\n' + textOf(registry.owaspFindings) + '\n' + textOf(registry.owaspMeta);
}

// ------------------------------------------------------------- cases
// Status mapping: NOT TESTED and unknown values are skip, never a pass.
check(owaspStatusClass('PASS') === 'ok', 'PASS -> ok');
check(owaspStatusClass('FAIL') === 'bad', 'FAIL -> bad');
check(owaspStatusClass('WARNING') === 'warn', 'WARNING -> warn');
check(owaspStatusClass('NOT TESTED') === 'skip', 'NOT TESTED -> skip');
check(owaspStatusClass('') === 'skip', 'empty -> skip');
check(owaspStatusClass('pass') === 'skip', 'lowercase is not a pass');

// List splitting.
check(JSON.stringify(owaspSplitList(' a, b ,, c ')) === JSON.stringify(['a', 'b', 'c']), 'split/trim/filter');
check(JSON.stringify(owaspSplitList('')) === JSON.stringify([]), 'empty list');
check(JSON.stringify(owaspSplitList(null)) === JSON.stringify([]), 'null list');

// A category row: four cells, the badge class, findings with detail.
registry.owaspBody.children.length = 0;
owaspAddRow({
  id: 'A01', name: 'Broken Access Control', status: 'FAIL',
  findings: ['f1', 'f2', 'f3', 'f4', 'f5', 'f6'],
  findings_detail: [{ title: 'f1', confidence: 'high', evidence: 'ev-1' }]
});
var tr = registry.owaspBody.children[0];
check(tr.children.length === 4, 'row has four cells, got ' + tr.children.length);
check(tr.children[0].textContent === 'A01', 'id cell');
check(tr.children[1].textContent === 'Broken Access Control', 'name cell');
var badge = tr.children[2].children[0];
check(badge.textContent === 'FAIL', 'badge text');
check(badge.className === 'owasp-badge owasp-badge--bad', 'badge class = ' + badge.className);
var ul = tr.children[3].children[0];
check(ul.children.length === 5, 'four findings + the more row, got ' + ul.children.length);
check(ul.children[0].textContent === 'f1 [high] — ev-1', 'detail is appended to the matching title');
check(ul.children[1].textContent === 'f2', 'a title without detail has no suffix');
check(ul.children[4].textContent === '+2 more', 'more row = ' + ul.children[4].textContent);

// No findings: an em dash, not an empty cell.
registry.owaspBody.children.length = 0;
owaspAddRow({ id: 'A02', status: 'PASS' });
check(registry.owaspBody.children[0].children[3].textContent === '\u2014', 'empty findings cell is an em dash');

// A hostile finding is text, and the severity class is lowercased.
registry.owaspFindings.children.length = 0;
owaspAddFinding({ id: PAYLOAD, severity: 'HIGH', title: PAYLOAD, evidence: PAYLOAD, cwe: PAYLOAD, confidence: PAYLOAD });
var li = registry.owaspFindings.children[0];
check(li.className === 'owasp-finding owasp-finding--high', 'severity class = ' + li.className);
check(textOf(li).indexOf(PAYLOAD) !== -1, 'the payload appears literally');
check(innerHTMLSets === 0, 'innerHTML was assigned ' + innerHTMLSets + ' times');

// A full render keeps the findings wrap's structural children.
registry.owaspFindingsWrap.children.length = 0;
var findings = registry.owaspFindings;
registry.owaspFindingsWrap.children.push(makeEl('div'), findings);
registry.owaspFindings.children.length = 0;

owaspRender({
  target: PAYLOAD,
  scope: ['a', 'b'],
  score: 61,
  grade: 'D',
  tested: 4,
  total: 10,
  gate: { requests_sent: 12, requests_refused: 3, refused_out_of_scope: 2, refused_intrusive: 1 },
  categories: [{ id: 'A01', status: 'FAIL', findings: [PAYLOAD] }],
  findings: [{ id: 'x', severity: 'CRITICAL', title: PAYLOAD }],
  notes: [PAYLOAD]
});
check(registry.owaspFindingsWrap.children.length === 2, 'findings wrap keeps its structural children');
check(registry.owaspFindingsWrap.children[1] === findings, 'the findings list is still attached');
check(findings.children.length === 1, 'the finding lands in the attached list');
check(allText().indexOf(PAYLOAD) !== -1, 'the payload appears literally in the render');
check(registry.owaspGate.textContent.indexOf('12 sent') !== -1, 'gate sent count');
check(registry.owaspGate.textContent.indexOf('3 refused') !== -1, 'gate refused count');
check(registry.owaspGate.textContent.indexOf('out-of-scope 2') !== -1, 'gate refusal breakdown');
check(registry.__query.textContent === 'Findings (1)', 'subtitle counts findings');
check(innerHTMLSets === 0, 'innerHTML was assigned during the render');

// An empty render hides the findings wrap and titles it plainly.
owaspRender({ target: 't', categories: [], findings: [], notes: [] });
check(registry.__query.textContent === 'Findings', 'empty subtitle');

if (failures) {
  console.error(failures + ' scan-panel cases failed');
  process.exit(1);
}
console.log('ok: scan-panel cases');
