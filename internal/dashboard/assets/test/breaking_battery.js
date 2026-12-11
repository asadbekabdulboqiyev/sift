/* ==========================================================================
   breaking_battery.js - node-based battery for app-18-breaking.js.

   Loads the real breaking-point asset and pins its pure renderers:

     - bpEsc escapes &, <, > and " (and maps null/undefined to "");
     - bpNum prints "—" for non-numbers and non-finite values, rounds by
       default and honors the digits argument;
     - bpCardHTML never lets a hostile string field through unescaped:
       with every string field set to an injection payload the HTML tag
       count is identical to the benign render (nothing became markup),
       and no NaN/Infinity/undefined leaks into the text;
     - bpCurveSVG returns "" for an empty curve or no users, draws one
       polyline point per curve entry and never emits NaN coordinates.

   Run: node internal/dashboard/assets/test/breaking_battery.js
   ========================================================================== */
'use strict';

var fs = require('fs');
var path = require('path');
var vm = require('vm');

var SOURCE = fs.readFileSync(path.join(__dirname, '..', 'app-18-breaking.js'), 'utf8');

// ------------------------------------------------------------ DOM stubs
var sandbox = {
  document: { getElementById: function () { return null; } },
  window: {},
  Math: Math,
  JSON: JSON,
  String: String,
  Number: Number,
  Array: Array,
  Object: Object,
  isFinite: isFinite,
  parseInt: parseInt
};
vm.runInNewContext(SOURCE, sandbox, { filename: 'app-18-breaking.js' });

var bpEsc = sandbox.bpEsc;
var bpNum = sandbox.bpNum;
var bpCurveSVG = sandbox.bpCurveSVG;
var bpCardHTML = sandbox.bpCardHTML;

// ------------------------------------------------------------- helpers
var failures = 0;

function check(cond, msg) {
  if (!cond) {
    failures++;
    console.error('FAIL: ' + msg);
  }
}

function makeRng(seed) {
  var s = seed >>> 0;
  return function () {
    s = (s * 1664525 + 1013904223) >>> 0;
    return s;
  };
}

var PAYLOADS = [
  '"><img src=x onerror=alert(1)>',
  '<script>alert(1)</script>',
  "&'<>\"",
  '</div><svg onload=alert(1)>',
  'plain text'
];

function tags(html) {
  var open = 0, close = 0;
  for (var i = 0; i < html.length; i++) {
    if (html.charAt(i) === '<') open++;
    if (html.charAt(i) === '>') close++;
  }
  return { open: open, close: close };
}

// A fully populated, benign breaking-point block.
function benignBP() {
  return {
    status: 'measurable',
    measured: false,
    verdict: 'stable',
    max_safe_users: 120,
    max_safe_rps: 812.5,
    estimated_crash_users: 480,
    estimated_crash_rps: 3210.25,
    headroom_multiplier: 4,
    headroom_label: 'comfortable',
    bottleneck_signal: 'cpu',
    current_users: 100,
    p99_ms: 143.2,
    error_rate_pct: 0.25,
    stages: [
      { stage: 1, users: 50, rps: 400, p99_ms: 80, error_rate_pct: 0, verdict: 'stable' },
      { stage: 2, users: 100, rps: 790, p99_ms: 143, error_rate_pct: 0.2, verdict: 'warning' }
    ],
    curve: [
      { users: 50, p99_ms: 80 },
      { users: 100, p99_ms: 143 },
      { users: 200, p99_ms: 420 },
      { users: 400, p99_ms: 1900 }
    ],
    model: 'tail approximation'
  };
}

// Copy of bp with every string field replaced by payload.
function hostileBP(payload) {
  var bp = benignBP();
  bp.verdict = payload;
  bp.headroom_label = payload;
  bp.bottleneck_signal = payload;
  bp.model = payload;
  bp.stages.forEach(function (st) { st.verdict = payload; });
  return bp;
}

// ------------------------------------------------------------- cases
// bpEsc
check(bpEsc('a&b<c>d"e') === 'a&amp;b&lt;c&gt;d&quot;e', 'bpEsc escapes the four characters');
check(bpEsc(null) === '' && bpEsc(undefined) === '', 'bpEsc null/undefined -> ""');
check(bpEsc(0) === '0' && bpEsc(false) === 'false', 'bpEsc keeps non-string values');

// bpNum
check(bpNum(NaN) === '—', 'bpNum(NaN)');
check(bpNum(Infinity) === '—', 'bpNum(Infinity)');
check(bpNum('12') === '—', 'bpNum(string)');
check(bpNum(1234.56) === '1235', 'bpNum rounds by default');
check(bpNum(1234.56, 1) === '1234.6', 'bpNum honors digits');
check(bpNum(0, 2) === '0.00', 'bpNum zero with digits');

// Empty states.
check(bpCardHTML(null).indexOf('No forecast yet') >= 0, 'nil bp renders the empty card');
var notMeas = benignBP();
notMeas.status = 'not-measurable';
notMeas.reason = '<b>too few</b> samples';
var notMeasHTML = bpCardHTML(notMeas);
check(notMeasHTML.indexOf('&lt;b&gt;too few&lt;/b&gt;') >= 0, 'reason is escaped');
check(notMeasHTML.indexOf('<b>too few</b>') === -1, 'reason is not raw markup');

// Escaping is structural: tag counts must not change under a payload.
var benignCounts = tags(bpCardHTML(benignBP()));
PAYLOADS.forEach(function (payload) {
  var html = bpCardHTML(hostileBP(payload));
  var counts = tags(html);
  check(counts.open === benignCounts.open && counts.close === benignCounts.close,
    'payload changed the tag structure: ' + payload + ' (' + counts.open + '/' + counts.close +
    ' vs ' + benignCounts.open + '/' + benignCounts.close + ')');
  if (/[<>&"]/.test(payload)) {
    check(html.indexOf(payload) === -1, 'payload appears raw: ' + payload);
  }
  check(html.indexOf('NaN') === -1, 'NaN leaked into the card for ' + payload);
  check(html.indexOf('Infinity') === -1, 'Infinity leaked into the card');
  check(html.indexOf('undefined') === -1, 'undefined leaked into the card');
});

// bpCurveSVG
check(bpCurveSVG({}) === '', 'empty curve -> ""');
check(bpCurveSVG({ curve: [{ users: 0, p99_ms: 10 }] }) === '', 'zero users -> ""');
var svg = bpCurveSVG(benignBP());
check(svg.indexOf('<polyline') >= 0, 'curve draws a polyline');
var pts = (svg.match(/<polyline points="([^"]*)"/) || [])[1] || '';
check(pts.split(' ').length === benignBP().curve.length, 'one polyline point per curve entry');
check(svg.indexOf('NaN') === -1, 'curve has no NaN coordinates');

// JSON cannot carry NaN/Infinity, but it can omit fields or send the wrong
// type: none of that may produce an invalid SVG.
var oddCurve = bpCurveSVG({
  curve: [
    { users: 10, p99_ms: 100 },
    { users: null, p99_ms: 100 },
    { users: 20, p99_ms: undefined },
    { users: '30', p99_ms: 50 },
    { users: 40, p99_ms: -1 }
  ],
  estimated_crash_users: undefined,
  max_safe_users: 'x',
  current_users: null
});
check(oddCurve.indexOf('NaN') === -1, 'odd curve fields leak NaN');
check(oddCurve.indexOf('undefined') === -1, 'odd curve fields leak undefined');

// Randomized: JSON-valid (finite) numbers must never print NaN/Infinity.
var rng = makeRng(20261211);
var NUMBERS = [-1e9, -5, 0, 0.5, 1e-9, 1234.5678, 1e9];
for (var i = 0; i < 100; i++) {
  var bp = benignBP();
  ['max_safe_users', 'max_safe_rps', 'estimated_crash_users', 'estimated_crash_rps',
    'headroom_multiplier', 'current_users', 'p99_ms', 'error_rate_pct'].forEach(function (k) {
    bp[k] = NUMBERS[rng() % NUMBERS.length];
  });
  bp.curve = [];
  var nPoints = rng() % 6;
  for (var j = 0; j < nPoints; j++) {
    bp.curve.push({ users: NUMBERS[rng() % NUMBERS.length], p99_ms: NUMBERS[rng() % NUMBERS.length] });
  }
  bp.stages.forEach(function (st) { st.users = NUMBERS[rng() % NUMBERS.length]; });
  var h = bpCardHTML(bp);
  check(h.indexOf('NaN') === -1, 'case ' + i + ': NaN in the card');
  check(h.indexOf('Infinity') === -1, 'case ' + i + ': Infinity in the card');
  var s = bpCurveSVG(bp);
  check(s.indexOf('NaN') === -1, 'case ' + i + ': NaN in the SVG');
}

if (failures) {
  console.error(failures + ' breaking cases failed');
  process.exit(1);
}
console.log('ok: 100 breaking cases');
