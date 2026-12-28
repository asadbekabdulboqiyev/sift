/* ==========================================================================
   render_battery.js - node-based battery for app-05-render.js.

   Loads the real render asset into a stubbed DOM (no jsdom dependency)
   and pins the status-code panel:

     - an empty map renders one empty note, not an empty panel;
     - every key gets exactly one row, in the panel's own sorted order;
     - the row's bar width is the key's share of the total, and the
       printed count/percent agree with it;
     - the colour class follows the status bucket (2xx/3xx/4xx/5xx);
     - a zero total (all counts zero) renders 0% instead of NaN.

   Run: node internal/dashboard/assets/test/render_battery.js
   ========================================================================== */
'use strict';

var fs = require('fs');
var path = require('path');
var vm = require('vm');

var SOURCE = fs.readFileSync(path.join(__dirname, '..', 'app-05-render.js'), 'utf8');

// ------------------------------------------------------------ DOM stubs
function makeEl(tag) {
  var el = {
    tagName: String(tag || 'div'),
    children: [],
    className: '',
    style: {},
    appendChild: function (c) { el.children.push(c); return c; },
    setAttribute: function () {},
    addEventListener: function () {}
  };
  var text = '';
  Object.defineProperty(el, 'textContent', {
    get: function () { return text; },
    set: function (v) { text = String(v); el.children.length = 0; }
  });
  return el;
}

function newPanel(noBars) {
  var bars = makeEl('div');
  var doc = {
    getElementById: function (id) { return id === 'statusBars' && !noBars ? bars : null; },
    createElement: function (tag) { return makeEl(tag); },
    createTextNode: function (text) { var e = makeEl('#text'); e.textContent = text; return e; }
  };
  var sandbox = {
    document: doc,
    fmt: function (n) { return String(n); },
    Object: Object, Math: Math, parseInt: parseInt, String: String, Number: Number, Array: Array, JSON: JSON
  };
  vm.runInNewContext(SOURCE, sandbox, { filename: 'app-05-render.js' });
  return { bars: bars, render: sandbox.renderStatusCodes };
}

// ------------------------------------------------------------- cases
var failures = 0;
function check(cond, msg) { if (!cond) throw new Error(msg); }
function runCase(name, fn) {
  try { fn(); } catch (e) { failures++; console.error('FAIL ' + name + ': ' + e.message); }
}

runCase('empty map renders an empty note', function () {
  var p = newPanel();
  p.render({});
  check(p.bars.children.length === 1, 'children = ' + p.bars.children.length + ', want one note');
  var note = p.bars.children[0];
  check(note.className === 'empty-note', 'class = ' + note.className);
  check(note.textContent === 'No data yet', 'text = ' + note.textContent);
});

runCase('missing container is a no-op', function () {
  var p = newPanel(true);
  p.render({ 200: 1 }); // must not throw when the panel is not on the page
});

runCase('a second render replaces the first', function () {
  var p = newPanel();
  p.render({ 200: 1 });
  p.render({ 200: 1 });
  check(p.bars.children.length === 1, 'second render appended instead of replacing');
});

runCase('all-zero counts render 0%', function () {
  var p = newPanel();
  p.render({ 200: 0, 500: 0 });
  check(p.bars.children.length === 2, 'rows = ' + p.bars.children.length);
  p.bars.children.forEach(function (row) {
    var cnt = row.children[2];
    check(cnt.textContent.indexOf('(0.0%)') >= 0, 'count text = ' + cnt.textContent);
    check(row.children[1].children[0].style.width === '0%', 'bar width = ' + row.children[1].children[0].style.width);
  });
});

function seeded(i) { return (i * 2654435761) % 4294967296; }
var CODES = ['100', '200', '201', '204', '301', '302', '400', '401', '403', '404', '418', '500', '502', '503', '599'];

for (var i = 0; i < 100; i++) {
  (function (n) {
    // Deterministic map: a random subset of codes with random counts,
    // sometimes including zeros so the zero-total branch is exercised.
    var codes = {};
    var count = 1 + (Math.abs(seeded(n)) % CODES.length);
    for (var k = 0; k < count; k++) {
      codes[CODES[Math.abs(seeded(n + k + 1)) % CODES.length]] = Math.abs(seeded(n + k + 7)) % 1000;
    }
    runCase('map #' + n + ' ' + JSON.stringify(codes), function () {
      var p = newPanel();
      p.render(codes);
      var keys = Object.keys(codes).sort();
      var total = 0;
      keys.forEach(function (key) { total += codes[key]; });
      check(p.bars.children.length === keys.length,
        'rows = ' + p.bars.children.length + ', want ' + keys.length);
      keys.forEach(function (key, idx) {
        var row = p.bars.children[idx];
        var v = codes[key];
        var pct = total > 0 ? v / total * 100 : 0;
        var kn = parseInt(key, 10);
        var cls = kn < 300 ? 'c2xx' : kn < 400 ? 'c3xx' : kn < 500 ? 'c4xx' : 'c5xx';
        check(row.children[0].textContent === key, 'code = ' + row.children[0].textContent);
        check(row.children[0].className === 'status-code ' + cls, 'code class = ' + row.children[0].className);
        check(row.children[1].children[0].style.width === pct + '%',
          'bar width = ' + row.children[1].children[0].style.width + ', want ' + pct + '%');
        check(row.children[1].children[0].className === 'status-bar ' + cls, 'bar class = ' + row.children[1].children[0].className);
        check(row.children[2].textContent === String(v) + ' (' + pct.toFixed(1) + '%)',
          'count text = ' + row.children[2].textContent);
      });
      if (total > 0) {
        var sum = 0;
        p.bars.children.forEach(function (row) { sum += parseFloat(row.children[1].children[0].style.width); });
        check(Math.abs(sum - 100) < 1e-9, 'shares sum to ' + sum + ', want 100');
      }
    });
  })(i);
}

if (failures) {
  console.error(failures + ' render cases failed');
  process.exit(1);
}
console.log('ok: 100 render cases');
