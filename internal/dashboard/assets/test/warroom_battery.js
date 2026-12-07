/* ==========================================================================
   warroom_battery.js - node-based battery for app-15b-warroom.js.

   The dashboard JS had no unit harness: only the bundle syntax check and the
   browser e2e. This harness loads the real war-room file into a stubbed DOM
   (no jsdom dependency) and runs 100 randomized cases against the public
   window.__a360WarRoom API.

   Invariants pinned per case:
     - weakness dedupe by path index (SSE reconnect + polling replay),
     - threat counter matches the unique paths,
     - the attack graph stays sorted by score, descending,
     - lastSeq() is the highest sequence seen, whatever the arrival order,
     - the load ring keeps at most 60 points and reports the breaking point,
     - seal steps move pending -> running -> completed with their detail.

   Run: node internal/dashboard/assets/test/warroom_battery.js
   ========================================================================== */
'use strict';

var fs = require('fs');
var path = require('path');
var vm = require('vm');

var WARROOM = path.join(__dirname, '..', 'app-15b-warroom.js');
var SOURCE = fs.readFileSync(WARROOM, 'utf8');

// ------------------------------------------------------------ DOM stubs
function makeEl(tag) {
  var el = {
    tagName: String(tag || 'div').toUpperCase(),
    children: [],
    attrs: {},
    style: {},
    className: '',
    disabled: false,
    classList: {
      toggle: function () {},
      add: function () {},
      remove: function () {}
    },
    setAttribute: function (k, v) { el.attrs[k] = String(v); },
    getAttribute: function (k) { return Object.prototype.hasOwnProperty.call(el.attrs, k) ? el.attrs[k] : null; },
    appendChild: function (c) { el.children.push(c); return c; },
    insertBefore: function (c, before) {
      var i = before ? el.children.indexOf(before) : -1;
      if (i < 0) { el.children.push(c); } else { el.children.splice(i, 0, c); }
      return c;
    },
    addEventListener: function () {},
    querySelector: function (sel) { return query(el, sel, true); },
    querySelectorAll: function (sel) { return query(el, sel, false); }
  };
  // Like the real DOM: assigning textContent replaces the children.
  var text = '';
  Object.defineProperty(el, 'textContent', {
    get: function () { return text; },
    set: function (v) { text = String(v); el.children.length = 0; }
  });
  return el;
}

function descendants(root, out) {
  out = out || [];
  root.children.forEach(function (c) {
    out.push(c);
    descendants(c, out);
  });
  return out;
}

// Supports the selectors the war room actually uses: 'small', 'li',
// 'li[data-step="signed"]'.
function query(root, sel, firstOnly) {
  var m = /^([a-zA-Z]+)(?:\[([\w-]+)="([^"]*)"\])?$/.exec(sel);
  var hits = [];
  if (!m) return firstOnly ? null : hits;
  descendants(root).forEach(function (el) {
    if (el.tagName !== m[1].toUpperCase()) return;
    if (m[2] && el.getAttribute(m[2]) !== m[3]) return;
    hits.push(el);
  });
  return firstOnly ? (hits[0] || null) : hits;
}

// One isolated war room: a fresh sandbox with its own DOM.
function newRoom() {
  var ids = {};
  var doc = {
    getElementById: function (id) {
      if (!ids[id]) ids[id] = makeEl('div');
      return ids[id];
    },
    createElement: function (tag) { return makeEl(tag); }
  };
  // The seal list: three steps, each with a <small> detail line.
  var seal = ids.wrSeal = makeEl('ul');
  ['signed', 'merkle', 'witness'].forEach(function (step) {
    var li = makeEl('li');
    li.setAttribute('data-step', step);
    li.className = 'wr-seal-step';
    var small = makeEl('small');
    small.textContent = 'Pending';
    li.appendChild(small);
    seal.appendChild(li);
  });
  var sandbox = { document: doc, window: {}, console: console, Math: Math, Number: Number, String: String, Array: Array, Object: Object };
  sandbox.window.open = function () {};
  vm.runInNewContext(SOURCE, sandbox, { filename: WARROOM });
  return { api: sandbox.window.__a360WarRoom, ids: ids };
}

// ------------------------------------------------------------- cases
var SEVS = ['critical', 'high', 'medium', 'low', 'info'];
function seeded(i) { return (i * 2654435761) % 4294967296; }
function pick(arr, n) { return arr[Math.abs(n) % arr.length]; }

var failures = 0;
function check(cond, msg) { if (!cond) throw new Error(msg); }

for (var i = 0; i < 100; i++) {
  try {
    var room = newRoom();
    var api = room.api;
    var feed = room.ids.wrFeed;
    var graph = room.ids.wrGraph;
    var count = room.ids.wrThreatCount;

    var total = 5 + (seeded(i) % 20);
    var events = [];
    var unique = {};
    for (var k = 0; k < total; k++) {
      // Every third path repeats an earlier index: the reconnect case.
      var idx = (k % 3 === 2 && k > 2) ? k - 2 : k + 1;
      unique[idx] = true;
      events.push({
        type: 'weakness', seq: 1 + ((seeded(i + k) % 200)),
        weakness: {
          index: idx, title: 'path-' + idx, severity: pick(SEVS, i + k),
          score: ((i * 7 + k * 13) % 100) / 10, attack_tactic: 'Initial Access',
          impact: 'Impact-' + idx
        }
      });
    }
    // Duplicate one event verbatim, then shuffle deterministically.
    events.push(JSON.parse(JSON.stringify(events[0])));
    events = events.map(function (e, n) { return { e: e, r: seeded(i * 31 + n) }; })
      .sort(function (a, b) { return a.r - b.r; })
      .map(function (x) { return x.e; });

    var maxSeq = 0;
    events.forEach(function (ev) {
      if (ev.seq > maxSeq) maxSeq = ev.seq;
      api.handleLive(ev);
    });

    var want = Object.keys(unique).length;
    check(feed.children.length === want, 'case ' + i + ': feed has ' + feed.children.length + ' items, want ' + want);
    check(count.textContent === want + ' paths', 'case ' + i + ': counter = ' + JSON.stringify(count.textContent));
    check(api.lastSeq() === maxSeq, 'case ' + i + ': lastSeq = ' + api.lastSeq() + ', want ' + maxSeq);

    var scores = graph.children.map(function (c) { return Number(c.getAttribute('data-score')); });
    for (var g = 1; g < scores.length; g++) {
      check(scores[g - 1] >= scores[g], 'case ' + i + ': graph not sorted at ' + g + ' (' + scores.join(',') + ')');
    }

    // Load ring: 70 points, cap at 60, breaking point reported once.
    for (var p = 0; p < 70; p++) {
      api.handleLive({
        type: 'load', seq: 1000 + p,
        load: { users: 10 + p, rps: 50 + p, p99_ms: p * 40, error_pct: p > 40 ? 6 : 0.5, breached: p === 55 }
      });
    }
    check(room.ids.wrLoadCount.textContent === '60 pts', 'case ' + i + ': load ring = ' + room.ids.wrLoadCount.textContent);
    check(/BREAKING POINT at 65 users/.test(room.ids.wrBp.textContent), 'case ' + i + ': bp = ' + room.ids.wrBp.textContent);
    check(room.ids.wrP99.textContent === '2760 ms', 'case ' + i + ': p99 = ' + room.ids.wrP99.textContent);

    // Seal: only the real steps advance, with their detail text.
    api.handleLive({ type: 'seal', seq: 2000, seal: { step: 'signed', status: 'completed', detail: 'Ed25519 OK' } });
    var signed = room.ids.wrSeal.querySelector('li[data-step="signed"]');
    check(/wr-seal--completed/.test(signed.className), 'case ' + i + ': signed class = ' + signed.className);
    check(signed.querySelector('small').textContent === 'Ed25519 OK', 'case ' + i + ': signed detail');

    // Reset clears everything for the next run.
    api.reset();
    check(feed.children.length === 0 && api.lastSeq() === 0, 'case ' + i + ': reset did not clear');
  } catch (err) {
    failures++;
    console.error('FAIL ' + err.message);
  }
}

if (failures) {
  console.error(failures + ' case(s) failed');
  process.exit(1);
}
console.log('ok: 100 warroom cases');
