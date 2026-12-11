/* ==========================================================================
   attack_graph_battery.js - node-based battery for app-19-attack-graph.js.

   The attack-surface graph renders server-derived pentest data (labels,
   details, target) into SVG. The battery loads the real asset into a
   stubbed DOM and pins:

     - an empty graph hides the wrap; a full render shows it again and
       re-rendering does not accumulate stale children;
     - one node group per graph node, one edge per edge whose endpoints
       exist (an edge to a missing node is dropped);
     - shared nodes carry the xN reference badge;
     - weakness nodes are keyboard-operable (role=button, tabindex);
     - the full label and detail live in the <title>, untruncated;
     - hostile strings are text: innerHTML is never assigned.

   Run: node internal/dashboard/assets/test/attack_graph_battery.js
   ========================================================================== */
'use strict';

var fs = require('fs');
var path = require('path');
var vm = require('vm');

var SOURCE = fs.readFileSync(path.join(__dirname, '..', 'app-19-attack-graph.js'), 'utf8');

// ------------------------------------------------------------ DOM stubs
var innerHTMLSets = 0;

function makeEl(tag, ns) {
  var classes = {};
  var el = {
    tagName: String(tag || 'div'),
    namespaceURI: ns || null,
    className: '',
    id: '',
    attrs: {},
    children: [],
    handlers: {},
    style: {},
    value: '',
    appendChild: function (c) { el.children.push(c); return c; },
    removeChild: function (c) {
      var i = el.children.indexOf(c);
      if (i >= 0) el.children.splice(i, 1);
      return c;
    },
    remove: function () {},
    setAttribute: function (k, v) { el.attrs[k] = String(v); },
    getAttribute: function (k) { return Object.prototype.hasOwnProperty.call(el.attrs, k) ? el.attrs[k] : null; },
    addEventListener: function (ev, fn) { (el.handlers[ev] = el.handlers[ev] || []).push(fn); },
    focus: function () {},
    closest: function () { return null; },
    getBoundingClientRect: function () { return { left: 0, top: 0, width: 960, height: 400 }; },
    querySelector: function () { return null; },
    querySelectorAll: function () { return []; },
    classList: {
      add: function (c) { classes[c] = true; },
      remove: function (c) { delete classes[c]; },
      contains: function (c) { return !!classes[c]; },
      toggle: function (c, on) {
        if (on === undefined) { if (classes[c]) delete classes[c]; else classes[c] = true; }
        else if (on) classes[c] = true;
        else delete classes[c];
      }
    },
    hasClass: function (c) { return !!classes[c]; }
  };
  var text = '';
  Object.defineProperty(el, 'textContent', {
    get: function () { return text; },
    set: function (v) { text = String(v); el.children.length = 0; }
  });
  Object.defineProperty(el, 'innerHTML', {
    get: function () { return ''; },
    set: function () { innerHTMLSets++; }
  });
  Object.defineProperty(el, 'firstChild', {
    get: function () { return el.children.length ? el.children[0] : null; }
  });
  return el;
}

var registry = {
  pentestGraphWrap: makeEl('div'),
  pentestGraph: makeEl('div'),
  pocDrawer: makeEl('div')
};
registry.pentestGraph.id = 'pentestGraph';

var sandbox = {
  document: {
    body: makeEl('body'),
    activeElement: null,
    getElementById: function (id) { return registry[id] || null; },
    createElement: function (tag) { return makeEl(tag); },
    createElementNS: function (ns, tag) { return makeEl(tag, ns); },
    createDocumentFragment: function () { return makeEl('fragment'); },
    addEventListener: function () {},
    querySelector: function () { return null; },
    querySelectorAll: function () { return []; },
    execCommand: function () { return true; }
  },
  window: {},
  Option: function (text, value) {
    var o = makeEl('option');
    o.text = String(text);
    o.value = String(value);
    return o;
  },
  requestAnimationFrame: function (cb) { cb(); return 1; },
  setTimeout: function () {},
  navigator: { clipboard: { writeText: function () { return Promise.resolve(); } } },
  Math: Math, JSON: JSON, String: String, Number: Number, Array: Array, Object: Object,
  parseInt: parseInt, parseFloat: parseFloat, isNaN: isNaN
};
vm.runInNewContext(SOURCE, sandbox, { filename: 'app-19-attack-graph.js' });

var asmRender = sandbox.window.__siftRenderAttackSurface;

// ------------------------------------------------------------- helpers
var failures = 0;

function check(cond, msg) {
  if (!cond) {
    failures++;
    console.error('FAIL: ' + msg);
  }
}

function walk(node, fn) {
  fn(node);
  (node.children || []).forEach(function (c) { walk(c, fn); });
}

function byClass(root, cls) {
  var out = [];
  walk(root, function (n) {
    // asmEl sets className, asmSvg sets the class attribute.
    var all = String(n.className || '') + ' ' + String((n.attrs && n.attrs['class']) || '');
    if ((' ' + all + ' ').indexOf(' ' + cls + ' ') >= 0) out.push(n);
  });
  return out;
}

function allText(root) {
  var out = [];
  walk(root, function (n) { if (n.textContent) out.push(n.textContent); });
  return out.join(' | ');
}

function firstSvg(root) {
  var found = null;
  walk(root, function (n) { if (!found && n.tagName === 'svg') found = n; });
  return found;
}

// ------------------------------------------------------------- cases
var wrap = registry.pentestGraphWrap;
var host = registry.pentestGraph;

// Empty graph hides the wrap.
asmRender(null);
check(wrap.hasClass('hidden'), 'an empty graph hides the wrap');

// A full graph.
var PAYLOAD = '"><img src=x onerror=alert(1)>';
function sampleGraph() {
  return {
    target: PAYLOAD,
    summary: { paths: 2, critical: 1, high: 1, impacts: { confidentiality: 2 }, omitted: 3 },
    metrics: { max_score: 9.1, entries: 3, weaknesses: 2 },
    nodes: [
      { id: 't1', kind: 'target', label: PAYLOAD },
      { id: 'e1', kind: 'entry', label: 'login' },
      { id: 'w1', kind: 'weakness', label: PAYLOAD, severity: 'critical', detail: PAYLOAD },
      { id: 'v1', kind: 'vector', label: 'GET /x' },
      { id: 'i1', kind: 'impact', label: 'data loss' }
    ],
    edges: [
      { from: 't1', to: 'e1' }, { from: 'e1', to: 'w1' },
      { from: 'w1', to: 'v1' }, { from: 'v1', to: 'i1' },
      { from: 'w1', to: 'missing' }
    ],
    paths: [
      { entry: 'e1', weakness: 'w1', vector: 'v1', impact: 'i1' },
      { entry: 'e1', weakness: 'w1', vector: 'v1', impact: 'i1' }
    ]
  };
}

asmRender(sampleGraph());
check(!wrap.hasClass('hidden'), 'a full render shows the wrap');
var svg = firstSvg(host);
check(svg !== null, 'an SVG is built');
check(byClass(svg, 'asm-node').length === 5, 'one node group per node, got ' + byClass(svg, 'asm-node').length);
check(byClass(svg, 'asm-edge').length === 4, 'one edge per existing endpoint pair, got ' + byClass(svg, 'asm-edge').length);
check(allText(svg).indexOf('×2') !== -1, 'a shared node carries the reference badge');
var weakness = byClass(svg, 'asm-node--weakness')[0];
check(weakness.attrs.role === 'button', 'a weakness node is a button');
check(weakness.attrs.tabindex === '0', 'a weakness node is focusable');
check(String(weakness.attrs['aria-label']).indexOf('(critical)') !== -1, 'the aria-label carries the severity');
var titles = [];
walk(svg, function (n) { if (n.tagName === 'title') titles.push(n.textContent); });
check(titles.join(' | ').indexOf(PAYLOAD) !== -1, 'the untruncated label and detail live in the title');
check(allText(host).indexOf('paths: 2') !== -1, 'the summary chips are built');
check(allText(host).indexOf('max score: 9.1') !== -1, 'the score chip is built');
check(allText(host).indexOf('omitted: 3') !== -1, 'the omitted chip is built');
check(innerHTMLSets === 0, 'innerHTML was assigned ' + innerHTMLSets + ' times');

// Re-rendering replaces, never accumulates.
var childCount = host.children.length;
asmRender(sampleGraph());
check(host.children.length === childCount, 're-render does not accumulate children, got ' + host.children.length);

// An empty graph after a full one hides everything again.
asmRender({ paths: [] });
check(wrap.hasClass('hidden'), 'an empty graph hides the wrap again');

if (failures) {
  console.error(failures + ' attack-graph cases failed');
  process.exit(1);
}
console.log('ok: attack-graph cases');
