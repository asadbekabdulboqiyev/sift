/* app-19-attack-graph.js — part 19 of 23
 *
 * Attack Surface Graph & Safe PoC Inspector.
 *
 * The server (internal/pentest) already grouped the findings into
 * entry -> weakness -> vector -> impact paths and sanitized their PoCs, so
 * this file only draws them. Everything user- or target-derived is written
 * with textContent / SVG text nodes, never as HTML.
 */
(function () {
  'use strict';

  var SVG_NS = 'http://www.w3.org/2000/svg';
  var COL = { entry: 180, weakness: 400, vector: 620, impact: 800 };
  var COL_W = { entry: 170, weakness: 210, vector: 170, impact: 150 };
  var ROW = 64;

  var SEV_COLOR = {
    critical: '#dc2626', high: '#ea580c', medium: '#d97706',
    low: '#0284c7', info: '#64748b'
  };
  var SEV_FILL = {
    critical: '#fef2f2', high: '#fff7ed', medium: '#fffbeb',
    low: '#f0f9ff', info: '#f8fafc'
  };

  function sevColor(s) { return SEV_COLOR[s] || SEV_COLOR.info; }
  function sevFill(s) { return SEV_FILL[s] || SEV_FILL.info; }

  function asmEl(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text != null) e.textContent = text;
    return e;
  }

  function asmSvg(tag, attrs) {
    var e = document.createElementNS(SVG_NS, tag);
    for (var k in attrs) if (Object.prototype.hasOwnProperty.call(attrs, k)) e.setAttribute(k, attrs[k]);
    return e;
  }

  function asmShort(s, n) {
    s = String(s == null ? '' : s);
    return s.length > n ? s.slice(0, n - 1) + '…' : s;
  }

  // asmNodeBox draws one node and returns its geometry for the edge router.
  function asmNodeBox(svg, n, x, y, onWeakness) {
    var w = COL_W[n.kind] || 160, h = 44;
    var g = asmSvg('g', { 'class': 'asm-node asm-node--' + n.kind, transform: 'translate(' + x + ',' + y + ')' });
    if (n.kind === 'weakness') g.setAttribute('tabindex', '0');
    g.setAttribute('role', n.kind === 'weakness' ? 'button' : 'group');
    var title = asmSvg('title', {});
    title.textContent = n.label + (n.detail ? '\n' + n.detail : '');
    g.appendChild(title);
    g.appendChild(asmSvg('rect', {
      width: w, height: h, rx: 9,
      fill: sevFill(n.severity), stroke: sevColor(n.severity), 'stroke-width': n.kind === 'weakness' ? 2 : 1.3
    }));
    var t = asmSvg('text', { x: 10, y: 18, 'font-size': 11, 'font-weight': 700, fill: '#0f172a' });
    t.textContent = asmShort(n.label, n.kind === 'weakness' ? 30 : 24);
    g.appendChild(t);
    var k = asmSvg('text', { x: 10, y: 33, 'font-size': 8.5, 'letter-spacing': '.06em', fill: '#64748b' });
    k.textContent = String(n.kind).toUpperCase() + (n.severity ? ' · ' + String(n.severity).toUpperCase() : '');
    g.appendChild(k);
    if (n.kind === 'weakness') {
      g.addEventListener('click', function () { onWeakness(n.id); });
      g.addEventListener('keydown', function (ev) {
        if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); onWeakness(n.id); }
      });
    }
    svg.appendChild(g);
    return { x: x, y: y, w: w, h: h };
  }

  // asmEdge draws a soft bezier from the right edge of a to the left edge of b.
  function asmEdge(svg, a, b) {
    var x1 = a.x + a.w, y1 = a.y + a.h / 2, x2 = b.x, y2 = b.y + b.h / 2;
    var dx = Math.max(30, (x2 - x1) / 2);
    svg.appendChild(asmSvg('path', {
      d: 'M' + x1 + ',' + y1 + ' C' + (x1 + dx) + ',' + y1 + ' ' + (x2 - dx) + ',' + y2 + ' ' + x2 + ',' + y2,
      fill: 'none', stroke: '#cbd5e1', 'stroke-width': 1.4
    }));
  }

  function asmChip(text, color) {
    var c = asmEl('span', 'asm-chip', text);
    if (color) c.style.borderColor = color, c.style.color = color;
    return c;
  }

  function asmRender(graph, ids) {
    ids = ids || {};
    var wrap = document.getElementById(ids.wrap || 'pentestGraphWrap');
    var host = document.getElementById(ids.host || 'pentestGraph');
    var drawer = document.getElementById(ids.drawer || 'pocDrawer');
    if (!wrap || !host) return;
    host.textContent = '';
    if (drawer) { drawer.classList.add('hidden'); drawer.textContent = ''; }
    if (!graph || !graph.paths || !graph.paths.length) {
      wrap.classList.add('hidden');
      return;
    }
    wrap.classList.remove('hidden');

    var byWeak = {};
    graph.paths.forEach(function (p) { if (!byWeak[p.weakness]) byWeak[p.weakness] = p; });

    // ---- summary chips
    var sum = asmEl('div', 'asm-summary');
    var s = graph.summary || {};
    [['paths', s.paths || 0, '#0f172a'], ['critical', s.critical || 0, SEV_COLOR.critical],
     ['high', s.high || 0, SEV_COLOR.high], ['medium', s.medium || 0, SEV_COLOR.medium],
     ['low', s.low || 0, SEV_COLOR.low], ['info', s.info || 0, SEV_COLOR.info]
    ].forEach(function (row) { sum.appendChild(asmChip(row[0] + ': ' + row[1], row[2])); });
    Object.keys(s.impacts || {}).forEach(function (k) { sum.appendChild(asmChip(k + ': ' + s.impacts[k])); });
    if (s.omitted) sum.appendChild(asmChip('omitted: ' + s.omitted, '#64748b'));
    host.appendChild(sum);

    // ---- layout: one column per kind, rows in node order
    var cols = { entry: [], weakness: [], vector: [], impact: [] };
    (graph.nodes || []).forEach(function (n) { if (cols[n.kind]) cols[n.kind].push(n); });
    var rows = Math.max(cols.entry.length, cols.weakness.length, cols.vector.length, cols.impact.length, 1);
    var H = rows * ROW + 40;
    var svg = asmSvg('svg', { viewBox: '0 0 960 ' + H, 'class': 'asm-svg', role: 'img', 'aria-label': 'Attack surface graph' });

    ['Entry point', 'Weakness', 'Exploit vector', 'Impact'].forEach(function (label, i) {
      var kinds = ['entry', 'weakness', 'vector', 'impact'];
      var x = COL[kinds[i]];
      var t = asmSvg('text', { x: x, y: 14, 'font-size': 9.5, 'letter-spacing': '.08em', fill: '#64748b', 'font-weight': 700 });
      t.textContent = label.toUpperCase();
      svg.appendChild(t);
    });

    var geo = {};
    ['entry', 'weakness', 'vector', 'impact'].forEach(function (kind) {
      cols[kind].forEach(function (n, i) {
        geo[n.id] = asmNodeBox(svg, n, COL[kind], 28 + i * ROW, function (wid) {
          asmOpenDrawer(byWeak[wid], drawer);
        });
      });
    });
    (graph.edges || []).forEach(function (e) {
      if (geo[e.from] && geo[e.to]) asmEdge(svg, geo[e.from], geo[e.to]);
    });
    host.appendChild(svg);
  }

  function asmPre(label, text, cls) {
    var box = asmEl('div', 'asm-poc-block ' + (cls || ''));
    box.appendChild(asmEl('div', 'asm-poc-label', label));
    var pre = asmEl('pre', 'asm-poc-pre', text || '—');
    box.appendChild(pre);
    return box;
  }

  // asmOpenDrawer fills the Safe PoC Inspector for one path.
  function asmOpenDrawer(path, drawer) {
    if (!path || !drawer) return;
    drawer.textContent = '';
    drawer.classList.remove('hidden');

    var head = asmEl('div', 'asm-drawer-head');
    var title = asmEl('div', 'asm-drawer-title', path.poc.title);
    title.style.borderColor = sevColor(path.severity);
    head.appendChild(title);
    head.appendChild(asmEl('span', 'asm-sev', String(path.severity).toUpperCase()));
    var close = asmEl('button', 'asm-close', '×');
    close.type = 'button';
    close.setAttribute('aria-label', 'Close PoC inspector');
    close.addEventListener('click', function () { drawer.classList.add('hidden'); });
    head.appendChild(close);
    drawer.appendChild(head);

    var meta = asmEl('div', 'asm-drawer-meta',
      (path.poc.captured ? 'Captured exchange' : 'Reconstructed request') +
      (path.poc.sanitized ? ' · sanitized' : '') +
      (path.poc.finding_id ? ' · ' + path.poc.finding_id : ''));
    drawer.appendChild(meta);

    var actions = asmEl('div', 'asm-drawer-actions');
    var copy = asmEl('button', 'btn btn-ghost btn-sm', 'Copy cURL PoC');
    copy.type = 'button';
    copy.addEventListener('click', function () {
      var done = function () { copy.textContent = 'Copied'; setTimeout(function () { copy.textContent = 'Copy cURL PoC'; }, 1500); };
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(path.poc.curl).then(done, function () { asmFallbackCopy(path.poc.curl, done); });
      } else {
        asmFallbackCopy(path.poc.curl, done);
      }
    });
    actions.appendChild(copy);
    drawer.appendChild(actions);

    drawer.appendChild(asmPre('HTTP request (sanitized)', path.poc.request));
    drawer.appendChild(asmPre('Observed response / evidence (sanitized)', path.poc.response));
    drawer.appendChild(asmPre('Reproduce with cURL', path.poc.curl, 'asm-poc-curl'));
    if (path.poc.note) drawer.appendChild(asmEl('p', 'asm-note', path.poc.note));
    drawer.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  }

  function asmFallbackCopy(text, done) {
    var ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.className = 'asm-copy-fallback';
    document.body.appendChild(ta);
    ta.select();
    try { document.execCommand('copy'); done(); } catch (e) { /* leave the text selected */ }
    document.body.removeChild(ta);
  }

  window.__siftRenderAttackSurface = asmRender;
})();
