/* app-19-attack-graph.js — part 19 of 23
 *
 * Attack Surface Graph & Safe PoC Inspector.
 *
 * The server (internal/pentest) already grouped the findings into
 * entry -> weakness -> vector -> impact paths and sanitized their PoCs, so
 * this file only draws and navigates them. Everything user- or
 * target-derived is written with textContent / SVG text nodes, never HTML.
 *
 * Large graphs stay responsive: the SVG is built once in a DocumentFragment,
 * filters toggle classes instead of re-rendering, and pan/zoom updates one
 * transform attribute inside requestAnimationFrame.
 */
(function () {
  'use strict';

  var SVG_NS = 'http://www.w3.org/2000/svg';
  var VW = 960;                       // logical viewBox width
  var COL = { target: 16, entry: 180, weakness: 400, vector: 620, impact: 800 };
  var COL_W = { target: 140, entry: 170, weakness: 200, vector: 170, impact: 150 };
  var ROW = 66;
  var SEV_ORDER = ['critical', 'high', 'medium', 'low', 'info'];

  // One severity palette everywhere (matches .wr-sev-* / .asm-lg-* in CSS):
  // dark tints on the charcoal canvas, never white boxes.
  var SEV_COLOR = {
    critical: 'var(--status-crit)', high: 'var(--status-warn)', medium: 'var(--status-warn)',
    low: 'var(--accent-soft)', info: 'var(--text-secondary)'
  };
  var SEV_FILL = {
    critical: 'var(--tint-crit)', high: 'var(--tint-warn)', medium: 'var(--tint-warn)',
    low: 'var(--tint-accent)', info: 'var(--tint-neutral)'
  };

  var states = {}; // host element id -> per-instance state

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
    if (attrs) {
      for (var k in attrs) {
        if (Object.prototype.hasOwnProperty.call(attrs, k)) e.setAttribute(k, attrs[k]);
      }
    }
    return e;
  }

  function asmShort(s, n) {
    s = String(s == null ? '' : s);
    return s.length > n ? s.slice(0, n - 1) + '…' : s;
  }

  function asmCopy(text, done) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done, function () { asmFallbackCopy(text, done); });
    } else {
      asmFallbackCopy(text, done);
    }
  }

  function asmFallbackCopy(text, done) {
    var ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.className = 'asm-copy-fallback';
    document.body.appendChild(ta);
    ta.select();
    try { document.execCommand('copy'); done(); } catch (e) { /* text stays selected */ }
    document.body.removeChild(ta);
  }

  // ---------------------------------------------------------------- summary

  function asmSummary(graph) {
    var box = asmEl('div', 'asm-summary');
    var s = graph.summary || {};
    [['paths', s.paths || 0, 'var(--bg-canvas)'], ['critical', s.critical || 0, SEV_COLOR.critical],
     ['high', s.high || 0, SEV_COLOR.high], ['medium', s.medium || 0, SEV_COLOR.medium],
     ['low', s.low || 0, SEV_COLOR.low], ['info', s.info || 0, SEV_COLOR.info]
    ].forEach(function (row) {
      var c = asmEl('span', 'asm-chip', row[0] + ': ' + row[1]);
      c.style.borderColor = row[2];
      c.style.color = row[2];
      box.appendChild(c);
    });
    Object.keys(s.impacts || {}).forEach(function (k) {
      box.appendChild(asmEl('span', 'asm-chip', k + ': ' + s.impacts[k]));
    });
    if (s.omitted) box.appendChild(asmEl('span', 'asm-chip', 'omitted: ' + s.omitted));
    var m = graph.metrics || {};
    if (typeof m.max_score === 'number') {
      var top = asmEl('span', 'asm-chip asm-chip--score', 'max score: ' + m.max_score);
      box.appendChild(top);
    }
    if (m.entries) box.appendChild(asmEl('span', 'asm-chip', 'entries: ' + m.entries + ' · weaknesses: ' + (m.weaknesses || 0)));
    return box;
  }

  // ---------------------------------------------------------------- controls

  function asmControls(state) {
    var bar = asmEl('div', 'asm-toolbar');

    var filters = asmEl('div', 'asm-filters');
    filters.setAttribute('role', 'group');
    filters.setAttribute('aria-label', 'Filter by severity');
    SEV_ORDER.forEach(function (sev) {
      var b = asmEl('button', 'asm-filter active', sev);
      b.type = 'button';
      b.setAttribute('data-sev', sev);
      b.setAttribute('aria-pressed', 'true');
      b.style.borderColor = sevColor(sev);
      b.style.color = sevColor(sev);
      b.addEventListener('click', function () {
        if (state.sev[sev]) delete state.sev[sev]; else state.sev[sev] = true;
        b.classList.toggle('active', !!state.sev[sev]);
        b.setAttribute('aria-pressed', state.sev[sev] ? 'true' : 'false');
        asmApplyFilter(state);
      });
      filters.appendChild(b);
    });
    bar.appendChild(filters);

    var search = asmEl('input', 'asm-search');
    search.type = 'search';
    search.placeholder = 'Search weakness, endpoint or impact…';
    search.setAttribute('aria-label', 'Search the attack surface');
    search.addEventListener('input', function () {
      state.query = search.value.trim().toLowerCase();
      asmApplyFilter(state);
    });
    bar.appendChild(search);

    var count = asmEl('span', 'asm-match-count', '');
    count.setAttribute('aria-live', 'polite');
    state.matchCount = count;
    bar.appendChild(count);

    var impacts = Object.keys((state.graph.summary || {}).impacts || {});
    if (impacts.length) {
      var sel = asmEl('select', 'asm-impact');
      sel.setAttribute('aria-label', 'Filter by business impact');
      sel.appendChild(new Option('All impacts', ''));
      impacts.forEach(function (k) { sel.appendChild(new Option(k, k)); });
      sel.addEventListener('change', function () {
        state.impact = sel.value || null;
        asmApplyFilter(state);
      });
      bar.appendChild(sel);
    }

    var zoom = asmEl('div', 'asm-zoom');
    [['−', function () { asmZoom(state, 1 / 1.25); }],
     ['+', function () { asmZoom(state, 1.25); }],
     ['Reset', function () { asmZoom(state, 0, true); }],
     ['SVG', function () { asmDownloadSVG(state); }],
     ['JSON', function () { asmDownloadJSON(state); }]
    ].forEach(function (item) {
      var b = asmEl('button', 'asm-zoom-btn', item[0]);
      b.type = 'button';
      b.title = item[0] === 'SVG' ? 'Download the graph as SVG' : item[0] + ' zoom';
      b.addEventListener('click', item[1]);
      zoom.appendChild(b);
    });
    bar.appendChild(zoom);
    return bar;
  }

  // ------------------------------------------------------------------- graph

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
      delete states[host.id];
      return;
    }
    wrap.classList.remove('hidden');

    var state = {
      graph: graph, host: host, drawer: drawer, wrap: wrap,
      sev: {}, query: '', impact: null, zoom: 1, tx: 0, ty: 0, focus: null,
      pathIdx: 0, currentPaths: [],
      nodeEls: [], edgeEls: [], pathsByWeak: {}, counts: {}
    };
    (graph.paths || []).forEach(function (p) {
      (state.pathsByWeak[p.weakness] = state.pathsByWeak[p.weakness] || []).push(p);
      [p.entry, p.weakness, p.vector, p.impact].forEach(function (id) {
        state.counts[id] = (state.counts[id] || 0) + 1;
      });
    });
    states[host.id] = state;

    host.appendChild(asmSummary(graph));
    host.appendChild(asmControls(state));
    host.appendChild(asmBuildSVG(state));
    asmApplyTransform(state);

    // Filter state starts empty = everything visible.
    asmApplyFilter(state);
  }

  function asmBuildSVG(state) {
    var graph = state.graph;
    var cols = { target: [], entry: [], weakness: [], vector: [], impact: [] };
    (graph.nodes || []).forEach(function (n) { if (cols[n.kind]) cols[n.kind].push(n); });
    var rows = 1;
    Object.keys(cols).forEach(function (k) { rows = Math.max(rows, cols[k].length); });
    var H = rows * ROW + 44;

    var svg = asmSvg('svg', {
      viewBox: '0 0 ' + VW + ' ' + H, 'class': 'asm-svg',
      role: 'img', 'aria-label': 'Attack surface graph: ' + (graph.target || 'target')
    });
    var title = asmSvg('title', {});
    title.textContent = 'Attack surface of ' + (graph.target || 'target') +
      ': ' + (graph.summary && graph.summary.paths || 0) + ' attack paths';
    svg.appendChild(title);

    var vp = asmSvg('g', { 'class': 'asm-viewport' });
    state.viewport = vp;
    state.svg = svg;
    state.height = H;

    [['TARGET', 'target'], ['ENTRY POINT', 'entry'], ['WEAKNESS', 'weakness'],
     ['EXPLOIT VECTOR', 'vector'], ['IMPACT', 'impact']
    ].forEach(function (pair) {
      var t = asmSvg('text', {
        x: COL[pair[1]], y: 14, 'font-size': 9.5, 'letter-spacing': '.08em',
        fill: 'var(--text-muted)', 'font-weight': 700
      });
      t.textContent = pair[0];
      vp.appendChild(t);
    });

    var frag = document.createDocumentFragment();
    var geo = {};

    // Nodes first, then edges underneath them would be nicer, but edges must
    // be appended before nodes to sit behind. Two fragments keep that order.
    var edgeFrag = document.createDocumentFragment();
    Object.keys(cols).forEach(function (kind) {
      cols[kind].forEach(function (n, i) {
        var geoBox = asmNodeBox(state, n, COL[kind], 30 + i * ROW, edgeFrag);
        geo[n.id] = geoBox;
      });
    });
    (graph.edges || []).forEach(function (e) {
      if (geo[e.from] && geo[e.to]) asmEdge(state, e, geo[e.from], geo[e.to], edgeFrag);
    });

    vp.appendChild(edgeFrag);
    Object.keys(cols).forEach(function (kind) {
      cols[kind].forEach(function (n, i) {
        // Node elements were created into a temporary holder in asmNodeBox;
        // move them here in column order.
        if (n.__el) { vp.appendChild(n.__el); delete n.__el; }
      });
    });
    frag.appendChild(vp);
    svg.appendChild(frag);

    asmBindPanZoom(state, svg);
    return svg;
  }

  function asmNodeBox(state, n, x, y, _edgeFrag) {
    var w = COL_W[n.kind] || 160, h = 46;
    var g = asmSvg('g', {
      'class': 'asm-node asm-node--' + n.kind,
      transform: 'translate(' + x + ',' + y + ')',
      'data-node': n.id, 'data-kind': n.kind,
      'data-sev': n.severity || '', 'data-label': n.label
    });
    g.setAttribute('role', n.kind === 'weakness' ? 'button' : 'group');
    if (n.kind === 'weakness') g.setAttribute('tabindex', '0');
    g.setAttribute('aria-label', n.kind + ': ' + n.label + (n.severity ? ' (' + n.severity + ')' : ''));

    var title = asmSvg('title', {});
    title.textContent = n.label + (n.detail ? '\n' + n.detail : '');
    g.appendChild(title);

    g.appendChild(asmSvg('rect', {
      width: w, height: h, rx: 9,
      fill: sevFill(n.severity), stroke: sevColor(n.severity),
      'stroke-width': n.kind === 'weakness' ? 2 : 1.3
    }));

    var maxChars = Math.max(10, Math.floor((w - 40) / 6.3));
    var t = asmSvg('text', { x: 10, y: 18, 'font-size': 11, 'font-weight': 700, fill: 'var(--text-primary)' });
    t.textContent = asmShort(n.label, maxChars);
    g.appendChild(t);

    var k = asmSvg('text', { x: 10, y: 34, 'font-size': 8.5, 'letter-spacing': '.06em', fill: 'var(--text-secondary)' });
    k.textContent = String(n.kind).toUpperCase() + (n.severity ? ' · ' + String(n.severity).toUpperCase() : '');
    g.appendChild(k);

    var count = state.counts[n.id] || 0;
    if (count > 1) {
      var badge = asmSvg('text', { x: w - 10, y: 18, 'font-size': 9, 'text-anchor': 'end', fill: 'var(--text-primary)', 'font-weight': 700 });
      badge.textContent = '×' + count;
      g.appendChild(badge);
    }

    if (n.kind === 'weakness') {
      var open = function () { asmFocus(state, n.id); };
      g.addEventListener('click', function (ev) { ev.stopPropagation(); open(); });
      g.addEventListener('keydown', function (ev) {
        if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); open(); }
      });
    }

    n.__el = g;
    state.nodeEls.push(g);
    return { x: x, y: y, w: w, h: h };
  }

  function asmEdge(state, e, a, b, frag) {
    var x1 = a.x + a.w, y1 = a.y + a.h / 2, x2 = b.x, y2 = b.y + b.h / 2;
    var dx = Math.max(30, (x2 - x1) / 2);
    var p = asmSvg('path', {
      d: 'M' + x1 + ',' + y1 + ' C' + (x1 + dx) + ',' + y1 + ' ' + (x2 - dx) + ',' + y2 + ' ' + x2 + ',' + y2,
      fill: 'none', stroke: 'var(--tint-neutral)', 'stroke-width': 1.4,
      'class': 'asm-edge', 'data-from': e.from, 'data-to': e.to
    });
    frag.appendChild(p);
    state.edgeEls.push(p);
  }

  // ---------------------------------------------------------- pan and zoom

  function asmApplyTransform(state) {
    if (!state.viewport) return;
    state.viewport.setAttribute('transform',
      'translate(' + state.tx + ',' + state.ty + ') scale(' + state.zoom + ')');
  }

  function asmZoom(state, factor, reset) {
    if (reset) { state.zoom = 1; state.tx = 0; state.ty = 0; asmApplyTransform(state); return; }
    var next = Math.min(6, Math.max(0.4, state.zoom * factor));
    var k = next / state.zoom;
    // Keep the graph centre fixed.
    var cx = VW / 2, cy = (state.height || 300) / 2;
    state.tx = cx - (cx - state.tx) * k;
    state.ty = cy - (cy - state.ty) * k;
    state.zoom = next;
    asmApplyTransform(state);
  }

  function asmBindPanZoom(state, svg) {
    var dragging = false, sx = 0, sy = 0, ox = 0, oy = 0, raf = 0;
    var schedule = function () {
      if (raf) return;
      raf = requestAnimationFrame(function () { raf = 0; asmApplyTransform(state); });
    };
    svg.addEventListener('wheel', function (ev) {
      ev.preventDefault();
      var rect = svg.getBoundingClientRect();
      var px = ((ev.clientX - rect.left) / (rect.width || 1)) * VW;
      var py = ((ev.clientY - rect.top) / (rect.height || 1)) * (state.height || 300);
      var factor = ev.deltaY < 0 ? 1.12 : 1 / 1.12;
      var next = Math.min(6, Math.max(0.4, state.zoom * factor));
      var k = next / state.zoom;
      state.tx = px - (px - state.tx) * k;
      state.ty = py - (py - state.ty) * k;
      state.zoom = next;
      schedule();
    }, { passive: false });

    svg.addEventListener('pointerdown', function (ev) {
      if (ev.target.closest && ev.target.closest('.asm-node--weakness')) return;
      dragging = true;
      sx = ev.clientX; sy = ev.clientY; ox = state.tx; oy = state.ty;
      svg.classList.add('asm-panning');
      try { svg.setPointerCapture(ev.pointerId); } catch (_) {}
    });
    svg.addEventListener('pointermove', function (ev) {
      if (!dragging) return;
      // Convert screen pixels to viewBox units.
      var rect = svg.getBoundingClientRect();
      var fx = VW / (rect.width || 1), fy = (state.height || 300) / (rect.height || 1);
      state.tx = ox + (ev.clientX - sx) * fx;
      state.ty = oy + (ev.clientY - sy) * fy;
      schedule();
    });
    var end = function () {
      if (!dragging) return;
      dragging = false;
      svg.classList.remove('asm-panning');
    };
    svg.addEventListener('pointerup', end);
    svg.addEventListener('pointercancel', end);
    svg.addEventListener('dblclick', function () { asmZoom(state, 0, true); });
  }

  // ------------------------------------------------------------- filtering

  function asmApplyFilter(state) {
    var anySev = Object.keys(state.sev).length > 0;
    var q = state.query;
    var imp = state.impact;
    var dimNodes = {};

    // An impact filter keeps only the chains that end at that business impact.
    var impactAllowed = null;
    if (imp) {
      impactAllowed = {};
      var impactLabel = {};
      (state.graph.nodes || []).forEach(function (n) { impactLabel[n.id] = n.label; });
      (state.graph.paths || []).forEach(function (p) {
        if (impactLabel[p.impact] !== imp) return;
        [p.entry, p.weakness, p.vector, p.impact].forEach(function (id) { impactAllowed[id] = true; });
      });
    }

    // A search keeps the matching nodes and every node on a chain that
    // contains a match, so a hit is never shown without its path.
    var queryAllowed = null;
    var matches = 0;
    if (q) {
      var matchSet = {};
      state.nodeEls.forEach(function (el) {
        var id = el.getAttribute('data-node');
        if (el.getAttribute('data-kind') === 'target') return;
        if ((el.getAttribute('data-label') || '').toLowerCase().indexOf(q) >= 0) matchSet[id] = true;
      });
      matches = Object.keys(matchSet).length;
      queryAllowed = {};
      (state.graph.paths || []).forEach(function (p) {
        var ids = [p.entry, p.weakness, p.vector, p.impact];
        if (ids.some(function (id) { return matchSet[id]; })) {
          ids.forEach(function (id) { queryAllowed[id] = true; });
        }
      });
    }

    state.nodeEls.forEach(function (el) {
      var id = el.getAttribute('data-node');
      var kind = el.getAttribute('data-kind');
      var sev = el.getAttribute('data-sev') || '';
      var hide = false;
      if (anySev && sev && !state.sev[sev]) hide = true;
      if (impactAllowed && kind !== 'target' && !impactAllowed[id]) hide = true;
      if (queryAllowed && kind !== 'target' && !queryAllowed[id]) hide = true;
      if (hide) dimNodes[id] = true;
    });
    state.nodeEls.forEach(function (el) {
      el.classList.toggle('asm-dim', !!dimNodes[el.getAttribute('data-node')]);
    });
    state.edgeEls.forEach(function (el) {
      var hide = dimNodes[el.getAttribute('data-from')] || dimNodes[el.getAttribute('data-to')];
      el.classList.toggle('asm-dim', !!hide);
    });
    if (state.matchCount) {
      state.matchCount.textContent = q ? matches + ' match' + (matches === 1 ? '' : 'es') : '';
    }
  }

  // ------------------------------------------------------------- focus mode

  function asmFocus(state, weakId) {
    state.focus = weakId;
    state.pathIdx = 0;
    var hot = {};
    var paths = state.pathsByWeak[weakId] || [];
    state.currentPaths = paths;
    paths.forEach(function (p) {
      [p.entry, p.weakness, p.vector, p.impact].forEach(function (id) { hot[id] = true; });
    });
    state.nodeEls.forEach(function (el) {
      var id = el.getAttribute('data-node');
      el.classList.toggle('asm-hot', !!hot[id]);
      el.classList.toggle('asm-focus-dim', !hot[id]);
    });
    state.edgeEls.forEach(function (el) {
      var on = hot[el.getAttribute('data-from')] && hot[el.getAttribute('data-to')];
      el.classList.toggle('asm-hot', !!on);
      el.classList.toggle('asm-focus-dim', !on);
    });
    if (paths.length) asmOpenDrawer(state, paths[0], paths);
  }

  function asmClearFocus(state) {
    state.focus = null;
    state.nodeEls.forEach(function (el) { el.classList.remove('asm-hot', 'asm-focus-dim'); });
    state.edgeEls.forEach(function (el) { el.classList.remove('asm-hot', 'asm-focus-dim'); });
    if (state.drawer) { state.drawer.classList.add('hidden'); state.drawer.textContent = ''; }
  }

  // ---------------------------------------------------------------- drawer

  function asmPre(label, text, cls) {
    var box = asmEl('div', 'asm-poc-block ' + (cls || ''));
    box.appendChild(asmEl('div', 'asm-poc-label', label));
    box.appendChild(asmEl('pre', 'asm-poc-pre', text || '—'));
    return box;
  }

  function asmCopyBtn(label, value) {
    var b = asmEl('button', 'btn btn-ghost btn-sm', label);
    b.type = 'button';
    b.addEventListener('click', function () {
      asmCopy(value, function () {
        b.textContent = 'Copied';
        setTimeout(function () { b.textContent = label; }, 1400);
      });
    });
    return b;
  }

  function asmChip(label, value, cls) {
    var c = asmEl('span', 'asm-detail-chip ' + (cls || ''), label + ': ' + value);
    return c;
  }

  function asmShowPath(state, idx) {
    var paths = state.currentPaths || [];
    if (!paths.length) return;
    if (idx < 0) idx = paths.length - 1;
    if (idx >= paths.length) idx = 0;
    asmOpenDrawer(state, paths[idx], paths);
  }

  function asmOpenDrawer(state, path, paths) {
    var drawer = state.drawer;
    if (!drawer || !path) return;
    paths = paths || state.currentPaths || [];
    var idx = paths.indexOf(path);
    state.pathIdx = idx >= 0 ? idx : 0;
    drawer.textContent = '';
    drawer.classList.remove('hidden');
    drawer.setAttribute('role', 'dialog');
    drawer.setAttribute('aria-label', 'Safe PoC inspector');

    var head = asmEl('div', 'asm-drawer-head');
    var title = asmEl('div', 'asm-drawer-title', path.poc.title);
    title.style.borderColor = sevColor(path.severity);
    head.appendChild(title);
    var sev = asmEl('span', 'asm-sev', String(path.severity).toUpperCase());
    sev.style.color = sevColor(path.severity);
    head.appendChild(sev);

    var close = asmEl('button', 'asm-close', '×');
    close.type = 'button';
    close.setAttribute('aria-label', 'Close PoC inspector (Escape)');
    close.addEventListener('click', function () { asmClearFocus(state); });
    head.appendChild(close);
    drawer.appendChild(head);

    var details = asmEl('div', 'asm-detail-chips');
    if (typeof path.score === 'number') {
      details.appendChild(asmChip('score', path.score.toFixed(1) + '/10', 'asm-detail-chip--score'));
    }
    if (path.confidence) details.appendChild(asmChip('confidence', path.confidence));
    if (path.owasp) details.appendChild(asmChip('OWASP', path.owasp));
    if (path.attack_tactic) details.appendChild(asmChip('ATT&CK', path.attack_tactic));
    if (path.attack_technique) details.appendChild(asmChip('technique', path.attack_technique));
    if (path.cwe) details.appendChild(asmChip('CWE', path.cwe));
    if (details.childNodes.length) drawer.appendChild(details);

    var impactLabel = '';
    (state.graph.nodes || []).forEach(function (n) {
      if (n.id === path.impact) impactLabel = n.label;
      if (n.id === path.vector) impactLabel = n.label + ' → ' + impactLabel;
    });
    var meta = asmEl('div', 'asm-drawer-meta',
      (path.poc.captured ? 'Captured exchange' : 'Reconstructed request') +
      (path.poc.sanitized ? ' · sanitized' : '') +
      (path.poc.finding_id ? ' · ' + path.poc.finding_id : '') +
      (paths.length > 1 ? ' · ' + paths.length + ' paths on this weakness' : ''));
    drawer.appendChild(meta);
    if (impactLabel) drawer.appendChild(asmEl('div', 'asm-drawer-chain', impactLabel));

    if (path.poc.state_changing) {
      drawer.appendChild(asmEl('p', 'asm-warn', 'State-changing request: run it only against a test target you own.'));
    }
    if (path.poc.replayable === false) {
      drawer.appendChild(asmEl('p', 'asm-note', 'Not replayable as printed: credentials were redacted or dropped from the cURL. Add your own session.'));
    }

    if (paths.length > 1) {
      var nav = asmEl('div', 'asm-drawer-nav');
      var prev = asmEl('button', 'btn btn-ghost btn-sm', '‹ Prev');
      prev.type = 'button';
      prev.setAttribute('aria-label', 'Previous path on this weakness');
      prev.addEventListener('click', function () { asmShowPath(state, state.pathIdx - 1); });
      var counter = asmEl('span', 'asm-drawer-count', (state.pathIdx + 1) + ' / ' + paths.length);
      var next = asmEl('button', 'btn btn-ghost btn-sm', 'Next ›');
      next.type = 'button';
      next.setAttribute('aria-label', 'Next path on this weakness');
      next.addEventListener('click', function () { asmShowPath(state, state.pathIdx + 1); });
      nav.appendChild(prev);
      nav.appendChild(counter);
      nav.appendChild(next);
      drawer.appendChild(nav);
    }

    var actions = asmEl('div', 'asm-drawer-actions');
    actions.appendChild(asmCopyBtn('Copy cURL PoC', path.poc.curl));
    actions.appendChild(asmCopyBtn('Copy request', path.poc.request));
    actions.appendChild(asmCopyBtn('Copy response', path.poc.response));
    drawer.appendChild(actions);

    drawer.appendChild(asmPre('HTTP request (sanitized)', path.poc.request));
    drawer.appendChild(asmPre('Observed response / evidence (sanitized)', path.poc.response));
    drawer.appendChild(asmPre('Reproduce with cURL', path.poc.curl, 'asm-poc-curl'));
    if (path.poc.note) drawer.appendChild(asmEl('p', 'asm-note', path.poc.note));

    try { close.focus({ preventScroll: true }); } catch (_) { close.focus(); }
  }

  // ---------------------------------------------------------------- export

  function asmSaveFile(name, type, data) {
    var blob = new Blob([data], { type: type });
    var a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = name;
    document.body.appendChild(a);
    a.click();
    setTimeout(function () { URL.revokeObjectURL(a.href); a.remove(); }, 0);
  }

  function asmDownloadSVG(state) {
    if (!state.svg) return;
    var data = '<?xml version="1.0" encoding="UTF-8"?>\n' + new XMLSerializer().serializeToString(state.svg);
    asmSaveFile('attack-surface.svg', 'image/svg+xml', data);
  }

  function asmDownloadJSON(state) {
    if (!state.graph) return;
    asmSaveFile('attack-surface.json', 'application/json', JSON.stringify(state.graph, null, 2));
  }

  // Escape closes the inspector; while it is open, arrow keys (or [ ]) walk
  // the paths of the focused weakness without leaving the drawer.
  document.addEventListener('keydown', function (ev) {
    Object.keys(states).forEach(function (k) {
      var st = states[k];
      if (!st.focus) return;
      if (ev.key === 'Escape') { asmClearFocus(st); return; }
      if (!st.drawer || st.drawer.classList.contains('hidden')) return;
      if (!st.drawer.contains(document.activeElement)) return;
      if (ev.key === 'ArrowLeft' || ev.key === '[') { ev.preventDefault(); asmShowPath(st, st.pathIdx - 1); }
      else if (ev.key === 'ArrowRight' || ev.key === ']') { ev.preventDefault(); asmShowPath(st, st.pathIdx + 1); }
    });
  });


  // Expand mode: the whole graph card goes full-screen over a blurred
  // backdrop. Distinct from node-level chain focus (asmFocus) above; Esc,
  // the pill again, or a backdrop click exits.
  function asmToggleExpand(wrap) {
    if (!wrap || !wrap.classList) return;
    // Portal to <body> while expanded: an ancestor transform would otherwise
    // become the containing block for position:fixed and stretch the card to
    // full page height instead of the viewport.
    if (!wrap.classList.contains('asm--expanded')) {
      wrap.__expandHome = { parent: wrap.parentNode, next: wrap.nextSibling };
      if (document.body) document.body.appendChild(wrap);
    }
    var on = wrap.classList.toggle('asm--expanded');
    var btn = wrap.querySelector ? wrap.querySelector('[data-graph-expand]') : null;
    if (btn && btn.setAttribute) btn.setAttribute('aria-pressed', String(on));
    var any = document.querySelector('.asm--expanded');
    if (document.body && document.body.classList) document.body.classList.toggle('asm-expand-open', !!any);
    if (!on && wrap.__expandHome && wrap.__expandHome.parent) {
      var home = wrap.__expandHome;
      wrap.__expandHome = null;
      if (home.next && home.next.parentNode === home.parent) home.parent.insertBefore(wrap, home.next);
      else home.parent.appendChild(wrap);
    }
    if (on) wrap.scrollTop = 0;
  }

  try {
    document.addEventListener('click', function (ev) {
      var t = ev && ev.target;
      if (!t || !t.closest) return;
      var btn = t.closest('[data-graph-expand]');
      if (btn) {
        ev.preventDefault();
        asmToggleExpand(document.getElementById(btn.getAttribute('data-graph-expand')));
        return;
      }
      if (t.classList && t.classList.contains('asm') && t.classList.contains('asm--expanded')) {
        asmToggleExpand(t);
      }
    });
    document.addEventListener('keydown', function (ev) {
      if (!ev || ev.key !== 'Escape') return;
      Array.prototype.forEach.call(document.querySelectorAll('.asm--expanded') || [], function (w) { asmToggleExpand(w); });
    });
  } catch (e) { /* decorative */ }

  window.__siftRenderAttackSurface = asmRender;
})();
