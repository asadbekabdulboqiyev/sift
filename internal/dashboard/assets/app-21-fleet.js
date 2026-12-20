/* ==========================================================================
   app-21-fleet.js - part 21 of 21 of the dashboard bundle.

   The Bank Microservice Fleet matrix: GET /api/fleet/status renders the
   five-service posture table and POST /api/fleet/audit runs the bounded
   read-only audit. Badges restate their colour in words, and unknown values
   stay "-" - the console never invents a pass.
   ========================================================================== */

(function () {
  'use strict';

  // Bank Microservice Fleet matrix: GET /api/fleet/status renders the rows,
  // the button POSTs /api/fleet/audit (one bounded read-only GET per service)
  // and then reloads the posture. Unknown values stay "-".

  var rows = document.getElementById('fleetRows');
  if (!rows) return;
  var out = document.getElementById('fleetOut');
  var btn = document.getElementById('btnFleetAudit');

  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }

  function gradeClass(g) {
    if (!g || g === '-') return 'none';
    if (g === 'F') return 'f';
    if (g === 'C' || g === 'D') return 'c';
    return 'a';
  }

  function badge(cls, value, state) {
    return '<span class="' + cls + ' ' + esc(state) + '">' + esc(value || '-') + '</span>';
  }

  function render(data) {
    var svcs = (data && data.services) || [];
    if (!svcs.length) {
      rows.innerHTML = '<tr><td colspan="5" class="fleet-empty">No services registered.</td></tr>';
      return;
    }
    rows.innerHTML = svcs.map(function (s) {
      var kind = String(s.kind || '').toUpperCase();
      if (s.endpoint) kind += ' · ' + s.endpoint;
      if (s.tls) kind += ' · ' + s.tls;
      if (s.headers) kind += ' · ' + s.headers;
      return '<tr data-service="' + esc(s.id) + '">' +
        '<td><div class="fleet-svc"><span class="fleet-name">' + esc(s.name) + '</span>' +
          '<span class="fleet-kind">' + esc(kind) + '</span></div></td>' +
        '<td>' + badge('fleet-grade', s.grade, gradeClass(s.grade)) + '</td>' +
        '<td class="fleet-mono">' + esc(s.shield || '-') + '</td>' +
        '<td>' + badge('fleet-dlp', s.dlp, String(s.dlp || '').toLowerCase()) + '</td>' +
        '<td>' + badge('fleet-status', s.status, String(s.status || '').toLowerCase()) + '</td>' +
        '</tr>';
    }).join('');
  }

  function load() {
    return fetch('/api/fleet/status', { cache: 'no-store', credentials: 'same-origin' })
      .then(function (r) { if (!r.ok) throw new Error('http ' + r.status); return r.json(); })
      .then(function (data) {
        render(data);
        // The topology graph redraws from the same snapshot: one fetch, two views.
        document.dispatchEvent(new CustomEvent('sift:fleet', { detail: data }));
        return data;
      })
      .catch(function () {
        rows.innerHTML = '<tr><td colspan="5" class="fleet-empty">Fleet registry unavailable.</td></tr>';
      });
  }

  if (btn) {
    btn.addEventListener('click', function () {
      if (btn.disabled) return;
      btn.disabled = true;
      if (out) out.textContent = 'Auditing the fleet: one read-only GET per configured service…';
      fetch('/api/fleet/audit', { method: 'POST', headers: { 'Accept': 'application/json' }, credentials: 'same-origin' })
        .then(function (r) { if (!r.ok) throw new Error('http ' + r.status); return r.json(); })
        .then(function (d) {
          var a = (d && d.audit) || {};
          if (out) out.textContent = 'Audit complete: ' + (a.audited || 0) + ' audited, ' + (a.skipped || 0) + ' unconfigured service(s).';
          return load();
        })
        .catch(function (e) {
          if (out) out.textContent = 'Fleet audit failed: ' + e.message;
        })
        .then(function () { btn.disabled = false; });
    });
  }

  load();
})();

/* ==========================================================================
   Bank Service Topology & Attack Graph

   A pure-SVG diagram of External/Mirrored traffic -> Gluttony Shield gateway
   -> the five bank microservices + the WebSocket stream. Node health is
   evidence only:
     - /api/fleet/status  per-service grade/status/DLP posture
     - /api/shield/status gateway running/mode/counters
     - the sealed BAS kill-chain report (dispatched as "sift:bas")
   A node with no evidence stays neutral and never renders as a pass.

   Clicking (or Enter/Space on) a node opens the inspector drawer: evidence,
   the auto-generated virtual patch (Shield / Envoy) and code remediation
   tabs (Go / Java / Node / Python / Nginx) served by /api/remediate.
   ========================================================================== */
(function () {
  'use strict';

  var svg = document.getElementById('topoSvg');
  if (!svg) return;
  var NS = 'http://www.w3.org/2000/svg';
  var edgesG = document.getElementById('topoEdges');
  var nodesG = document.getElementById('topoNodes');
  var body = document.getElementById('topoBody');
  var inspector = document.getElementById('topoInspector');
  var out = document.getElementById('topoOut');
  var inspKicker = document.getElementById('topoInspKicker');
  var inspTitle = document.getElementById('topoInspTitle');
  var inspStatus = document.getElementById('topoInspStatus');
  var inspEvidence = document.getElementById('topoInspEvidence');
  var virtualTabs = document.getElementById('topoVirtualTabs');
  var virtualCode = document.getElementById('topoVirtualCode');
  var codeTabs = document.getElementById('topoCodeTabs');
  var codeCode = document.getElementById('topoCode');
  var closeBtn = document.getElementById('topoInspClose');

  var state = { fleet: null, shield: null, bas: {}, selected: null, cache: {} };

  var SERVICES = { oauth2: 'auth', iso8583: 'card', graphql: 'gql', payments: 'pay', fapi: 'fapi' };
  var NODES = [
    { id: 'ext', name: 'External / Mirrored Traffic', meta: 'ingress', x: 12, y: 180, w: 180, h: 56 },
    { id: 'shield', name: 'Gluttony Shield Gateway', meta: 'inline / mirror', x: 222, y: 166, w: 180, h: 84 },
    { id: 'auth', name: 'Auth & OAuth2 Gateway', meta: 'oauth2', x: 442, y: 10, w: 250, h: 46 },
    { id: 'card', name: 'Card Processing ISO-8583', meta: 'iso8583', x: 442, y: 74, w: 250, h: 46 },
    { id: 'gql', name: 'Mobile GraphQL API', meta: 'graphql', x: 442, y: 138, w: 250, h: 46 },
    { id: 'pay', name: 'Transfers & Payments', meta: 'payments', x: 442, y: 202, w: 250, h: 46 },
    { id: 'fapi', name: 'Open Banking FAPI', meta: 'fapi', x: 442, y: 266, w: 250, h: 46 },
    { id: 'ws', name: 'WebSocket Stream', meta: 'rfc 6455', x: 442, y: 330, w: 250, h: 46 }
  ];
  var QUERY = {
    ext: 'missing security headers ingress rate limit',
    shield: 'shield injection rate limit policy',
    auth: 'BOLA IDOR authorization bypass',
    card: 'PCI-DSS PAN cardholder data leak',
    gql: 'GraphQL batching alias overloading',
    pay: 'double-spend race transfer',
    fapi: 'JWT FAPI PKCE alg none',
    ws: 'WebSocket CSWSH unauthorized access token binding'
  };
  var LABELS = { shield: 'Shield', nginx: 'Nginx', envoy: 'Envoy', go: 'Go', java: 'Java', node: 'Node', python: 'Python' };

  function nodeById(id) {
    for (var i = 0; i < NODES.length; i++) if (NODES[i].id === id) return NODES[i];
    return null;
  }

  function findService(id) {
    var svcs = (state.fleet && state.fleet.services) || [];
    for (var i = 0; i < svcs.length; i++) {
      if (SERVICES[String(svcs[i].kind || '')] === id) return svcs[i];
    }
    return null;
  }

  function basFindings(id) { return state.bas[id] || []; }

  function health(id) {
    if (basFindings(id).length) return 'crit';
    var st = state.shield || {};
    if (id === 'ext') return st.running ? 'shielded' : 'pass';
    if (id === 'shield') return st.running ? 'shielded' : 'warn';
    if (id === 'ws') return st.running ? 'shielded' : 'warn';
    var svc = findService(id);
    if (!svc) return 'warn';
    if (String(svc.dlp || '').toUpperCase() === 'FINDINGS') return 'crit';
    if (String(svc.status || '').toUpperCase() === 'READY') return 'pass';
    // DEGRADED or UNCONFIGURED: needs attention, never a pass.
    return 'warn';
  }

  function nodeMeta(n) {
    if (n.id === 'ext') return 'ingress';
    if (n.id === 'shield') {
      var st = state.shield || {};
      return (st.mode || 'inline') + ' · ' + (st.running ? 'running' : 'standby');
    }
    if (n.id === 'ws') return 'rfc 6455';
    var svc = findService(n.id);
    return svc ? ((svc.grade || '-') + ' · ' + (svc.status || '-')) : n.meta;
  }

  function el(name, attrs, text) {
    var e = document.createElementNS(NS, name);
    if (attrs) {
      for (var k in attrs) {
        if (Object.prototype.hasOwnProperty.call(attrs, k)) e.setAttribute(k, attrs[k]);
      }
    }
    if (text !== undefined && text !== null) e.textContent = text;
    return e;
  }

  function render() {
    if (!edgesG || !nodesG) return;
    while (edgesG.firstChild) edgesG.removeChild(edgesG.firstChild);
    while (nodesG.firstChild) nodesG.removeChild(nodesG.firstChild);

    var shieldDef = nodeById('shield');
    var shieldMid = shieldDef.y + shieldDef.h / 2;
    edgesG.appendChild(el('path', {
      d: 'M192,' + (180 + 28) + ' L' + shieldDef.x + ',' + shieldMid,
      'class': 'topo-edge ' + health('shield')
    }));
    NODES.slice(2).forEach(function (n) {
      var mid = n.y + n.h / 2;
      edgesG.appendChild(el('path', {
        d: 'M' + (shieldDef.x + shieldDef.w) + ',' + shieldMid +
           ' C' + (shieldDef.x + shieldDef.w + 20) + ',' + shieldMid +
           ' ' + (n.x - 20) + ',' + mid + ' ' + n.x + ',' + mid,
        'class': 'topo-edge ' + health(n.id)
      }));
    });

    NODES.forEach(function (n) {
      var h = health(n.id);
      var g = el('g', {
        'class': 'topo-node ' + h + (state.selected === n.id ? ' selected' : ''),
        'data-node': n.id,
        tabindex: '0',
        role: 'button',
        'aria-label': n.name + ': ' + h.toUpperCase()
      });
      g.appendChild(el('rect', { x: n.x, y: n.y, width: n.w, height: n.h, rx: 10 }));
      g.appendChild(el('circle', { cx: n.x + 16, cy: n.y + (n.h >= 60 ? 26 : n.h / 2), r: 4, 'class': 'topo-dot' }));
      g.appendChild(el('text', { x: n.x + 30, y: n.y + (n.h >= 60 ? 24 : 19), 'class': 'topo-name' }, n.name));
      g.appendChild(el('text', { x: n.x + 30, y: n.y + (n.h >= 60 ? 40 : 33), 'class': 'topo-meta' }, nodeMeta(n)));
      if (n.id === 'shield') {
        var st = state.shield || {};
        g.appendChild(el('text', { x: n.x + 30, y: n.y + 56, 'class': 'topo-meta' },
          'policies ' + (st.active_policies == null ? '-' : st.active_policies) + ' · blocked ' + (st.threats_blocked || 0)));
      }
      g.addEventListener('click', function () { select(n.id); });
      g.addEventListener('keydown', function (ev) {
        if (ev.key === 'Enter' || ev.key === ' ' || ev.key === 'Spacebar') {
          ev.preventDefault();
          select(n.id);
        }
      });
      nodesG.appendChild(g);
    });

    if (out) {
      var missing = 0;
      if (!state.fleet) missing++;
      if (!state.shield) missing++;
      out.textContent = missing
        ? 'Live feed partially unavailable: nodes without evidence stay neutral.'
        : 'Live: fleet posture, shield counters and the sealed BAS kill-chain.';
    }
  }

  function evidence(id) {
    var ev = [];
    if (id === 'ext') {
      ev.push('Ingress: external and mirrored traffic.');
      ev.push('Shield mode: ' + ((state.shield && state.shield.mode) || '-'));
    } else if (id === 'shield') {
      var st = state.shield || {};
      ev.push('Running: ' + (st.running ? 'yes' : 'no'));
      ev.push('Mode: ' + (st.mode || '-'));
      ev.push('Active policies: ' + (st.active_policies == null ? '-' : st.active_policies));
      ev.push('Requests inspected: ' + (st.requests_inspected || 0));
      ev.push('Threats blocked: ' + (st.threats_blocked || 0));
      ev.push('DLP redactions: ' + (st.dlp_redactions || 0));
    } else if (id === 'ws') {
      ev.push('RFC 6455 real-time stream behind the gateway.');
      ev.push('Frame checks: sift pentest --test-ws (CSWSH, unauth frames, injection, burst).');
    } else {
      var s = findService(id);
      if (!s) {
        ev.push('Service not registered in fleet.json.');
      } else {
        ev.push('Name: ' + (s.name || '-'));
        ev.push('Endpoint: ' + (s.endpoint || '-'));
        ev.push('Assurance grade: ' + (s.grade || '-'));
        ev.push('Shield policy: ' + (s.shield || '-'));
        ev.push('DLP: ' + (s.dlp || '-'));
        ev.push('Status: ' + (s.status || '-'));
        if (s.evidence) ev.push(s.evidence);
      }
    }
    basFindings(id).forEach(function (f) { ev.push('BAS: ' + f); });
    return ev;
  }

  function select(id) {
    state.selected = id;
    var n = nodeById(id);
    inspector.hidden = false;
    body.classList.add('inspecting');
    inspKicker.textContent = id === 'ext' ? 'Ingress' : (id === 'shield' ? 'Gateway' : (id === 'ws' ? 'Stream' : 'Bank service'));
    inspTitle.textContent = n ? n.name : id;
    var h = health(id);
    inspStatus.textContent = h.toUpperCase();
    inspStatus.className = 'topo-insp-status ' + h;
    inspEvidence.innerHTML = '';
    evidence(id).forEach(function (line) {
      var li = document.createElement('li');
      li.textContent = line;
      inspEvidence.appendChild(li);
    });
    Array.prototype.forEach.call(document.querySelectorAll('.topo-node'), function (g) {
      g.classList.toggle('selected', g.getAttribute('data-node') === id);
    });
    loadRemediation(id);
  }

  function closeInspector() {
    state.selected = null;
    inspector.hidden = true;
    body.classList.remove('inspecting');
    Array.prototype.forEach.call(document.querySelectorAll('.topo-node'), function (g) {
      g.classList.remove('selected');
    });
  }

  function loadRemediation(id) {
    var q = QUERY[id] || id;
    var findings = basFindings(id);
    if (findings.length) q += ' ' + findings.join(' ');
    if (Object.prototype.hasOwnProperty.call(state.cache, q)) {
      applyPlaybook(state.cache[q]);
      return;
    }
    virtualTabs.innerHTML = '';
    codeTabs.innerHTML = '';
    virtualCode.textContent = 'Generating…';
    codeCode.textContent = 'Generating…';
    fetch('/api/remediate?q=' + encodeURIComponent(q), { cache: 'no-store', credentials: 'same-origin' })
      .then(function (r) { if (!r.ok) throw new Error('http ' + r.status); return r.json(); })
      .then(function (d) {
        var pb = (d && d.playbooks && d.playbooks[0]) || null;
        state.cache[q] = pb;
        if (state.selected === id) applyPlaybook(pb);
      })
      .catch(function () {
        if (state.selected !== id) return;
        virtualCode.textContent = 'Remediation endpoint unavailable.';
        codeCode.textContent = 'Remediation endpoint unavailable.';
      });
  }

  function applyPlaybook(pb) {
    if (!pb) {
      virtualTabs.innerHTML = '';
      codeTabs.innerHTML = '';
      virtualCode.textContent = 'No remediation playbook matched this node.';
      codeCode.textContent = 'No remediation playbook matched this node.';
      return;
    }
    var virtuals = (pb.virtual || []).filter(function (a) { return a.lang === 'shield' || a.lang === 'envoy'; });
    var nginx = (pb.virtual || []).filter(function (a) { return a.lang === 'nginx'; })[0];
    var codes = (pb.code || []).slice();
    if (nginx) codes.push(nginx);
    renderTabs(virtualTabs, virtuals, virtualCode);
    renderTabs(codeTabs, codes, codeCode);
  }

  function renderTabs(container, items, pre) {
    container.innerHTML = '';
    if (!items.length) {
      pre.textContent = 'Not available.';
      return;
    }
    items.forEach(function (a, i) {
      var b = document.createElement('button');
      b.type = 'button';
      b.className = 'topo-tab' + (i === 0 ? ' active' : '');
      b.textContent = LABELS[a.lang] || a.lang;
      b.setAttribute('aria-pressed', i === 0 ? 'true' : 'false');
      b.addEventListener('click', function () {
        Array.prototype.forEach.call(container.children, function (c) {
          c.classList.remove('active');
          c.setAttribute('aria-pressed', 'false');
        });
        b.classList.add('active');
        b.setAttribute('aria-pressed', 'true');
        pre.textContent = a.code;
      });
      container.appendChild(b);
    });
    pre.textContent = items[0].code;
  }

  function basNode(t) {
    if (/websocket|\bws\b/.test(t)) return 'ws';
    if (/graphql/.test(t)) return 'gql';
    if (/card|iso.?8583|\bpan\b|pinfl/.test(t)) return 'card';
    if (/transfer|payment|race|spend|double/.test(t)) return 'pay';
    if (/fapi|jwt|token|oauth|pkce/.test(t)) return 'fapi';
    if (/login|auth|credential|bola|idor|privilege/.test(t)) return 'auth';
    if (/shield|rate.?limit|blocked/.test(t)) return 'shield';
    return '';
  }

  function absorbBAS(rep) {
    if (!rep || !rep.findings || !rep.findings.length) return;
    var map = {};
    rep.findings.forEach(function (f) {
      var mitre = f.mitre || {};
      var text = String(f.title || '') + ' ' + String(f.detail || '') + ' ' + String(mitre.tactic || '') + ' ' + String(mitre.technique || '');
      var id = basNode(text.toLowerCase());
      if (!id) return;
      map[id] = map[id] || [];
      map[id].push((f.severity ? String(f.severity).toUpperCase() + ': ' : '') + (f.title || 'finding'));
    });
    state.bas = map;
    render();
    if (state.selected) select(state.selected);
  }

  document.addEventListener('sift:fleet', function (ev) { state.fleet = ev.detail; render(); });
  document.addEventListener('sift:bas', function (ev) { absorbBAS(ev.detail); });
  if (closeBtn) closeBtn.addEventListener('click', closeInspector);
  document.addEventListener('keydown', function (ev) {
    if (ev.key === 'Escape' && state.selected) closeInspector();
  });

  function fetchJSON(path) {
    return fetch(path, { cache: 'no-store', credentials: 'same-origin' }).then(function (r) {
      if (!r.ok) throw new Error('http ' + r.status);
      return r.json();
    });
  }

  fetchJSON('/api/fleet/status').then(function (d) { state.fleet = d; render(); }).catch(function () { render(); });
  fetchJSON('/api/shield/status').then(function (d) { state.shield = d; render(); }).catch(function () { render(); });
  render();
})();
