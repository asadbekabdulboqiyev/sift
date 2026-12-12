/* ==========================================================================
   app-10a-crawl.js - part 10a of 16 of the dashboard bundle.

   CRAWLER (katana-like site spider) panel

   Split out of app-10-scanners.js to keep each bundle part under the
   reviewable-size ceiling. Concatenated in name order into /app.js, so it
   shares one global scope with the rest of the bundle.
   ========================================================================== */

/* ---- Crawler (katana-like site spider) ---- */
var _crawlForm     = document.getElementById('crawlForm');
var _crawlBtn      = document.getElementById('btnCrawlRun');
var _crawlStatus   = document.getElementById('crawlStatus');
var _crawlResults  = document.getElementById('crawlResults');
var _crawlBody     = document.getElementById('crawlBody');
var _crawlMeta     = document.getElementById('crawlMeta');
var _crawlGate     = document.getElementById('crawlGate');
var _crawlNotes    = document.getElementById('crawlNotes');

(function wireCrawlFilters() {
  var box = document.getElementById('crawlFilters');
  if (!box) return;
  box.addEventListener('click', function(ev) {
    var btn = ev.target && ev.target.closest ? ev.target.closest('[data-crawl-filter]') : null;
    if (!btn) return;
    _crawlFilter = btn.getAttribute('data-crawl-filter') || 'all';
    Array.prototype.forEach.call(box.querySelectorAll('[data-crawl-filter]'), function(b) {
      var on = b === btn;
      b.classList.toggle('is-active', on);
      b.setAttribute('aria-pressed', on ? 'true' : 'false');
    });
    crawlRenderRows();
  });
})();

function crawlClear(node) { while (node && node.firstChild) node.removeChild(node.firstChild); }

// The crawl table is filterable: a discovered endpoint is only interesting
// once you can ask which ones answered 200, which look hidden, which are forms
// or which carry parameters. The filter re-renders from the last result, so it
// never re-requests anything.
var _crawlLast = null;
var _crawlFilter = 'all';

function crawlMatches(ep) {
  switch (_crawlFilter) {
    case 'ok': return ep.status === 200;
    case 'hidden': return !!ep.hidden;
    case 'form': return ep.kind === 'form';
    case 'params': return !!(ep.params && ep.params.length);
    default: return true;
  }
}

function crawlRenderRows() {
  if (!_crawlBody || !_crawlLast) return;
  crawlClear(_crawlBody);
  var all = _crawlLast.discovered || [];
  var shown = 0;
  all.forEach(function(ep) {
    if (!crawlMatches(ep)) return;
    shown++;
    crawlAddRow(ep);
  });
  if (!shown) {
    var tr = document.createElement('tr');
    var td = document.createElement('td');
    td.colSpan = 6;
    td.className = 'crawl-empty';
    td.textContent = all.length ? 'No endpoint matches this filter (' + all.length + ' discovered).' : 'No endpoints discovered.';
    tr.appendChild(td);
    _crawlBody.appendChild(tr);
  }
  var count = document.getElementById('crawlFilterCount');
  if (count) count.textContent = shown + ' / ' + all.length + ' shown';
}

function crawlStatusSet(msg, cls) {
  if (!_crawlStatus) return;
  _crawlStatus.textContent = msg || '';
  _crawlStatus.className = 'crawl-status' + (cls ? ' ' + cls : '');
}

function crawlAddRow(ep) {
  var tr = document.createElement('tr');

  var tdUrl = document.createElement('td');
  tdUrl.className = 'crawl-url';
  tdUrl.textContent = ep.url || '';
  if (ep.hidden) {
    var tag = document.createElement('span');
    tag.className = 'crawl-hidden-tag';
    tag.textContent = 'hidden';
    tdUrl.appendChild(tag);
  }

  var tdMethod = document.createElement('td');
  tdMethod.className = 'crawl-method';
  tdMethod.textContent = ep.method || '';

  // Status is the real HTTP status when the crawler fetched this URL itself;
  // a dash means "discovered, never fetched" (forms, or past the page cap).
  var tdStatus = document.createElement('td');
  tdStatus.className = 'crawl-status-cell';
  var st = Number(ep.status) || 0;
  var badge = document.createElement('span');
  badge.className = 'crawl-status ' + (st ? (st < 300 ? 's2' : st < 400 ? 's3' : st < 500 ? 's4' : 's5') : 's0');
  badge.textContent = st ? String(st) : '\u2014';
  tdStatus.appendChild(badge);

  var tdParams = document.createElement('td');
  tdParams.className = 'crawl-params';
  tdParams.textContent = (ep.params && ep.params.length ? ep.params.join(', ') : '\u2014');

  var tdKind = document.createElement('td');
  tdKind.className = 'crawl-kind';
  tdKind.textContent = ep.kind || '';

  var tdFound = document.createElement('td');
  tdFound.className = 'crawl-found';
  tdFound.textContent = ep.found_at || '';

  tr.appendChild(tdUrl);
  tr.appendChild(tdMethod);
  tr.appendChild(tdStatus);
  tr.appendChild(tdParams);
  tr.appendChild(tdKind);
  tr.appendChild(tdFound);
  _crawlBody.appendChild(tr);
}

function crawlChip(text) {
  var s = document.createElement('span');
  s.className = 'crawl-chip';
  s.textContent = text;
  _crawlMeta.appendChild(s);
}

function crawlRender(d) {
  crawlStatusSet('Crawl complete.', 'ok');
  _crawlResults.classList.remove('hidden');

  _crawlLast = d;
  crawlRenderRows();

  crawlClear(_crawlMeta);
  crawlChip('Target: ' + d.target);
  crawlChip('Scope: ' + (d.scope || []).join(', '));
  crawlChip('Pages fetched: ' + d.pages);
  crawlChip('Endpoints found: ' + d.endpoints);
  crawlChip('Duration: ' + (d.duration_sec || 0).toFixed(1) + 's');

  var g = d.gate || {};
  crawlChip('Requests sent: ' + (g.requests_sent || 0));

  crawlClear(_crawlGate);
  _crawlGate.textContent = 'Gate: ' + (g.requests_sent || 0) + ' sent \u00b7 ' +
    (g.requests_refused || 0) + ' refused (out-of-scope ' + (g.refused_out_of_scope || 0) +
    ', intrusive off ' + (g.refused_intrusive || 0) +
    ', budget ' + (g.refused_budget || 0) +
    ', rate ' + (g.refused_rate || 0) +
    ', dry-run ' + (g.refused_dry_run || 0) + ')';

  crawlClear(_crawlNotes);
  (d.notes || []).forEach(function(n) {
    var li = document.createElement('li');
    li.textContent = n;
    _crawlNotes.appendChild(li);
  });

  toast('Crawl finished \u2014 ' + d.pages + ' pages, ' + d.endpoints + ' endpoints', 'ok');
}

function crawlRun(ev) {
  if (ev) ev.preventDefault();
  if (!_crawlForm || _crawlBtn.classList.contains('loading')) return;

  var target = document.getElementById('crawlTarget').value.trim();
  if (!target) {
    crawlStatusSet('Enter a target URL first.', 'err');
    return;
  }

  function crawlToggleOn(id) {
    var el = document.getElementById(id);
    return !!(el && (el.classList.contains('active') || el.getAttribute('aria-pressed') === 'true' || el.checked));
  }
  var payload = {
    target: target,
    depth: parseInt(document.getElementById('crawlDepth').value, 10) || 3,
    pages: parseInt(document.getElementById('crawlPages').value, 10) || 100,
    concurrency: parseInt(document.getElementById('crawlConcur').value, 10) || 5,
    offsite: crawlToggleOn('crawlOffsite'),
    dryRun: crawlToggleOn('crawlDryRun')
  };

  _crawlBtn.classList.add('loading');
  _crawlResults.classList.add('hidden');
  crawlStatusSet('Crawling ' + target + ' \u2014 every hop passes the scope gate.', '');

  fetch(API + '/api/crawl/scan', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload)
  }).then(function(r) {
    if (r.status === 401) { setLocked(); throw new Error('locked'); }
    return r.json().then(function(d) { return { r: r, d: d }; });
  }).then(function(x) {
    if (!x) return;
    if (!x.r.ok) {
      var msg = (x.d && (x.d.reason || x.d.error)) || ('HTTP ' + x.r.status);
      crawlStatusSet(msg, x.d && x.d.denied ? 'warn' : 'err');
      toast('Crawl refused: ' + msg, 'error');
      return;
    }
    crawlRender(x.d);
  }).catch(function(e) {
    if (String(e) === 'Error: locked') return;
    crawlStatusSet('Crawl failed: ' + e, 'err');
    toast('Crawl failed', 'error');
  }).then(function() {
    _crawlBtn.classList.remove('loading');
  });
}

function initCrawlToggles(ids) {
  // Toggle clicks are handled by delegated handler for reliability.
  ids.forEach(function(id) {
    var el = document.getElementById(id);
    if (el && el.tagName === 'BUTTON' && !el.hasAttribute('aria-pressed')) {
      el.setAttribute('aria-pressed', el.classList.contains('active') ? 'true' : 'false');
    }
  });
}
initCrawlToggles(['crawlOffsite', 'crawlDryRun']);
if (_crawlForm) _crawlForm.addEventListener('submit', crawlRun);

