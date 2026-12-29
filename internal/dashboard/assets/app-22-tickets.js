/* app-22-tickets.js - part 22 of the Sift dashboard bundle.
 * Issue ticketing panel (local zero-CGO store via /api/tickets).
 */
(function () {
  var byId = function (id) { return document.getElementById(id); };
  var body = byId('ticketsTableBody');
  var refreshBtn = byId('btnTicketsRefresh');
  var createBtn = byId('btnTicketCreate');
  var result = byId('ticketCreateResult');
  if (!body || !refreshBtn || !createBtn) return;
  var allTickets = [];

  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c];
    });
  }

  async function api(path, opts) {
    var res = await fetch(path, Object.assign({ credentials: 'same-origin', headers: { 'Content-Type': 'application/json' } }, opts || {}));
    var txt = await res.text();
    var data = null;
    try { data = txt ? JSON.parse(txt) : null; } catch (_e) { data = { raw: txt }; }
    if (!res.ok) throw new Error((data && (data.error || data.message)) || txt || ('HTTP ' + res.status));
    return data;
  }

  function statusSelect(id, current) {
    var opts = ['open', 'triaged', 'in_progress', 'resolved', 'closed', 'wontfix'];
    var html = '<select data-ticket-status="' + esc(id) + '">';
    for (var i = 0; i < opts.length; i++) {
      var o = opts[i];
      html += '<option value="' + o + '"' + (o === current ? ' selected' : '') + '>' + o + '</option>';
    }
    html += '</select>';
    return html;
  }

  function filteredTickets() {
    var q = ((byId('ticketSearch') && byId('ticketSearch').value) || '').toLowerCase().trim();
    var fs = (byId('ticketFilterStatus') && byId('ticketFilterStatus').value) || '';
    var fv = (byId('ticketFilterSeverity') && byId('ticketFilterSeverity').value) || '';
    var out = [];
    for (var i = 0; i < allTickets.length; i++) {
      var t = allTickets[i];
      if (fs && String(t.status) !== fs) continue;
      if (fv && String(t.severity).toLowerCase() !== fv) continue;
      if (q) {
        var hay = [t.id, t.status, t.severity, t.target, t.title, t.category].join(' ').toLowerCase();
        if (hay.indexOf(q) === -1) continue;
      }
      out.push(t);
    }
    return out;
  }

  function renderTickets() {
    var items = filteredTickets();
    if (!items.length) {
      body.innerHTML = '<tr><td colspan="7" class="muted">No tickets.</td></tr>';
      return;
    }
    var html = '';
    for (var i = 0; i < items.length; i++) {
      var t = items[i];
      html += '<tr>' +
        '<td><a href="#" data-ticket-open="' + esc(t.id) + '"><code>' + esc(t.id) + '</code></a></td>' +
        '<td>' + statusSelect(t.id, t.status) + '</td>' +
        '<td>' + esc(String(t.severity || '').toUpperCase()) + '</td>' +
        '<td>' + esc(t.seen_count == null ? 0 : t.seen_count) + '</td>' +
        '<td title="' + esc(t.target || '') + '">' + esc(String(t.target || '').slice(0, 40)) + '</td>' +
        '<td title="' + esc(t.title || '') + '">' + esc(String(t.title || '').slice(0, 70)) + '</td>' +
        '<td><button class="btn btn-ghost btn-sm" data-ticket-save="' + esc(t.id) + '">Save</button></td>' +
        '</tr>';
    }
    body.innerHTML = html;
  }

  async function loadTickets() {
    try {
      var data = await api('/api/tickets', { method: 'GET', headers: {} });
      allTickets = (data && data.tickets) || [];
      renderTickets();
    } catch (e) {
      body.innerHTML = '<tr><td colspan="7" class="muted">Error: ' + esc(e.message) + '</td></tr>';
    }
  }

  async function showTicketDetail(id) {
    var box = byId('ticketDetail');
    if (!box) return;
    box.style.display = 'block';
    box.textContent = 'Loading ' + id + '...';
    try {
      var t = await api('/api/tickets/show?id=' + encodeURIComponent(id), { method: 'GET', headers: {} });
      var lines = [];
      lines.push(t.id + '  [' + String(t.status) + ']  ' + String(t.severity || '').toUpperCase());
      lines.push('Title: ' + (t.title || ''));
      lines.push('Target: ' + (t.target || ''));
      lines.push('Fingerprint: ' + (t.fingerprint || ''));
      lines.push('Seen: ' + (t.seen_count == null ? 0 : t.seen_count));
      lines.push('Created: ' + (t.created_at || ''));
      lines.push('Updated: ' + (t.updated_at || ''));
      if (t.description) { lines.push(''); lines.push('Description:'); lines.push(t.description); }
      if (t.evidence && (t.evidence.report_path || t.evidence.artifact_sha256 || t.evidence.snippet)) {
        lines.push(''); lines.push('Evidence:');
        if (t.evidence.report_path) lines.push('  report: ' + t.evidence.report_path);
        if (t.evidence.artifact_sha256) lines.push('  sha256: ' + t.evidence.artifact_sha256);
        if (t.evidence.snippet) lines.push('  snippet: ' + t.evidence.snippet);
      }
      if (t.audit && t.audit.length) {
        lines.push(''); lines.push('Audit:');
        for (var i = 0; i < t.audit.length; i++) {
          var a = t.audit[i];
          lines.push('  - ' + (a.at || '') + ' ' + (a.action || '') + ' ' + (a.details || ''));
        }
      }
      box.textContent = lines.join('\n');
    } catch (e) {
      box.textContent = 'Error: ' + e.message;
    }
  }

  body.addEventListener('click', async function (e) {
    var open = e.target.closest('[data-ticket-open]');
    if (open) {
      e.preventDefault();
      showTicketDetail(open.getAttribute('data-ticket-open'));
      return;
    }
    var btn = e.target.closest('[data-ticket-save]');
    if (!btn) return;
    var id = btn.getAttribute('data-ticket-save');
    var sel = body.querySelector('[data-ticket-status="' + CSS.escape(id) + '"]');
    if (!sel) return;
    btn.disabled = true;
    try {
      await api('/api/tickets/status', { method: 'POST', body: JSON.stringify({ id: id, status: sel.value }) });
      if (result) result.textContent = 'Updated ' + id + ' -> ' + sel.value;
      await loadTickets();
    } catch (err) {
      if (result) result.textContent = 'Error: ' + err.message;
    } finally {
      btn.disabled = false;
    }
  });

  var reportFile = byId('ticketReportFile');
  var reportJson = byId('ticketReportJson');
  if (reportFile && reportJson) {
    reportFile.addEventListener('change', async function () {
      var f = reportFile.files && reportFile.files[0];
      if (!f) return;
      try {
        reportJson.value = await f.text();
        if (result) result.textContent = 'Loaded JSON from file: ' + f.name;
      } catch (err) {
        if (result) result.textContent = 'Error reading file: ' + err.message;
      }
    });
  }

  function localReport(kind) {
    if (kind === 'audit360' && window.__siftLastAudit360) return window.__siftLastAudit360;
    if (kind === 'pentest' && window.__siftLastPentest) return window.__siftLastPentest;
    if (kind === 'owasp' && window.__siftLastOwasp) return window.__siftLastOwasp;
    return null;
  }

  async function loadLatestReport(kind) {
    var local = localReport(kind);
    if (local) {
      if (reportJson) reportJson.value = JSON.stringify(local, null, 2);
      if (result) result.textContent = 'Loaded current ' + kind + ' report from dashboard. Click Create tickets.';
      return;
    }
    var endpoint = '';
    if (kind === 'pentest') endpoint = '/api/pentest/latest';
    if (kind === 'audit360') endpoint = '/api/audit360/latest';
    if (kind === 'owasp') endpoint = '/api/owasp/latest';
    if (!endpoint) return;
    if (result) result.textContent = 'Loading latest ' + kind + ' report...';
    try {
      var data = await api(endpoint, { method: 'GET', headers: {} });
      var report = data;
      if (data && data.report) report = data.report;
      if (reportJson) reportJson.value = JSON.stringify(report, null, 2);
      if (result) result.textContent = 'Loaded latest ' + kind + ' report into JSON box. Click Create tickets.';
    } catch (e) {
      if (result) result.textContent = 'No latest ' + kind + ' report available (' + e.message + '). Run scan first or paste JSON.';
    }
  }

  async function createFromLatest(kind) {
    var endpoint = '';
    if (kind === 'pentest') endpoint = '/api/pentest/latest';
    if (kind === 'audit360') endpoint = '/api/audit360/latest';
    if (kind === 'owasp') endpoint = '/api/owasp/latest';
    if (!endpoint) return;
    var minSeverity = (byId('ticketMinSeverity') && byId('ticketMinSeverity').value) || 'high';
    var dryRun = !!(byId('ticketDryRun') && byId('ticketDryRun').checked);
    createBtn.disabled = true;
    if (result) result.textContent = 'Loading latest ' + kind + ' report and creating tickets...';
    try {
      var report = localReport(kind);
      if (!report) {
        var data = await api(endpoint, { method: 'GET', headers: {} });
        report = data;
        if (data && data.report) report = data.report;
      }
      if (reportJson) reportJson.value = JSON.stringify(report, null, 2);
      var payload = { min_severity: minSeverity, dry_run: dryRun, report: report };
      var out = await api('/api/tickets/create', { method: 'POST', body: JSON.stringify(payload) });
      var created = (out.created || []).length;
      var dup = (out.duplicates || []).length;
      var dry = (out.dry_run || []).length;
      var skipped = out.skipped || 0;
      if (result) result.textContent = dryRun
        ? ('Dry run (' + kind + '): ' + dry + ' would be created (skipped ' + skipped + ')')
        : ('Created from latest ' + kind + ': ' + created + ', duplicates/seen-again ' + dup + ', skipped ' + skipped);
      await loadTickets();
    } catch (e) {
      if (result) result.textContent = 'No latest ' + kind + ' report available (' + e.message + '). Run scan first or paste JSON.';
    } finally {
      createBtn.disabled = false;
    }
  }

  var btnPentest = byId('btnTicketLoadPentest');
  var btnAudit360 = byId('btnTicketLoadAudit360');
  var btnOwasp = byId('btnTicketLoadOwasp');
  if (btnPentest) btnPentest.addEventListener('click', function () { createFromLatest('pentest'); });
  if (btnAudit360) btnAudit360.addEventListener('click', function () { createFromLatest('audit360'); });
  if (btnOwasp) btnOwasp.addEventListener('click', function () { loadLatestReport('owasp'); });

  createBtn.addEventListener('click', async function () {
    var reportPath = ((byId('ticketReportPath') && byId('ticketReportPath').value) || '').trim();
    var inlineJson = ((byId('ticketReportJson') && byId('ticketReportJson').value) || '').trim();
    var minSeverity = (byId('ticketMinSeverity') && byId('ticketMinSeverity').value) || 'high';
    var dryRun = !!(byId('ticketDryRun') && byId('ticketDryRun').checked);
    if (!reportPath && !inlineJson) {
      var auto = localReport('owasp') || localReport('audit360') || localReport('pentest');
      if (!auto) {
        try {
          var latest = await api('/api/pentest/latest', { method: 'GET', headers: {} });
          auto = latest && latest.report ? latest.report : latest;
        } catch (_e) {}
      }
      if (auto) {
        inlineJson = JSON.stringify(auto);
        if (byId('ticketReportJson')) byId('ticketReportJson').value = inlineJson;
      } else {
        if (result) result.textContent = 'No report provided. Run a scan first, or use 1-click/paste JSON/report path.';
        return;
      }
    }
    createBtn.disabled = true;
    if (result) result.textContent = 'Creating tickets...';
    try {
      var payload = { min_severity: minSeverity, dry_run: dryRun };
      if (inlineJson) {
        try { payload.report = JSON.parse(inlineJson); } catch (_e) { throw new Error('Invalid JSON in report textarea'); }
      } else {
        payload.report_path = reportPath;
      }
      var data = await api('/api/tickets/create', { method: 'POST', body: JSON.stringify(payload) });
      var created = (data.created || []).length;
      var dup = (data.duplicates || []).length;
      var dry = (data.dry_run || []).length;
      var skipped = data.skipped || 0;
      if (result) result.textContent = dryRun
        ? ('Dry run: ' + dry + ' would be created (skipped ' + skipped + ')')
        : ('Created ' + created + ', duplicates/seen-again ' + dup + ', skipped ' + skipped);
      await loadTickets();
    } catch (err) {
      if (result) result.textContent = 'Error: ' + err.message;
    } finally {
      createBtn.disabled = false;
    }
  });

  var search = byId('ticketSearch');
  var fStatus = byId('ticketFilterStatus');
  var fSev = byId('ticketFilterSeverity');
  if (search) search.addEventListener('input', renderTickets);
  if (fStatus) fStatus.addEventListener('change', renderTickets);
  if (fSev) fSev.addEventListener('change', renderTickets);

  refreshBtn.addEventListener('click', loadTickets);
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', loadTickets); else loadTickets();
})();
