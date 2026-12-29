/* app-22-tickets.js - part 22 of the Sift dashboard bundle.
 * Issue ticketing panel (local zero-CGO store via /api/tickets).
 */
(() => {
  const byId = (id) => document.getElementById(id);
  const body = byId('ticketsTableBody');
  const refreshBtn = byId('btnTicketsRefresh');
  const createBtn = byId('btnTicketCreate');
  const result = byId('ticketCreateResult');
  if (!body || !refreshBtn || !createBtn) return;

  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c];
    });
  }

  async function api(path, opts) {
    const res = await fetch(path, Object.assign({ credentials: 'same-origin', headers: { 'Content-Type': 'application/json' } }, opts || {}));
    const txt = await res.text();
    let data = null;
    try { data = txt ? JSON.parse(txt) : null; } catch (_e) { data = { raw: txt }; }
    if (!res.ok) throw new Error((data && (data.error || data.message)) || txt || ('HTTP ' + res.status));
    return data;
  }

  function statusSelect(id, current) {
    const opts = ['open', 'triaged', 'in_progress', 'resolved', 'closed', 'wontfix'];
    let html = '<select data-ticket-status="' + esc(id) + '">';
    for (let i = 0; i < opts.length; i++) {
      const o = opts[i];
      html += '<option value="' + o + '"' + (o === current ? ' selected' : '') + '>' + o + '</option>';
    }
    html += '</select>';
    return html;
  }

  async function loadTickets() {
    try {
      const data = await api('/api/tickets', { method: 'GET', headers: {} });
      const items = (data && data.tickets) || [];
      if (!items.length) {
        body.innerHTML = '<tr><td colspan="7" class="muted">No tickets.</td></tr>';
        return;
      }
      let html = '';
      for (let i = 0; i < items.length; i++) {
        const t = items[i];
        html += '<tr>' +
          '<td><code>' + esc(t.id) + '</code></td>' +
          '<td>' + statusSelect(t.id, t.status) + '</td>' +
          '<td>' + esc(String(t.severity || '').toUpperCase()) + '</td>' +
          '<td>' + esc(t.seen_count == null ? 0 : t.seen_count) + '</td>' +
          '<td title="' + esc(t.target || '') + '">' + esc(String(t.target || '').slice(0, 40)) + '</td>' +
          '<td title="' + esc(t.title || '') + '">' + esc(String(t.title || '').slice(0, 70)) + '</td>' +
          '<td><button class="btn btn-ghost btn-sm" data-ticket-save="' + esc(t.id) + '">Save</button></td>' +
          '</tr>';
      }
      body.innerHTML = html;
    } catch (e) {
      body.innerHTML = '<tr><td colspan="7" class="muted">Error: ' + esc(e.message) + '</td></tr>';
    }
  }

  body.addEventListener('click', async function (e) {
    const btn = e.target.closest('[data-ticket-save]');
    if (!btn) return;
    const id = btn.getAttribute('data-ticket-save');
    const sel = body.querySelector('[data-ticket-status="' + CSS.escape(id) + '"]');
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

  createBtn.addEventListener('click', async function () {
    const reportPath = ((byId('ticketReportPath') && byId('ticketReportPath').value) || '').trim();
    const minSeverity = (byId('ticketMinSeverity') && byId('ticketMinSeverity').value) || 'high';
    const dryRun = !!(byId('ticketDryRun') && byId('ticketDryRun').checked);
    if (!reportPath) { if (result) result.textContent = 'Report JSON path is required.'; return; }
    createBtn.disabled = true;
    if (result) result.textContent = 'Creating tickets...';
    try {
      const data = await api('/api/tickets/create', { method: 'POST', body: JSON.stringify({ report_path: reportPath, min_severity: minSeverity, dry_run: dryRun }) });
      const created = (data.created || []).length;
      const dup = (data.duplicates || []).length;
      const dry = (data.dry_run || []).length;
      const skipped = data.skipped || 0;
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

  refreshBtn.addEventListener('click', loadTickets);
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', loadTickets); else loadTickets();
})();
