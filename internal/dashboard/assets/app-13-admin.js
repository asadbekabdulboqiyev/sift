/* ==========================================================================
   app-13-admin.js — part 13 of 16 of the dashboard bundle.

   ADMIN page — status, unlock, lock, countdown

   Every file in this directory is concatenated, in name order, into the
   single /app.js the page loads. They share one global scope, so a
   function declared here is visible to later parts — order matters.
   Keep one feature per file: a part that grows past ~900 lines is a
   signal to split it, not to let it grow (see assets_test.go).
   ========================================================================== */

/* ==========================================================================
   ADMIN PAGE — disabled in open-core build (authorization always enforced)
   ========================================================================== */
var adminStatusTimer = null;
var adminTickTimer = null;
var adminExpiresMs = 0;
var adminExpiryRefetch = false;

function adminSetStatus(msg, cls) {
  var el = document.getElementById('adminStatus');
  if (!el) return;
  el.textContent = msg || '';
  el.className = 'admin-status' + (cls ? ' ' + cls : '');
}

function adminWarning(msg) {
  var el = document.getElementById('adminWarning');
  if (!el) return;
  if (msg) { el.textContent = msg; el.classList.remove('hidden'); }
  else { el.textContent = ''; el.classList.add('hidden'); }
}

function adminRenderStatus(_st) {
  var value = document.getElementById('adminStateValue');
  var countdown = document.getElementById('adminCountdown');
  if (value) {
    value.textContent = 'OFF — authorization enforced';
    value.className = 'admin-state-value off';
  }
  adminExpiresMs = 0;
  adminExpiryRefetch = false;
  if (countdown) { countdown.classList.add('hidden'); countdown.textContent = ''; }
}

function adminTick() {
  var countdown = document.getElementById('adminCountdown');
  if (countdown) { countdown.classList.add('hidden'); countdown.textContent = ''; }
}

function adminFetchStatus() {
  adminSetStatus('Admin bypass controls are disabled in this build. Authorization remains enforced.', '');
  adminRenderStatus({ active: false });
}

function adminStart() {
  adminStop();
  adminFetchStatus();
}

function adminStop() {
  if (adminStatusTimer) { clearInterval(adminStatusTimer); adminStatusTimer = null; }
  if (adminTickTimer) { clearInterval(adminTickTimer); adminTickTimer = null; }
}

function wireAdmin() {
  var form = document.getElementById('adminForm');
  var lock = document.getElementById('btnAdminLock');
  if (form && form.dataset.wired !== '1') {
    form.dataset.wired = '1';
    form.addEventListener('submit', function (ev) {
      ev.preventDefault();
      adminSetStatus('Admin bypass controls are disabled in this build. Authorization remains enforced.', 'bad');
      adminWarning('Admin bypass is OFF. Authorization is enforced.');
    });
  }
  if (lock && lock.dataset.wired !== '1') {
    lock.dataset.wired = '1';
    lock.addEventListener('click', function () {
      adminSetStatus('Admin bypass controls are disabled in this build. Authorization remains enforced.', 'bad');
      adminWarning('Admin bypass is OFF. Authorization is enforced.');
    });
  }
}

/* ---- Boot the shell ---- */
wireNav();
wireAdminReveal();
initRail();
syncCommandTitle();
wireCertificate();
wireAdmin();

// The sidebar prints the build it is talking to, so "did I just install the
// new binary?" is answerable without opening a terminal.
(function bootVersion() {
  var el = document.getElementById('sbVersion');
  if (!el) return;
  fetch(API + '/api/version', { cache: 'no-store' })
    .then(function(r) { return r.json(); })
    .then(function(res) {
      if (res && res.version) el.textContent = res.version;
    })
    .catch(function() { el.textContent = '?'; });
})();

(function bootView() {
  var v = savedView();
  if (!v) return;
  if (v === 'viewAdmin') revealAdmin(false);
  showView(v, { silent: true });
})();
