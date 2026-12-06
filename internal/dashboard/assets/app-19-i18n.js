/* app-19-i18n.js — part 19 of 23
 *
 * Instant UZ / EN language switching.
 *
 * Only display text is translated. Cryptographic JSON field names, file
 * names and CLI commands are never touched, so every hash, signature and
 * seal stays byte-for-byte identical in both languages.
 *
 * Elements opt in with data-i18n (text), data-i18n-placeholder,
 * data-i18n-title or data-i18n-aria-label. Dynamic strings call t(key).
 */

var SIFT_LANG_KEY = 'sift_lang';

var SIFT_I18N = {
  en: {
    'nav.overview': 'Overview',
    'nav.security': 'Security',
    'nav.certificate': 'Certificate',
    'nav.report': 'Report',
    'nav.insights': 'Insights',
    'nav.admin': 'Admin',
    'cert.tab.issue': 'Issue',
    'cert.tab.verify': 'Verify',
    'cert.tab.history': 'History',
    'cert.extra': 'Additional information: issuer, trust store, lifecycle',
    'issuer.title': 'Issuer identity',
    'issuer.publish': 'Publish statement',
    'issuer.rotate': 'Rotate key',
    'trust.title': 'Trust store',
    'trust.statement': 'Issuer statement (JSON)',
    'trust.import': 'Import / pin',
    'trust.sync': 'Sync rotation',
    'timeline.title': 'Lifecycle timeline',
    'timeline.id': 'Certificate ID',
    'timeline.load': 'Load timeline',
    'bp.title': 'Breaking Point & Crash Forecast',
    'bp.auto': 'automatic',
    'bp.safe': 'Safe limit · users',
    'bp.crash': 'Crash point · users',
    'bp.headroom': 'Headroom',
    'bp.signal': 'Bottleneck signal',
    'bp.notMeasurable': 'Not measurable.',
    'bp.noForecast': 'No forecast yet — complete a load test and it appears here automatically.',
    'bp.safeZone': 'Safe zone',
    'bp.warnZone': 'Warning',
    'bp.crashZone': 'Crash',
    'bp.projected': 'Projected p99',
    'bp.testedAt': 'tested at',
    'bp.modelNote': 'Model-based estimate, not a guarantee. Thresholds: p99 500 ms / 1% errors = safe, p99 2000 ms / 5% errors = crash.',
    'a360.scan': 'Scanning Security',
    'a360.load': 'Testing Load Limit',
    'a360.resilience': 'Calculating Resilience',
    'a360.seal': 'Sealing VPMP Certificate',
    'a360.completed': 'Completed',
    'a360.failed': 'Failed',
    'a360.working': 'Working…',
    'run.start': 'Start',
    'run.stop': 'Stop',
    'run.users': 'Users',
    'run.duration': 'Duration',
    'run.target': 'Target URL'
  },
  uz: {
    'nav.overview': 'Umumiy ko‘rinish',
    'nav.security': 'Xavfsizlik',
    'nav.certificate': 'Sertifikat',
    'nav.report': 'Hisobot',
    'nav.insights': 'Tahlillar',
    'nav.admin': 'Boshqaruv',
    'cert.tab.issue': 'Berish',
    'cert.tab.verify': 'Tekshirish',
    'cert.tab.history': 'Tarix',
    'cert.extra': 'Qo‘shimcha ma’lumot: issuer, ishonch ombori, hayot sikli',
    'issuer.title': 'Issuer identifikatsiyasi',
    'issuer.publish': 'Bayonotni e’lon qilish',
    'issuer.rotate': 'Kalitni almashtirish',
    'trust.title': 'Ishonch ombori',
    'trust.statement': 'Issuer bayonoti (JSON)',
    'trust.import': 'Import qilish / mahkamlash',
    'trust.sync': 'Rotatsiyani sinxronlash',
    'timeline.title': 'Hayot sikli xronologiyasi',
    'timeline.id': 'Sertifikat ID',
    'timeline.load': 'Xronologiyani yuklash',
    'bp.title': 'Qulash nuqtasi va halokat prognozi',
    'bp.auto': 'avtomatik',
    'bp.safe': 'Xavfsiz chegara · foydalanuvchilar',
    'bp.crash': 'Qulash nuqtasi · foydalanuvchilar',
    'bp.headroom': 'Zaxira ko‘rsatkichi',
    'bp.signal': 'To‘siq signali',
    'bp.notMeasurable': 'O‘lchab bo‘lmaydi.',
    'bp.noForecast': 'Hozircha prognoz yo‘q — yuk testini tugating, u avtomatik paydo bo‘ladi.',
    'bp.safeZone': 'Xavfsiz zona',
    'bp.warnZone': 'Ogohlantirish',
    'bp.crashZone': 'Halokat',
    'bp.projected': 'Prognoz p99',
    'bp.testedAt': 'sinov nuqtasi',
    'bp.modelNote': 'Modelga asoslangan baho, kafolat emas. Chegaralar: p99 500 ms / 1% xato = xavfsiz, p99 2000 ms / 5% xato = halokat.',
    'a360.scan': 'Xavfsizlikni skanerlash',
    'a360.load': 'Yuk chegarasini sinash',
    'a360.resilience': 'Bardoshlilikni hisoblash',
    'a360.seal': 'VPMP sertifikatini muhrlash',
    'a360.completed': 'Tugallandi',
    'a360.failed': 'Muvaffaqiyatsiz',
    'a360.working': 'Ishlanmoqda…',
    'run.start': 'Boshlash',
    'run.stop': 'To‘xtatish',
    'run.users': 'Foydalanuvchilar',
    'run.duration': 'Davomiylik',
    'run.target': 'Maqsad URL'
  }
};

function siftLang() {
  try {
    var v = window.localStorage.getItem(SIFT_LANG_KEY);
    if (v === 'en' || v === 'uz') return v;
  } catch (e) {}
  return 'uz';
}

function t(key, fallback) {
  var lang = siftLang();
  var dict = SIFT_I18N[lang] || {};
  if (dict[key] != null) return dict[key];
  if (SIFT_I18N.en[key] != null) return SIFT_I18N.en[key];
  return fallback != null ? fallback : key;
}

function applyLang(lang) {
  if (lang !== 'en' && lang !== 'uz') lang = 'uz';
  try { window.localStorage.setItem(SIFT_LANG_KEY, lang); } catch (e) {}
  document.documentElement.lang = lang;
  var nodes = document.querySelectorAll('[data-i18n]');
  for (var i = 0; i < nodes.length; i++) nodes[i].textContent = t(nodes[i].getAttribute('data-i18n'));
  var ph = document.querySelectorAll('[data-i18n-placeholder]');
  for (var p = 0; p < ph.length; p++) ph[p].setAttribute('placeholder', t(ph[p].getAttribute('data-i18n-placeholder')));
  var ti = document.querySelectorAll('[data-i18n-title]');
  for (var q = 0; q < ti.length; q++) ti[q].setAttribute('title', t(ti[q].getAttribute('data-i18n-title')));
  var al = document.querySelectorAll('[data-i18n-aria-label]');
  for (var a = 0; a < al.length; a++) al[a].setAttribute('aria-label', t(al[a].getAttribute('data-i18n-aria-label')));
  var btns = document.querySelectorAll('[data-lang-btn]');
  for (var b = 0; b < btns.length; b++) {
    var on = btns[b].getAttribute('data-lang-btn') === lang;
    btns[b].classList.toggle('active', on);
    btns[b].setAttribute('aria-pressed', on ? 'true' : 'false');
  }
  try { document.dispatchEvent(new CustomEvent('sift:lang', { detail: { lang: lang } })); } catch (e) {}
}

function setLang(lang) { applyLang(lang); }

(function() {
  applyLang(siftLang());
  document.addEventListener('click', function(e) {
    var b = e.target && e.target.closest ? e.target.closest('[data-lang-btn]') : null;
    if (!b) return;
    setLang(b.getAttribute('data-lang-btn'));
  });
})();
