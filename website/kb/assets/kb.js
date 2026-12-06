/* kb.js - renders the knowledge base from content.js.
 *
 * No inline script or style is ever injected: CSP on the deployed site has no
 * 'unsafe-inline', so everything is built with DOM APIs and classes.
 */
(function () {
  'use strict';

  var LANG_KEY = 'sift_kb_lang';
  var STRINGS = {
    uz: {
      'nav.title': 'Zaifliklar',
      'nav.note': 'Har bir bo‘limda: hujum stsenariysi, tayyor tuzatish va tekshirish buyrug‘i.',
      'hero.title': 'Sift Xavfsizlik Bilimlar Bazasi',
      'hero.sub': 'Topilgan har bir zaiflik uchun: xaker bundan qanday foydalanadi, qanday tuzatish kerak va tuzatishni qanday tekshirish kerak.',
      'empty': 'Bo‘lim topilmadi.',
      'foot.note': 'Statik sayt: server, baza va treker yo‘q.',
      'sec.attack': 'Xakerlar bundan qanday foydalanadi?',
      'sec.fix': 'Qanday tuzatish kerak?',
      'sec.verify': 'Qanday tekshirish kerak?',
      'copy': 'Nusxalash',
      'copied': 'Nusxalandi',
      'sev.critical': 'Kritik',
      'sev.high': 'Yuqori',
      'sev.medium': 'O‘rta',
      'sev.low': 'Past',
      'sev.info': 'Ma’lumot',
      'back': 'Barcha bo‘limlar'
    },
    en: {
      'nav.title': 'Vulnerabilities',
      'nav.note': 'Each entry has: attack scenario, ready-to-use remediation and the verification command.',
      'hero.title': 'Sift Security Knowledge Base',
      'hero.sub': 'For every finding: how attackers use it, how to fix it, and how to verify the fix.',
      'empty': 'No entry found.',
      'foot.note': 'Static site: no server, database or tracker.',
      'sec.attack': 'How do attackers use it?',
      'sec.fix': 'How to fix it (copy-paste)',
      'sec.verify': 'How to verify the fix',
      'copy': 'Copy',
      'copied': 'Copied',
      'sev.critical': 'Critical',
      'sev.high': 'High',
      'sev.medium': 'Medium',
      'sev.low': 'Low',
      'sev.info': 'Info',
      'back': 'All entries'
    }
  };

  var lang = readLang();

  function readLang() {
    try {
      var v = localStorage.getItem(LANG_KEY);
      if (v === 'uz' || v === 'en') return v;
    } catch (e) { /* storage blocked: keep the default */ }
    return 'uz';
  }

  function tr(key) {
    var d = STRINGS[lang] || STRINGS.uz;
    return d[key] != null ? d[key] : (STRINGS.en[key] != null ? STRINGS.en[key] : key);
  }

  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text != null) n.textContent = text;
    return n;
  }

  // copyButton copies a code block; the label is the only translated part.
  function copyButton(text) {
    var b = el('button', 'copy', tr('copy'));
    b.type = 'button';
    b.setAttribute('aria-label', tr('copy'));
    b.addEventListener('click', function () {
      var done = function () {
        b.textContent = tr('copied');
        b.classList.add('copied');
        toast(tr('copied'));
        setTimeout(function () {
          b.textContent = tr('copy');
          b.classList.remove('copied');
        }, 1200);
      };
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(done, function () { fallbackCopy(text); done(); });
      } else {
        fallbackCopy(text);
        done();
      }
    });
    return b;
  }

  // fallbackCopy is for browsers without the async clipboard (or non-HTTPS).
  function fallbackCopy(text) {
    var ta = el('textarea', 'offscreen');
    ta.value = text;
    document.body.appendChild(ta);
    ta.select();
    try { document.execCommand('copy'); } catch (e) { /* nothing else to try */ }
    document.body.removeChild(ta);
  }

  var toastTimer = null;
  function toast(msg) {
    var t = document.getElementById('toast');
    if (!t) return;
    t.textContent = msg;
    t.classList.add('show');
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { t.classList.remove('show'); }, 1600);
  }

  function codeBlock(text, withCopy) {
    var box = el('div', 'code');
    var head = el('div', 'code-head');
    if (withCopy) head.appendChild(copyButton(text));
    var pre = el('pre');
    var code = el('code', null, text);
    pre.appendChild(code);
    box.appendChild(head);
    box.appendChild(pre);
    return box;
  }

  function renderEntry(e) {
    var art = el('article', 'entry');
    art.id = e.slug;

    var head = el('div', 'entry-head');
    head.appendChild(el('h2', 'entry-title', e.title[lang] || e.title.en));
    var sev = String(e.severity || 'info').toLowerCase();
    var badge = el('span', 'sev sev-' + sev, tr('sev.' + sev));
    head.appendChild(badge);
    art.appendChild(head);

    var a = el('section', 'block');
    a.appendChild(el('h3', null, '1. ' + tr('sec.attack')));
    a.appendChild(el('p', 'prose', e.attack[lang] || e.attack.en));
    art.appendChild(a);

    var f = el('section', 'block');
    f.appendChild(el('h3', null, '2. ' + tr('sec.fix')));
    var fixes = el('div', 'fixes');
    (e.fix || []).forEach(function (item) {
      var card = el('div', 'fix');
      var cardHead = el('div', 'fix-head');
      cardHead.appendChild(el('span', 'fix-tool', item.tool));
      cardHead.appendChild(copyButton(item.code));
      card.appendChild(cardHead);
      var pre = el('pre');
      pre.appendChild(el('code', null, item.code));
      card.appendChild(pre);
      fixes.appendChild(card);
    });
    f.appendChild(fixes);
    art.appendChild(f);

    var v = el('section', 'block');
    v.appendChild(el('h3', null, '3. ' + tr('sec.verify')));
    var cmd = el('div', 'verify');
    var pre = el('pre');
    pre.appendChild(el('code', null, e.verify));
    cmd.appendChild(pre);
    cmd.appendChild(copyButton(e.verify));
    v.appendChild(cmd);
    art.appendChild(v);

    var back = el('a', 'back', tr('back'));
    back.href = '#main';
    art.appendChild(back);
    return art;
  }

  function renderNav() {
    var list = document.getElementById('navList');
    if (!list) return;
    list.textContent = '';
    window.KB_ENTRIES.forEach(function (e) {
      var li = el('li');
      var a = el('a', 'nav-link', e.title[lang] || e.title.en);
      a.href = '#' + e.slug;
      li.appendChild(a);
      list.appendChild(li);
    });
  }

  function render() {
    document.documentElement.lang = lang;
    document.querySelectorAll('[data-i18n]').forEach(function (n) {
      n.textContent = tr(n.getAttribute('data-i18n'));
    });
    document.querySelectorAll('[data-lang]').forEach(function (b) {
      var on = b.getAttribute('data-lang') === lang;
      b.classList.toggle('active', on);
      b.setAttribute('aria-pressed', on ? 'true' : 'false');
    });

    renderNav();

    var target = (location.hash || '').replace(/^#/, '');
    var entry = null;
    if (target) {
      entry = window.KB_ENTRIES.filter(function (e) { return e.slug === target; })[0] || null;
    }
    var host = document.getElementById('entries');
    host.textContent = '';
    var empty = document.getElementById('empty');
    if (entry) {
      host.appendChild(renderEntry(entry));
      if (empty) empty.hidden = true;
    } else if (target) {
      if (empty) empty.hidden = false;
      window.KB_ENTRIES.forEach(function (e) { host.appendChild(renderEntry(e)); });
    } else {
      if (empty) empty.hidden = true;
      window.KB_ENTRIES.forEach(function (e) { host.appendChild(renderEntry(e)); });
    }
  }

  function setLang(next) {
    lang = next === 'en' ? 'en' : 'uz';
    try { localStorage.setItem(LANG_KEY, lang); } catch (e) { /* storage blocked */ }
    render();
  }

  document.addEventListener('click', function (ev) {
    var b = ev.target && ev.target.closest ? ev.target.closest('[data-lang]') : null;
    if (!b) return;
    setLang(b.getAttribute('data-lang'));
  });

  window.addEventListener('hashchange', render);
  render();
})();
