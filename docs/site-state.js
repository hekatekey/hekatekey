// Shared cross-page theme & language synchronization for hekatekey.dev
// Keeps dark/light theme and active 7-language locale unified across:
//   index.html (including <hekatekey-architecture>), docs.html, token-check.html
(function (global) {
  'use strict';

  var SUPPORTED = { en: true, pt: true, es: true, fr: true, de: true, ja: true, zh: true };
  var LANG_TAGS = { en: 'en', pt: 'pt-BR', es: 'es', fr: 'fr', de: 'de', ja: 'ja', zh: 'zh-CN' };
  var THEME_KEYS = ['hekatekey-theme', 'hekatekey-site-mode'];
  var LANG_KEY = 'hekatekey-site-lang';
  var INTERNAL_PAGES = /^(?:\/|(?:index|docs|architecture|token-check|keycloak-parity|performance|brand)(?:\.html)?|\/(?:docs|architecture|token-check|keycloak-parity|performance|brand)\/?)$/i;

  function normalizeLang(raw) {
    if (!raw) return null;
    var s = String(raw).trim().toLowerCase();
    if (SUPPORTED[s]) return s;
    var base = s.split(/[-_]/)[0];
    return SUPPORTED[base] ? base : null;
  }

  function normalizeTheme(raw) {
    if (raw === 'dark' || raw === 'light') return raw;
    return null;
  }

  function readQuery(key) {
    try {
      return new URLSearchParams(global.location.search).get(key);
    } catch (_) {
      return null;
    }
  }

  function readStorage(key) {
    try {
      return global.localStorage.getItem(key);
    } catch (_) {
      return null;
    }
  }

  function writeStorage(key, value) {
    try {
      global.localStorage.setItem(key, value);
    } catch (_) {}
  }

  function detectLang() {
    var q = normalizeLang(readQuery('lang'));
    if (q) return q;
    var saved = normalizeLang(readStorage(LANG_KEY));
    if (saved) return saved;
    try {
      var list = (global.navigator.languages && global.navigator.languages.length)
        ? global.navigator.languages
        : [global.navigator.language || 'en'];
      for (var i = 0; i < list.length; i++) {
        var hit = normalizeLang(list[i]);
        if (hit) return hit;
      }
    } catch (_) {}
    return 'en';
  }

  function detectTheme() {
    var q = normalizeTheme(readQuery('theme'));
    if (q) return q;
    for (var i = 0; i < THEME_KEYS.length; i++) {
      var saved = normalizeTheme(readStorage(THEME_KEYS[i]));
      if (saved) return saved;
    }
    return 'light';
  }

  var currentLang = detectLang();
  var currentTheme = detectTheme();
  var listeners = [];

  function applyRootAttrs() {
    var root = global.document && global.document.documentElement;
    if (!root) return;
    root.setAttribute('data-ty-mode', currentTheme);
    root.setAttribute('data-theme', currentTheme);
    root.setAttribute('data-mode', currentTheme);
    root.setAttribute('lang', LANG_TAGS[currentLang] || currentLang);
  }

  function persistTheme(m) {
    for (var i = 0; i < THEME_KEYS.length; i++) {
      writeStorage(THEME_KEYS[i], m);
    }
  }

  function persistLang(l) {
    writeStorage(LANG_KEY, l);
  }

  function isInternalPageHref(href) {
    if (!href) return false;
    var s = String(href).trim();
    if (!s || s[0] === '#' || /^(?:mailto:|tel:|javascript:|data:)/i.test(s)) return false;
    if (/^https?:/i.test(s)) {
      try {
        var u = new URL(s);
        if (u.origin !== global.location.origin) return false;
        return INTERNAL_PAGES.test(u.pathname.replace(/^\/+/, ''));
      } catch (_) {
        return false;
      }
    }
    var pathPart = s.split('#')[0].split('?')[0].replace(/^\.\//, '');
    return INTERNAL_PAGES.test(pathPart);
  }

  function decorateUrl(href) {
    if (!isInternalPageHref(href)) return href;
    try {
      var hashIdx = href.indexOf('#');
      var hash = hashIdx >= 0 ? href.slice(hashIdx) : '';
      var beforeHash = hashIdx >= 0 ? href.slice(0, hashIdx) : href;
      var qIdx = beforeHash.indexOf('?');
      var path = qIdx >= 0 ? beforeHash.slice(0, qIdx) : beforeHash;
      var params = new URLSearchParams(qIdx >= 0 ? beforeHash.slice(qIdx + 1) : '');
      params.set('lang', currentLang);
      params.set('theme', currentTheme);
      var qs = params.toString();
      return path + (qs ? '?' + qs : '') + hash;
    } catch (_) {
      return href;
    }
  }

  function syncLinks(rootEl) {
    var scope = rootEl || global.document;
    if (!scope || !scope.querySelectorAll) return;
    var links = scope.querySelectorAll('a[href]');
    for (var i = 0; i < links.length; i++) {
      var a = links[i];
      var orig = a.getAttribute('data-ws-href');
      if (!orig) {
        orig = a.getAttribute('href');
        if (!isInternalPageHref(orig)) continue;
        a.setAttribute('data-ws-href', orig);
      }
      var next = decorateUrl(orig);
      if (a.getAttribute('href') !== next) {
        a.setAttribute('href', next);
      }
    }
  }

  function notify(kind, val) {
    for (var i = 0; i < listeners.length; i++) {
      try {
        if (kind === 'theme' && listeners[i].onTheme) listeners[i].onTheme(val);
        if (kind === 'lang' && listeners[i].onLang) listeners[i].onLang(val);
      } catch (_) {}
    }
  }

  function setTheme(raw, opts) {
    var m = normalizeTheme(raw) || 'light';
    var persist = !opts || opts.persist !== false;
    currentTheme = m;
    applyRootAttrs();
    if (persist) persistTheme(m);
    syncLinks();
    notify('theme', m);
    return m;
  }

  function setLang(raw, opts) {
    var l = normalizeLang(raw) || 'en';
    var persist = !opts || opts.persist !== false;
    currentLang = l;
    applyRootAttrs();
    if (persist) persistLang(l);
    syncLinks();
    notify('lang', l);
    return l;
  }

  if (normalizeTheme(readQuery('theme'))) persistTheme(currentTheme);
  if (normalizeLang(readQuery('lang'))) persistLang(currentLang);
  applyRootAttrs();

  if (global.document) {
    if (global.document.readyState === 'loading') {
      global.document.addEventListener('DOMContentLoaded', function () { syncLinks(); });
    } else {
      syncLinks();
    }
    global.document.addEventListener('click', function (e) {
      var a = e.target && e.target.closest ? e.target.closest('a[href]') : null;
      if (!a) return;
      var orig = a.getAttribute('data-ws-href') || a.getAttribute('href');
      if (isInternalPageHref(orig)) {
        a.setAttribute('data-ws-href', orig);
        a.setAttribute('href', decorateUrl(orig));
      }
    }, true);
  }

  global.addEventListener('storage', function (e) {
    if (!e || !e.key || !e.newValue) return;
    if (THEME_KEYS.indexOf(e.key) !== -1) {
      var m = normalizeTheme(e.newValue);
      if (m && m !== currentTheme) setTheme(m, { persist: false });
    } else if (e.key === LANG_KEY) {
      var l = normalizeLang(e.newValue);
      if (l && l !== currentLang) setLang(l, { persist: false });
    }
  });

  global.addEventListener('pageshow', function () {
    var latestTheme = null;
    for (var i = 0; i < THEME_KEYS.length; i++) {
      latestTheme = normalizeTheme(readStorage(THEME_KEYS[i]));
      if (latestTheme) break;
    }
    var latestLang = normalizeLang(readStorage(LANG_KEY));
    if (latestTheme && latestTheme !== currentTheme) setTheme(latestTheme, { persist: false });
    if (latestLang && latestLang !== currentLang) setLang(latestLang, { persist: false });
    syncLinks();
  });

  global.HekateKeyState = {
    LANG_TAGS: LANG_TAGS,
    normalizeLang: normalizeLang,
    normalizeTheme: normalizeTheme,
    getLang: function () { return currentLang; },
    getTheme: function () { return currentTheme; },
    setLang: setLang,
    setTheme: setTheme,
    decorateUrl: decorateUrl,
    syncLinks: syncLinks,
    subscribe: function (handlers) {
      if (handlers) listeners.push(handlers);
    }
  };
})(window);
