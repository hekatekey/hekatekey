// Shared UI primitives for hekatekey.dev:
// - Lightweight zero-dependency syntax highlighter (JSON, Bash, TOML, Rust)
// - Official HekateKey 2-column 7-language popover component
// - Floating copy/anchor toast notification
// - Auto copy-button & syntax enhancer for <pre><code> blocks
(function (global) {
  'use strict';

  var LOCALES = [
    { id: 'en', code: 'en', native: 'English', lang: 'en' },
    { id: 'pt', code: 'pt-BR', native: 'Português', lang: 'pt-BR' },
    { id: 'es', code: 'es', native: 'Español', lang: 'es' },
    { id: 'fr', code: 'fr', native: 'Français', lang: 'fr' },
    { id: 'de', code: 'de', native: 'Deutsch', lang: 'de' },
    { id: 'ja', code: 'ja', native: '日本語', lang: 'ja' },
    { id: 'zh', code: 'zh-CN', native: '简体中文', lang: 'zh-CN' }
  ];

  var POPOVER_LABEL = {
    en: 'Language', pt: 'Idioma', es: 'Idioma', fr: 'Langue',
    de: 'Sprache', ja: '言語', zh: '语言'
  };

  var COPY_LABEL = {
    en: { copy: 'Copy', copied: 'Copied', linkCopied: 'Section link copied' },
    pt: { copy: 'Copiar', copied: 'Copiado', linkCopied: 'Link da seção copiado' },
    es: { copy: 'Copiar', copied: 'Copiado', linkCopied: 'Enlace copiado' },
    fr: { copy: 'Copier', copied: 'Copié', linkCopied: 'Lien copié' },
    de: { copy: 'Kopieren', copied: 'Kopiert', linkCopied: 'Link kopiert' },
    ja: { copy: 'コピー', copied: '完了', linkCopied: 'リンクをコピーしました' },
    zh: { copy: '复制', copied: '已复制', linkCopied: '已复制章节链接' }
  };

  function escHtml(s) {
    return String(s)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;');
  }

  function highlightJson(raw) {
    var s = escHtml(raw);
    return s.replace(
      /("(?:\\.|[^"\\])*")(\s*:)?|\b(true|false|null)\b|(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)/g,
      function (m, str, colon, bool, num) {
        if (str) {
          if (colon) return '<span class="tok-key">' + str + '</span>' + colon;
          return '<span class="tok-str">' + str + '</span>';
        }
        if (bool) return '<span class="tok-kw">' + bool + '</span>';
        if (num) return '<span class="tok-num">' + num + '</span>';
        return m;
      }
    );
  }

  function highlightBash(raw) {
    return raw.split('\n').map(function (line) {
      var trimmed = line.trim();
      if (trimmed.charAt(0) === '#') {
        return '<span class="tok-cmt">' + escHtml(line) + '</span>';
      }
      var idx = line.indexOf(' # ');
      var main = idx >= 0 ? line.slice(0, idx) : line;
      var cmt = idx >= 0 ? '<span class="tok-cmt">' + escHtml(line.slice(idx)) + '</span>' : '';
      var out = escHtml(main)
        .replace(/^(\s*)(\$\s)/, '$1<span class="tok-prompt">$2</span>')
        .replace(/(&quot;(?:\\.|[^&])*?&quot;|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')/g, '<span class="tok-str">$1</span>')
        .replace(/\b(cargo|hekatekey|createdb|docker|echo|curl|git)\b/g, '<span class="tok-kw">$1</span>')
        .replace(/(^|\s)(--[a-z0-9-]+|-[a-zA-Z])\b/g, '$1<span class="tok-key">$2</span>');
      return out + cmt;
    }).join('\n');
  }

  function highlightToml(raw) {
    return raw.split('\n').map(function (line) {
      var trimmed = line.trim();
      if (trimmed.charAt(0) === '#') {
        return '<span class="tok-cmt">' + escHtml(line) + '</span>';
      }
      if (/^\[.+\]/.test(trimmed)) {
        var cIdx = line.indexOf('#');
        var sec = cIdx >= 0 ? line.slice(0, cIdx) : line;
        var cmt = cIdx >= 0 ? '<span class="tok-cmt">' + escHtml(line.slice(cIdx)) + '</span>' : '';
        return '<span class="tok-kw">' + escHtml(sec) + '</span>' + cmt;
      }
      var eq = line.indexOf('=');
      if (eq > 0) {
        var k = line.slice(0, eq);
        var rest = line.slice(eq + 1);
        var hash = rest.indexOf(' #');
        var vPart = hash >= 0 ? rest.slice(0, hash) : rest;
        var cPart = hash >= 0 ? '<span class="tok-cmt">' + escHtml(rest.slice(hash)) + '</span>' : '';
        var hlVal = escHtml(vPart)
          .replace(/("(?:\\.|[^"\\])*")/g, '<span class="tok-str">$1</span>')
          .replace(/\b(true|false)\b/g, '<span class="tok-kw">$1</span>')
          .replace(/\b(\d+)\b/g, '<span class="tok-num">$1</span>');
        return '<span class="tok-key">' + escHtml(k) + '</span>=' + hlVal + cPart;
      }
      return escHtml(line);
    }).join('\n');
  }

  function highlightRust(raw) {
    return raw.split('\n').map(function (line) {
      var trimmed = line.trim();
      if (trimmed.indexOf('//') === 0) {
        return '<span class="tok-cmt">' + escHtml(line) + '</span>';
      }
      return escHtml(line)
        .replace(/("(?:\\.|[^"\\])*")/g, '<span class="tok-str">$1</span>')
        .replace(/\b(use|let|mut|pub|fn|async|await|match|if|else|return|struct|enum|impl|true|false)\b/g, '<span class="tok-kw">$1</span>')
        .replace(/\b(ResourceServer|ResourceServerConfig|Router|HekateKeyState|HybridMlKem768KeyProvider)\b/g, '<span class="tok-key">$1</span>');
    }).join('\n');
  }

  function highlightPseudo(raw) {
    return raw.split('\n').map(function (line) {
      var trimmed = line.trim();
      if (trimmed.charAt(0) === '#') return '<span class="tok-cmt">' + escHtml(line) + '</span>';
      return escHtml(line)
        .replace(/^(\s*[a-zA-Z0-9_.-]+)(:)/, '<span class="tok-key">$1</span>$2')
        .replace(/("(?:\\.|[^"\\])*")/g, '<span class="tok-str">$1</span>')
        .replace(/\b(AES-256-GCM|SHA-256|Argon2id|ML-KEM-768)\b/g, '<span class="tok-kw">$1</span>');
    }).join('\n');
  }

  function highlight(code, lang) {
    var t = String(code || '');
    if (lang === 'json') return highlightJson(t);
    if (lang === 'bash' || lang === 'sh') return highlightBash(t);
    if (lang === 'toml') return highlightToml(t);
    if (lang === 'rust' || lang === 'rs') return highlightRust(t);
    if (lang === 'pseudo') return highlightPseudo(t);
    var trim = t.trim();
    if (trim.charAt(0) === '{' || trim.charAt(0) === '[') return highlightJson(t);
    if (/\buse\s+[a-z_]+::/.test(trim) || /\blet\s+\w+\s*=/.test(trim)) return highlightRust(t);
    if (/^\[[a-z0-9_.-]+\]/m.test(trim) || /^[a-z0-9_]+\s*=\s*"/m.test(trim)) return highlightToml(t);
    return highlightBash(t);
  }

  // Toast helper
  var toastEl = null;
  var toastTimer = null;
  function toast(msg) {
    if (!toastEl) {
      toastEl = document.createElement('div');
      toastEl.className = 'ws-toast';
      toastEl.setAttribute('role', 'status');
      toastEl.setAttribute('aria-live', 'polite');
      document.body.appendChild(toastEl);
    }
    toastEl.textContent = msg;
    toastEl.classList.add('show');
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(function () {
      toastEl.classList.remove('show');
    }, 2000);
  }

  function copyText(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      return navigator.clipboard.writeText(text).catch(function () {});
    }
    var ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    try { document.execCommand('copy'); } catch (_) {}
    document.body.removeChild(ta);
    return Promise.resolve();
  }

  // Mount official HekateKey 2-column 7-language popover
  function mountLangPopover(container) {
    if (!container) return;
    var uid = 'wsLang_' + Math.random().toString(36).slice(2, 7);
    container.classList.add('lang-wrap');
    container.innerHTML =
      '<button type="button" class="lang-trigger" aria-haspopup="true" aria-expanded="false" aria-controls="' + uid + '" aria-label="Language">' +
        '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
          '<path d="m5 8 6 6"/><path d="m4 14 6-6 2-3"/><path d="M2 5h12"/><path d="M7 2h1"/>' +
          '<path d="m22 22-5-10-5 10"/><path d="M14 18h6"/>' +
        '</svg>' +
        '<span class="lang-trigger__code">en</span>' +
      '</button>' +
      '<div class="lang-popover" id="' + uid + '" role="dialog" aria-label="Language" hidden>' +
        '<div class="lang-popover__hd">Language</div>' +
        '<ul class="lang-list">' +
          LOCALES.map(function (loc) {
            return '<li><button type="button" class="lang-item" data-set-lang="' + loc.id + '" lang="' + loc.lang + '" aria-pressed="false">' +
              '<span>' + loc.native + '</span><code>' + loc.code + '</code></button></li>';
          }).join('') +
        '</ul>' +
      '</div>';

    var trigger = container.querySelector('.lang-trigger');
    var popover = container.querySelector('.lang-popover');
    var codeEl = container.querySelector('.lang-trigger__code');
    var hdEl = container.querySelector('.lang-popover__hd');
    var items = container.querySelectorAll('.lang-item');

    function sync(lang) {
      codeEl.textContent = lang;
      hdEl.textContent = POPOVER_LABEL[lang] || 'Language';
      items.forEach(function (btn) {
        btn.setAttribute('aria-pressed', String(btn.getAttribute('data-set-lang') === lang));
      });
    }

    trigger.addEventListener('click', function (e) {
      e.stopPropagation();
      var open = popover.hidden;
      popover.hidden = !open;
      trigger.setAttribute('aria-expanded', String(open));
    });

    document.addEventListener('click', function (e) {
      if (!popover.hidden && !popover.contains(e.target) && !trigger.contains(e.target)) {
        popover.hidden = true;
        trigger.setAttribute('aria-expanded', 'false');
      }
    });

    document.addEventListener('keydown', function (e) {
      if (e.key === 'Escape' && !popover.hidden) {
        popover.hidden = true;
        trigger.setAttribute('aria-expanded', 'false');
      }
    });

    items.forEach(function (btn) {
      btn.addEventListener('click', function () {
        var next = btn.getAttribute('data-set-lang');
        if (global.HekateKeyState) global.HekateKeyState.setLang(next);
        popover.hidden = true;
        trigger.setAttribute('aria-expanded', 'false');
      });
    });

    if (global.HekateKeyState) {
      global.HekateKeyState.subscribe({ onLang: sync });
      sync(global.HekateKeyState.getLang());
    }
  }

  // Enhance <pre> blocks in docs with syntax highlighting + copy button
  function enhanceCodeBlocks(root) {
    var scope = root || document;
    var pres = scope.querySelectorAll('pre[data-code-lang], .doc-section pre');
    pres.forEach(function (pre) {
      if (pre.parentElement && pre.parentElement.classList.contains('code-wrap')) return;
      var codeEl = pre.querySelector('code') || pre;
      var raw = codeEl.textContent;
      var lang = pre.getAttribute('data-code-lang') || 'auto';
      codeEl.innerHTML = highlight(raw, lang);

      var wrap = document.createElement('div');
      wrap.className = 'code-wrap';
      pre.parentNode.insertBefore(wrap, pre);
      wrap.appendChild(pre);

      var btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'code-copy-btn';
      btn.setAttribute('data-raw-copy', '1');
      var getLabels = function () {
        var l = (global.HekateKeyState && global.HekateKeyState.getLang()) || 'en';
        return COPY_LABEL[l] || COPY_LABEL.en;
      };
      btn.textContent = getLabels().copy;
      btn.addEventListener('click', function () {
        copyText(raw).then(function () {
          var lb = getLabels();
          btn.textContent = '✓ ' + lb.copied;
          toast(lb.copied);
          setTimeout(function () { btn.textContent = getLabels().copy; }, 1400);
        });
      });
      if (global.HekateKeyState) {
        global.HekateKeyState.subscribe({
          onLang: function () { btn.textContent = getLabels().copy; }
        });
      }
      wrap.appendChild(btn);
    });
  }

  // Click-to-copy # anchors with toast
  function enhanceAnchors(root) {
    var scope = root || document;
    scope.querySelectorAll('.anchor-link').forEach(function (a) {
      a.addEventListener('click', function () {
        var href = a.getAttribute('href') || '';
        if (!href.startsWith('#')) return;
        var url = global.location.origin + global.location.pathname + href;
        var l = (global.HekateKeyState && global.HekateKeyState.getLang()) || 'en';
        var lb = COPY_LABEL[l] || COPY_LABEL.en;
        copyText(url).then(function () { toast(lb.linkCopied); });
      });
    });
  }

  global.HekateKeyUI = {
    highlight: highlight,
    toast: toast,
    copyText: copyText,
    mountLangPopover: mountLangPopover,
    enhanceCodeBlocks: enhanceCodeBlocks,
    enhanceAnchors: enhanceAnchors,
    COPY_LABEL: COPY_LABEL
  };
})(window);
