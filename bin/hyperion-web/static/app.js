// Panel-wide behaviour shared by every page that extends base.html.
//
// Served from /static/app.js (embedded, hashed `?v=`, immutable, gzip) so the
// browser downloads it once per release instead of inside every HTML page.
// Loaded with `defer` right after htmx: it runs once the document is parsed,
// after htmx is defined and before DOMContentLoaded (when htmx starts
// processing the page), so every listener here is in place as before.

// Block 1 was the only strict-mode block; it keeps that in its own scope
// so concatenation does not turn the later (sloppy) blocks strict.
(function () {
'use strict';


// ============================================================
//  Silence AbortError unhandled-rejection noise. When a form
//  POST navigates away (delete, suspend, …) the browser aborts
//  every in-flight fetch from HTMX polling fragments; those
//  fetches reject with AbortError AFTER the page teardown
//  started, so nothing awaits them and the console logs
//  "Uncaught (in promise)". Navigation-aborted requests are
//  expected, not errors — swallow exactly that class, let every
//  real rejection through.
// ============================================================
window.addEventListener('unhandledrejection', function (ev) {
  const r = ev.reason;
  if (r && (r.name === 'AbortError' || r.code === 20)) ev.preventDefault();
});

// ============================================================
//  Live-log auto-tail. Progress fragments (.log-tail inside a
//  job/install card) are re-swapped by HTMX every 2s. A fresh
//  swap renders the <pre> scrolled to the TOP, so the newest
//  lines — which is exactly what someone watching an install
//  wants — scrolled out of view on every poll. Keep the pane
//  pinned to the bottom across swaps, BUT only when the operator
//  was already at the bottom: if they scrolled up to read an
//  earlier line, don't yank them back down.
// ============================================================
(function () {
  const NEAR = 40; // px from the bottom still counts as "tailing"
  const atBottom = new WeakMap();
  function isNearBottom(el) {
    return (el.scrollHeight - el.scrollTop - el.clientHeight) <= NEAR;
  }
  // Before HTMX rips out the old fragment, remember whether each
  // visible log was tailing. Keyed by the card so it survives the
  // element being replaced (we re-query by selector after swap).
  document.body.addEventListener('htmx:beforeSwap', function (ev) {
    const tgt = ev.target;
    if (!tgt || !tgt.querySelectorAll) return;
    const el = tgt.querySelector('.log-tail');
    atBottom.set(tgt, el ? isNearBottom(el) : true);
  });
  document.body.addEventListener('htmx:afterSwap', function (ev) {
    const tgt = ev.target;
    if (!tgt || !tgt.querySelectorAll) return;
    // Default to "stick to bottom" the first time we see a card
    // (no prior record ⇒ initial load ⇒ show newest lines).
    const stick = atBottom.has(tgt) ? atBottom.get(tgt) : true;
    if (!stick) return;
    const el = tgt.querySelector('.log-tail');
    if (el) el.scrollTop = el.scrollHeight;
  });
})();

// ============================================================
//  Docker log viewer (#dl-lines). "Follow" appends rows to the
//  open view every few seconds, so: keep the newest line in view
//  while the reader is at the bottom (and leave them alone when
//  they scrolled up), start a freshly loaded view at the bottom,
//  and cap the rows so a day of following does not pile up in
//  the page.
// ============================================================
(function () {
  const MAX_ROWS = 3000;
  const NEAR = 40;
  let lastBox = null;
  let stick = true;
  document.body.addEventListener('htmx:beforeSwap', function () {
    const box = document.getElementById('dl-lines');
    stick = !box || (box.scrollHeight - box.scrollTop - box.clientHeight) <= NEAR;
  });
  document.body.addEventListener('htmx:afterSwap', function () {
    const box = document.getElementById('dl-lines');
    if (!box) { lastBox = null; return; }
    const rows = box.querySelectorAll('.dl-row');
    for (let i = 0; i < rows.length - MAX_ROWS; i++) rows[i].remove();
    if (box !== lastBox || stick) box.scrollTop = box.scrollHeight;
    lastBox = box;
  });
})();

// ============================================================
//  Password generator — existing feature, untouched.
//  Generates a strong password into [data-genpw="<input-id>"].
// ============================================================
document.addEventListener('click', function (ev) {
  const btn = ev.target.closest('[data-genpw]');
  if (!btn) return;
  ev.preventDefault();
  const targetId = btn.getAttribute('data-genpw');
  const input = document.getElementById(targetId);
  if (!input) return;
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789!@#$%^&*-_=+';
  const bytes = new Uint8Array(24);
  crypto.getRandomValues(bytes);
  let out = '';
  for (const b of bytes) out += alphabet[b % alphabet.length];
  input.value = out;
  input.type = 'text';
  setTimeout(() => { input.type = 'password'; }, 8000);
  const orig = btn.textContent;
  btn.textContent = 'Generated · revealed for 8 s';
  setTimeout(() => { btn.textContent = orig; }, 8000);
});

// ============================================================
//  Theme toggle — auto / light / dark cycles, persisted in
//  localStorage. We apply it before paint by reading and
//  setting :root[data-theme] in a tiny inline head script (this
//  runs deferred so the first paint already has the right theme
//  via prefers-color-scheme — the explicit toggle only kicks in
//  when the operator clicks).
// ============================================================
(function () {
  const STORAGE_KEY = 'hyperion.theme';   // values: '', 'light', 'dark'
  const root = document.documentElement;
  const saved = localStorage.getItem(STORAGE_KEY) || '';

  // applyTheme reads `btn` from this closure (it highlights the
  // active icon inside the toggle button). Function declarations
  // ARE hoisted, but `const btn` is NOT — it sits in the temporal
  // dead zone until the const line evaluates. The old order
  // called applyTheme(saved) BEFORE the `const btn` declaration,
  // so the function body tripped over a TDZ ReferenceError on
  // every page load:
  //   Uncaught ReferenceError: Cannot access 'btn' before initialization
  //     at applyTheme (...)
  // Initialize `btn` FIRST, then apply the saved theme.
  const btn = document.getElementById('theme-toggle');
  applyTheme(saved);
  // The profile page offers the three choices as named buttons.
  const picks = document.querySelectorAll('[data-theme-set]');
  function markPicks(t) {
    picks.forEach((b) => {
      const on = (b.getAttribute('data-theme-set') === 'auto' ? '' : b.getAttribute('data-theme-set')) === t;
      b.classList.toggle('primary', on);
      b.setAttribute('aria-pressed', on ? 'true' : 'false');
    });
  }
  markPicks(saved);
  picks.forEach((b) => b.addEventListener('click', () => {
    const want = b.getAttribute('data-theme-set');
    const next = want === 'light' || want === 'dark' ? want : '';
    if (next) localStorage.setItem(STORAGE_KEY, next);
    else      localStorage.removeItem(STORAGE_KEY);
    applyTheme(next);
    markPicks(next);
  }));
  if (!btn) return;
  btn.addEventListener('click', cycle);
  document.addEventListener('keydown', (ev) => {
    if (!isShortcutContext(ev)) return;
    if (ev.key === 't' || ev.key === 'T') { cycle(); ev.preventDefault(); }
  });

  function cycle() {
    const cur = localStorage.getItem(STORAGE_KEY) || '';
    const next = cur === ''     ? 'light'
              : cur === 'light' ? 'dark'
              :                   '';
    if (next) localStorage.setItem(STORAGE_KEY, next);
    else      localStorage.removeItem(STORAGE_KEY);
    applyTheme(next);
    markPicks(next);
    toast(`Theme: ${next || 'auto (system)'}`, 'info', 1800);
  }
  function applyTheme(t) {
    if (t === 'light' || t === 'dark') root.setAttribute('data-theme', t);
    else                                root.removeAttribute('data-theme');
    // Highlight the active icon
    const dark = btn && btn.querySelector('.theme-dark-icon');
    const light = btn && btn.querySelector('.theme-light-icon');
    const auto = btn && btn.querySelector('.theme-auto-icon');
    if (dark)  dark.style.display  = t === 'dark'  ? '' : 'none';
    if (light) light.style.display = t === 'light' ? '' : 'none';
    if (auto)  auto.style.display  = t === ''      ? '' : 'none';
  }
})();

// ============================================================
//  Toast notifications. Surface flash messages, HTMX errors,
//  and one-off operator feedback. API: window.toast(msg, kind, ms).
// ============================================================
(function () {
  const host = document.getElementById('toasts');
  if (!host) return;

  window.toast = function (msg, kind = 'info', ms = 4000) {
    const el = document.createElement('div');
    el.className = `toast ${kind}`;
    el.innerHTML = `
      <span class="toast-msg"></span>
      <button class="toast-close" aria-label="Dismiss">×</button>`;
    el.querySelector('.toast-msg').textContent = msg;
    el.querySelector('.toast-close').addEventListener('click', () => dismiss(el));
    host.appendChild(el);
    if (ms > 0) setTimeout(() => dismiss(el), ms);
  };
  function dismiss(el) {
    if (!el || el.classList.contains('leaving')) return;
    el.classList.add('leaving');
    setTimeout(() => el.remove(), 200);
  }

  // Inline config saves (hx-post + HX-Trigger) surface here without a
  // page reload. The handler answers 204 with
  //   HX-Trigger: {"toast":{"level":"ok|error","text":"…"}}
  // and HTMX dispatches a `toast` event carrying that object. Map the
  // server's level onto the toast kind; a save that reordered the vhost
  // (nginx -t) or hit a validation error arrives on the SAME channel, as
  // an error toast, so the operator never loses feedback to the missing
  // reload.
  document.body.addEventListener('toast', (ev) => {
    const d = ev.detail || {};
    const kind = d.level === 'error' ? 'error' : (d.level === 'ok' ? 'success' : 'info');
    window.toast(d.text || 'Saved.', kind, kind === 'error' ? 7000 : 3500);
  });

  // Auto-surface HTMX errors as red toasts.
  document.addEventListener('htmx:responseError', (ev) => {
    // nginx's "updating" page answering for a stopped panel — the update
    // banner below handles that, a "Request failed (503)" would only alarm.
    if (ev.detail?.xhr?.getResponseHeader('X-Hyperion-Maintenance')) return;
    const code = ev.detail?.xhr?.status ?? '???';
    window.toast(`Request failed (${code}). Try again, or check the audit log for details.`, 'error');
  });
  document.addEventListener('htmx:sendError', () => {
    window.toast('Network error — couldn’t reach the server. Check your connection and try again.', 'error');
  });

  // Translate ?flash= / ?flash_error= query params into toasts on page load
  // so handlers don't have to render their own flash divs.
  const params = new URLSearchParams(location.search);
  const ok = params.get('flash');
  const er = params.get('flash_error');
  // A page that shows the flash itself, next to what it is about (Settings
  // moves it into the saved card, Service health next to its group), must
  // not repeat it as a toast in the corner.
  const shownInPage = document.querySelector('[data-settings-flash], [data-svc-flash]');
  if (ok && !shownInPage) window.toast(ok, 'success', 5000);
  if (er && !shownInPage) window.toast(er, 'error', 7000);
  if (ok || er) {
    // Drop the flash from the URL so a refresh doesn't replay it.
    params.delete('flash'); params.delete('flash_error');
    const q = params.toString();
    history.replaceState(null, '', location.pathname + (q ? '?' + q : '') + location.hash);
  }
})();

// ============================================================
//  Command palette — Cmd+K / Ctrl+K. Static index of nav routes
//  + dynamic search via /api/search when the input is non-empty.
//  Keyboard: ↑ ↓ to move, Enter to follow, Esc to close.
// ============================================================
(function () {
  const STATIC_ITEMS = [
    { group: 'Pages', label: 'Dashboard',       href: '/',           keys: ['dashboard', 'home', 'overview'] },
    { group: 'Pages', label: 'Websites',        href: '/hostings',   keys: ['websites', 'hostings', 'sites', 'domains'] },
    { group: 'Pages', label: 'Add a website',   href: '/hostings/new', keys: ['new', 'create', 'add', 'hosting', 'website', 'site'] },
    { group: 'Pages', label: 'Stats',           href: '/stats',      keys: ['stats', 'metrics', 'bandwidth'] },
    { group: 'Pages', label: 'Plans',           href: '/profiles',   keys: ['plans', 'profiles', 'limits', 'templates'] },
    { group: 'Pages', label: 'Services',        href: '/services',   keys: ['services', 'health', 'systemctl'] },
    { group: 'Pages', label: 'Security',        href: '/security',   keys: ['security', 'overview', 'certificates', 'updates', 'protection', 'antivirus'] },
    { group: 'Pages', label: 'Audit log',       href: '/audit',      keys: ['audit', 'log', 'history'] },
    { group: 'Pages', label: 'E-mail log',      href: '/emails',     keys: ['email', 'mail', 'smtp', 'sent', 'inbox', 'outbox'] },
    { group: 'Pages', label: 'Users',           href: '/admin/users',keys: ['users', 'admin', 'rbac', 'roles'] },
    { group: 'Pages', label: 'My profile',      href: '/profile',    keys: ['profile', 'me', 'account', '2fa'] },
    { group: 'Pages', label: 'Keys for scripts', href: '/admin/api-keys', keys: ['api', 'api keys', 'keys', 'tokens', 'bearer'] },
    { group: 'Pages', label: 'Settings',        href: '/settings',   keys: ['settings', 'config', 'configuration', 'agent.toml'] },
    // One entry per Settings page, so a search lands on the page rather than
    // the overview. `meta` keeps "Mail" apart from the Email log.
    { group: 'Pages', label: 'Panel',           href: '/settings/panel',   meta: 'Settings', keys: ['panel domain', 'hostname', 'updates', 'version', 'upgrade', 'auto-update'] },
    { group: 'Pages', label: 'HTTPS & previews', href: '/settings/https',  meta: 'Settings', keys: ['https', 'tls', 'ssl', 'acme', "let's encrypt", 'letsencrypt', 'preview', 'wildcard', 'certificate'] },
    { group: 'Pages', label: 'Mail',            href: '/settings/mail',    meta: 'Settings', keys: ['mail', 'smtp', 'relay', 'sender', 'test email'] },
    { group: 'Pages', label: 'Alerts',          href: '/settings/alerts',  meta: 'Settings', keys: ['alerts', 'slack', 'webhook', 'recipients', 'alert language', 'alert wording'] },
    { group: 'Pages', label: 'Customer letters', href: '/settings/letters', meta: 'Settings', keys: ['letters', 'care report', 'expiry', 'logo', 'branding', 'core web vitals', 'cwv', 'translation', 'language'] },
    { group: 'Pages', label: 'Backups',         href: '/settings/backups', meta: 'Settings', keys: ['backups', 'off-site', 'offsite', 'ftp', 'sftp', 's3', 'retention', 'snapshots', 'trash', 'local copies'] },
    { group: 'Pages', label: 'Access',          href: '/settings/access',  meta: 'Settings', keys: ['access', '2fa', 'two-factor', 'sign-in', 'audit retention'] },
    { group: 'Pages', label: 'Brute-force & GeoIP', href: '/settings/bans', meta: 'Settings', keys: ['bans', 'brute-force', 'bruteforce', 'fail2ban', 'thresholds', 'geoip', 'maxmind', 'country'] },
    { group: 'Pages', label: 'Cluster',         href: '/settings/cluster', meta: 'Settings', keys: ['cluster', 'placement', 'test nodes', 'hardening', 'pinning', 'settings sync'] },
    { group: 'Pages', label: 'Nodes / install', href: '/install',    keys: ['nodes', 'install', 'invite', 'enroll'] },
    { group: 'Actions', label: 'Show keyboard shortcuts', action: 'shortcuts', keys: ['shortcuts', 'keys', 'help'] },
    { group: 'Actions', label: 'Sign out',      action: 'logout',    keys: ['logout', 'signout', 'exit'] },
  ];

  const backdrop = document.getElementById('cmdk');
  const input    = document.getElementById('cmdk-input');
  const list     = document.getElementById('cmdk-list');
  if (!backdrop || !input || !list) return;

  let items = STATIC_ITEMS.slice();
  let active = 0;
  let dynamicFetch = null;

  function open() {
    backdrop.classList.add('open');
    input.value = '';
    items = STATIC_ITEMS.slice();
    active = 0;
    render();
    setTimeout(() => input.focus(), 30);
  }
  function close() {
    backdrop.classList.remove('open');
  }
  function render() {
    list.innerHTML = '';
    if (items.length === 0) {
      list.innerHTML = '<li class="cmdk-empty">No matches. Try a different search.</li>';
      return;
    }
    let lastGroup = '';
    items.forEach((it, idx) => {
      if (it.group !== lastGroup) {
        const h = document.createElement('li');
        h.className = 'cmdk-group';
        h.textContent = it.group;
        list.appendChild(h);
        lastGroup = it.group;
      }
      const li = document.createElement('li');
      li.role = 'option';
      const btn = document.createElement('button');
      btn.className = 'cmdk-item' + (idx === active ? ' active' : '');
      btn.dataset.idx = String(idx);
      // Built with textContent: labels are domains, DB names and FTP
      // logins straight from the nodes. (This used to call a global
      // escapeHtml that #271 removed, so the palette threw on open.)
      const lbl = document.createElement('span');
      lbl.textContent = it.label;
      btn.appendChild(lbl);
      if (it.meta) {
        const meta = document.createElement('span');
        meta.className = 'cmdk-meta';
        meta.textContent = it.meta;
        btn.appendChild(meta);
      }
      btn.addEventListener('click', () => activate(idx));
      btn.addEventListener('mouseenter', () => { active = idx; updateActive(); });
      li.appendChild(btn);
      list.appendChild(li);
    });
  }
  function updateActive() {
    list.querySelectorAll('.cmdk-item').forEach((el) => {
      el.classList.toggle('active', Number(el.dataset.idx) === active);
    });
    const cur = list.querySelector('.cmdk-item.active');
    if (cur) cur.scrollIntoView({ block: 'nearest' });
  }
  function activate(idx) {
    const it = items[idx];
    if (!it) return;
    close();
    if (it.action === 'theme') {
      document.getElementById('theme-toggle')?.click();
    } else if (it.action === 'shortcuts') {
      document.getElementById('shortcuts')?.classList.add('open');
    } else if (it.action === 'logout') {
      // Build a tiny form so we go through the CSRF-exempt POST /logout.
      const f = document.createElement('form');
      f.method = 'post';
      f.action = '/logout';
      document.body.appendChild(f);
      f.submit();
    } else if (it.href) {
      location.assign(it.href);
    }
  }
  function filterStatic(q) {
    const needle = q.trim().toLowerCase();
    if (!needle) return STATIC_ITEMS.slice();
    return STATIC_ITEMS.filter((it) =>
      it.label.toLowerCase().includes(needle) ||
      it.keys.some((k) => k.includes(needle))
    );
  }
  async function liveSearch(q) {
    const needle = q.trim();
    if (needle.length < 2) return [];
    if (dynamicFetch) dynamicFetch.abort?.();
    const ac = new AbortController();
    dynamicFetch = ac;
    try {
      const r = await fetch(`/api/search?q=${encodeURIComponent(needle)}`, {
        signal: ac.signal,
        headers: { 'accept': 'application/json' },
      });
      if (!r.ok) return [];
      const j = await r.json();
      const out = [];
      for (const h of (j.hostings || [])) {
        // `matched` = found by an alias / Linux user / DB / FTP login, not
        // the domain: show that name so the hit doesn't look random.
        const meta = h.matched ? `${h.matched} · ${h.state}` : h.state;
        out.push({ group: 'Hostings', label: h.domain, href: `/hostings/${encodeURIComponent(h.domain)}`, meta, keys: [h.domain] });
      }
      for (const u of (j.users || [])) {
        out.push({ group: 'Users', label: u.username, href: '/admin/users', meta: u.role, keys: [u.username] });
      }
      for (const [kind, group] of [['nodes', 'Servers'], ['profiles', 'Plans'], ['packages', 'Care packages']]) {
        for (const n of (j[kind] || [])) {
          out.push({ group, label: n.label, href: n.href, meta: n.meta || '', keys: [n.label] });
        }
      }
      return out;
    } catch (e) {
      return [];
    }
  }
  // Live search asks every node, so wait for a short typing pause instead
  // of firing one cluster fan-out per keystroke.
  let liveTimer = null;
  input.addEventListener('input', () => {
    const q = input.value;
    items = filterStatic(q);
    active = 0;
    render();
    clearTimeout(liveTimer);
    if (q.trim().length < 2) return;
    liveTimer = setTimeout(async () => {
      const live = await liveSearch(q);
      if (input.value === q && live.length) {
        items = [...live, ...filterStatic(q)];
        active = 0;
        render();
      }
    }, 150);
  });
  input.addEventListener('keydown', (ev) => {
    if (ev.key === 'ArrowDown') { active = Math.min(active + 1, items.length - 1); updateActive(); ev.preventDefault(); }
    else if (ev.key === 'ArrowUp')   { active = Math.max(active - 1, 0); updateActive(); ev.preventDefault(); }
    else if (ev.key === 'Enter')     { activate(active); ev.preventDefault(); }
    else if (ev.key === 'Escape')    { close(); ev.preventDefault(); }
  });
  backdrop.addEventListener('click', (ev) => {
    if (ev.target === backdrop) close();
  });

  document.addEventListener('keydown', (ev) => {
    if ((ev.metaKey || ev.ctrlKey) && (ev.key === 'k' || ev.key === 'K')) {
      ev.preventDefault();
      backdrop.classList.contains('open') ? close() : open();
    }
  });

  // Expose for the shortcut overlay.
  window.openCommandPalette = open;
})();

// ============================================================
//  Keyboard shortcuts overlay + global navigation shortcuts.
// ============================================================
(function () {
  const overlay = document.getElementById('shortcuts');
  if (!overlay) return;
  function show() { overlay.classList.add('open'); }
  function hide() { overlay.classList.remove('open'); }
  overlay.addEventListener('click', (ev) => { if (ev.target === overlay) hide(); });

  let lastG = 0;
  document.addEventListener('keydown', (ev) => {
    if (!isShortcutContext(ev)) return;
    if (ev.key === 'Escape') {
      document.querySelectorAll('.cmdk-backdrop.open, .shortcuts-backdrop.open')
        .forEach((el) => el.classList.remove('open'));
      return;
    }
    if (ev.key === '?') { show(); ev.preventDefault(); return; }
    if (ev.key === 'g') { lastG = Date.now(); return; }
    if (Date.now() - lastG < 900 && ev.key.length === 1) {
      const k = ev.key.toLowerCase();
      const map = { h: '/hostings', d: '/', s: '/stats', u: '/admin/users', a: '/audit', p: '/profiles', n: '/install' };
      if (map[k]) { location.assign(map[k]); ev.preventDefault(); }
      lastG = 0;
      return;
    }
    if (ev.key === 'n' || ev.key === 'N') { location.assign('/hostings/new'); ev.preventDefault(); }
    // GitHub/Vercel convention: bare "/" focuses the page's primary
    // search input. Only fires when one exists on the current page,
    // and only outside other text inputs (isShortcutContext guard).
    if (ev.key === '/') {
      const s = document.querySelector('input[type="search"]');
      if (s) {
        s.focus();
        s.select();
        ev.preventDefault();
      }
    }
  });
})();

// Mark inputs as `.touched` after first blur so the red ":invalid"
// border only shows up AFTER the user has interacted — fresh fields
// stay neutral on a freshly-loaded form.
document.addEventListener('blur', (ev) => {
  const t = ev.target;
  if (!t) return;
  if (t.tagName === 'INPUT' || t.tagName === 'TEXTAREA' || t.tagName === 'SELECT') {
    t.classList.add('touched');
  }
}, true);
// Also mark every field as touched on submit attempt so the user
// can see what failed validation if the browser refuses to submit.
document.addEventListener('submit', (ev) => {
  const f = ev.target;
  if (!f || !f.querySelectorAll) return;
  f.querySelectorAll('input, textarea, select').forEach((el) => el.classList.add('touched'));
}, true);

// Care package card: the activate form's price fields show the picked plan's
// price (placeholder, "plan default (monthly)"). Delegated, so it survives the
// card's htmx swap.
document.addEventListener('change', (ev) => {
  const sel = ev.target;
  if (!sel || !sel.matches || !sel.matches('select[data-price-target]')) return;
  const opt = sel.selectedOptions[0];
  if (!opt) return;
  const amount = document.getElementById(sel.dataset.priceTarget);
  if (amount) amount.placeholder = opt.dataset.price || '';
  const iv = document.getElementById(sel.dataset.intervalTarget || '');
  const planOpt = iv && iv.querySelector('option[value=""]');
  if (planOpt) {
    planOpt.textContent = 'plan default' + (opt.dataset.interval ? ' (' + opt.dataset.interval + ')' : '');
  }
});

// Shared: only fire global shortcuts when the user isn't typing.
function isShortcutContext(ev) {
  if (ev.metaKey || ev.ctrlKey || ev.altKey) return false;
  const t = ev.target;
  if (!t) return true;
  const tag = (t.tagName || '').toLowerCase();
  if (tag === 'input' || tag === 'textarea' || tag === 'select') return false;
  if (t.isContentEditable) return false;
  return true;
}

// ============================================================
//  Interactive sparklines — hover tooltips with value + time.
//  Every <svg class="spark-svg" data-points='[...]'> gets a marker
//  dot + vertical line + tooltip that follow the mouse to the
//  nearest data point. The data-points array carries {x, y, v, t}
//  in viewBox coords (0..600 wide, 0..60 tall).
// ============================================================
(function () {
  const NS = 'http://www.w3.org/2000/svg';
  // Each mounted chart's "show the point nearest this clientX".
  const shows = new WeakMap();
  // The live refresh replaces the chart under a still mouse, and the new one
  // hears nothing until the mouse moves again. Knowing where it is lets the
  // tooltip carry over, showing the fresh value.
  let mouse = null;
  document.addEventListener('mousemove', (ev) => { mouse = { x: ev.clientX, y: ev.clientY }; }, { passive: true });
  document.documentElement.addEventListener('mouseleave', () => { mouse = null; });

  function init(svg) {
    let points;
    try { points = JSON.parse(svg.dataset.points); } catch (_) { return; }
    if (!Array.isArray(points) || points.length < 2) return;

    // Tooltip lives in the spark-card parent (or any positioned
    // ancestor we make). We make the SVG's direct parent the
    // anchor so positioning math is uniform.
    const host = svg.parentElement;
    if (!host) return;
    if (getComputedStyle(host).position === 'static') {
      host.style.position = 'relative';
    }
    const tip = document.createElement('div');
    tip.className = 'spark-tip';
    tip.style.display = 'none';
    host.appendChild(tip);

    // Transparent hitbox covering the whole viewBox — guarantees the
    // SVG receives mousemove anywhere in its bounds, not just over
    // the painted area. Inserted FIRST so subsequent paints overlay
    // it visually but it still captures events (with pointer-events:
    // all from CSS).
    const hit = document.createElementNS(NS, 'rect');
    hit.setAttribute('x', '0'); hit.setAttribute('y', '0');
    hit.setAttribute('width', '600'); hit.setAttribute('height', '60');
    hit.setAttribute('class', 'spark-hitbox');
    svg.insertBefore(hit, svg.firstChild);

    // SVG-side marker dot + vertical crosshair line.
    const vline = document.createElementNS(NS, 'line');
    vline.setAttribute('y1', '0'); vline.setAttribute('y2', '60');
    vline.setAttribute('class', 'spark-vline');
    vline.style.display = 'none';
    svg.appendChild(vline);
    const dot = document.createElementNS(NS, 'circle');
    dot.setAttribute('r', '3');
    dot.setAttribute('class', 'spark-dot');
    dot.style.display = 'none';
    svg.appendChild(dot);

    function nearest(svgX) {
      let best = points[0], bestDist = Math.abs(points[0].x - svgX);
      for (const p of points) {
        const d = Math.abs(p.x - svgX);
        if (d < bestDist) { best = p; bestDist = d; }
      }
      return best;
    }

    function show(clientX) {
      const r = svg.getBoundingClientRect();
      if (r.width === 0) return;
      const svgX = ((clientX - r.left) / r.width) * 600;
      const p = nearest(svgX);
      dot.setAttribute('cx', p.x);
      dot.setAttribute('cy', p.y);
      dot.style.display = '';
      vline.setAttribute('x1', p.x);
      vline.setAttribute('x2', p.x);
      vline.style.display = '';
      // Tip position in CSS pixels relative to the host.
      const pxX = (p.x / 600) * r.width;
      const pxY = (p.y / 60) * r.height;
      tip.style.display = '';
      tip.innerHTML = `<strong>${escapeText(p.v)}</strong><span class="spark-tip-t">${escapeText(p.t)}</span>`;
      // Clamp so the tooltip stays inside the host.
      const tipW = tip.offsetWidth || 100;
      let left = pxX + 10;
      if (left + tipW > r.width) left = pxX - tipW - 10;
      // A tip wider than the chart hangs off its left edge, not its right: the
      // chart may end at the edge of a clipping .group.
      tip.style.left = Math.max(Math.min(2, r.width - tipW - 2), left) + 'px';
      tip.style.top = Math.max(2, pxY - 34) + 'px';
    }
    shows.set(svg, show);
    svg.addEventListener('mousemove', (ev) => show(ev.clientX));
    svg.addEventListener('mouseleave', () => {
      tip.style.display = 'none';
      dot.style.display = 'none';
      vline.style.display = 'none';
    });
  }

  function escapeText(s) {
    return String(s).replace(/[&<>]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;' }[c]));
  }

  function mountAll() {
    document.querySelectorAll('svg.spark-svg[data-points]').forEach((el) => {
      if (el.dataset.sparkMounted === '1') return;
      el.dataset.sparkMounted = '1';
      init(el);
    });
  }
  mountAll();
  // Re-mount after HTMX swaps so dynamically-loaded sparklines also wire up.
  document.addEventListener('htmx:afterSettle', mountAll);
  // The live-refresh driver swaps innerHTML without htmx; re-arm hover there too.
  document.addEventListener('live-refresh-swapped', () => {
    mountAll();
    if (!mouse) return;
    const under = document.elementFromPoint(mouse.x, mouse.y);
    const show = under && shows.get(under.closest('svg.spark-svg') || under);
    if (show) show(mouse.x);
  });
})();
})();

(function () {
  'use strict';
  // Legacy role hierarchy — still honoured for the few items whose SERVER gate
  // is role-based, not capability-based (Background jobs = is_admin_or_higher,
  // Nodes/install = is_super_admin). Capability-gated items use data-require-caps.
  const RANK = { 'viewer': 0, 'operator': 1, 'admin': 2, 'super_admin': 3 };
  // Most-restrictive defaults while the fetch is in flight (viewer role, no
  // caps, tenant scope), so a slow network only ever REVEALS items, never
  // briefly flashes a privileged one to someone who can't use it.
  document.body.dataset.role = 'viewer';
  document.body.dataset.caps = '';
  document.body.dataset.scopeAll = 'false';
  // Deployment mode is NOT a permission, so the pessimistic default above
  // is wrong for it: hiding cluster chrome pre-fetch would make a real
  // master flash its nodes UI off on every page load. Seed from the last
  // known value instead, so the steady state never flickers in either
  // direction; a first visit in a fresh browser assumes master, which only
  // ever shows too much for one frame rather than hiding something real.
  try { document.body.dataset.mode = localStorage.getItem('hyperionMode') || 'master'; }
  catch (_) { document.body.dataset.mode = 'master'; }
  apply();

  fetch('/api/me/role', { credentials: 'same-origin' })
    .then(r => r.ok ? r.json() : null)
    .then(me => {
      let role = 'viewer', caps = [], scopeAll = false;
      if (me && typeof me === 'object') {
        role = (me.role || 'viewer').trim();
        if (Array.isArray(me.caps)) caps = me.caps;
        scopeAll = !!me.scope_all;
      }
      document.body.dataset.role = role;
      document.body.dataset.caps = caps.join(' ');
      document.body.dataset.scopeAll = scopeAll ? 'true' : 'false';
      const mode = (me && typeof me.mode === 'string' && me.mode.trim()) || 'master';
      document.body.dataset.mode = mode;
      try { localStorage.setItem('hyperionMode', mode); } catch (_) {}
      // Friendly label for the user-pill — keep in sync with role_label()
      // in handlers/mod.rs.
      const ROLE_LABELS = { super_admin: 'Owner', admin: 'Administrator', operator: 'Operator', customer: 'Customer', viewer: 'Read-only' };
      const pill = document.getElementById('sidebar-role');
      if (pill) pill.textContent = ROLE_LABELS[role] || role;
      apply();
      // For scripts that only make sense for some roles (what's new).
      document.dispatchEvent(new CustomEvent('hyperion:role', { detail: role }));
    })
    .catch(() => apply());
  // Content swapped in without a page load (the hosting detail's in-place
  // saves) has not been through the gates above yet.
  document.addEventListener('live-refresh-swapped', () => apply());

  function apply() {
    const role = document.body.dataset.role || 'viewer';
    const myRank = RANK[role] ?? 0;
    const caps = new Set((document.body.dataset.caps || '').split(/\s+/).filter(Boolean));
    const scopeAll = document.body.dataset.scopeAll === 'true';
    const standalone = document.body.dataset.mode === 'standalone';
    const show = (el, ok) => { el.style.display = ok ? '' : 'none'; };

    // Cluster chrome on a one-server install is noise, not information:
    // node pickers with one entry, "Node" columns that always say the same
    // thing, enrollment invites nobody will redeem. This is presentation
    // only — like every rule here it is NOT a security boundary, so nothing
    // that needs enforcing may rely on it.
    document.querySelectorAll('[data-cluster-only]').forEach(el => show(el, !standalone));
    document.querySelectorAll('[data-standalone-only]').forEach(el => show(el, standalone));

    // Legacy role-rank minimum (data-role-min="admin").
    document.querySelectorAll('[data-role-min]').forEach(el => {
      show(el, myRank >= (RANK[el.dataset.roleMin] ?? 99));
    });
    // Legacy negative role allowlist (data-hide-roles="customer,viewer").
    document.querySelectorAll('[data-hide-roles]').forEach(el => {
      const hide = (el.dataset.hideRoles || '').split(',').map(s => s.trim()).filter(Boolean);
      show(el, !hide.includes(role));
    });
    // Capability gating — the real one. Show only if the user holds ALL the
    // listed caps (space/comma separated) AND, when data-require-scope-all is
    // present, all-hostings scope. Mirrors the server can()/scope_all() gates
    // so the UI never offers something that would 403/redirect. Works for
    // custom roles AND built-ins (both report their caps via /api/me/role).
    document.querySelectorAll('[data-require-caps]').forEach(el => {
      const need = (el.dataset.requireCaps || '').split(/[\s,]+/).map(s => s.trim()).filter(Boolean);
      let ok = need.every(c => caps.has(c));
      if (ok && el.hasAttribute('data-require-scope-all') && !scopeAll) ok = false;
      show(el, ok);
    });
    // data-require-scope-all on its own (admin-scope only, no specific cap).
    document.querySelectorAll('[data-require-scope-all]:not([data-require-caps])').forEach(el => {
      show(el, scopeAll);
    });
    if (role === 'customer') document.body.classList.add('role-customer');
    // Collapse any nav section whose links are now all hidden, so a lone
    // section label ("Security") never lingers above an empty group.
    document.querySelectorAll('.nav-section').forEach(sec => {
      const links = sec.querySelectorAll('.nav-link');
      if (!links.length) return;
      const anyVisible = Array.from(links).some(a => a.style.display !== 'none');
      sec.style.display = anyVisible ? '' : 'none';
    });
  }
})();

(function () {
  'use strict';
  const backdrop = document.getElementById('app-modal-backdrop');
  const modal = document.getElementById('app-modal');
  const titleEl = document.getElementById('app-modal-title-text');
  const bodyEl = document.getElementById('app-modal-body');
  const cancelBtn = document.getElementById('app-modal-cancel');
  const confirmBtn = document.getElementById('app-modal-confirm');
  const requireRow = document.getElementById('app-modal-require-row');
  const requireTokenEl = document.getElementById('app-modal-require-token');
  const requireInput = document.getElementById('app-modal-require-input');
  const checkRow = document.getElementById('app-modal-check-row');
  const checkBox = document.getElementById('app-modal-check');
  const checkLabel = document.getElementById('app-modal-check-label');
  if (!backdrop || !modal) return;
  let requireToken = null;
  // The form field the dialog's checkbox writes to, or null when the form
  // asks for no choice.
  let checkName = null;
  let plain = { body: '', label: '' };
  let ticked = { body: '', label: '' };
  // Fill the body's {note} from a checkbox on the form itself, so the dialog
  // says which way that box went before anything happens.
  function withNote(form, text) {
    const name = form.dataset.confirmNoteField;
    if (!name) return text;
    const box = form.elements[name];
    const note = box && box.checked ? form.dataset.confirmNoteOn : form.dataset.confirmNoteOff;
    return text.replace('{note}', note || '');
  }
  function paintCheck() {
    if (!checkName) return;
    const on = checkBox.checked;
    bodyEl.textContent = on ? ticked.body : plain.body;
    confirmBtn.textContent = on ? ticked.label : plain.label;
  }

  let pendingForm = null;
  let lastFocused = null;

  function open(form) {
    pendingForm = form;
    lastFocused = document.activeElement;
    const title = form.dataset.confirmTitle || 'Are you sure?';
    const body = withNote(form, form.dataset.confirmBody || '');
    const confirmLabel = form.dataset.confirmConfirmLabel || 'Confirm';
    const variant = (form.dataset.confirmVariant || 'primary').toLowerCase();
    titleEl.textContent = title;
    bodyEl.textContent = body;
    confirmBtn.textContent = confirmLabel;
    checkName = (checkRow && form.dataset.confirmCheck && form.dataset.confirmCheckName) || null;
    if (checkName) {
      plain = { body: body, label: confirmLabel };
      ticked = {
        body: withNote(form, form.dataset.confirmBodyChecked || '') || body,
        label: form.dataset.confirmConfirmLabelChecked || confirmLabel,
      };
      checkLabel.textContent = form.dataset.confirmCheck;
      checkBox.checked = form.dataset.confirmCheckDefault === 'on';
      checkRow.style.display = '';
      paintCheck();
    } else if (checkRow) {
      checkRow.style.display = 'none';
    }
    confirmBtn.classList.remove('danger', 'primary');
    confirmBtn.classList.add(variant === 'danger' ? 'danger' : 'primary');
    // Type-to-confirm gate. data-confirm-require="<token>" forces the
    // operator to type <token> exactly before the Confirm button
    // unlocks. We use the hosting domain for delete (and similar
    // destructive actions); typo or wrong domain → button stays
    // disabled. Way harder to accidentally delete the wrong site.
    requireToken = form.dataset.confirmRequire || null;
    if (requireToken) {
      requireTokenEl.textContent = requireToken;
      requireInput.value = '';
      requireRow.style.display = '';
      confirmBtn.disabled = true;
      confirmBtn.style.opacity = '0.5';
      confirmBtn.style.cursor = 'not-allowed';
    } else {
      requireRow.style.display = 'none';
      confirmBtn.disabled = false;
      confirmBtn.style.opacity = '';
      confirmBtn.style.cursor = '';
    }
    backdrop.style.display = 'flex';
    // Focus: type-to-confirm input first (intent is to type), else
    // Cancel button (safer default — Enter on Confirm requires
    // explicit intent).
    setTimeout(() => {
      if (requireToken) requireInput.focus();
      else cancelBtn.focus();
    }, 0);
    document.body.style.overflow = 'hidden';
  }

  if (checkBox) checkBox.addEventListener('change', paintCheck);
  requireInput.addEventListener('input', () => {
    if (!requireToken) return;
    const match = requireInput.value === requireToken;
    confirmBtn.disabled = !match;
    confirmBtn.style.opacity = match ? '' : '0.5';
    confirmBtn.style.cursor = match ? '' : 'not-allowed';
  });
  requireInput.addEventListener('keydown', (ev) => {
    if (ev.key === 'Enter' && !confirmBtn.disabled) {
      ev.preventDefault();
      confirmBtn.click();
    }
  });
  function close() {
    backdrop.style.display = 'none';
    document.body.style.overflow = '';
    pendingForm = null;
    if (lastFocused && lastFocused.focus) lastFocused.focus();
  }
  cancelBtn.addEventListener('click', close);
  backdrop.addEventListener('click', ev => {
    // Click outside the modal panel cancels.
    if (ev.target === backdrop) close();
  });
  document.addEventListener('keydown', ev => {
    if (backdrop.style.display !== 'flex') return;
    if (ev.key === 'Escape') { ev.preventDefault(); close(); }
  });
  confirmBtn.addEventListener('click', () => {
    const f = pendingForm;
    const field = checkName;
    const value = field && checkBox.checked ? '1' : '';
    close();
    if (!f) return;
    // Mark as confirmed so our submit handler lets it through.
    f.dataset.confirmed = '1';
    // Defensive: if the form was disconnected while the dialog was open
    // (a live-refresh region swapped under it — held off above, but belt
    // and braces), submit() on a detached form is a silent no-op. Find the
    // live form for the same action + hidden fields and submit that.
    let target = f;
    if (!f.isConnected) {
      const action = f.getAttribute('action');
      const hidden = {};
      f.querySelectorAll('input[type=hidden]').forEach(i => {
        if (i.name !== field) hidden[i.name] = i.value;
      });
      target = [...document.querySelectorAll(`form[action="${action}"]`)].find(g =>
        Object.entries(hidden).every(([n, v]) => {
          const el = g.querySelector(`input[name="${n}"]`);
          return el && el.value === v;
        })) || null;
      if (target) target.dataset.confirmed = '1';
    }
    if (!target) return;
    if (field) {
      let input = target.querySelector(`input[name="${field}"]`);
      if (!input) {
        input = document.createElement('input');
        input.type = 'hidden';
        input.name = field;
        target.appendChild(input);
      }
      input.value = value;
    }
    if (target.requestSubmit) {
      target.requestSubmit();
    } else {
      target.submit();
    }
  });

  // Capture-phase submit listener so we intercept BEFORE any
  // legacy onsubmit attribute fires. Forms that already confirmed
  // pass through without re-prompting.
  document.addEventListener('submit', ev => {
    const form = ev.target;
    if (!form || !form.dataset || !form.dataset.confirmTitle) return;
    if (form.dataset.confirmed === '1') {
      // Reset for next submit attempt.
      delete form.dataset.confirmed;
      return;
    }
    ev.preventDefault();
    ev.stopPropagation();
    open(form);
  }, true);
})();

// Anchors a footer dropdown (notifications, what's new) to its button.
// Call it AFTER unhiding the dropdown, so its height is real.
function placeDropdown(btn, dropdown) {
  // Horizontal anchor: right-aligned to the viewport edge.
  // On narrow viewports we ignore the bell position and pin the
  // dropdown to both edges with margin — otherwise on phones
  // (where the sidebar is collapsed to a top bar and the bell
  // sits near right edge), the dropdown would render off-screen.
  const r = btn.getBoundingClientRect();
  if (window.innerWidth <= 520) {
    // Full-width-ish on phones — overrides CSS that already
    // does the same at 480px, but covers the 481–520 range.
    dropdown.style.left = '8px';
    dropdown.style.right = '8px';
    dropdown.style.width = 'auto';
  } else {
    // Left-anchor to the bell, then CLAMP so the whole dropdown
    // stays on-screen. The bell lives in the LEFT sidebar, so the
    // old right-anchor (right = innerWidth - bell.right) pushed a
    // 22rem-wide dropdown off the LEFT edge — its left half was
    // clipped by the viewport. Align the dropdown's left with the
    // bell and slide it right only as far as needed to fit.
    dropdown.style.right = '';
    dropdown.style.width = '';
    const width = dropdown.offsetWidth || 352;
    let left = Math.min(r.left, window.innerWidth - width - 8);
    left = Math.max(8, left);
    dropdown.style.left = left + 'px';
  }
  // Vertical anchor: the bell lives in the sidebar FOOTER, so on
  // desktop it sits near the bottom of the viewport — a downward
  // dropdown spills off-screen and the operator sees nothing
  // (the reported bug). Open UPWARD when there isn't enough room
  // below and there is room above; otherwise fall back to down
  // (e.g. the mobile top-bar layout where the bell is up high).
  // Must run AFTER the dropdown is visible so offsetHeight is real
  // — the caller unhides first.
  const gap = 8;
  const h = dropdown.offsetHeight || 0;
  const roomBelow = window.innerHeight - r.bottom;
  const roomAbove = r.top;
  if (roomBelow < h + gap && roomAbove > roomBelow) {
    // Flip up: pin the dropdown's bottom just above the bell.
    dropdown.style.top = '';
    dropdown.style.bottom = (window.innerHeight - r.top + gap) + 'px';
  } else {
    dropdown.style.bottom = '';
    dropdown.style.top = (r.bottom + gap) + 'px';
  }
}

(function () {
  'use strict';
  const btn = document.getElementById('bell-btn');
  const badge = document.getElementById('bell-badge');
  const dropdown = document.getElementById('bell-dropdown');
  const list = document.getElementById('bell-list');
  const markAllBtn = document.getElementById('bell-mark-all');
  if (!btn || !dropdown || !list) return;

  function position() { placeDropdown(btn, dropdown); }

  function csrfToken() {
    // The session_csrf token is available via a cookie set by axum.
    // Fallback: try meta. If neither, /api endpoints accept session-
    // cookie auth and we'll just send an empty token.
    const m = document.cookie.match(/(?:^|; )hyperion_csrf=([^;]+)/);
    return m ? decodeURIComponent(m[1]) : '';
  }

  async function refresh(silent = false) {
    try {
      const r = await fetch('/api/notifications/feed?limit=10', {
        credentials: 'same-origin',
        headers: { 'accept': 'application/json' },
      });
      if (!r.ok) {
        if (!silent) toast?.('Couldn’t load notifications. Try again in a moment.', 'error');
        return;
      }
      const j = await r.json();
      renderFeed(j);
    } catch (_) { /* swallow */ }
  }

  function renderFeed(feed) {
    const total = feed.unread_total || 0;
    if (total > 0) {
      badge.hidden = false;
      badge.textContent = total > 99 ? '99+' : String(total);
    } else {
      badge.hidden = true;
    }
    list.innerHTML = '';
    if (!feed.items || feed.items.length === 0) {
      const li = document.createElement('li');
      li.className = 'bell-empty';
      li.textContent = 'No notifications yet.';
      list.appendChild(li);
      return;
    }
    for (const n of feed.items) {
      const li = document.createElement('li');
      li.className = 'bell-item' + (n.read_at ? '' : ' unread') + ' sev-' + escape(n.severity);
      const a = document.createElement('a');
      // Through the panel's open route: it marks the row read, THEN
      // redirects. A fetch fired on click raced the navigation and was
      // often cancelled, leaving the alert unread.
      a.href = '/notifications/' + encodeURIComponent(n.id) + '/open';
      a.className = 'bell-link';
      a.dataset.id = String(n.id);
      a.innerHTML =
        `<span class="bell-dot"></span>` +
        `<span class="bell-text">` +
          `<strong>${escape(n.title)}</strong>` +
          (n.body ? `<br><span class="bell-body">${escape(n.body)}</span>` : '') +
          `<span class="bell-meta">${fmtAgo(n.created_at)}</span>` +
        `</span>`;
      li.appendChild(a);
      list.appendChild(li);
    }
    // The feed just grew from "Loading…" to its full height; if the
    // dropdown is open, re-anchor so an upward flip stays pinned
    // above the bell instead of overflowing once content settles.
    if (!dropdown.hidden) position();
  }

  async function markAll() {
    try {
      await fetch('/api/notifications/mark-all-read', {
        method: 'POST',
        credentials: 'same-origin',
      });
      refresh(true);
    } catch (_) { /* swallow */ }
  }

  markAllBtn?.addEventListener('click', (ev) => {
    ev.stopPropagation();
    markAll();
  });

  btn.addEventListener('click', (ev) => {
    ev.stopPropagation();
    const open = !dropdown.hidden;
    if (open) {
      dropdown.hidden = true;
      btn.setAttribute('aria-expanded', 'false');
    } else {
      // Unhide BEFORE position() so it can measure the real
      // offsetHeight and decide whether to open up or down.
      dropdown.hidden = false;
      document.dispatchEvent(new CustomEvent('hyperion:footer-panel', { detail: 'bell' }));
      position();
      btn.setAttribute('aria-expanded', 'true');
      refresh(true);
    }
  });
  document.addEventListener('click', (ev) => {
    if (dropdown.hidden) return;
    if (dropdown.contains(ev.target) || btn.contains(ev.target)) return;
    dropdown.hidden = true;
    btn.setAttribute('aria-expanded', 'false');
  });
  window.addEventListener('resize', () => { if (!dropdown.hidden) position(); });
  // One footer panel at a time.
  document.addEventListener('hyperion:footer-panel', (ev) => {
    if (ev.detail === 'bell' || dropdown.hidden) return;
    dropdown.hidden = true;
    btn.setAttribute('aria-expanded', 'false');
  });

  function escape(s) {
    return String(s).replace(/[&<>"']/g, c => ({
      '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
    }[c]));
  }
  function fmtAgo(unix) {
    const now = Math.floor(Date.now() / 1000);
    const dt = now - unix;
    if (dt < 60) return 'just now';
    if (dt < 3600) return Math.floor(dt / 60) + 'm ago';
    if (dt < 86400) return Math.floor(dt / 3600) + 'h ago';
    return Math.floor(dt / 86400) + 'd ago';
  }

  // Poll quietly every 60s for new notifications (mostly so the
  // badge ticks up without a refresh). 60s is gentle on the server
  // and matches the existing scheduler tick cadence.
  // Not from a hidden tab — it catches up as soon as it is looked at.
  refresh(true);
  setInterval(() => { if (!document.hidden) refresh(true); }, 60_000);
  document.addEventListener('visibilitychange', () => { if (!document.hidden) refresh(true); });
})();

// ============================================================
// What's new — the list of added features next to the bell.
// Entries come from /api/whatsnew (compiled into the panel). What
// this browser has already shown is one number in localStorage: the
// highest entry id. Nothing is stored on the server, so a second
// device shows the dot again.
// ============================================================
(function () {
  'use strict';
  const btn = document.getElementById('whatsnew-btn');
  const dot = document.getElementById('whatsnew-dot');
  const dropdown = document.getElementById('whatsnew-dropdown');
  const list = document.getElementById('whatsnew-list');
  if (!btn || !dot || !dropdown || !list) return;

  const KEY = 'hyperion.whatsnew.seen';
  const FRESH_DAYS = 30;
  let entries = null;      // set once the feed has arrived
  let failed = false;
  let seen = readSeen();   // 0 = nothing stored

  // Private windows and blocked site data make localStorage throw or
  // come back empty; a junk value counts as nothing stored.
  function readSeen() {
    try {
      const raw = localStorage.getItem(KEY);
      return /^[1-9]\d*$/.test(raw || '') ? Number(raw) : 0;
    } catch (_) { return 0; }
  }
  function writeSeen(id) {
    try { localStorage.setItem(KEY, String(id)); } catch (_) { /* dot returns next load */ }
  }
  // With nothing stored only recent entries count, so a new colleague
  // (or a new browser) is not greeted by a list that is all highlights.
  function isNew(e) {
    if (seen > 0) return e.id > seen;
    const t = Date.parse(e.date + 'T00:00:00Z');
    return Number.isFinite(t) && Date.now() - t <= FRESH_DAYS * 86400000;
  }

  function setMessage(text) {
    list.textContent = '';
    const li = document.createElement('li');
    li.className = 'bell-empty';
    li.textContent = text;
    list.appendChild(li);
  }

  function render() {
    if (entries === null) { setMessage(failed ? 'Could not load.' : 'Loading\u2026'); return; }
    if (entries.length === 0) { setMessage('Nothing new yet.'); return; }
    list.textContent = '';
    for (const e of entries) {
      const li = document.createElement('li');
      li.className = 'bell-item' + (isNew(e) ? ' unread' : '');
      const a = document.createElement('a');
      a.className = 'bell-link';
      // Panel paths only — never a scheme or another host.
      a.href = /^\/(?!\/)/.test(e.link) ? e.link : '/';
      const mark = document.createElement('span');
      mark.className = 'bell-dot';
      const text = document.createElement('span');
      text.className = 'bell-text';
      const title = document.createElement('strong');
      title.textContent = e.title;
      const body = document.createElement('span');
      body.className = 'bell-body';
      body.textContent = e.body;
      const meta = document.createElement('span');
      meta.className = 'bell-meta';
      const when = document.createElement('span');
      when.textContent = e.date;
      const go = document.createElement('span');
      go.className = 'whatsnew-go';
      go.textContent = e.link_label + ' \u2192';
      meta.append(when, go);
      text.append(title, body, meta);
      a.append(mark, text);
      li.appendChild(a);
      list.appendChild(li);
    }
  }

  function close() {
    if (dropdown.hidden) return;
    dropdown.hidden = true;
    btn.setAttribute('aria-expanded', 'false');
  }

  function open() {
    // Render with the OLD mark so what is new stays highlighted while
    // the panel is open, then remember that it has been shown.
    render();
    dropdown.hidden = false;
    document.dispatchEvent(new CustomEvent('hyperion:footer-panel', { detail: 'whatsnew' }));
    placeDropdown(btn, dropdown);
    btn.setAttribute('aria-expanded', 'true');
    markSeen();
  }

  // The list is on screen: remember its newest id and drop the dot.
  function markSeen() {
    if (entries && entries.length) {
      const top = Math.max(...entries.map(e => e.id));
      if (top > seen) { seen = top; writeSeen(top); }
    }
    dot.hidden = true;
  }

  btn.addEventListener('click', (ev) => {
    ev.stopPropagation();
    if (dropdown.hidden) open(); else close();
  });
  document.addEventListener('click', (ev) => {
    if (dropdown.hidden) return;
    if (dropdown.contains(ev.target) || btn.contains(ev.target)) return;
    close();
  });
  document.addEventListener('keydown', (ev) => { if (ev.key === 'Escape') close(); });
  document.addEventListener('hyperion:footer-panel', (ev) => {
    if (ev.detail !== 'whatsnew') close();
  });
  window.addEventListener('resize', () => { if (!dropdown.hidden) placeDropdown(btn, dropdown); });

  // Once per page load: the list only changes with a release. Not before
  // the role is known — the feed refuses customers and viewers, and a
  // refused request on every page is noise in their console and our logs.
  document.addEventListener('hyperion:role', (ev) => {
    if (ev.detail === 'customer' || ev.detail === 'viewer') { failed = true; return; }
    fetch('/api/whatsnew', { credentials: 'same-origin', headers: { accept: 'application/json' } })
      .then(r => (r.ok ? r.json() : null))
      .then(j => {
        if (!j || !Array.isArray(j.entries)) { failed = true; }
        else { entries = j.entries; }
        if (dropdown.hidden) {
          dot.hidden = !(entries || []).some(isNew);
        } else {
          // Opened while loading: draw it now, and it counts as shown.
          render();
          placeDropdown(btn, dropdown);
          markSeen();
        }
      })
      .catch(() => { failed = true; if (!dropdown.hidden) render(); });
  }, { once: true });
})();

// ============================================================
//  Trash sidebar badge — separate poll from the notification
//  bell so a slow notification probe doesn't delay the trash
//  count and vice versa. /api/trash-count returns {"count": N}.
//  Hidden when N == 0 so the sidebar stays quiet on empty
//  clusters.
// ============================================================
(function () {
  'use strict';
  const badge = document.getElementById('nav-trash-badge');
  if (!badge) return;
  async function pollTrash() {
    try {
      const r = await fetch('/api/trash-count', {
        credentials: 'same-origin',
        headers: { 'accept': 'application/json' },
      });
      if (!r.ok) return;
      const j = await r.json();
      const n = Number(j.count || 0);
      if (n > 0) {
        badge.hidden = false;
        badge.textContent = n > 99 ? '99+' : String(n);
      } else {
        badge.hidden = true;
      }
    } catch (_) { /* swallow */ }
  }
  // A hidden tab does not poll (each poll can be a cluster fan-out on a
  // cold cache); it checks once as soon as it is looked at again.
  pollTrash();
  setInterval(() => { if (!document.hidden) pollTrash(); }, 60_000);
  document.addEventListener('visibilitychange', () => { if (!document.hidden) pollTrash(); });
})();

// ============================================================
//  Session watchdog. A page left open past its session showed a
//  fully-populated panel that was, in fact, logged out — every
//  number on it stale, every button about to bounce to /login.
//  That is worse than being logged out visibly: it looks live.
//
//  /api/me/role sits behind the auth middleware, so an expired
//  session answers with a redirect to the login page rather than
//  JSON. `fetch` follows that redirect transparently, so the tell
//  is the FINAL url, not the status.
// ============================================================
(function () {
  'use strict';
  let goneAlready = false;
  async function check() {
    if (document.hidden || goneAlready) return;
    try {
      const r = await fetch('/api/me/role', {
        credentials: 'same-origin',
        headers: { 'accept': 'application/json' },
      });
      const loggedOut = r.status === 401
        || /\/login(\?|$)/.test(new URL(r.url, location.href).pathname + location.search)
        || new URL(r.url, location.href).pathname === '/login';
      if (!loggedOut) return;
      goneAlready = true;
      // Carry where they were, so signing back in returns them to it
      // instead of the dashboard.
      const back = encodeURIComponent(location.pathname + location.search);
      location.href = '/login?error=expired&next=' + back;
    } catch (_) {
      // Network blip — say nothing. Bouncing someone to /login because
      // their wifi dropped for two seconds would be its own bug.
    }
  }
  setInterval(check, 60_000);
  // Coming back to a tab is exactly when a session has most likely
  // lapsed, so check then rather than waiting out the interval.
  document.addEventListener('visibilitychange', () => { if (!document.hidden) check(); });
})();

// ============================================================
//  Update in progress. update.sh writes a small status file from
//  its first step and the panel vhost serves it from disk at
//  /_hyperion/update-status (404 = no update running). Fetching and
//  building take minutes while the panel keeps serving, so without
//  this an open tab looked perfectly normal right up to the moment
//  its next click hit the 503 — and the "updating" page was only
//  ever seen by whoever happened to load a page in that window.
//
//  Now: a banner says an update is running and which step; once the
//  panel is actually down (nginx tags its stand-in page with
//  X-Hyperion-Maintenance) the tab moves onto the updating page,
//  which brings it back when the new version answers. A tab with a
//  half-filled form stays put and says so instead — navigating would
//  throw the typing away.
// ============================================================
(function () {
  'use strict';
  const main = document.querySelector('main.content');
  if (!main) return;
  const STATUS_URL = '/_hyperion/update-status';
  const POLL_MS = 15_000;
  const FAST_MS = 3_000;            // once the stop is near
  const STALE_SECS = 2 * 3600;      // a leftover file, not an update
  const STEP = {
    fetch: 'fetching the new version',
    download: 'downloading the new version',
    build: 'building from source',
    wait: 'waiting for running jobs to finish',
    stop: 'stopping the panel',
    install: 'installing the new version',
    configure: 'refreshing configuration',
    migrate: 'checking database migrations',
    start: 'starting the panel',
    rollback: 'restoring the previous version',
  };
  // From here on the panel is down or about to be.
  const OFFLINE = new Set(['stop', 'install', 'configure', 'migrate', 'start', 'rollback']);

  let banner = null;
  let seen = false;     // this tab saw an update running
  let done = false;     // navigated away, or no status endpoint here
  let dirty = false;
  let timer = null;
  document.addEventListener('input', (e) => {
    if (e.target instanceof Element && e.target.closest('form')) dirty = true;
  }, true);
  document.addEventListener('submit', () => { dirty = false; }, true);

  function show(kind, html) {
    if (!banner) {
      banner = document.createElement('div');
      banner.setAttribute('role', 'status');
      main.prepend(banner);
    }
    banner.className = 'alert alert-' + kind;
    if (banner.innerHTML !== html) banner.innerHTML = html;
  }
  function hide() { banner?.remove(); banner = null; }

  // The panel is down once `/` is answered by nginx's stand-in page.
  async function panelDown() {
    try {
      const r = await fetch('/', { method: 'HEAD', cache: 'no-store', redirect: 'manual', credentials: 'same-origin' });
      return !!r.headers.get('X-Hyperion-Maintenance');
    } catch (_) {
      return false;
    }
  }

  function schedule(ms) {
    clearTimeout(timer);
    if (!done) timer = setTimeout(check, ms);
  }

  async function check() {
    if (done) return;
    if (document.hidden) { schedule(POLL_MS); return; }
    let r;
    try {
      r = await fetch(STATUS_URL, { cache: 'no-store', redirect: 'manual', credentials: 'same-origin' });
    } catch (_) {
      schedule(POLL_MS);
      return;
    }
    // A redirect means hyperion-web answered (the panel is reached without
    // the vhost that serves the file): there is nothing to poll here.
    if (r.type === 'opaqueredirect') { done = true; return; }
    let st = null;
    if (r.ok && (r.headers.get('Content-Type') || '').includes('json')) {
      try { st = await r.json(); } catch (_) { st = null; }
    }
    const date = Date.parse(r.headers.get('Date') || '');
    const now = Math.floor((isNaN(date) ? Date.now() : date) / 1000);
    const live = st && st.state === 'running' && typeof st.updated === 'number'
      && now - st.updated < STALE_SECS;

    if (!live) {
      if (seen && r.status === 404) {
        show('ok', '<strong>Hyperion was updated.</strong> '
          + '<a href="" data-update-reload>Reload</a> to use the new version.');
      } else if (!seen) {
        hide();
      }
      schedule(POLL_MS);
      return;
    }

    seen = true;
    const step = STEP[st.step] || 'updating';
    const pct = st.step === 'build' && typeof st.progress === 'number' ? ' · ' + st.progress + '%' : '';
    if (OFFLINE.has(st.step) && await panelDown()) {
      if (!dirty) {
        done = true;
        // replace(), not reload(): never re-POST what rendered this page.
        location.replace(location.href);
        return;
      }
      show('warn', '<strong>The panel is offline while the update installs</strong> (' + step + '). '
        + 'Your unsaved changes are still on this page — submit them once the update has finished.');
      schedule(FAST_MS);
      return;
    }
    show('info', '<strong>Hyperion is updating</strong> — ' + step + pct + '. '
      + 'The panel keeps working until the new version is installed, then goes offline '
      + 'for a moment; this page reconnects by itself.');
    schedule(OFFLINE.has(st.step) || st.step === 'wait' ? FAST_MS : POLL_MS);
  }

  main.addEventListener('click', (e) => {
    if (e.target instanceof Element && e.target.closest('[data-update-reload]')) {
      e.preventDefault();
      location.replace(location.href);
    }
  });
  // A request that landed on the stand-in page: look now, not in 15s.
  document.addEventListener('htmx:responseError', (ev) => {
    if (ev.detail?.xhr?.getResponseHeader('X-Hyperion-Maintenance')) schedule(0);
  });
  document.addEventListener('visibilitychange', () => { if (!document.hidden) schedule(0); });
  check();
})();

// ============================================================
//  Click-to-copy. Any element with `data-copy="<text>"` copies it
//  and says so in place. Generic on purpose — connection details,
//  paths and hostnames are all things an operator is about to
//  paste somewhere, and selecting them by hand from a sentence is
//  fiddly and error-prone.
//
//  navigator.clipboard needs a secure context; on plain HTTP it is
//  undefined. Fall back to the old execCommand path rather than
//  silently doing nothing, since a panel reached by IP over http
//  is exactly where someone is setting up their first site.
// ============================================================
(function () {
  'use strict';
  function flash(el, msg, ok) {
    const prev = el.getAttribute('data-copy-label') || el.textContent;
    el.setAttribute('data-copy-label', prev);
    el.classList.add(ok ? 'copied' : 'copy-failed');
    const badge = el.querySelector('.copy-hint');
    if (badge) badge.textContent = msg;
    setTimeout(() => {
      el.classList.remove('copied', 'copy-failed');
      if (badge) badge.textContent = 'click to copy';
    }, 1600);
  }
  async function copy(text) {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      return;
    }
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand('copy');
    document.body.removeChild(ta);
    if (!ok) throw new Error('copy rejected');
  }
  document.addEventListener('click', async (e) => {
    const el = e.target.closest('[data-copy]');
    if (!el) return;
    try {
      await copy(el.getAttribute('data-copy') || '');
      flash(el, 'copied', true);
    } catch (_) {
      flash(el, 'press ctrl+C', false);
    }
  });
})();

// ============================================================
//  WordPress plugin import: once the plugin is on its way, the
//  next thing to press is Generate code.
// ============================================================
document.addEventListener('click', (e) => {
  const link = e.target.closest('[data-wpm-download]');
  if (!link) return;
  link.classList.remove('primary');
  link.closest('[data-wpm-step]')?.classList.add('is-done');
  document.querySelector('[data-wpm-mint]')?.classList.add('primary');
});

// ============================================================
//  Sidebar status dots — monitoring / WordPress updates / certs.
//  One request for all three, so the dots can never disagree with
//  each other, and a hiccup in one RPC does not turn the sidebar
//  red. Green means "checked, nothing wrong" — which is only
//  honest if we have actually heard back, so nothing is painted
//  until a response arrives.
// ============================================================
(function () {
  'use strict';
  const targets = [
    ['nav-monitoring-dot', 'monitors_down', 'site', 'down'],
    ['nav-wp-dot', 'wp_outdated', 'site', 'waiting on you for WordPress updates'],
    ['nav-certs-dot', 'certs_expiring', 'certificate', 'expiring within 14 days'],
  ];
  // The Docker entry is hidden until the module is on, then carries the same
  // kind of dot. Hidden again if the module is removed while the tab is open.
  const dockerLink = document.getElementById('nav-docker');
  const dockerDot = document.getElementById('nav-docker-dot');
  if (!targets.some(([id]) => document.getElementById(id)) && !dockerLink) return;
  function paint(el, n, noun, suffix) {
    if (!el) return;
    el.hidden = false;
    if (n > 0) {
      el.textContent = n > 99 ? '99+' : String(n);
      el.className = 'nav-status-dot bad';
      el.title = n + ' ' + noun + (n === 1 ? '' : 's') + ' ' + suffix;
    } else {
      el.textContent = '';
      el.className = 'nav-status-dot good';
      el.title = 'Nothing needs attention';
    }
  }
  async function poll() {
    if (document.hidden) return;
    try {
      const r = await fetch('/api/nav-status', {
        credentials: 'same-origin',
        headers: { 'accept': 'application/json' },
      });
      if (!r.ok) return;
      const j = await r.json();
      targets.forEach(([id, key, noun, suffix]) =>
        paint(document.getElementById(id), Number(j[key] || 0), noun, suffix));
      const dockerOn = j.docker_installed === true;
      if (dockerLink) dockerLink.hidden = !dockerOn;
      if (dockerDot) {
        if (dockerOn) paint(dockerDot, Number(j.docker_problems || 0), 'problem', 'in Docker');
        else dockerDot.hidden = true;
      }
    } catch (_) { /* leave the dots as they were */ }
  }
  poll();
  setInterval(poll, 60_000);
})();

// ============================================================
//  Running jobs: the bottom progress toast AND the sidebar badge.
//  One poll of /api/jobs-active feeds both — the badge used to have
//  its own 10-second poll of /api/jobs-running-count, the same
//  query, on every page, hidden tab or not. Hidden when 0 so a
//  quiet cluster doesn't draw the eye.
// ============================================================
(function () {
  'use strict';
  const box = document.getElementById('job-toast');
  const badge = document.getElementById('nav-jobs-badge');
  if (!box && !badge) return;
  // /api/jobs-active lists at most this many.
  const LIST_CAP = 50;
  function setBadge(n) {
    if (!badge) return;
    badge.hidden = n === 0;
    badge.textContent = n >= LIST_CAP ? LIST_CAP + '+' : String(n);
  }
  function el(tag, cls, text) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text != null) e.textContent = text;
    return e;
  }
  function human(k) { return (k || 'job').replace(/_/g, ' '); }
  // Rows shown before the rest fold into "and N more".
  const SHOWN = 3;
  // Folded to its header for this browser tab; a reload keeps the choice.
  const FOLD_KEY = 'hyperion.jobdock.folded';
  // On a phone the panel would cover a third of the page, so it starts
  // folded there until the person opens it.
  function folded() {
    try {
      const v = sessionStorage.getItem(FOLD_KEY);
      if (v === null) return window.matchMedia('(max-width: 640px)').matches;
      return v === '1';
    } catch (_) { return false; }
  }
  function setFolded(v) { try { sessionStorage.setItem(FOLD_KEY, v ? '1' : '0'); } catch (_) { /* private mode */ } }
  function render(jobs) {
    const isFolded = folded();
    const frag = document.createDocumentFragment();
    const head = el('button', 'job-dock-head');
    head.type = 'button';
    head.setAttribute('aria-expanded', String(!isFolded));
    head.appendChild(el('span', 'job-dock-pulse'));
    head.appendChild(el('span', 'job-dock-count', jobs.length + (jobs.length === 1 ? ' job running' : ' jobs running')));
    head.appendChild(el('span', 'job-dock-fold', isFolded ? 'Show' : 'Hide'));
    head.addEventListener('click', function () { setFolded(!folded()); render(jobs); });
    frag.appendChild(head);
    if (!isFolded) {
      const list = el('div', 'job-dock-list');
      jobs.slice(0, SHOWN).forEach(function (j) {
        const pct = Math.max(0, Math.min(100, Number(j.pct) || 0));
        const a = el('a', 'job-dock-row');
        a.href = '/jobs/' + encodeURIComponent(j.id);
        const top = el('div', 'job-dock-top');
        top.appendChild(el('span', 'job-dock-title', (j.label || human(j.kind)) + (j.target ? (' · ' + j.target) : '')));
        top.appendChild(el('span', 'job-dock-pct', pct + '%'));
        a.appendChild(top);
        if (j.step) a.appendChild(el('div', 'job-dock-step', j.step));
        const bar = el('div', 'job-dock-bar');
        bar.setAttribute('role', 'progressbar');
        bar.setAttribute('aria-valuemin', '0');
        bar.setAttribute('aria-valuemax', '100');
        bar.setAttribute('aria-valuenow', String(pct));
        const fill = el('div', 'job-dock-fill');
        fill.style.width = pct + '%';
        bar.appendChild(fill);
        a.appendChild(bar);
        list.appendChild(a);
      });
      frag.appendChild(list);
      const foot = el('a', 'job-dock-all', jobs.length > SHOWN ? ('And ' + (jobs.length - SHOWN) + ' more. All background jobs') : 'All background jobs');
      foot.href = '/jobs';
      frag.appendChild(foot);
    }
    box.replaceChildren(frag);
  }
  async function poll() {
    try {
      const r = await fetch('/api/jobs-active', { credentials: 'same-origin', headers: { accept: 'application/json' } });
      if (!r.ok) return false;
      const jobs = await r.json();
      setBadge(Array.isArray(jobs) ? jobs.length : 0);
      if (!box) return Array.isArray(jobs) && jobs.length > 0;
      if (!Array.isArray(jobs) || !jobs.length) { box.hidden = true; box.replaceChildren(); return false; }
      box.hidden = false;
      render(jobs);
      return true;
    } catch (_) { /* swallow */ }
    return false;
  }
  // Adaptive cadence. This ran every three seconds on EVERY page, whether
  // or not anything was running — a browser left open was twenty requests a
  // minute, for ever, to say "still nothing". Three seconds is right while
  // a job is in flight and the bar is moving; when idle, half a minute is
  // plenty for a job started elsewhere to show up. A hidden tab does not
  // poll at all, and checks once as soon as it comes back.
  const BUSY_MS = 3000;
  const IDLE_MS = 30000;
  let timer = null;
  function schedule(ms) {
    if (timer) clearTimeout(timer);
    timer = setTimeout(run, ms);
  }
  async function run() {
    if (document.hidden) {
      schedule(IDLE_MS);
      return;
    }
    const busy = await poll();
    schedule(busy ? BUSY_MS : IDLE_MS);
  }
  document.addEventListener('visibilitychange', function () {
    if (!document.hidden) schedule(0);
  });
  schedule(0);
})();

// Flicker-free live refresh. Any element with `data-live-refresh="<secs>"` and
// an `id` re-fetches THIS page in the background and swaps ONLY that element's
// innerHTML from the fresh copy — no full-page reload, so scroll, focus, and
// everything outside the region are untouched (that's what caused the flicker).
(function () {
  'use strict';
  const nodes = document.querySelectorAll('[data-live-refresh][id]');
  if (!nodes.length) return;
  let lastClick = 0;
  document.addEventListener('click', () => { lastClick = Date.now(); }, true);
  function inputFocused(root) {
    const a = document.activeElement;
    if (!a || !root.contains(a)) return false;
    const t = (a.tagName || '').toLowerCase();
    return t === 'input' || t === 'textarea' || t === 'select' || a.isContentEditable;
  }
  const ticks = [];
  nodes.forEach((node) => {
    const secs = parseInt(node.getAttribute('data-live-refresh'), 10);
    if (!secs || secs < 2) return;
    const id = node.id;
    async function tick(force) {
      // Skip while hidden, mid-interaction, or typing inside the region.
      // `force` (bfcache restore) bypasses the click cooldown but still
      // respects hidden + focus so we never clobber what the user is doing.
      if (document.hidden) return;
      // Not on screen — a region inside a tab panel nobody has opened. This
      // refetches the WHOLE page to swap one region, so it was a full render
      // of the hosting detail every fifteen seconds for an operator sitting
      // on a different tab. `offsetParent` is null for `display:none`.
      if (!node.offsetParent && node.style.position !== 'fixed') return;
      if (!force && Date.now() - lastClick < 4000) return;
      if (inputFocused(node)) return;
      // Never swap the region out from under an OPEN confirm dialog. The
      // form the dialog is about to submit lives inside a live-refresh
      // region (the backup Delete / Restore / DB-only buttons all do), and
      // replacing innerHTML disconnects it. The confirmed submit then calls
      // requestSubmit() on a form no longer in the document, which browsers
      // silently ignore — so the operator confirms "Delete backup" and
      // nothing happens. Hold the refresh while any dialog is up.
      const confirmModal = document.getElementById('app-modal-backdrop');
      if (confirmModal && confirmModal.style.display === 'flex') return;
      try {
        // no-store: the whole point is to defeat the stale HTTP cache the
        // user had to F5 past. Always pull a fresh render.
        const asked = location.href;
        const r = await fetch(asked, { credentials: 'same-origin', cache: 'no-store' });
        if (!r.ok) return;
        const doc = new DOMParser().parseFromString(await r.text(), 'text/html');
        // The page moved on in place (the /stats period picker) while this was
        // in flight: this answer is for a view nobody is looking at any more.
        if (location.href !== asked) return;
        const fresh = doc.getElementById(id);
        const cur = document.getElementById(id);
        // Re-check after the await: a dialog may have opened while the
        // fetch was in flight, and swapping now would disconnect its form
        // just the same.
        if (confirmModal && confirmModal.style.display === 'flex') return;
        if (fresh && cur && fresh.innerHTML !== cur.innerHTML) {
          cur.innerHTML = fresh.innerHTML;
          document.dispatchEvent(new CustomEvent('live-refresh-swapped'));
        }
      } catch (_) { /* swallow — try again next tick */ }
    }
    ticks.push(tick);
    // The interval is re-read from the attribute rather than captured, so a
    // control on the page can retune it live — see the refresh picker on
    // /stats. One timer, restarted; never two racing each other.
    let timer = null;
    // An explicit "0" means paused (the /stats picker's "Paused"); anything
    // else unusable falls back to the interval the page shipped with.
    function paused() { return node.getAttribute('data-live-refresh') === '0'; }
    function period() {
      const v = parseInt(node.getAttribute('data-live-refresh'), 10);
      return (!v || v < 2) ? secs * 1000 : v * 1000;
    }
    function arm() {
      if (timer) clearInterval(timer);
      timer = paused() ? null : setInterval(tick, period());
    }
    arm();
    node.addEventListener('live-refresh-changed', arm);
    document.addEventListener('visibilitychange', () => {
      if (timer) clearInterval(timer);
      timer = null;
      // Nothing ticks while hidden — a background tab polling every 5 s is
      // just load on the box for a page nobody is looking at.
      if (!document.hidden) { arm(); if (!paused()) tick(true); }
    });
  });
  // Back/forward navigation restores a frozen page from the bfcache with
  // whatever data it had when the user left — the exact "I had to F5 to see
  // the new backup" case. Refresh every region promptly on restore.
  window.addEventListener('pageshow', (e) => {
    if (e.persisted) ticks.forEach((t) => t(true));
  });
})();

// Visibility-gated htmx polling. An element marked
// `data-poll-visible data-poll-ms="30000"` with `hx-trigger="poll-tick"` is
// asked to refresh on that cadence, but ONLY while it is actually on screen.
//
// htmx's own `every 30s` cannot do this. Its polling loop fires on a timer
// with no visibility test at all, and a `display:none` element polls exactly
// as hard as a visible one — the per-hosting jobs panel lives on the Backups
// tab and was reaching the owning node every thirty seconds for an operator
// sitting on Overview. htmx does support a `[expr]` trigger filter, which
// would gate it, but that filter is compiled with `Function()`; our CSP
// grants no 'unsafe-eval', so the compile throws, htmx catches it, drops the
// filter and polls anyway. Failing open is the worst case: the gate looks
// present in the markup and does nothing.
//
// So the cadence lives here, next to the rules it has to share:
// nothing ticks in a hidden browser tab, and nothing ticks for a panel whose
// UI tab is closed. Opening the tab resumes on the next beat — no catch-up
// burst, because the panel re-renders from scratch anyway.
(function () {
  // One timer for the page, not one per element: the elements are swapped
  // out by htmx on every refresh (hx-swap="outerHTML"), so a per-element
  // interval would keep firing against a detached node while the fresh one
  // armed a second timer. Re-querying each beat sidesteps that entirely.
  const BEAT_MS = 1000;
  const last = new Map();
  setInterval(function () {
    if (document.hidden) return;
    const now = Date.now();
    document.querySelectorAll('[data-poll-visible][id]').forEach(function (node) {
      // `offsetParent` is null for display:none — the closed-tab case.
      if (!node.offsetParent) return;
      const ms = parseInt(node.getAttribute('data-poll-ms'), 10) || 30000;
      const key = node.id;
      const prev = last.get(key);
      if (prev && now - prev < ms) return;
      last.set(key, now);
      // First sighting: record the time and wait a full period rather than
      // firing at once. The panel was rendered with the page, so its content
      // is already current; an immediate hit would just duplicate that.
      if (!prev) return;
      if (window.htmx) window.htmx.trigger(node, 'poll-tick');
    });
  }, BEAT_MS);
})();

// ============================================================
//  Sidebar: the search button, and navigation groups that fold.
//  A folded group still says when something inside it wants
//  attention: it borrows the badges its links already carry, so
//  there is no second poll and no second source of truth.
// ============================================================
(function () {
  'use strict';
  const search = document.getElementById('nav-search');
  if (search) {
    // The palette already listens for Ctrl/⌘ K; pressing the button is
    // that same shortcut, so the two can never drift apart.
    search.addEventListener('click', function () {
      document.dispatchEvent(new KeyboardEvent('keydown', { key: 'k', ctrlKey: true, bubbles: true }));
    });
    if (!/Mac|iPhone|iPad/.test(navigator.platform || '')) {
      const k = search.querySelector('kbd');
      if (k) k.textContent = 'Ctrl K';
    }
  }
  const groups = Array.from(document.querySelectorAll('.nav-group[data-group]'));
  if (!groups.length) return;
  const KEY = 'hyperion.nav.open';
  function saved() {
    try { return JSON.parse(localStorage.getItem(KEY) || '[]'); } catch (_) { return []; }
  }
  const remembered = saved();
  groups.forEach(function (g) {
    if (remembered.indexOf(g.dataset.group) !== -1) g.open = true;
    g.addEventListener('toggle', function () {
      const open = groups.filter(function (x) { return x.open; }).map(function (x) { return x.dataset.group; });
      try { localStorage.setItem(KEY, JSON.stringify(open)); } catch (_) { /* private mode */ }
      paint();
    });
  });
  function shown(el) {
    const link = el.closest('.nav-link');
    return !el.hidden && link && !link.hidden && link.style.display !== 'none';
  }
  function paint() {
    groups.forEach(function (g) {
      const badge = g.querySelector('.nav-group-badge');
      if (!badge) return;
      let bad = 0;
      let busy = 0;
      g.querySelectorAll('.nav-status-dot.bad').forEach(function (d) {
        if (shown(d)) bad += parseInt(d.textContent, 10) || 1;
      });
      g.querySelectorAll('.tab-badge').forEach(function (b) {
        if (shown(b)) busy += parseInt(b.textContent, 10) || 0;
      });
      const text = bad ? String(bad) : busy ? String(busy) : '';
      const hide = g.open || !text;
      const cls = 'nav-group-badge' + (bad ? ' bad' : '');
      if (badge.hidden !== hide) badge.hidden = hide;
      if (badge.textContent !== text) badge.textContent = text;
      if (badge.className !== cls) badge.className = cls;
      const title = bad ? bad + ' need attention inside' : busy ? busy + ' in progress inside' : '';
      if (badge.title !== title) badge.title = title;
    });
  }
  let queued = false;
  const nav = document.querySelector('.sidebar-nav');
  if (nav && window.MutationObserver) {
    new MutationObserver(function (muts) {
      // Our own writes to the group badge would otherwise wake us again.
      if (muts.every(function (m) { return m.target.classList && m.target.classList.contains('nav-group-badge'); })) return;
      if (queued) return;
      queued = true;
      requestAnimationFrame(function () { queued = false; paint(); });
    }).observe(nav, { subtree: true, attributes: true, attributeFilter: ['hidden', 'class', 'style'], childList: true, characterData: true });
  }
  paint();
})();

// ============================================================
//  Tooltips for marks drawn on the server: a chart column or an
//  hour bar carries its sentence in `data-tip`. One listener on the
//  document, so a fragment htmx swaps in answers the pointer at
//  once, and after a swap under a still mouse the tooltip is read
//  again from whatever now lies under it.
// ============================================================
(function () {
  'use strict';
  var tip = null;
  var mouse = null;
  function hide() { if (tip) tip.hidden = true; }
  function show(el, x, y) {
    if (!tip) {
      tip = document.createElement('div');
      tip.className = 'vis-tip';
      // The same figures are in a table or a label for screen readers.
      tip.setAttribute('aria-hidden', 'true');
      document.body.appendChild(tip);
    }
    tip.textContent = el.getAttribute('data-tip') || '';
    tip.hidden = false;
    var w = tip.offsetWidth, h = tip.offsetHeight;
    var left = Math.min(Math.max(8, x + 12), window.innerWidth - w - 8);
    var top = y - h - 12;
    if (top < 8) top = y + 16;
    tip.style.left = left + 'px';
    tip.style.top = top + 'px';
  }
  function at(x, y) {
    var under = document.elementFromPoint(x, y);
    var el = under && under.closest ? under.closest('[data-tip]') : null;
    if (el) show(el, x, y); else hide();
  }
  document.addEventListener('pointermove', function (ev) {
    mouse = { x: ev.clientX, y: ev.clientY };
    var el = ev.target && ev.target.closest ? ev.target.closest('[data-tip]') : null;
    if (el) show(el, ev.clientX, ev.clientY); else hide();
  }, { passive: true });
  document.addEventListener('pointerdown', function (ev) { at(ev.clientX, ev.clientY); }, { passive: true });
  document.documentElement.addEventListener('pointerleave', function () { mouse = null; hide(); });
  document.addEventListener('scroll', hide, { passive: true, capture: true });
  ['htmx:afterSwap', 'htmx:afterSettle', 'live-refresh-swapped'].forEach(function (name) {
    document.addEventListener(name, function () {
      if (mouse) at(mouse.x, mouse.y); else hide();
    });
  });
})();
