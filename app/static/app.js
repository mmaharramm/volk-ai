/* Volk global UI helpers: API, tabs, modals, sidebar, evidence viewer. */
(function () {
  'use strict';
  const csrfMeta = document.querySelector('meta[name="csrf-token"]');
  let CSRF = csrfMeta ? csrfMeta.getAttribute('content') : ''; // changes with every sign-in

  window.Volk = window.Volk || {};
  window.Volk.icon = (name) => '<svg class="ico" aria-hidden="true"><use href="#i-' + name + '"/></svg>';
  const calm = window.matchMedia('(prefers-reduced-motion: reduce)');
  const glide = () => (calm.matches ? 'auto' : 'smooth');
  // Everything that stays at the top of the window while a case is scrolled.
  function stickyOffset() {
    const bar = document.querySelector('.topbar'), tabs = document.querySelector('.tabs');
    return (bar ? bar.offsetHeight : 0) + (tabs ? tabs.offsetHeight : 0) + 18;
  }
  const scrollInto = (row, item, gap) => { row.scrollLeft += item.getBoundingClientRect().left - row.getBoundingClientRect().left - gap; };

  window.Volk.toast = function (message, type) {
    const el = document.getElementById('toast');
    if (!el) return;
    el.textContent = message;
    el.className = 'toast show ' + (type || 'ok');
    clearTimeout(window.__volkToast);
    window.__volkToast = setTimeout(() => { el.className = 'toast'; }, 4200);
  };

  window.Volk.api = async function (path, method, body) {
    const opts = { method: method || 'GET', headers: { 'Accept': 'application/json' }, credentials: 'same-origin' };
    if (method && method !== 'GET' && method !== 'HEAD') {
      opts.headers['X-CSRF-Token'] = CSRF;
      opts.headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(body || {});
    }
    let res;
    try {
      res = await fetch(path, opts);
    } catch (err) {
      setOnline(false);
      throw new Error('Network error: could not reach the Volk server.');
    }
    setOnline(true);
    let data = null;
    try { data = await res.json(); } catch (e) { data = null; }
    if (res.status === 401) {
      if (!data || data.code !== 'sign_in' || path === '/api/account/sign-out-everywhere') { window.location.href = '/login?next=' + encodeURIComponent(location.pathname + location.search); throw new Error('Authentication required.'); }
      // What somebody typed stays on the page. The request is sent again only for the same person.
      if (await signInAgain(opts.method !== 'GET')) return window.Volk.api(path, method, body);
      throw Object.assign(new Error('You are signed out. Nothing was saved, and your text is still here.'), { code: 'sign_in' });
    }
    if (res.status === 403 && data && data.code === 'csrf') {
      // Another tab has signed in since. Who that was is not known here, so the person confirms with the password.
      if (await signInAgain(true, 'You signed in again in another tab. Confirm who is using this page.')) return window.Volk.api(path, method, body);
      throw Object.assign(new Error('Nothing was saved. Your text is still here. Send it again and sign in when Volk asks.'), { code: 'csrf' });
    }
    if (res.status === 403 && data && data.code === 'must_change') { window.location.href = '/password'; throw new Error('Choose your own password first.'); }
    if (res.status === 409 && data && data.code === 'secret_in_text') {
      const choice = await askAboutSecret(data.found || []);
      if (choice) return window.Volk.api(path, method, Object.assign({}, body, { secrets: choice }));
      throw Object.assign(new Error('Nothing was saved or sent. Take the password or key out of the text, or choose again.'), { typedSecret: true });
    }
    if (!res.ok) {
      const detail = data && (data.error || data.detail);
      const msg = detail ? (typeof detail === 'string' ? detail : JSON.stringify(detail)) : ('Request failed (' + res.status + ')');
      throw Object.assign(new Error(msg), { code: (data && data.code) || '', data: data || {} });
    }
    return data || {};
  };

  // ------------------------------------------------------- session ended
  let asking = null, declined = false;
  const ME = (document.querySelector('meta[name="volk-user"]') || {}).content || '';
  function signedOutBar(on) {
    let bar = document.getElementById('signedOut');
    if (!on) { if (bar) bar.remove(); return; }
    if (bar) return;
    bar = document.createElement('div'); bar.id = 'signedOut'; bar.className = 'signed-out'; bar.setAttribute('role', 'status');
    bar.innerHTML = '<span><strong>You are signed out.</strong> This page no longer updates.</span><button class="btn btn-sm" type="button">Sign in</button>';
    bar.querySelector('button').addEventListener('click', () => signInAgain(true).then(ok => { if (ok) document.dispatchEvent(new CustomEvent('volk:reconnected')); }));
    document.getElementById('main').before(bar);
  }
  // Resolves to true when the same person is signed in again. Requests of the page itself do not ask a second time after "Not now".
  const browserToken = () => { const m = document.cookie.match(/(?:^|; )volk_csrf=([^;]*)/); return m ? decodeURIComponent(m[1]) : CSRF; };
  function signInAgain(wanted, why) {
    if (asking) return asking;
    if (declined && !wanted) return Promise.resolve(false);
    asking = new Promise(resolve => {
      const d = document.createElement('dialog'); let done = false;
      d.className = 'modal modal-confirm'; d.setAttribute('aria-labelledby', 'againTitle');
      // Accounts sign in right here. A shared password, or a one-time password, needs its own page in another tab.
      const elsewhere = (href, text) => '<p><a href="' + href + '" target="_blank" rel="noopener">' + text + '</a>, then come back to this page.</p>';
      d.innerHTML = '<div class="modal-body"><h2 id="againTitle">Sign in again</h2><p>' + (why || 'Your session has ended.') + ' What you typed on this page is still here.</p><form class="stack">' +
        (ME ? '<label class="field"><span>Name</span><input name="username" autocomplete="username" autocapitalize="none" spellcheck="false" required value="' + esc(ME) + '"><small>With another name the page reloads and your text is lost.</small></label>' +
          '<label class="field"><span>Password</span><input name="password" type="password" autocomplete="current-password" required></label>' : elsewhere('/login', 'Sign in in a new tab')) +
        '<div class="alert alert-danger" role="alert" hidden></div><div class="form-actions"><button type="button" class="btn" value="no">Not now</button><button type="submit" class="btn btn-primary">' + (ME ? 'Sign in' : 'I have signed in') + '</button></div></form></div>';
      const form = d.querySelector('form'), err = d.querySelector('.alert'), go = d.querySelector('[type=submit]');
      const fail = (html) => { err.innerHTML = html; err.hidden = false; go.disabled = false; form.password.select(); };
      form.addEventListener('submit', async (e) => {
        e.preventDefault(); err.hidden = true;
        if (!ME) { CSRF = browserToken(); done = true; d.close(); return; }
        go.disabled = true;
        let r, x;
        try {
          // Another tab may have signed in since, so the token of the browser counts here and not the one of this page.
          r = await fetch('/api/session', { method: 'POST', credentials: 'same-origin', headers: { 'Accept': 'application/json', 'Content-Type': 'application/json', 'X-CSRF-Token': browserToken() }, body: JSON.stringify({ name: form.username.value.trim(), password: form.password.value }) });
          x = await r.json();
        } catch (ex) { fail('Volk could not be reached. Try again.'); return; }
        if (!r.ok) { fail(esc(x.error || 'Signing in failed.')); return; }
        if (x.code === 'must_change') { fail('This is a one-time password. ' + elsewhere('/password', 'Choose your own in a new tab').slice(3, -4)); return; }
        CSRF = x.csrf_token; if (csrfMeta) csrfMeta.setAttribute('content', CSRF);
        // Another person must not store text under a new name that somebody else typed.
        if (x.name !== ME) { go.textContent = 'Loading…'; location.reload(); return; }
        done = true; d.close();
      });
      d.querySelector('[value=no]').addEventListener('click', () => d.close());
      d.addEventListener('close', () => { d.remove(); asking = null; declined = !done; signedOutBar(!done); resolve(done); });
      document.body.appendChild(d); d.showModal(); (ME ? form.password : d.querySelector('a')).focus();
    });
    return asking;
  }

  // ------------------------------------------------------- typed secrets
  // The server refuses text with a password or key until the person decides. The form stays as it is.
  function askAboutSecret(found) {
    const open = document.querySelectorAll('dialog[open]'), root = open.length ? open[open.length - 1] : document;
    const fields = found.map(x => {
      const el = Array.from(root.querySelectorAll('[name="' + CSS.escape(x.field) + '"]')).find(e => e.matches('input, textarea') && e.offsetParent);
      const label = el && el.closest('.field') && el.closest('.field').querySelector(':scope > span');
      return { el: el, name: label ? label.textContent.replace('*', '').trim() : words(x.field), kinds: x.kinds.join(', ') };
    });
    // Words from the team's own list are not passwords, so the text does not call them that.
    const team = found.every(x => x.kinds.every(k => k === 'team secret')), mark = team ? '[team secret hidden]' : '[password hidden]';
    return new Promise(resolve => {
      const d = document.createElement('dialog');
      d.className = 'modal modal-confirm'; d.setAttribute('aria-labelledby', 'secretTitle');
      d.innerHTML = '<div class="modal-body"><h2 id="secretTitle">' + (team ? 'Your text contains something your team hides from the AI' : 'Your text seems to contain a password or key') + '</h2><ul class="clean-list">' + fields.map(f => '<li><strong>' + esc(f.name) + '</strong>: ' + esc(f.kinds) + '</li>').join('') + '</ul>' +
        '<p><strong>Remove it</strong> puts ' + (team ? '' : 'a note such as ') + mark + ' in its place. The rest of your text stays.</p><p><strong>Keep it</strong> uses your text as you typed it. Others in Volk can read it there. The AI, reports and exports still get ' + mark + ' instead. The audit log records that you kept it, but not the text itself.</p><p class="muted">Nothing has been saved or sent yet.</p>' +
        '<div class="form-actions"><button type="button" class="btn btn-primary" value="remove">Remove it</button><button type="button" class="btn" value="keep">Keep it</button><button type="button" class="btn" value="">Back to the text</button></div></div>';
      let answer = '';
      d.addEventListener('click', (e) => { const b = e.target.closest('button'); if (b) { answer = b.value; d.close(); } });
      d.addEventListener('close', () => {
        d.remove();
        if (!answer) fields.forEach((f, i) => { if (f.el) { window.Volk.fieldError(f.el, 'Seems to contain a ' + f.kinds.replace(/, /g, ' and a ') + '. Take it out or choose again.'); if (!i) setTimeout(() => f.el.focus(), 0); } });
        resolve(answer);
      });
      document.body.appendChild(d); d.showModal();
    });
  }

  // ------------------------------------------------------------- connection
  // Numbers on screen must never look current when the server is gone.
  const connBar = document.getElementById('connBar');
  let lastOk = new Date(), online = true;
  const hhmmss = (d) => d.toISOString().slice(11, 19) + ' UTC';
  function setOnline(ok) {
    if (ok) lastOk = new Date();
    if (ok === online) return;
    online = ok;
    document.body.classList.toggle('offline', !ok);
    if (connBar) {
      connBar.hidden = ok;
      document.getElementById('connText').textContent = 'What you see is from ' + hhmmss(lastOk) + ' and may be out of date. Retrying automatically.';
    }
    if (ok) { window.Volk.toast('Connected again.', 'ok'); document.dispatchEvent(new CustomEvent('volk:reconnected')); }
    else document.dispatchEvent(new CustomEvent('volk:disconnected'));
  }
  async function ping() {
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), 4000);
    try { setOnline((await fetch('/healthz', { cache: 'no-store', signal: ctl.signal })).ok); } catch (e) { setOnline(false); }
    clearTimeout(timer);
  }
  if (connBar) {
    (function loop() { setTimeout(async () => { if (!document.hidden) await ping(); loop(); }, online ? 8000 : 3000); })();
    document.addEventListener('visibilitychange', () => { if (!document.hidden) ping(); });
    document.getElementById('connRetry').addEventListener('click', ping);
  }
  window.Volk.fresh = function (el, iso) {
    if (el) el.textContent = 'Updated ' + hhmmss(iso ? new Date(iso) : new Date());
  };
  window.Volk.utc = (ts) => String(ts || '').slice(0, 19).replace('T', ' ');

  // ---------------------------------------------------------------- sidebar
  const menuBtn = document.getElementById('menuBtn');
  const sidebar = document.getElementById('sidebar');
  const scrim = document.getElementById('sidebarScrim');
  const railMedia = matchMedia('(max-width: 980px)');
  const mainColumn = document.querySelector('.main-col');
  function closeSidebar() {
    if (!sidebar || !sidebar.classList.contains('open')) return;
    mainColumn.inert = false;
    if (railMedia.matches && sidebar.contains(document.activeElement) && menuBtn) menuBtn.focus();
    sidebar.classList.remove('open');
    if (scrim) scrim.classList.remove('show');
    if (menuBtn) menuBtn.setAttribute('aria-expanded', 'false');
    document.body.classList.remove('nav-open');
  }
  if (menuBtn && sidebar) {
    menuBtn.addEventListener('click', () => {
      const isOpen = sidebar.classList.toggle('open');
      mainColumn.inert = isOpen;
      if (scrim) scrim.classList.toggle('show', isOpen);
      menuBtn.setAttribute('aria-expanded', String(isOpen));
      document.body.classList.toggle('nav-open', isOpen);
      if (isOpen) { const first = sidebar.querySelector('.nav-link.active') || sidebar.querySelector('.nav-link'); if (first) first.focus(); }
    });
    if (scrim) scrim.addEventListener('click', closeSidebar);
    document.getElementById('closeNav').addEventListener('click', closeSidebar);
    railMedia.addEventListener('change', closeSidebar);
    document.addEventListener('keydown', (e) => {
      if (!sidebar.classList.contains('open') || document.querySelector('dialog[open]')) return;
      if (e.key === 'Escape') { closeSidebar(); return; }
      if (e.key !== 'Tab') return;
      const links = Array.from(sidebar.querySelectorAll('a[href],button:enabled')).filter(el => el.getClientRects().length);
      const first = links[0], last = links.at(-1);
      if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
      else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
    });
  }

  // ------------------------------------------------------------------- tabs
  // A name is a tab, a view inside a tab (.sub-panel) or a section inside a tab. Links to the old tabs keep working.
  const OLD_TABS = { overview: 'assessment', report: 'report', map: 'exploration' };
  function pick(buttons, on) {
    buttons.forEach(b => { const me = b === on; b.classList.toggle('active', me); b.setAttribute('aria-selected', String(me)); b.tabIndex = me ? 0 : -1; });
  }
  function activateTab(tab, updateHash) {
    const first = document.querySelector('.tab-panel');
    if (!first) return;
    let name = OLD_TABS[tab] || tab, target = document.getElementById('panel-' + name);
    const panel = (target && target.closest('.tab-panel')) || first;
    if (!target || !target.closest('.tab-panel')) { target = first; name = first.dataset.panel; }
    document.querySelectorAll('.tab-panel').forEach(p => p.classList.toggle('active', p === panel));
    const btn = document.querySelector('.tab-btn[data-tab="' + panel.dataset.panel + '"]');
    pick(document.querySelectorAll('.tab-btn'), btn);
    if (btn) scrollInto(btn.parentElement, btn, 40);
    if (target.classList.contains('sub-panel')) {
      panel.querySelectorAll('.sub-panel').forEach(p => p.classList.toggle('active', p === target));
      pick(panel.querySelectorAll('[data-sub]'), panel.querySelector('[data-sub="' + name + '"]'));
    }
    const sub = panel.querySelector('.sub-panel.active');
    document.dispatchEvent(new CustomEvent('volk:tab', { detail: sub ? sub.id.slice(6) : name }));
    if (!updateHash) return;
    history.replaceState(null, '', '#panel-' + name);
    settle(target, panel);
  }
  function settle(target, panel) {
    const y = (target.classList.contains('sub-panel') ? panel : target).getBoundingClientRect().top + window.scrollY - stickyOffset();
    window.scrollTo({ top: Math.max(0, y), behavior: glide() });
  }
  window.Volk.activateTab = activateTab;
  function wireTabs(list, key) {
    list.forEach((btn, i) => {
      const name = btn.dataset[key];
      btn.id = 'tab-' + name;
      btn.setAttribute('role', 'tab');
      btn.setAttribute('aria-controls', 'panel-' + name);
      btn.addEventListener('click', () => activateTab(name, true));
      btn.addEventListener('keydown', (e) => {
        const n = list.length, to = { ArrowRight: (i + 1) % n, ArrowLeft: (i + n - 1) % n, Home: 0, End: n - 1 }[e.key];
        if (to === undefined) return;
        e.preventDefault();
        activateTab(list[to].dataset[key], true);
        list[to].focus();
      });
      const p = document.getElementById('panel-' + name);
      if (p) { p.setAttribute('role', 'tabpanel'); p.setAttribute('aria-labelledby', btn.id); }
    });
    pick(list, list.find(b => b.classList.contains('active')) || list[0]);
  }
  wireTabs(Array.from(document.querySelectorAll('.tab-btn')), 'tab');
  document.querySelectorAll('.tab-panel').forEach(p => { const subs = Array.from(p.querySelectorAll('[data-sub]')); if (subs.length) wireTabs(subs, 'sub'); });
  const currentStep = document.querySelector('.stepper-item.current');
  if (currentStep) scrollInto(currentStep.parentElement, currentStep, 12);
  document.querySelectorAll('[data-jump-tab]').forEach(btn => {
    btn.addEventListener('click', () => activateTab(btn.dataset.jumpTab, true));
  });
  // A link to a tab or a view opens at the top of the page. A link to a section inside a tab scrolls to it.
  function tabFromLocation(first) {
    const name = (window.location.hash || '').replace('#', '').replace(/^panel-/, '');
    const el = document.getElementById('panel-' + (OLD_TABS[name] || name));
    if (!document.querySelector('.tab-panel') || (name && !el) || (first && !name)) return;
    activateTab(name || document.querySelector('.tab-panel').dataset.panel, false);
    const reload = first && (performance.getEntriesByType('navigation')[0] || {}).type === 'reload';
    if (reload) return;
    const section = el && !el.matches('.tab-panel, .sub-panel');
    const place = () => setTimeout(() => { if (section) settle(el, el); else window.scrollTo(0, 0); }, 60);
    // The browser jumps to the anchor by itself once the page has loaded.
    if (document.readyState === 'complete') place(); else window.addEventListener('load', place, { once: true });
  }
  tabFromLocation(true);
  window.addEventListener('hashchange', () => tabFromLocation(false));

  document.querySelectorAll('.nav-section[data-group] > .nav-label').forEach(b => b.addEventListener('click', () => {
    const shut = b.parentElement.classList.toggle('shut');
    b.setAttribute('aria-expanded', String(!shut));
    try { localStorage.setItem('volk_nav_shut', JSON.stringify(Array.from(document.querySelectorAll('.nav-section.shut')).map(s => s.dataset.group))); } catch (e) { /* storage may be off */ }
  }));

  // ---------------------------------------------------------------- dialogs
  window.Volk.openDialog = function (id) {
    const d = document.getElementById(id);
    if (d && d.showModal) { d.showModal(); return d; }
    return null;
  };
  window.Volk.closeDialog = function (id) {
    const d = document.getElementById(id);
    if (d && d.close) d.close();
  };
  // A search finished after somebody closed the case. Its result waits outside the case, and it can hold an attack.
  window.Volk.lateRows = (list) => '<ul class="late-list">' + list.map(x => '<li><strong>' + esc(x.title) + '</strong><small>' + esc(x.source || 'Source not recorded') + ', ' + x.row_count + (x.row_count === 1 ? ' row' : ' rows') + ', ' + esc(window.Volk.utc(x.at).slice(0, 16)) + ' UTC' + (x.by && x.by !== 'local-analyst' ? ', ' + esc(x.by) : '') + '</small>' +
    (x.warnings || []).map(w => '<p class="late-warn">' + esc(w) + '</p>').join('') + (x.query ? '<details class="more"><summary>Query</summary><pre class="code-block">' + esc(x.query) + '</pre></details>' : '') + '</li>').join('') + '</ul>';
  window.Volk.lateResult = function (ex, caseId, done) {
    const list = ex.data.late_results || [], one = list.length === 1, d = document.createElement('dialog');
    d.className = 'modal'; d.setAttribute('aria-labelledby', 'lateTitle');
    d.innerHTML = '<div class="modal-head"><h2 id="lateTitle">The case was closed during this search</h2></div><div class="modal-body"><form class="stack"><p>' + (one ? 'The result is kept, but it is' : 'The results are kept, but they are') + ' not part of the case. Reopen the case to add ' + (one ? 'it' : 'them') + '.</p>' + window.Volk.lateRows(list) +
      '<label class="field"><span>Reason for reopening <em>*</em></span><textarea name="reason" rows="3" maxlength="2000" required>' + (one ? 'A search result arrived after the case was closed.' : 'Search results arrived after the case was closed.') + '</textarea></label><p class="muted small">If the outcome was benign, it is withdrawn and you record a new one before closing.</p><div class="alert alert-danger" role="alert" hidden></div>' +
      '<div class="form-actions"><button type="button" class="btn">Leave the case closed</button><button type="submit" class="btn btn-primary">Reopen and add</button></div></form></div>';
    document.body.appendChild(d);
    const form = d.querySelector('form'), err = d.querySelector('.alert'), go = form.querySelector('[type=submit]'); let added = false;
    form.addEventListener('submit', async (e) => {
      e.preventDefault(); err.hidden = true; go.disabled = true;
      try { await window.Volk.api('/api/cases/' + encodeURIComponent(caseId) + '/reopen', 'POST', { reason: form.reason.value }); added = true; d.close(); }
      catch (x) { err.textContent = x.message; err.hidden = false; go.disabled = false; }
    });
    form.querySelector('[type=button]').addEventListener('click', () => d.close());
    d.addEventListener('close', () => { d.remove(); done(added); });
    d.showModal(); go.focus();
  };
  // In-app replacement for window.confirm(); resolves true or false.
  // Long lists of names: the first 20, then how many more, opened with a click. The macro "few" does the same in templates.
  window.Volk.few = function (items, draw, what) {
    const cut = items.length > 24 ? 20 : items.length, rest = items.slice(cut);
    return items.slice(0, cut).map(draw).join('') + (rest.length ? '<details class="more few"><summary>and ' + rest.length + ' more' + (what ? ' ' + what : '') + '</summary><div>' + rest.map(draw).join('') + '</div></details>' : '');
  };
  window.Volk.confirm = function (title, message, okLabel, danger) {
    return new Promise(resolve => {
      const d = document.createElement('dialog');
      d.className = 'modal modal-confirm';
      d.setAttribute('aria-label', title);
      d.innerHTML = '<div class="modal-body"><h2>' + esc(title) + '</h2><p class="muted">' + esc(message) + '</p><div class="form-actions"><button type="button" class="btn" value="no">Cancel</button><button type="button" class="btn ' + (danger ? 'btn-danger' : 'btn-primary') + '" value="yes">' + esc(okLabel || 'Continue') + '</button></div></div>';
      let answer = false;
      d.addEventListener('click', (e) => {
        const b = e.target.closest('button');
        if (b) { answer = b.value === 'yes'; d.close(); }
      });
      d.addEventListener('close', () => { d.remove(); resolve(answer); });
      document.body.appendChild(d);
      d.showModal();
    });
  };
  // Case lists: a row opens in place. Small menus close with Escape and with a click beside them.
  document.addEventListener('click', (e) => {
    const b = e.target.closest('.case-open');
    if (b) { const open = b.getAttribute('aria-expanded') !== 'true'; b.setAttribute('aria-expanded', String(open)); document.getElementById(b.getAttribute('aria-controls')).hidden = !open; }
    document.querySelectorAll('details[data-popover][open]').forEach(d => { if (!d.contains(e.target)) d.open = false; });
  });
  document.querySelectorAll('details[data-popover]').forEach(d => d.addEventListener('keydown', (e) => {
    const list = e.target.closest('select');
    if (list && CSS.supports('selector(:open)') && list.matches(':open')) return;  // Escape closes only the open list
    if (e.key === 'Escape' && d.open && !e.defaultPrevented) { d.open = false; d.querySelector('summary').focus(); }
  }));
  document.querySelectorAll('[data-close-dialog]').forEach(btn => {
    btn.addEventListener('click', () => { const d = btn.closest('dialog'); if (d) d.close(); });
  });
  document.querySelectorAll('dialog.modal').forEach(dlg => {
    dlg.addEventListener('click', (e) => {
      if (e.target !== dlg) return;  // an open list can reach past the dialog
      const r = dlg.getBoundingClientRect();
      if (e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom) dlg.close();
    });
  });

  // ------------------------------------------------------- evidence viewer
  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  }
  function cell(v) {
    if (v === null || v === undefined) return '<span class="muted">—</span>';
    if (typeof v === 'object') return '<code class="cell-json">' + esc(JSON.stringify(v)) + '</code>';
    return esc(String(v));
  }
  const hostOf = (r) => { const k = Object.keys(r || {}).find(x => /^(host|hostname|host[._]name|computername|computer|devicename|device_name)$/i.test(x) && typeof r[x] === 'string'); return k ? r[k] : ''; };
  function renderEvidence(ev, integrity) {
    let html = '';
    html += '<div class="ev-meta">';
    html += '<div><span class="mini-label">Evidence</span><span class="mono">' + esc(ev.id) + '</span></div>';
    html += '<div><span class="mini-label">Source</span><span>' + esc(ev.source) + '</span></div>';
    html += '<div><span class="mini-label">Kind</span><span>' + esc(ev.kind) + '</span></div>';
    html += '<div><span class="mini-label">Collected</span><span class="mono small">' + esc(ev.executed_at) + '</span></div>';
    html += '<div><span class="mini-label">Result hash</span><span class="mono small">' + esc(integrity || ev.result_hash || '') + '</span></div>';
    html += '<div><span class="mini-label">Rows</span><span>' + esc(String(ev.row_count)) + '</span></div>';
    html += '</div>';
    const inj = (ev.metadata || {}).injection_warnings || [];
    if (inj.length) html += '<div class="alert alert-danger"><strong>Possible prompt injection in this evidence.</strong> Some collected text looks like instructions aimed at the AI. Volk treats it as data only. ' + esc(inj.map(w => typeof w === 'string' ? w : (w.label || w.rule || w.pattern || JSON.stringify(w))).join('; ')) + '</div>';
    if (ev.summary) html += '<p class="ev-summary">' + esc(ev.summary) + '</p>';
    if (ev.query_text) {
      html += '<div class="mini-label">Query (' + esc(ev.query_language || '') + ')</div><pre class="code-block">' + esc(ev.query_text) + '</pre>';
    }
    const rows = Array.isArray(ev.rows) ? ev.rows : [], C = window.VOLK_CASE || {}, pick = C.open && (C.evidence || []).includes(ev.id) && document.getElementById('findingForm');
    if (rows.length && typeof rows[0] === 'object' && !Array.isArray(rows[0])) {
      const cols = [];
      rows.slice(0, 20).forEach(r => Object.keys(r || {}).forEach(k => { if (!cols.includes(k)) cols.push(k); }));
      html += '<div class="table-wrap"><table class="data-table compact ev-table"><thead><tr><th>#</th>' + (pick ? '<th><span class="sr-only">Finding</span></th>' : '') + cols.map(c => '<th>' + esc(c) + '</th>').join('') + '</tr></thead><tbody>';
      rows.slice(0, 50).forEach((r, i) => {
        html += '<tr><td class="muted">' + (i + 1) + '</td>' + (pick ? '<td><button class="btn btn-xs" type="button" data-find-row="' + (i + 1) + '" data-find-ev="' + esc(ev.id) + '" data-find-host="' + esc(hostOf(r)) + '">Add finding<span class="sr-only"> from row ' + (i + 1) + '</span></button></td>' : '') + cols.map(c => '<td>' + cell(r[c]) + '</td>').join('') + '</tr>';
      });
      html += '</tbody></table></div>';
      if (rows.length > 50) html += '<p class="fineprint">Showing first 50 of ' + rows.length + ' stored rows.</p>';
    } else if (rows.length) {
      html += '<pre class="code-block">' + esc(JSON.stringify(rows, null, 2)) + '</pre>';
    } else {
      html += '<p class="muted">No rows returned.</p>';
    }
    return html;
  }
  async function openEvidence(id) {
    if (!document.getElementById('modalTitle') || !document.getElementById('modalBody')) return;
    const body = window.Volk.reader('Evidence · ' + id, '<div class="loading-row"><div class="spinner sm"></div> Loading evidence…</div>');
    try {
      const res = await window.Volk.api('/api/evidence/' + encodeURIComponent(id));
      body.innerHTML = renderEvidence(res.evidence, res.integrity_hash);
    } catch (err) {
      body.innerHTML = '<div class="alert alert-danger">' + esc(err.message) + '</div>';
    }
  }
  document.addEventListener('click', (e) => {
    const btn = e.target.closest('.ev-link');
    if (btn) { e.preventDefault(); openEvidence(btn.dataset.evidence); }
  });
  const modalClose = document.getElementById('modalClose');
  if (modalClose) modalClose.addEventListener('click', () => window.Volk.closeDialog('appModal'));

  window.Volk.esc = esc;

  // ---------------------------------------------------------------- search
  const pal = document.getElementById('palette');
  if (pal) {
    const input = document.getElementById('palInput'), list = document.getElementById('palList');
    const pages = Array.from(document.querySelectorAll('.nav-link')).map(a => ({ t: a.children[1].textContent.trim(), h: a.getAttribute('href') }))
      .concat([{ t: 'New hunt', h: '/hunts/new' }, { t: 'New incident', h: '/incidents/new' }]);
    let sel = 0, turn = 0;
    const caseUrl = (kind, id, hash) => (kind === 'incident' ? '/incidents/' : '/hunts/') + encodeURIComponent(id) + (hash || '');
    const items = () => Array.from(list.querySelectorAll('.pal-item'));
    function mark(i) {
      const all = items(); if (!all.length) { input.removeAttribute('aria-activedescendant'); return; }
      sel = (i + all.length) % all.length;
      all.forEach((a, k) => a.setAttribute('aria-selected', String(k === sel)));
      input.setAttribute('aria-activedescendant', all[sel].id);
      all[sel].scrollIntoView({ block: 'nearest' });
    }
    function draw(groups, note) {
      let n = 0;
      list.innerHTML = groups.filter(g => g.rows.length).map(g => '<div class="pal-group">' + esc(g.name) + '</div>' + g.rows.map(r =>
        '<a class="pal-item" role="option" tabindex="-1" id="pal-' + (n++) + '" href="' + esc(r.h) + '"><span>' + esc(r.t) + '</span>' + (r.s ? '<small>' + esc(r.s) + '</small>' : '') + '</a>').join('')).join('')
        + (note ? '<div class="pal-group" role="status">' + esc(note) + '</div>' : '');
      mark(0);
    }
    async function search() {
      const q = input.value.trim(), mine = ++turn;
      const pg = { name: 'Pages', rows: pages.filter(p => !q || p.t.toLowerCase().includes(q.toLowerCase())) };
      if (q.length < 2) { draw([pg]); return; }
      draw([pg], 'Searching…');
      let r;
      try { r = await window.Volk.api('/api/search?limit=8&q=' + encodeURIComponent(q)); } catch (e) { if (mine === turn) draw([pg], 'Search failed: ' + e.message); return; }
      if (mine !== turn) return;
      const groups = [
        { name: 'Cases', rows: (r.cases || []).map(c => ({ t: c.title, s: c.id, h: caseUrl(c.kind, c.id) })) },
        { name: 'Findings', rows: (r.findings || []).map(f => ({ t: f.title, s: f.severity + ' · ' + f.id, h: '/findings?open=' + encodeURIComponent(f.id) })) },
        { name: 'Hosts, users and indicators', rows: (r.entities || []).map(e => ({ t: e.value, s: e.type + ' · ' + e.case_count + (e.case_count === 1 ? ' case' : ' cases'), h: '/entities?type=' + encodeURIComponent(e.type) + '&value=' + encodeURIComponent(e.value) })) },
        { name: 'Evidence', rows: (r.evidence || []).map(e => ({ t: e.title, s: e.id, h: caseUrl(e.case_kind, e.case_id, '#panel-evidence') })) },
        { name: 'Detections', rows: (r.detections || []).map(d => ({ t: d.title, s: d.id, h: '/detections?open=' + encodeURIComponent(d.id) })) }, pg];
      draw(groups, groups.some(g => g.rows.length) ? '' : 'Nothing matches “' + q + '”.');
    }
    const open = () => {
      if (pal.open || document.querySelector('dialog[open]')) return;
      closeSidebar();
      input.value = '';
      pal.showModal();
      input.focus();
      search();
    };
    let timer;
    pal.addEventListener('close', () => { if (!pal.open) { ++turn; clearTimeout(timer); } });
    input.addEventListener('input', () => {
      ++turn;
      clearTimeout(timer);
      draw([], 'Searching…');
      timer = setTimeout(search, 160);
    });
    input.addEventListener('keydown', (e) => {
      if (e.key === 'ArrowDown' || e.key === 'ArrowUp') { e.preventDefault(); mark(sel + (e.key === 'ArrowDown' ? 1 : -1)); }
      if (e.key === 'Enter') { e.preventDefault(); const a = items()[sel]; if (a) a.click(); }
    });
    list.addEventListener('click', e => { if (e.target.closest('.pal-item')) pal.close(); });
    pal.addEventListener('click', (e) => { if (e.target === pal) pal.close(); });
    document.getElementById('searchBtn').addEventListener('click', open);
    document.addEventListener('keydown', (e) => { if ((e.ctrlKey || e.metaKey) && !e.shiftKey && e.key.toLowerCase() === 'k') { e.preventDefault(); pal.open ? pal.close() : open(); } });
  }

  // ------------------------------------------------- triage (shared by pages)
  const DISPOSITIONS = {
    true_positive: ['True positive', 'Real malicious or unwanted activity.'],
    benign_true_positive: ['Real, but authorised', 'It happened as described and was expected, such as admin work or a test.'],
    false_positive: ['False positive', 'The conclusion is wrong.'],
    inconclusive: ['Inconclusive', 'The evidence is not enough to decide.'],
    duplicate: ['Duplicate', 'Already covered by another finding.']
  };
  window.Volk.dispositions = DISPOSITIONS;
  window.Volk.triageForm = function (id, current, reason) {
    return '<form class="stack triage-form" data-finding="' + esc(id) + '"><fieldset class="radio-list"><legend>Your decision</legend>' +
      Object.entries(DISPOSITIONS).map(([k, v]) => '<label><input type="radio" name="disposition" value="' + k + '" required' + (k === current ? ' checked' : '') + '><span>' + v[0] + '<small>' + v[1] + '</small></span></label>').join('') +
      '</fieldset><label class="field"><span>Reason <em>*</em></span><textarea name="reason" rows="3" required maxlength="1000" placeholder="What did you check, and what decided it?">' + esc(reason || '') + '</textarea></label>' +
      '<div class="alert alert-danger" hidden></div><div class="form-actions"><button type="submit" class="btn btn-primary">Save decision</button></div></form>';
  };
  function modalBody(title, html, layout) {
    const d = document.getElementById('appModal');
    d.classList.remove('drawer', 'modal-wide', 'modal-reader');
    if (layout) d.classList.add(layout);
    document.getElementById('modalTitle').textContent = title;
    const body = document.getElementById('modalBody');
    body.innerHTML = html;
    body.scrollTop = 0;
    if (!d.open) d.showModal();
    return body;
  }
  // Right-side form drawer. Kept for editing and short actions.
  window.Volk.drawer = function (title, html) {
    return modalBody(title, html, 'drawer');
  };
  // Centered, wide reading view for prompts, evidence, recordings and details.
  window.Volk.reader = function (title, html) {
    return modalBody(title, html, 'modal-reader');
  };
  // Say what is missing next to the field. The browser's own bubble disappears after a few seconds.
  window.Volk.fieldError = function (el, text) {
    const box = el.closest('fieldset, .field') || el.parentElement;
    let m = box.querySelector('.field-error');
    if (!m) { m = document.createElement('span'); m.className = 'field-error'; m.setAttribute('role', 'alert'); box.appendChild(m); }
    m.textContent = text; el.setAttribute('aria-invalid', 'true');
  };
  let moved = false;
  document.addEventListener('invalid', (e) => {
    // A field that is not shown yet is not a mistake.
    if (e.target.closest('[data-rest][hidden]')) { e.preventDefault(); return; }
    const el = e.target, more = el.closest('details:not([open])');
    e.preventDefault();
    if (more) more.open = true;
    const label = el.closest('.field') && el.closest('.field').querySelector(':scope > span');
    const name = label ? label.textContent.replace('*', '').trim() : '';
    window.Volk.fieldError(el, el.type === 'radio' ? (el.dataset.missing || 'Choose a decision.') : !el.validity.valueMissing ? el.validationMessage : el.type === 'checkbox' ? 'Confirm this to continue.' : name ? 'Required: ' + name + '.' : 'This field is required.');
    if (!moved) { moved = true; el.focus(); setTimeout(() => { moved = false; }, 0); }
  }, true);
  document.addEventListener('input', (e) => {
    const box = e.target.closest('fieldset, .field') || e.target.parentElement, m = box && box.querySelector('.field-error');
    if (m) { m.remove(); box.querySelectorAll('[aria-invalid]').forEach(x => x.removeAttribute('aria-invalid')); }
  });

  // ---------------------------------------------------------------- audit entries in words
  const AUDIT = { 'case.sealed': 'Case state sealed', 'evidence.recorded': 'Evidence hash recorded', 'workflow.run.started': 'AI run started', 'workflow.run.completed': 'AI run completed', 'workflow.run.failed': 'AI run failed', 'workflow.run.cancelled': 'AI run stopped', 'workflow.run.resumed': 'AI run resumed after restart', 'workflow.run.cancel_requested': 'AI run: stop requested', 'workflow.run.pause_requested': 'AI run: pause requested', 'workflow.run.resume_requested': 'AI run: resume requested', 'finding.triaged': 'Finding decided', 'finding.rechecked': 'Finding rechecked', 'evidence.injection_reviewed': 'Injection warning reviewed', 'settings.real_names_confirmed': 'Real names for the AI provider allowed', 'finding.recorded': 'Finding added by a person', 'case.plan_recorded': 'Plan written by a person', 'hunt.reported': 'Report received', 'case.report_written': 'Report written without AI', 'case.phase.advanced': 'Stage advanced', 'case.asked': 'Question asked about the case', 'tell.thread.created': 'Report conversation started', 'tell.thread.message': 'Report message added', 'tell.thread.reported': 'Report conversation sent', 'tell.thread.deleted': 'Report conversation deleted', 'case.returned_for_rework': 'Case returned for rework', 'case.closed': 'Case closed', 'case.reopened': 'Case reopened', 'case.test_recorded': 'Detection test recorded', 'case.constraint.added': 'Case rule added', 'notify.delivery.retried': 'Notification sent again', 'notify.delivery.retry_blocked': 'Notification retry blocked', 'notify.delivery.resent': 'Notification resent to current address', 'case.constraint.deleted': 'Case rule deleted', 'incident.created_from_hunt': 'Incident created from a hunt', 'intel.lookup': 'Indicator looked up', 'intel.collection_search': 'Threat intelligence searched', 'query_lab.executed': 'Query run in Query Lab', 'query.manual.executed': 'Query run by hand', 'policy.query_blocked': 'Query blocked by a rule', 'policy.mcp_blocked': 'MCP call blocked by a rule', 'policy.mcp_tool_blocked': 'MCP tool blocked by a rule', 'ti_provider.tested': 'Threat intelligence source tested', 'ti_provider.added': 'Threat intelligence source added', 'ti_provider.updated': 'Threat intelligence source changed', 'ti_provider.deleted': 'Threat intelligence source deleted', 'provider.added': 'AI provider added', 'provider.tested': 'AI provider tested', 'provider.updated': 'AI provider changed', 'provider.deleted': 'AI provider deleted', 'connector.updated': 'Connector changed', 'settings.updated': 'Settings changed', 'case.updated': 'Case changed', 'user.sign_in_failed': 'Sign-in failed', 'llm_record.deleted': 'AI recording deleted', 'llm_records.purged': 'AI recordings deleted' };
  const words = (t) => { const s = String(t).replace(/[._]/g, ' '); return s.charAt(0).toUpperCase() + s.slice(1); };
  const FACTS = { reason: 'reason', note: 'note', error: '', message: '', title: '', name: '', provider: 'provider', verdict: 'verdict', run_outcome: 'result', evidence: 'evidence', findings: 'findings', detections: 'detections', outcome: 'outcome', reviewer: 'reviewer', approver: 'approved by', decision: 'decision', disposition: 'decision', status: 'status', severity: 'severity', row_count: 'rows', time_range: 'period', host: 'host', text: '', format: 'format', question: '' };
  // A group of visible choices, used like a select.
  window.Volk.choice = function (id) {
    const box = document.getElementById(id), all = () => Array.from(box.querySelectorAll('input[type=radio]'));
    return { get value() { return (all().find(r => r.checked) || {}).value || ''; }, set value(v) { all().forEach(r => { r.checked = r.value === v; }); }, addEventListener: (t, f) => box.addEventListener(t, f) };
  };
  window.Volk.fileBase64 = function (input) {
    return new Promise((resolve, reject) => {
      const file = input && input.files && input.files[0];
      if (!file) { resolve(''); return; }
      if (file.size > 256 * 1024) { reject(new Error('The CA certificate file is larger than 256 KB.')); return; }
      const reader = new FileReader();
      reader.onload = () => { const text = String(reader.result || ''); const comma = text.indexOf(','); resolve(comma >= 0 ? text.slice(comma + 1) : text); };
      reader.onerror = () => reject(new Error('Could not read the CA certificate file.'));
      reader.readAsDataURL(file);
    });
  };
  window.Volk.caFromForm = async function (form) {
    const fileInput = form.querySelector('input[name="ca_cert_file"]');
    const clear = form.querySelector('input[name="clear_ca_cert"]');
    const out = {};
    const hasFile = !!(fileInput && fileInput.files && fileInput.files[0]);
    if (hasFile) out.ca_cert = await window.Volk.fileBase64(fileInput);
    else if (clear && clear.checked) out.clear_ca_cert = true;
    return out;
  };
  window.Volk.caWarning = function (res) {
    const list = res && Array.isArray(res.ca_warnings) ? res.ca_warnings : [];
    return list.length ? ' Certificate warning: ' + list.join(' ') : '';
  };
  document.addEventListener('change', (e) => {
    const form = e.target && e.target.closest ? e.target.closest('form') : null;
    if (!form) return;
    if (e.target.name === 'ca_cert_file' && e.target.files && e.target.files.length) {
      const clear = form.querySelector('input[name="clear_ca_cert"]'); if (clear) clear.checked = false;
    } else if (e.target.name === 'clear_ca_cert' && e.target.checked) {
      const file = form.querySelector('input[name="ca_cert_file"]'); if (file) file.value = '';
    }
  });
  window.Volk.words = words;
  window.Volk.stages = { plan: 'Plan', analyse: 'Analyse', follow_up: 'Follow-up searches', challenge: 'Challenge the result', report: 'Write report', ask: 'Answer a question', tell: 'Intake follow-up' };
  window.Volk.auditRow = function (e, withObject) {
    const d = e.detail && typeof e.detail === 'object' ? e.detail : {}, facts = [];
    const cid = /^(HUNT|INC)-/.test(e.object_id || '') ? e.object_id : d.case_id;
    if (d.from && d.to) facts.push(words(d.from) + ' to ' + words(d.to).toLowerCase());
    Object.keys(FACTS).forEach(k => { const v = d[k]; if (v === undefined || v === null || v === '' || typeof v === 'object') return; const t = k === 'error' ? (/did not contain a JSON/i.test(v) ? "The AI's answer was unusable" : String(v).slice(0, 160).replace(/\.$/, '')) : /^(verdict|run_outcome|outcome|decision|disposition|status|severity)$/.test(k) ? words(v).toLowerCase() : String(v).slice(0, 160).replace(/\.$/, ''); facts.push(FACTS[k] ? FACTS[k] + ': ' + t : t); });
    const link = cid ? '<a href="' + (String(cid).startsWith('INC') ? '/incidents/' : '/hunts/') + encodeURIComponent(cid) + '">' + esc(cid) + '</a>' : '';
    const own = e.object_id && e.object_id !== cid ? esc(words(e.object_type || '')) + ' ' + esc(e.object_id) : '';
    return '<tr><td class="muted mono small" data-l="No.">' + e.id + '</td><td class="small nowrap" data-l="Time (UTC)">' + esc(String(e.ts).slice(0, 19).replace('T', ' ')) + '</td><td data-l="Actor">' + esc(e.actor) + '</td><td data-l="Action"><strong>' + esc(AUDIT[e.action] || words(e.action)) + '</strong></td>' +
      (withObject ? '<td class="small" data-l="Object"><span>' + ([link, own].filter(Boolean).join(', ') || esc(words(e.object_type || '')) || '<span class="muted">None</span>') + '</span></td>' : '') +
      '<td class="small" data-l="Detail"><div>' + esc(facts.join(', ')) + '<details class="more"><summary>Record</summary><p class="mono small">' + esc(e.action) + '</p><code class="cell-json">' + esc(JSON.stringify(d, null, 1)) + '</code></details></div></td></tr>';
  };
  document.addEventListener('submit', async (e) => {
    const f = e.target.closest('.triage-form');
    if (!f) return;
    e.preventDefault();
    const fd = new FormData(f), err = f.querySelector('.alert'), btn = f.querySelector('[type=submit]');
    err.hidden = true; btn.disabled = true;
    try {
      const r = await window.Volk.api('/api/findings/' + encodeURIComponent(f.dataset.finding) + '/triage', 'POST', { disposition: fd.get('disposition'), reason: fd.get('reason') });
      window.Volk.closeDialog('appModal');
      window.Volk.toast('Decision saved.', 'ok');
      document.dispatchEvent(new CustomEvent('volk:triaged', { detail: r.finding }));
    } catch (ex) { err.textContent = ex.message; err.hidden = false; btn.disabled = false; }
  });

  // Lists of hosts or people: say how many names the server will store. The limit is the server's (MAX_NAMES).
  document.querySelectorAll('textarea[data-names]').forEach(t => {
    const out = t.parentElement.querySelector('.names-count');
    const count = () => {
      const n = new Set(t.value.split(/[,;\n]/).map(x => x.trim().toLowerCase()).filter(Boolean)).size;
      out.textContent = n ? ' ' + n + (n === 1 ? ' name.' : ' names.') + (n > 500 ? ' The limit is 500. Use a pattern such as FIN-WS-*, or split the case.' : '') : '';
      out.classList.toggle('text-danger', n > 500);
    };
    t.addEventListener('input', count); count();
  });
  // Switch a data or intelligence source on or off, on its card.
  document.querySelectorAll('.source-switch').forEach(b => b.addEventListener('change', async () => {
    b.disabled = true;
    try { await window.Volk.api(b.dataset.url, 'POST', { enabled: b.checked }); window.Volk.toast(b.checked ? 'Source switched on.' : 'Source switched off.', 'ok'); setTimeout(() => window.location.reload(), 500); }
    catch (e) { window.Volk.toast(e.message, 'err'); b.checked = !b.checked; b.disabled = false; }
  }));
  const confirmNames = document.getElementById('confirmNames');
  if (confirmNames) confirmNames.addEventListener('click', async () => {
    const err = document.getElementById('confirmNamesError');
    confirmNames.disabled = true; err.hidden = true;
    try { await window.Volk.api('/api/settings/confirm-real-names', 'POST', {}); window.location.reload(); }
    catch (ex) { err.textContent = ex.message; err.hidden = false; confirmNames.disabled = false; }
  });

  // ---------------------------------------------------------------- list of contents
  (function () {
    if (!document.querySelector('.method-nav')) return;
    // Mark the section that is being read.
    const links = Array.from(document.querySelectorAll('.method-nav a')), parts = links.map(a => document.querySelector(a.hash));
    let waiting = false;
    function mark() {
      waiting = false;
      let at = 0;
      parts.forEach((s, i) => { if (s.getBoundingClientRect().top < 140) at = i; });
      if (window.innerHeight + window.scrollY >= document.documentElement.scrollHeight - 4) {
        // At the end of the page several short sections are visible at once. The one that was asked for wins.
        const asked = links.findIndex(a => a.hash === window.location.hash);
        at = asked >= at ? asked : parts.length - 1;
      }
      links.forEach((a, i) => { a.classList.toggle('active', i === at); if (i === at) a.setAttribute('aria-current', 'true'); else a.removeAttribute('aria-current'); });
    }
    window.addEventListener('hashchange', mark);
    window.addEventListener('scroll', () => { if (!waiting) { waiting = true; requestAnimationFrame(mark); } }, { passive: true });
    mark();
  })();
})();
