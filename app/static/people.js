/* Volk, Settings: the own account, and for admins the people who can sign in. */
(function () {
  'use strict';
  const V = window.Volk, esc = V.esc, $ = (id) => document.getElementById(id);
  const ROLES = { analyst: 'Analyst', manager: 'Manager', admin: 'Admin' };
  const send = (form, work) => form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const err = form.querySelector('.alert'), go = form.querySelector('[type=submit]');
    err.hidden = true; go.disabled = true;
    try { await work(form); go.disabled = false; } catch (ex) { err.textContent = ex.message; err.hidden = false; go.disabled = false; go.focus(); }
  });
  const open = (dialog, form) => { form.reset(); form.querySelector('.alert').hidden = true; dialog.showModal(); };

  // ------------------------------------------------------------ my account
  $('passwordBtn').addEventListener('click', () => open($('passwordDialog'), $('ownPassword')));
  send($('ownPassword'), async (f) => {
    await V.api('/api/account/password', 'POST', { current: f.elements.current.value, new: f.elements.password.value });
    f.reset(); $('passwordDialog').close(); V.toast('Password changed. Your other devices are signed out.', 'ok');
  });
  $('everywhereBtn').addEventListener('click', async () => {
    if (!await V.confirm('Sign out on all devices?', 'You are signed out here too. Text you have not saved is lost. AI runs continue.', 'Sign out')) return;
    try { await V.api('/api/account/sign-out-everywhere', 'POST'); location.href = '/login'; } catch (ex) { V.toast(ex.message, 'error'); }
  });

  // ---------------------------------------------------------------- people
  const box = $('peopleRows');
  if (!box) return;
  let people = [];
  const state = (p) => !p.active ? 'Switched off' : p.must_change ? 'Has a one-time password' : 'Active';
  function row(p) {
    const n = esc(p.name), roles = Object.keys(ROLES).filter(k => k !== 'manager' || p.role === k);
    const why = p.last_admin ? '<br><small class="muted" id="why-' + n + '">The only admin. Make somebody else an admin first.</small>' : '';
    const off = p.last_admin ? ' disabled aria-describedby="why-' + n + '"' : '';
    return '<tr data-name="' + n + '"><td data-l="Name"><div><strong>' + n + '</strong>' + (p.is_me ? ' <span class="muted">(you)</span>' : '') + why + '</div></td>' +
      '<td data-l="Role"><select data-act="role" aria-label="Role of ' + n + '"' + off + '>' + roles.map(k => '<option value="' + k + '"' + (k === p.role ? ' selected' : '') + '>' + ROLES[k] + '</option>').join('') + '</select></td>' +
      '<td data-l="Sign-in">' + state(p) + '</td><td data-l=""><div class="row-actions">' +
      (p.is_me || !p.active ? '' : '<button class="btn btn-sm" type="button" data-act="reset">New one-time password<span class="sr-only"> for ' + n + '</span></button>') +
      '<button class="btn btn-sm" type="button" data-act="active"' + off + '>' + (p.active ? 'Switch off' : 'Switch on') + '<span class="sr-only"> ' + n + '</span></button></div></td></tr>';
  }
  async function load(focus) {
    try { people = (await V.api('/api/people')).people; } catch (ex) { box.innerHTML = '<div class="alert alert-danger">' + esc(ex.message) + '</div>'; return; }
    box.innerHTML = people.length < 2 ? '<p class="muted">Only you have an account. Working alone is fine.</p>'
      : '<div class="table-wrap"><table class="data-table stack-table people"><thead><tr><th>Name</th><th>Role</th><th>Sign-in</th><th><span class="sr-only">Actions</span></th></tr></thead><tbody>' + people.map(row).join('') + '</tbody></table></div>';
    if (focus) { const el = box.querySelector('tr[data-name="' + CSS.escape(focus[0]) + '"] [data-act="' + focus[1] + '"]'); if (el) el.focus(); }
  }
  // Volk stores no readable copy, so this is the only time the password can be seen.
  function showOnce(r) {
    return new Promise(resolve => {
      const d = document.createElement('dialog');
      d.className = 'modal modal-confirm'; d.setAttribute('aria-labelledby', 'onceTitle');
      d.innerHTML = '<div class="modal-body"><h2 id="onceTitle">One-time password for ' + esc(r.name) + '</h2><p>Give it to ' + esc(r.name) + ' in a safe way. Volk cannot show it again.</p><div class="one-time"><code>' + esc(r.one_time_password) + '</code><button class="btn" type="button" value="copy">Copy</button></div>' +
        '<p class="muted" role="status">Valid until ' + esc(String(r.expires_at).slice(0, 16).replace('T', ' ')) + ' UTC. ' + esc(r.name) + ' chooses a new password when signing in.</p><div class="form-actions"><button class="btn btn-primary" type="button" value="done">Done</button></div></div>';
      d.addEventListener('cancel', (e) => e.preventDefault());
      d.addEventListener('click', async (e) => {
        const b = e.target.closest('button');
        if (!b) return;
        if (b.value === 'done') { d.close(); return; }
        try { await navigator.clipboard.writeText(r.one_time_password); b.textContent = 'Copied'; }
        catch (ex) { getSelection().selectAllChildren(d.querySelector('code')); b.textContent = 'Selected, press Ctrl+C'; }
      });
      d.addEventListener('close', () => { d.remove(); resolve(); });
      document.body.appendChild(d); d.showModal();
    });
  }
  const at = (p) => '/api/people/' + encodeURIComponent(p.name);
  // Changing the own account ends the own session.
  const after = (p, act) => { if (p.is_me) location.href = '/login?next=/settings'; else return load([p.name, act]); };
  box.addEventListener('change', async (e) => {
    const s = e.target.closest('select[data-act=role]'); if (!s) return;
    const p = people.find(x => x.name === s.closest('tr').dataset.name), what = ROLES[s.value];
    if (!await V.confirm('Change the role of ' + p.name + ' to ' + what + '?', (s.value === 'admin' ? 'Admins can change settings, data sources, models and people. ' : 'Settings, data sources, models and people can then only be viewed or used, not changed. ') + (p.is_me ? 'You have to sign in again.' : p.name + ' has to sign in again.'), 'Change role')) { s.value = p.role; return; }
    try { await V.api(at(p), 'PATCH', { role: s.value }); V.toast('Role changed.', 'ok'); await after(p, 'role'); } catch (ex) { s.value = p.role; V.toast(ex.message, 'error'); }
  });
  box.addEventListener('click', async (e) => {
    const b = e.target.closest('button[data-act]'); if (!b) return;
    const p = people.find(x => x.name === b.closest('tr').dataset.name);
    try {
      if (b.dataset.act === 'reset') {
        if (!await V.confirm('New one-time password for ' + p.name + '?', 'The present password stops working and ' + p.name + ' is signed out.', 'Create password')) return;
        await showOnce(await V.api(at(p) + '/one-time-password', 'POST')); await load([p.name, 'reset']); return;
      }
      if (p.active && !await V.confirm('Switch off ' + (p.is_me ? 'your own account' : p.name) + '?', (p.is_me ? 'You are signed out and cannot sign in again until an admin switches the account on.' : p.name + ' is signed out and cannot sign in.') + ' Cases and the audit log keep the name.', 'Switch off', true)) return;
      await V.api(at(p), 'PATCH', { active: !p.active }); V.toast(p.active ? 'Account switched off.' : 'Account switched on.', 'ok'); await after(p, 'active');
    } catch (ex) { V.toast(ex.message, 'error'); }
  });
  $('addPersonBtn').addEventListener('click', () => open($('personDialog'), $('personForm')));
  send($('personForm'), async (f) => {
    const r = await V.api('/api/people', 'POST', { name: f.elements.name.value.trim().toLowerCase(), role: f.elements.role.value });
    $('personDialog').close(); await showOnce(r); await load([r.name, 'role']);
  });
  load();
})();
