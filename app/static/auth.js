/* Volk: the pages for signing in. Everything works without this file; it adds "Show" and checks two passwords before sending. */
(function () {
  'use strict';
  document.querySelectorAll('.secret-show').forEach(b => {
    const input = document.getElementById(b.getAttribute('aria-controls'));
    b.hidden = false;
    b.addEventListener('click', () => {
      const show = input.type === 'password';
      input.type = show ? 'text' : 'password'; b.setAttribute('aria-pressed', String(show));
    });
  });
  document.querySelectorAll('.login-card form, form[data-twice]').forEach(form => {
    const a = form.elements.password, b = form.elements.password_again;
    if (form.hasAttribute('data-twice') && a && b) {
      const same = () => {
        const n = Array.from(a.value).length;
        a.setCustomValidity(a.value && n < 12 ? 'The password needs at least 12 characters. It has ' + n + '.' : '');
        b.setCustomValidity(b.value && b.value !== a.value ? 'The two passwords are not the same.' : '');
      };
      a.addEventListener('input', same); b.addEventListener('input', same); same();
    }
    form.addEventListener('submit', (e) => {
      // A shown password is never sent as plain text input, so browsers do not remember it as one.
      form.querySelectorAll('.secret-show').forEach(b => { document.getElementById(b.getAttribute('aria-controls')).type = 'password'; b.setAttribute('aria-pressed', 'false'); });
      const btn = form.querySelector('[type=submit]'); if (!form.closest('.login-card')) return;
      setTimeout(() => { btn.disabled = true; }, 0);
      if (form.id === 'passwordForm') { e.preventDefault(); save(form, btn); }
    });
  });
  // A new password is saved through the API, which also keeps this browser signed in.
  async function save(form, btn) {
    const err = document.getElementById('passwordError'); err.hidden = true;
    let message = 'Volk could not be reached. Try again.';
    try {
      const r = await fetch('/api/account/password', { method: 'POST', credentials: 'same-origin', headers: { 'Accept': 'application/json', 'Content-Type': 'application/json', 'X-CSRF-Token': form.dataset.token },
        body: JSON.stringify({ new: form.elements.password.value, current: form.elements.current ? form.elements.current.value : '' }) });
      if (r.ok || r.status === 401) { location.href = '/'; return; }
      message = (await r.json()).error || message;
    } catch (ex) { /* the message above */ }
    err.textContent = message; err.hidden = false; setTimeout(() => { btn.disabled = false; }, 0);
  }
  window.addEventListener('pageshow', () => document.querySelectorAll('.login-card [type=submit]').forEach(b => { b.disabled = false; }));
})();
