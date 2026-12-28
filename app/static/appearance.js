/* Volk: light or dark, and the colour theme. Kept in this browser only. Used by the app and the login page. */
(function () {
  'use strict';
  const root = document.documentElement;
  const keep = (key, value) => { try { localStorage.setItem(key, value); } catch (e) { /* private mode */ } };

  const themeBtn = document.getElementById('themeBtn');
  if (themeBtn) themeBtn.addEventListener('click', () => {
    root.dataset.theme = root.dataset.theme === 'dark' ? 'light' : 'dark';
    keep('volk_theme', root.dataset.theme);
  });

  const btn = document.getElementById('paletteBtn');
  const menu = document.getElementById('paletteMenu');
  if (!btn || !menu) return;
  const box = btn.parentElement;
  function show(open) {
    menu.hidden = !open;
    btn.setAttribute('aria-expanded', String(open));
    if (!open) return;
    const current = menu.querySelector('input[value="' + root.dataset.palette + '"]');
    current.checked = true;
    current.focus();
  }
  btn.addEventListener('click', () => show(menu.hidden));
  // Radio buttons bring the arrow keys, and choosing applies at once.
  menu.addEventListener('change', (e) => { root.dataset.palette = e.target.value; keep('volk_palette', e.target.value); });
  box.addEventListener('keydown', (e) => {
    if (menu.hidden || (e.key !== 'Escape' && e.key !== 'Enter')) return;
    if (e.key === 'Enter' && e.target === btn) return;
    e.preventDefault();
    e.stopPropagation();
    show(false);
    btn.focus();
  });
  document.addEventListener('pointerdown', (e) => { if (!menu.hidden && !box.contains(e.target)) show(false); });
  box.addEventListener('focusout', (e) => { if (!menu.hidden && e.relatedTarget && !box.contains(e.relatedTarget)) show(false); });
})();
