// The team's own words and formats that Volk hides from the AI. Only for admins.
(function () {
  const V = window.Volk, esc = V.esc, $ = (id) => document.getElementById(id), form = $('patternForm'), out = $('patternResult'), err = $('patternError'), save = $('patternSave'), kind = V.choice('patternKind');
  const many = (n, one, more) => n + ' ' + (n === 1 ? one : more);
  let agreed = false; // true only for the exact pattern whose consequences are on the screen

  async function load() {
    let r; try { r = await V.api('/api/secret-patterns'); } catch (e) { $('patternRows').innerHTML = '<div class="alert alert-danger">' + esc(e.message) + '</div>'; return; }
    $('patternCount').textContent = r.patterns.length + ' of ' + r.limit;
    $('patternRows').innerHTML = r.patterns.length ? r.patterns.map(p => '<div class="rule-row"><div><code>' + esc(p.text) + '</code><small>' + esc((r.kinds[p.kind] || p.kind) + (p.note ? ', ' + p.note : '')) + '</small><small>Added ' + (p.by && p.by !== 'local-analyst' ? 'by ' + esc(p.by) + ', ' : '') + esc(V.utc(p.at).slice(0, 16)) + ' UTC</small></div><button class="btn btn-xs btn-ghost-danger" type="button" data-remove="' + esc(p.id) + '" data-text="' + esc(p.text) + '">Remove<span class="sr-only"> ' + esc(p.text) + '</span></button></div>').join('')
      : '<p class="muted">Nothing added yet. Volk hides only the passwords and keys it recognizes.</p>';
  }
  function reset() { agreed = false; save.textContent = 'Add'; out.innerHTML = ''; err.hidden = true; }
  function signs() {
    const format = kind.value === 'format';
    $('patternLabel').textContent = format ? 'Format' : 'Word'; form.elements.text.placeholder = format ? 'ACME-####' : 'ACME-Phoenix';
    $('patternSigns').innerHTML = format ? '<code>#</code> is one digit, <code>?</code> is one letter or digit, <code>*</code> is up to 64 characters without a space. At least 4 letters or digits must be fixed.' : 'At least 4 letters or digits. Capital letters make no difference.';
  }
  function draw(p) {
    out.innerHTML = '<div class="callout callout-quiet"><p><strong>' + (p.hits ? 'It would hide ' + many(p.hits, 'value', 'values') + ' in ' + many(p.records, 'evidence record', 'evidence records') + '.' : p.checked ? 'It matches nothing in the stored evidence.' : 'No evidence to check yet.') + '</strong> ' + esc(p.note) + '</p>' +
      (p.fields.length ? '<ul>' + V.few(p.fields, f => '<li><code>' + esc(f.field) + '</code>: ' + many(f.hits, 'value', 'values') + (f.judged ? ', <strong>a field the AI judges</strong>' : '') + '</li>') + '</ul>' : '') +
      (p.tried && form.elements.try.value ? '<p>' + (p.tried.hits ? 'In your example it would hide: ' + p.tried.found.map(t => '<code>' + esc(t) + '</code>').join(', ') + (p.tried.hits > p.tried.found.length ? ' and ' + (p.tried.hits - p.tried.found.length) + ' more' : '') + '.' : 'It hides nothing in your example.') + '</p>' : '') + '</div>' +
      (p.doubts.length ? '<div class="fix fix-warn"><p>' + p.doubts.map(esc).join(' ') + (agreed ? ' <strong>Do you want to add it anyway?</strong>' : '') + '</p></div>' : '');
  }
  form.addEventListener('input', reset);
  kind.addEventListener('change', () => { reset(); signs(); });
  form.addEventListener('submit', async (e) => {
    e.preventDefault(); err.hidden = true;
    const add = !!e.submitter && e.submitter.value === 'save', f = form.elements, body = { kind: kind.value, text: f.text.value }, buttons = form.querySelectorAll('[type=submit]');
    buttons.forEach(b => { b.disabled = true; });
    try {
      if (!add) { reset(); draw(await V.api('/api/secret-patterns/check', 'POST', { ...body, try: f.try.value })); }
      else {
        await V.api('/api/secret-patterns', 'POST', { ...body, note: f.note.value, ...(agreed ? { confirm: true } : {}) });
        form.reset(); reset(); signs(); V.toast('Added. It applies from the next AI call on.', 'ok'); await load();
      }
    } catch (ex) {
      if (ex.code === 'confirm_needed' && ex.data && ex.data.preview) { agreed = true; draw(ex.data.preview); save.textContent = 'Add anyway'; }
      else { reset(); err.textContent = ex.message; err.hidden = false; }
    }
    buttons.forEach(b => { b.disabled = false; });
    if (e.submitter) e.submitter.focus({ preventScroll: true });
  });
  $('patternRows').addEventListener('click', async (e) => {
    const b = e.target.closest('[data-remove]'); if (!b) return;
    if (!await V.confirm('Remove "' + b.dataset.text + '"?', 'From the next AI call on, the AI provider receives the values it has hidden.', 'Remove', true)) return;
    try { const r = await V.api('/api/secret-patterns/' + encodeURIComponent(b.dataset.remove), 'DELETE'); V.toast(r.note, 'ok'); } catch (ex) { V.toast(ex.message, 'err'); }
    await load();
  });
  signs(); load().then(() => { if (location.hash === '#own-patterns') $('own-patterns').scrollIntoView({ behavior: 'auto' }); });
})();
