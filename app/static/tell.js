/* Tell something: conversation workspace for direct reports. */
(function () {
  'use strict';
  const V = window.Volk, esc = V.esc, CFG = window.VOLK_TELL || {};
  const providers = Array.isArray(CFG.providers) ? CFG.providers : [];
  const $ = (id) => document.getElementById(id);
  const form = $('tellForm'), text = $('tellText'), titleInput = $('tellTitle'), scopeInput = $('tellScope');
  const transcript = $('tellTranscript'), list = $('threadList'), err = $('tellError'), notice = $('tellNotice');
  const titleEl = $('threadTitle'), subEl = $('threadSub'), statusEl = $('threadStatus');
  const openBtn = $('openHuntBtn'), deleteBtn = $('deleteThreadBtn'), newBtn = $('newThreadBtn');
  const sendBtn = $('tellSend'), submitBtn = $('tellSubmit'), modelRow = $('tellModelRow');
  const countEl = $('threadCount'), saveBtn = $('tellSave'), lengthEl = $('tellLength');

  let threads = [], current = null, busy = false, providerId = null, listRequest = 0;
  function selectedModel() {
    if (CFG.aiPaused) return null;
    return providerId == null ? (providers.length === 1 ? providers[0] : providers.find(p => p.is_default))
      : providers.find(p => Number(p.id) === providerId);
  }
  function savedText() {
    const saved = ((current && current.messages) || []).filter(m => m.role === 'user').map(m => m.text.trim());
    return saved.filter(Boolean).join('\n\n');
  }
  function updateLength() {
    const used = [savedText(), text.value.trim()].filter(Boolean).join('\n\n');
    const count = Array.from(used).length;
    lengthEl.textContent = count.toLocaleString('en-US') + ' / 4,000';
    lengthEl.classList.toggle('text-danger', count > 4000);
    text.setAttribute('aria-invalid', String(count > 4000));
    return count <= 4000;
  }
  function validLength() {
    if (updateLength()) return true;
    showError('The combined report exceeds 4,000 characters. Shorten this message or start a separate report.');
    text.focus();
    return false;
  }
  function unsaved() {
    return !!text.value.trim() || oneLine(titleInput.value) !== ((current && current.title) || '') ||
      oneLine(scopeInput.value) !== ((current && current.data && current.data.asset_scope) || '');
  }
  async function mayLeave() {
    return !unsaved() || await V.confirm('Discard unsaved changes?', 'Save your draft first to keep these edits.', 'Discard', true);
  }

  const when = (ts) => ts ? esc(V.utc(ts).slice(0, 16)) + ' UTC' : '';
  const oneLine = (s) => String(s || '').replace(/\s+/g, ' ').trim();
  const hasUserText = (t) => !!(t && Array.isArray(t.messages) && t.messages.some(m => m.role === 'user' && String(m.text || '').trim()));
  const EMPTY = '<div class="tell-empty"><span class="tell-empty-mark" aria-hidden="true">' + V.icon('agent') + '</span><h3>Start a report</h3>' +
    '<p class="muted">Write what you noticed. Volk can ask follow-up questions to make the report clear; an analyst reviews the hunt.</p>' +
    '<p class="fineprint">No case or incident is needed first. A report does not start any action or query.</p></div>';

  function clearError() { if (err) { err.hidden = true; err.textContent = ''; } }
  function showNotice(msg) { if (notice) { notice.textContent = msg || ''; notice.hidden = !msg; } }
  function showError(msg) { if (err) { err.textContent = msg || 'Something went wrong.'; err.hidden = false; err.scrollIntoView({ block: 'nearest' }); } }

  function setProvider(id) {
    providerId = id == null || id === '' ? null : Number(id);
    const sel = $('tellProvider');
    if (sel) sel.value = providerId == null ? '' : String(providerId);
  }

  function renderModelRow() {
    if (!modelRow) return;
    modelRow.innerHTML = '';
    modelRow.hidden = false;
    sendBtn.hidden = CFG.aiPaused || !providers.length;
    const picked = selectedModel();
    const disclosure = picked ? '<span class="fineprint">Ask model shares this draft with ' + esc(picked.name) +
      (picked.failover_enabled ? ' and potentially other enabled fallback models' : '') + '.</span>' : '';
    if (CFG.aiPaused) {
      modelRow.innerHTML = '<p class="fineprint">AI is paused, so Volk will not ask follow-up questions. You can still send this report.</p>';
      return;
    }
    if (!providers.length) {
      modelRow.innerHTML = '<p class="fineprint">No AI model is connected, so Volk will not ask follow-up questions. You can still send this report. <a href="/providers">Models</a></p>';
      return;
    }
    if (providers.length === 1 && picked) {
      const p = providers[0];
      modelRow.innerHTML = '<span class="tell-model-label">Follow-up model</span><span class="tell-model-name">' + esc(p.name) + (p.model ? ' · ' + esc(p.model) : '') + '</span>' + disclosure;
      return;
    }
    const def = providers.find(p => p.is_default);
    const missing = providerId != null && !picked;
    const opts = (missing ? '<option value="' + esc(providerId) + '">Previous model unavailable</option>' : '') + providers.map(p => '<option value="' + esc(p.id) + '"' + (providerId != null && String(p.id) === String(providerId) ? ' selected' : '') + '>' +
      esc(p.name) + (p.model ? ' · ' + esc(p.model) : '') + (p.is_default ? ' (default)' : '') + '</option>').join('');
    modelRow.innerHTML = '<label class="tell-model-label" for="tellProvider">Follow-up model</label>' +
      '<select id="tellProvider" name="provider_id"><option value="">' + (def ? 'Workspace default (' + esc(def.name) + ')' : 'Choose a model') + '</option>' + opts + '</select>' +
      (disclosure || '<span class="muted small">Select a model for follow-up questions.</span>');
    const sel = $('tellProvider');
    if (sel) { sel.disabled = busy || !!(current && current.status === 'reported'); sel.value = providerId == null ? '' : String(providerId); }
  }

  function messageHtml(m) {
    const at = when(m.at);
    if (m.role === 'user') {
      return '<article class="tell-msg user"><div class="tell-bubble">' + esc(m.text || '') + '</div>' +
        '<div class="tell-meta"><span>You</span>' + (at ? '<span>' + at + '</span>' : '') + '</div></article>';
    }
    const meta = m.meta || {};
    const model = [meta.provider, meta.model].filter(Boolean).map(esc).join(' · ');
    const warns = Array.isArray(meta.warnings) ? meta.warnings.map(w => '<p class="tell-warn">' + esc(w) + '</p>').join('') : '';
    return '<article class="tell-msg assistant"><span class="tell-avatar" aria-hidden="true">' + V.icon('agent') + '</span>' +
      '<div class="tell-msg-body"><div class="tell-bubble">' + esc(m.text || '') + '</div>' +
      '<div class="tell-meta"><span>Volk intake</span>' + (model ? '<span>' + model + '</span>' : '') + (at ? '<span>' + at + '</span>' : '') + '</div>' + warns + '</div></article>';
  }

  function renderTranscript(thread, emptyNotice) {
    if (!transcript) return;
    const msgs = (thread && Array.isArray(thread.messages)) ? thread.messages : [];
    let html = msgs.length ? msgs.map(messageHtml).join('') : EMPTY;
    if (thread && thread.status === 'reported') {
      const cid = thread.hunt && thread.hunt_id;
      html += '<div class="tell-sent-note"><strong>Sent to Intake.</strong> ' +
        (cid ? 'The report is kept as <a href="/hunts/' + encodeURIComponent(cid) + '#panel-assessment">' + esc(cid) + '</a>.' : 'The linked hunt is no longer available.') +
        ' This conversation is kept as a record.</div>';
    }
    if (emptyNotice) html += '<p class="tell-note">' + esc(emptyNotice) + '</p>';
    transcript.innerHTML = html;
    transcript.scrollTop = transcript.scrollHeight;
  }

  function updateHeader() {
    const reported = !!(current && current.status === 'reported');
    const title = oneLine(titleInput && titleInput.value) || (current && current.title) || 'New report';
    if (titleEl) titleEl.textContent = title;
    if (subEl) subEl.textContent = reported
      ? 'Reported as ' + (current.hunt_id || 'a hunt') + '. This conversation is kept as a record.'
      : 'Tell Volk what you noticed. Nothing here runs a query or changes a case.';
    if (statusEl) {
      statusEl.textContent = reported ? 'Sent' : 'Draft';
      statusEl.className = 'badge tell-status' + (reported ? ' badge-ok' : '');
    }
    if (openBtn) {
      openBtn.hidden = !reported || !current.hunt;
      if (reported && current && current.hunt_id) openBtn.href = '/hunts/' + encodeURIComponent(current.hunt_id) + '#panel-assessment';
    }
    if (deleteBtn) deleteBtn.hidden = !(current && current.id && (!reported || !current.hunt)) || busy;
    form.hidden = reported;
    newBtn.disabled = busy;
    document.title = (title || 'Tell something') + ' · Tell something';
  }

  function applyDisabled() {
    const reported = !!(current && current.status === 'reported');
    const overLimit = !reported && Array.from(savedText()).length > 4000;
    $('tellRecovery').hidden = !overLimit;
    $('tellCopy').disabled = busy;
    const off = busy || reported || overLimit;
    if (text) {
      text.disabled = off;
      text.placeholder = reported ? 'This report was sent to Intake.' : 'Write what you noticed. Include what was seen, when, and where.';
    }
    [titleInput, scopeInput].forEach(el => { if (el) el.disabled = off; });
    saveBtn.disabled = submitBtn.disabled = off;
    sendBtn.disabled = off || !selectedModel();
    updateLength();
    const sel = $('tellProvider');
    if (sel) sel.disabled = off;
  }

  function renderThread(thread, emptyNotice) {
    current = thread || null;
    text.value = '';
    if (titleInput) titleInput.value = (current && current.title) || '';
    if (scopeInput) scopeInput.value = (current && current.data && current.data.asset_scope) || '';
    const savedProvider = current && current.provider_id;
    setProvider(savedProvider != null && providers.length ? savedProvider : null);
    renderTranscript(current, emptyNotice);
    renderModelRow();
    updateHeader();
    applyDisabled();
  }

  function renderThreadList() {
    if (!list) return;
    if (countEl) countEl.textContent = threads.length ? threads.length === 50 ? 'Latest 50' : String(threads.length) : '';
    if (!threads.length) {
      list.innerHTML = '<p class="muted small">No conversations yet. Write a report to start one.</p>';
      return;
    }
    list.innerHTML = threads.map(t => {
      const active = current && current.id === t.id;
      const preview = oneLine(t.preview || (t.data && t.data.asset_scope) || 'No messages yet');
      const state = t.status === 'reported' ? 'Sent' : 'Draft';
      return '<button type="button" class="tell-thread' + (active ? ' active' : '') + '" data-thread="' + esc(t.id) + '"' + (active ? ' aria-current="true"' : '') + '>' +
        '<span class="tell-thread-top"><strong>' + esc(t.title || 'New report') + '</strong><span class="tell-thread-state ' + (t.status === 'reported' ? 'sent' : '') + '">' + state + '</span></span>' +
        '<span class="tell-thread-preview">' + esc(preview.slice(0, 110)) + '</span>' +
        '<span class="tell-thread-meta">' + (t.hunt_id ? esc(t.hunt_id) + ' · ' : '') + when(t.updated_at) + '</span></button>';
    }).join('');
  }

  async function loadThreads() {
    const request = ++listRequest;
    try {
      const r = await V.api('/api/tell/threads');
      if (request !== listRequest) return;
      threads = Array.isArray(r.threads) ? r.threads : [];
    } catch (e) {
      if (request !== listRequest) return;
      list.innerHTML = '<p class="muted small">Could not load conversations. ' + esc(e.message) + '</p>';
      return;
    }
    renderThreadList();
  }

  function clearPending() { const p = $('tellPending'); if (p) p.remove(); }
  function showPending(label) {
    if (!transcript) return;
    clearPending();
    transcript.insertAdjacentHTML('beforeend', '<article class="tell-msg assistant pending" id="tellPending"><span class="tell-avatar" aria-hidden="true">' + V.icon('agent') + '</span>' +
      '<div class="tell-msg-body"><div class="tell-bubble tell-typing"><span class="tell-waves" aria-hidden="true"><i></i><i></i><i></i></span> ' + esc(label) + '</div></div></article>');
    transcript.scrollTop = transcript.scrollHeight;
  }

  function setBusy(kind) {
    busy = !!kind;
    if (sendBtn) sendBtn.innerHTML = kind === 'send' ? '<span class="spinner sm"></span> Asking…' : 'Ask model';
    saveBtn.textContent = kind === 'save' ? 'Saving…' : 'Save draft';
    if (submitBtn) submitBtn.innerHTML = kind === 'report' ? '<span class="spinner sm"></span> Sending…' : 'Send report';
    applyDisabled();
    updateHeader();
  }

  function handleFailure(ex) {
    clearPending();
    if (ex && ex.typedSecret) return; // Volk.api keeps the text and asks Remove / Keep in place.
    showError(ex && ex.message ? ex.message : 'Could not send this. Nothing was saved.');
  }

  async function ensureThread() {
    if (current && current.id) return current;
    const body = {};
    const title = oneLine(titleInput && titleInput.value);
    const scope = oneLine(scopeInput && scopeInput.value);
    if (title) body.title = title;
    if (scope) body.asset_scope = scope;
    if (providerId != null) body.provider_id = providerId;
    const res = await V.api('/api/tell/threads', 'POST', body);
    current = res.thread;
    if (current && current.id) history.replaceState(null, '', location.pathname + '?c=' + encodeURIComponent(current.id));
    await loadThreads();
    return current;
  }

  async function selectThread(id, pushUrl) {
    if (busy || (current && current.id === id) || !(await mayLeave()) || busy) return;
    clearError(); showNotice('');
    setBusy('open');
    try {
      const r = await V.api('/api/tell/threads/' + encodeURIComponent(id));
      renderThread(r.thread);
      if (pushUrl !== false) history.replaceState(null, '', location.pathname + '?c=' + encodeURIComponent(id));
      renderThreadList();
    } catch (e) {
      showError(e.message || 'Could not open this conversation.');
    } finally { setBusy(''); }
  }

  async function newReport() {
    if (busy || !(await mayLeave()) || busy) return;
    clearError(); showNotice('');
    history.replaceState(null, '', location.pathname);
    renderThread(null);
    renderThreadList();
    if (text) text.focus();
  }

  async function sendChat(ask) {
    if (busy || (ask && !selectedModel()) || !validLength()) return;
    clearError(); showNotice('');
    if (current && current.status === 'reported') return;
    const value = text ? text.value.trim() : '';
    if (!value && !ask && unsaved()) {
      setBusy('save');
      try {
        const res = !current ? { thread: await ensureThread() } :
          await V.api('/api/tell/threads/' + encodeURIComponent(current.id), 'PATCH', {
          title: oneLine(titleInput.value), asset_scope: oneLine(scopeInput.value), provider_id: selectedModel() ? providerId : null
        });
        renderThread(res.thread);
        showNotice('Draft details saved.');
        await loadThreads();
      } catch (ex) { handleFailure(ex); }
      finally { setBusy(''); }
      return;
    }
    if (!value) { V.fieldError(text, 'Write a message first.'); text.focus(); return; }
    setBusy(ask ? 'send' : 'save');
    try {
      const thread = await ensureThread();
      if (ask) showPending('Waiting for a follow-up…');
      const body = { text: value, asset_scope: oneLine(scopeInput && scopeInput.value), ask_model: ask,
                     provider_id: ask ? selectedModel().id : (selectedModel() ? providerId : null) };
      body.title = oneLine(titleInput.value);
      const res = await V.api('/api/tell/threads/' + encodeURIComponent(thread.id) + '/messages', 'POST', body);
      if (text) text.value = '';
      providerId = res.thread && res.thread.provider_id != null ? Number(res.thread.provider_id) : providerId;
      renderThread(res.thread);
      showNotice(res.warning || res.notice);
      await loadThreads();
    } catch (ex) {
      handleFailure(ex);
      await loadThreads();
    } finally {
      setBusy('');
      clearPending();
    }
  }

  async function sendReport() {
    if (busy) return;
    clearError(); showNotice('');
    if (current && current.status === 'reported') return;
    const value = text ? text.value.trim() : '';
    if (!value && !hasUserText(current)) { V.fieldError(text, 'Write what you noticed.'); text.focus(); return; }
    if (!validLength()) return;
    setBusy('report');
    try {
      const thread = await ensureThread();
      const res = await V.api('/api/tell/threads/' + encodeURIComponent(thread.id) + '/send', 'POST', {
        text: value,
        title: oneLine(titleInput && titleInput.value),
        asset_scope: oneLine(scopeInput && scopeInput.value)
      });
      text.value = '';
      renderThread(res.thread);
      window.location.href = res.redirect || ('/hunts/' + res.id + '#panel-assessment');
    } catch (ex) {
      handleFailure(ex);
      await loadThreads();
      setBusy('');
    }
  }

  $('tellCopy').addEventListener('click', () => {
    if (busy || !current || current.status !== 'draft') return;
    const copy = savedText(), title = titleInput.value, scope = scopeInput.value;
    history.replaceState(null, '', location.pathname);
    clearError();
    renderThread(null);
    renderThreadList();
    titleInput.value = title;
    scopeInput.value = scope;
    text.value = copy;
    updateHeader();
    updateLength();
    showNotice('This copy contains your messages only. Shorten it to 4,000 characters or fewer before saving.');
    text.focus();
  });
  if (form) form.addEventListener('submit', (e) => { e.preventDefault(); sendReport(); });
  saveBtn.addEventListener('click', () => sendChat(false));
  sendBtn.addEventListener('click', () => sendChat(true));
  // Count across messages in Unicode code points. Native maxlength silently clips pasted text by UTF-16 units.
  text.removeAttribute("maxlength");
  text.addEventListener('input', updateLength);
  if (newBtn) newBtn.addEventListener('click', newReport);
  if (deleteBtn) deleteBtn.addEventListener('click', async () => {
    if (!current || !current.id || busy || current.hunt) return;
    const ok = await V.confirm('Delete this conversation?', 'This removes your saved messages and any unsaved edits.', 'Delete', true);
    if (!ok || busy) return;
    setBusy('delete');
    try {
      await V.api('/api/tell/threads/' + encodeURIComponent(current.id), 'DELETE');
      V.toast('Conversation deleted.', 'ok');
      if (location.search) history.replaceState(null, '', location.pathname);
      renderThread(null);
      await loadThreads();
    } catch (e) { showError(e.message); } finally { setBusy(''); }
  });
  if (list) list.addEventListener('click', (e) => {
    const b = e.target.closest('[data-thread]');
    if (b) selectThread(b.dataset.thread, true);
  });
  text.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && (e.ctrlKey || e.metaKey) && !busy) {
      e.preventDefault();
      sendChat(false);
    }
  });
  // Enter in a metadata field must not submit a hunt.
  [titleInput, scopeInput].forEach(el => {
    el.addEventListener('input', updateHeader);
    el.addEventListener('keydown', e => { if (e.key === 'Enter') { e.preventDefault(); text.focus(); } });
  });
  modelRow.addEventListener('change', (e) => {
    if (e.target.id !== 'tellProvider') return;
    setProvider(e.target.value);
    renderModelRow();
    applyDisabled();
    $('tellProvider')?.focus();
  });
  window.addEventListener('beforeunload', e => {
    if (!form.hidden && unsaved()) { e.preventDefault(); e.returnValue = true; }
  });
  document.addEventListener('volk:reconnected', () => { loadThreads(); });

  (async function init() {
    renderThread(null);
    const wanted = new URLSearchParams(location.search).get('c');
    if (wanted) await selectThread(wanted, false);
    await loadThreads();
    if (text && !form.hidden && !text.disabled && document.activeElement === document.body) text.focus({ preventScroll: true });
  })();
})();
