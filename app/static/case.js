/* Case workspace interactions. All writes are human-triggered; AI runs are read-only. */
(function () {
  'use strict';
  const C = window.VOLK_CASE || {};
  const QHASH = C.questionHash || '';
  const api = window.Volk.api;
  const toast = window.Volk.toast;
  const esc = window.Volk.esc;

  function activeTab() {
    const p = document.querySelector('.tab-panel.active');
    return p ? (p.querySelector('.sub-panel.active') || p).id.slice(6) : 'assessment';
  }
  function reloadWithTab(tab) {
    const t = tab || activeTab();
    window.location.hash = '#panel-' + t;
    window.location.reload();
  }
  function showError(title, message) {
    const t = document.getElementById('modalTitle');
    const b = document.getElementById('modalBody');
    if (!t || !b) { alert(message); return; }
    document.getElementById('appModal').classList.remove('drawer', 'modal-wide');
    t.textContent = title || 'Something went wrong';
    b.innerHTML = '<div class="alert alert-danger">' + esc(message) + '</div><p class="muted small">No changes were made. Review the message and try again.</p>';
    window.Volk.openDialog('appModal');
  }
  function setBusy(btn, busy, text) {
    if (!btn) return;
    if (busy) { btn.dataset.original = btn.innerHTML; btn.disabled = true; btn.innerHTML = '<span class="spinner sm"></span> ' + esc(text || 'Working…'); }
    else { btn.disabled = false; if (btn.dataset.original) btn.innerHTML = btn.dataset.original; }
  }

  // --------------------------------------------------------------- AI run
  // The run lives on the server. This panel polls numbered events, so a reload or a lost
  // connection resumes where it stopped instead of losing the run.
  const runBtn = document.getElementById('runWorkflowBtn');
  const runOptionsBtn = document.getElementById('runOptionsBtn');
  const runForm = document.getElementById('runForm');
  const panel = document.getElementById('runPanel');
  const STAGES = { run: 'Run', plan: 'Plan', collect: 'Collect', analyse: 'Analyse', report: 'Report' };
  const WORDS = { running: 'Working', completed: 'Done', failed: 'Failed', blocked: 'Blocked', skipped: 'Skipped', cancelled: 'Stopped', info: 'Note', partial: 'Incomplete', paused: 'Paused' };
  const RESULT = {
    complete: 'AI run finished.', partial: 'AI run finished, but its results are incomplete.', no_data: 'AI run got no data back. This does not mean the systems are clean.',
    invalid_model_output: 'The AI model gave an unusable answer.', budget_reached: 'AI run stopped at a limit.', cancelled: 'AI run stopped.', interrupted: 'AI run was cut off by a restart.'
  };
  const logRow = (e) => '<li><span class="mono muted">' + esc(String(e.ts || '').slice(11, 19)) + '</span><span class="st ' + esc(e.status) + '">' + esc(WORDS[e.status] || e.status) + '</span><span>' + esc(e.title) +
    (e.evidence_id ? ' <button class="ev-link mono" data-evidence="' + esc(e.evidence_id) + '" type="button">' + esc(e.evidence_id) + '</button>' : '') +
    (e.error ? '<br><span class="text-danger">' + esc(e.error) + '</span>' : '') + '</span></li>';
  const pause = (ms) => new Promise(r => setTimeout(r, ms));
  // ------------------------------------------------------- exploration graph
  // Shown as its own tab and live inside the run panel as soon as a hunt starts.
  const graphUrl = '/api/cases/' + encodeURIComponent(C.id) + '/graph';
  const explorationHost = document.getElementById('explorationGraph');
  const explorationFresh = document.getElementById('explorationFresh');
  const runExploration = document.getElementById('runExploration');
  const runGraphHost = document.getElementById('runExplorationGraph');
  let fullGraph = null, runGraph = null, lastRunGraph = 0;
  const graphBusy = { full: false, run: false };
  function graphFailure(host, ex) {
    if (!host) return;
    if (host === explorationHost && explorationFresh) explorationFresh.textContent = '';
    let banner = host.querySelector('.graph-error');
    if (!banner) {
      banner = document.createElement('div');
      banner.className = 'alert alert-danger graph-error';
      banner.setAttribute('role', 'alert');
      host.prepend(banner);
    }
    banner.textContent = 'Could not refresh the graph. Any visible results may be stale. ' + (ex.message || '');
  }
  async function refreshGraph(which) {
    const target = which === 'run' ? runGraph : fullGraph;
    if (!target || graphBusy[which]) return;
    graphBusy[which] = true;
    try {
      const g = await api(graphUrl);
      target.setData(g);
      (which === 'run' ? runGraphHost : explorationHost).querySelector('.graph-error')?.remove();
      if (which === 'full' && explorationFresh) window.Volk.fresh(explorationFresh, g.generated_at);
    } catch (ex) {
      graphFailure(which === 'run' ? runGraphHost : explorationHost, ex);
    } finally { graphBusy[which] = false; }
  }
  function mountFullGraph() {
    if (!explorationHost || fullGraph) return;
    if (!window.VolkExplorationGraph) { explorationHost.innerHTML = '<p class="muted">The graph could not be loaded.</p>'; return; }
    explorationHost.innerHTML = '';
    fullGraph = window.VolkExplorationGraph.mount(explorationHost, {});
  }
  function mountRunGraph() {
    if (!runExploration || !runGraphHost) return;
    runExploration.hidden = false;
    if (!runGraph) {
      if (!window.VolkExplorationGraph) { runGraphHost.innerHTML = '<p class="muted">The graph could not be loaded.</p>'; return; }
      runGraphHost.innerHTML = '';
      runGraph = window.VolkExplorationGraph.mount(runGraphHost, { compact: true });
    }
    lastRunGraph = Date.now();
    refreshGraph('run');
  }
  function pollRunGraph() {
    if (!runGraph || Date.now() - lastRunGraph < 2200) return;
    lastRunGraph = Date.now();
    refreshGraph('run');
  }
  document.addEventListener('volk:tab', (e) => {
    if (e.detail === 'exploration') { mountFullGraph(); refreshGraph('full'); }
  });
  if (activeTab() === 'exploration') { mountFullGraph(); refreshGraph('full'); }
  setInterval(() => {
    if (!document.hidden && activeTab() === 'exploration' && fullGraph) refreshGraph('full');
  }, 4000);

  function paintStage(e) {
    const li = document.querySelector('#runSteps [data-stage="' + e.stage + '"]');
    if (!li) return;
    // One failed query does not fail the stage; only stage-level events set its final state.
    const own = new RegExp('^(' + e.stage + '|stage)_').test(e.type);
    if (!own && e.status !== 'running' && li.className) return;
    li.className = own || !li.className ? (own ? e.status : 'running') : li.className;
    li.querySelector('span').textContent = WORDS[li.className] || li.className;
  }
  function lockRun(on) { [runBtn, runOptionsBtn].forEach(b => { if (b) b.disabled = on || C.aiPaused; }); }
  async function follow(runId) {
    if (!panel) return;
    const log = document.getElementById('runLog'), meta = document.getElementById('runMeta'), stop = document.getElementById('runStopBtn');
    const banner = document.getElementById('outcomeBanner');
    if (banner) banner.hidden = true;
    panel.hidden = false; lockRun(true); log.innerHTML = ''; stop.disabled = false; stop.textContent = 'Stop run';
    document.querySelectorAll('#runSteps li').forEach(li => { li.className = ''; li.querySelector('span').textContent = 'Waiting'; });
    mountRunGraph();
    let after = 0, start = null, last = null, misses = 0;
    stop.onclick = async () => {
      if (!await window.Volk.confirm('Stop this AI run?', 'It stops after the current step. Evidence already collected is kept.', 'Stop run', true)) return;
      stop.disabled = true; stop.textContent = 'Stopping, waiting for the AI\'s answer';
      try { await api('/api/runs/' + encodeURIComponent(runId) + '/cancel', 'POST', {}); } catch (err) { stop.disabled = false; stop.textContent = 'Stop run'; toast(err.message, 'err'); }
    };
    for (;;) {
      let r;
      try { r = await api('/api/runs/' + encodeURIComponent(runId) + '/events?after=' + after); misses = 0; }
      catch (err) {
        misses += 1;
        if (/not found/i.test(err.message) && misses > 5) { panel.hidden = true; if (runExploration) runExploration.hidden = true; lockRun(false); showError('AI run', 'This run could not be found on the server.'); return; }
        meta.textContent = 'Connection lost. Showing the last known state; retrying.';
        await pause(2500); continue;
      }
      const atEnd = log.scrollTop + log.clientHeight >= log.scrollHeight - 30;
      r.events.forEach(e => { if (!start) start = new Date(e.ts); log.insertAdjacentHTML('beforeend', logRow(e)); paintStage(e); last = e; });
      after = r.next_after || after;
      if (r.events.length && atEnd) log.scrollTop = log.scrollHeight;
      pollRunGraph();
      const sec = start ? Math.max(0, Math.round((new Date(r.generated_at || Date.now()) - start) / 1000)) : 0;
      meta.textContent = (r.terminal ? 'Took ' : 'Running for ') + (sec > 59 ? Math.floor(sec / 60) + ' min ' : '') + (sec % 60) + ' s';
      if (r.terminal) {
        const good = r.run_outcome === 'complete';
        document.getElementById('runTitle').textContent = RESULT[r.run_outcome] || 'AI run failed.';
        stop.hidden = true;
        toast(RESULT[r.run_outcome] || 'AI run failed.' + (last && last.error ? ' ' + last.error : ''), good ? 'ok' : 'err');
        await pause(1400);
        // Never reload under someone who has a form or evidence open.
        if (document.querySelector('dialog[open]')) { lockRun(false); document.getElementById('runMeta').innerHTML = 'Finished. <a href="' + esc(location.pathname) + '">Reload to see the results</a>'; return; }
        reloadWithTab(good && activeTab() === 'assessment' ? 'findings' : activeTab());
        return;
      }
      await pause(document.hidden ? 4000 : 900);
    }
  }
  async function startRun(body) {
    lockRun(true);
    try {
      const res = await api('/api/cases/' + encodeURIComponent(C.id) + '/runs', 'POST', body || {});
      window.Volk.closeDialog('runDialog');
      follow(res.run_id);
    } catch (err) {
      if (err.typedSecret) { lockRun(false); return; }  // the dialog stays open with the text
      window.Volk.closeDialog('runDialog');
      // Someone else may have started one already: show that run instead of an error.
      try {
        const live = (await api('/api/runs?limit=5&case_id=' + encodeURIComponent(C.id))).runs.find(r => r.status === 'running');
        if (live) { toast('A run is already in progress on this case.', 'ok'); follow(live.id); return; }
      } catch (e) { /* fall through to the original error */ }
      lockRun(false);
      showError('The AI run did not start', err.message);
    }
  }
  if (runBtn) runBtn.addEventListener('click', () => startRun({}));
  if (runOptionsBtn) runOptionsBtn.addEventListener('click', () => window.Volk.openDialog('runDialog'));
  if (runForm) runForm.addEventListener('submit', (e) => {
    e.preventDefault();
    const fd = new FormData(runForm);
    const skillIds = Array.from(runForm.querySelectorAll('input[name="skill_ids"]:checked')).map(el => el.value);
    const errEl = document.getElementById('runFormError');
    if (errEl) { errEl.hidden = true; errEl.textContent = ''; }
    if (skillIds.length > 3) {
      if (errEl) { errEl.textContent = 'Choose at most 3 skills for one run.'; errEl.hidden = false; } else { toast('Choose at most 3 skills for one run.', 'err'); }
      return;
    }
    startRun({ instruction: fd.get('instruction') || '', provider_id: fd.get('provider_id') || null, connector_id: fd.get('connector_id') || null, skill_ids: skillIds });
  });
  if (C.liveRun) follow(C.liveRun);
  document.querySelectorAll('.run-replay').forEach(b => b.addEventListener('click', async () => {
    const body = window.Volk.reader('Steps of ' + b.dataset.run, '<p class="muted">Loading…</p>');
    try {
      const r = await api('/api/runs/' + encodeURIComponent(b.dataset.run) + '/events');
      body.innerHTML = r.events.length ? '<ul class="run-log full">' + r.events.map(logRow).join('') + '</ul>' : '<p class="muted">No step record was kept for this run. Runs made before live progress was added do not have one.</p>';
    } catch (err) { body.innerHTML = '<div class="alert alert-danger">' + esc(err.message) + '</div>'; }
  }));

  // ------------------------------------------------------------ case questions
  const qaForm = document.getElementById('qaForm');
  const qaThread = document.getElementById('qaThread');
  const qaQuestion = document.getElementById('qaQuestion');
  const qaAskBtn = document.getElementById('qaAskBtn');
  const qaError = document.getElementById('qaError');
  const qaProvider = document.getElementById('qaProvider');
  const qaCount = document.getElementById('qaCount');
  const qaSummary = document.getElementById('qaSummary');
  const qaBlocked = !!(qaForm && qaForm.dataset.blocked === 'true');
  let qaBusy = false, qaLoading = null;
  let qaItems = qaCount ? parseInt(qaCount.textContent || '0', 10) || 0 : 0;

  function qaWhen(ts) { return ts ? esc(window.Volk.utc(ts).slice(0, 16)) + ' UTC' : ''; }
  function qaEntry(q) {
    const citations = Array.isArray(q.citations) ? q.citations : [];
    const corrections = Array.isArray(q.corrections) ? q.corrections : [];
    const meta = [q.by ? esc(q.by) : '', qaWhen(q.at)].filter(Boolean).join(' · ');
    const model = [q.provider, q.model].filter(Boolean).map(esc).join(' · ');
    const cites = citations.length
      ? citations.map(id => '<button class="ev-link mono" type="button" data-evidence="' + esc(id) + '">' + esc(id) + '</button>').join('')
      : '<span class="muted small">No stored evidence cited.</span>';
    const scope = !citations.length ? '' : '<div class="fineprint">' + (q.citation_scope === 'prompt'
      ? 'References were in the model input. Check the underlying rows before relying on a claim.'
      : 'Earlier answer. Visibility of the cited records was not verified.') + '</div>';
    const limits = q.uncertainty ? '<div class="qa-limits"><span class="qa-label">Limits</span><span>' + esc(q.uncertainty) + '</span></div>' : '';
    return '<article class="qa-entry">' +
      '<div class="qa-question"><div class="qa-meta"><span class="qa-label">Question</span><span>' + meta + '</span></div><p class="qa-question-text">' + esc(q.question || '') + '</p></div>' +
      '<div class="qa-answer"><div class="qa-meta"><span class="qa-label">Answer</span><span>' + model + '</span></div>' +
      '<div class="qa-answer-text">' + esc(q.answer || '') + '</div>' +
      (corrections.length ? '<div class="qa-note"><strong>Volk adjusted this answer.</strong> ' + esc(corrections.join(' ')) + '</div>' : '') +
      '<div class="qa-cites"><span class="qa-label">Evidence</span>' + cites + '</div>' + scope + limits + '</div></article>';
  }
  const QA_SUGGESTIONS = [
    'What is confirmed by the stored evidence?',
    'Which hosts appear in the stored evidence?',
    'What does the case still not show?'
  ];
  function qaEmpty() {
    if (qaBlocked) return '<div class="qa-empty"><p>No questions yet.</p></div>';
    return '<div class="qa-empty"><p>No questions yet. Ask about the evidence stored in this case.</p><div class="qa-suggest">' +
      QA_SUGGESTIONS.map(q => '<button class="btn btn-xs" type="button" data-qa-suggest="' + esc(q) + '">' + esc(q) + '</button>').join('') + '</div></div>';
  }
  function qaSyncCount(n) {
    qaItems = n;
    if (qaCount) { qaCount.textContent = String(n); qaCount.hidden = !n; }
    if (qaSummary) { qaSummary.textContent = n + (n === 1 ? ' question' : ' questions'); qaSummary.hidden = !n; }
  }
  function qaRender(list, count) {
    if (!qaThread) return;
    const items = Array.isArray(list) ? list : [];
    qaThread.innerHTML = items.length ? items.map(qaEntry).join('') : qaEmpty();
    qaSyncCount(typeof count === 'number' ? count : items.length);
  }
  if (qaForm && qaThread && qaQuestion && qaAskBtn) {
    const caseQaUrl = '/api/cases/' + encodeURIComponent(C.id) + '/qa';
    const askUrl = '/api/cases/' + encodeURIComponent(C.id) + '/ask';
    qaLoading = api(caseQaUrl).then(r => {
      qaRender(r.qa, typeof r.count === 'number' ? r.count : (r.qa || []).length);
    }).catch(err => {
      qaThread.innerHTML = '<div class="alert alert-danger qa-load-error">Could not load earlier questions. ' + esc(err.message) + '</div>';
    });
    qaThread.addEventListener('click', (e) => {
      const b = e.target.closest('[data-qa-suggest]');
      if (!b || qaBlocked || qaQuestion.disabled) return;
      qaQuestion.value = b.dataset.qaSuggest;
      qaQuestion.focus();
    });
    qaQuestion.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' && (e.ctrlKey || e.metaKey) && !qaBusy && !qaBlocked) { e.preventDefault(); qaForm.requestSubmit(); }
    });
    function qaBusySet(on) {
      qaBusy = on;
      qaAskBtn.disabled = on || qaBlocked;
      qaQuestion.disabled = on || qaBlocked;
      if (qaProvider) qaProvider.disabled = on || qaBlocked;
      qaAskBtn.innerHTML = on ? '<span class="spinner sm"></span> Asking…' : 'Ask';
    }
    qaForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      if (qaBusy || qaBlocked) return;
      qaError.hidden = true;
      const question = qaQuestion.value.trim();
      if (!question) { window.Volk.fieldError(qaQuestion, 'Type a question first.'); qaQuestion.focus(); return; }
      const body = { question };
      const chosen = qaForm.elements.namedItem('provider_id');
      if (chosen && chosen.value) body.provider_id = Number(chosen.value);
      qaBusySet(true);
      try {
        if (qaLoading) { await qaLoading; qaLoading = null; }
        const res = await api(askUrl, 'POST', body);
        const empty = qaThread.querySelector('.qa-empty');
        if (empty) empty.remove();
        qaThread.insertAdjacentHTML('beforeend', qaEntry(res.qa));
        if (qaItems >= 50) qaThread.querySelector('.qa-entry')?.remove();
        qaSyncCount(Math.min(50, qaItems + 1));
        qaQuestion.value = '';
        const last = qaThread.lastElementChild;
        if (last) last.scrollIntoView({ block: 'nearest', behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth' });
      } catch (err) {
        qaError.textContent = err.message || 'Could not ask this question. Nothing was saved.';
        qaError.hidden = false;
      } finally {
        qaBusySet(false);
        qaQuestion.focus();
      }
    });
  }

  // ------------------------------------------------ triage, rules, integrity
  document.querySelectorAll('.triage-btn').forEach(b => b.addEventListener('click', () => {
    window.Volk.drawer('Decide on this finding', '<p><strong>' + esc(b.dataset.title) + '</strong></p><p class="muted small">Your decision is stored next to the AI verdict. It does not replace it.</p>' + window.Volk.triageForm(b.dataset.finding, b.dataset.current, b.dataset.reason));
  }));
  document.addEventListener('volk:triaged', () => setTimeout(() => reloadWithTab('findings'), 350));
  document.querySelectorAll('[data-disp]').forEach(el => { const d = window.Volk.dispositions[el.dataset.disp]; if (d) el.textContent = d[0]; });

  const editBtn = document.getElementById('editCaseBtn'), editForm = document.getElementById('editForm');
  if (editBtn) editBtn.addEventListener('click', () => { editForm.reset(); document.getElementById('editError').hidden = true; window.Volk.openDialog('editDialog'); });
  if (editForm) editForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const body = {}, err = document.getElementById('editError'), btn = editForm.querySelector('[type=submit]');
    // Send only what the person changed.
    Array.from(editForm.elements).forEach(el => {
      if (!el.name) return;
      const was = el.tagName === 'SELECT' ? ((Array.from(el.options).find(o => o.defaultSelected) || el.options[0]).value) : el.defaultValue;
      if (el.value !== was) body[el.name] = el.value;
    });
    if (!Object.keys(body).length) { window.Volk.closeDialog('editDialog'); return; }
    err.hidden = true; setBusy(btn, true, 'Saving…');
    try { await api('/api/cases/' + encodeURIComponent(C.id), 'PATCH', body); window.Volk.closeDialog('editDialog'); toast('Changes saved.', 'ok'); setTimeout(() => reloadWithTab(), 350); }
    catch (ex) { err.textContent = ex.message; err.hidden = false; setBusy(btn, false); }
  });

  const testForm = document.getElementById('testForm');
  if (testForm) testForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(testForm);
    try {
      await api('/api/cases/' + encodeURIComponent(C.id) + '/tests', 'POST', { host: fd.get('host'), at: fd.get('at'), text: fd.get('text'), confirmed: fd.get('confirmed') === 'on' });
      toast('Test recorded. Run the case again to check it.', 'ok'); setTimeout(() => reloadWithTab('assessment'), 350);
    } catch (ex) { toast(ex.message, 'error'); }
  });
  const ruleForm = document.getElementById('ruleForm');
  const addRule = document.getElementById('addRuleBtn');
  if (addRule) addRule.addEventListener('click', () => window.Volk.openDialog('ruleDialog'));
  if (ruleForm) {
    ruleForm.addEventListener('change', () => { document.getElementById('patternField').hidden = ruleForm.kind.value !== 'deny'; });
    ruleForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const fd = new FormData(ruleForm), err = document.getElementById('ruleError'), deny = fd.get('kind') === 'deny';
      err.hidden = true;
      try {
        await api('/api/cases/' + encodeURIComponent(C.id) + '/constraints', 'POST', { kind: fd.get('kind'), text: fd.get('text'), pattern: deny ? fd.get('pattern') : '' });
        window.Volk.closeDialog('ruleDialog'); toast('Rule added.', 'ok'); setTimeout(() => reloadWithTab('assessment'), 350);
      } catch (ex) { err.textContent = ex.message; err.hidden = false; }
    });
  }
  // ------------------------------------------------------------ work without AI
  const caseApi = '/api/cases/' + encodeURIComponent(C.id);
  async function send(form, box, path, body, done, tab) {
    const err = document.getElementById(box), btn = form.querySelector('[type=submit]');
    err.hidden = true; btn.disabled = true;
    try { await api(caseApi + path, 'POST', body); form.closest('dialog').close(); toast(done, 'ok'); setTimeout(() => reloadWithTab(tab), 350); }
    catch (ex) { const n = /^Row (\d+) does not exist in (\S+)\./.exec(ex.message); err.textContent = n ? n[2] + ' has no row ' + (+n[1] + 1) + '.' : ex.message; err.hidden = false; err.scrollIntoView({ block: 'nearest' }); btn.disabled = false; }
  }
  document.querySelectorAll('.add-finding').forEach(b => b.addEventListener('click', () => window.Volk.openDialog('findingDialog')));
  const findingForm = document.getElementById('findingForm');
  // From a row in the evidence view: record, row and computer are filled in.
  document.addEventListener('click', (e) => {
    const b = e.target.closest('[data-find-row]'); if (!b || !findingForm) return;
    const box = findingForm.querySelector('[name=evidence][value="' + b.dataset.findEv + '"]'), row = findingForm.querySelector('[data-row-of="' + b.dataset.findEv + '"]');
    findingForm.reset(); findingForm.querySelectorAll('[data-row-of]').forEach(x => { x.disabled = true; });
    box.checked = true; row.disabled = false; row.value = b.dataset.findRow;
    findingForm.elements.hosts.value = b.dataset.findHost;
    window.Volk.closeDialog('appModal'); window.Volk.openDialog('findingDialog');
    const list = box.closest('.pick').parentElement; list.scrollTop = box.closest('.pick').offsetTop - list.offsetTop;
    findingForm.elements.title.focus();
  });
  if (findingForm) {
    findingForm.addEventListener('change', (e) => {
      if (e.target.name !== 'evidence') return;
      const row = findingForm.querySelector('[data-row-of="' + e.target.value + '"]');
      row.disabled = !e.target.checked; if (row.disabled) row.value = '';
    });
    const firstEvidence = findingForm.querySelector('[name=evidence]');
    // Evidence is not a field the browser checks, so name it together with the others.
    findingForm.querySelector('[type=submit]').addEventListener('click', () => { if (!findingForm.querySelector('[name=evidence]:checked')) window.Volk.fieldError(firstEvidence, 'Choose at least one evidence record.'); });
    findingForm.addEventListener('submit', (e) => {
      e.preventDefault();
      const picked = Array.from(findingForm.querySelectorAll('[name=evidence]:checked'));
      if (!picked.length) { firstEvidence.focus(); return; }
      // People count rows from 1, the server from 0.
      const evidence = picked.map(x => { const n = findingForm.querySelector('[data-row-of="' + x.value + '"]').value; return n ? { evidence_id: x.value, row_index: parseInt(n, 10) - 1 } : { evidence_id: x.value }; });
      const f = findingForm.elements;
      send(findingForm, 'findingError', '/findings', { title: f.title.value, severity: f.severity.value, description: f.description.value, hosts: f.hosts.value.split(',').map(x => x.trim()).filter(Boolean), evidence }, 'Finding added.', 'findings');
    });
  }
  const planBtn = document.getElementById('writePlanBtn'), planForm = document.getElementById('planForm');
  if (planBtn) planBtn.addEventListener('click', () => window.Volk.openDialog('planDialog'));
  if (planForm) {
    const rows = document.getElementById('planActions'), add = document.getElementById('addPlanAction');
    if (add) {
      add.addEventListener('click', () => { rows.appendChild(document.getElementById('planActionTpl').content.cloneNode(true)); rows.lastElementChild.querySelector('select').focus(); });
      rows.addEventListener('click', (e) => { const b = e.target.closest('[data-drop]'); if (b) { b.closest('.plan-action').remove(); add.focus(); } });
    }
    planForm.addEventListener('submit', (e) => {
      e.preventDefault();
      const body = { text: planForm.elements.text.value };
      const actions = rows ? Array.from(rows.children).map(x => Object.fromEntries(Array.from(x.querySelectorAll('[data-k]')).map(i => [i.dataset.k, i.value.trim()]))) : [];
      if (actions.length) body.actions = actions;
      send(planForm, 'planError', '/plan', body, 'Plan saved.', 'plan');
    });
  }
  document.addEventListener('click', async (e) => {
    const b = e.target.closest('.write-report'); if (!b) return;
    if (b.dataset.replace && !await window.Volk.confirm('Replace the AI-written report?', 'Volk puts a new report together from the stored case. The AI\'s summary and recommendations are removed from the report.', 'Replace report', true)) return;
    setBusy(b, true, 'Writing…');
    try { await api(caseApi + '/report', 'POST', {}); toast('Report written.', 'ok'); setTimeout(() => reloadWithTab('report'), 350); }
    catch (ex) { setBusy(b, false); showError('Could not write the report', ex.message); }
  });
  document.querySelectorAll('.rule-del').forEach(b => b.addEventListener('click', async () => {
    if (!await window.Volk.confirm('Remove this rule?', 'The AI will no longer be told about it, and any block it enforced is lifted.', 'Remove rule', true)) return;
    try { await api('/api/cases/' + encodeURIComponent(C.id) + '/constraints/' + encodeURIComponent(b.dataset.id), 'DELETE'); toast('Rule removed.', 'ok'); setTimeout(() => reloadWithTab('assessment'), 350); }
    catch (ex) { showError('Could not remove the rule', ex.message); }
  }));
  const verifyBtn = document.getElementById('verifyBtn');
  if (verifyBtn) verifyBtn.addEventListener('click', async () => {
    const out = document.getElementById('verifyResult');
    setBusy(verifyBtn, true, 'Checking…');
    try {
      const r = await api('/api/cases/' + encodeURIComponent(C.id) + '/evidence/verify');
      out.innerHTML = r.ok ? '<div class="alert alert-success">All ' + r.checked + ' evidence records, the findings and the outcome match their recorded hashes.' + (r.older_format.length ? ' ' + r.older_format.length + ' older records only have their query and rows covered.' : '') + ' Checked ' + esc(window.Volk.utc(r.verified_at)) + ' UTC.</div>'
        : '<div class="alert alert-danger">' + [
            r.mismatches.length ? '<strong>' + r.mismatches.length + ' of ' + r.checked + ' records have changed since they were collected:</strong> ' + esc(r.mismatches.map(m => m.evidence_id).join(', ')) + '. Do not rely on them.' : '',
            (r.broken_references || []).length ? '<strong>The case names records that do not exist:</strong> ' + esc(r.broken_references.join(', ')) + '. Do not rely on what cites them.' : '',
            (r.late_results_changed || []).length ? '<strong>Results that arrived after closing were changed, added or removed outside Volk:</strong> ' + esc(r.late_results_changed.join(', ')) + '. Run those searches again.' : '',
            r.missing.length ? '<strong>Records were deleted:</strong> ' + esc(r.missing.join(', ')) + '.' : '',
            r.conclusions_changed ? '<strong>Findings, outcome or report were changed outside Volk.</strong> Do not rely on them.' : '',
            r.audit.ok ? '' : '<strong>The audit log was altered.</strong> ' + esc(r.audit.first_problem.reason),
          ].filter(Boolean).join('<br>') + '</div>';
    } catch (ex) { out.innerHTML = '<div class="alert alert-danger">' + esc(ex.message) + '</div>'; }
    setBusy(verifyBtn, false);
  });
  const tok = document.getElementById('caseTokens');
  if (tok) api('/api/cases/' + encodeURIComponent(C.id) + '/usage').then(u => { tok.textContent = u.totals.total_tokens.toLocaleString('en'); }).catch(() => { tok.textContent = 'unavailable'; });

  // -------------------------------------------------- findings: list and detail
  const split = document.getElementById('findingSplit');
  if (split) {
    const items = Array.from(split.querySelectorAll('.split-item'));
    const show = (b, move) => {
      items.forEach(x => { if (x === b) x.setAttribute('aria-current', 'true'); else x.removeAttribute('aria-current'); });
      split.querySelectorAll('.finding-card').forEach(a => { a.hidden = a.id !== 'finding-' + b.dataset.show; });
      try { sessionStorage.setItem('volk_finding_' + C.id, b.dataset.show); } catch (e) { /* storage may be off */ }
      const d = split.querySelector('.split-detail');
      if (move && d.getBoundingClientRect().top > window.innerHeight * .7) d.scrollIntoView({ block: 'start' });
    };
    items.forEach(b => b.addEventListener('click', () => show(b, true)));
    let kept = ''; try { kept = sessionStorage.getItem('volk_finding_' + C.id); } catch (e) { /* storage may be off */ }
    show(items.find(b => b.dataset.show === kept) || items[0], false);
  }

  const auditBody = document.getElementById('caseAudit');
  if (auditBody) auditBody.innerHTML = JSON.parse(document.getElementById('caseAuditData').textContent).map(e => Volk.auditRow(e, false)).join('') || '<tr><td colspan="5" class="muted">No entries yet.</td></tr>';

  // ------------------------------------------------------------ report version
  // The other version is loaded in place. The link still works without this script.
  document.addEventListener('click', async (e) => {
    const a = e.target.closest('[data-report]');
    if (!a || e.ctrlKey || e.metaKey || e.shiftKey || e.button) return;
    e.preventDefault();
    const label = a.textContent;
    try {
      const r = await fetch(a.href, { credentials: 'same-origin' });
      const next = r.ok && new DOMParser().parseFromString(await r.text(), 'text/html').getElementById('reportMain');
      if (!next) throw new Error('no report');
      const now = document.getElementById('reportMain');
      ['.report-toolbar', '.report-paper'].forEach(q => now.querySelector(q).replaceWith(next.querySelector(q)));
      now.querySelectorAll('[data-disp]').forEach(el => { const d = window.Volk.dispositions[el.dataset.disp]; if (d) el.textContent = d[0]; });
      const again = Array.from(now.querySelectorAll('[data-report]')).find(x => x.textContent === label);
      if (again) again.focus();
    } catch (err) { window.location.href = a.href; }
  });

  // ------------------------------------------------------------ phase advance
  const outcomeDialog = document.getElementById('outcomeDialog');
  const outcomeSelect = document.getElementById('outcomeSelect');
  const outcomeHelp = document.getElementById('outcomeHelp');
  const OUTCOMES = C.outcomeHelp || {};
  // "Escalated" needs a linked incident first, so it continues in the escalation dialog.
  function needsIncident() {
    return outcomeSelect && outcomeSelect.value === 'escalated' && !!document.getElementById('escalateBtn');
  }
  function updateOutcomeHelp() {
    if (!outcomeSelect || !outcomeHelp) return;
    const submit = document.getElementById('outcomeSubmit');
    if (submit) submit.textContent = needsIncident() ? 'Continue to escalation' : 'Record outcome & advance';
    const o = OUTCOMES[outcomeSelect.value] || {};
    outcomeHelp.innerHTML = '<strong>' + esc(o.label || '') + '</strong><br>' + esc(o.description || '') + '<br><span class="muted">' + esc(o.action || '') + '</span>';
  }
  if (outcomeSelect) { outcomeSelect.addEventListener('change', updateOutcomeHelp); updateOutcomeHelp(); }

  document.querySelectorAll('.advancePhaseBtn').forEach(btn => {
    btn.addEventListener('click', async () => {
      const next = btn.dataset.next;
      if (next === 'act') {
        window.Volk.openDialog('outcomeDialog');
        return;
      }
      if (btn.dataset.hasEscalation === '1' || next !== 'act') {
        // Non-outcome stages advance with a confirmation; the server still enforces the gate.
        if (!await window.Volk.confirm('Advance to the next stage?', 'The server re-checks the stage gate before moving the case.', 'Advance')) return;
        setBusy(btn, true, 'Advancing…');
        try {
          await api('/api/cases/' + encodeURIComponent(C.id) + '/phase', 'POST', { target_phase: next, question_hash: QHASH });
          toast('Moved to the next stage.', 'ok');
          setTimeout(() => reloadWithTab('assessment'), 400);
        } catch (err) {
          setBusy(btn, false);
          showError('Stage gate blocked', err.message);
        }
      }
    });
  });

  let again = false; // the case already left the Execution stage, only the outcome is missing
  const decideAgain = document.getElementById('decideAgain');
  if (decideAgain) decideAgain.addEventListener('click', () => { again = document.querySelector('.advancePhaseBtn[data-next="act"]') === null; window.Volk.openDialog('outcomeDialog'); });
  const outcomeForm = document.getElementById('outcomeForm');
  if (outcomeForm) {
    outcomeForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const errEl = document.getElementById('outcomeError');
      errEl.hidden = true;
      if (needsIncident()) {
        const note = document.querySelector('#escalateForm [name="note"]');
        if (note && !note.value) note.value = outcomeForm.querySelector('[name="note"]').value;
        window.Volk.closeDialog('outcomeDialog');
        openEscalation();
        return;
      }
      const fd = new FormData(outcomeForm);
      const submit = outcomeForm.querySelector('button[type="submit"]');
      setBusy(submit, true, 'Recording…');
      try {
        await api('/api/cases/' + encodeURIComponent(C.id) + (again ? '/outcome' : '/phase'), 'POST', { ...(again ? {} : { target_phase: 'act' }), outcome: fd.get('outcome'), note: fd.get('note') || '', override_limits: fd.get('override_limits') === 'on', question_hash: QHASH });
        window.Volk.closeDialog('outcomeDialog');
        toast(again ? 'Outcome recorded.' : 'Outcome recorded and case moved to Action.', 'ok');
        setTimeout(() => reloadWithTab('assessment'), 500);
      } catch (err) {
        errEl.textContent = err.message; errEl.hidden = false;
        if (err.code === 'confirm_limits') document.getElementById('outcomeOverride').hidden = false;
        if (err.code === 'question_changed') reviewAgain(errEl);
        if (err.code === 'new_evidence') lookFirst(errEl, outcomeForm.note, 'outcome');
        setBusy(submit, false);
      }
    });
  }

  // ---------------------------------------------------------------- escalate
  const escalateBtn = document.getElementById('escalateBtn');
  const escalateForm = document.getElementById('escalateForm');
  const LEVEL = C.severities || {}, STATUS = C.findingStatuses || {};
  let seen = null;  // what the analyst was shown; the server compares it
  const some = (n, one, many) => n + ' ' + (n === 1 ? one : many);
  function drawEscalation(x) {
    seen = x;
    const names = (v) => v.names.map(esc).join(', ') + (v.total > v.names.length ? ' and ' + (v.total - v.names.length) + ' more' : '');
    const part = (total, one, many, items) => total ? '<details class="more"><summary>' + some(total, one, many) + '</summary><ul>' + items.map(i => '<li>' + i + '</li>').join('') + (total > items.length ? '<li class="muted">and ' + (total - items.length) + ' more</li>' : '') + '</ul></details>' : '';
    const worst = ['critical', 'high', 'medium', 'low', 'info'].map(s => [s, x.findings.filter(f => f.severity === s).length]).filter(c => c[1]).map(c => c[1] + ' ' + esc((LEVEL[c[0]] || c[0]).toLowerCase())).join(', ');
    document.getElementById('escalateContext').innerHTML =
      (x.findings_total ? part(x.findings_total, 'open finding', 'open findings', x.findings.map(f => esc(LEVEL[f.severity] || f.severity) + ', ' + esc((STATUS[f.status] || f.status || 'no status').toLowerCase()) + ': ' + esc(f.title))).replace('</summary>', (x.findings_total === x.findings.length && worst ? ': ' + worst : '') + '</summary>') : '<p>No open finding.</p>') +
      (x.computers.total ? '<p>' + (x.computers.total === 1 ? 'Computer: ' : some(x.computers.total, '', 'computers: ')) + names(x.computers) + '</p>' : '') +
      (x.users.total ? '<p>' + (x.users.total === 1 ? 'User: ' : some(x.users.total, '', 'users: ')) + names(x.users) + '</p>' : '') +
      (x.candidates && (x.candidates.computers.total || x.candidates.users.total) ? '<p class="muted small">Candidates needing checking (not confirmed impact): ' +
        [x.candidates.computers.total ? names(x.candidates.computers) + ' (computer' + (x.candidates.computers.total === 1 ? '' : 's') + ')' : '', x.candidates.users.total ? names(x.candidates.users) + ' (user' + (x.candidates.users.total === 1 ? '' : 's') + ')' : ''].filter(Boolean).join('; ') + '</p>' : '') +
      (!x.computers.total && !x.users.total ? '<p>No computer or user is named in the findings.</p>' : '') +
      part(x.not_seen_total, 'thing Volk could not see', 'things Volk could not see', x.not_seen.map(esc));
// The signs come first: they are often the reason for the suggestion.
    document.getElementById('escalateSuggestion').innerHTML = (x.attack_signs_total ? '<div class="late-warn"><strong>' + some(x.attack_signs_total, 'known attack sign that nobody has explained:', 'known attack signs that nobody has explained:') + '</strong><ul>' + x.attack_signs.map(a => '<li>' + esc(a) + '</li>').join('') + (x.attack_signs_total > x.attack_signs.length ? '<li>and ' + (x.attack_signs_total - x.attack_signs.length) + ' more</li>' : '') + '</ul></div>' : '') +
      '<p><strong>' + (x.suggested ? 'Volk suggests ' + esc((LEVEL[x.suggested] || x.suggested).toLowerCase()) + '.' : 'Volk makes no suggestion.') + '</strong> ' + esc(x.why) + ' ' + esc(x.unknown) + '</p>';
    escalateForm.querySelectorAll('[data-suggested]').forEach(e => { e.hidden = e.dataset.suggested !== x.suggested; });
    noteNeeded();
  }
  // Volk asks for a reason only where the analyst's choice differs from its own suggestion.
  function noteNeeded() {
    const pick = escalateForm.elements.severity.value, must = !!seen && (!seen.suggested || !!pick && pick !== seen.suggested);
    escalateForm.note.required = must; document.getElementById('escalateStar').hidden = !must;
    document.getElementById('escalateWhy').textContent = !must ? 'Optional.' : seen.suggested ? 'Needed, because you chose another severity than Volk.' : 'Needed, because Volk makes no suggestion.';
  }
  async function openEscalation() {
    window.Volk.openDialog('escalateDialog');
    const box = document.getElementById('escalateContext'), errEl = document.getElementById('escalateError'), submit = escalateForm.querySelector('button[type="submit"]');
    errEl.hidden = true; submit.disabled = true;
    if (!seen) box.innerHTML = '<p class="muted">Loading…</p>';
    try { drawEscalation((await api('/api/cases/' + encodeURIComponent(C.id) + '/escalation')).escalation); submit.disabled = false; }
    catch (err) { box.innerHTML = ''; escalationError(err); }
  }
  function escalationError(err) {
    const errEl = document.getElementById('escalateError');
    if (err.code === 'suggestion_changed' && err.data.escalation) drawEscalation(err.data.escalation);
    errEl.textContent = err.message + ' '; errEl.hidden = false;
    if (err.code === 'already_escalated') { const a = document.createElement('a'); a.href = err.data.redirect; a.textContent = 'Open ' + err.data.incident_id; errEl.appendChild(a); }
    else if (!seen) { const b = document.createElement('button'); b.type = 'button'; b.className = 'btn btn-sm'; b.textContent = 'Try again'; b.addEventListener('click', openEscalation); errEl.appendChild(b); }
    errEl.scrollIntoView({ block: 'nearest' });
  }
  if (escalateBtn) escalateBtn.addEventListener('click', openEscalation);
  if (escalateForm) {
    escalateForm.addEventListener('change', (e) => { if (e.target.name === 'severity') { noteNeeded(); if (!escalateForm.note.required) { escalateForm.note.removeAttribute('aria-invalid'); escalateForm.note.closest('.field').querySelectorAll('.field-error').forEach(x => x.remove()); } } });
    escalateForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const errEl = document.getElementById('escalateError');
      errEl.hidden = true;
      const fd = new FormData(escalateForm);
      const submit = escalateForm.querySelector('button[type="submit"]');
      if (submit.disabled) return;
      const says = document.getElementById('escalateBusy'), dialog = document.getElementById('escalateDialog'), others = dialog.querySelectorAll('[data-close-dialog]');
      // The window stays until the answer is there. closedBy also stops a second Escape, which a cancelled event does not.
      const stay = (ev) => ev.preventDefault(), hold = (on) => { others.forEach(b => { b.disabled = on; }); dialog.closedBy = on ? 'none' : 'closerequest'; dialog[on ? 'addEventListener' : 'removeEventListener']('cancel', stay); };
      setBusy(submit, true, 'Creating incident…'); hold(true);
      says.textContent = 'Copying the evidence into the incident. A very large hunt can take several seconds.'; says.scrollIntoView({ block: 'nearest' });
      try {
        const res = await api('/api/cases/' + encodeURIComponent(C.id) + '/escalate', 'POST', { severity: fd.get('severity') || '', note: fd.get('note') || '', suggested: seen.suggested });
        window.Volk.closeDialog('escalateDialog');
        toast('Linked incident ' + res.incident_id + ' created. Opening incident…', 'ok');
        setTimeout(() => { window.location.href = res.redirect; }, 650);
      } catch (err) {
        setBusy(submit, false); hold(false); says.textContent = '';
        escalationError(err);
      }
    });
  }

  // The question changed after the page loaded: reload the case instead of deciding for another scope.
  function reviewAgain(errEl) {
    const b = document.createElement('button'); b.type = 'button'; b.className = 'btn btn-sm'; b.textContent = 'Reload and review';
    b.addEventListener('click', () => reloadWithTab('assessment'));
    errEl.append(' ', b);
  }

  // Evidence arrived while somebody was writing a conclusion. The text is kept while they look at it.
  const DRAFT = 'volk_conclusion_' + C.id;
  function lookFirst(errEl, field, where) {
    const b = document.createElement('button'); b.type = 'button'; b.className = 'btn btn-sm'; b.textContent = 'Show the evidence';
    b.addEventListener('click', () => { try { sessionStorage.setItem(DRAFT, JSON.stringify({ where, text: field.value })); } catch (e) { /* private mode */ } reloadWithTab('evidence'); });
    errEl.append(' ', b);
  }
  try {
    const kept = JSON.parse(sessionStorage.getItem(DRAFT) || 'null'); sessionStorage.removeItem(DRAFT);
    const field = kept && (kept.where === 'close' ? document.querySelector('#closeForm [name=reason]') : document.querySelector('#outcomeForm [name=note]'));
    if (field) field.value = kept.text;
  } catch (e) { /* nothing kept */ }

  // -------------------------------------------------------------- close case
  function openCloseDialog() { window.Volk.openDialog('closeDialog'); }
  ['closeCaseBtn', 'closeCaseBtnSide'].forEach(id => { const b = document.getElementById(id); if (b) b.addEventListener('click', openCloseDialog); });
  document.querySelectorAll('[data-open-close]').forEach(b => b.addEventListener('click', openCloseDialog));
  const closeForm = document.getElementById('closeForm');
  if (closeForm) {
    const errEl = document.getElementById('closeError'), stop = document.getElementById('stopAndClose'), submit = closeForm.querySelector('button[type="submit"]');
    const pick = document.getElementById('closeOutcome'), help = document.getElementById('closeOutcomeHelp'), over = document.getElementById('closeOverride'), disp = document.getElementById('closeDisposition');
    // "Escalated" needs a linked incident first, as in the outcome step.
    const toIncident = () => pick && pick.value === 'escalated' && !C.escalatedTo && !!document.getElementById('escalateForm');
    if (pick) pick.addEventListener('change', () => {
      const o = OUTCOMES[pick.value]; help.hidden = !o; over.hidden = true; closeForm.override_limits.checked = false;
      if (o) help.innerHTML = '<strong>' + esc(o.label || '') + '</strong><br>' + esc(o.description || '') + '<br><span class="muted">' + esc(o.action || '') + '</span>';
      submit.textContent = toIncident() ? 'Continue to escalation' : 'Close case';
    });
    const close = async (btn, stopRun) => {
      errEl.hidden = true;
      if (toIncident()) {
        const note = document.querySelector('#escalateForm [name="note"]'); if (note && !note.value) note.value = closeForm.reason.value;
        window.Volk.closeDialog('closeDialog'); openEscalation(); return;
      }
      setBusy(btn, true, stopRun ? 'Stopping the run…' : 'Closing…');
      try {
        await api('/api/cases/' + encodeURIComponent(C.id) + '/close', 'POST', { reason: closeForm.reason.value, ...(pick ? { outcome: pick.value } : {}), ...(disp ? { disposition: disp.value } : {}), ...(over ? { override_limits: closeForm.override_limits.checked } : {}), ...(stopRun ? { stop_run: true } : {}), question_hash: QHASH });
        window.Volk.closeDialog('closeDialog');
        toast('Case closed.', 'ok');
        setTimeout(() => reloadWithTab('report'), 550);
      } catch (err) {
        errEl.textContent = err.message; errEl.hidden = false;
        setBusy(btn, false);
        stop.hidden = err.code !== 'run_active';
        if (over && err.code === 'confirm_limits') { over.hidden = false; over.querySelector('input').focus({ preventScroll: true }); over.scrollIntoView({ block: 'nearest' }); }
        if (err.code === 'needs_incident' && document.getElementById('escalateForm')) { window.Volk.closeDialog('closeDialog'); openEscalation(); }
        if (err.code === 'question_changed') reviewAgain(errEl);
        if (err.code === 'new_evidence') lookFirst(errEl, closeForm.reason, 'close');
      }
    };
    closeForm.addEventListener('submit', (e) => { e.preventDefault(); close(submit, false); });
    stop.addEventListener('click', () => { if (closeForm.reportValidity()) close(stop, true); });
    // The reason stays in the form while the person looks at a point.
    closeForm.querySelectorAll('[data-point]').forEach(b => b.addEventListener('click', () => {
      const to = b.dataset.point, tab = document.querySelector('.tab-btn[data-tab="' + (['findings', 'evidence'].includes(to) ? to : 'assessment') + '"]');
      window.Volk.closeDialog('closeDialog'); tab.click(); tab.focus({ preventScroll: true });
      const el = to === 'coverage' ? document.getElementById('coverageCard') : to === 'assessment' ? document.getElementById('limitations') : null;
      (el && !el.hidden ? el : tab).scrollIntoView({ block: 'start' });
    }));
  }
  const reopenBtn = document.getElementById('reopenBtn'), reopenForm = document.getElementById('reopenForm');
  if (reopenBtn && reopenForm) {
    document.querySelectorAll('#reopenBtn, [data-open-reopen]').forEach(b => b.addEventListener('click', () => {
      const field = document.querySelector('#reopenForm [name=reason]');
      if (b.dataset.openReopen && !field.value) field.value = b.dataset.openReopen;
      window.Volk.openDialog('reopenDialog');
    }));
    reopenForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const errEl = document.getElementById('reopenError'), submit = reopenForm.querySelector('button[type="submit"]');
      errEl.hidden = true; setBusy(submit, true, 'Reopening…');
      try {
        await api('/api/cases/' + encodeURIComponent(C.id) + '/reopen', 'POST', { reason: reopenForm.reason.value });
        window.Volk.closeDialog('reopenDialog'); toast('Case reopened.', 'ok');
        setTimeout(() => reloadWithTab('assessment'), 550);
      } catch (err) { errEl.textContent = err.message; errEl.hidden = false; setBusy(submit, false); }
    });
  }

  // ------------------------------------------------------------- manual query
  const mqForm = document.getElementById('manualQueryForm');
  if (mqForm) {
    const source = mqForm.elements.connector_id, say = () => { const o = source.selectedOptions[0], lang = o && o.dataset.lang; mqForm.elements.query.placeholder = 'Write it in ' + (lang || 'the query language of this data source'); };
    source.addEventListener('change', say); say();
  }
  if (mqForm) {
    mqForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const fd = new FormData(mqForm);
      const submit = mqForm.querySelector('button[type="submit"]');
      setBusy(submit, true, 'Running read-only query…');
      try {
        const res = await api('/api/cases/' + encodeURIComponent(C.id) + '/queries', 'POST', {
          connector_id: fd.get('connector_id') ? parseInt(fd.get('connector_id'), 10) : null,
          title: fd.get('title') || 'Manual read-only query', query: fd.get('query'), time_range: fd.get('time_range') || '7d', limit: parseInt(fd.get('limit') || '50', 10) || 50
        });
        toast('Query returned ' + res.row_count + ' row(s); stored as ' + res.evidence_id + '.', 'ok');
        setTimeout(() => reloadWithTab('evidence'), 650);
      } catch (err) {
        setBusy(submit, false);
        if (err.code === 'case_closed_late') { window.Volk.lateResult(err, C.id, () => reloadWithTab('evidence')); return; }
        showError('Manual query failed', err.message);
      }
    });
  }

  // ------------------------------------------------------------ case intel
  const intelForm = document.getElementById('caseIntelForm');
  if (intelForm) {
    intelForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const fd = new FormData(intelForm);
      const submit = intelForm.querySelector('button[type="submit"]');
      setBusy(submit, true, 'Looking up…');
      try {
        const res = await api('/api/cases/' + encodeURIComponent(C.id) + '/intel', 'POST', { indicator: fd.get('indicator'), provider_id: fd.get('provider_id') || null });
        toast('Enrichment stored as ' + res.evidence_id + ' (' + ((res.result || {}).verdict || 'unknown') + ').', 'ok');
        setTimeout(() => reloadWithTab('intel'), 650);
      } catch (err) {
        setBusy(submit, false);
        if (err.code === 'case_closed_late') { window.Volk.lateResult(err, C.id, () => reloadWithTab('intel')); return; }
        showError('Threat-intelligence lookup failed', err.message);
      }
    });
  }

  // ------------------------------------------------------- detection decision
  const detDialog = document.getElementById('detectionDialog');
  const detForm = document.getElementById('detectionForm');
  const detText = document.getElementById('detectionDialogText');
  const detSubmit = document.getElementById('detectionSubmit');
  document.querySelectorAll('.det-action').forEach(btn => {
    btn.addEventListener('click', () => {
      const status = btn.dataset.status;
      detForm.reset();
      detForm.querySelector('[name="detection_id"]').value = btn.dataset.detection;
      detForm.querySelector('[name="status"]').value = status;
      const labels = { in_review: 'Mark this detection proposal as in review.', approved_for_deployment: 'Approve this detection for manual deployment outside Volk and note what you checked. Volk does not deploy anything.', tuning: 'Mark this proposal as needing tuning / more validation.', rejected: 'Reject this detection proposal and record the reason.' };
      detText.textContent = labels[status] || 'Record your decision.';
      const must = status === 'approved_for_deployment'; detForm.note.required = must; document.getElementById('detNoteStar').hidden = !must;
      detSubmit.textContent = status === 'approved_for_deployment' ? 'Approve for manual deployment' : 'Save';
      document.getElementById('detectionError').hidden = true;
      window.Volk.openDialog('detectionDialog');
    });
  });
  if (detForm) {
    detForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const errEl = document.getElementById('detectionError');
      errEl.hidden = true;
      const fd = new FormData(detForm);
      const id = fd.get('detection_id');
      const submit = detForm.querySelector('button[type="submit"]');
      setBusy(submit, true, 'Saving…');
      try {
        await api('/api/detections/' + encodeURIComponent(id) + '/status', 'POST', {
          status: fd.get('status'), note: fd.get('note') || ''
        });
        window.Volk.closeDialog('detectionDialog');
        toast('Decision saved.', 'ok');
        setTimeout(() => reloadWithTab('detections'), 500);
      } catch (err) {
        errEl.textContent = err.message; errEl.hidden = false;
        setBusy(submit, false);
      }
    });
  }

  // ---------------------------------------------------------------- coverage
  const covCard = document.getElementById('coverageCard');
  if (covCard) {
    const STATES = { covered: ['ok', 'Covered'], unconfirmed: ['warn', 'Covered, not confirmed'], partial: ['warn', 'Partly covered'], blind: ['danger', 'Not covered'], waived: ['', 'Accepted gap'] };
    api('/api/cases/' + encodeURIComponent(C.id) + '/coverage').then(r => {
      if (!r.rows.length) return;
      const kind = (x) => x.status === 'covered' && x.conflict ? 'unconfirmed' : x.status, n = {};
      r.rows.forEach(x => { n[kind(x)] = (n[kind(x)] || 0) + 1; });
      document.getElementById('coverageCounts').textContent = Object.keys(STATES).filter(k => n[k]).map(k => n[k] + ' ' + STATES[k][1].toLowerCase()).join('; ');
      document.getElementById('coverageRows').innerHTML = r.rows.map(x => {
        const s = STATES[kind(x)] || ['', x.status];
        return '<tr><td data-l="Technique">' + (x.technique ? '<span class="mono">' + esc(x.technique) + '</span>' : 'All techniques') + '</td><td data-l="Data source">' + esc(x.data_source || 'Any data source') + '</td>' +
          '<td data-l="Coverage"><span class="badge' + (s[0] ? ' badge-' + s[0] : '') + '">' + esc(s[1]) + '</span></td>' +
          '<td data-l="Reason"><div>' + (x.reason ? '<p class="mb-8">' + esc(x.reason) + '</p>' : '') + (x.conflict ? '<div class="cov-conflict mb-8">' + esc(x.conflict) + '</div>' : '') +
          (x.evidence_ids || []).map(id => '<button class="ev-link mono" type="button" data-evidence="' + esc(id) + '">' + esc(id) + '</button>').join(' ') + '</div></td></tr>';
      }).join('');
      covCard.hidden = false;
    }).catch(e => {
      covCard.hidden = false;
      document.getElementById('coverageRows').innerHTML = '<tr><td colspan="4"><div class="alert alert-danger">Coverage could not be loaded. ' + esc(e.message) + '</div></td></tr>';
    });
  }

  // ------------------------------------------------------------ skill hints
  document.querySelectorAll('[data-skill-on]').forEach(b => b.addEventListener('click', async () => {
    b.disabled = true;
    try {
      await api('/api/skills/' + encodeURIComponent(b.dataset.skillOn), 'PATCH', { enabled: true });
      const done = document.createElement('span'); done.className = 'text-ok'; done.tabIndex = -1; done.textContent = 'On for new runs'; b.replaceWith(done); done.focus();
    } catch (e) { toast(e.message, 'err'); b.disabled = false; }
  }));
})();
