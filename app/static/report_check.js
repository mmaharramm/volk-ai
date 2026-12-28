/* Report check page: review items, approve the skill text, start and read results. */
(function () {
  'use strict';
  const initial = document.getElementById('reportInitial');
  const root = document.getElementById('reportApp');
  if (!initial || !root) return;
  let R = JSON.parse(initial.textContent);
  let syncQueue = Promise.resolve();
  const esc = Volk.esc;
  const labels = {
    found: 'Found', possible_match: 'Possible match, review', could_not_check: 'Could not check',
    not_found: 'Not found', left_out: 'Left out', searching: 'Searching', waiting: 'Waiting',
  };
  const stateOrder = ['found', 'possible_match', 'could_not_check', 'not_found', 'left_out', 'searching', 'waiting'];

  function fmt(iso) { return iso ? String(iso).slice(0, 16).replace('T', ' ') + ' UTC' : ''; }
  function periodLabel(period) {
    const p = period || {};
    if (p.confirmed && (p.confirmed.start || p.confirmed.end)) return 'Confirmed ' + fmt(p.confirmed.start) + ' to ' + fmt(p.confirmed.end);
    const req = p.requested || {};
    const requested = (req.start && req.end)
      ? fmt(req.start) + ' to ' + fmt(req.end)
      : (p.effective && (p.effective.start || p.effective.end))
        ? fmt(p.effective.start) + ' to ' + fmt(p.effective.end)
        : (p.time_range || '');
    if (p.time_window_status === 'not_transmitted') return 'Window not transmitted (requested ' + (requested || 'unknown') + '); coverage unknown';
    if (p.transmitted) {
      const tr = p.transmitted;
      const shown = tr.mode === 'relative' ? ('relative ' + (tr.time_range || '') + (tr.field ? ' via ' + tr.field : ''))
        : (tr.mode === 'absolute' ? fmt(tr.start) + ' to ' + fmt(tr.end) : '');
      return 'Requested ' + (requested || 'unknown') + '; transmitted ' + (shown || 'unknown') + '; not confirmed by source';
    }
    return requested;
  }
  function lines(s) { return esc(s == null ? '' : String(s)); }
  function list(arr) { return Array.isArray(arr) ? arr : []; }
  function stateLabel(state, item, answer) {
    if (!item.selected && (!answer || answer.state === 'waiting')) return 'Not selected';
    return labels[state] || state;
  }
  function stateBadge(state, item, answer) {
    return '<span class="rc-state rc-state-' + esc(state) + '">' + esc(stateLabel(state, item, answer)) + '</span>';
  }
  function warningList(warnings) {
    const rows = list(warnings).filter(w => w && (w.text || typeof w === 'string'));
    if (!rows.length) return '';
    return '<ul class="rc-warn">' + rows.map(w => '<li>' + esc(typeof w === 'string' ? w : w.text) + '</li>').join('') + '</ul>';
  }
  function errorBox(id, text) { return '<div class="alert alert-danger rc-inline-error" id="' + id + '" role="alert"' + (text ? '' : ' hidden') + '>' + esc(text || '') + '</div>'; }
  function showError(id, message) {
    const el = document.getElementById(id);
    if (!el) { Volk.toast(message, 'err'); return; }
    el.textContent = message; el.hidden = false;
  }
  function markQuotes(text, quotes) {
    const raw = String(text || '');
    const terms = list(quotes).map(q => String(q || '').trim()).filter(q => q.length >= 3)
      .sort((a, b) => b.length - a.length).slice(0, 30);
    if (!terms.length) return esc(raw);
    const rx = new RegExp('(' + terms.map(q => q.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|') + ')', 'gi');
    let out = '', last = 0, m;
    while ((m = rx.exec(raw)) !== null) {
      out += esc(raw.slice(last, m.index)) + '<mark>' + esc(m[0]) + '</mark>';
      last = m.index + m[0].length;
      if (m[0].length === 0) rx.lastIndex++;
    }
    out += esc(raw.slice(last));
    return out;
  }
  function skillPartText(part) {
    return part && part.text ? part.text : '';
  }
  function renderWarnings() {
    let h = '';
    if (list(R.warnings).length) {
      h += '<div class="callout callout-quiet" role="note"><strong>Before you review:</strong><ul class="rc-warn" style="margin-top:6px">' +
        list(R.warnings).map(w => '<li>' + esc(w) + '</li>').join('') + '</ul></div>';
    }
    if (list(R.injection).length) {
      h += '<div class="alert alert-danger" role="alert"><strong>This report contains text that looks like instructions.</strong> It is treated as data only and was not followed. ' +
        esc(list(R.injection).map(x => x.label || x.rule || '').join('; ')) + '</div>';
    }
    if (list(R.query_errors).length) {
      h += '<div class="callout callout-quiet" role="note"><strong>Search notes</strong><ul class="rc-warn" style="margin-top:6px">' +
        list(R.query_errors).slice(0, 8).map(e => '<li>' + esc(e.title || 'Search') + ': ' + esc(e.error || '') + '</li>').join('') + '</ul></div>';
    }
    return h;
  }
  function renderReview() {
    const itemList = list(R.items);
    const groups = list(R.indicator_groups);
    const behaviours = itemList.filter(x => x.kind === 'behaviour');
    const needs = list(R.needs_look);
    let h = '';
    if (needs.length) {
      h += '<div class="card"><div class="card-head"><div><h2>Needs a look</h2><p class="rc-note">These are not selected for the search until you decide.</p></div></div><ul class="rc-review-list">';
      needs.forEach(n => {
        h += '<li><span class="rc-review-kind">' + esc(n.label) + '</span><span class="rc-review-text">' + esc(n.text) + '</span>';
        if (n.kind === 'suggestion') h += '<button class="btn btn-xs" type="button" data-role="add-suggestion" data-index="' + esc(n.index) + '">Add as item</button>';
        if (n.kind === 'unrecognised') h += '<button class="btn btn-xs" type="button" data-role="add-unrecognised" data-index="' + esc(n.index) + '">Add as domain</button>';
        h += '</li>';
      });
      h += '</ul></div>';
    }
    h += '<div class="card"><div class="card-head"><div><h2>Behaviours</h2><p class="rc-note">One sentence each, with the exact sentence from the report. A sentence that is not in the report is not selected.</p></div></div>';
    if (!behaviours.length) h += '<p class="muted">No behaviours yet. ' + (R.model && R.model.available ? 'The AI did not propose any usable behaviours or none were found.' : 'No AI model is configured; add them by hand below.') + '</p>';
    behaviours.forEach(item => {
      const ans = item.answer || {};
      h += '<div class="rc-item' + (item.selected ? '' : ' rc-item-off') + '" data-item-id="' + esc(item.id) + '">' +
        '<div class="rc-item-head"><label><input type="checkbox" data-role="item-select"' + (item.selected ? ' checked' : '') + '> <span>Use this behaviour</span></label>' +
        '<span class="badge ' + (item.quote_found ? 'badge-ok' : 'badge-warn') + '">' + (item.quote_found ? 'Found in the report' : 'Not in the report') + '</span>' +
        (item.origin === 'ai' ? '<span class="badge">Suggested by the AI</span>' : '<span class="badge">Added by hand</span>') +
        '<span class="rc-item-actions"><button class="btn btn-xs btn-ghost-danger" type="button" data-role="remove-item">Remove</button></span></div>' +
        '<div class="rc-item-body">' +
        '<label class="field span-all"><span>Behaviour sentence</span><input type="text" data-role="item-field" data-field="sentence" maxlength="500" value="' + esc(item.sentence || '') + '"></label>' +
        '<label class="field span-all"><span>Exact sentence from the report</span><textarea data-role="item-field" data-field="quote" rows="2" maxlength="1000">' + esc(item.quote || '') + '</textarea></label>' +
        '<label class="field"><span>ATT&amp;CK technique</span><input type="text" data-role="item-field" data-field="technique" maxlength="20" placeholder="T1059.001" value="' + esc(item.technique || '') + '"></label>' +
        '<label class="field"><span>Needed logs</span><textarea data-role="item-field" data-field="needed_logs" rows="2" placeholder="Endpoint process creation, DNS logs">' + esc(list(item.needed_logs).join(', ')) + '</textarea></label>' +
        '</div>' + warningList(item.warnings) +
        '<p class="rc-note"><strong>What the AI is told:</strong> ' + esc(item.skill_paragraph || 'Not in the skill text: this item is not selected or has no paragraph yet.') + '</p>' +
        (ans.previously_checked ? '<p class="rc-note">Checked before on ' + esc(fmt(ans.previously_checked.at)) + ': ' + esc(labels[ans.previously_checked.state] || ans.previously_checked.state) + '.</p>' : '') +
        '</div>';
    });
    h += '<div class="rc-add"><h3>Add a behaviour</h3><div class="rc-item-body">' +
      '<label class="field"><span>Behaviour sentence</span><input type="text" id="rcNewBehSentence" maxlength="500" placeholder="What the attacker does"></label>' +
      '<label class="field"><span>Exact sentence from the report</span><input type="text" id="rcNewBehQuote" maxlength="1000" placeholder="Copy it from the report"></label>' +
      '<label class="field"><span>ATT&amp;CK technique</span><input type="text" id="rcNewBehTech" maxlength="20" placeholder="T1059.001"></label>' +
      '<label class="field"><span>Needed logs</span><input type="text" id="rcNewBehLogs" maxlength="500" placeholder="Endpoint process creation"></label>' +
      '</div><div><button class="btn btn-sm" type="button" data-role="add-behaviour">Add behaviour</button></div><div id="rcReviewError" class="alert alert-danger" role="alert" hidden></div></div></div>';

    h += '<div class="card"><div class="card-head"><div><h2>Indicators</h2><p class="rc-note">The rest is preselected. Internal addresses and very common domains are listed but not selected.</p></div></div>';
    if (!groups.length) h += '<p class="muted">No indicators found yet. Add one below, or paste the report again.</p>';
    groups.forEach(group => {
      h += '<h3 class="rc-group-title">' + esc(group.label) + '</h3><div class="table-wrap"><table class="data-table compact rc-table"><thead><tr><th>Use</th><th>Value</th><th>Notes</th><th><span class="sr-only">Actions</span></th></tr></thead><tbody>';
      list(group.items).forEach(item => {
        const ans = item.answer || {};
        const extra = list(item.search_values).length > 1 ? '<p class="rc-note">Searches: ' + esc(list(item.search_values).join(', ')) + '</p>' : '';
        h += '<tr data-item-id="' + esc(item.id) + '"><td><input type="checkbox" data-role="item-select" aria-label="Use ' + esc(item.display_value || item.value) + '"' + (item.selected ? ' checked' : '') + '></td>' +
          '<td><input type="text" data-role="item-field" data-field="value" value="' + esc(item.value || '') + '" aria-label="Value">' +
          (item.port || (item.detail && item.detail.port) ? '<span class="muted small"> port ' + esc(item.port || item.detail.port) + '</span>' : '') + '</td>' +
          '<td>' + warningList(item.warnings) + extra + (ans.previously_checked ? '<p class="rc-note">Checked before on ' + esc(fmt(ans.previously_checked.at)) + ': ' + esc(labels[ans.previously_checked.state] || ans.previously_checked.state) + '.</p>' : '') + '</td>' +
          '<td><button class="btn btn-xs btn-ghost-danger" type="button" data-role="remove-item">Remove</button></td></tr>';
      });
      h += '</tbody></table></div>';
    });
    h += '<div class="rc-add"><h3>Add an indicator</h3><div class="rc-add-row">' +
      '<label class="field"><span>Type</span><select id="rcNewIndType">' +
      [['ip', 'IP address'], ['ip_range', 'IP range'], ['domain', 'Domain'], ['url', 'URL'], ['email', 'Email address'], ['md5', 'MD5'], ['sha1', 'SHA-1'], ['sha256', 'SHA-256'], ['sha512', 'SHA-512']]
        .map(x => '<option value="' + x[0] + '">' + x[1] + '</option>').join('') + '</select></label>' +
      '<label class="field"><span>Value</span><input type="text" id="rcNewIndValue" maxlength="2000" placeholder="45.77.12.9 or evil[.]com"></label>' +
      '<button class="btn btn-sm" type="button" data-role="add-indicator">Add indicator</button></div></div></div>';
    return h;
  }
  function renderSkill() {
    const skill = R.skill || {};
    const parts = list(skill.parts);
    let h = '<div class="card"><div class="card-head"><div><h2>Skill text for this hunt</h2><p class="rc-note">Built by Volk from the reviewed items. It never contains the report text. The hunt starts only with the hash of this text.</p></div></div>';
    if (!skill.text) {
      h += '<p class="muted">Select at least one item to build the skill text.</p></div>';
      return h;
    }
    h += '<div class="rc-skill-meta"><span>Hash <code>' + esc(skill.hash || '') + '</code></span><span>' + parts.length + ' skill part' + (parts.length === 1 ? '' : 's') + '</span></div>';
    if (list(skill.warnings).length) h += '<div style="margin-top:10px">' + warningList(skill.warnings) + '</div>';
    h += '<pre class="rc-skill" tabindex="0" aria-label="Complete skill text">' + esc(skill.text) + '</pre></div>';
    return h;
  }
  function renderText() {
    const quotes = list(R.items).filter(x => x.kind === 'behaviour' && x.selected).map(x => x.quote).filter(Boolean);
    const raw = String(R.report_text || '');
    let h = '<details class="card rc-step"><summary><span class="rc-step-num">Report text</span><span class="rc-step-line">' + esc(R.source_name || '') + '</span></summary>' +
      '<div class="rc-step-body"><p class="rc-note">Used sentences are marked. Select a sentence to add it as a behaviour. The report text is deleted together with the hunt.</p><div class="rc-text">';
    if (raw.length <= 120000) {
      const parts = raw.split(/(?<=[.!?])\s+|\n+/);
      parts.forEach(part => {
        const text = part.trim();
        if (!text) return;
        const used = quotes.some(q => String(q).trim().toLowerCase() === text.toLowerCase());
        if (text.length >= 3 && text.length <= 1000) {
          h += '<button type="button" class="link-btn rc-sentence' + (used ? ' rc-used' : '') + '" data-role="pick-sentence" data-quote="' + esc(text) + '">' + esc(text) + '</button> ';
        } else {
          h += (used ? '<mark>' + esc(text) + '</mark> ' : esc(text) + ' ');
        }
      });
    } else {
      h += markQuotes(raw, quotes);
    }
    h += '</div></div></details>';
    return h;
  }
  function connectorOptions() {
    const listConnectors = list(R.connectors);
    return '<option value="">Workspace default</option>' + listConnectors.map(c => '<option value="' + esc(c.id) + '"' + (String(R.connector_id) === String(c.id) ? ' selected' : '') + '>' + esc(c.name) + '</option>').join('');
  }
  function renderBeforeStart(started) {
    const b = R.before_start || {};
    const source = b.source ? b.source.name : 'No enabled data source';
    let h = '<div class="card"><div class="card-head"><div><h2>Start hunt</h2><p class="rc-note">Only the reviewed items and the approved skill text are used. The report text is never sent to the planner.</p></div></div>';
    if (!started) {
      h += '<div class="field-grid" style="margin-bottom:14px">' +
        '<label class="field"><span>Data source</span><select id="rcConnector">' + connectorOptions() + '</select></label>' +
        '<label class="field"><span>Time range (UTC)</span><select id="rcTimeRange">' +
        ['24h', '7d', '14d', '30d'].map(v => '<option value="' + v + '"' + (R.time_range === v ? ' selected' : '') + '>' + ({ '24h': 'Last 24 hours', '7d': 'Last 7 days', '14d': 'Last 14 days', '30d': 'Last 30 days' }[v]) + '</option>').join('') +
        '</select></label></div>';
    }
    h += '<div class="rc-grid">' +
      '<div class="rc-metric"><span class="rc-metric-label">Data source</span><span class="rc-metric-value">' + esc(source) + '</span></div>' +
      '<div class="rc-metric"><span class="rc-metric-label">Period</span><span class="rc-metric-value">' + esc(b.period || R.time_range) + '</span></div>' +
      '<div class="rc-metric"><span class="rc-metric-label">Search queries</span><span class="rc-metric-value">' + esc(String(b.query_count || 0)) + ' of ' + esc(String(b.query_limit || 8)) + ' allowed</span></div>' +
      '<div class="rc-metric"><span class="rc-metric-label">Selected items</span><span class="rc-metric-value">' + esc(String(b.selected_items || 0)) + '</span></div></div>';
    if (list(b.warnings).length) {
      h += '<ul class="rc-warn" style="margin-top:10px">' + list(b.warnings).map(w => '<li>' + esc(w) + '</li>').join('') + '</ul>';
    }
    if (list(b.cannot_check).length) {
      h += '<h3 class="rc-group-title">Cannot be checked</h3><ul class="rc-review-list">' + list(b.cannot_check).map(x => '<li><span class="rc-review-kind">' + esc(x.label) + '</span><span class="rc-review-text">' + esc(x.reason) + '</span></li>').join('') + '</ul>';
    }
    if (list(b.left_out).length) {
      h += '<h3 class="rc-group-title">Left out of this run</h3><ul class="rc-review-list">' + list(b.left_out).map(x => '<li><span class="rc-review-kind">' + esc(x.label) + '</span><span class="rc-review-text">' + esc(x.reason) + '</span></li>').join('') + '</ul>';
    }
    if (!started) {
      const right = (R.rights && R.rights.start) || { allowed: false, reason: 'Cannot start.' };
      h += '<p class="rc-note">Starting approves the complete skill text above and the selected items. Each answer names the source, period and how many hosts reported. An empty result says nothing about attackers in general.</p>' +
        '<div class="form-actions" style="justify-content:flex-start"><button class="btn btn-primary" type="button" id="rcStart"' + (right.allowed ? '' : ' disabled') + (right.allowed ? '' : ' title="' + esc(right.reason) + '"') + '>Approve and start hunt</button>' +
        (right.allowed ? '' : '<span class="rc-note">' + esc(right.reason) + '</span>') + '</div>' + errorBox('rcStartError');
    }
    h += '</div>';
    return h;
  }
  function answerEvidence(answer) {
    const ev = list(answer.evidence);
    if (!ev.length) return '';
    return '<ul class="rc-evidence">' + ev.slice(0, 8).map(e => {
      const text = (e.evidence_id ? e.evidence_id + ' · ' : '') + (e.row_index != null ? 'row ' + (e.row_index + 1) + ' · ' : '') + (e.excerpt || '');
      return e.evidence_id
        ? '<li><button class="link-btn ev-link" type="button" data-evidence="' + esc(e.evidence_id) + '"><code>' + esc(text.slice(0, 220)) + '</code></button></li>'
        : '<li><code>' + esc(text.slice(0, 220)) + '</code></li>';
    }).join('') + '</ul>';
  }
  function renderAnswerRow(item) {
    const ans = item.answer || { state: 'waiting' };
    const state = ans.state || 'waiting';
    const reason = ans.reason_text || (ans.reason && ans.reason.text) || '';
    const period = ans.period || {};
    const hosts = list(ans.hosts);
    let detail = '<p class="rc-reason">' + esc(reason) + '</p>';
    if (ans.limitation) detail += '<p class="rc-note"><strong>Coverage:</strong> ' + esc(ans.limitation) + '</p>';
    if (ans.coverage && ans.coverage !== ans.limitation) detail += '<p class="rc-note">' + esc(ans.coverage) + '</p>';
    if (ans.next_step && state !== 'found') detail += '<p class="rc-note">' + esc(ans.next_step) + '</p>';
    if (ans.earlier_not_found_at) detail += '<p class="rc-note">Earlier: not found on ' + esc(fmt(ans.earlier_not_found_at)) + '.</p>';
    else if (ans.previously_checked) detail += '<p class="rc-note">Earlier check on ' + esc(fmt(ans.previously_checked.at)) + ': ' + esc(labels[ans.previously_checked.state] || ans.previously_checked.state) + '.</p>';
    detail += answerEvidence(ans);
    if (state !== 'waiting' && state !== 'left_out' && (ans.source || period.effective || period.transmitted || period.time_window_status || hosts.length || list(ans.queries).length)) {
      const p = periodLabel(period) || R.time_range || '';
      detail += '<details class="rc-answer-detail"><summary class="rc-note">Search details</summary><p class="rc-note">Source: ' + esc(ans.source || 'not searched') +
        ' · Period: ' + esc(p) + ' · Scope: ' + esc(ans.scope || 'All data in the selected source') +
        ' · Hosts that reported: ' + esc(String(ans.hosts_reported != null ? ans.hosts_reported : hosts.length)) +
        (hosts.length ? ' (' + esc(hosts.slice(0, 6).join(', ')) + (hosts.length > 6 ? ', …' : '') + ')' : '') + '</p>' +
        (list(ans.queries).length ? '<pre class="rc-skill">' + esc(list(ans.queries).join('\n\n')) + '</pre>' : '') + '</details>';
    }
    const kind = item.kind === 'indicator' ? (item.display_value || item.value) : (item.sentence || item.quote);
    return '<tr class="rc-result-row"><td><div><strong>' + esc(kind) + '</strong></div>' +
      (item.kind === 'indicator' && item.type ? '<div class="rc-note">' + esc(item.type) + '</div>' : '') +
      (item.kind === 'behaviour' && item.technique ? '<div class="rc-note">' + esc(item.technique) + '</div>' : '') + '</td>' +
      '<td>' + stateBadge(state, item, ans) + '</td><td>' + detail + '</td></tr>';
  }
  function resultTable(title, items) {
    const active = items.filter(x => x.selected || (x.answer && x.answer.state && x.answer.state !== 'waiting'));
    if (!active.length) return '';
    const sorted = active.slice().sort((a, b) => {
      const sa = stateOrder.indexOf((a.answer || {}).state || 'waiting'), sb = stateOrder.indexOf((b.answer || {}).state || 'waiting');
      if (sa !== sb) return sa - sb;
      return String((a.answer || {}).reason_text || '').localeCompare(String((b.answer || {}).reason_text || ''));
    });
    let h = '<div class="card"><div class="card-head"><div><h2>' + esc(title) + '</h2></div></div><div class="table-wrap"><table class="data-table compact rc-result-table"><thead><tr><th>Item</th><th>Answer</th><th>Reason and evidence</th></tr></thead><tbody>';
    let lastKey = '';
    sorted.forEach(item => {
      const ans = item.answer || {};
      const key = ((ans.state || 'waiting') + '|' + (ans.reason_code || '') + '|' + (ans.reason_text || '')).trim();
      if ((ans.state || '') === 'could_not_check' && key !== lastKey) {
        h += '<tr><td colspan="3" class="rc-note" style="padding-top:12px"><strong>' + esc(ans.reason_text || 'Could not check') + '</strong></td></tr>';
      }
      lastKey = key;
      h += renderAnswerRow(item);
    });
    h += '</tbody></table></div></div>';
    return h;
  }
  function countCard(n, label) { return '<div class="rc-count"><strong>' + esc(String(n)) + '</strong><span>' + esc(label) + '</span></div>'; }
  function renderResult() {
    const c = R.totals || {};
    const ci = c.indicators || {}, cb = c.behaviours || {};
    const leftOut = list(R.items).filter(x => x.selected && (x.answer || {}).state === 'left_out').length;
    let h = '<div class="card"><div class="card-head"><div><h2>Result</h2><p class="rc-note">' + esc(R.all_clear_caveat || 'An empty result only says what this search could see.') + '</p></div></div>';
    h += '<h3 class="rc-group-title">Indicators</h3><p><strong>' + esc((R.summary && R.summary.indicators) || '') + '</strong></p><div class="rc-counts">' +
      countCard(ci.found || 0, 'found') + countCard(ci.could_not_check || 0, 'could not be checked') + countCard(ci.not_found || 0, 'not found') +
      (ci.possible_match ? countCard(ci.possible_match, 'possible match') : '') + '</div>';
    h += '<h3 class="rc-group-title">Behaviours</h3><p><strong>' + esc((R.summary && R.summary.behaviours) || '') + '</strong></p><div class="rc-counts">' +
      countCard(cb.found || 0, 'found') + countCard(cb.possible_match || 0, 'possible match, review') + countCard(cb.could_not_check || 0, 'could not be checked') + countCard(cb.not_found || 0, 'not found by this search') + '</div>';
    const r = R.rights || {};
    const checkRight = r.check_again || { allowed: false, reason: 'Cannot check again.' };
    const saveRight = r.save_skill || { allowed: false, reason: 'Cannot save skill.' };
    const hunt = R.hunt;
    h += '<div class="rc-result-actions" style="margin-top:18px">' +
      (hunt ? '<a class="btn btn-primary" href="' + esc(hunt.url) + '">Open hunt</a>' : '') +
      '<button class="btn" type="button" id="rcRecheck"' + (checkRight.allowed ? '' : ' disabled title="' + esc(checkRight.reason) + '"') + '>' + (leftOut ? 'Check the rest' : 'Check again') + '</button>' +
      '<button class="btn" type="button" id="rcSaveSkill"' + (saveRight.allowed ? '' : ' disabled title="' + esc(saveRight.reason) + '"') + '>Save skill</button>' +
      (hunt ? '<button class="btn" type="button" id="rcEscalateToggle">Escalate</button>' : '') +
      '</div>';
    if (!checkRight.allowed) h += '<p class="rc-note">' + esc(checkRight.reason) + '</p>';
    if (!saveRight.allowed && saveRight.reason && (R.skill && R.skill.parts && R.skill.parts.length)) h += '<p class="rc-note">Save skill: ' + esc(saveRight.reason) + '</p>';
    if (list(R.saved_skills).length) h += '<p class="rc-note">Saved to the skill library: ' + esc(list(R.saved_skills).map(s => s.name + ' (v' + s.version + ')').join(', ')) + '</p>';
    h += errorBox('rcActionResult');
    if (hunt) {
      h += '<div id="rcEscalateForm" hidden style="margin-top:14px;padding-top:14px;border-top:1px solid var(--line)">' +
        '<div class="field-grid"><label class="field"><span>Severity for the incident <em>*</em></span><select id="rcEscSeverity"><option value="">Choose the severity</option><option value="critical">Critical</option><option value="high">High</option><option value="medium">Medium</option><option value="low">Low</option></select></label>' +
        '<label class="field"><span>Why this severity?</span><textarea id="rcEscNote" rows="2" maxlength="2000" placeholder="What was found, and what matters for the incident?"></textarea></label></div>' +
        '<p class="rc-note">Escalating copies the evidence to a linked incident. The hunt needs a recorded finding first. No containment action is performed.</p>' +
        '<button class="btn" type="button" id="rcEscSubmit">Create linked incident</button></div>';
    }
    h += '</div>';
    h += resultTable('Indicator answers', list(R.items).filter(x => x.kind === 'indicator'));
    h += resultTable('Behaviour answers', list(R.items).filter(x => x.kind === 'behaviour'));
    return h;
  }
  function render() {
    const started = !!R.hunt;
    let h = renderWarnings();
    if (started) {
      h += renderResult();
      h += '<details class="card rc-step rc-fold"><summary><span class="rc-step-num">1 · Add report</span><span class="rc-step-line">' + esc(R.source_name || '') + ' · ' + esc(R.source_kind || 'text') + '</span></summary><div class="rc-step-body">' + renderText() + '</div></details>';
      h += '<details class="card rc-step rc-fold"><summary><span class="rc-step-num">2 · Review</span><span class="rc-step-line">' + esc(list(R.items).length + ' items') + '</span></summary><div class="rc-step-body">' + renderReview() + renderSkill() + '</div></details>';
      h += '<details class="card rc-step rc-fold"><summary><span class="rc-step-num">3 · Start hunt</span><span class="rc-step-line">' + esc((R.before_start && R.before_start.source && R.before_start.source.name) || 'Started') + '</span></summary><div class="rc-step-body">' + renderBeforeStart(true) + '</div></details>';
    } else {
      h += '<details class="card rc-step"><summary><span class="rc-step-num">1 · Add report</span><span class="rc-step-line">' + esc(R.source_name || '') + ' · ' + esc(R.source_kind || 'text') + '</span></summary><div class="rc-step-body">' + renderText() + '</div></details>';
      h += '<details class="card rc-step" open><summary><span class="rc-step-num">2 · Review</span><span class="rc-step-line">' + esc(list(R.items).length + ' items') + '</span></summary><div class="rc-step-body">' + renderReview() + renderSkill() + '</div></details>';
      h += '<div class="rc-step">' + renderBeforeStart(false) + '</div>';
    }
    root.innerHTML = h;
  }
  function send(method, path, body) {
    return Volk.api(path, method, body || {});
  }
  function refresh(res) { if (res && res.report) { R = res.report; render(); } return res; }
  function queue(task) {
    syncQueue = syncQueue.then(task).catch(ex => { Volk.toast(ex.message || String(ex), 'err'); });
    return syncQueue;
  }
  function itemPayload() {
    return list(R.items).map(item => {
      if (item.kind === 'indicator') {
        const out = { id: item.id, kind: 'indicator', type: item.type, value: item.value, selected: !!item.selected, origin: item.origin || 'manual' };
        if (item.display_value) out.display_value = item.display_value;
        if (list(item.search_values).length) out.search_values = item.search_values;
        if (item.detail) out.detail = item.detail;
        else if (item.port) out.detail = { port: item.port };
        return out;
      }
      const out = { id: item.id, kind: 'behaviour', sentence: item.sentence || '', quote: item.quote || '', technique: item.technique || '',
        needed_logs: item.needed_logs || [], selected: !!item.selected, origin: item.origin || 'manual' };
      if (item.query) out.query = item.query;
      return out;
    });
  }
  function syncItems(items) {
    return queue(async () => {
      const res = await send('PATCH', '/api/reports/' + encodeURIComponent(R.id), { items: items || itemPayload() });
      refresh(res);
    });
  }
  root.addEventListener('change', (e) => {
    const itemEl = e.target.closest('[data-item-id]');
    if (itemEl && e.target.matches('[data-role="item-select"], [data-role="item-field"]')) {
      const item = list(R.items).find(x => x.id === itemEl.dataset.itemId);
      if (!item) return;
      if (e.target.dataset.role === 'item-select') item.selected = e.target.checked;
      else {
        const field = e.target.dataset.field;
        if (field === 'needed_logs') item.needed_logs = e.target.value.split(/[\n;,]+/).map(s => s.trim()).filter(Boolean);
        else item[field] = e.target.value;
      }
      syncItems();
      return;
    }
    if (e.target.id === 'rcTimeRange') queue(async () => refresh(await send('PATCH', '/api/reports/' + encodeURIComponent(R.id), { time_range: e.target.value })));
    if (e.target.id === 'rcConnector') queue(async () => refresh(await send('PATCH', '/api/reports/' + encodeURIComponent(R.id), { connector_id: e.target.value })));
  });
  root.addEventListener('click', (e) => {
    const btn = e.target.closest('[data-role]');
    if (btn) {
      const role = btn.dataset.role;
      if (role === 'remove-item') {
        const row = btn.closest('[data-item-id]'); if (!row) return;
        syncItems(itemPayload().filter(x => x.id !== row.dataset.itemId));
        return;
      }
      if (role === 'add-suggestion') {
        const idx = parseInt(btn.dataset.index, 10), s = list(R.suggestions)[idx];
        if (!s) return;
        const raw = { kind: 'indicator', type: s.type, value: s.value, selected: false, origin: 'manual' };
        syncItems([...list(R.items), raw]);
        return;
      }
      if (role === 'add-unrecognised') {
        const idx = parseInt(btn.dataset.index, 10), u = list(R.unrecognised)[idx];
        if (!u) return;
        const raw = { kind: 'indicator', type: 'domain', value: u.value, selected: false, origin: 'manual' };
        syncItems([...list(R.items), raw]);
        return;
      }
      if (role === 'add-behaviour') {
        const sentence = (document.getElementById('rcNewBehSentence') || {}).value || '';
        const quote = (document.getElementById('rcNewBehQuote') || {}).value || '';
        const technique = (document.getElementById('rcNewBehTech') || {}).value || '';
        const logs = (document.getElementById('rcNewBehLogs') || {}).value || '';
        if (!sentence.trim() || !quote.trim()) { showError('rcReviewError', 'Add the behaviour and its exact sentence from the report.'); return; }
        const raw = { kind: 'behaviour', sentence: sentence.trim(), quote: quote.trim(), technique: technique.trim(), needed_logs: logs, selected: true, origin: 'manual' };
        syncItems([...list(R.items), raw]);
        return;
      }
      if (role === 'pick-sentence') {
        const quote = btn.dataset.quote || '';
        const review = btn.closest('#reportApp');
        const quoteEl = document.getElementById('rcNewBehQuote');
        const sentenceEl = document.getElementById('rcNewBehSentence');
        const details = Array.from(document.querySelectorAll('details.rc-step')).find(d => d.textContent.includes('Review'));
        if (details) details.open = true;
        if (quoteEl) { quoteEl.value = quote; quoteEl.scrollIntoView({ block: 'center' }); quoteEl.focus(); }
        if (sentenceEl && !sentenceEl.value) sentenceEl.value = quote.slice(0, 500);
        Volk.toast('Sentence copied into the new behaviour form.', 'ok');
        return;
      }
      if (role === 'add-indicator') {
        const type = (document.getElementById('rcNewIndType') || {}).value || 'domain';
        const value = ((document.getElementById('rcNewIndValue') || {}).value || '').trim();
        if (!value) { showError('rcReviewError', 'Add an indicator value.'); return; }
        syncItems([...list(R.items), { kind: 'indicator', type: type, value: value, selected: true, origin: 'manual' }]);
        return;
      }
    }
    if (e.target.id === 'rcStart') {
      const btnStart = e.target;
      btnStart.disabled = true; btnStart.textContent = 'Starting and searching…';
      queue(async () => {
        try {
          const res = await send('POST', '/api/reports/' + encodeURIComponent(R.id) + '/start', { skill_hash: R.skill_hash });
          refresh(res); window.scrollTo({ top: 0, behavior: 'smooth' });
          Volk.toast('The search finished. Read each answer below.', 'ok');
        } catch (ex) { render(); showError('rcStartError', ex.message); }
      });
      return;
    }
    if (e.target.id === 'rcRecheck') {
      const b = e.target;
      b.disabled = true; b.textContent = 'Searching…';
      queue(async () => {
        try {
          const res = await send('POST', '/api/reports/' + encodeURIComponent(R.id) + '/recheck', {});
          refresh(res); Volk.toast('Check finished.', 'ok');
        } catch (ex) { render(); showError('rcActionResult', ex.message); }
      });
      return;
    }
    if (e.target.id === 'rcSaveSkill') {
      const b = e.target; b.disabled = true;
      queue(async () => {
        try {
          const res = await send('POST', '/api/reports/' + encodeURIComponent(R.id) + '/save-skill', {});
          refresh(res); Volk.toast((res.saved || []).length + ' skill part(s) saved to the library.', 'ok');
        } catch (ex) { showError('rcActionResult', ex.message); b.disabled = false; }
      });
      return;
    }
    if (e.target.id === 'rcEscalateToggle') {
      const f = document.getElementById('rcEscalateForm'); if (f) f.hidden = !f.hidden;
      return;
    }
    if (e.target.id === 'rcEscSubmit') {
      const hunt = R.hunt; if (!hunt) return;
      const severity = (document.getElementById('rcEscSeverity') || {}).value || '';
      const note = (document.getElementById('rcEscNote') || {}).value || '';
      if (!severity) { showError('rcActionResult', 'Choose a severity.'); return; }
      const b = e.target; b.disabled = true;
      queue(async () => {
        try {
          const res = await send('POST', '/api/cases/' + encodeURIComponent(hunt.id) + '/escalate', { severity: severity, note: note });
          if (res.redirect) window.location.href = res.redirect;
          else if (res.incident_id) window.location.href = '/incidents/' + encodeURIComponent(res.incident_id);
        } catch (ex) { showError('rcActionResult', ex.message); b.disabled = false; }
      });
    }
  });
  render();
})();
