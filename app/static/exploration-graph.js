/* Exploration graph: a layered, read-only view of a case's reasoning and progress.
   No external code or network access. Click a node to trace what led to it and what came from it. */
(function () {
  'use strict';

  const TYPES = {
    case: { label: 'Start', icon: 'command' },
    hypothesis: { label: 'Goal', icon: 'hunt' },
    hint: { label: 'Hint', icon: 'alert' },
    query: { label: 'Intent', icon: 'search' },
    evidence: { label: 'Evidence', icon: 'record' },
    finding: { label: 'Finding', icon: 'finding' },
    detection: { label: 'Detection', icon: 'detection' }
  };
  const TYPE_ORDER = { case: 0, hint: 1, hypothesis: 1, query: 2, evidence: 3, finding: 4, detection: 5 };
  const EDGE_KIND = {
    has_hint: 'spawn', has_hypothesis: 'spawn', plans: 'spawn', has_query: 'spawn', collected: 'spawn',
    produces: 'yield', produced: 'yield', supports: 'prove', contradicts: 'contradict',
    has_finding: 'spawn', proposes: 'spawn', leads_to_detection: 'chain'
  };
  const EDGE_LABEL = { spawn: 'Spawns', yield: 'Yields', prove: 'Supports', contradict: 'Contradicts', chain: 'Leads to' };
  const DEAD = /^(failed|blocked|skipped|error|cancelled)$/i;
  const CARD_W = 232, CARD_H = 132, COL_GAP = 64, ROW_GAP = 20, PAD = 24, MIN_SCALE = 0.35, MAX_SCALE = 1.6;

  function esc(value) {
    return String(value == null ? '' : value).replace(/[&<>"']/g, ch => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch]));
  }
  function icon(name) {
    if (window.Volk && typeof window.Volk.icon === 'function') return window.Volk.icon(name);
    return '<svg class="ico" aria-hidden="true"><use href="#i-' + name + '"/></svg>';
  }
  function words(text) {
    return String(text == null ? '' : text).replace(/_/g, ' ').trim();
  }
  function edgeKind(rel) { return EDGE_KIND[rel] || 'spawn'; }
  function typeInfo(type) { return TYPES[type] || { label: words(type) || 'Node', icon: 'circle' }; }
  function nodeMetaText(node) {
    const m = node.meta || {}, parts = [];
    if (node.type === 'query') {
      if (m.language) parts.push(String(m.language));
      if (m.rows != null) parts.push(m.rows + (m.rows === 1 ? ' row' : ' rows'));
      if (m.manual) parts.push('manual');
    } else if (node.type === 'evidence') {
      if (m.source) parts.push(String(m.source));
      if (m.rows != null) parts.push(m.rows + (m.rows === 1 ? ' row' : ' rows'));
    } else if (node.type === 'finding') {
      if (m.severity) parts.push(String(m.severity));
      if (m.confidence) parts.push('confidence ' + m.confidence);
    } else if (node.type === 'detection') {
      if (m.source_note) parts.push(m.source_note);
      if (m.type) parts.push(words(m.type));
    } else if (node.type === 'hypothesis') {
      if (m.scope) parts.push(String(m.scope));
    } else if (node.type === 'hint') {
      if (m.by) parts.push(String(m.by));
    } else if (node.type === 'case') {
      if (m.phase) parts.push(words(m.phase));
    }
    return parts.join(' · ');
  }

  function layoutGraph(nodes, edges) {
    const byId = new Map(nodes.map(n => [n.id, n]));
    const valid = edges.filter(e => byId.has(e.from) && byId.has(e.to));
    const out = new Map(nodes.map(n => [n.id, []]));
    const inc = new Map(nodes.map(n => [n.id, []]));
    valid.forEach(e => { out.get(e.from).push(e.to); inc.get(e.to).push(e.from); });

    // Break cycles (if any) so the long-path check always terminates.
    const color = new Map(), back = new Set();
    for (const n of nodes) {
      if (color.get(n.id)) continue;
      color.set(n.id, 1);
      const stack = [{ u: n.id, i: 0 }];
      while (stack.length) {
        const top = stack[stack.length - 1], next = out.get(top.u) || [];
        if (top.i >= next.length) { color.set(top.u, 2); stack.pop(); continue; }
        const v = next[top.i++], c = color.get(v) || 0;
        if (c === 1) back.add(top.u + '\u0000' + v);
        else if (c === 0) { color.set(v, 1); stack.push({ u: v, i: 0 }); }
      }
    }

    const succ = new Map(nodes.map(n => [n.id, []])), indeg = new Map(nodes.map(n => [n.id, 0]));
    valid.forEach(e => {
      if (back.has(e.from + '\u0000' + e.to)) return;
      succ.get(e.from).push(e.to);
      indeg.set(e.to, indeg.get(e.to) + 1);
    });
    const layer = new Map(nodes.map(n => [n.id, 0]));
    const order = [...nodes].sort((a, b) => (TYPE_ORDER[a.type] ?? 9) - (TYPE_ORDER[b.type] ?? 9) || String(a.label).localeCompare(String(b.label)));
    const queue = order.filter(n => (indeg.get(n.id) || 0) === 0);
    for (let i = 0; i < queue.length; i++) {
      const u = queue[i].id;
      for (const v of succ.get(u) || []) {
        layer.set(v, Math.max(layer.get(v) || 0, (layer.get(u) || 0) + 1));
        const d = (indeg.get(v) || 0) - 1;
        indeg.set(v, d);
        if (d === 0) queue.push(byId.get(v));
      }
    }
    nodes.forEach(n => {
      if (!(inc.get(n.id) || []).length && !(out.get(n.id) || []).length) layer.set(n.id, TYPE_ORDER[n.type] ?? 0);
    });

    const maxLayer = Math.max(0, ...nodes.map(n => layer.get(n.id) || 0));
    const columns = Array.from({ length: maxLayer + 1 }, () => []);
    order.forEach(n => columns[layer.get(n.id) || 0].push(n));
    const colOf = new Map();
    columns.forEach((col, c) => col.forEach(n => colOf.set(n.id, c)));
    const leftNbr = new Map(nodes.map(n => [n.id, []]));
    const rightNbr = new Map(nodes.map(n => [n.id, []]));
    valid.forEach(e => {
      const a = colOf.get(e.from), b = colOf.get(e.to);
      if (a === undefined || b === undefined || a === b) return;
      if (a < b) { rightNbr.get(e.from).push(e.to); leftNbr.get(e.to).push(e.from); }
      else { leftNbr.get(e.from).push(e.to); rightNbr.get(e.to).push(e.from); }
    });
    const sortByNeighbours = (col, refCol, map) => {
      if (!col || col.length < 2) return col;
      const refIndex = new Map((refCol || []).map((n, i) => [n.id, i]));
      return col.map((n, i) => {
        const hits = (map.get(n.id) || []).map(id => refIndex.get(id)).filter(v => v !== undefined);
        const bary = hits.length ? hits.reduce((a, b) => a + b, 0) / hits.length : i;
        return { n, bary, i };
      }).sort((a, b) => a.bary - b.bary || a.i - b.i).map(x => x.n);
    };
    for (let pass = 0; pass < 3; pass++) {
      for (let c = 1; c < columns.length; c++) columns[c] = sortByNeighbours(columns[c], columns[c - 1], leftNbr);
      for (let c = columns.length - 2; c >= 0; c--) columns[c] = sortByNeighbours(columns[c], columns[c + 1], rightNbr);
    }

    const maxRows = Math.max(1, ...columns.map(col => col.length));
    const pos = new Map();
    columns.forEach((col, c) => {
      const totalH = col.length * CARD_H + Math.max(0, col.length - 1) * ROW_GAP;
      const startY = PAD + Math.max(0, (maxRows * CARD_H + Math.max(0, maxRows - 1) * ROW_GAP - totalH) / 2);
      col.forEach((n, r) => pos.set(n.id, { x: PAD + c * (CARD_W + COL_GAP), y: startY + r * (CARD_H + ROW_GAP), col: c, row: r }));
    });
    const width = Math.max(320, PAD * 2 + columns.length * CARD_W + Math.max(0, columns.length - 1) * COL_GAP);
    const height = Math.max(180, PAD * 2 + maxRows * CARD_H + Math.max(0, maxRows - 1) * ROW_GAP);
    return { pos, width, height, valid, columns };
  }

  window.VolkExplorationGraph = Object.freeze({
    mount(container, options) {
      if (!container) return null;
      const opts = options || {}, compact = opts.compact === true;
      let graph = null, picked = '', scale = 1, minScale = MIN_SCALE, autoFit = true, lastSig = '', destroyed = false;
      let layout = null, resizeTimer = null;

      container.innerHTML =
        '<div class="xg" role="group" aria-label="Exploration graph">' +
          '<div class="xg-legend" aria-label="Legend"></div>' +
          '<div class="xg-stage">' +
            '<div class="xg-viewport" tabindex="0" aria-label="Exploration graph. Select a node to trace its path.">' +
              '<div class="xg-sizer"><div class="xg-canvas"><svg class="xg-edges" aria-hidden="true"></svg><div class="xg-nodes"></div></div></div>' +
            '</div>' +
            '<div class="xg-controls" role="group" aria-label="Graph zoom">' +
              '<button type="button" class="btn btn-xs" data-xg="out" aria-label="Zoom out">−</button>' +
              '<button type="button" class="btn btn-xs" data-xg="in" aria-label="Zoom in">+</button>' +
              '<button type="button" class="btn btn-xs" data-xg="fit" aria-label="Fit graph to width">Fit</button>' +
            '</div>' +
            (compact ? '' : '<div class="xg-minimap" aria-hidden="true"><svg></svg></div>') +
          '</div>' +
          '<div class="xg-detail" role="status" hidden></div>' +
        '</div>';

      const root = container.firstElementChild;
      const legend = root.querySelector('.xg-legend');
      const viewport = root.querySelector('.xg-viewport');
      const sizer = root.querySelector('.xg-sizer');
      const canvas = root.querySelector('.xg-canvas');
      const svg = root.querySelector('.xg-edges');
      const nodesEl = root.querySelector('.xg-nodes');
      const detail = root.querySelector('.xg-detail');
      const mini = root.querySelector('.xg-minimap');
      const miniSvg = mini ? mini.querySelector('svg') : null;

      function setScale(next) {
        scale = Math.max(minScale, Math.min(MAX_SCALE, next));
        canvas.style.transform = 'scale(' + scale + ')';
        if (layout) {
          sizer.style.width = Math.ceil(layout.width * scale) + 'px';
          sizer.style.height = Math.ceil(layout.height * scale) + 'px';
        }
        updateMiniView();
      }
      function fit() {
        if (!layout) return;
        const available = Math.max(120, viewport.clientWidth - 18);
        setScale(Math.min(1, available / layout.width));
        viewport.scrollLeft = 0;
        viewport.scrollTop = 0;
        autoFit = true;
        updateMiniView();
      }
      function updateMiniView() {
        if (!miniSvg || !layout) return;
        const rect = miniSvg.querySelector('.xg-mini-view');
        if (!rect) return;
        const vw = viewport.clientWidth / Math.max(scale, 0.01), vh = viewport.clientHeight / Math.max(scale, 0.01);
        rect.setAttribute('x', String(Math.max(0, viewport.scrollLeft / Math.max(scale, 0.01))));
        rect.setAttribute('y', String(Math.max(0, viewport.scrollTop / Math.max(scale, 0.01))));
        rect.setAttribute('width', String(Math.min(layout.width, vw)));
        rect.setAttribute('height', String(Math.min(layout.height, vh)));
      }

      function buildLegend() {
        if (!graph) return;
        const types = Object.keys(TYPES).filter(t => (graph.nodes || []).some(n => n.type === t));
        const kinds = [];
        (graph.edges || []).forEach(e => { const k = edgeKind(e.relation); if (!kinds.includes(k)) kinds.push(k); });
        legend.innerHTML = '<div class="xg-legend-row">' + types.map(t =>
          '<span class="xg-legend-item"><span class="xg-swatch xg-sw-' + esc(t) + '"></span>' + esc(typeInfo(t).label) + '</span>').join('') + '</div>' +
          (kinds.length ? '<div class="xg-legend-row xg-legend-edges">' + kinds.map(k =>
            '<span class="xg-legend-item"><span class="xg-edge-key xg-edge-' + esc(k) + '"></span>' + esc(EDGE_LABEL[k] || k) + '</span>').join('') + '</div>' : '');
      }

      function edgePath(a, b) {
        const x1 = a.x + CARD_W, y1 = a.y + CARD_H / 2, x2 = b.x, y2 = b.y + CARD_H / 2;
        if (x2 <= x1 + 8) {
          const loop = Math.max(x1, x2) + 74;
          return 'M' + x1 + ' ' + y1 + ' C' + loop + ' ' + y1 + ' ' + loop + ' ' + y2 + ' ' + x2 + ' ' + y2;
        }
        const dx = Math.max(30, (x2 - x1) * 0.45);
        return 'M' + x1 + ' ' + y1 + ' C' + (x1 + dx) + ' ' + y1 + ' ' + (x2 - dx) + ' ' + y2 + ' ' + x2 + ' ' + y2;
      }

      function setDetail() {
        if (!graph || !picked) { detail.hidden = true; detail.innerHTML = ''; return; }
        const n = (graph.nodes || []).find(x => x.id === picked);
        if (!n) { picked = ''; detail.hidden = true; detail.innerHTML = ''; return; }
        const before = new Set(), after = new Set(), q1 = [picked], q2 = [picked];
        while (q1.length) {
          const cur = q1.pop();
          for (const e of layout.valid) if (e.to === cur && !before.has(e.from) && !e.from.startsWith('case:')) { before.add(e.from); q1.push(e.from); }
        }
        while (q2.length) {
          const cur = q2.pop();
          for (const e of layout.valid) if (e.from === cur && !after.has(e.to) && !e.to.startsWith('case:')) { after.add(e.to); q2.push(e.to); }
        }
        const type = typeInfo(n.type), raw = n.id.slice(n.id.indexOf(':') + 1);
        const actions = [];
        if (n.type === 'evidence') actions.push('<button class="ev-link mono" type="button" data-evidence="' + esc(raw) + '">Open ' + esc(raw) + '</button>');
        if (n.type === 'finding') actions.push('<button class="btn btn-xs" type="button" data-xg-go="findings">Go to findings</button>');
        if (n.type === 'detection') actions.push('<button class="btn btn-xs" type="button" data-xg-go="detections">Go to detections</button>');
        if (n.type === 'query' || n.type === 'hypothesis') actions.push('<button class="btn btn-xs" type="button" data-xg-go="plan">Go to the plan</button>');
        const meta = nodeMetaText(n);
        detail.innerHTML = '<div class="xg-detail-main"><span class="xg-detail-kind">' + esc(type.label) + '</span>' +
          '<strong>' + esc(n.label || type.label) + '</strong><span class="xg-detail-status">' + esc(words(n.status) || '—') + '</span>' +
          (n.summary ? '<p>' + esc(n.summary) + '</p>' : '') +
          (meta ? '<span class="xg-detail-meta">' + esc(meta) + '</span>' : '') + '</div>' +
          '<div class="xg-detail-side"><span class="muted small">' + before.size + ' before · ' + after.size + ' after</span>' + actions.join('') +
          '<button class="btn btn-xs" type="button" data-xg="clear">Show all</button></div>';
        detail.hidden = false;
      }

      function paintSelection() {
        if (!graph || !layout) return;
        root.classList.toggle('tracing', !!picked);
        const on = new Set(picked ? [picked] : []);
        if (picked) {
          const walk = (key, other, sink) => {
            const queue = [picked], seen = new Set(queue);
            while (queue.length) {
              const cur = queue.pop();
              layout.valid.forEach(e => {
                if (e[key] === cur && !seen.has(e[other]) && !String(e[other]).startsWith('case:')) {
                  seen.add(e[other]); sink.add(e[other]); queue.push(e[other]);
                }
              });
            }
          };
          walk('to', 'from', on);
          walk('from', 'to', on);
        }
        nodesEl.querySelectorAll('.xg-node').forEach(el => {
          const id = el.dataset.node || '';
          el.classList.toggle('on', on.has(id));
          el.classList.toggle('picked', id === picked);
          el.setAttribute('aria-pressed', String(id === picked));
        });
        const active = new Set();
        if (picked) {
          const before = new Set([picked]), after = new Set([picked]), q1 = [picked], q2 = [picked];
          while (q1.length) { const cur = q1.pop(); layout.valid.forEach(e => { if (e.to === cur && !before.has(e.from)) { before.add(e.from); q1.push(e.from); } }); }
          while (q2.length) { const cur = q2.pop(); layout.valid.forEach(e => { if (e.from === cur && !after.has(e.to)) { after.add(e.to); q2.push(e.to); } }); }
          layout.valid.forEach(e => { if ((before.has(e.from) && before.has(e.to)) || (after.has(e.from) && after.has(e.to))) active.add(e.from + '\u0000' + e.to + '\u0000' + e.relation); });
        }
        svg.querySelectorAll('path').forEach(p => {
          p.classList.toggle('on', !picked || active.has(p.dataset.from + '\u0000' + p.dataset.to + '\u0000' + p.dataset.rel));
        });
        setDetail();
      }

      function render() {
        if (destroyed || !graph) return;
        const nodes = Array.isArray(graph.nodes) ? graph.nodes : [], edges = Array.isArray(graph.edges) ? graph.edges : [];
        const sig = JSON.stringify([nodes.map(n => [n.id, n.type, n.label, n.status, n.summary, n.meta]),
          edges.map(e => [e.from, e.to, e.relation])]);
        if (sig === lastSig) { updateMiniView(); return; }
        lastSig = sig;
        layout = layoutGraph(nodes, edges);
        if (picked && !nodes.some(n => n.id === picked)) picked = '';
        buildLegend();
        svg.setAttribute('width', String(layout.width));
        svg.setAttribute('height', String(layout.height));
        svg.setAttribute('viewBox', '0 0 ' + layout.width + ' ' + layout.height);
        canvas.style.width = layout.width + 'px';
        canvas.style.height = layout.height + 'px';
        nodesEl.innerHTML = '';
        const live = new Set();
        nodes.forEach(n => {
          const pos = layout.pos.get(n.id);
          if (!pos) return;
          const info = typeInfo(n.type);
          const b = document.createElement('button');
          b.type = 'button';
          b.className = 'xg-node xg-type-' + n.type + (DEAD.test(String(n.status || '')) ? ' dead' : '') + (picked === n.id ? ' picked' : '');
          b.dataset.node = n.id;
          b.style.left = pos.x + 'px';
          b.style.top = pos.y + 'px';
          b.setAttribute('aria-pressed', String(picked === n.id));
          const meta = nodeMetaText(n);
          b.setAttribute('aria-label', info.label + ': ' + (n.label || '') + '. Status: ' + (words(n.status) || 'unknown') + '. ' + (n.summary || ''));
          const isLive = n.type === 'query' && /^running$/i.test(String(n.status || ''));
          if (isLive) live.add(n.id);
          b.innerHTML = '<span class="xg-node-head"><span class="xg-node-kind"><span class="xg-node-ico">' + icon(info.icon) + '</span>' + esc(info.label) + '</span>' +
            (isLive ? '<span class="xg-live-dot" aria-hidden="true"></span>' : '') +
            '<span class="xg-node-state">' + esc(words(n.status) || '—') + '</span></span>' +
            '<span class="xg-node-label">' + esc(n.label || info.label) + '</span>' +
            '<span class="xg-node-summary">' + esc(n.summary || 'No detail yet.') + '</span>' +
            (meta ? '<span class="xg-node-meta">' + esc(meta) + '</span>' : '');
          nodesEl.appendChild(b);
        });
        svg.innerHTML = layout.valid.map(e => {
          const a = layout.pos.get(e.from), b = layout.pos.get(e.to);
          if (!a || !b) return '';
          const kind = edgeKind(e.relation);
          return '<path class="xg-edge-' + kind + '" data-from="' + esc(e.from) + '" data-to="' + esc(e.to) + '" data-rel="' + esc(e.relation) + '" d="' + edgePath(a, b) + '"><title>' + esc(words(e.relation)) + '</title></path>';
        }).join('');
        if (miniSvg) {
          const mw = 156, mh = 86, sx = layout.width / mw, sy = layout.height / mh, s = Math.max(sx, sy);
          const vw = layout.width / s, vh = layout.height / s, ox = (mw - vw) / 2, oy = (mh - vh) / 2;
          const edgesSvg = layout.valid.map(e => {
            const a = layout.pos.get(e.from), b = layout.pos.get(e.to);
            if (!a || !b) return '';
            return '<line class="xg-mini-edge xg-edge-' + edgeKind(e.relation) + '" x1="' + (ox + (a.x + CARD_W) / s) + '" y1="' + (oy + (a.y + CARD_H / 2) / s) + '" x2="' + (ox + b.x / s) + '" y2="' + (oy + (b.y + CARD_H / 2) / s) + '"/>';
          }).join('');
          const nodesSvg = nodes.map(n => {
            const p = layout.pos.get(n.id);
            if (!p) return '';
            return '<rect class="xg-mini-node xg-mini-' + esc(n.type) + '" x="' + (ox + p.x / s) + '" y="' + (oy + p.y / s) + '" width="' + Math.max(3, CARD_W / s) + '" height="' + Math.max(2, CARD_H / s) + '" rx="1"/>';
          }).join('');
          miniSvg.setAttribute('viewBox', '0 0 ' + mw + ' ' + mh);
          miniSvg.innerHTML = edgesSvg + nodesSvg + '<rect class="xg-mini-view" x="0" y="0" width="1" height="1"/>';
        }
        root.classList.toggle('is-compact', compact);
        canvas.style.transformOrigin = '0 0';
        if (autoFit) fit(); else setScale(scale);
        paintSelection();
        updateMiniView();
      }

      function setData(next) {
        if (destroyed) return;
        graph = next && typeof next === 'object' ? { nodes: Array.isArray(next.nodes) ? next.nodes : [], edges: Array.isArray(next.edges) ? next.edges : [] } : { nodes: [], edges: [] };
        render();
      }

      const onNodesClick = (e) => {
        const btn = e.target.closest && e.target.closest('.xg-node');
        if (!btn) return;
        const id = btn.dataset.node || '';
        picked = picked === id ? '' : id;
        paintSelection();
        if (picked) viewport.scrollLeft = Math.max(0, btn.offsetLeft * scale - 20);
      };
      const onDetailClick = (e) => {
        const go = e.target.closest && e.target.closest('[data-xg-go]');
        if (go && window.Volk && typeof window.Volk.activateTab === 'function') window.Volk.activateTab(go.dataset.xgGo, true);
        const clear = e.target.closest && e.target.closest('[data-xg="clear"]');
        if (clear) { picked = ''; paintSelection(); }
      };
      const onControls = (e) => {
        const b = e.target.closest && e.target.closest('[data-xg]');
        if (!b || b.dataset.xg === 'clear') return;
        if (b.dataset.xg === 'in') { autoFit = false; setScale(scale * 1.2); }
        else if (b.dataset.xg === 'out') { autoFit = false; setScale(scale / 1.2); }
        else if (b.dataset.xg === 'fit') fit();
      };
      const onViewportScroll = () => updateMiniView();
      nodesEl.addEventListener('click', onNodesClick);
      detail.addEventListener('click', onDetailClick);
      root.querySelector('.xg-controls').addEventListener('click', onControls);
      viewport.addEventListener('scroll', onViewportScroll, { passive: true });
      let drag = null;
      const onPointerDown = (e) => {
        if (e.button !== 0 || (e.target.closest && e.target.closest('.xg-node'))) return;
        drag = { x: e.clientX, y: e.clientY, left: viewport.scrollLeft, top: viewport.scrollTop };
        viewport.setPointerCapture && viewport.setPointerCapture(e.pointerId);
        viewport.classList.add('dragging');
      };
      const onPointerMove = (e) => {
        if (!drag) return;
        viewport.scrollLeft = drag.left - (e.clientX - drag.x);
        viewport.scrollTop = drag.top - (e.clientY - drag.y);
      };
      const onPointerUp = () => { drag = null; viewport.classList.remove('dragging'); };
      viewport.addEventListener('pointerdown', onPointerDown);
      viewport.addEventListener('pointermove', onPointerMove);
      viewport.addEventListener('pointerup', onPointerUp);
      viewport.addEventListener('pointercancel', onPointerUp);
      if (mini) mini.addEventListener('click', (e) => {
        if (!layout) return;
        const r = mini.getBoundingClientRect();
        const px = (e.clientX - r.left) / r.width, py = (e.clientY - r.top) / r.height;
        viewport.scrollLeft = Math.max(0, px * layout.width * scale - viewport.clientWidth / 2);
        viewport.scrollTop = Math.max(0, py * layout.height * scale - viewport.clientHeight / 2);
        updateMiniView();
      });
      const onResize = () => {
        clearTimeout(resizeTimer);
        resizeTimer = setTimeout(() => { if (!destroyed && layout) { if (autoFit) fit(); else setScale(scale); updateMiniView(); } }, 80);
      };
      window.addEventListener('resize', onResize);
      const observer = typeof ResizeObserver !== 'undefined' ? new ResizeObserver(onResize) : null;
      if (observer) observer.observe(container);

      return Object.freeze({
        setData,
        destroy() {
          if (destroyed) return;
          destroyed = true;
          window.removeEventListener('resize', onResize);
          if (observer) observer.disconnect();
          clearTimeout(resizeTimer);
          container.replaceChildren();
        }
      });
    }
  });
})();
