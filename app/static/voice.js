/* Optional local voice dictation for text fields with data-voice. Audio is transcribed by Volk's
   configured local Whisper program and is never stored by the browser or server. */
(function () {
  'use strict';
  const statusCache = { value: null };

  function csrf() {
    const meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.getAttribute('content') || '' : '';
  }

  async function voiceStatus() {
    if (statusCache.value) return statusCache.value;
    const res = await fetch('/api/voice/status', { credentials: 'same-origin', headers: { 'Accept': 'application/json' } });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || 'Could not check voice input.');
    statusCache.value = data;
    return data;
  }

  function writeString(view, offset, text) {
    for (let i = 0; i < text.length; i++) view.setUint8(offset + i, text.charCodeAt(i));
  }

  function encodeWav(chunks, inputRate) {
    const total = chunks.reduce((n, c) => n + c.length, 0);
    const merged = new Float32Array(total);
    let at = 0;
    chunks.forEach(c => { merged.set(c, at); at += c.length; });
    const ratio = inputRate / 16000;
    const outLen = Math.max(1, Math.floor(total / ratio));
    const buffer = new ArrayBuffer(44 + outLen * 2);
    const view = new DataView(buffer);
    writeString(view, 0, 'RIFF');
    view.setUint32(4, 36 + outLen * 2, true);
    writeString(view, 8, 'WAVE');
    writeString(view, 12, 'fmt ');
    view.setUint32(16, 16, true);
    view.setUint16(20, 1, true);
    view.setUint16(22, 1, true);
    view.setUint32(24, 16000, true);
    view.setUint32(28, 32000, true);
    view.setUint16(32, 2, true);
    view.setUint16(34, 16, true);
    writeString(view, 36, 'data');
    view.setUint32(40, outLen * 2, true);
    for (let i = 0; i < outLen; i++) {
      const pos = i * ratio;
      const i0 = Math.floor(pos);
      const frac = pos - i0;
      const sample = (merged[i0] || 0) * (1 - frac) + (merged[i0 + 1] || 0) * frac;
      const clamped = Math.max(-1, Math.min(1, sample));
      view.setInt16(44 + i * 2, clamped < 0 ? clamped * 0x8000 : clamped * 0x7fff, true);
    }
    return new Blob([buffer], { type: 'audio/wav' });
  }

  function attach(el) {
    if (!el || el.dataset.voiceAttached) return;
    el.dataset.voiceAttached = '1';
    const field = el.closest('.field');
    const bar = document.createElement('div');
    bar.className = 'voice-bar';
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'btn btn-sm voice-btn';
    btn.textContent = 'Dictate';
    btn.setAttribute('aria-label', 'Dictate text with local voice input');
    const msg = document.createElement('span');
    msg.className = 'voice-status fineprint';
    msg.setAttribute('role', 'status');
    msg.setAttribute('aria-live', 'polite');
    bar.append(btn, msg);
    if (field && field.tagName === 'LABEL') field.insertAdjacentElement('afterend', bar);
    else if (field) field.appendChild(bar);
    else el.insertAdjacentElement('afterend', bar);

    let state = 'idle';
    let stream = null, ctx = null, source = null, processor = null, sink = null;
    let chunks = [], timer = null, started = 0, rate = 48000;

    function say(text, danger) {
      msg.textContent = text || '';
      msg.classList.toggle('text-danger', !!danger);
      msg.classList.toggle('text-ok', !danger && !!text);
    }

    function cleanup() {
      if (timer) { clearTimeout(timer); timer = null; }
      try { if (processor && source) source.disconnect(processor); } catch (e) { /* already gone */ }
      try { if (processor && sink) processor.disconnect(sink); } catch (e) { /* already gone */ }
      try { if (sink) sink.disconnect(); } catch (e) { /* already gone */ }
      if (stream) stream.getTracks().forEach(t => { try { t.stop(); } catch (e) { /* already stopped */ } });
      if (ctx) { try { ctx.close(); } catch (e) { /* already closed */ } }
      stream = ctx = source = processor = sink = null;
    }

    function setButton() {
      btn.textContent = state === 'recording' ? 'Stop' : (state === 'sending' ? 'Transcribing…' : 'Dictate');
      btn.classList.toggle('recording', state === 'recording');
      btn.disabled = state === 'starting' || state === 'sending';
      btn.setAttribute('aria-pressed', state === 'recording' ? 'true' : 'false');
    }

    async function fill(text) {
      const addition = String(text || '').trim();
      if (!addition) return;
      let value = el.value || '';
      const limit = el.maxLength && el.maxLength > 0 ? el.maxLength : 0;
      const sep = value && !/\s$/.test(value) ? ' ' : '';
      if (limit && (value + sep + addition).length > limit) {
        const room = limit - value.length - sep.length;
        if (room <= 0) { say('The field is full. Shorten it before dictating.', true); return; }
        el.value = value + sep + addition.slice(0, room);
        say('Added text up to the field limit.', false);
      } else {
        el.value = value + sep + addition;
        say('Dictation inserted. Review it before sending.', false);
      }
      el.dispatchEvent(new Event('input', { bubbles: true }));
      el.focus();
      const end = el.value.length;
      try { el.setSelectionRange(end, end); } catch (e) { /* not all inputs support selection */ }
    }

    async function send(blob) {
      state = 'sending';
      setButton();
      say('Transcribing locally…');
      try {
        const fd = new FormData();
        fd.append('audio', blob, 'dictation.wav');
        const res = await fetch('/api/voice/transcribe', {
          method: 'POST', body: fd, credentials: 'same-origin',
          headers: { 'X-CSRF-Token': csrf(), 'Accept': 'application/json' }
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data.error || 'Voice input failed.');
        await fill(data.text || '');
      } catch (err) {
        say(err.message || 'Voice input failed.', true);
      } finally {
        state = 'idle';
        setButton();
      }
    }

    async function start() {
      if (el.disabled) { say('This field is disabled.', true); return; }
      state = 'starting';
      setButton();
      say('');
      try {
        const cfg = await voiceStatus();
        if (!cfg.configured) {
          state = 'idle'; setButton();
          say(cfg.hint || 'Local voice input is not configured.', true);
          return;
        }
        if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia || !(window.AudioContext || window.webkitAudioContext)) {
          throw new Error('Voice input needs a browser with microphone support and a localhost or HTTPS connection.');
        }
        stream = await navigator.mediaDevices.getUserMedia({ audio: { channelCount: 1, echoCancellation: true, noiseSuppression: true, autoGainControl: true } });
        const AudioCtx = window.AudioContext || window.webkitAudioContext;
        ctx = new AudioCtx();
        rate = ctx.sampleRate || 48000;
        source = ctx.createMediaStreamSource(stream);
        processor = ctx.createScriptProcessor(4096, 1, 1);
        sink = ctx.createGain();
        sink.gain.value = 0;
        chunks = [];
        processor.onaudioprocess = (event) => {
          if (state !== 'recording') return;
          chunks.push(new Float32Array(event.inputBuffer.getChannelData(0)));
          const seconds = (Date.now() - started) / 1000;
          say('Recording… ' + Math.floor(seconds) + ' s (click Stop when done)');
        };
        source.connect(processor);
        processor.connect(sink);
        sink.connect(ctx.destination);
        started = Date.now();
        state = 'recording';
        setButton();
        const maxSeconds = Math.max(5, Number(cfg.max_seconds) || 120);
        say('Recording… 0 s (click Stop when done)');
        timer = setTimeout(() => { if (state === 'recording') stop(); }, maxSeconds * 1000);
      } catch (err) {
        cleanup();
        state = 'idle'; setButton();
        const name = err && err.name ? String(err.name) : '';
        if (name === 'NotAllowedError' || name === 'SecurityError') say('Microphone permission was not granted.', true);
        else if (name === 'NotFoundError' || name === 'DevicesNotFoundError') say('No microphone was found.', true);
        else say(err.message || 'Could not start the microphone.', true);
      }
    }

    function stop() {
      if (state !== 'recording') return;
      state = 'sending';
      setButton();
      const seconds = (Date.now() - started) / 1000;
      const recordedRate = rate;
      const recorded = chunks;
      cleanup();
      if (seconds < 0.25 || !recorded.length) {
        state = 'idle'; setButton();
        say('The recording was too short. Click Dictate and speak, then click Stop.', true);
        return;
      }
      send(encodeWav(recorded, recordedRate));
    }

    btn.addEventListener('click', (e) => {
      e.preventDefault();
      e.stopPropagation();
      if (state === 'recording') stop();
      else if (state === 'idle') start();
    });
    window.addEventListener('beforeunload', cleanup);
  }

  function init() {
    document.querySelectorAll('textarea[data-voice]').forEach(attach);
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
  window.VolkVoice = { attach };
})();
