/* chat.js — MealTrack ledger assistant (front-end)

   Talks to /api/chat (see ai_chat.py / app.py). Loaded after app.js and
   reuses its authenticated fetch wrapper through window.mtBridge, so it
   inherits the 401 -> PIN gate bounce and the same session handling as
   every other tab. No inline handlers or inline script: the CSP is
   script-src 'self'.

   Privacy behaviour:
   - The conversation lives only in memory. Nothing goes to localStorage or
     sessionStorage, and app.js calls window.mtChat.reset() whenever the app
     locks or the session expires, wiping the DOM, history and any in-flight
     request — the next person to unlock this device inherits nothing.
   - Model output is treated as untrusted: it is HTML-escaped first and only
     then turned into a small, fixed set of tags (bold, code, lists,
     tables). No raw HTML, no links, no images ever reach the DOM.
*/
(() => {
  'use strict';

  const bridge = window.mtBridge;
  if (!bridge) return; // app.js didn't load; nothing to hook into
  const { apiFetch, showToast, haptic, escapeHtml } = bridge;

  const $ = (sel) => document.querySelector(sel);
  const logEl = $('#chatLog');
  const formEl = $('#chatForm');
  const inputEl = $('#chatInput');
  const sendBtn = $('#chatSend');
  const setupEl = $('#chatSetup');
  const newBtn = $('#chatNew');
  const modelNote = $('#chatModelNote');
  const providerEl = $('#chatProvider');
  const providerName = $('#chatProviderName');
  if (!logEl || !formEl || !inputEl) return;

  const SUGGESTIONS = [
    'Who owes whom?',
    'How much did we spend this week?',
    'Who is close to their budget?',
    'Meal points this month',
    'এই মাসে কত খরচ হয়েছে?',
  ];
  const MAX_HISTORY = 6;
  const REQUEST_TIMEOUT_MS = 100000; // server gives up at ~85s

  const state = {
    history: [],       // [{role, content}] — completed exchanges only
    busy: false,
    status: null,      // /api/chat/status once loaded
    gen: 0,            // bumped by reset(); late responses from an old session are dropped
    controller: null,
    lastQuestion: '',
    provider: null,    // id chosen in the selector (only ever one the server listed)
  };

  const BOT_ICON =
    '<svg viewBox="0 0 20 20" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
    '<path d="M10 2.5 11.7 8l5.8 1.7-5.8 1.7L10 17l-1.7-5.6L2.5 9.7 8.3 8 10 2.5Z"/></svg>';

  // ---------------------------------------------------------------- markdown

  function inline(text) {
    return escapeHtml(text)
      .replace(/`([^`\n]+)`/g, '<code>$1</code>')
      .replace(/\*\*([^*\n]+?)\*\*/g, '<strong>$1</strong>')
      .replace(/(^|[\s(])\*([^*\s][^*\n]*?)\*(?=[\s).,;:!?]|$)/g, '$1<em>$2</em>');
  }

  const BULLET_RE = /^\s*[-*•]\s+/;
  const ORDERED_RE = /^\s*\d+[.)]\s+/;
  const HEADING_RE = /^\s{0,3}#{1,6}\s+/;
  const SEP_RE = /^\s*\|?\s*:?-{2,}:?\s*(\|\s*:?-{2,}:?\s*)*\|?\s*$/;
  const NUMERIC_CELL_RE = /^[+\-−]?\s*৳?\s*[\d০-৯][\d০-৯,.]*\s*%?$/;

  function splitRow(line) {
    return line.trim().replace(/^\|/, '').replace(/\|$/, '').split('|').map((c) => c.trim());
  }

  function tableHtml(head, rows) {
    const cell = (tag, c) =>
      `<${tag}${tag === 'td' && NUMERIC_CELL_RE.test(c) ? ' class="num"' : ''}>${inline(c)}</${tag}>`;
    return (
      '<div class="chat-table-wrap"><table><thead><tr>' +
      head.map((c) => cell('th', c)).join('') +
      '</tr></thead><tbody>' +
      rows.map((r) => '<tr>' + head.map((_, i) => cell('td', r[i] == null ? '' : r[i])).join('') + '</tr>').join('') +
      '</tbody></table></div>'
    );
  }

  function renderMarkdown(src) {
    const lines = String(src == null ? '' : src).replace(/\r/g, '').split('\n');
    const out = [];
    const tableAt = (k) => k + 1 < lines.length && lines[k].includes('|') && SEP_RE.test(lines[k + 1]);
    const blockStart = (k) =>
      BULLET_RE.test(lines[k]) || ORDERED_RE.test(lines[k]) || HEADING_RE.test(lines[k]) || tableAt(k);
    let i = 0;
    while (i < lines.length) {
      const line = lines[i];
      if (!line.trim()) { i++; continue; }

      if (tableAt(i)) {
        const head = splitRow(lines[i]);
        i += 2;
        const rows = [];
        while (i < lines.length && lines[i].trim() && lines[i].includes('|')) { rows.push(splitRow(lines[i])); i++; }
        out.push(tableHtml(head, rows));
        continue;
      }
      if (BULLET_RE.test(line) || ORDERED_RE.test(line)) {
        const ordered = ORDERED_RE.test(line) && !BULLET_RE.test(line);
        const re = ordered ? ORDERED_RE : BULLET_RE;
        const items = [];
        while (i < lines.length && re.test(lines[i])) { items.push(lines[i].replace(re, '')); i++; }
        const tag = ordered ? 'ol' : 'ul';
        out.push(`<${tag}>` + items.map((t) => `<li>${inline(t)}</li>`).join('') + `</${tag}>`);
        continue;
      }
      if (HEADING_RE.test(line)) {
        out.push('<p><strong>' + inline(line.replace(HEADING_RE, '')) + '</strong></p>');
        i++;
        continue;
      }
      const buf = [];
      while (i < lines.length && lines[i].trim() && !blockStart(i)) { buf.push(lines[i]); i++; }
      if (!buf.length) { buf.push(lines[i]); i++; } // can't happen, but never loop forever
      out.push('<p>' + buf.map(inline).join('<br>') + '</p>');
    }
    return out.join('');
  }

  // ---------------------------------------------------------------- DOM helpers

  function scrollTo(el, toStartIfTall) {
    requestAnimationFrame(() => {
      let top = logEl.scrollHeight;
      if (toStartIfTall && el && el.offsetHeight > logEl.clientHeight * 0.7) top = Math.max(0, el.offsetTop - 8);
      if (typeof logEl.scrollTo === 'function') logEl.scrollTo({ top, behavior: 'smooth' });
      else logEl.scrollTop = top;
    });
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text != null) node.textContent = text;
    return node;
  }

  function shortModel(name) {
    return String(name || '').replace(/^[^/]+\//, '');
  }

  function plural(n, one, many) { return `${n} ${n === 1 ? one : many}`; }

  function metaBits(meta) {
    const bits = [];
    if (!meta) return bits;
    if (meta.period && meta.period.label) bits.push(meta.period.label + (meta.period.explicit ? '' : ' (assumed)'));
    const s = meta.sources || {};
    if (typeof s.expenses_in_period === 'number') bits.push(plural(s.expenses_in_period, 'expense', 'expenses'));
    if (typeof s.meal_entries_in_period === 'number') bits.push(plural(s.meal_entries_in_period, 'meal entry', 'meal entries'));
    if (meta.llm_used && meta.model) {
      bits.push((meta.provider_label ? meta.provider_label + ' · ' : '') + shortModel(meta.model));
    }
    return bits;
  }

  function clearWelcome() {
    const w = logEl.querySelector('.chat-welcome');
    if (w) w.remove();
  }

  function showWelcome() {
    if (logEl.children.length) return;
    const wrap = el('div', 'chat-welcome');
    wrap.appendChild(el('h3', '', 'Ask about your ledger'));
    wrap.appendChild(el('p', '',
      'Meal points, spending, budgets and who owes whom — in English or বাংলা. ' +
      'I can read the ledger but never change it.'));
    const chips = el('div', 'chat-chips');
    SUGGESTIONS.forEach((q) => {
      const b = el('button', 'chat-chip', q);
      b.type = 'button';
      b.dataset.q = q;
      chips.appendChild(b);
    });
    wrap.appendChild(chips);
    logEl.appendChild(wrap);
  }

  function addUser(text) {
    const row = el('div', 'chat-msg user');
    const body = el('div', 'chat-body');
    body.appendChild(el('div', 'chat-bubble', text));
    row.appendChild(body);
    logEl.appendChild(row);
    scrollTo(row, false);
    return row;
  }

  function botRow(extraClass) {
    const row = el('div', 'chat-msg bot' + (extraClass ? ' ' + extraClass : ''));
    const avatar = el('div', 'chat-avatar');
    avatar.innerHTML = BOT_ICON; // static constant, no user data
    const body = el('div', 'chat-body');
    row.appendChild(avatar);
    row.appendChild(body);
    return { row, body };
  }

  function addTyping() {
    const { row, body } = botRow();
    const bubble = el('div', 'chat-bubble');
    const wrap = el('div', 'chat-typing');
    wrap.setAttribute('aria-label', 'The assistant is thinking');
    const dots = el('span', 'chat-dots');
    dots.innerHTML = '<span></span><span></span><span></span>';
    const label = el('span', '', 'Reading the ledger…');
    wrap.appendChild(dots);
    wrap.appendChild(label);
    bubble.appendChild(wrap);
    body.appendChild(bubble);
    logEl.appendChild(row);
    scrollTo(row, false);
    return { remove: () => row.remove(), setLabel: (t) => { label.textContent = t; } };
  }

  function addBot(data) {
    const { row, body } = botRow();
    const bubble = el('div', 'chat-bubble');
    bubble.innerHTML = renderMarkdown(data.answer); // escaped first, see renderMarkdown
    body.appendChild(bubble);

    const warn = ((data.meta || {}).warnings || []).find((w) => w.code === 'unverified_numbers');
    if (warn && warn.values && warn.values.length) {
      body.appendChild(el('div', 'chat-warn',
        'Not found in the ledger data: ' + warn.values.join(', ') +
        '. It may be a calculation — double-check before relying on it.'));
    }
    const bits = metaBits(data.meta);
    if (bits.length) {
      const meta = el('div', 'chat-meta');
      bits.forEach((b) => meta.appendChild(el('span', '', b)));
      body.appendChild(meta);
    }
    logEl.appendChild(row);
    scrollTo(row, true);
  }

  function addError(message, canRetry) {
    const { row, body } = botRow('error');
    body.appendChild(el('div', 'chat-bubble', message));
    if (canRetry && state.lastQuestion) {
      const retry = el('button', 'chat-retry', 'Try again');
      retry.type = 'button';
      body.appendChild(retry);
    }
    logEl.appendChild(row);
    scrollTo(row, false);
  }

  // ---------------------------------------------------------------- behaviour

  function setBusy(busy) {
    state.busy = busy;
    sendBtn.disabled = busy;
    formEl.setAttribute('aria-busy', String(busy));
  }

  function refreshChrome() {
    newBtn.hidden = !state.history.length && !logEl.querySelector('.chat-msg');
  }

  function autosize() {
    inputEl.style.height = 'auto';
    inputEl.style.height = Math.min(inputEl.scrollHeight, 120) + 'px';
  }

  const NO_RETRY = new Set(['rate_limited', 'ai_not_configured', 'ai_no_credits', 'ai_auth_failed',
                            'ai_no_endpoint', 'ai_model_unavailable', 'ai_too_large', 'unknown_provider',
                            'empty_question', 'question_too_long']);

  async function send(rawText, isRetry) {
    const text = String(rawText || '').trim();
    if (!text || state.busy) return;
    if (state.status && state.status.enabled === false) return;

    clearWelcome();
    if (!isRetry) addUser(text);
    state.lastQuestion = text;
    haptic(8);
    setBusy(true);
    refreshChrome();

    const typing = addTyping();
    const gen = state.gen;
    const controller = new AbortController();
    state.controller = controller;
    const killTimer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
    const slowTimer = setTimeout(() => typing.setLabel('Still thinking — this model can be slow…'), 9000);

    try {
      const data = await apiFetch('/api/chat', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        // The server only accepts the NAME of a provider it has configured; it never takes a URL, key or model from us.
        body: JSON.stringify({ message: text, provider: state.provider || undefined, history: state.history.slice(-MAX_HISTORY) }),
        signal: controller.signal,
      });
      if (gen !== state.gen) return; // locked / cleared while waiting
      typing.remove();
      if (data && data.ok) {
        addBot(data);
        state.history.push({ role: 'user', content: text }, { role: 'assistant', content: data.answer });
        state.history = state.history.slice(-MAX_HISTORY);
      } else {
        const code = data && data.error;
        addError((data && data.message) || 'Something went wrong. Please try again.', !NO_RETRY.has(code));
      }
    } catch (e) {
      if (gen !== state.gen) return;
      typing.remove();
      addError(e && e.name === 'AbortError'
        ? 'The assistant took too long to answer. Please try again.'
        : "Couldn't reach the server. Check your connection and try again.", true);
    } finally {
      clearTimeout(killTimer);
      clearTimeout(slowTimer);
      if (gen === state.gen) {
        setBusy(false);
        refreshChrome();
      }
    }
  }

  function enabledProviders() {
    return ((state.status || {}).providers || []).filter((p) => p.enabled);
  }

  function currentProvider() {
    const list = enabledProviders();
    return list.find((p) => p.id === state.provider)
      || list.find((p) => p.id === (state.status || {}).default)
      || list[0] || null;
  }

  function updateProviderNote() {
    const cur = currentProvider();
    if (!cur) return;
    providerName.textContent = cur.label + (cur.id === 'openrouter' ? ' and the AI host it routes to' : '');
    // With a selector visible the model is already in the option label.
    modelNote.textContent = providerEl.hidden ? 'Read-only · ' + shortModel(cur.model) : 'Read-only';
  }

  function applyStatus() {
    const st = state.status || {};
    const list = enabledProviders();
    const enabled = st.enabled !== false && list.length > 0;
    setupEl.hidden = enabled;
    formEl.hidden = !enabled;
    logEl.hidden = !enabled;
    providerEl.hidden = !enabled || list.length < 2;
    if (!enabled) {
      modelNote.textContent = 'Not configured';
      providerName.textContent = 'the AI provider';
      return;
    }
    const cur = currentProvider();
    state.provider = cur.id;
    providerEl.textContent = '';
    list.forEach((p) => {
      const opt = document.createElement('option');
      opt.value = p.id;
      opt.textContent = p.label + ' · ' + shortModel(p.model);
      providerEl.appendChild(opt);
    });
    providerEl.value = cur.id;
    updateProviderNote();
  }

  async function onShow() {
    showWelcome();
    if (state.status) { inputEl.focus({ preventScroll: true }); return; }
    const gen = state.gen;
    try {
      const st = await apiFetch('/api/chat/status');
      if (gen !== state.gen) return;
      if (st && st.ok) { state.status = st; applyStatus(); }
    } catch (e) { /* apiFetch already told the user; the form still works and /api/chat will explain */ }
    if (gen === state.gen && (!state.status || state.status.enabled !== false)) inputEl.focus({ preventScroll: true });
  }

  function newChat() {
    state.gen++;
    if (state.controller) state.controller.abort();
    state.controller = null;
    state.history = [];
    state.lastQuestion = '';
    setBusy(false);
    logEl.innerHTML = '';
    showWelcome();
    refreshChrome();
    inputEl.focus({ preventScroll: true });
  }

  function reset() {
    state.gen++;
    if (state.controller) state.controller.abort();
    state.controller = null;
    state.history = [];
    state.status = null;
    state.lastQuestion = '';
    setBusy(false);
    logEl.innerHTML = '';
    inputEl.value = '';
    autosize();
    setupEl.hidden = true;
    formEl.hidden = false;
    logEl.hidden = false;
    modelNote.textContent = 'Read-only';
    providerName.textContent = 'the AI provider';
    providerEl.hidden = true;
    providerEl.textContent = '';
    state.provider = null;
    newBtn.hidden = true;
  }

  // ---------------------------------------------------------------- wiring

  formEl.addEventListener('submit', (e) => {
    e.preventDefault();
    const text = inputEl.value;
    if (!text.trim() || state.busy) return;
    inputEl.value = '';
    autosize();
    send(text, false);
  });

  inputEl.addEventListener('input', autosize);
  inputEl.addEventListener('keydown', (e) => {
    // Enter sends, Shift+Enter adds a line. isComposing/229 covers Bengali
    // and other IME users confirming a word with Enter — that must not send.
    if (e.key === 'Enter' && !e.shiftKey && !e.isComposing && e.keyCode !== 229) {
      e.preventDefault();
      formEl.requestSubmit ? formEl.requestSubmit() : formEl.dispatchEvent(new Event('submit', { cancelable: true }));
    }
  });

  logEl.addEventListener('click', (e) => {
    const chip = e.target.closest('.chat-chip');
    if (chip) { haptic(10); send(chip.dataset.q, false); return; }
    const retry = e.target.closest('.chat-retry');
    if (retry) {
      const row = retry.closest('.chat-msg');
      if (row) row.remove();
      send(state.lastQuestion, true);
    }
  });

  newBtn.addEventListener('click', () => { haptic(10); newChat(); });

  providerEl.addEventListener('change', () => {
    state.provider = providerEl.value;
    updateProviderNote();
    haptic(10);
  });

  window.mtChat = { onShow, reset };
})();
