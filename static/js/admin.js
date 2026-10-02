/* admin.js — MealTrack security console
   Zero-trust notes:
   - Uses the SAME session-validation path as the main app (auth.py),
     but every admin API call requires the session to carry is_admin=1,
     checked server-side per request — not cached client-side as a role.
   - Admin session is granted step-up immediately on admin login, since
     entering the admin PIN already proves elevated intent.
*/

(() => {
  const state = {
    token: sessionStorage.getItem('mt_admin_token') || null,
    expiresAt: Number(sessionStorage.getItem('mt_admin_expires_at') || 0),
    budgets: [],
    notifications: [],
  };

  const $ = (sel) => document.querySelector(sel);
  const $$ = (sel) => Array.from(document.querySelectorAll(sel));

  const haptic = (pattern) => { if (window.mtHaptic) window.mtHaptic(pattern); };

  const gate = $('#gate');
  const app = $('#app');
  const gateError = $('#gateError');
  const pinDots = $('#pinDots');
  const toast = $('#toast');

  function showToast(msg, isError = false) {
    toast.textContent = msg;
    toast.classList.toggle('error', isError);
    toast.classList.add('show');
    haptic(isError ? [12, 40, 12] : 10);
    setTimeout(() => toast.classList.remove('show'), 2600);
  }

  function renderPinDots(buffer, dotsEl, errorState = false) {
    const dots = dotsEl.querySelectorAll('.pin-dot');
    dots.forEach((dot, i) => {
      dot.classList.toggle('filled', i < buffer.length);
      dot.classList.toggle('error', errorState);
    });
  }

  function shakeError(dotsEl, msgEl, message) {
    msgEl.textContent = message;
    renderPinDots('000000', dotsEl, true);
    setTimeout(() => renderPinDots('', dotsEl, false), 500);
  }

  async function submitAdminPin(pin) {
    try {
      const res = await fetch('/api/auth/admin-login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ pin }),
      });
      const data = await res.json();
      if (data.ok) {
        state.token = data.token;
        state.expiresAt = Date.now() + data.expires_in_min * 60 * 1000;
        sessionStorage.setItem('mt_admin_token', state.token);
        sessionStorage.setItem('mt_admin_expires_at', String(state.expiresAt));
        enterApp();
      } else if (res.status === 429) {
        shakeError(pinDots, gateError, data.message || 'Too many attempts. Try again shortly.');
      } else if (data.error === 'invalid_admin_pin') {
        shakeError(pinDots, gateError, 'Incorrect admin PIN.');
      } else {
        // A 500 (e.g. Mongo/connection failure) is not "wrong PIN" — see
        // the matching fix in app.js's submitPin for the full rationale.
        shakeError(pinDots, gateError, data.message || 'Server error — check your connection and try again.');
      }
    } catch (e) {
      shakeError(pinDots, gateError, 'Connection error. Try again.');
    }
  }

  /*
   * Bug fix: previously this had a separate keydown listener that filtered
   * for digit/Backspace keys and then did nothing with them — physical
   * keyboard PIN entry silently didn't work on the admin console at all
   * (only mouse clicks on the on-screen keypad did anything). wireKeypad
   * now owns a single buffer for both input methods, gated by isActive()
   * so it only responds while the gate is actually showing. See app.js's
   * wireKeypad for the fuller version of this fix (it also unifies the
   * step-up modal's keypad, which this file doesn't have).
   */
  function wireKeypad(keypadEl, dotsEl, maxLen, onComplete, isActive, hiddenInputEl) {
    let buffer = '';
    function update() {
      renderPinDots(buffer, dotsEl);
      // Bug fix: the hidden #pinInput exists purely to summon a phone's
      // numeric keyboard on focus, but nothing ever read back what was
      // typed into it — see the matching fix in app.js's wireKeypad for
      // the full writeup. Mirroring its value to the buffer (and back,
      // via the 'input' listener below) makes real keyboard input work.
      if (hiddenInputEl) hiddenInputEl.value = buffer;
    }
    function push(digit) {
      if (buffer.length >= maxLen) return;
      buffer += digit;
      update();
      if (buffer.length === maxLen) {
        const pin = buffer;
        buffer = '';
        update();
        onComplete(pin);
      }
    }
    function backspace() { buffer = buffer.slice(0, -1); update(); }
    function clear() { buffer = ''; update(); }

    keypadEl.addEventListener('click', (e) => {
      const btn = e.target.closest('button');
      if (!btn) return;
      haptic(8);
      if (btn.dataset.key !== undefined) push(btn.dataset.key);
      else if (btn.dataset.action === 'clear') clear();
      else if (btn.dataset.action === 'back') backspace();
    });

    document.addEventListener('keydown', (e) => {
      if (isActive && !isActive()) return;
      if (/^[0-9]$/.test(e.key)) push(e.key);
      else if (e.key === 'Backspace') backspace();
      else if (e.key === 'Escape') clear();
    });

    if (hiddenInputEl) {
      hiddenInputEl.addEventListener('input', () => {
        const digits = hiddenInputEl.value.replace(/[^0-9]/g, '').slice(0, maxLen);
        buffer = digits;
        if (hiddenInputEl.value !== digits) hiddenInputEl.value = digits;
        renderPinDots(buffer, dotsEl);
        if (buffer.length === maxLen) {
          const pin = buffer;
          buffer = '';
          hiddenInputEl.value = '';
          onComplete(pin);
        }
      });
    }

    return {
      reset: clear,
      focusHidden: () => { if (hiddenInputEl) hiddenInputEl.focus(); },
    };
  }

  const mainKeypadCtl = wireKeypad($('#keypad'), pinDots, 6, (pin) => {
    gateError.textContent = '';
    submitAdminPin(pin);
  }, () => gate.style.display !== 'none', $('#pinInput'));

  // ---------------- Session lifecycle ----------------

  function enterApp() {
    gate.style.display = 'none';
    app.classList.add('active');
    startSessionTimer();
    loadAll();
  }

  function returnToGate(message) {
    app.classList.remove('active');
    gate.style.display = 'flex';
    state.token = null;
    sessionStorage.removeItem('mt_admin_token');
    sessionStorage.removeItem('mt_admin_expires_at');
    if (message) gateError.textContent = message;
    // Bug fix: the notification panel is positioned relative to the
    // header, which is hidden once the app is locked — if it was open
    // when the session ended, it would otherwise float disconnected
    // over the gate. See the matching fix in app.js's returnToGate.
    const notifPanelEl = $('#notifPanel');
    if (notifPanelEl && !notifPanelEl.hidden) {
      notifPanelEl.hidden = true;
      $('#notifBell').setAttribute('aria-expanded', 'false');
    }
    try { mainKeypadCtl.focusHidden(); } catch (e) {}
  }

  let timerInterval = null;
  function startSessionTimer() {
    const timerEl = $('#sessionTimer');
    clearInterval(timerInterval);
    timerInterval = setInterval(() => {
      const remainingMs = state.expiresAt - Date.now();
      if (remainingMs <= 0) {
        clearInterval(timerInterval);
        returnToGate('Session expired. Enter admin PIN again.');
        return;
      }
      const mins = Math.floor(remainingMs / 60000);
      const secs = Math.floor((remainingMs % 60000) / 1000);
      timerEl.textContent = `${String(mins).padStart(2, '0')}:${String(secs).padStart(2, '0')}`;
      timerEl.classList.toggle('warn', remainingMs < 120000);
    }, 1000);
  }

  $('#logoutBtn').addEventListener('click', async () => {
    try {
      await fetch('/api/auth/logout', { method: 'POST', headers: { 'X-Session-Token': state.token } });
    } catch (e) {}
    returnToGate();
  });

  async function rawFetch(url, options = {}) {
    const headers = Object.assign({ 'X-Session-Token': state.token }, options.headers || {});
    const res = await fetch(url, Object.assign({}, options, { headers }));
    if (res.status === 401) {
      returnToGate('Session expired or not authorized.');
      throw new Error('unauthorized');
    }
    let data;
    try {
      data = await res.json();
    } catch (e) {
      showToast(`Server returned an unexpected response (HTTP ${res.status}).`, true);
      throw e;
    }
    return { res, data };
  }

  /*
   * Admin write routes (currently just Settings) require the same
   * step-up re-check as the main ledger's add/edit/delete. admin.html
   * has no step-up modal of its own — admin-login already grants an
   * initial step-up (see app.py's admin_login), but it still expires
   * after auth.STEP_UP_MINUTES. Rather than duplicate the full PIN-pad
   * modal here, apiFetch prompts with a plain browser prompt() for the
   * PIN and retries once. This keeps parity with the main app's
   * "re-verify before sensitive writes" rule without a second modal
   * implementation to maintain.
   */
  async function stepUpAndRetry(url, options) {
    const pin = window.prompt('Re-enter your admin PIN to confirm this change:');
    if (!pin) return { ok: false, error: 'step_up_cancelled' };
    try {
      const stepRes = await fetch('/api/auth/step-up', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Session-Token': state.token },
        body: JSON.stringify({ pin }),
      });
      const stepData = await stepRes.json();
      if (!stepData.ok) {
        showToast(stepData.message || 'Incorrect PIN.', true);
        return { ok: false, error: 'invalid_pin' };
      }
    } catch (e) {
      showToast('Connection error during PIN check.', true);
      return { ok: false, error: 'request_failed' };
    }
    try {
      const { data } = await rawFetch(url, options);
      return data;
    } catch (e) {
      return { ok: false, error: 'request_failed' };
    }
  }

  async function apiFetch(url, options = {}) {
    const { res, data } = await rawFetch(url, options);
    if (res.status === 403 && data && data.code === 'step_up_required') {
      return stepUpAndRetry(url, options);
    }
    if (!res.ok && data && data.ok === undefined) {
      showToast(data.error || `Request failed (HTTP ${res.status}).`, true);
    }
    return data;
  }

  // ---------------- Tabs ----------------

  $$('.tab').forEach((tab) => {
    tab.addEventListener('click', () => {
      if (tab.classList.contains('active')) return;
      haptic(10);
      $$('.tab').forEach((t) => t.classList.remove('active'));
      $$('.view').forEach((v) => v.classList.remove('active'));
      tab.classList.add('active');
      $(`#view-${tab.dataset.view}`).classList.add('active');
      if (tab.dataset.view === 'reports') loadReport();
      if (tab.dataset.view === 'ai-usage') loadTokenUsage();
    });
  });

  // ---------------- Data loading ----------------

  // Upgraded for consistency/defense-in-depth with app.js's fix — this
  // file doesn't currently build any attribute values from user text, so
  // it wasn't exploitable here, but this keeps all three front-end files
  // sharing one safe implementation instead of the div/innerHTML trick
  // (which only escapes &, <, > — not quotes).
  function escapeHtml(str) {
    return String(str == null ? '' : str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  async function loadAll() {
    await Promise.all([loadSummary(), loadAccessLogs(), loadAuditLogs(), loadSessions(), loadBudgets()]);
  }

  async function loadSummary() {
    try {
      const data = await apiFetch('/api/admin/summary');
      if (!data.ok) return;
      renderStats(data);
      renderMealChart(data.meal_totals);
      renderExpenseChart(data.expense_totals);
      renderTrendChart(data.meals_by_date, data.expenses_by_date);
      renderExpenseDayChart(data.expenses_by_date_and_buyer);
      renderBalances(data.balances);
      if (data.notifications) { state.notifications = data.notifications; renderNotifications(); }
    } catch (e) {}
  }

  // ---------------- Notifications ----------------

  function renderNotifications(animateBadge) {
    const bell = $('#notifBell');
    const badge = $('#notifBadge');
    const list = $('#notifList');
    if (!bell) return;
    const count = state.notifications.length;
    const hasCritical = state.notifications.some((n) => n.severity === 'critical');

    bell.classList.toggle('has-alerts', hasCritical);
    if (count > 0) {
      badge.hidden = false;
      badge.textContent = count > 9 ? '9+' : String(count);
      if (animateBadge) { badge.classList.remove('pulse'); void badge.offsetWidth; badge.classList.add('pulse'); }
    } else {
      badge.hidden = true;
    }

    if (count === 0) {
      list.innerHTML = '<p class="empty-state">No notifications.</p>';
      return;
    }
    list.innerHTML = state.notifications.map((n) => `
      <div class="notif-item ${n.severity}">
        <span class="notif-dot"></span>
        <span class="notif-item-text">${escapeHtml(n.message)}</span>
      </div>
    `).join('');
  }

  const notifBell = $('#notifBell');
  const notifPanel = $('#notifPanel');
  if (notifBell) {
    notifBell.addEventListener('click', (e) => {
      e.stopPropagation();
      haptic(10);
      const willOpen = notifPanel.hidden;
      notifPanel.hidden = !willOpen;
      notifBell.setAttribute('aria-expanded', String(willOpen));
    });
    document.addEventListener('click', (e) => {
      if (!notifPanel.hidden && !notifPanel.contains(e.target) && e.target !== notifBell) {
        notifPanel.hidden = true;
        notifBell.setAttribute('aria-expanded', 'false');
      }
    });
  }

  // ---------------- Budgets ----------------

  async function loadBudgets() {
    try {
      const data = await apiFetch('/api/budgets');
      if (!data.ok) return;
      state.budgets = data.budgets;
      await refreshBudgetSpend();
    } catch (e) {}
  }

  let budgetMonthSpend = {};

  async function refreshBudgetSpend() {
    const today = new Date().toISOString().slice(0, 10);
    const data = await apiFetch(`/api/reports?period=monthly&date=${today}`);
    if (!data.ok) return;
    const spend = {};
    (data.expenses || []).forEach((x) => {
      spend[x.buyer_name] = (spend[x.buyer_name] || 0) + x.amount;
    });
    budgetMonthSpend = spend;
    renderBudgets();
  }

  function renderBudgets() {
    const list = $('#budgetsList');
    if (!list) return;
    if (state.budgets.length === 0) {
      list.innerHTML = '<p class="empty-state">No budgets set. Set one to get warnings before someone overspends.</p>';
      return;
    }
    list.innerHTML = state.budgets.map((b) => {
      const spent = budgetMonthSpend[b.person_name] || 0;
      const ratio = b.monthly_cap > 0 ? spent / b.monthly_cap : 0;
      const pct = Math.min(ratio, 1) * 100;
      const fillClass = ratio >= 1 ? 'over' : ratio >= 0.8 ? 'warn' : '';
      return `
        <div class="budget-row">
          <div class="budget-row-head">
            <span class="budget-row-name">${escapeHtml(b.person_name)}</span>
            <span class="budget-row-figures">
              ${spent.toFixed(2)} / ${b.monthly_cap.toFixed(2)}
              <button type="button" class="budget-row-remove" data-action="remove-budget" data-person="${escapeHtml(b.person_name)}" title="Remove budget">✕</button>
            </span>
          </div>
          <div class="budget-track"><div class="budget-fill ${fillClass}" style="width:${pct}%"></div></div>
        </div>`;
    }).join('');
  }

  const budgetsListEl = $('#budgetsList');
  if (budgetsListEl) {
    budgetsListEl.addEventListener('click', async (e) => {
      const btn = e.target.closest('button[data-action="remove-budget"]');
      if (!btn) return;
      const person = btn.dataset.person;
      const data = await apiFetch(`/api/budgets/${encodeURIComponent(person)}`, { method: 'DELETE' });
      if (data.ok) { showToast('Budget removed'); loadBudgets(); }
      else showToast(data.error || 'Failed to remove budget', true);
    });
  }

  const budgetAddBtn = $('#budgetAddBtn');
  if (budgetAddBtn) {
    budgetAddBtn.addEventListener('click', () => {
      haptic(10);
      $('#budgetPerson').value = '';
      $('#budgetCap').value = '';
      $('#budgetModalError').textContent = '';
      $('#budgetModal').classList.add('active');
      $('#budgetPerson').focus();
    });
  }
  const budgetCancelBtn = $('#budgetCancel');
  if (budgetCancelBtn) {
    budgetCancelBtn.addEventListener('click', () => $('#budgetModal').classList.remove('active'));
  }
  const budgetSaveBtn = $('#budgetSave');
  if (budgetSaveBtn) {
    budgetSaveBtn.addEventListener('click', async () => {
      const person = $('#budgetPerson').value.trim();
      const cap = Number($('#budgetCap').value);
      const errEl = $('#budgetModalError');
      if (!person) { errEl.textContent = 'Enter a person name.'; return; }
      if (!Number.isFinite(cap) || cap < 0) { errEl.textContent = 'Enter a valid amount.'; return; }
      errEl.textContent = '';
      // No requireStepUp wrapper here (unlike app.js) — admin's apiFetch
      // already transparently prompts for step-up and retries on a 403
      // step_up_required response (see stepUpAndRetry above), so a plain
      // call is enough and stays consistent with every other admin
      // mutation in this file.
      const data = await apiFetch(`/api/budgets/${encodeURIComponent(person)}`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ monthly_cap: cap }),
      });
      if (data.ok) {
        showToast('Budget saved');
        $('#budgetModal').classList.remove('active');
        loadBudgets();
      } else {
        errEl.textContent = data.error || 'Failed to save budget.';
      }
    });
  }

  function renderStats(data) {
    const grid = $('#statGrid');
    grid.innerHTML = `
      <div class="stat-card">
        <div class="stat-label">Total Meal Points</div>
        <div class="stat-value">${data.total_points}</div>
        <div class="stat-sub">across ${data.meal_totals.length} people</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">Total Expenses</div>
        <div class="stat-value">${data.total_amount.toFixed(2)}</div>
        <div class="stat-sub">across ${data.expense_totals.length} buyers</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">Cost per Point</div>
        <div class="stat-value">${data.rate_per_point.toFixed(2)}</div>
        <div class="stat-sub">total spend ÷ total points</div>
      </div>
    `;
  }

  function renderMealChart(totals, targetSel = '#mealChart') {
    const el = $(targetSel);
    if (!totals.length) { el.innerHTML = '<p class="empty-state">No meal data yet.</p>'; return; }
    const max = Math.max(...totals.map((t) => t.total_points)) || 1;
    el.innerHTML = totals.map((t) => `
      <div class="bar-row">
        <div class="bar-name">${escapeHtml(t.person_name)}</div>
        <div class="bar-track"><div class="bar-fill" style="width:${(t.total_points / max) * 100}%"></div></div>
        <div class="bar-value">${t.total_points} pts</div>
      </div>
    `).join('');
  }

  function renderExpenseChart(totals, targetSel = '#expenseChart') {
    const el = $(targetSel);
    if (!totals.length) { el.innerHTML = '<p class="empty-state">No expense data yet.</p>'; return; }
    const max = Math.max(...totals.map((t) => t.total_spent)) || 1;
    el.innerHTML = totals.map((t) => `
      <div class="bar-row">
        <div class="bar-name">${escapeHtml(t.buyer_name)}</div>
        <div class="bar-track"><div class="bar-fill" style="width:${(t.total_spent / max) * 100}%"></div></div>
        <div class="bar-value">${t.total_spent.toFixed(2)}</div>
      </div>
    `).join('');
  }

  // ---------------- Trend chart (inline SVG, no external chart library) ----------------

  function renderTrendChart(mealsByDate, expensesByDate) {
    const el = $('#trendChart');
    const dateSet = new Set([...mealsByDate.map(d => d.entry_date), ...expensesByDate.map(d => d.entry_date)]);
    const dates = Array.from(dateSet).sort();
    if (dates.length < 2) {
      el.innerHTML = '<p class="empty-state">Need at least two days of data to chart a trend.</p>';
      return;
    }
    const mealMap = Object.fromEntries(mealsByDate.map(d => [d.entry_date, d.points]));
    const expMap = Object.fromEntries(expensesByDate.map(d => [d.entry_date, d.amount]));
    const mealSeries = dates.map(d => mealMap[d] || 0);
    const expSeries = dates.map(d => expMap[d] || 0);

    const W = 640, H = 200, padL = 34, padR = 12, padT = 14, padB = 24;
    const plotW = W - padL - padR, plotH = H - padT - padB;
    const maxMeal = Math.max(...mealSeries, 1);
    const maxExp = Math.max(...expSeries, 1);

    const x = (i) => padL + (dates.length === 1 ? 0 : (i / (dates.length - 1)) * plotW);
    const yFor = (max) => (v) => padT + plotH - (v / max) * plotH;

    const buildPath = (series, max) => {
      const yf = yFor(max);
      return series.map((v, i) => `${i === 0 ? 'M' : 'L'} ${x(i).toFixed(1)} ${yf(v).toFixed(1)}`).join(' ');
    };
    const buildArea = (series, max) => {
      const yf = yFor(max);
      const top = series.map((v, i) => `${i === 0 ? 'M' : 'L'} ${x(i).toFixed(1)} ${yf(v).toFixed(1)}`).join(' ');
      return `${top} L ${x(series.length - 1).toFixed(1)} ${(padT + plotH).toFixed(1)} L ${x(0).toFixed(1)} ${(padT + plotH).toFixed(1)} Z`;
    };

    const gridLines = [0, 0.5, 1].map(f => {
      const y = padT + plotH * f;
      return `<line class="grid-line" x1="${padL}" y1="${y}" x2="${W - padR}" y2="${y}" />`;
    }).join('');

    const mealDots = mealSeries.map((v, i) => `<circle class="trend-dot meals" stroke="var(--ember)" cx="${x(i).toFixed(1)}" cy="${yFor(maxMeal)(v).toFixed(1)}" r="3"><title>${escapeHtml(dates[i])}: ${v} pts</title></circle>`).join('');
    const expDots = expSeries.map((v, i) => `<circle class="trend-dot expenses" stroke="var(--rust-bright)" cx="${x(i).toFixed(1)}" cy="${yFor(maxExp)(v).toFixed(1)}" r="3"><title>${escapeHtml(dates[i])}: ${v.toFixed(2)}</title></circle>`).join('');

    const firstLabel = dates[0];
    const lastLabel = dates[dates.length - 1];

    el.innerHTML = `
      <svg class="trend-svg" viewBox="0 0 ${W} ${H}" preserveAspectRatio="none">
        ${gridLines}
        <path class="trend-area meals" d="${buildArea(mealSeries, maxMeal)}" fill="var(--ember)" />
        <path class="trend-area expenses" d="${buildArea(expSeries, maxExp)}" fill="var(--rust-bright)" />
        <path class="trend-line meals" d="${buildPath(mealSeries, maxMeal)}" />
        <path class="trend-line expenses" d="${buildPath(expSeries, maxExp)}" />
        ${mealDots}
        ${expDots}
        <text x="${padL}" y="${H - 4}" font-size="10" fill="var(--ink-500)" font-family="var(--font-mono)">${escapeHtml(firstLabel)}</text>
        <text x="${W - padR}" y="${H - 4}" font-size="10" fill="var(--ink-500)" font-family="var(--font-mono)" text-anchor="end">${escapeHtml(lastLabel)}</text>
      </svg>
      <div class="trend-legend">
        <span><i class="swatch meals"></i> Meal points / day</span>
        <span><i class="swatch expenses"></i> Expenses / day</span>
      </div>
    `;
  }

  // ---------------- Expenses by day, by buyer (stacked bar, inline SVG) ----------------

  const CHART_PALETTE = ['#d9a552', '#a4432c', '#4c7a4f', '#7a9ec2', '#b06fae', '#c2895a', '#6f9e8c', '#c25a6f'];

  function renderExpenseDayChart(rows) {
    const el = $('#expenseDayChart');
    if (!rows || !rows.length) {
      el.innerHTML = '<p class="empty-state">No expense data yet.</p>';
      return;
    }

    // Pivot the flat (date, buyer, amount) rows into { date -> { buyer -> amount } }
    // and collect the sorted list of dates + the sorted list of distinct buyers.
    const dates = [];
    const buyerSet = new Set();
    const byDate = {};
    rows.forEach((r) => {
      buyerSet.add(r.buyer_name);
      if (!byDate[r.entry_date]) { byDate[r.entry_date] = {}; dates.push(r.entry_date); }
      byDate[r.entry_date][r.buyer_name] = r.amount;
    });
    dates.sort();
    const buyers = Array.from(buyerSet).sort();
    const buyerColor = Object.fromEntries(buyers.map((b, i) => [b, CHART_PALETTE[i % CHART_PALETTE.length]]));

    const dayTotals = dates.map((d) => buyers.reduce((sum, b) => sum + (byDate[d][b] || 0), 0));
    const maxTotal = Math.max(...dayTotals, 1);

    const W = 680;
    const barW = Math.max(18, Math.min(48, Math.floor((W - 60) / dates.length) - 8));
    const gap = 10;
    const chartW = Math.max(W, dates.length * (barW + gap) + 60);
    const H = 260, padT = 16, padB = 34, padL = 46;
    const plotH = H - padT - padB;

    const gridLines = [0, 0.25, 0.5, 0.75, 1].map((f) => {
      const y = padT + plotH * (1 - f);
      const label = (maxTotal * f).toFixed(0);
      return `<line class="grid-line" x1="${padL}" y1="${y}" x2="${chartW - 10}" y2="${y}" />
              <text class="amount-axis-label" x="${padL - 6}" y="${y + 3}" text-anchor="end">${label}</text>`;
    }).join('');

    const bars = dates.map((d, i) => {
      const x = padL + 14 + i * (barW + gap);
      let yCursor = padT + plotH;
      const segments = buyers.map((b) => {
        const amt = byDate[d][b] || 0;
        if (amt <= 0) return '';
        const segH = (amt / maxTotal) * plotH;
        yCursor -= segH;
        return `<rect x="${x}" y="${yCursor.toFixed(1)}" width="${barW}" height="${segH.toFixed(1)}" fill="${buyerColor[b]}" rx="2">
                  <title>${escapeHtml(d)} — ${escapeHtml(b)}: ${amt.toFixed(2)}</title>
                </rect>`;
      }).join('');
      const dayTotal = dayTotals[i];
      const labelY = padT + plotH + 16;
      // Rotate date labels when there are many days, to avoid overlap.
      const shortLabel = d.slice(5); // MM-DD
      return `${segments}
              <text class="day-axis-label" x="${x + barW / 2}" y="${labelY}" text-anchor="middle">${escapeHtml(shortLabel)}</text>
              <text class="day-axis-label" x="${x + barW / 2}" y="${(padT + plotH - (dayTotal / maxTotal) * plotH - 6).toFixed(1)}" text-anchor="middle" fill="var(--ink-700)">${dayTotal.toFixed(0)}</text>`;
    }).join('');

    const legend = buyers.map((b) => `<span><i class="swatch" style="background:${buyerColor[b]}"></i>${escapeHtml(b)}</span>`).join('');

    el.innerHTML = `
      <div style="overflow-x:auto;">
        <svg class="expense-day-svg" viewBox="0 0 ${chartW} ${H}" style="min-width:${chartW}px;">
          ${gridLines}
          ${bars}
        </svg>
      </div>
      <div class="expense-day-legend">${legend}</div>
    `;
  }

  function renderBalances(balances, targetSel = '#balanceRows') {
    const tbody = $(targetSel);
    if (!balances.length) {
      tbody.innerHTML = '<tr><td colspan="5" class="empty-state">No data yet.</td></tr>';
      return;
    }
    tbody.innerHTML = balances.map((b) => {
      const pillClass = b.net > 0.001 ? 'pos' : b.net < -0.001 ? 'neg' : 'zero';
      const sign = b.net > 0 ? '+' : '';
      return `
        <tr>
          <td data-label="Person">${escapeHtml(b.name)}</td>
          <td class="num" data-label="Points">${b.points}</td>
          <td class="num" data-label="Spent">${b.spent.toFixed(2)}</td>
          <td class="num" data-label="Owed">${b.owed_for_meals.toFixed(2)}</td>
          <td data-label="Net"><span class="balance-pill ${pillClass}">${sign}${b.net.toFixed(2)}</span></td>
        </tr>
      `;
    }).join('');
  }

  const eventStyle = (event) => {
    if (event.includes('fail') || event === 'session_reject') return 'fail';
    if (event.includes('success')) return 'ok';
    if (event === 'session_expired') return 'warn';
    return 'neutral';
  };

  // ---------------- Reports (daily / weekly / monthly) ----------------

  const reportState = { period: 'daily', anchorDate: todayStr() };
  let lastReportData = null;

  function todayStr() {
    const d = new Date();
    const pad = (n) => String(n).padStart(2, '0');
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
  }

  function shiftDateStr(dateStr, days) {
    const [y, m, d] = dateStr.split('-').map(Number);
    const dt = new Date(Date.UTC(y, m - 1, d));
    dt.setUTCDate(dt.getUTCDate() + days);
    const pad = (n) => String(n).padStart(2, '0');
    return `${dt.getUTCFullYear()}-${pad(dt.getUTCMonth() + 1)}-${pad(dt.getUTCDate())}`;
  }

  async function loadReport() {
    try {
      const data = await apiFetch(`/api/reports?period=${reportState.period}&date=${reportState.anchorDate}`);
      if (!data.ok) return;
      lastReportData = data;
      renderReport(data);
    } catch (e) {}
  }

  function renderReport(data) {
    $('#reportLabel').textContent = data.label;
    $$('.report-period-btn').forEach((b) => b.classList.toggle('active', b.dataset.period === data.period));

    $('#reportStatGrid').innerHTML = `
      <div class="stat-card">
        <div class="stat-label">Meal Points</div>
        <div class="stat-value">${data.total_points}</div>
        <div class="stat-sub">across ${data.meal_totals.length} people</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">Total Expenses</div>
        <div class="stat-value">${data.total_amount.toFixed(2)}</div>
        <div class="stat-sub">across ${data.expense_totals.length} buyers</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">Cost per Point</div>
        <div class="stat-value">${data.rate_per_point.toFixed(2)}</div>
        <div class="stat-sub">${escapeHtml(data.start_date)} → ${escapeHtml(data.end_date)}</div>
      </div>
    `;

    renderMealChart(data.meal_totals, '#reportMealChart');
    renderExpenseChart(data.expense_totals, '#reportExpenseChart');
    renderBalances(data.balances, '#reportBalanceRows');
  }

  $$('.report-period-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      reportState.period = btn.dataset.period;
      loadReport();
    });
  });
  $('#reportPrev').addEventListener('click', () => {
    reportState.anchorDate = shiftDateStr(lastReportData ? lastReportData.start_date : reportState.anchorDate, -1);
    loadReport();
  });
  $('#reportNext').addEventListener('click', () => {
    reportState.anchorDate = shiftDateStr(lastReportData ? lastReportData.end_date : reportState.anchorDate, 1);
    loadReport();
  });
  $('#reportToday').addEventListener('click', () => {
    reportState.anchorDate = todayStr();
    loadReport();
  });
  $('#reportPrint').addEventListener('click', () => window.print());
  $('#reportExport').addEventListener('click', () => exportReportCsv());
  $('#reportBazarPdf').addEventListener('click', () => printBazarReport());

  function csvSafe(value) {
    let s = String(value == null ? '' : value);
    if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
    if (/[",\n\r]/.test(s)) s = '"' + s.replace(/"/g, '""') + '"';
    return s;
  }

  function exportReportCsv() {
    if (!lastReportData) return;
    const d = lastReportData;
    const lines = [
      `MealTrack admin report,${csvSafe(d.label)}`,
      `Period,${csvSafe(d.period)}`,
      `Range,${csvSafe(d.start_date)} to ${csvSafe(d.end_date)}`,
      '',
      'Meals',
      'Date,Person,Points',
      ...d.meals.map((m) => `${csvSafe(m.entry_date)},${csvSafe(m.person_name)},${csvSafe(m.points)}`),
      '',
      'Expenses',
      'Date,Item,Amount,Buyer',
      ...d.expenses.map((x) => `${csvSafe(x.entry_date)},${csvSafe(x.item_name)},${csvSafe(x.amount.toFixed(2))},${csvSafe(x.buyer_name)}`),
      '',
      `Total meal points,${d.total_points}`,
      `Total expenses,${d.total_amount.toFixed(2)}`,
      `Cost per point,${d.rate_per_point.toFixed(2)}`,
    ];
    const blob = new Blob([lines.join('\r\n')], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `mealtrack-admin-${d.period}-${d.anchor_date}.csv`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  }

  async function loadAccessLogs() {
    try {
      const data = await apiFetch('/api/admin/access-logs?limit=300');
      if (!data.ok) return;
      const list = $('#accessLogList');
      if (!data.logs.length) { list.innerHTML = '<p class="empty-state">No access events yet.</p>'; return; }
      list.innerHTML = data.logs.map((log) => `
        <div class="log-row">
          <span style="font-family:var(--font-mono);font-size:11.5px;color:var(--ink-700);">${escapeHtml(log.ts)}</span>
          <span class="event-tag ${eventStyle(log.event)}">${escapeHtml(log.event)}</span>
          <span class="device-hash">${escapeHtml(log.device_hash)}</span>
          <span style="font-family:var(--font-mono);font-size:11px;color:var(--ink-700);text-align:right;">${escapeHtml(log.ip_address || '')}</span>
        </div>
      `).join('');
    } catch (e) {}
  }

  async function loadAuditLogs() {
    try {
      const data = await apiFetch('/api/admin/audit-logs?limit=300');
      if (!data.ok) return;
      const list = $('#auditLogList');
      if (!data.logs.length) { list.innerHTML = '<p class="empty-state">No edits or deletes yet.</p>'; return; }
      list.innerHTML = data.logs.map((log) => {
        const actionClass = log.action === 'delete' ? 'fail' : log.action === 'update' ? 'warn' : 'ok';
        let diff = '';
        if (log.action === 'create') {
          diff = `<span class="diff-after">${escapeHtml(log.after_data)}</span>`;
        } else if (log.action === 'delete') {
          diff = `<span class="diff-before">${escapeHtml(log.before_data)}</span>`;
        } else {
          diff = `<span class="diff-before">${escapeHtml(log.before_data)}</span> → <span class="diff-after">${escapeHtml(log.after_data)}</span>`;
        }
        return `
          <div class="log-row audit-row">
            <span style="font-family:var(--font-mono);font-size:11.5px;color:var(--ink-700);">${escapeHtml(log.ts)}</span>
            <span class="event-tag ${actionClass}">${escapeHtml(log.action)}</span>
            <span style="font-size:12px;font-weight:600;">${escapeHtml(log.entity_type)} #${escapeHtml(String(log.entity_id))}</span>
            <span class="diff-view">${diff}</span>
            <span style="font-size:12px;color:var(--ink-700);text-align:right;" title="Self-reported name - not verified. Session ref: ${escapeHtml(log.session_ref || 'n/a')}">${escapeHtml(log.actor_name || '')}<span style="opacity:.6;"> (self-reported)</span></span>
          </div>
        `;
      }).join('');
    } catch (e) {}
  }

  async function loadSessions() {
    try {
      const data = await apiFetch('/api/admin/sessions');
      if (!data.ok) return;
      const list = $('#sessionList');
      if (!data.sessions.length) { list.innerHTML = '<p class="empty-state">No sessions yet.</p>'; return; }
      list.innerHTML = data.sessions.map((s) => {
        const isExpired = new Date(s.expires_at.replace('Z','')) < new Date();
        const status = s.revoked ? 'fail' : isExpired ? 'neutral' : 'ok';
        const statusText = s.revoked ? 'revoked' : isExpired ? 'expired' : 'active';
        return `
          <div class="log-row">
            <span style="font-family:var(--font-mono);font-size:11.5px;color:var(--ink-700);">${escapeHtml(s.created_at)}</span>
            <span class="event-tag ${status}">${statusText}${s.is_admin ? ' · admin' : ''}</span>
            <span class="device-hash">${escapeHtml(s.token)}</span>
            <span style="font-family:var(--font-mono);font-size:11px;color:var(--ink-700);text-align:right;">${escapeHtml(s.device_hash)}</span>
          </div>
        `;
      }).join('');
    } catch (e) {}
  }

  // ---------------- AI Usage (token-usage ledger, admin-only) ----------------
  // Loaded lazily on tab click, same pattern as Reports — this data can grow
  // large over a household's lifetime and isn't needed until the admin
  // actually opens the tab. /api/admin/token-usage and its /log sibling both
  // 401 for a non-admin session server-side (see app.py), so there's no
  // client-side gating needed here beyond what apiFetch already does.

  async function loadTokenUsage() {
    try {
      const [summary, log] = await Promise.all([
        apiFetch('/api/admin/token-usage'),
        apiFetch('/api/admin/token-usage/log?limit=300'),
      ]);
      if (summary && summary.ok) {
        renderTokenStats(summary.totals, summary.by_device.length);
        renderTokenDeviceRows(summary.by_device);
      }
      if (log && log.ok) renderTokenUsageLog(log.logs);
    } catch (e) {}
  }

  function renderTokenStats(totals, deviceCount) {
    const grid = $('#tokenStatGrid');
    if (!grid) return;
    grid.innerHTML = `
      <div class="stat-card">
        <div class="stat-label">Total Tokens Used</div>
        <div class="stat-value">${totals.total_tokens.toLocaleString()}</div>
        <div class="stat-sub">across ${totals.request_count.toLocaleString()} AI request${totals.request_count === 1 ? '' : 's'}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">Prompt / Completion</div>
        <div class="stat-value" style="font-size:19px;">${totals.prompt_tokens.toLocaleString()} / ${totals.completion_tokens.toLocaleString()}</div>
        <div class="stat-sub">tokens sent to the model vs. generated by it</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">Devices Using the Assistant</div>
        <div class="stat-value">${deviceCount}</div>
        <div class="stat-sub">distinct device fingerprints, same as the Access Log</div>
      </div>
    `;
  }

  function renderTokenDeviceRows(rows) {
    const tbody = $('#tokenDeviceRows');
    if (!tbody) return;
    if (!rows.length) {
      tbody.innerHTML = '<tr><td colspan="7" class="empty-state">No AI requests yet.</td></tr>';
      return;
    }
    tbody.innerHTML = rows.map((r) => `
      <tr>
        <td data-label="Device"><span class="device-hash">${escapeHtml(r.device_hash)}</span></td>
        <td class="num" data-label="Requests">${r.request_count.toLocaleString()}</td>
        <td class="num" data-label="Prompt tokens">${r.prompt_tokens.toLocaleString()}</td>
        <td class="num" data-label="Completion tokens">${r.completion_tokens.toLocaleString()}</td>
        <td class="num" data-label="Total tokens"><strong>${r.total_tokens.toLocaleString()}</strong></td>
        <td data-label="Model(s)" style="font-family:var(--font-mono);font-size:11.5px;color:var(--ink-700);">${r.models.map(escapeHtml).join(', ') || '—'}</td>
        <td data-label="Last used" style="font-family:var(--font-mono);font-size:11.5px;color:var(--ink-700);">${escapeHtml(r.last_seen)}</td>
      </tr>
    `).join('');
  }

  function renderTokenUsageLog(logs) {
    const list = $('#tokenUsageLogList');
    if (!list) return;
    if (!logs.length) { list.innerHTML = '<p class="empty-state">No AI requests yet.</p>'; return; }
    list.innerHTML = logs.map((r) => `
      <div class="log-row audit-row">
        <span style="font-family:var(--font-mono);font-size:11.5px;color:var(--ink-700);">${escapeHtml(r.ts)}</span>
        <span class="event-tag neutral">${escapeHtml(r.provider || '-')}</span>
        <span style="font-size:12px;font-weight:600;">${escapeHtml(r.model || '-')}</span>
        <span class="diff-view">${escapeHtml(r.intent || '-')} · ${r.total_tokens.toLocaleString()} tokens (${r.prompt_tokens.toLocaleString()} in / ${r.completion_tokens.toLocaleString()} out)</span>
        <span class="device-hash" style="text-align:right;">${escapeHtml(r.device_hash)}</span>
      </div>
    `).join('');
  }

  // ---------------- Bazar & Meal Hisab report (Bengali, print-to-PDF) ----------------
  // Builds a self-contained HTML document that replicates a traditional
  // household "বাজার ও মিল হিসাব" (bazar & meal accounting) report — full
  // Bengali labels, per-member settlement, and the two detailed logs — then
  // opens it in a new tab and hands off to the browser's native
  // print-to-PDF (window.print()). Kept self-contained (own <style>, own
  // Google Fonts link for Noto Sans Bengali) so it never depends on / never
  // disturbs the app's own @media print rules used by the plain "Print"
  // button above.

  function fmtTaka(n) {
    const v = Math.round((n || 0) * 100) / 100;
    const opts = Number.isInteger(v)
      ? { maximumFractionDigits: 0 }
      : { minimumFractionDigits: 2, maximumFractionDigits: 2 };
    return '৳' + v.toLocaleString('en-US', opts);
  }

  // Greedy min-transaction settle-up: works for any number of members, and
  // reduces to the simple "A will give B" line for the common 2-person case.
  function computeSettlements(balances) {
    const creditors = balances.filter((b) => b.net > 0.004)
      .map((b) => ({ name: b.name, amt: b.net })).sort((a, b) => b.amt - a.amt);
    const debtors = balances.filter((b) => b.net < -0.004)
      .map((b) => ({ name: b.name, amt: -b.net })).sort((a, b) => b.amt - a.amt);
    const settlements = [];
    let i = 0, j = 0;
    while (i < debtors.length && j < creditors.length) {
      const pay = Math.min(debtors[i].amt, creditors[j].amt);
      settlements.push({ from: debtors[i].name, to: creditors[j].name, amount: pay });
      debtors[i].amt -= pay;
      creditors[j].amt -= pay;
      if (debtors[i].amt <= 0.004) i++;
      if (creditors[j].amt <= 0.004) j++;
    }
    return settlements;
  }

  function buildBazarReportHtml(data) {
    const meals = [...data.meals].sort((a, b) =>
      a.entry_date < b.entry_date ? -1 : a.entry_date > b.entry_date ? 1 : a.id - b.id);
    const expenses = [...data.expenses].sort((a, b) =>
      a.entry_date < b.entry_date ? -1 : a.entry_date > b.entry_date ? 1 : a.id - b.id);
    const people = data.meal_totals.map((m) => m.person_name);

    const byDate = new Map();
    meals.forEach((m) => {
      if (!byDate.has(m.entry_date)) byDate.set(m.entry_date, {});
      const row = byDate.get(m.entry_date);
      row[m.person_name] = (row[m.person_name] || 0) + m.points;
    });
    const dates = [...byDate.keys()].sort();

    const settlements = computeSettlements(data.balances);
    const settlementLines = settlements.length
      ? settlements.map((s) => `${escapeHtml(s.from)} ${escapeHtml(s.to)}-কে দেবে ${fmtTaka(s.amount)}`)
      : ['সব হিসাব মিটে গেছে'];

    const generatedOn = new Date().toLocaleDateString('en-GB', { day: '2-digit', month: 'long', year: 'numeric' });

    const memberRows = data.balances.map((b) => `
      <tr>
        <td>${escapeHtml(b.name)}</td>
        <td class="num">${b.points}</td>
        <td class="num">${fmtTaka(b.owed_for_meals)}</td>
        <td class="num">${fmtTaka(b.spent)}</td>
        <td class="num">${b.net >= 0 ? `পাবে ${fmtTaka(Math.abs(b.net))}` : `দেবে ${fmtTaka(Math.abs(b.net))}`}</td>
      </tr>`).join('');

    const expenseRows = expenses.map((x, idx) => `
      <tr>
        <td class="num">${idx + 1}</td>
        <td>${escapeHtml(x.entry_date)}</td>
        <td>${escapeHtml(x.item_name)}</td>
        <td class="num">${fmtTaka(x.amount)}</td>
        <td>${escapeHtml(x.buyer_name)}</td>
      </tr>`).join('');

    const dailyRows = dates.map((d, idx) => {
      const row = byDate.get(d);
      const total = people.reduce((s, p) => s + (row[p] || 0), 0);
      return `
      <tr>
        <td class="num">${idx + 1}</td>
        <td>${escapeHtml(d)}</td>
        ${people.map((p) => `<td class="num">${row[p] || 0}</td>`).join('')}
        <td class="num"><strong>${total}</strong></td>
      </tr>`;
    }).join('');

    const dailyTotalsPerPerson = people.map((p) => {
      const found = data.meal_totals.find((m) => m.person_name === p);
      return found ? found.total_points : 0;
    });

    return `<!DOCTYPE html>
<html lang="bn">
<head>
<meta charset="UTF-8">
<title>বাজার ও মিল হিসাব রিপোর্ট — ${escapeHtml(data.label)}</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Noto+Sans+Bengali:wght@400;500;600;700&display=swap" rel="stylesheet">
<style>
  * { box-sizing: border-box; }
  body {
    font-family: 'Noto Sans Bengali', 'Hind Siliguri', 'SolaimanLipi', Arial, sans-serif;
    color: #1c2620;
    background: #fbf6ec;
    margin: 0;
    padding: 30px 36px 40px;
    font-size: 13px;
    line-height: 1.55;
  }
  .sheet-top {
    height: 8px;
    margin: -30px -36px 26px;
    background: linear-gradient(90deg, #16342b 0%, #a4432c 52%, #d9a552 100%);
  }
  h1 {
    font-size: 21px; margin: 0 0 4px; text-align: center;
    color: #16342b; letter-spacing: 0.01em;
  }
  .sub { text-align: center; color: #6b6154; margin: 0 0 20px; font-size: 12.5px; }
  .summary { display: flex; justify-content: center; gap: 18px; margin: 0 0 24px; flex-wrap: wrap; }
  .summary div {
    text-align: center; border-radius: 10px; padding: 10px 20px; min-width: 138px;
    background: #ffffff; border: 1px solid #e4dcc8;
    border-top: 3px solid #d9a552;
    box-shadow: 0 2px 6px rgba(22,52,43,0.06);
  }
  .summary div.spend { border-top-color: #a4432c; }
  .summary div.meals { border-top-color: #16342b; }
  .summary .label { font-size: 11px; color: #8a7f6d; margin-bottom: 4px; letter-spacing: 0.02em; }
  .summary .value { font-size: 17px; font-weight: 700; color: #16342b; }
  h2 {
    font-size: 14.5px; margin: 28px 0 10px; padding: 6px 12px;
    color: #fbf6ec; background: #16342b; border-radius: 6px 6px 0 0;
    display: inline-block; min-width: 260px;
  }
  table { width: 100%; border-collapse: collapse; margin-bottom: 6px; background: #fff; }
  th, td { border: 1px solid #e4dcc8; padding: 6px 9px; font-size: 12px; text-align: left; }
  th {
    background: #eee3c8; color: #16342b; font-weight: 700;
    text-transform: uppercase; font-size: 10.5px; letter-spacing: 0.03em;
  }
  td.num, th.num { text-align: right; font-variant-numeric: tabular-nums; }
  tbody tr:nth-child(even) td { background: #faf5e8; }
  tfoot td { font-weight: 700; background: #eee3c8; color: #16342b; }
  .settlement {
    text-align: center; font-weight: 700; font-size: 13.5px; margin: 12px 0 26px;
    background: #fdeee7; border: 1px solid #edc7b6; border-radius: 10px;
    padding: 12px 16px; color: #7a2f1d;
  }
  .settlement > div:first-child { color: #16342b; text-transform: uppercase; font-size: 11px; letter-spacing: 0.04em; margin-bottom: 6px; }
  .settlement div { margin: 2px 0; }
  footer {
    margin-top: 30px; padding-top: 12px; border-top: 2px solid #eee3c8;
    font-size: 10.5px; color: #8a7f6d;
  }
  @media print {
    body { background: #fff; margin: 0; padding: 8mm 12mm 12mm; }
    .sheet-top { margin: -8mm -12mm 20px; }
    h2 { break-after: avoid; -webkit-print-color-adjust: exact; print-color-adjust: exact; }
    tr { break-inside: avoid; }
    * { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
  }
</style>
</head>
<body>
  <div class="sheet-top"></div>
  <h1>বাজার ও মিল হিসাব রিপোর্ট</h1>
  <p class="sub">${escapeHtml(data.label)} • তৈরি হয়েছে: ${generatedOn}</p>

  <div class="summary">
    <div class="spend"><div class="label">মোট বাজার খরচ</div><div class="value">${fmtTaka(data.total_amount)}</div></div>
    <div class="meals"><div class="label">মোট মিল সংখ্যা</div><div class="value">${data.total_points}</div></div>
    <div><div class="label">মিলরেট (প্রতি মিল)</div><div class="value">${fmtTaka(data.rate_per_point)}</div></div>
  </div>

  <h2>ব্যক্তিভিত্তিক হিসাব</h2>
  <table>
    <thead><tr><th>নাম</th><th class="num">মোট মিল</th><th class="num">মিলের মূল্য (যা খেয়েছে)</th><th class="num">বাজার করেছে (যা খরচ করেছে)</th><th class="num">নীট হিসাব</th></tr></thead>
    <tbody>${memberRows || '<tr><td colspan="5">কোনো তথ্য নেই</td></tr>'}</tbody>
  </table>
  <div class="settlement">
    <div>চূড়ান্ত মীমাংসা:</div>
    ${settlementLines.map((l) => `<div>${l}</div>`).join('')}
  </div>

  <h2>বাজার খরচের বিস্তারিত তালিকা (${expenses.length} এন্ট্রি)</h2>
  <table>
    <thead><tr><th class="num">#</th><th>তারিখ</th><th>পণ্য</th><th class="num">খরচ</th><th>কে করেছে</th></tr></thead>
    <tbody>${expenseRows || '<tr><td colspan="5">কোনো খরচ নেই</td></tr>'}</tbody>
    <tfoot><tr><td colspan="3">সর্বমোট</td><td class="num">${fmtTaka(data.total_amount)}</td><td></td></tr></tfoot>
  </table>

  <h2>দৈনিক মিল সংখ্যা (${dates.length} দিন)</h2>
  <table>
    <thead><tr><th class="num">#</th><th>তারিখ</th>${people.map((p) => `<th class="num">${escapeHtml(p)}</th>`).join('')}<th class="num">দিনের মোট</th></tr></thead>
    <tbody>${dailyRows || `<tr><td colspan="${people.length + 3}">কোনো মিল এন্ট্রি নেই</td></tr>`}</tbody>
    <tfoot><tr><td colspan="2">সর্বমোট</td>${dailyTotalsPerPerson.map((t) => `<td class="num">${t}</td>`).join('')}<td class="num">${data.total_points}</td></tr></tfoot>
  </table>

  <footer>
    হিসাবের নিয়ম: মিলরেট = মোট বাজার খরচ ÷ মোট মিল সংখ্যা। প্রতিটি ব্যক্তির প্রাপ্য/দেনা = (তার বাজার খরচ) − (তার মিল সংখ্যা × মিলরেট)। রিপোর্ট MealTrack থেকে স্বয়ংক্রিয়ভাবে তৈরি করা হয়েছে।
  </footer>

  <script>
    window.onload = function () {
      if (document.fonts && document.fonts.ready) {
        document.fonts.ready.then(function () { window.print(); });
      } else {
        window.print();
      }
    };
    window.onafterprint = function () { window.close(); };
  <\/script>
</body>
</html>`;
  }

  function printBazarReport() {
    if (!lastReportData) return;
    const html = buildBazarReportHtml(lastReportData);
    const win = window.open('', '_blank');
    if (!win) {
      alert('পপ-আপ ব্লক করা হয়েছে। এই সাইটের জন্য পপ-আপ অনুমতি দিয়ে আবার চেষ্টা করুন।');
      return;
    }
    win.document.open();
    win.document.write(html);
    win.document.close();
  }

  // ---------------- Boot ----------------

  (function boot() {
    if (state.token && state.expiresAt > Date.now()) {
      enterApp();
    } else {
      sessionStorage.removeItem('mt_admin_token');
      sessionStorage.removeItem('mt_admin_expires_at');
      try { mainKeypadCtl.focusHidden(); } catch (e) {}
    }
  })();
})();
