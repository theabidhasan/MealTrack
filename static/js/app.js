/* app.js — MealTrack front-end
   Zero-trust notes:
   - The session token is held in memory + sessionStorage (tab-scoped),
     never in a long-lived cookie the app blindly trusts.
   - Every fetch() sends the token explicitly; the server re-validates
     it on every single request (see auth.py / app.py).
   - A visible countdown mirrors the server-side expiry so the user
     isn't surprised when a stale session is rejected.
   - Add/edit/delete always go through the step-up PIN modal first.

   Bug fix — this is the actual "Edit/Delete button does nothing" report:
   app.py sets a strict CSP with `script-src 'self'` and no
   `unsafe-inline` (see app.py's set_security_headers). Inline
   `onclick="mealTrack.editMeal(1)"` attributes generated via innerHTML —
   which is what the old renderMeals()/renderExpenses() did — are
   governed by script-src, so the browser silently refuses to run them
   and logs a CSP violation to the console. Nothing in the UI ever
   surfaced that: the button just looked dead. Add/expense-form buttons
   worked fine because those use addEventListener() from this external
   file, which CSP allows. The fix below replaces every inline onclick
   with event delegation (one click listener per table body, reading a
   data-id/data-action off the clicked button) so everything runs the
   same CSP-safe way — no need to loosen the CSP to fix it.
*/

(() => {
  const state = {
    token: sessionStorage.getItem('mt_token') || null,
    expiresAt: Number(sessionStorage.getItem('mt_expires_at') || 0),
    pendingAction: null, // function to run after step-up succeeds
    meals: [],
    expenses: [],
  };

  const $ = (sel) => document.querySelector(sel);
  const $$ = (sel) => Array.from(document.querySelectorAll(sel));

  // Thin wrapper so a missing theme.js (or a browser with no Vibration
  // API) never breaks a call site — every haptic() call is a safe no-op.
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

  function fmtDate(d) {
    return d; // already YYYY-MM-DD from server
  }

  // ---------------- PIN gate ----------------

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

  async function submitPin(pin) {
    try {
      const res = await fetch('/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ pin }),
      });
      const data = await res.json();
      if (data.ok) {
        state.token = data.token;
        state.expiresAt = Date.now() + data.expires_in_min * 60 * 1000;
        sessionStorage.setItem('mt_token', state.token);
        sessionStorage.setItem('mt_expires_at', String(state.expiresAt));
        enterApp();
      } else if (res.status === 429) {
        // Rate-limited — not a wrong PIN, don't tell the user it is.
        shakeError(pinDots, gateError, data.message || 'Too many attempts. Try again shortly.');
        state.pinBuffer = '';
      } else if (data.error === 'invalid_pin') {
        shakeError(pinDots, gateError, 'Incorrect PIN. Try again.');
        state.pinBuffer = '';
      } else {
        // Anything else (500 internal_error from a DB/connection problem,
        // a malformed response, etc.) is NOT the same as a wrong PIN — a
        // correct PIN hitting a backend error used to show "Incorrect
        // PIN. Try again." here, which is actively misleading: the user
        // re-types the SAME correct PIN believing they mistyped it, when
        // the real problem is the server/database and retyping won't fix
        // it. Surface the real message so that's obvious.
        shakeError(pinDots, gateError, data.message || 'Server error — check your connection and try again.');
        state.pinBuffer = '';
      }
    } catch (e) {
      shakeError(pinDots, gateError, 'Connection error. Try again.');
      state.pinBuffer = '';
    }
  }

  /*
   * Bug fix: the PIN gate used to track TWO separate buffers for the same
   * six dots — a local `buffer` closed over by the click handler, and
   * `state.pinBuffer` read only by a second, independent keydown handler.
   * Clicking some digits then typing others (or vice versa) left the two
   * out of sync, so the dots could show one buffer while a completed PIN
   * came from the other. wireKeypad now owns a single buffer that both
   * mouse clicks and physical-keyboard digits feed into, and it takes an
   * `isActive()` check so each keypad (gate vs. step-up modal) only
   * responds to keyboard input while it's actually the one showing —
   * previously the step-up modal had NO keyboard support at all (only
   * the main gate's keydown listener existed), so confirming an
   * edit/delete required reaching for the mouse even for someone who'd
   * typed the PIN with a keyboard moments earlier.
   */
  function wireKeypad(keypadEl, dotsEl, maxLen, onComplete, isActive, hiddenInputEl) {
    let buffer = '';
    function update() {
      renderPinDots(buffer, dotsEl);
      // Bug fix: hiddenInputEl (the invisible <input inputmode="numeric">
      // in the markup) used to exist only to summon a phone's numeric
      // keyboard on focus, but nothing ever read back what was typed
      // into it — so on mobile, tapping it opened a keyboard that did
      // nothing at all, and only the on-screen keypad buttons worked.
      // Keeping its value mirrored to the buffer (and vice versa, via
      // the 'input' listener below) makes real keyboard input work too.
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
      // Digits-only, capped at maxLen, driven entirely by whatever the
      // OS keyboard actually produced (handles typing, backspace, and
      // paste in one place, since virtual keyboards on iOS/Android are
      // unreliable to intercept via keydown the way a physical one is).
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
    submitPin(pin);
  }, () => gate.style.display !== 'none', $('#pinInput'));

  // ---------------- Step-up modal ----------------

  const stepUpModal = $('#stepUpModal');
  const stepUpDots = $('#stepUpDots');
  const stepUpError = $('#stepUpError');
  const stepUpKeypadCtl = wireKeypad($('#stepUpKeypad'), stepUpDots, 6, async (pin) => {
    stepUpError.textContent = '';
    try {
      const res = await fetch('/api/auth/step-up', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Session-Token': state.token },
        body: JSON.stringify({ pin }),
      });
      if (res.status === 401) {
        // Session itself was rejected (expired / device mismatch) — this is
        // NOT a wrong-PIN case, so don't blame the PIN. Bounce to the gate.
        closeStepUp();
        returnToGate('Your session is no longer valid. Please enter the PIN again.');
        return;
      }
      const data = await res.json();
      if (data.ok) {
        const action = state.pendingAction;
        state.pendingCancel = null;
        closeStepUp();
        if (action) action();
      } else if (res.status === 429) {
        shakeError(stepUpDots, stepUpError, data.message || 'Too many attempts. Try again shortly.');
      } else {
        shakeError(stepUpDots, stepUpError, 'Incorrect PIN.');
      }
    } catch (e) {
      shakeError(stepUpDots, stepUpError, 'Connection error.');
    }
  }, () => stepUpModal.classList.contains('active'));

  // ---------------- Confirm-name modal ----------------
  // Every edit or delete must be attributed to a real, typed-in name —
  // it's no longer inferred from the row's own buyer/person field, since
  // that just records whoever happened to be listed on the entry, not
  // who's actually sitting at the keyboard making the change right now.
  const actorModal = $('#actorModal');
  const actorNameInput = $('#actorNameInput');
  const actorModalError = $('#actorModalError');
  let actorPendingConfirm = null;
  let actorPendingCancel = null;

  function requireActorName(purpose, onConfirm, onCancel) {
    actorPendingConfirm = onConfirm;
    actorPendingCancel = onCancel || null;
    $('#actorModalSub').textContent = `Type your name to ${purpose}.`;
    actorNameInput.value = '';
    actorModalError.textContent = '';
    actorModal.classList.add('active');
    setTimeout(() => actorNameInput.focus(), 30);
  }

  function closeActorModal() {
    actorModal.classList.remove('active');
    actorPendingConfirm = null;
  }

  $('#actorCancel').addEventListener('click', () => {
    const onCancel = actorPendingCancel;
    actorPendingCancel = null;
    closeActorModal();
    if (onCancel) onCancel();
  });

  function submitActorName() {
    const name = actorNameInput.value.trim();
    if (!name) {
      actorModalError.textContent = 'Enter your name to continue.';
      actorNameInput.focus();
      return;
    }
    const onConfirm = actorPendingConfirm;
    actorPendingConfirm = null;
    closeActorModal();
    if (onConfirm) onConfirm(name);
  }

  $('#actorConfirm').addEventListener('click', submitActorName);
  actorNameInput.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') { e.preventDefault(); submitActorName(); }
  });

  function requireStepUp(action, onCancel) {
    state.pendingAction = action;
    state.pendingCancel = onCancel || null;
    stepUpModal.classList.add('active');
    stepUpKeypadCtl.reset();
    stepUpError.textContent = '';
  }

  function closeStepUp() {
    stepUpModal.classList.remove('active');
    state.pendingAction = null;
  }

  $('#stepUpCancel').addEventListener('click', () => {
    const onCancel = state.pendingCancel;
    state.pendingCancel = null;
    closeStepUp();
    if (onCancel) onCancel();
  });

  // ---------------- Session lifecycle ----------------

  function enterApp() {
    gate.style.display = 'none';
    app.classList.add('active');
    startSessionTimer();
    loadMeals();
    loadExpenses();
  }

  function returnToGate(message) {
    app.classList.remove('active');
    gate.style.display = 'flex';
    state.token = null;
    sessionStorage.removeItem('mt_token');
    sessionStorage.removeItem('mt_expires_at');
    if (message) gateError.textContent = message;
    // Best-effort: re-summon the mobile numeric keyboard now that the
    // gate is visible again. Some browsers ignore focus() outside a
    // direct user gesture and simply no-op — harmless either way, and
    // the on-screen keypad still works regardless.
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
        returnToGate('Session expired. Enter PIN again.');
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
      await fetch('/api/auth/logout', {
        method: 'POST',
        headers: { 'X-Session-Token': state.token },
      });
    } catch (e) { /* best effort */ }
    returnToGate();
  });

  async function rawFetch(url, options) {
    const headers = Object.assign({ 'X-Session-Token': state.token }, options.headers || {});
    let res;
    try {
      res = await fetch(url, Object.assign({}, options, { headers }));
    } catch (networkErr) {
      showToast('Network error — could not reach the server.', true);
      throw networkErr;
    }
    if (res.status === 401) {
      returnToGate('Session expired. Enter PIN again.');
      throw new Error('unauthorized');
    }
    let data;
    try {
      data = await res.json();
    } catch (parseErr) {
      // The server now always returns JSON, even for 404/413/500 (see
      // app.py's global error handlers) — but keep this fallback in case
      // a proxy or the browser itself injects a non-JSON error page.
      showToast(`Server returned an unexpected response (HTTP ${res.status}).`, true);
      throw parseErr;
    }
    return { res, data };
  }

  /*
   * Bug fix — this is what "Edit/Delete not working" actually was:
   * every write route requires a step-up PIN check that's only valid
   * for 5 minutes (auth.STEP_UP_MINUTES). If a person loaded the page,
   * looked around, then clicked Edit or Delete more than 5 minutes
   * later, the server correctly rejected the request with
   * {code: "step_up_required"} — but nothing here ever looked at that
   * response to re-open the step-up modal. The click just produced a
   * toast reading "step_up_required" and stopped. From the user's side
   * that looks exactly like a dead button.
   *
   * apiFetch now recognizes that specific response and transparently:
   *   1. opens the step-up modal,
   *   2. waits for a correct PIN,
   *   3. re-sends the ORIGINAL request,
   *   4. resolves with the result of the retry.
   * The caller (deleteMeal, editMeal, the add-entry forms, etc.) never
   * needs to know a re-prompt happened — it just gets a normal
   * {ok:true,...} response once the person re-enters their PIN.
   */
  async function apiFetch(url, options = {}) {
    const { res, data } = await rawFetch(url, options);

    if (res.status === 403 && data && data.code === 'step_up_required') {
      const retried = await new Promise((resolve) => {
        requireStepUp(async () => {
          try {
            const { data: retryData } = await rawFetch(url, options);
            resolve(retryData);
          } catch (e) {
            resolve({ ok: false, error: 'request_failed' });
          }
        }, /* onCancel */ () => resolve({ ok: false, error: 'step_up_cancelled' }));
      });
      return retried;
    }

    if (!res.ok && data && data.ok === undefined) {
      // Defensive: some error paths may not have the {ok:false, error:...}
      // shape (shouldn't happen now that app.py has global JSON error
      // handlers, but kept as a safety net). Every normal {ok:false,...}
      // failure is left for the calling code to show — it already does,
      // at every call site — so this doesn't double-toast.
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
    });
  });

  // ---------------- Meals ----------------

  let selectedPoints = null;
  $$('.point-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      haptic(10);
      $$('.point-btn').forEach((b) => b.classList.remove('selected'));
      btn.classList.add('selected');
      selectedPoints = Number(btn.dataset.points);
    });
  });

  async function loadMeals() {
    try {
      const data = await apiFetch('/api/meals');
      if (!data.ok) return;
      state.meals = data.meals;
      renderMeals();
    } catch (e) { /* handled by apiFetch */ }
  }

  const ICON_EDIT = '<svg viewBox="0 0 20 20" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.6"><path d="M13.7 3.3a1.6 1.6 0 0 1 2.3 2.3L6.8 14.8l-3 .7.7-3 9.2-9.2Z" stroke-linecap="round" stroke-linejoin="round"/></svg>';
  const ICON_DELETE = '<svg viewBox="0 0 20 20" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.6"><path d="M4.5 5.5h11M8 5.5V4a1 1 0 0 1 1-1h2a1 1 0 0 1 1 1v1.5M6 5.5l.6 9.4a1 1 0 0 0 1 .9h4.8a1 1 0 0 0 1-.9l.6-9.4" stroke-linecap="round" stroke-linejoin="round"/></svg>';

  function renderMeals() {
    const tbody = $('#mealRows');
    if (state.meals.length === 0) {
      tbody.innerHTML = '<tr><td colspan="4" class="empty-state">No meals logged yet — add the first entry above.</td></tr>';
    } else {
      tbody.innerHTML = state.meals.map((m) => `
        <tr>
          <td class="date-cell" data-label="Date">${fmtDate(m.entry_date)}</td>
          <td data-label="Person">${escapeHtml(m.person_name)}</td>
          <td data-label="Points"><span class="points-badge">${m.points}</span></td>
          <td data-label="">
            <div class="row-actions">
              <button type="button" class="icon-btn" title="Edit" data-action="edit-meal" data-id="${m.id}">${ICON_EDIT}</button>
              <button type="button" class="icon-btn danger" title="Delete" data-action="delete-meal" data-id="${m.id}">${ICON_DELETE}</button>
            </div>
          </td>
        </tr>
      `).join('');
    }

    const totalsByPerson = {};
    let grandTotal = 0;
    state.meals.forEach((m) => {
      totalsByPerson[m.person_name] = (totalsByPerson[m.person_name] || 0) + m.points;
      grandTotal += m.points;
    });
    const totalsEl = $('#mealTotals');
    const cells = Object.entries(totalsByPerson)
      .sort((a, b) => b[1] - a[1])
      .map(([name, pts]) => `<div class="total-cell"><div class="label">${escapeHtml(name)}</div><div class="value">${pts} pts</div></div>`)
      .join('');
    totalsEl.innerHTML = cells + `<div class="total-cell"><div class="label">Total</div><div class="value">${grandTotal} pts</div></div>`;
  }

  $('#mealForm').addEventListener('submit', (e) => {
    e.preventDefault();
    const name = $('#mealName').value.trim();
    const msgEl = $('#mealMsg');
    msgEl.classList.remove('success');

    if (!name) { msgEl.textContent = 'Enter a person name.'; return; }
    if (!selectedPoints) { msgEl.textContent = 'Select points (1–4).'; return; }

    msgEl.textContent = '';
    requireStepUp(async () => {
      try {
        const data = await apiFetch('/api/meals', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ person_name: name, points: selectedPoints, actor_name: name }),
        });
        if (data.ok) {
          $('#mealForm').reset();
          $$('.point-btn').forEach((b) => b.classList.remove('selected'));
          selectedPoints = null;
          msgEl.textContent = 'Entry added.';
          msgEl.classList.add('success');
          showToast('Meal entry added');
          loadMeals();
        } else {
          msgEl.textContent = data.error || 'Failed to add entry.';
        }
      } catch (e) { /* handled */ }
    });
  });

  // Event delegation for meal row actions — CSP-safe (see file header).
  // One listener on the table body handles both Edit and Delete for every
  // row, current or future, instead of per-row inline attributes.
  $('#mealRows').addEventListener('click', (e) => {
    const btn = e.target.closest('button[data-action]');
    if (!btn) return;
    const id = Number(btn.dataset.id);
    if (btn.dataset.action === 'edit-meal') editMeal(id);
    else if (btn.dataset.action === 'delete-meal') deleteMeal(id);
  });

  function deleteMeal(id) {
    requireActorName('delete this entry', (actorName) => {
      requireStepUp(async () => {
        const data = await apiFetch(`/api/meals/${id}`, {
          method: 'DELETE',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ actor_name: actorName }),
        });
        if (data.ok) { showToast('Entry deleted'); loadMeals(); }
        else showToast(data.error || 'Delete failed', true);
      });
    });
  }

  function editMeal(id) {
    const meal = state.meals.find((m) => m.id === id);
    if (!meal) return;
    openEditModal({
      title: 'Edit meal entry',
      fields: [
        { key: 'person_name', label: 'Person', value: meal.person_name, type: 'text' },
        { key: 'points', label: 'Points', value: meal.points, type: 'points' },
        { key: 'entry_date', label: 'Date', value: meal.entry_date, type: 'date' },
      ],
      onSave: (values) => requireActorName('save this edit', (actorName) => {
        requireStepUp(async () => {
          const data = await apiFetch(`/api/meals/${id}`, {
            method: 'PUT',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(Object.assign({ actor_name: actorName }, values)),
          });
          if (data.ok) { showToast('Entry updated'); loadMeals(); closeEditModal(); }
          else showToast(data.error || 'Update failed', true);
        });
      }),
    });
  }

  // ---------------- Expenses ----------------

  async function loadExpenses() {
    try {
      const data = await apiFetch('/api/expenses');
      if (!data.ok) return;
      state.expenses = data.expenses;
      renderExpenses();
    } catch (e) { /* handled */ }
  }

  function renderExpenses() {
    const tbody = $('#expenseRows');
    if (state.expenses.length === 0) {
      tbody.innerHTML = '<tr><td colspan="5" class="empty-state">No expenses logged yet — add the first entry above.</td></tr>';
    } else {
      tbody.innerHTML = state.expenses.map((x) => `
        <tr>
          <td class="date-cell" data-label="Date">${fmtDate(x.entry_date)}</td>
          <td data-label="Item">${escapeHtml(x.item_name)}</td>
          <td class="num" data-label="Amount">${x.amount.toFixed(2)}</td>
          <td data-label="Buyer">${escapeHtml(x.buyer_name)}</td>
          <td data-label="">
            <div class="row-actions">
              <button type="button" class="icon-btn" title="Edit" data-action="edit-expense" data-id="${x.id}">${ICON_EDIT}</button>
              <button type="button" class="icon-btn danger" title="Delete" data-action="delete-expense" data-id="${x.id}">${ICON_DELETE}</button>
            </div>
          </td>
        </tr>
      `).join('');
    }

    const totalsByBuyer = {};
    let grandTotal = 0;
    state.expenses.forEach((x) => {
      totalsByBuyer[x.buyer_name] = (totalsByBuyer[x.buyer_name] || 0) + x.amount;
      grandTotal += x.amount;
    });
    const totalsEl = $('#expenseTotals');
    const cells = Object.entries(totalsByBuyer)
      .sort((a, b) => b[1] - a[1])
      .map(([name, amt]) => `<div class="total-cell"><div class="label">${escapeHtml(name)}</div><div class="value">${amt.toFixed(2)}</div></div>`)
      .join('');
    totalsEl.innerHTML = cells + `<div class="total-cell"><div class="label">Total</div><div class="value">${grandTotal.toFixed(2)}</div></div>`;
  }

  $('#expenseForm').addEventListener('submit', (e) => {
    e.preventDefault();
    const item = $('#expItem').value.trim();
    const amount = $('#expAmount').value;
    const buyer = $('#expBuyer').value.trim();
    const msgEl = $('#expenseMsg');
    msgEl.classList.remove('success');

    if (!item || !buyer) { msgEl.textContent = 'Fill in item and buyer.'; return; }
    if (amount === '' || Number(amount) < 0) { msgEl.textContent = 'Enter a valid amount.'; return; }

    msgEl.textContent = '';
    requireStepUp(async () => {
      try {
        const data = await apiFetch('/api/expenses', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ item_name: item, amount: Number(amount), buyer_name: buyer, actor_name: buyer }),
        });
        if (data.ok) {
          $('#expenseForm').reset();
          msgEl.textContent = 'Entry added.';
          msgEl.classList.add('success');
          showToast('Expense entry added');
          loadExpenses();
        } else {
          msgEl.textContent = data.error || 'Failed to add entry.';
        }
      } catch (e) { /* handled */ }
    });
  });

  // Event delegation for expense row actions — same CSP-safe pattern as
  // the meal table above.
  $('#expenseRows').addEventListener('click', (e) => {
    const btn = e.target.closest('button[data-action]');
    if (!btn) return;
    const id = Number(btn.dataset.id);
    if (btn.dataset.action === 'edit-expense') editExpense(id);
    else if (btn.dataset.action === 'delete-expense') deleteExpense(id);
  });

  function deleteExpense(id) {
    requireActorName('delete this entry', (actorName) => {
      requireStepUp(async () => {
        const data = await apiFetch(`/api/expenses/${id}`, {
          method: 'DELETE',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ actor_name: actorName }),
        });
        if (data.ok) { showToast('Entry deleted'); loadExpenses(); }
        else showToast(data.error || 'Delete failed', true);
      });
    });
  }

  function editExpense(id) {
    const exp = state.expenses.find((x) => x.id === id);
    if (!exp) return;
    openEditModal({
      title: 'Edit expense entry',
      fields: [
        { key: 'item_name', label: 'Item', value: exp.item_name, type: 'text' },
        { key: 'amount', label: 'Amount', value: exp.amount, type: 'number' },
        { key: 'buyer_name', label: 'Buyer', value: exp.buyer_name, type: 'text' },
        { key: 'entry_date', label: 'Date', value: exp.entry_date, type: 'date' },
      ],
      onSave: (values) => requireActorName('save this edit', (actorName) => {
        requireStepUp(async () => {
          const data = await apiFetch(`/api/expenses/${id}`, {
            method: 'PUT',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(Object.assign({ actor_name: actorName }, values)),
          });
          if (data.ok) { showToast('Entry updated'); loadExpenses(); closeEditModal(); }
          else showToast(data.error || 'Update failed', true);
        });
      }),
    });
  }

  // ---------------- Edit modal (generic) ----------------

  const editModal = $('#editModal');
  let currentEditConfig = null;

  function openEditModal(config) {
    currentEditConfig = config;
    $('#editModalTitle').textContent = config.title;
    const body = $('#editModalBody');
    body.innerHTML = config.fields.map((f) => {
      if (f.type === 'points') {
        return `
          <div class="field" style="margin-bottom:14px;">
            <label>${f.label}</label>
            <div class="point-select" data-field="${f.key}">
              ${[1, 2, 3, 4].map((p) => `<button type="button" class="point-btn ${p === f.value ? 'selected' : ''}" data-points="${p}">${p}</button>`).join('')}
            </div>
          </div>`;
      }
      return `
        <div class="field" style="margin-bottom:14px;">
          <label>${f.label}</label>
          <input type="${f.type === 'date' ? 'date' : f.type === 'number' ? 'number' : 'text'}"
                 ${f.type === 'number' ? 'step="0.01" min="0"' : ''}
                 data-field="${f.key}" value="${escapeHtml(String(f.value))}">
        </div>`;
    }).join('');

    body.querySelectorAll('.point-select').forEach((sel) => {
      sel.addEventListener('click', (e) => {
        const btn = e.target.closest('button');
        if (!btn) return;
        sel.querySelectorAll('.point-btn').forEach((b) => b.classList.remove('selected'));
        btn.classList.add('selected');
      });
    });

    editModal.classList.add('active');
  }

  function closeEditModal() {
    editModal.classList.remove('active');
    currentEditConfig = null;
  }

  $('#editCancel').addEventListener('click', closeEditModal);

  $('#editSave').addEventListener('click', () => {
    if (!currentEditConfig) return;
    const body = $('#editModalBody');
    const values = {};
    currentEditConfig.fields.forEach((f) => {
      if (f.type === 'points') {
        const sel = body.querySelector(`.point-select[data-field="${f.key}"] .point-btn.selected`);
        values[f.key] = sel ? Number(sel.dataset.points) : f.value;
      } else {
        const input = body.querySelector(`[data-field="${f.key}"]`);
        values[f.key] = f.type === 'number' ? Number(input.value) : input.value;
      }
    });
    const onSave = currentEditConfig.onSave;
    // Hide the edit modal BEFORE the step-up modal opens — two full-screen
    // overlays stacked on top of each other otherwise block clicks on the
    // step-up keypad underneath (it's rendered first in the DOM, so it
    // sits below the edit modal in stacking order).
    editModal.classList.remove('active');
    currentEditConfig = null;
    onSave(values);
  });

  /*
   * Bug fix (security): the old implementation set a <div>'s textContent
   * and read back innerHTML. That escapes &, <, and > — enough for safe
   * TEXT-node output — but the DOM's HTML serializer does NOT escape
   * double quotes in text content, only inside attribute values. This
   * function's result was also used to build the edit modal's
   * value="${escapeHtml(...)}" attributes (see openEditModal below). A
   * person name containing a literal `"` (e.g. entered as
   * `" onmouseover="alert(1)`) would close the attribute early and let
   * the rest of the string land as raw HTML/attributes on the input tag
   * — a real stored-XSS path into the edit modal. Escaping quotes
   * explicitly makes the same function safe in both text and attribute
   * contexts.
   */
  function escapeHtml(str) {
    return String(str == null ? '' : str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  // ---------------- Reports (daily / weekly / monthly) ----------------

  const reportState = { period: 'daily', anchorDate: todayStr() };
  let lastReportData = null;

  function todayStr() {
    const d = new Date();
    const pad = (n) => String(n).padStart(2, '0');
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
  }

  // Pure date-string arithmetic (no timezone surprises) — used for the
  // prev/next nav, which just steps one day before start_date or one day
  // after end_date. That works uniformly for daily/weekly/monthly without
  // the client needing to know each period's length.
  function shiftDateStr(dateStr, days) {
    const [y, m, d] = dateStr.split('-').map(Number);
    const dt = new Date(Date.UTC(y, m - 1, d));
    dt.setUTCDate(dt.getUTCDate() + days);
    const pad = (n) => String(n).padStart(2, '0');
    return `${dt.getUTCFullYear()}-${pad(dt.getUTCMonth() + 1)}-${pad(dt.getUTCDate())}`;
  }

  async function loadReport() {
    const el = $('#reportContent');
    el.innerHTML = '<p class="empty-state">Loading…</p>';
    try {
      const data = await apiFetch(`/api/reports?period=${reportState.period}&date=${reportState.anchorDate}`);
      if (!data.ok) {
        el.innerHTML = `<p class="empty-state">${escapeHtml(data.error || 'Could not load report.')}</p>`;
        return;
      }
      lastReportData = data;
      renderReport(data);
    } catch (e) { /* handled by apiFetch */ }
  }

  function renderReport(data) {
    $('#reportLabel').textContent = data.label;
    $$('.report-period-btn').forEach((b) => b.classList.toggle('active', b.dataset.period === data.period));

    const mealTotals = {};
    data.meals.forEach((m) => { mealTotals[m.person_name] = (mealTotals[m.person_name] || 0) + m.points; });
    const mealRows = Object.entries(mealTotals).sort((a, b) => b[1] - a[1]);
    const maxMeal = mealRows.length ? mealRows[0][1] : 0;

    const expTotals = {};
    data.expenses.forEach((x) => { expTotals[x.buyer_name] = (expTotals[x.buyer_name] || 0) + x.amount; });
    const expRows = Object.entries(expTotals).sort((a, b) => b[1] - a[1]);
    const maxExp = expRows.length ? expRows[0][1] : 0;

    $('#reportContent').innerHTML = `
      <div class="admin-grid">
        <div class="stat-card">
          <div class="stat-label">Meal Points</div>
          <div class="stat-value">${data.total_points}</div>
          <div class="stat-sub">across ${mealRows.length} people</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">Total Expenses</div>
          <div class="stat-value">${data.total_amount.toFixed(2)}</div>
          <div class="stat-sub">across ${expRows.length} buyers</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">Cost per Point</div>
          <div class="stat-value">${data.rate_per_point.toFixed(2)}</div>
          <div class="stat-sub">${escapeHtml(data.start_date)} → ${escapeHtml(data.end_date)}</div>
        </div>
      </div>

      <div class="report-cols">
        <div>
          <h3 class="panel-title">Meal points by person</h3>
          ${mealRows.length ? `<div class="bar-chart">${mealRows.map(([name, pts]) => `
            <div class="bar-row">
              <div class="bar-name">${escapeHtml(name)}</div>
              <div class="bar-track"><div class="bar-fill" style="width:${maxMeal ? (pts / maxMeal) * 100 : 0}%"></div></div>
              <div class="bar-value">${pts} pts</div>
            </div>`).join('')}</div>` : '<p class="empty-state">No meals in this period.</p>'}
        </div>
        <div>
          <h3 class="panel-title">Expenses by buyer</h3>
          ${expRows.length ? `<div class="bar-chart">${expRows.map(([name, amt]) => `
            <div class="bar-row">
              <div class="bar-name">${escapeHtml(name)}</div>
              <div class="bar-track"><div class="bar-fill" style="width:${maxExp ? (amt / maxExp) * 100 : 0}%"></div></div>
              <div class="bar-value">${amt.toFixed(2)}</div>
            </div>`).join('')}</div>` : '<p class="empty-state">No expenses in this period.</p>'}
        </div>
      </div>

      <div class="report-table-head">Meal entries</div>
      <div style="overflow-x:auto;">
        <table class="ledger-table">
          <thead><tr><th>Date</th><th>Person</th><th>Points</th></tr></thead>
          <tbody>${data.meals.length ? data.meals.map((m) => `
            <tr><td class="date-cell" data-label="Date">${escapeHtml(m.entry_date)}</td><td data-label="Person">${escapeHtml(m.person_name)}</td><td data-label="Points"><span class="points-badge">${m.points}</span></td></tr>
          `).join('') : '<tr><td colspan="3" class="empty-state">No meal entries in this period.</td></tr>'}</tbody>
        </table>
      </div>

      <div class="report-table-head">Expense entries</div>
      <div style="overflow-x:auto;">
        <table class="ledger-table">
          <thead><tr><th>Date</th><th>Item</th><th class="num">Amount</th><th>Buyer</th></tr></thead>
          <tbody>${data.expenses.length ? data.expenses.map((x) => `
            <tr><td class="date-cell" data-label="Date">${escapeHtml(x.entry_date)}</td><td data-label="Item">${escapeHtml(x.item_name)}</td><td class="num" data-label="Amount">${x.amount.toFixed(2)}</td><td data-label="Buyer">${escapeHtml(x.buyer_name)}</td></tr>
          `).join('') : '<tr><td colspan="4" class="empty-state">No expense entries in this period.</td></tr>'}</tbody>
        </table>
      </div>
    `;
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

  // Guards against CSV-formula injection (a cell starting with =, +, -, or
  // @ can execute as a formula when the file is opened in a spreadsheet
  // app) and quotes any field containing a comma, quote, or newline per
  // the standard CSV escaping rule.
  function csvSafe(value) {
    let s = String(value == null ? '' : value);
    if (/^[=+\-@]/.test(s)) s = "'" + s;
    if (/[",\n]/.test(s)) s = '"' + s.replace(/"/g, '""') + '"';
    return s;
  }

  function exportReportCsv() {
    if (!lastReportData) return;
    const d = lastReportData;
    const lines = [
      `MealTrack report,${csvSafe(d.label)}`,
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
    a.download = `mealtrack-${d.period}-${d.anchor_date}.csv`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  }

  // ---------------- Boot ----------------

  (function boot() {
    if (state.token && state.expiresAt > Date.now()) {
      enterApp();
    } else {
      sessionStorage.removeItem('mt_token');
      sessionStorage.removeItem('mt_expires_at');
      try { mainKeypadCtl.focusHidden(); } catch (e) {}
    }
  })();
})();
