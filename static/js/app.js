/* app.js — MealTrack front-end
   Zero-trust notes:
   - The session token is held in memory + sessionStorage (tab-scoped),
     never in a long-lived cookie the app blindly trusts.
   - Every fetch() sends the token explicitly; the server re-validates
     it on every single request (see auth.py / app.py).
   - A visible countdown mirrors the server-side expiry so the user
     isn't surprised when a stale session is rejected.
   - Add/edit/delete always go through the step-up PIN modal first.
*/

(() => {
  const state = {
    token: sessionStorage.getItem('mt_token') || null,
    expiresAt: Number(sessionStorage.getItem('mt_expires_at') || 0),
    pinBuffer: '',
    stepUpBuffer: '',
    pendingAction: null, // function to run after step-up succeeds
    meals: [],
    expenses: [],
  };

  const $ = (sel) => document.querySelector(sel);
  const $$ = (sel) => Array.from(document.querySelectorAll(sel));

  const gate = $('#gate');
  const app = $('#app');
  const gateError = $('#gateError');
  const pinDots = $('#pinDots');
  const toast = $('#toast');

  function showToast(msg, isError = false) {
    toast.textContent = msg;
    toast.classList.toggle('error', isError);
    toast.classList.add('show');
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
      } else {
        shakeError(pinDots, gateError, 'Incorrect PIN. Try again.');
        state.pinBuffer = '';
      }
    } catch (e) {
      shakeError(pinDots, gateError, 'Connection error. Try again.');
      state.pinBuffer = '';
    }
  }

  function wireKeypad(keypadEl, dotsEl, onComplete) {
    let buffer = '';
    keypadEl.addEventListener('click', (e) => {
      const btn = e.target.closest('button');
      if (!btn) return;
      if (btn.dataset.key !== undefined) {
        if (buffer.length < 6) buffer += btn.dataset.key;
      } else if (btn.dataset.action === 'clear') {
        buffer = '';
      } else if (btn.dataset.action === 'back') {
        buffer = buffer.slice(0, -1);
      }
      renderPinDots(buffer, dotsEl);
      if (buffer.length === 6) {
        onComplete(buffer);
        buffer = '';
      }
    });
    return {
      reset: () => { buffer = ''; renderPinDots('', dotsEl); },
    };
  }

  wireKeypad($('#keypad'), pinDots, (pin) => {
    gateError.textContent = '';
    submitPin(pin);
  });

  // Also allow physical keyboard entry
  document.addEventListener('keydown', (e) => {
    if (gate.style.display === 'none') return;
    if (/^[0-9]$/.test(e.key) && state.pinBuffer.length < 6) {
      state.pinBuffer += e.key;
      renderPinDots(state.pinBuffer, pinDots);
      if (state.pinBuffer.length === 6) {
        const pin = state.pinBuffer;
        state.pinBuffer = '';
        gateError.textContent = '';
        submitPin(pin);
      }
    } else if (e.key === 'Backspace') {
      state.pinBuffer = state.pinBuffer.slice(0, -1);
      renderPinDots(state.pinBuffer, pinDots);
    }
  });

  // ---------------- Step-up modal ----------------

  const stepUpModal = $('#stepUpModal');
  const stepUpDots = $('#stepUpDots');
  const stepUpError = $('#stepUpError');
  const stepUpKeypadCtl = wireKeypad($('#stepUpKeypad'), stepUpDots, async (pin) => {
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
        closeStepUp();
        if (action) action();
      } else {
        shakeError(stepUpDots, stepUpError, 'Incorrect PIN.');
      }
    } catch (e) {
      shakeError(stepUpDots, stepUpError, 'Connection error.');
    }
  });

  function requireStepUp(action) {
    state.pendingAction = action;
    stepUpModal.classList.add('active');
    stepUpKeypadCtl.reset();
    stepUpError.textContent = '';
  }

  function closeStepUp() {
    stepUpModal.classList.remove('active');
    state.pendingAction = null;
  }

  $('#stepUpCancel').addEventListener('click', closeStepUp);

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

  async function apiFetch(url, options = {}) {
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
      showToast(`Server returned an unexpected response (HTTP ${res.status}).`, true);
      throw parseErr;
    }
    if (!res.ok && data && data.ok === undefined) {
      // Defensive: some error paths (e.g. Flask's own 400/415 pages) may not
      // have the {ok:false, error:...} shape. Surface something instead of
      // failing silently.
      showToast(data.error || `Request failed (HTTP ${res.status}).`, true);
    }
    return data;
  }

  // ---------------- Tabs ----------------

  $$('.tab').forEach((tab) => {
    tab.addEventListener('click', () => {
      $$('.tab').forEach((t) => t.classList.remove('active'));
      $$('.view').forEach((v) => v.classList.remove('active'));
      tab.classList.add('active');
      $(`#view-${tab.dataset.view}`).classList.add('active');
    });
  });

  // ---------------- Meals ----------------

  let selectedPoints = null;
  $$('.point-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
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
              <button class="icon-btn" title="Edit" onclick="mealTrack.editMeal(${m.id})">✎</button>
              <button class="icon-btn danger" title="Delete" onclick="mealTrack.deleteMeal(${m.id})">✕</button>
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

  window.mealTrack = window.mealTrack || {};
  window.mealTrack.deleteMeal = function (id) {
    requireStepUp(async () => {
      const data = await apiFetch(`/api/meals/${id}`, { method: 'DELETE' });
      if (data.ok) { showToast('Entry deleted'); loadMeals(); }
      else showToast(data.error || 'Delete failed', true);
    });
  };

  window.mealTrack.editMeal = function (id) {
    const meal = state.meals.find((m) => m.id === id);
    if (!meal) return;
    openEditModal({
      title: 'Edit meal entry',
      fields: [
        { key: 'person_name', label: 'Person', value: meal.person_name, type: 'text' },
        { key: 'points', label: 'Points', value: meal.points, type: 'points' },
        { key: 'entry_date', label: 'Date', value: meal.entry_date, type: 'date' },
      ],
      onSave: (values) => requireStepUp(async () => {
        const data = await apiFetch(`/api/meals/${id}`, {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(Object.assign({ actor_name: values.person_name }, values)),
        });
        if (data.ok) { showToast('Entry updated'); loadMeals(); closeEditModal(); }
        else showToast(data.error || 'Update failed', true);
      }),
    });
  };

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
              <button class="icon-btn" title="Edit" onclick="mealTrack.editExpense(${x.id})">✎</button>
              <button class="icon-btn danger" title="Delete" onclick="mealTrack.deleteExpense(${x.id})">✕</button>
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

  window.mealTrack.deleteExpense = function (id) {
    requireStepUp(async () => {
      const data = await apiFetch(`/api/expenses/${id}`, { method: 'DELETE' });
      if (data.ok) { showToast('Entry deleted'); loadExpenses(); }
      else showToast(data.error || 'Delete failed', true);
    });
  };

  window.mealTrack.editExpense = function (id) {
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
      onSave: (values) => requireStepUp(async () => {
        const data = await apiFetch(`/api/expenses/${id}`, {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(Object.assign({ actor_name: values.buyer_name }, values)),
        });
        if (data.ok) { showToast('Entry updated'); loadExpenses(); closeEditModal(); }
        else showToast(data.error || 'Update failed', true);
      }),
    });
  };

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

  function escapeHtml(str) {
    const div = document.createElement('div');
    div.textContent = str;
    return div.innerHTML;
  }

  // ---------------- Boot ----------------

  (function boot() {
    if (state.token && state.expiresAt > Date.now()) {
      enterApp();
    } else {
      sessionStorage.removeItem('mt_token');
      sessionStorage.removeItem('mt_expires_at');
    }
  })();
})();
