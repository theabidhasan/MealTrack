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
      } else {
        shakeError(pinDots, gateError, 'Incorrect admin PIN.');
      }
    } catch (e) {
      shakeError(pinDots, gateError, 'Connection error. Try again.');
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
  }

  wireKeypad($('#keypad'), pinDots, (pin) => {
    gateError.textContent = '';
    submitAdminPin(pin);
  });

  document.addEventListener('keydown', (e) => {
    if (gate.style.display === 'none') return;
    if (!/^[0-9]$/.test(e.key) && e.key !== 'Backspace') return;
  });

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

  async function apiFetch(url) {
    const res = await fetch(url, { headers: { 'X-Session-Token': state.token } });
    if (res.status === 401) {
      returnToGate('Session expired or not authorized.');
      throw new Error('unauthorized');
    }
    return res.json();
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

  // ---------------- Data loading ----------------

  function escapeHtml(str) {
    const div = document.createElement('div');
    div.textContent = str == null ? '' : String(str);
    return div.innerHTML;
  }

  async function loadAll() {
    await Promise.all([loadSummary(), loadAccessLogs(), loadAuditLogs(), loadSessions()]);
  }

  async function loadSummary() {
    try {
      const data = await apiFetch('/api/admin/summary');
      if (!data.ok) return;
      renderStats(data);
      renderMealChart(data.meal_totals);
      renderExpenseChart(data.expense_totals);
      renderBalances(data.balances);
    } catch (e) {}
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

  function renderMealChart(totals) {
    const el = $('#mealChart');
    if (!totals.length) { el.innerHTML = '<p class="empty-state">No meal data yet.</p>'; return; }
    const max = Math.max(...totals.map((t) => t.total_points));
    el.innerHTML = totals.map((t) => `
      <div class="bar-row">
        <div class="bar-name">${escapeHtml(t.person_name)}</div>
        <div class="bar-track"><div class="bar-fill" style="width:${(t.total_points / max) * 100}%"></div></div>
        <div class="bar-value">${t.total_points} pts</div>
      </div>
    `).join('');
  }

  function renderExpenseChart(totals) {
    const el = $('#expenseChart');
    if (!totals.length) { el.innerHTML = '<p class="empty-state">No expense data yet.</p>'; return; }
    const max = Math.max(...totals.map((t) => t.total_spent));
    el.innerHTML = totals.map((t) => `
      <div class="bar-row">
        <div class="bar-name">${escapeHtml(t.buyer_name)}</div>
        <div class="bar-track"><div class="bar-fill" style="width:${(t.total_spent / max) * 100}%"></div></div>
        <div class="bar-value">${t.total_spent.toFixed(2)}</div>
      </div>
    `).join('');
  }

  function renderBalances(balances) {
    const tbody = $('#balanceRows');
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
            <span style="font-size:12px;font-weight:600;">${escapeHtml(log.entity_type)} #${log.entity_id}</span>
            <span class="diff-view">${diff}</span>
            <span style="font-size:12px;color:var(--ink-700);text-align:right;">${escapeHtml(log.actor_name || '')}</span>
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

  // ---------------- Boot ----------------

  (function boot() {
    if (state.token && state.expiresAt > Date.now()) {
      enterApp();
    } else {
      sessionStorage.removeItem('mt_admin_token');
      sessionStorage.removeItem('mt_admin_expires_at');
    }
  })();
})();
