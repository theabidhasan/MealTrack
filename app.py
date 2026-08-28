"""
app.py — MealTrack: meal-point tracker + shared expense ledger.

Zero-trust posture (see auth.py for details):
  - Every request re-validates the session server-side (no implicit trust).
  - Sensitive actions (add/edit/delete, admin dashboard) require a
    "step-up" PIN re-check on top of a valid session.
  - Every visit attempt (success + failure) is written to access_logs.
  - Every data mutation is written to audit_logs in the same request.
"""

import json
import os
from datetime import datetime
from functools import wraps

from dotenv import load_dotenv
load_dotenv()  # loads .env for local `python app.py` runs; harmless if absent

from flask import Flask, request, jsonify, render_template, g

import db
import auth

app = Flask(__name__)
db.init_db()


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def get_token():
    return request.headers.get("X-Session-Token") or request.cookies.get("mt_session")


def require_session(require_admin=False):
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            token = get_token()
            ok, reason = auth.validate_session(token, require_admin=require_admin)
            if not ok:
                db.log_access(
                    "session_expired" if reason == "expired" else "session_reject",
                    auth.get_device_hash(), auth.get_client_ip(),
                    request.headers.get("User-Agent", ""), detail=reason,
                )
                return jsonify({"ok": False, "error": "unauthorized", "reason": reason}), 401
            g.token = token
            return fn(*args, **kwargs)
        return wrapper
    return decorator


def require_step_up(fn):
    """Sensitive write actions require a fresh admin-style PIN re-check."""
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not auth.has_step_up(g.token):
            return jsonify({"ok": False, "error": "step_up_required"}), 403
        return fn(*args, **kwargs)
    return wrapper


def actor_name():
    data = request.get_json(force=True, silent=True) or {}
    return data.get("actor_name") or request.headers.get("X-Actor-Name") or "unknown"


# ---------------------------------------------------------------------------
# Page routes
# ---------------------------------------------------------------------------

@app.route("/")
def index():
    db.log_access("visit", auth.get_device_hash(), auth.get_client_ip(),
                   request.headers.get("User-Agent", ""))
    return render_template("index.html")


@app.route("/admin")
def admin_page():
    db.log_access("visit_admin_page", auth.get_device_hash(), auth.get_client_ip(),
                   request.headers.get("User-Agent", ""))
    return render_template("admin.html")


# ---------------------------------------------------------------------------
# Auth routes
# ---------------------------------------------------------------------------

@app.route("/api/auth/login", methods=["POST"])
def login():
    data = request.get_json(force=True, silent=True) or {}
    pin = str(data.get("pin", ""))
    device_hash = auth.get_device_hash()
    ip = auth.get_client_ip()
    ua = request.headers.get("User-Agent", "")

    if auth.verify_pin(pin):
        token = auth.create_session(is_admin=False)
        db.log_access("pin_success", device_hash, ip, ua)
        return jsonify({"ok": True, "token": token, "expires_in_min": auth.SESSION_MINUTES})
    else:
        db.log_access("pin_fail", device_hash, ip, ua, detail=f"len={len(pin)}")
        return jsonify({"ok": False, "error": "invalid_pin"}), 401


@app.route("/api/auth/step-up", methods=["POST"])
@require_session()
def step_up():
    """Re-verify PIN before allowing add/edit/delete — proves 'still you'."""
    data = request.get_json(force=True, silent=True) or {}
    pin = str(data.get("pin", ""))
    device_hash = auth.get_device_hash()
    ip = auth.get_client_ip()
    ua = request.headers.get("User-Agent", "")

    if auth.verify_pin(pin):
        auth.grant_step_up(g.token)
        db.log_access("step_up_success", device_hash, ip, ua)
        return jsonify({"ok": True, "valid_for_min": auth.STEP_UP_MINUTES})
    else:
        db.log_access("step_up_fail", device_hash, ip, ua)
        return jsonify({"ok": False, "error": "invalid_pin"}), 401


@app.route("/api/auth/admin-login", methods=["POST"])
def admin_login():
    data = request.get_json(force=True, silent=True) or {}
    pin = str(data.get("pin", ""))
    device_hash = auth.get_device_hash()
    ip = auth.get_client_ip()
    ua = request.headers.get("User-Agent", "")

    if auth.verify_admin_pin(pin):
        token = auth.create_session(is_admin=True)
        auth.grant_step_up(token)
        db.log_access("admin_pin_success", device_hash, ip, ua)
        return jsonify({"ok": True, "token": token, "expires_in_min": auth.SESSION_MINUTES})
    else:
        db.log_access("admin_pin_fail", device_hash, ip, ua)
        return jsonify({"ok": False, "error": "invalid_admin_pin"}), 401


@app.route("/api/auth/logout", methods=["POST"])
@require_session()
def logout():
    auth.revoke_session(g.token)
    db.log_access("logout", auth.get_device_hash(), auth.get_client_ip(),
                   request.headers.get("User-Agent", ""))
    return jsonify({"ok": True})


@app.route("/api/auth/status")
def status():
    token = get_token()
    ok, reason = auth.validate_session(token)
    admin_ok = False
    if ok:
        admin_ok, _ = auth.validate_session(token, require_admin=True)
    return jsonify({"ok": ok, "reason": reason, "is_admin": admin_ok,
                     "step_up_active": auth.has_step_up(token) if ok else False})


# ---------------------------------------------------------------------------
# Meals
# ---------------------------------------------------------------------------

@app.route("/api/meals", methods=["GET"])
@require_session()
def list_meals():
    with db.db_cursor() as cur:
        cur.execute("SELECT * FROM meals WHERE deleted = 0 ORDER BY entry_date DESC, id DESC")
        rows = [dict(r) for r in cur.fetchall()]
    return jsonify({"ok": True, "meals": rows})


@app.route("/api/meals", methods=["POST"])
@require_session()
@require_step_up
def add_meal():
    data = request.get_json(force=True, silent=True) or {}
    name = (data.get("person_name") or "").strip()
    points = data.get("points")

    if not name:
        return jsonify({"ok": False, "error": "person_name required"}), 400
    try:
        points = int(points)
    except (TypeError, ValueError):
        return jsonify({"ok": False, "error": "points must be an integer"}), 400
    if points not in (1, 2, 3, 4):
        return jsonify({"ok": False, "error": "points must be 1, 2, 3, or 4"}), 400

    entry_date = data.get("entry_date") or datetime.utcnow().strftime("%Y-%m-%d")
    now = db.now_iso()

    with db.db_cursor(commit=True) as cur:
        cur.execute(
            "INSERT INTO meals (person_name, points, entry_date, created_at) VALUES (?,?,?,?)",
            (name, points, entry_date, now),
        )
        new_id = cur.lastrowid

    after = {"id": new_id, "person_name": name, "points": points, "entry_date": entry_date}
    db.log_audit("create", "meal", new_id, actor_name(), auth.get_device_hash(),
                 auth.get_client_ip(), before_data=None, after_data=json.dumps(after))
    return jsonify({"ok": True, "meal": after})


@app.route("/api/meals/<int:meal_id>", methods=["PUT"])
@require_session()
@require_step_up
def edit_meal(meal_id):
    data = request.get_json(force=True, silent=True) or {}
    with db.db_cursor() as cur:
        cur.execute("SELECT * FROM meals WHERE id = ? AND deleted = 0", (meal_id,))
        row = cur.fetchone()
    if row is None:
        return jsonify({"ok": False, "error": "not_found"}), 404

    before = dict(row)
    name = (data.get("person_name") or row["person_name"]).strip()
    points = data.get("points", row["points"])
    try:
        points = int(points)
    except (TypeError, ValueError):
        return jsonify({"ok": False, "error": "points must be an integer"}), 400
    if points not in (1, 2, 3, 4):
        return jsonify({"ok": False, "error": "points must be 1, 2, 3, or 4"}), 400
    entry_date = data.get("entry_date") or row["entry_date"]

    with db.db_cursor(commit=True) as cur:
        cur.execute(
            "UPDATE meals SET person_name=?, points=?, entry_date=?, updated_at=? WHERE id=?",
            (name, points, entry_date, db.now_iso(), meal_id),
        )

    after = {"id": meal_id, "person_name": name, "points": points, "entry_date": entry_date}
    db.log_audit("update", "meal", meal_id, actor_name(), auth.get_device_hash(),
                 auth.get_client_ip(), before_data=json.dumps(dict(before)), after_data=json.dumps(after))
    return jsonify({"ok": True, "meal": after})


@app.route("/api/meals/<int:meal_id>", methods=["DELETE"])
@require_session()
@require_step_up
def delete_meal(meal_id):
    with db.db_cursor() as cur:
        cur.execute("SELECT * FROM meals WHERE id = ? AND deleted = 0", (meal_id,))
        row = cur.fetchone()
    if row is None:
        return jsonify({"ok": False, "error": "not_found"}), 404

    with db.db_cursor(commit=True) as cur:
        cur.execute("UPDATE meals SET deleted = 1, updated_at = ? WHERE id = ?", (db.now_iso(), meal_id))

    db.log_audit("delete", "meal", meal_id, actor_name(), auth.get_device_hash(),
                 auth.get_client_ip(), before_data=json.dumps(dict(row)), after_data=None)
    return jsonify({"ok": True})


# ---------------------------------------------------------------------------
# Expenses
# ---------------------------------------------------------------------------

@app.route("/api/expenses", methods=["GET"])
@require_session()
def list_expenses():
    with db.db_cursor() as cur:
        cur.execute("SELECT * FROM expenses WHERE deleted = 0 ORDER BY entry_date DESC, id DESC")
        rows = [dict(r) for r in cur.fetchall()]
    return jsonify({"ok": True, "expenses": rows})


@app.route("/api/expenses", methods=["POST"])
@require_session()
@require_step_up
def add_expense():
    data = request.get_json(force=True, silent=True) or {}
    item_name = (data.get("item_name") or "").strip()
    buyer_name = (data.get("buyer_name") or "").strip()
    amount = data.get("amount")

    if not item_name or not buyer_name:
        return jsonify({"ok": False, "error": "item_name and buyer_name required"}), 400
    try:
        amount = float(amount)
    except (TypeError, ValueError):
        return jsonify({"ok": False, "error": "amount must be a number"}), 400
    if amount < 0:
        return jsonify({"ok": False, "error": "amount must be >= 0"}), 400

    entry_date = data.get("entry_date") or datetime.utcnow().strftime("%Y-%m-%d")
    now = db.now_iso()

    with db.db_cursor(commit=True) as cur:
        cur.execute(
            "INSERT INTO expenses (item_name, amount, buyer_name, entry_date, created_at) VALUES (?,?,?,?,?)",
            (item_name, amount, buyer_name, entry_date, now),
        )
        new_id = cur.lastrowid

    after = {"id": new_id, "item_name": item_name, "amount": amount, "buyer_name": buyer_name, "entry_date": entry_date}
    db.log_audit("create", "expense", new_id, actor_name(), auth.get_device_hash(),
                 auth.get_client_ip(), before_data=None, after_data=json.dumps(after))
    return jsonify({"ok": True, "expense": after})


@app.route("/api/expenses/<int:expense_id>", methods=["PUT"])
@require_session()
@require_step_up
def edit_expense(expense_id):
    data = request.get_json(force=True, silent=True) or {}
    with db.db_cursor() as cur:
        cur.execute("SELECT * FROM expenses WHERE id = ? AND deleted = 0", (expense_id,))
        row = cur.fetchone()
    if row is None:
        return jsonify({"ok": False, "error": "not_found"}), 404

    before = dict(row)
    item_name = (data.get("item_name") or row["item_name"]).strip()
    buyer_name = (data.get("buyer_name") or row["buyer_name"]).strip()
    amount = data.get("amount", row["amount"])
    try:
        amount = float(amount)
    except (TypeError, ValueError):
        return jsonify({"ok": False, "error": "amount must be a number"}), 400
    if amount < 0:
        return jsonify({"ok": False, "error": "amount must be >= 0"}), 400
    entry_date = data.get("entry_date") or row["entry_date"]

    with db.db_cursor(commit=True) as cur:
        cur.execute(
            "UPDATE expenses SET item_name=?, amount=?, buyer_name=?, entry_date=?, updated_at=? WHERE id=?",
            (item_name, amount, buyer_name, entry_date, db.now_iso(), expense_id),
        )

    after = {"id": expense_id, "item_name": item_name, "amount": amount, "buyer_name": buyer_name, "entry_date": entry_date}
    db.log_audit("update", "expense", expense_id, actor_name(), auth.get_device_hash(),
                 auth.get_client_ip(), before_data=json.dumps(dict(before)), after_data=json.dumps(after))
    return jsonify({"ok": True, "expense": after})


@app.route("/api/expenses/<int:expense_id>", methods=["DELETE"])
@require_session()
@require_step_up
def delete_expense(expense_id):
    with db.db_cursor() as cur:
        cur.execute("SELECT * FROM expenses WHERE id = ? AND deleted = 0", (expense_id,))
        row = cur.fetchone()
    if row is None:
        return jsonify({"ok": False, "error": "not_found"}), 404

    with db.db_cursor(commit=True) as cur:
        cur.execute("UPDATE expenses SET deleted = 1, updated_at = ? WHERE id = ?", (db.now_iso(), expense_id))

    db.log_audit("delete", "expense", expense_id, actor_name(), auth.get_device_hash(),
                 auth.get_client_ip(), before_data=json.dumps(dict(row)), after_data=None)
    return jsonify({"ok": True})


# ---------------------------------------------------------------------------
# Admin: analytics + security logs
# ---------------------------------------------------------------------------

@app.route("/api/admin/summary")
@require_session(require_admin=True)
def admin_summary():
    with db.db_cursor() as cur:
        cur.execute("SELECT person_name, SUM(points) as total_points, COUNT(*) as meal_count FROM meals WHERE deleted=0 GROUP BY person_name ORDER BY total_points DESC")
        meal_totals = [dict(r) for r in cur.fetchall()]

        cur.execute("SELECT buyer_name, SUM(amount) as total_spent, COUNT(*) as item_count FROM expenses WHERE deleted=0 GROUP BY buyer_name ORDER BY total_spent DESC")
        expense_totals = [dict(r) for r in cur.fetchall()]

        cur.execute("SELECT SUM(points) as total_points FROM meals WHERE deleted=0")
        total_points = cur.fetchone()["total_points"] or 0

        cur.execute("SELECT SUM(amount) as total_amount FROM expenses WHERE deleted=0")
        total_amount = cur.fetchone()["total_amount"] or 0

        cur.execute("SELECT entry_date, SUM(points) as points FROM meals WHERE deleted=0 GROUP BY entry_date ORDER BY entry_date")
        meals_by_date = [dict(r) for r in cur.fetchall()]

        cur.execute("SELECT entry_date, SUM(amount) as amount FROM expenses WHERE deleted=0 GROUP BY entry_date ORDER BY entry_date")
        expenses_by_date = [dict(r) for r in cur.fetchall()]

    rate_per_point = (total_amount / total_points) if total_points else 0

    # Per-person balance: what they spent minus what they "owe" based on meal share
    balances = []
    person_points = {r["person_name"]: r["total_points"] for r in meal_totals}
    person_spent = {r["buyer_name"]: r["total_spent"] for r in expense_totals}
    all_names = set(person_points) | set(person_spent)
    for name in all_names:
        pts = person_points.get(name, 0)
        spent = person_spent.get(name, 0)
        owed = pts * rate_per_point
        balances.append({
            "name": name,
            "points": pts,
            "spent": round(spent, 2),
            "owed_for_meals": round(owed, 2),
            "net": round(spent - owed, 2),  # positive = should be paid back
        })
    balances.sort(key=lambda b: -b["net"])

    return jsonify({
        "ok": True,
        "meal_totals": meal_totals,
        "expense_totals": expense_totals,
        "total_points": total_points,
        "total_amount": round(total_amount, 2),
        "rate_per_point": round(rate_per_point, 2),
        "meals_by_date": meals_by_date,
        "expenses_by_date": expenses_by_date,
        "balances": balances,
    })


@app.route("/api/admin/access-logs")
@require_session(require_admin=True)
def admin_access_logs():
    limit = min(int(request.args.get("limit", 200)), 1000)
    with db.db_cursor() as cur:
        cur.execute("SELECT * FROM access_logs ORDER BY id DESC LIMIT ?", (limit,))
        rows = [dict(r) for r in cur.fetchall()]
    return jsonify({"ok": True, "logs": rows})


@app.route("/api/admin/audit-logs")
@require_session(require_admin=True)
def admin_audit_logs():
    limit = min(int(request.args.get("limit", 200)), 1000)
    with db.db_cursor() as cur:
        cur.execute("SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?", (limit,))
        rows = [dict(r) for r in cur.fetchall()]
    return jsonify({"ok": True, "logs": rows})


@app.route("/api/admin/sessions")
@require_session(require_admin=True)
def admin_sessions():
    with db.db_cursor() as cur:
        cur.execute("SELECT token, device_hash, created_at, expires_at, is_admin, revoked FROM sessions ORDER BY created_at DESC LIMIT 100")
        rows = [dict(r) for r in cur.fetchall()]
    for r in rows:
        r["token"] = r["token"][:8] + "…"  # never expose full token, even to admin UI
    return jsonify({"ok": True, "sessions": rows})


if __name__ == "__main__":
    debug = os.environ.get("FLASK_DEBUG", "0") == "1"
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=debug)
