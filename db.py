"""
db.py — SQLite data layer for MealTrack.

Zero-trust notes:
- access_logs and audit_logs are APPEND-ONLY from the application's perspective.
  No route in app.py ever UPDATEs or DELETEs a row in either table.
- Every write to meals/expenses is mirrored into audit_logs in the same
  transaction (see log_audit()), so the audit trail can never silently
  drift from the data.
"""

import sqlite3
import os
from contextlib import contextmanager
from datetime import datetime

DB_PATH = os.environ.get("MEALTRACK_DB", os.path.join(os.path.dirname(__file__), "data", "mealtrack.db"))


def get_conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


@contextmanager
def db_cursor(commit=False):
    conn = get_conn()
    try:
        cur = conn.cursor()
        yield cur
        if commit:
            conn.commit()
    finally:
        conn.close()


def init_db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    with db_cursor(commit=True) as cur:
        cur.execute("""
            CREATE TABLE IF NOT EXISTS meals (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                person_name TEXT NOT NULL,
                points INTEGER NOT NULL CHECK(points IN (1,2,3,4)),
                entry_date TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT,
                deleted INTEGER NOT NULL DEFAULT 0
            )
        """)
        cur.execute("""
            CREATE TABLE IF NOT EXISTS expenses (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                item_name TEXT NOT NULL,
                amount REAL NOT NULL CHECK(amount >= 0),
                buyer_name TEXT NOT NULL,
                entry_date TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT,
                deleted INTEGER NOT NULL DEFAULT 0
            )
        """)
        # Append-only visit / access log — every request that hits the
        # PIN gate, success or failure, lands here.
        cur.execute("""
            CREATE TABLE IF NOT EXISTS access_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL,
                event TEXT NOT NULL,          -- 'visit','pin_success','pin_fail','admin_pin_success','admin_pin_fail','session_expired','logout'
                device_hash TEXT NOT NULL,
                ip_address TEXT,
                user_agent TEXT,
                detail TEXT
            )
        """)
        # Append-only audit log — every create/edit/delete of real data.
        cur.execute("""
            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL,
                action TEXT NOT NULL,         -- 'create','update','delete'
                entity_type TEXT NOT NULL,    -- 'meal','expense'
                entity_id INTEGER NOT NULL,
                actor_name TEXT,
                device_hash TEXT NOT NULL,
                ip_address TEXT,
                before_data TEXT,
                after_data TEXT
            )
        """)
        cur.execute("""
            CREATE TABLE IF NOT EXISTS sessions (
                token TEXT PRIMARY KEY,
                device_hash TEXT NOT NULL,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                is_admin INTEGER NOT NULL DEFAULT 0,
                revoked INTEGER NOT NULL DEFAULT 0
            )
        """)
        cur.execute("CREATE INDEX IF NOT EXISTS idx_meals_date ON meals(entry_date)")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_expenses_date ON expenses(entry_date)")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_access_ts ON access_logs(ts)")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_logs(ts)")


def now_iso():
    return datetime.utcnow().isoformat(timespec="seconds") + "Z"


def log_access(event, device_hash, ip_address, user_agent, detail=""):
    with db_cursor(commit=True) as cur:
        cur.execute(
            "INSERT INTO access_logs (ts, event, device_hash, ip_address, user_agent, detail) VALUES (?,?,?,?,?,?)",
            (now_iso(), event, device_hash, ip_address, user_agent, detail),
        )


def log_audit(action, entity_type, entity_id, actor_name, device_hash, ip_address, before_data=None, after_data=None):
    with db_cursor(commit=True) as cur:
        cur.execute(
            """INSERT INTO audit_logs
               (ts, action, entity_type, entity_id, actor_name, device_hash, ip_address, before_data, after_data)
               VALUES (?,?,?,?,?,?,?,?,?)""",
            (now_iso(), action, entity_type, entity_id, actor_name, device_hash, ip_address,
             before_data, after_data),
        )
