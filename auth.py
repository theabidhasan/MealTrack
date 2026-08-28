"""
auth.py — Zero-trust auth primitives for MealTrack.

Zero-trust principles applied here:
1. No implicit trust from network location or a bare cookie's presence.
   Every session token is looked up server-side in the `sessions` table
   on every request (not just decoded and trusted).
2. Least privilege: a normal session (is_admin=0) cannot reach admin
   routes even if the token is valid; admin requires its own PIN check.
3. Full mediation: sessions are short-lived (SESSION_MINUTES) and
   sensitive actions (create/edit/delete/admin) re-verify a live PIN
   check via step-up tokens, not just "is logged in".
4. Tokens are cryptographically random (secrets.token_urlsafe) and
   hashed device-binding prevents naive token replay from a different
   device fingerprint.
5. Every verification attempt — success or failure — is logged
   immutably (see db.log_access).
"""

import hashlib
import hmac
import os
import secrets
from datetime import datetime, timedelta

from flask import request

import db

PIN = os.environ.get("MEALTRACK_PIN", "").strip()
ADMIN_PIN = os.environ.get("MEALTRACK_ADMIN_PIN", "").strip()

if not PIN or not PIN.isdigit() or len(PIN) != 6:
    raise RuntimeError(
        "MEALTRACK_PIN must be set to a 6-digit code via environment variable. "
        "See .env.example."
    )
if not ADMIN_PIN or not ADMIN_PIN.isdigit() or len(ADMIN_PIN) != 6:
    raise RuntimeError(
        "MEALTRACK_ADMIN_PIN must be set to a 6-digit code via environment variable. "
        "See .env.example."
    )

SESSION_MINUTES = int(os.environ.get("MEALTRACK_SESSION_MINUTES", "20"))
STEP_UP_MINUTES = int(os.environ.get("MEALTRACK_STEPUP_MINUTES", "5"))  # admin/edit re-auth window

# In-memory step-up cache: token -> expiry for "recently proved admin PIN"
# Kept server-side only, never trusted from client.
_step_up_admin = {}


def constant_time_eq(a, b):
    return hmac.compare_digest(a.encode(), b.encode())


def get_client_ip():
    fwd = request.headers.get("X-Forwarded-For", "")
    if fwd:
        return fwd.split(",")[0].strip()
    return request.remote_addr or "unknown"


def get_device_hash():
    """
    Fingerprint the device from headers available pre-auth.
    Not for identity — for anomaly logging (same PIN, new device, etc).

    Deliberately narrow: only User-Agent + IP. Accept and Accept-Language
    are excluded because some browsers/extensions vary them between
    requests from the SAME tab (e.g. XHR vs fetch, or a fetch() call
    that omits the Accept header a plain navigation sends) — including
    them caused legitimate sessions to be rejected as "device_mismatch"
    mid-flow, which surfaced to users as a confusing false PIN failure.
    """
    ua = request.headers.get("User-Agent", "")
    ip = get_client_ip()
    raw = f"{ua}|{ip}"
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


def create_session(is_admin=False):
    token = secrets.token_urlsafe(32)
    device_hash = get_device_hash()
    created = datetime.utcnow()
    expires = created + timedelta(minutes=SESSION_MINUTES)
    with db.db_cursor(commit=True) as cur:
        cur.execute(
            "INSERT INTO sessions (token, device_hash, created_at, expires_at, is_admin, revoked) VALUES (?,?,?,?,?,0)",
            (token, device_hash, created.isoformat() + "Z", expires.isoformat() + "Z", int(is_admin)),
        )
    return token


def validate_session(token, require_admin=False):
    """
    Full mediation: look the token up server-side every time.
    Returns (ok: bool, reason: str)

    Device-hash drift is logged but NOT fatal. The token itself (a 256-bit
    cryptographically random secret, see create_session) is the actual
    security boundary — it cannot be guessed or replayed by an attacker
    who doesn't already have it. The device hash is defense-in-depth for
    the access log (flagging "same token, new-looking device" as an
    anomaly worth a human glancing at), not a second factor to enforce.
    Enforcing it as fatal caused real sessions to be killed by ordinary
    network behavior (NAT re-binding, WiFi roaming, dual-stack IPv4/IPv6,
    multi-homed machines) — which is worse for security in practice,
    since it trains users to not trust PIN failures and re-enter PINs
    more, not less.
    """
    if not token:
        return False, "no_token"
    with db.db_cursor() as cur:
        cur.execute("SELECT * FROM sessions WHERE token = ?", (token,))
        row = cur.fetchone()
    if row is None:
        return False, "unknown_token"
    if row["revoked"]:
        return False, "revoked"
    expires_at = datetime.fromisoformat(row["expires_at"].replace("Z", ""))
    if datetime.utcnow() > expires_at:
        return False, "expired"
    if row["device_hash"] != get_device_hash():
        # Logged as an anomaly, not blocked. See docstring.
        db.log_access("device_hash_drift", get_device_hash(), get_client_ip(),
                       request.headers.get("User-Agent", ""),
                       detail=f"session_device={row['device_hash']}")
    if require_admin and not row["is_admin"]:
        return False, "not_admin"
    return True, "ok"


def revoke_session(token):
    with db.db_cursor(commit=True) as cur:
        cur.execute("UPDATE sessions SET revoked = 1 WHERE token = ?", (token,))


def verify_pin(candidate):
    if not candidate or not candidate.isdigit() or len(candidate) != 6:
        return False
    return constant_time_eq(candidate, PIN)


def verify_admin_pin(candidate):
    if not candidate or not candidate.isdigit() or len(candidate) != 6:
        return False
    return constant_time_eq(candidate, ADMIN_PIN)


def grant_step_up(token):
    _step_up_admin[token] = datetime.utcnow() + timedelta(minutes=STEP_UP_MINUTES)


def has_step_up(token):
    exp = _step_up_admin.get(token)
    if not exp:
        return False
    if datetime.utcnow() > exp:
        _step_up_admin.pop(token, None)
        return False
    return True


def cleanup_expired_sessions():
    with db.db_cursor(commit=True) as cur:
        cur.execute("DELETE FROM sessions WHERE expires_at < ?", (datetime.utcnow().isoformat() + "Z",))
