"""
auth.py — Zero-trust auth primitives for MealTrack.

Zero-trust principles applied here:
1. No implicit trust from network location or a bare cookie's presence.
   Every session token is looked up server-side in the `sessions`
   collection on every request (not just decoded and trusted).
2. Least privilege: a normal session (is_admin=0) cannot reach admin
   routes even if the token is valid; admin requires its own PIN check.
   A guest session (is_guest=1) can reach *only* the read-only guest
   endpoints — it is explicitly rejected everywhere else, including the
   normal meal/expense GET routes (see require_session()'s allow_guest
   parameter and app.py).
3. Full mediation: sessions are short-lived (SESSION_MINUTES) and
   sensitive actions (create/edit/delete/admin) re-verify a live PIN
   check via step-up tokens, not just "is logged in".
4. Tokens are cryptographically random (secrets.token_urlsafe) and
   hashed device-binding prevents naive token replay from a different
   device fingerprint.
5. Every verification attempt — success or failure — is logged
   immutably (see db.log_access), and repeated failures are throttled
   (see begin_attempt / finish_success) as a brute-force /
   anti-bot control.

Security-review fix — trusted proxy / X-Forwarded-For:
   The previous version of get_client_ip() took the FIRST address in
   X-Forwarded-For. That header is client-supplied and the first hop is
   whatever the client puts there — a request can arrive with
   "X-Forwarded-For: 1.2.3.4" already attached, and Render's edge proxy
   *appends* its own hop rather than replacing the header, so the
   attacker-chosen value survives as index 0. That let a caller forge
   the IP address recorded in access_logs and, worse, forge their way
   around IP-based rate limiting entirely. The fix is `ProxyFix`
   (werkzeug.middleware.proxy_fix), wired up in app.py, which is told
   exactly how many reverse-proxy hops to trust (1, for Render's edge)
   and derives request.remote_addr from the correct, proxy-appended
   position — never from client-controlled input. get_client_ip() below
   now just reads request.remote_addr.

Datastore note:
   Session and rate-limit state now live in MongoDB Atlas (see db.py)
   instead of a SQL database. This file no longer touches a driver or
   writes a query directly — everything goes through db.py's
   collection-specific functions, so this file only knows the shape of
   the data, not which database engine stores it.
"""

import hashlib
import hmac
import ipaddress
import os
import secrets
from datetime import datetime, timedelta, timezone

from flask import request

import db

PIN = os.environ.get("MEALTRACK_PIN", "").strip()
ADMIN_PIN = os.environ.get("MEALTRACK_ADMIN_PIN", "").strip()
GUEST_PIN = os.environ.get("MEALTRACK_GUEST_PIN", "").strip()


def _require_digit_pin(value, length, env_name):
    if not value or not value.isdigit() or len(value) != length:
        raise RuntimeError(
            f"{env_name} must be set to a {length}-digit code via environment variable. "
            "See .env.example."
        )


_require_digit_pin(PIN, 6, "MEALTRACK_PIN")
_require_digit_pin(ADMIN_PIN, 6, "MEALTRACK_ADMIN_PIN")
_require_digit_pin(GUEST_PIN, 5, "MEALTRACK_GUEST_PIN")

if len({PIN, ADMIN_PIN, GUEST_PIN}) < 3:
    raise RuntimeError(
        "MEALTRACK_PIN, MEALTRACK_ADMIN_PIN, and MEALTRACK_GUEST_PIN must all be "
        "different from each other."
    )

SESSION_MINUTES = int(os.environ.get("MEALTRACK_SESSION_MINUTES", "20"))
STEP_UP_MINUTES = int(os.environ.get("MEALTRACK_STEPUP_MINUTES", "5"))  # admin/edit re-auth window

# --- Rate limiting (brute-force / anti-bot) -----------------------------
# A 5-digit guest PIN has only 100,000 combinations and a 6-digit PIN
# 1,000,000 — both are guessable by an unthrottled script in minutes.
# These buckets are independent so hammering the guest PIN can't lock a
# real household member out of the main app, and vice versa.
RATE_LIMIT_MAX_ATTEMPTS = int(os.environ.get("MEALTRACK_RATE_LIMIT_MAX_ATTEMPTS", "8"))
RATE_LIMIT_WINDOW_MINUTES = int(os.environ.get("MEALTRACK_RATE_LIMIT_WINDOW_MINUTES", "10"))

# Security-review fix — rate-limit bypass via User-Agent rotation:
#   The device-scoped bucket above is keyed on IP + a hash of the
#   User-Agent header. User-Agent is plain client-supplied input with no
#   server-side validation, so a scripted attacker can send a different
#   (even nonsensical) User-Agent on every single request. That mints a
#   brand-new, never-before-seen bucket key each guess, so
#   count_rate_limit_events() for that key is always 0 and the device
#   bucket never engages — a 5- or 6-digit PIN can then be brute-forced
#   at full network speed. The IP-only bucket below closes that gap: it
#   is keyed on request.remote_addr alone, which (per get_client_ip()'s
#   docstring) is resolved by ProxyFix from the real TCP peer and cannot
#   be changed request-to-request by anything the client sends. A
#   request is throttled if EITHER bucket is over its limit. This bucket
#   intentionally has a higher default ceiling than the per-device one,
#   since a busy shared-IP household (multiple real devices, one NAT'd
#   IP) must not be locked out by normal use.
IP_RATE_LIMIT_MAX_ATTEMPTS = int(os.environ.get("MEALTRACK_IP_RATE_LIMIT_MAX_ATTEMPTS", "20"))
IP_RATE_LIMIT_WINDOW_MINUTES = int(os.environ.get("MEALTRACK_IP_RATE_LIMIT_WINDOW_MINUTES", "10"))


def _env_int(name, default):
    try:
        return int((os.environ.get(name) or "").strip() or default)
    except ValueError:
        return default


# Security-review fix - distributed / IPv6-rotating brute force:
#   Per-IP and per-device buckets can't stop an attacker who has many source
#   addresses (a single IPv6 /64 is 2^64 of them). So PIN-checking endpoints
#   ALSO share two GLOBAL failed-attempt budgets - one short window, one daily -
#   that no amount of address rotation can sidestep. When a budget is spent,
#   every PIN attempt to that endpoint (including a correct one) is refused
#   until the window rolls over. Trade-off, deliberately accepted: someone
#   who spends the budget can lock the household out of sign-in for up to one
#   window. Set a value to 0 to disable that budget. The defaults are far
#   above what real household use produces (a handful of typos a day).
GLOBAL_RATE_LIMIT_MAX_ATTEMPTS = _env_int("MEALTRACK_GLOBAL_RATE_LIMIT_MAX_ATTEMPTS", 40)
GLOBAL_RATE_LIMIT_WINDOW_MINUTES = _env_int("MEALTRACK_GLOBAL_RATE_LIMIT_WINDOW_MINUTES", 10)
GLOBAL_DAILY_RATE_LIMIT_MAX_ATTEMPTS = _env_int("MEALTRACK_GLOBAL_DAILY_RATE_LIMIT_MAX_ATTEMPTS", 200)

# Per-IP cap on how many sessions may be CREATED. Without it, anyone holding a
# valid PIN can sign in over and over, and every fresh session gets a fresh
# AI-chat quota (see ai_chat.py) - a way to burn the household's AI budget.
SESSION_CREATE_MAX_PER_IP = _env_int("MEALTRACK_SESSION_CREATE_MAX_PER_IP", 15)
SESSION_CREATE_WINDOW_MINUTES = _env_int("MEALTRACK_SESSION_CREATE_WINDOW_MINUTES", 10)


class SessionCreationLimited(Exception):
    """Raised by create_session() when this IP has opened too many sessions."""


def constant_time_eq(a, b):
    return hmac.compare_digest(a.encode(), b.encode())


def get_client_ip():
    """
    Returns the caller's IP as resolved by ProxyFix (see app.py), which
    trusts exactly one reverse-proxy hop (Render's edge) and ignores any
    additional X-Forwarded-For entries a client tries to inject. Do not
    read the X-Forwarded-For header directly here - see module docstring.
    This is the exact address, used for logging. Rate limiting uses
    client_ip_bucket() instead.
    """
    return request.remote_addr or "unknown"


def client_ip_bucket():
    """
    The identity that rate limits count against.

    Security-review fix - IPv6 rotation: one home connection is normally
    delegated a whole /64 (2^64 addresses). Counting each exact IPv6 address
    separately would hand an attacker a fresh bucket per request. IPv6
    clients are therefore bucketed by their /64 network; IPv4-mapped IPv6
    is unwrapped to plain IPv4; IPv4 is used as-is.
    """
    raw = request.remote_addr or "unknown"
    try:
        ip = ipaddress.ip_address(raw)
    except ValueError:
        return raw
    if ip.version == 6:
        if ip.ipv4_mapped is not None:
            return str(ip.ipv4_mapped)
        return str(ipaddress.ip_network((ip, 64), strict=False))
    return str(ip)


def get_device_hash():
    """
    Fingerprint the device from headers available pre-auth.
    Not for identity - for anomaly logging (same PIN, new device, etc).

    Deliberately narrow: only User-Agent + IP. Accept and Accept-Language
    are excluded because some browsers/extensions vary them between
    requests from the SAME tab (e.g. XHR vs fetch, or a fetch() call
    that omits the Accept header a plain navigation sends) - including
    them caused legitimate sessions to be rejected as "device_mismatch"
    mid-flow, which surfaced to users as a confusing false PIN failure.
    The IP component is the rate-limit bucket (/64 for IPv6), so a device
    that merely rotates its IPv6 privacy address keeps one fingerprint.
    """
    ua = request.headers.get("User-Agent", "")
    raw = f"{ua}|{client_ip_bucket()}"
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


def rate_limit_key():
    """Combines IP bucket + device hash so a shared household IP doesn't lock
    everyone out from one member's typos, while still throttling a
    single actor hammering the endpoint."""
    return f"{client_ip_bucket()}|{get_device_hash()}"


def ip_rate_limit_key():
    """IP bucket alone, with no device-hash component. Unlike
    rate_limit_key() above, this cannot be reset to a fresh bucket by an
    attacker simply sending a different User-Agent on each request."""
    return client_ip_bucket()


def begin_attempt(bucket):
    """
    Call BEFORE checking a PIN. Reserves one attempt in each of four budgets
    (this device, this IP bucket, the global short window, the global daily
    window). Returns (handle, None) when admitted, or (None, scope) when
    refused, where scope is "device" | "ip" | "global" | "global_day".

    Because the attempt is recorded up-front (see db.reserve_rate_limit_slot),
    concurrent requests can't overshoot a limit, and a wrong PIN needs no
    separate "record failure" step. On a correct PIN call finish_success()
    to give the attempt back.
    """
    plan = (
        ("device", bucket, rate_limit_key(),
         RATE_LIMIT_WINDOW_MINUTES, RATE_LIMIT_MAX_ATTEMPTS),
        ("ip", f"{bucket}_ip", ip_rate_limit_key(),
         IP_RATE_LIMIT_WINDOW_MINUTES, IP_RATE_LIMIT_MAX_ATTEMPTS),
        ("global", f"{bucket}_global", "global",
         GLOBAL_RATE_LIMIT_WINDOW_MINUTES, GLOBAL_RATE_LIMIT_MAX_ATTEMPTS),
        ("global_day", f"{bucket}_global_day", "global",
         24 * 60, GLOBAL_DAILY_RATE_LIMIT_MAX_ATTEMPTS),
    )
    handle = []
    for scope, bucket_name, key, minutes, limit in plan:
        if limit <= 0:
            continue  # this budget is switched off
        event_id = db.reserve_rate_limit_slot(
            bucket_name, key, db.now_iso_minus_minutes(minutes), limit)
        if event_id is None:
            db.delete_rate_limit_events_by_id([eid for _, eid in handle])
            return None, scope
        handle.append((scope, event_id))
    return handle, None


def finish_success(bucket, handle):
    """
    Called on a correct PIN. Clears this device's and IP bucket's failures (so
    one slow-fingered success doesn't leave stale failures counting toward a
    lockout) and gives back the attempt held against the GLOBAL budgets - a
    legitimate sign-in must not eat into the shared failed-attempt allowance.
    """
    db.clear_rate_limit_events(bucket, rate_limit_key())
    db.clear_rate_limit_events(f"{bucket}_ip", ip_rate_limit_key())
    db.delete_rate_limit_events_by_id(
        [eid for scope, eid in (handle or []) if scope in ("global", "global_day")])


def hash_token(token):
    """Session tokens are only ever stored / looked up by this hash."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def token_ref(token):
    """Short, non-reversible session reference for the audit trail."""
    return hash_token(token)[:12]


def create_session(is_admin=False, is_guest=False):
    # Per-IP cap on session creation (see SESSION_CREATE_MAX_PER_IP). A PIN
    # holder can otherwise mint unlimited sessions, each with its own quotas.
    if SESSION_CREATE_MAX_PER_IP > 0:
        slot = db.reserve_rate_limit_slot(
            "session_create", client_ip_bucket(),
            db.now_iso_minus_minutes(SESSION_CREATE_WINDOW_MINUTES),
            SESSION_CREATE_MAX_PER_IP)
        if slot is None:
            raise SessionCreationLimited()
    token = secrets.token_urlsafe(32)
    device_hash = get_device_hash()
    created = datetime.utcnow()
    expires = created + timedelta(minutes=SESSION_MINUTES)
    db.insert_session(
        hash_token(token), device_hash,
        created.isoformat() + "Z", expires.isoformat() + "Z",
        is_admin, is_guest,
    )
    return token


def validate_session(token, require_admin=False, allow_guest=False):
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

    `allow_guest` is False by default: a guest session is rejected by
    every route unless the route explicitly opts in (the read-only
    /api/guest/* endpoints). This is what stops a guest token — issued
    from a 5-digit PIN that's meant to be shared more freely — from ever
    reaching the meal/expense write routes, or even their GET routes.
    """
    if not token or not isinstance(token, str) or len(token) > 256:
        return False, "no_token"
    row = db.get_session(hash_token(token))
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
    if row["is_guest"] and not allow_guest:
        return False, "guest_forbidden"
    if require_admin and not row["is_admin"]:
        return False, "not_admin"
    return True, "ok"


def revoke_session(token):
    db.revoke_session(hash_token(token))


def verify_pin(candidate):
    if not candidate or not candidate.isdigit() or len(candidate) != 6:
        return False
    return constant_time_eq(candidate, PIN)


def verify_admin_pin(candidate):
    if not candidate or not candidate.isdigit() or len(candidate) != 6:
        return False
    return constant_time_eq(candidate, ADMIN_PIN)


def verify_guest_pin(candidate):
    if not candidate or not candidate.isdigit() or len(candidate) != 5:
        return False
    return constant_time_eq(candidate, GUEST_PIN)


def grant_step_up(token):
    """
    Step-up state lives in the `sessions` document itself
    (step_up_expires_at field) instead of a process-local dict. A
    process-local dict is invisible to Gunicorn's other worker processes,
    which under multi-worker deployment (the README's own `gunicorn -w 4`
    example) caused an intermittent bug: a step-up granted by the worker
    that handled /api/auth/step-up wasn't visible when the very next
    save/delete request landed on a *different* worker, producing a
    spurious "step_up_required" rejection a few seconds after the user
    correctly entered their PIN. Storing it in MongoDB makes it visible
    to every worker, since they all connect to the same Atlas cluster.
    """
    expires = (datetime.utcnow() + timedelta(minutes=STEP_UP_MINUTES)).isoformat() + "Z"
    db.set_step_up(hash_token(token), expires)


def has_step_up(token):
    if not token or not isinstance(token, str) or len(token) > 256:
        return False
    row = db.get_session(hash_token(token))
    if not row or not row.get("step_up_expires_at"):
        return False
    expires_at = datetime.fromisoformat(row["step_up_expires_at"].replace("Z", ""))
    return datetime.utcnow() <= expires_at


def cleanup_expired_sessions():
    """Deletes sessions whose expiry has passed. This existed before but was
    never actually called from anywhere, so the `sessions` collection just
    grew forever. There's no cron/scheduler in this deployment (a single
    Render web service), so this is called with low probability from the
    login routes in app.py instead — cheap, and frequent enough for a
    household-scale app's traffic. The cutoff is built with the exact same
    "utcnow().isoformat() + Z" shape create_session() uses for expires_at,
    so the Mongo string comparison in db.delete_sessions_older_than always
    orders correctly (see that function's docstring)."""
    cutoff = datetime.utcnow().isoformat() + "Z"
    db.delete_sessions_older_than(cutoff)
