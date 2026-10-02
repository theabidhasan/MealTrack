"""
app.py — MealTrack: meal-point tracker + shared expense ledger.

Zero-trust posture (see auth.py for details):
  - Every request re-validates the session server-side (no implicit trust).
  - Sensitive actions (add/edit/delete, admin dashboard) require a
    "step-up" PIN re-check on top of a valid session.
  - Every visit attempt (success + failure) is written to access_logs.
  - Every data mutation is written to audit_logs in the same request.
  - Guest sessions (5-digit PIN) can reach only the read-only /api/guest/*
    routes — see auth.validate_session's allow_guest parameter.

Security-review fixes applied in this revision (see auth.py / db.py for
the detailed writeups):
  1. ProxyFix is wired in below so request.remote_addr reflects the real
     client IP behind Render's single reverse-proxy hop, instead of a
     raw, spoofable X-Forwarded-For header.
  2. Rate limiting on every PIN-checking endpoint (login, admin-login,
     guest-login, step-up) — previously unthrottled, so a 5- or 6-digit
     PIN could be brute-forced by an unthrottled script.
  3. Security response headers (CSP, HSTS, X-Frame-Options, nosniff,
     Referrer-Policy) are now set directly by the app, since a Render
     web service has no Nginx layer in front of it to add them (the
     README's Nginx config only applies to a self-hosted VM deployment).
  4. `limit` query params on the log endpoints are parsed defensively
     instead of via a bare int() that could 500 on non-numeric input.
  5. Global JSON error handlers for 404/405/413/500/etc so a bad request
     never returns an HTML error page to a fetch() caller expecting JSON
     (see error_handlers section below) — this was the actual root cause
     of "edit/delete not working": the frontend calls res.json() on
     every response, and a non-JSON error page throws inside apiFetch,
     which surfaced as the button silently doing nothing.
  6. MongoDB Atlas is now the ONLY datastore (see db.py) — Postgres has
     been removed entirely, and so has the separate admin-configurable
     "MongoDB Atlas backup" mirror (mongo_backup.py and its settings
     routes): mirroring Mongo into Mongo would be redundant now that
     Mongo Atlas itself is the persistent, non-ephemeral store. This
     also means "Settings" no longer exists as an admin tab.

AI assistant (this revision): a read-only "Assistant" tab answers questions
about the ledger via Gemini (Google AI Studio's free tier), OpenRouter
(default model: Kimi K3), and/or Groq. The pipeline lives in ai_chat.py, the
provider settings in ai_providers.py; the routes are /api/chat and
/api/chat/status below. It needs GEMINI_API_KEY, OPENROUTER_API_KEY and/or
GROQ_API_KEY — without any of these the app runs exactly as before and the
tab just explains how to enable it. When more than one is set, each person
picks the provider in the tab. Guest sessions are rejected (same
least-privilege rule as every non-guest route).

Token-usage ledger (this revision): every successful /api/chat answer's
token count (prompt/completion/total, from the provider's own `usage`
field) is written to MongoDB Atlas via db.log_token_usage, keyed by the
same device_hash fingerprint used everywhere else in this file — never a
name or account, since this app has none. Visibility is admin-only:
/api/admin/token-usage (per-device summary + all-time totals) and
/api/admin/token-usage/log (raw per-question log) both require
require_admin=True, so a normal household session gets the same 401 it
would from /api/admin/summary. The chat text itself is still never stored
(see ai_chat.py's privacy note) — only how many tokens were spent, by which
device/provider/model, and when.

Bug fixes applied in this revision:
  1. Step-up expiring (5 min window) between page-load and clicking
     Edit/Delete returned a well-formed 403 that the frontend showed as
     a dead-end toast instead of re-opening the step-up modal and
     retrying automatically. See static/js/app.js apiFetch/withStepUpRetry.
  2. request.get_json(force=True) raised a raw 400 with an HTML body on
     malformed/absent JSON, which is not what apiFetch expects — now
     handled by get_json_body() below, which always returns a dict.
"""

import base64
import gzip
import hashlib
import json
import math
import os
import random
import re
import threading
import time
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from functools import wraps
from types import SimpleNamespace

from dotenv import load_dotenv
load_dotenv()  # loads .env for local `python app.py` runs; harmless if absent

from flask import Flask, request, jsonify, render_template, g
from markupsafe import Markup
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.exceptions import HTTPException

import db
import auth
import ai_chat

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 256 * 1024  # 256KB — this app never needs more; blocks oversized-body abuse
# Performance fix: Flask's default here (no explicit max-age) means every
# static CSS/JS file is fetched with a full round-trip on every single page
# load, even when the file hasn't changed since the last visit — the browser
# still has to ask and get a 304 back. An hour is a deliberately modest
# cache lifetime (not e.g. a year): this app has no cache-busting / content
# hashing in its static filenames, so a long-lived cache would mean a
# household member could keep running yesterday's JS against today's API for
# up to that long after a deploy. An hour caps that window to something
# short while still meaning most of a household's day-to-day page loads for
# a given file are served straight from the browser cache with zero network
# round-trip at all, not just a cheap 304.
app.config["SEND_FILE_MAX_AGE_DEFAULT"] = 3600
db.open_pool()
db.init_db()

# The three templates (index/admin/guest) each carry one tiny inline
# <script> in <head> that applies a saved theme before first paint — done
# inline specifically so it runs before style.css loads and the page never
# flashes the wrong theme. A strict CSP with a bare `script-src 'self'`
# would silently block that inline block in every real browser (Flask's
# test client doesn't enforce CSP at all, which is why this stayed
# unnoticed) — the fix is not to loosen the policy to 'unsafe-inline'
# (that would allow *any* inline script, injected or not), but to
# allow-list this exact script's SHA-256 hash. The hash is computed here
# from the actual template text rather than hardcoded, so it can never
# silently drift out of sync if the script is ever edited later.
THEME_SCRIPT = (
    "\n"
    "  try {\n"
    "    var t = localStorage.getItem('mt-theme');\n"
    "    if (t === 'light' || t === 'dark' || t === 'midnight') "
    "document.documentElement.setAttribute('data-theme', t);\n"
    "  } catch (e) {}\n"
)
THEME_SCRIPT_CSP_HASH = "sha256-" + base64.b64encode(
    hashlib.sha256(THEME_SCRIPT.encode("utf-8")).digest()
).decode("ascii")


@app.context_processor
def inject_theme_script():
    """Makes {{ theme_script }} available to every template so the inline
    block's source lives in exactly one place (here) instead of being
    copy-pasted three times where it could drift from the hash above.
    Marked safe deliberately: this is fixed, hardcoded JS the app itself
    defines (never user input), so Jinja's autoescaping — which would
    otherwise turn every ' into &#39; and both break the script and
    change its hash out from under THEME_SCRIPT_CSP_HASH — must not
    apply to it."""
    return {"theme_script": Markup(THEME_SCRIPT)}


# Render (like most PaaS) puts exactly one reverse proxy in front of the
# app and sets X-Forwarded-For/-Proto/-Host correctly at that hop. Telling
# ProxyFix there is exactly 1 trusted hop means request.remote_addr becomes
# the real client IP as seen by that proxy — never a value an attacker can
# inject by sending their own X-Forwarded-For header. If this app is ever
# deployed behind an *additional* proxy (e.g. Cloudflare in front of
# Render), bump x_for/x_proto to 2 accordingly.
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)


@app.after_request
def set_security_headers(resp):
    """
    Defense-in-depth response headers. Meaningful even for a small
    household app because it's reachable over the public internet once
    deployed on Render:
      - CSP: only same-origin scripts/styles/images run, plus the one
        inline theme-preload script allow-listed by exact hash (see
        THEME_SCRIPT above — never 'unsafe-inline', which would allow any
        inline script). style-src allows 'unsafe-inline' because the
        existing templates and JS use inline style="" attributes for
        dynamically computed bar-chart widths; script-src does not allow
        'unsafe-eval', and the only inline script it allows is that one
        exact, hashed block — everything else ships from static files.
      - HSTS: harmless to send even locally over plain HTTP (browsers
        only honor it on HTTPS responses) and required once on Render's
        HTTPS domain.
      - X-Frame-Options / frame-ancestors: this app is never meant to be
        iframed, so block clickjacking outright.
      - X-Content-Type-Options: stops the browser from MIME-sniffing a
        response into executing as something other than what it is.
    """
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        f"script-src 'self' '{THEME_SCRIPT_CSP_HASH}'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "font-src 'self'; "
        "connect-src 'self'; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "form-action 'self'; "
        "frame-ancestors 'none'"
    )
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "same-origin"
    resp.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
    resp.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    if request.path.startswith("/api/"):
        # Ledger data must never sit in a shared device's / proxy's cache.
        resp.headers["Cache-Control"] = "no-store"
    return resp


# Performance fix: none of this app's JSON responses were ever compressed —
# there's no CDN/reverse-proxy layer in front of it on Render's free plan
# (see the CSP comment above for why response headers are set here at all
# instead of at an Nginx layer), so every API response went out over the
# wire exactly as large as jsonify() produced it. The admin summary and the
# guest/household ledger views (every meal + every expense, plus the
# analytics built from them) are this app's biggest responses and also the
# most-hit routes, and typical JSON — repeated field names, similar rows —
# compresses very well. Applied narrowly and safely: only JSON bodies
# (every route here uses jsonify(), so mimetype is a reliable signal), only
# when the client already says it accepts gzip, and only above a small size
# floor, since compressing a tiny response can make it *larger* once
# gzip's own framing overhead is counted.
_COMPRESS_MIN_BYTES = 500


@app.after_request
def compress_json_response(resp):
    if (
        resp.mimetype != "application/json"
        or resp.direct_passthrough
        or resp.headers.get("Content-Encoding")
        or "gzip" not in (request.headers.get("Accept-Encoding") or "")
    ):
        return resp
    data = resp.get_data()
    if len(data) < _COMPRESS_MIN_BYTES:
        return resp
    resp.set_data(gzip.compress(data, compresslevel=6))
    resp.headers["Content-Encoding"] = "gzip"
    resp.headers["Content-Length"] = str(len(resp.get_data()))
    existing_vary = resp.headers.get("Vary", "")
    if "Accept-Encoding" not in existing_vary:
        resp.headers["Vary"] = f"{existing_vary}, Accept-Encoding".lstrip(", ")
    return resp


# ---------------------------------------------------------------------------
# Global error handlers
#
# Every route in this app is called by fetch() from app.js/admin.js/
# guest.js, and apiFetch() always does res.json() on the response. Before
# this revision, an unhandled error (a bad route, a body over Flask's
# limit, an uncaught exception) fell through to Flask's default HTML
# error page. res.json() on an HTML body throws a SyntaxError inside
# apiFetch's try/catch, which shows a generic "unexpected response"
# toast and the calling code (deleteMeal, editMeal, etc.) never runs its
# success/failure branch — from the user's side this looked exactly
# like "the button does nothing." Every error path below now returns
# the same {ok: false, error: "..."} shape the rest of the API uses, so
# the frontend can always parse it and always show a meaningful message.
# ---------------------------------------------------------------------------

@app.errorhandler(HTTPException)
def handle_http_exception(err):
    return jsonify({"ok": False, "error": err.name.lower().replace(" ", "_"), "message": err.description}), err.code


@app.errorhandler(Exception)
def handle_uncaught_exception(err):
    # Never leak stack traces / internals to the client. Full detail goes
    # to the server log only.
    app.logger.exception("Unhandled exception on %s %s", request.method, request.path)
    return jsonify({"ok": False, "error": "internal_error", "message": "Something went wrong. Please try again."}), 500


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def get_token():
    """
    Header only, never a cookie. This app authenticates purely via the
    X-Session-Token header — the frontend keeps the token in memory +
    sessionStorage and attaches it explicitly to every fetch() (see
    app.js/admin.js/guest.js's apiFetch). A cookie fallback here would be
    genuine CSRF exposure: a cookie rides along automatically with any
    cross-site request a victim's browser makes, whereas a custom header
    can only be set by same-origin JavaScript (the browser's CORS
    preflight blocks a cross-origin page from attaching it). Since nothing
    in this app ever sets a session cookie, accepting one here would only
    ever help an attacker who found some other way to plant one — there is
    no legitimate path that needs it, so the fallback is intentionally not
    supported.
    """
    return request.headers.get("X-Session-Token")


def get_json_body():
    """
    request.get_json(force=True, silent=True) already avoids raising on
    malformed JSON, but a request with NO body (e.g. DELETE with no
    Content-Type) can still return None depending on Werkzeug version —
    normalize to {} everywhere so every route can safely call .get() on
    the result without a None-check at every call site.
    """
    data = request.get_json(force=True, silent=True)
    return data if isinstance(data, dict) else {}


def require_session(require_admin=False, allow_guest=False):
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            token = get_token()
            ok, reason = auth.validate_session(token, require_admin=require_admin, allow_guest=allow_guest)
            if not ok:
                log_access_throttled(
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
    """
    Sensitive write actions require a fresh admin-style PIN re-check.

    Bug fix: this used to return a bare {"ok": false, "error":
    "step_up_required"}. That's valid JSON so apiFetch() parsed it fine,
    but nothing in app.js ever looked at data.error to decide whether to
    re-open the step-up modal — deleteMeal/editMeal etc. just showed a
    toast and stopped, so a click on Edit/Delete after the 5-minute
    step-up window expired looked exactly like "the button doesn't
    work." The response now carries a stable `code` field
    ("step_up_required") that app.js's apiFetch specifically checks for:
    on seeing it, it transparently opens the step-up modal, and on a
    correct PIN it retries the ORIGINAL request automatically — so from
    the user's side, clicking Edit/Delete after the window lapses just
    prompts for the PIN again and then completes, instead of failing.
    """
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not auth.has_step_up(g.token):
            return jsonify({
                "ok": False,
                "error": "step_up_required",
                "code": "step_up_required",
                "message": "Please re-enter your PIN to confirm this action.",
            }), 403
        return fn(*args, **kwargs)
    return wrapper


# ---------------------------------------------------------------------------
# Log-flood protection
#
# `/`, `/admin`, `/guest`, rejected-session and rate-limited responses are all
# reachable WITHOUT a valid session, and each used to write an access_logs row.
# Anyone could therefore grow the database until the free Atlas tier filled up
# (after which even login fails, since sessions can't be written). Noisy,
# unauthenticated events now go through log_access_throttled(): each distinct
# (event, source, detail) is written at most once per `interval` seconds, and
# each event type is capped at _LOG_GLOBAL_MAX writes per minute overall no
# matter how many source addresses an attacker rotates through. State is
# per-worker and in memory - deliberately: it only has to bound the damage,
# and it costs no database round-trip. Security-relevant events (pin_fail,
# *_success, logout, audit rows) are NOT throttled here; they are already
# bounded by the auth rate limits.
# ---------------------------------------------------------------------------
_LOG_THROTTLE = {}
_LOG_THROTTLE_MAX_KEYS = 5000
_LOG_GLOBAL = {}          # event -> [minute_started_monotonic, writes_this_minute]
_LOG_GLOBAL_MAX = 30
_LOG_LOCK = threading.Lock()


def log_access_throttled(event, device_hash, ip, ua, detail="", interval=60, source=None):
    source = source or auth.client_ip_bucket()
    now = time.monotonic()
    key = (event, source, str(detail)[:60])
    with _LOG_LOCK:
        last = _LOG_THROTTLE.get(key)
        if last is not None and now - last < interval:
            return
        window = _LOG_GLOBAL.get(event)
        if window is None or now - window[0] >= 60:
            window = _LOG_GLOBAL[event] = [now, 0]
        if window[1] >= _LOG_GLOBAL_MAX:
            return
        window[1] += 1
        if len(_LOG_THROTTLE) >= _LOG_THROTTLE_MAX_KEYS:
            for k in [k for k, t in _LOG_THROTTLE.items() if now - t >= interval]:
                del _LOG_THROTTLE[k]
            if len(_LOG_THROTTLE) >= _LOG_THROTTLE_MAX_KEYS:
                _LOG_THROTTLE.clear()
        _LOG_THROTTLE[key] = now
    db.log_access(event, device_hash, ip, ua, detail=detail)


def rate_limited_response(bucket, scope=None):
    detail = bucket if not scope else f"{bucket}:{scope}"
    # Global lockouts are one incident no matter who triggers them, so they are
    # de-duplicated across all sources instead of per source address.
    log_access_throttled("rate_limited", auth.get_device_hash(), auth.get_client_ip(),
                         request.headers.get("User-Agent", ""), detail=detail,
                         source="*" if scope in ("global", "global_day") else None)
    if scope in ("global", "global_day"):
        message = "Sign-in is temporarily locked after repeated failed attempts. Try again in a few minutes."
    else:
        message = "Too many attempts. Try again in a few minutes."
    return jsonify({
        "ok": False,
        "error": "rate_limited",
        "message": message,
        "retry_after_minutes": auth.RATE_LIMIT_WINDOW_MINUTES,
    }), 429


@app.errorhandler(auth.SessionCreationLimited)
def handle_session_creation_limited(err):
    return rate_limited_response("session_create", "ip")


def actor_name():
    data = get_json_body()
    name = data.get("actor_name") or request.headers.get("X-Actor-Name") or "unknown"
    return str(name).strip()[:120] or "unknown"


def audit_log(action, entity_type, entity_id, actor, device_hash, ip,
              before_data=None, after_data=None):
    """db.log_audit plus a session reference the CLIENT cannot choose. The
    `actor` name is self-reported (anyone with the PIN can type any name), so
    the audit trail records it as unverified and pairs it with a hash of the
    session token so admins can still tell sessions apart."""
    token = getattr(g, "token", None)
    db.log_audit(action, entity_type, entity_id, actor, device_hash, ip,
                 before_data=before_data, after_data=after_data,
                 session_ref=auth.token_ref(token) if token else None)


def to_float(value):
    """float() that reports EVERY unusable input as ValueError. Plain float()
    raises OverflowError for a huge JSON integer (400 digits), which the
    routes' `except (TypeError, ValueError)` missed -> HTTP 500. Booleans are
    refused too (float(True) == 1.0 would silently turn `true` into 1)."""
    if isinstance(value, bool):
        raise ValueError("booleans are not numbers")
    try:
        return float(value)
    except OverflowError as exc:
        raise ValueError(str(exc)) from exc


def safe_limit(default=200, maximum=1000):
    raw = request.args.get("limit", str(default))
    try:
        value = int(raw)
    except (TypeError, ValueError):
        value = default
    return max(1, min(value, maximum))


def maybe_cleanup_sessions():
    """Opportunistic GC: auth.cleanup_expired_sessions() used to exist but
    was never wired up anywhere, so old sessions accumulated forever. There's
    no scheduler in this single-service deployment, so instead this runs on
    a small fraction of login attempts — frequent enough for a household
    app's traffic pattern, cheap enough to not matter on the ones it runs."""
    if random.random() < 0.02:
        auth.cleanup_expired_sessions()


# ---------------------------------------------------------------------------
# Page routes
# ---------------------------------------------------------------------------

@app.route("/")
def index():
    log_access_throttled("visit", auth.get_device_hash(), auth.get_client_ip(),
                         request.headers.get("User-Agent", ""), interval=300)
    return render_template("index.html")


@app.route("/healthz")
def healthz():
    # For Render's health check: no DB access and no access_logs row (a probe
    # every few seconds would otherwise write thousands of rows a day).
    return jsonify({"ok": True})


@app.route("/admin")
def admin_page():
    log_access_throttled("visit_admin_page", auth.get_device_hash(), auth.get_client_ip(),
                         request.headers.get("User-Agent", ""), interval=300)
    return render_template("admin.html")


@app.route("/guest")
def guest_page():
    log_access_throttled("visit_guest_page", auth.get_device_hash(), auth.get_client_ip(),
                         request.headers.get("User-Agent", ""), interval=300)
    return render_template("guest.html")


# ---------------------------------------------------------------------------
# Auth routes
# ---------------------------------------------------------------------------

@app.route("/api/auth/login", methods=["POST"])
def login():
    handle, scope = auth.begin_attempt("login")
    if handle is None:
        return rate_limited_response("login", scope)

    data = get_json_body()
    pin = str(data.get("pin", ""))
    device_hash = auth.get_device_hash()
    ip = auth.get_client_ip()
    ua = request.headers.get("User-Agent", "")

    if auth.verify_pin(pin):
        auth.finish_success("login", handle)
        maybe_cleanup_sessions()
        token = auth.create_session(is_admin=False)  # may raise SessionCreationLimited -> 429
        db.log_access("pin_success", device_hash, ip, ua)
        return jsonify({"ok": True, "token": token, "expires_in_min": auth.SESSION_MINUTES})
    else:
        db.log_access("pin_fail", device_hash, ip, ua, detail=f"len={len(pin)}")
        return jsonify({"ok": False, "error": "invalid_pin"}), 401


@app.route("/api/auth/step-up", methods=["POST"])
@require_session()
def step_up():
    """Re-verify PIN before allowing add/edit/delete - proves 'still you'."""
    handle, scope = auth.begin_attempt("step_up")
    if handle is None:
        return rate_limited_response("step_up", scope)

    data = get_json_body()
    pin = str(data.get("pin", ""))
    device_hash = auth.get_device_hash()
    ip = auth.get_client_ip()
    ua = request.headers.get("User-Agent", "")

    if auth.verify_pin(pin):
        auth.finish_success("step_up", handle)
        auth.grant_step_up(g.token)
        db.log_access("step_up_success", device_hash, ip, ua)
        return jsonify({"ok": True, "valid_for_min": auth.STEP_UP_MINUTES})
    else:
        db.log_access("step_up_fail", device_hash, ip, ua)
        return jsonify({"ok": False, "error": "invalid_pin"}), 401


@app.route("/api/auth/admin-login", methods=["POST"])
def admin_login():
    handle, scope = auth.begin_attempt("admin_login")
    if handle is None:
        return rate_limited_response("admin_login", scope)

    data = get_json_body()
    pin = str(data.get("pin", ""))
    device_hash = auth.get_device_hash()
    ip = auth.get_client_ip()
    ua = request.headers.get("User-Agent", "")

    if auth.verify_admin_pin(pin):
        auth.finish_success("admin_login", handle)
        maybe_cleanup_sessions()
        token = auth.create_session(is_admin=True)  # may raise SessionCreationLimited -> 429
        auth.grant_step_up(token)
        db.log_access("admin_pin_success", device_hash, ip, ua)
        return jsonify({"ok": True, "token": token, "expires_in_min": auth.SESSION_MINUTES})
    else:
        db.log_access("admin_pin_fail", device_hash, ip, ua)
        return jsonify({"ok": False, "error": "invalid_admin_pin"}), 401


@app.route("/api/auth/guest-login", methods=["POST"])
def guest_login():
    """
    5-digit PIN, read-only session. Deliberately its own rate-limit
    bucket and its own PIN - a guest link is meant to be shared more
    casually than the household/admin PINs, so it must not be able to
    unlock anything beyond /api/guest/* no matter what.
    """
    handle, scope = auth.begin_attempt("guest_login")
    if handle is None:
        return rate_limited_response("guest_login", scope)

    data = get_json_body()
    pin = str(data.get("pin", ""))
    device_hash = auth.get_device_hash()
    ip = auth.get_client_ip()
    ua = request.headers.get("User-Agent", "")

    if auth.verify_guest_pin(pin):
        auth.finish_success("guest_login", handle)
        maybe_cleanup_sessions()
        token = auth.create_session(is_admin=False, is_guest=True)  # may raise SessionCreationLimited -> 429
        db.log_access("guest_pin_success", device_hash, ip, ua)
        return jsonify({"ok": True, "token": token, "expires_in_min": auth.SESSION_MINUTES})
    else:
        db.log_access("guest_pin_fail", device_hash, ip, ua)
        return jsonify({"ok": False, "error": "invalid_guest_pin"}), 401


@app.route("/api/auth/logout", methods=["POST"])
@require_session(allow_guest=True)
def logout():
    auth.revoke_session(g.token)
    db.log_access("logout", auth.get_device_hash(), auth.get_client_ip(),
                   request.headers.get("User-Agent", ""))
    return jsonify({"ok": True})


@app.route("/api/auth/status")
def status():
    token = get_token()
    ok, reason = auth.validate_session(token, allow_guest=True)
    admin_ok = False
    if ok:
        admin_ok, _ = auth.validate_session(token, require_admin=True, allow_guest=True)
    return jsonify({"ok": ok, "reason": reason, "is_admin": admin_ok,
                     "step_up_active": auth.has_step_up(token) if ok else False})


MAX_NAME_LEN = 80
MAX_ITEM_LEN = 120
MAX_AMOUNT = 10_000_000  # sanity ceiling — blocks fat-finger/overflow entries, not a real spending cap
VALID_POINTS = (0, 0.5, 1, 2, 3, 4)  # allowed meal-point values (skip/half-meal + whole meals)


def valid_amount(value):
    """
    Security-review fix — NaN/Infinity injection:
    `if amount < 0 or amount > MAX_AMOUNT: reject` looks like a correct
    range check, but every comparison with float('nan') is False — so
    `nan < 0` is False *and* `nan > MAX_AMOUNT` is also False, and a
    bare range check lets NaN straight through. Python's JSON parser
    accepts the non-standard NaN / Infinity / -Infinity tokens by
    default (request.get_json() uses it under the hood), so a POST body
    of {"amount": NaN} is valid input from this app's own parser's point
    of view — and once stored, NaN poisons every downstream sum,
    average, and percentage computed from it (permanently, since NaN
    propagates through arithmetic and can't be filtered back out except
    by deleting the row directly from the database).

    math.isfinite() rejects NaN and both +/-Infinity directly, so this
    is used instead of a bare range comparison everywhere a client-
    supplied amount is validated.
    """
    return isinstance(value, (int, float)) and math.isfinite(value) and 0 <= value <= MAX_AMOUNT


_DATE_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
MIN_YEAR, MAX_YEAR = 2000, 2100


def valid_date_str(s):
    """Only a real, zero-padded ASCII YYYY-MM-DD date within MIN_YEAR..MAX_YEAR.

    Security-review fixes: (1) strptime alone accepts "2024-1-5" and Unicode
    digits, and entry_date is stored verbatim then compared as a STRING in
    range queries - a non-padded value sorts wrongly and silently drops out of
    reports. The fullmatch on ASCII digits closes that. (2) The year bounds
    keep report_period_bounds() from overflowing near 9999-12-31 (HTTP 500)."""
    if not s or not isinstance(s, str) or not _DATE_RE.fullmatch(s):
        return False
    try:
        parsed = datetime.strptime(s, "%Y-%m-%d")
    except ValueError:
        return False
    return MIN_YEAR <= parsed.year <= MAX_YEAR


# ---------------------------------------------------------------------------
# Current-month scope
#
# The dashboards, the meal/expense lists, the balances and the notifications
# show ONLY the current calendar month by default, so last month's data (e.g.
# September) no longer appears once a new month starts. Nothing is deleted:
# older months stay in the database and are still reachable via the Reports
# tab (monthly view) and by choosing a From/To date range in the list filters.
# "Today" is taken in Bangladesh time (UTC+6, no DST) so the month rolls over
# at local midnight rather than at 06:00.
# ---------------------------------------------------------------------------

LOCAL_TZ = timezone(timedelta(hours=6))


def local_today_str():
    return datetime.now(LOCAL_TZ).strftime("%Y-%m-%d")


def current_month_range():
    """(start, end) inclusive YYYY-MM-DD strings for the current local month."""
    today = datetime.now(LOCAL_TZ).date()
    start = today.replace(day=1)
    next_month = (start.replace(day=28) + timedelta(days=4)).replace(day=1)
    end = next_month - timedelta(days=1)
    return start.isoformat(), end.isoformat()


def public_meal(m):
    return {"id": m["id"], "person_name": m["person_name"], "points": m["points"], "entry_date": m["entry_date"]}


def public_expense(x):
    return {"id": x["id"], "item_name": x["item_name"], "amount": x["amount"],
            "buyer_name": x["buyer_name"], "entry_date": x["entry_date"]}


# ---------------------------------------------------------------------------
# Meals
# ---------------------------------------------------------------------------

@app.route("/api/meals", methods=["GET"])
@require_session()
def list_meals():
    q = (request.args.get("q") or "").strip()[:MAX_NAME_LEN]
    person = (request.args.get("person") or "").strip()[:MAX_NAME_LEN]
    start_date = request.args.get("start_date") or ""
    end_date = request.args.get("end_date") or ""
    if start_date and not valid_date_str(start_date):
        return jsonify({"ok": False, "error": "start_date must be YYYY-MM-DD"}), 400
    if end_date and not valid_date_str(end_date):
        return jsonify({"ok": False, "error": "end_date must be YYYY-MM-DD"}), 400
    if not (start_date or end_date):
        # No explicit date range -> current month only (see "Current-month scope").
        start_date, end_date = current_month_range()
    return jsonify({"ok": True, "meals": db.search_meals(q, person, start_date, end_date)})


@app.route("/api/meals", methods=["POST"])
@require_session()
@require_step_up
def add_meal():
    data = get_json_body()
    name = str(data.get("person_name") or "").strip()[:MAX_NAME_LEN]
    points = data.get("points")

    if not name:
        return jsonify({"ok": False, "error": "person_name required"}), 400
    try:
        points = to_float(points)
    except (TypeError, ValueError):
        return jsonify({"ok": False, "error": "points must be a number"}), 400
    if points not in VALID_POINTS:
        return jsonify({"ok": False, "error": "points must be 0, 0.5, 1, 2, 3, or 4"}), 400
    if points == int(points):
        points = int(points)  # store whole numbers as int, not 1.0/2.0 etc.

    entry_date = data.get("entry_date") or local_today_str()
    if not valid_date_str(entry_date):
        return jsonify({"ok": False, "error": "entry_date must be YYYY-MM-DD"}), 400

    new_id = db.insert_meal(name, points, entry_date, db.now_iso())

    after = {"id": new_id, "person_name": name, "points": points, "entry_date": entry_date}
    audit_log("create", "meal", new_id, actor_name(), auth.get_device_hash(),
                 auth.get_client_ip(), before_data=None, after_data=json.dumps(after))
    return jsonify({"ok": True, "meal": after})


@app.route("/api/meals/<int:meal_id>", methods=["PUT"])
@require_session()
@require_step_up
def edit_meal(meal_id):
    data = get_json_body()
    row = db.get_meal(meal_id)
    if row is None:
        return jsonify({"ok": False, "error": "not_found"}), 404

    before = row
    name = str(data.get("person_name") or row["person_name"]).strip()[:MAX_NAME_LEN]
    if not name:
        return jsonify({"ok": False, "error": "person_name required"}), 400
    points = data.get("points", row["points"])
    try:
        points = to_float(points)
    except (TypeError, ValueError):
        return jsonify({"ok": False, "error": "points must be a number"}), 400
    if points not in VALID_POINTS:
        return jsonify({"ok": False, "error": "points must be 0, 0.5, 1, 2, 3, or 4"}), 400
    if points == int(points):
        points = int(points)  # store whole numbers as int, not 1.0/2.0 etc.
    entry_date = data.get("entry_date") or row["entry_date"]
    if not valid_date_str(entry_date):
        return jsonify({"ok": False, "error": "entry_date must be YYYY-MM-DD"}), 400

    db.update_meal(meal_id, name, points, entry_date, db.now_iso())

    after = {"id": meal_id, "person_name": name, "points": points, "entry_date": entry_date}
    audit_log("update", "meal", meal_id, actor_name(), auth.get_device_hash(),
                 auth.get_client_ip(), before_data=json.dumps(before), after_data=json.dumps(after))
    return jsonify({"ok": True, "meal": after})


@app.route("/api/meals/<int:meal_id>", methods=["DELETE"])
@require_session()
@require_step_up
def delete_meal(meal_id):
    row = db.get_meal(meal_id)
    if row is None:
        return jsonify({"ok": False, "error": "not_found"}), 404

    db.soft_delete_meal(meal_id, db.now_iso())

    audit_log("delete", "meal", meal_id, actor_name(), auth.get_device_hash(),
                 auth.get_client_ip(), before_data=json.dumps(row), after_data=None)
    return jsonify({"ok": True})


# ---------------------------------------------------------------------------
# Expenses
# ---------------------------------------------------------------------------

@app.route("/api/expenses", methods=["GET"])
@require_session()
def list_expenses():
    q = (request.args.get("q") or "").strip()[:MAX_ITEM_LEN]
    person = (request.args.get("person") or "").strip()[:MAX_NAME_LEN]
    start_date = request.args.get("start_date") or ""
    end_date = request.args.get("end_date") or ""
    if start_date and not valid_date_str(start_date):
        return jsonify({"ok": False, "error": "start_date must be YYYY-MM-DD"}), 400
    if end_date and not valid_date_str(end_date):
        return jsonify({"ok": False, "error": "end_date must be YYYY-MM-DD"}), 400
    if not (start_date or end_date):
        # No explicit date range -> current month only (see "Current-month scope").
        start_date, end_date = current_month_range()
    return jsonify({"ok": True, "expenses": db.search_expenses(q, person, start_date, end_date)})


@app.route("/api/expenses", methods=["POST"])
@require_session()
@require_step_up
def add_expense():
    data = get_json_body()
    item_name = str(data.get("item_name") or "").strip()[:MAX_ITEM_LEN]
    buyer_name = str(data.get("buyer_name") or "").strip()[:MAX_NAME_LEN]
    amount = data.get("amount")

    if not item_name or not buyer_name:
        return jsonify({"ok": False, "error": "item_name and buyer_name required"}), 400
    try:
        amount = round(to_float(amount), 2)
    except (TypeError, ValueError):
        return jsonify({"ok": False, "error": "amount must be a number"}), 400
    if not valid_amount(amount):
        return jsonify({"ok": False, "error": f"amount must be a finite number between 0 and {MAX_AMOUNT}"}), 400

    entry_date = data.get("entry_date") or local_today_str()
    if not valid_date_str(entry_date):
        return jsonify({"ok": False, "error": "entry_date must be YYYY-MM-DD"}), 400

    new_id = db.insert_expense(item_name, amount, buyer_name, entry_date, db.now_iso())

    after = {"id": new_id, "item_name": item_name, "amount": amount, "buyer_name": buyer_name, "entry_date": entry_date}
    audit_log("create", "expense", new_id, actor_name(), auth.get_device_hash(),
                 auth.get_client_ip(), before_data=None, after_data=json.dumps(after))
    return jsonify({"ok": True, "expense": after})


@app.route("/api/expenses/<int:expense_id>", methods=["PUT"])
@require_session()
@require_step_up
def edit_expense(expense_id):
    data = get_json_body()
    row = db.get_expense(expense_id)
    if row is None:
        return jsonify({"ok": False, "error": "not_found"}), 404

    before = row
    item_name = str(data.get("item_name") or row["item_name"]).strip()[:MAX_ITEM_LEN]
    buyer_name = str(data.get("buyer_name") or row["buyer_name"]).strip()[:MAX_NAME_LEN]
    if not item_name or not buyer_name:
        return jsonify({"ok": False, "error": "item_name and buyer_name required"}), 400
    amount = data.get("amount", row["amount"])
    try:
        amount = round(to_float(amount), 2)
    except (TypeError, ValueError):
        return jsonify({"ok": False, "error": "amount must be a number"}), 400
    if not valid_amount(amount):
        return jsonify({"ok": False, "error": f"amount must be a finite number between 0 and {MAX_AMOUNT}"}), 400
    entry_date = data.get("entry_date") or row["entry_date"]
    if not valid_date_str(entry_date):
        return jsonify({"ok": False, "error": "entry_date must be YYYY-MM-DD"}), 400

    db.update_expense(expense_id, item_name, amount, buyer_name, entry_date, db.now_iso())

    after = {"id": expense_id, "item_name": item_name, "amount": amount, "buyer_name": buyer_name, "entry_date": entry_date}
    audit_log("update", "expense", expense_id, actor_name(), auth.get_device_hash(),
                 auth.get_client_ip(), before_data=json.dumps(before), after_data=json.dumps(after))
    return jsonify({"ok": True, "expense": after})


@app.route("/api/expenses/<int:expense_id>", methods=["DELETE"])
@require_session()
@require_step_up
def delete_expense(expense_id):
    row = db.get_expense(expense_id)
    if row is None:
        return jsonify({"ok": False, "error": "not_found"}), 404

    db.soft_delete_expense(expense_id, db.now_iso())

    audit_log("delete", "expense", expense_id, actor_name(), auth.get_device_hash(),
                 auth.get_client_ip(), before_data=json.dumps(row), after_data=None)
    return jsonify({"ok": True})


# ---------------------------------------------------------------------------
# Budgets — per-person monthly spending cap. A budget is a current setting
# (see db.py's upsert_budget docstring), so PUT always upserts by
# person_name rather than requiring a separate create step.
# ---------------------------------------------------------------------------

@app.route("/api/budgets", methods=["GET"])
@require_session(allow_guest=True)
def list_budgets():
    return jsonify({"ok": True, "budgets": db.list_budgets()})


@app.route("/api/budgets/<person_name>", methods=["PUT"])
@require_session()
@require_step_up
def set_budget(person_name):
    person_name = str(person_name).strip()[:MAX_NAME_LEN]
    if not person_name:
        return jsonify({"ok": False, "error": "person_name required"}), 400
    data = get_json_body()
    monthly_cap = data.get("monthly_cap")
    try:
        monthly_cap = round(to_float(monthly_cap), 2)
    except (TypeError, ValueError):
        return jsonify({"ok": False, "error": "monthly_cap must be a number"}), 400
    if not valid_amount(monthly_cap):
        return jsonify({"ok": False, "error": f"monthly_cap must be a finite number between 0 and {MAX_AMOUNT}"}), 400

    before = db.get_budget(person_name)
    db.upsert_budget(person_name, monthly_cap, db.now_iso())
    after = {"person_name": person_name, "monthly_cap": monthly_cap}
    audit_log("update", "budget", person_name, actor_name(), auth.get_device_hash(),
                 auth.get_client_ip(), before_data=json.dumps(before) if before else None,
                 after_data=json.dumps(after))
    return jsonify({"ok": True, "budget": after})


@app.route("/api/budgets/<person_name>", methods=["DELETE"])
@require_session()
@require_step_up
def remove_budget(person_name):
    person_name = str(person_name).strip()[:MAX_NAME_LEN]
    before = db.get_budget(person_name)
    if before is None:
        return jsonify({"ok": False, "error": "not_found"}), 404
    db.delete_budget(person_name)
    audit_log("delete", "budget", person_name, actor_name(), auth.get_device_hash(),
                 auth.get_client_ip(), before_data=json.dumps(before), after_data=None)
    return jsonify({"ok": True})


# ---------------------------------------------------------------------------
# Shared ledger analytics (used by both /api/admin/summary and
# /api/guest/data so the two surfaces can never silently drift apart)
#
# This used to be a set of SQL GROUP BY / SUM queries. With Mongo as the
# store, it's simpler (and, at this app's household scale — hundreds to
# low thousands of rows — plenty fast) to pull the already-filtered
# (deleted=0) meals/expenses once via db.list_meals()/db.list_expenses()
# and aggregate them here in Python, rather than hand-writing Mongo
# aggregation pipelines for each of these seven breakdowns.
# ---------------------------------------------------------------------------

def build_ledger_analytics(meals=None, expenses=None):
    """Aggregates a set of meals/expenses into every breakdown the
    dashboards need. Defaults to the CURRENT MONTH's ledger (used by
    /api/admin/summary and /api/guest/data); the reports feature below
    passes in a date-filtered subset instead so the same aggregation logic
    powers both "all time" and "this week/month/day" views without drift."""
    if meals is None or expenses is None:
        month_start, month_end = current_month_range()
        if meals is None:
            meals = db.list_meals_in_range(month_start, month_end)
        if expenses is None:
            expenses = db.list_expenses_in_range(month_start, month_end)

    meal_points = defaultdict(int)
    meal_count = defaultdict(int)
    for m in meals:
        meal_points[m["person_name"]] += m["points"]
        meal_count[m["person_name"]] += 1
    meal_totals = [
        {"person_name": name, "total_points": pts, "meal_count": meal_count[name]}
        for name, pts in meal_points.items()
    ]
    meal_totals.sort(key=lambda r: -r["total_points"])

    expense_spent = defaultdict(float)
    expense_count = defaultdict(int)
    for x in expenses:
        expense_spent[x["buyer_name"]] += x["amount"]
        expense_count[x["buyer_name"]] += 1
    expense_totals = [
        {"buyer_name": name, "total_spent": spent, "item_count": expense_count[name]}
        for name, spent in expense_spent.items()
    ]
    expense_totals.sort(key=lambda r: -r["total_spent"])

    total_points = sum(meal_points.values())
    total_amount = sum(expense_spent.values())

    meals_by_date_map = defaultdict(int)
    for m in meals:
        meals_by_date_map[m["entry_date"]] += m["points"]
    meals_by_date = [{"entry_date": d, "points": p} for d, p in sorted(meals_by_date_map.items())]

    expenses_by_date_map = defaultdict(float)
    for x in expenses:
        expenses_by_date_map[x["entry_date"]] += x["amount"]
    expenses_by_date = [{"entry_date": d, "amount": a} for d, a in sorted(expenses_by_date_map.items())]

    # "Expenses by day and buyer" chart. One row per (date, buyer) pair
    # so the frontend can stack/group bars per buyer per day without
    # re-aggregating the raw expense list itself.
    day_buyer_map = defaultdict(lambda: {"amount": 0.0, "item_count": 0})
    for x in expenses:
        key = (x["entry_date"], x["buyer_name"])
        day_buyer_map[key]["amount"] += x["amount"]
        day_buyer_map[key]["item_count"] += 1
    expenses_by_date_and_buyer = [
        {"entry_date": d, "buyer_name": b, "amount": v["amount"], "item_count": v["item_count"]}
        for (d, b), v in sorted(day_buyer_map.items())
    ]

    rate_per_point = (total_amount / total_points) if total_points else 0

    # Per-person balance: what they spent minus what they "owe" based on meal share
    balances = []
    all_names = set(meal_points) | set(expense_spent)
    for name in all_names:
        pts = meal_points.get(name, 0)
        spent = expense_spent.get(name, 0)
        owed = pts * rate_per_point
        balances.append({
            "name": name,
            "points": pts,
            "spent": round(spent, 2),
            "owed_for_meals": round(owed, 2),
            "net": round(spent - owed, 2),  # positive = should be paid back
        })
    balances.sort(key=lambda b: -b["net"])

    return {
        "meal_totals": meal_totals,
        "expense_totals": expense_totals,
        "total_points": total_points,
        "total_amount": round(total_amount, 2),
        "rate_per_point": round(rate_per_point, 2),
        "meals_by_date": meals_by_date,
        "expenses_by_date": expenses_by_date,
        "expenses_by_date_and_buyer": expenses_by_date_and_buyer,
        "balances": balances,
    }


def build_notifications(analytics=None):
    """Computes the current "you should know this" list: who's over (or
    close to) their monthly budget cap, and who has an unsettled balance
    with the group. Recomputed fresh on every call rather than stored,
    since it's cheap (reuses the same month-range + analytics queries the
    reports page already does) and can never go stale that way — no
    separate notifications collection to keep in sync with meals/expenses/
    budgets as those change.

    Performance fix: this used to always call build_ledger_analytics()
    itself with no arguments, which re-fetches and re-aggregates *every*
    meal and expense ever entered. Callers that already have the all-time
    analytics dict in hand (admin_summary, guest_data, the AI chat
    retriever) can now pass it in via `analytics` so the full ledger is
    only fetched and aggregated once per request instead of twice — the
    balances list is what's actually needed here, and it's identical
    either way. Callers that only have a period-filtered analytics dict
    (e.g. /api/reports, which builds `analytics` for just the requested
    day/week/month) must NOT pass that in, since unsettled-balance
    notifications are meant to reflect the current month's balance
    regardless of which period is currently being viewed — omit the
    argument there and this fetches the current month's ledger itself.
    (Balances start fresh each month; older months are not carried in.)"""
    budgets = {b["person_name"]: b["monthly_cap"] for b in db.list_budgets()}
    notifications = []

    if budgets:
        today = local_today_str()
        month_start, month_end, month_label = report_period_bounds("monthly", today)
        month_expenses = db.list_expenses_in_range(month_start, month_end)
        month_spent = defaultdict(float)
        for x in month_expenses:
            month_spent[x["buyer_name"]] += x["amount"]

        for name, cap in budgets.items():
            if cap <= 0:
                continue
            spent = month_spent.get(name, 0)
            ratio = spent / cap
            if ratio >= 1:
                notifications.append({
                    "type": "over_budget", "severity": "critical", "person_name": name,
                    "message": f"{name} has spent {fmt_taka(spent)} of a {fmt_taka(cap)} budget for {month_label}.",
                    "spent": round(spent, 2), "cap": cap,
                })
            elif ratio >= 0.8:
                notifications.append({
                    "type": "budget_warning", "severity": "warning", "person_name": name,
                    "message": f"{name} is at {round(ratio * 100)}% of their {month_label} budget ({fmt_taka(spent)} of {fmt_taka(cap)}).",
                    "spent": round(spent, 2), "cap": cap,
                })

    if analytics is None:
        analytics = build_ledger_analytics()
    for b in analytics["balances"]:
        if b["net"] > 1:
            notifications.append({
                "type": "unsettled_credit", "severity": "info", "person_name": b["name"],
                "message": f"{b['name']} is owed {fmt_taka(b['net'])} by the group.",
                "amount": b["net"],
            })
        elif b["net"] < -1:
            notifications.append({
                "type": "unsettled_debit", "severity": "info", "person_name": b["name"],
                "message": f"{b['name']} owes the group {fmt_taka(-b['net'])}.",
                "amount": b["net"],
            })

    severity_rank = {"critical": 0, "warning": 1, "info": 2}
    notifications.sort(key=lambda n: severity_rank[n["severity"]])
    return notifications


def fmt_taka(n):
    """Server-side mirror of the frontend's fmtTaka() (see app.js) — used
    only for composing notification message text, so the two don't need
    to share code, but the ৳-prefixed, comma-grouped format should match
    what the person sees on screen."""
    v = round(n, 2)
    if v == int(v):
        return f"৳{int(v):,}"
    return f"৳{v:,.2f}"


# ---------------------------------------------------------------------------
# Reports (daily / weekly / monthly) — available to household, guest, and
# admin sessions alike, since it's read-only and the underlying ledger is
# shared household data, not per-user private data.
# ---------------------------------------------------------------------------

VALID_REPORT_PERIODS = ("daily", "weekly", "monthly")


def report_period_bounds(period, anchor_date):
    """Given a period type and an anchor 'YYYY-MM-DD' date, return
    (start_date, end_date, label) as an inclusive date range plus a
    human-readable label. Weeks run Monday–Sunday."""
    anchor = datetime.strptime(anchor_date, "%Y-%m-%d").date()

    if period == "daily":
        start = end = anchor
        label = anchor.strftime("%A, %d %B %Y")
    elif period == "weekly":
        start = anchor - timedelta(days=anchor.weekday())  # Monday of that week
        end = start + timedelta(days=6)                    # Sunday
        label = f"{start.strftime('%d %b')} – {end.strftime('%d %b %Y')}"
    else:  # monthly
        start = anchor.replace(day=1)
        next_month = (start.replace(day=28) + timedelta(days=4)).replace(day=1)
        end = next_month - timedelta(days=1)
        label = anchor.strftime("%B %Y")

    return start.isoformat(), end.isoformat(), label


@app.route("/api/reports")
@require_session(allow_guest=True)
def reports():
    period = request.args.get("period", "daily")
    if period not in VALID_REPORT_PERIODS:
        return jsonify({"ok": False, "error": "period must be daily, weekly, or monthly"}), 400

    anchor_date = request.args.get("date") or local_today_str()
    if not valid_date_str(anchor_date):
        return jsonify({"ok": False, "error": "date must be YYYY-MM-DD"}), 400

    start_date, end_date, label = report_period_bounds(period, anchor_date)
    meals = db.list_meals_in_range(start_date, end_date)
    expenses = db.list_expenses_in_range(start_date, end_date)
    analytics = build_ledger_analytics(meals, expenses)

    return jsonify({
        "ok": True,
        "period": period,
        "anchor_date": anchor_date,
        "start_date": start_date,
        "end_date": end_date,
        "label": label,
        # Same field set as /api/guest/data - no created_at/updated_at/deleted.
        "meals": [public_meal(m) for m in meals],
        "expenses": [public_expense(x) for x in expenses],
        # Deliberately not passing `analytics` here: it's the period-filtered
        # view (just this day/week/month), but unsettled-balance
        # notifications are meant to reflect the current month's balance
        # regardless of which period is being viewed — see
        # build_notifications()'s docstring.
        "notifications": build_notifications(),
        **analytics,
    })


# ---------------------------------------------------------------------------
# AI assistant — read-only Q&A over the ledger (see ai_chat.py).
#
# Any household or admin session may use it; guests may not (least
# privilege, and it spends the household's chosen provider's quota). It
# performs no writes, so it needs no step-up. Each session is capped at
# MEALTRACK_CHAT_RATE_MAX messages per MEALTRACK_CHAT_RATE_WINDOW_MINUTES.
# Chat text is never stored or logged — access_logs only records THAT a
# question was asked, plus intent/period/provider/model. The browser may only
# NAME a configured provider (ai_chat.resolve_provider); URLs, keys and model
# ids come from the environment alone.
# ---------------------------------------------------------------------------

def _chat_ledger():
    # Handed to ai_chat so it reuses this file's own aggregation and period
    # logic (no drift from the Reports tab) without importing app.py back.
    return SimpleNamespace(
        analytics=build_ledger_analytics,
        notifications=build_notifications,
        period_bounds=report_period_bounds,
    )


@app.route("/api/chat/status")
@require_session()
def chat_status():
    return jsonify({"ok": True, **ai_chat.public_status()})


@app.route("/api/chat", methods=["POST"])
@require_session()
def chat():
    data = get_json_body()
    ctx = (auth.get_device_hash(), auth.get_client_ip(), request.headers.get("User-Agent", ""))

    # Cheap validation first, so a blank message, a bad provider name or a
    # missing config never uses up one of the session's rate-limit slots.
    try:
        provider = ai_chat.resolve_provider(data.get("provider"))
        question = ai_chat.clean_question(data.get("message"))
    except ai_chat.ChatError as err:
        return jsonify({"ok": False, "error": err.code, "message": err.message}), err.http_status

    scope = ai_chat.reserve_chat_slot(g.token)
    if scope:
        log_access_throttled("ai_chat_rate_limited", *ctx, detail=scope,
                             source="*" if scope == "global" else None)
        if scope == "global":
            message = ("The household's shared AI question limit has been reached. "
                       "Please wait a few minutes before asking more.")
        else:
            message = (f"That's {ai_chat.CHAT_RATE_MAX} questions in {ai_chat.CHAT_RATE_WINDOW_MINUTES} minutes - "
                       "please wait a little before asking more.")
        return jsonify({
            "ok": False, "error": "rate_limited", "message": message,
            "retry_after_minutes": ai_chat.CHAT_RATE_WINDOW_MINUTES,
        }), 429

    try:
        result = ai_chat.answer_question(question, data.get("history"), _chat_ledger(), provider=provider)
    except ai_chat.ChatError as err:
        db.log_access("ai_chat_fail", *ctx, detail=f"{provider.id}: {err.code}")
        return jsonify({"ok": False, "error": err.code, "message": err.message}), err.http_status

    meta = result["meta"]
    period = (meta.get("period") or {}).get("label") or "-"
    db.log_access("ai_chat", *ctx, detail=f"intent={meta['intent']}; period={period}; "
                                          f"provider={meta.get('provider') or '-'}; model={meta.get('model') or '-'}")

    # Token-usage ledger — admin-only visibility (see /api/admin/token-usage*
    # below). Only real LLM calls spend tokens; the canned smalltalk replies
    # (llm_used=False) never call a provider, so there's nothing to log for
    # those. Keyed by device_hash only — the session token itself (raw or
    # hashed) is never written here.
    if meta.get("llm_used"):
        usage = meta.get("usage") or {}
        device_hash, ip, _ua = ctx
        db.log_token_usage(
            device_hash, ip,
            meta.get("provider"), meta.get("model"),
            usage.get("prompt_tokens"), usage.get("completion_tokens"), usage.get("total_tokens"),
            intent=meta.get("intent"),
        )

    return jsonify({"ok": True, **result})


# ---------------------------------------------------------------------------
# Admin: analytics + security logs
# ---------------------------------------------------------------------------

@app.route("/api/admin/summary")
@require_session(require_admin=True)
def admin_summary():
    # Performance fix: fetch + aggregate the ledger exactly once per
    # request. This used to call build_notifications() (which itself
    # fetched and aggregated every meal/expense ever entered) and then
    # build_ledger_analytics() again separately for the rest of the
    # payload — two full collection scans + two full Python aggregations
    # for one page load. Computing analytics once and handing it to
    # build_notifications() gives an identical result for a fraction of
    # the work.
    analytics = build_ledger_analytics()
    return jsonify({"ok": True, "notifications": build_notifications(analytics), **analytics})


@app.route("/api/admin/access-logs")
@require_session(require_admin=True)
def admin_access_logs():
    limit = safe_limit()
    return jsonify({"ok": True, "logs": db.get_access_logs(limit)})


@app.route("/api/admin/audit-logs")
@require_session(require_admin=True)
def admin_audit_logs():
    limit = safe_limit()
    return jsonify({"ok": True, "logs": db.get_audit_logs(limit)})


@app.route("/api/admin/sessions")
@require_session(require_admin=True)
def admin_sessions():
    rows = db.list_recent_sessions(limit=100)
    for r in rows:
        # Only a prefix of the stored HASH is ever shown (the raw token isn't stored).
        r["token"] = (r.pop("token_hash", "") or "")[:8] + "…"
    return jsonify({"ok": True, "sessions": rows})


# ---------------------------------------------------------------------------
# Admin: AI token-usage ledger
#
# Every successful /api/chat answer is metered (see the chat() route above)
# and stored keyed by device_hash — the same device fingerprint used
# throughout access_logs/audit_logs, never a name or account. This is
# admin-only, same as every other route in this section: a normal household
# session (is_admin=0) gets a 401 here exactly like it would on
# /api/admin/summary, and a guest session can't even reach /api/chat in the
# first place to generate usage. Nothing here exposes the actual questions
# or answers — only how many tokens were spent, by which device, on which
# provider/model, and when (see db.log_token_usage's docstring).
# ---------------------------------------------------------------------------

@app.route("/api/admin/token-usage")
@require_session(require_admin=True)
def admin_token_usage():
    return jsonify({
        "ok": True,
        "totals": db.get_token_usage_totals(),
        "by_device": db.get_token_usage_summary(),
    })


@app.route("/api/admin/token-usage/log")
@require_session(require_admin=True)
def admin_token_usage_log():
    limit = safe_limit()
    return jsonify({"ok": True, "logs": db.get_token_usage_logs(limit)})


# ---------------------------------------------------------------------------
# Guest: read-only ledger view (5-digit PIN, no mutation routes exist here)
# ---------------------------------------------------------------------------

@app.route("/api/guest/data")
@require_session(allow_guest=True)
def guest_data():
    # Performance fix: db.list_meals()/db.list_expenses() used to be called
    # THREE times combined per request here — once for the raw meals/expenses
    # lists below, once inside build_ledger_analytics(), and once more inside
    # build_notifications()'s own internal build_ledger_analytics() call.
    # Each call is a full, unfiltered scan of both collections. Fetching once
    # and reusing the same rows for the raw lists, the analytics, and the
    # notifications gives byte-for-byte the same response for a third of the
    # database round-trips and aggregation work.
    month_start, month_end = current_month_range()
    raw_meals = db.list_meals_in_range(month_start, month_end)
    raw_expenses = db.list_expenses_in_range(month_start, month_end)
    meals = [public_meal(m) for m in raw_meals]
    expenses = [public_expense(x) for x in raw_expenses]
    analytics = build_ledger_analytics(raw_meals, raw_expenses)
    return jsonify({"ok": True, "meals": meals, "expenses": expenses,
                     "notifications": build_notifications(analytics), **analytics})


if __name__ == "__main__":
    debug = os.environ.get("FLASK_DEBUG", "0") == "1"
    port = int(os.environ.get("PORT", 5000))
    # The Werkzeug debugger allows arbitrary code execution: with FLASK_DEBUG=1
    # bind to loopback only so it can never be reached from the network.
    app.run(host="127.0.0.1" if debug else "0.0.0.0", port=port, debug=debug)
