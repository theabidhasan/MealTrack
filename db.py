"""
db.py — MongoDB Atlas data layer for MealTrack.

Why MongoDB Atlas, and why it's now the ONLY database:
  Render's free web-service plan has an EPHEMERAL filesystem — anything
  written to local disk (the old SQLite file) is wiped on every deploy
  and on periodic restarts. That's what was actually causing "my data
  disappeared." A free MongoDB Atlas cluster lives outside Render
  entirely, on its own persistent storage, and — unlike Render's own
  free Postgres tier — Atlas's free (M0) tier does not expire after 30
  days. So the app container being restarted, redeployed, or crashed
  never touches the data at all, and there's no future migration to
  plan for either.

  This app previously ran on Postgres with MongoDB wired in only as an
  optional, admin-configurable *backup mirror*. That two-database setup
  is gone now: MongoDB Atlas (via MONGODB_URI) is the one and only
  datastore for every read and write. There is no separate backup
  mirror to configure any more — mongo_backup.py and the admin
  "MongoDB Atlas backup" settings tab have been removed, since mirroring
  Mongo into Mongo would be redundant. (If you still want an off-site
  backup, use Atlas's own free scheduled backups/snapshots from the
  Atlas dashboard, or `mongodump` on a cron.)

Connection handling:
  A single MongoClient is created once at startup (open_pool(), called
  from app.py) and reused for the lifetime of the process — the driver
  manages its own internal connection pool per server, so there's no
  need to hand-roll pooling the way the old psycopg2 layer did.
  open_pool() pings the cluster immediately so a bad URI, an
  un-allow-listed IP, or a paused cluster fails loudly at boot instead
  of on the first request.

ID scheme:
  Meal and expense IDs stay small sequential integers (via the
  `counters` collection below) rather than Mongo's native ObjectId.
  This is deliberate, not a leftover from Postgres: Flask's routes use
  `<int:meal_id>` / `<int:expense_id>`, and the frontend (app.js) embeds
  the id directly as a JS number literal in onclick handlers
  (`onclick="mealTrack.editMeal(${m.id})"`). Switching to ObjectId
  strings would mean touching every route and every template literal
  for no real benefit at this app's scale — so this keeps that surface
  unchanged while everything underneath moves to Mongo.

Zero-trust notes (unchanged in spirit from the SQL version):
- access_logs and audit_logs are APPEND-ONLY from the application's
  perspective. No route in app.py ever updates or deletes a row in
  either collection.
- Every write to meals/expenses is followed by a write to audit_logs in
  the same request (see log_audit() calls in app.py), so the audit
  trail can never silently drift from the data. (Mongo has no
  multi-document transaction requirement here since each request only
  ever touches one meal/expense doc plus one audit-log doc, and losing
  the audit write on a crash between the two is an acceptable, already
  logged-server-side edge case — same trust model the SQL version had
  outside an explicit transaction block.)
"""

import os
import re
import threading
from datetime import datetime, timedelta, timezone

from pymongo import MongoClient, UpdateOne, ASCENDING, DESCENDING, ReturnDocument

MONGODB_URI = os.environ.get("MONGODB_URI", "").strip()
MONGODB_DB_NAME = os.environ.get("MONGODB_DB_NAME", "").strip() or "mealtrack"



def _env_days(name, default):
    try:
        return max(0, int((os.environ.get(name) or "").strip() or default))
    except ValueError:
        return default


# Retention (days) for the append-only collections. These become MongoDB TTL
# indexes (see init_db), so the free Atlas tier's 512 MB can't be filled by log
# rows alone. 0 = keep forever. audit_logs defaults to forever because it only
# grows when an authenticated, step-up-verified user changes data.
ACCESS_LOG_RETENTION_DAYS = _env_days("MEALTRACK_ACCESS_LOG_RETENTION_DAYS", 60)
TOKEN_USAGE_RETENTION_DAYS = _env_days("MEALTRACK_TOKEN_USAGE_RETENTION_DAYS", 365)
AUDIT_LOG_RETENTION_DAYS = _env_days("MEALTRACK_AUDIT_LOG_RETENTION_DAYS", 0)
# Must exceed the longest rate-limit window (the 24 h global failed-PIN cap).
RATE_LIMIT_TTL_SECONDS = 26 * 60 * 60

if not MONGODB_URI:
    raise RuntimeError(
        "MONGODB_URI is not set. MealTrack requires a MongoDB connection "
        "string — a free MongoDB Atlas cluster (mongodb.com/cloud/atlas) "
        "works fine. See .env.example."
    )

_client = None
_dbh = None
_lock = threading.Lock()


def open_pool():
    """Called once at app startup (see app.py). Not done at import time
    so a bad URI / unreachable cluster fails loudly at boot with a clear
    error instead of on the first request."""
    global _client, _dbh
    with _lock:
        _client = MongoClient(
            MONGODB_URI,
            serverSelectionTimeoutMS=8000,
            retryWrites=True,
            w="majority",
        )
        _client.admin.command("ping")  # fail loudly now, not on first request
        _dbh = _client[MONGODB_DB_NAME]


def _d():
    if _dbh is None:
        raise RuntimeError("MongoDB not initialized — call db.open_pool() first")
    return _dbh


def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def now_iso_minus_minutes(minutes):
    """Same shape as now_iso() (second precision, '+00:00' suffix) but
    offset into the past — used for building rate-limit cutoffs that
    compare correctly against `ts` fields written by now_iso() itself.
    See auth.begin_attempt() for why the shapes must match exactly."""
    return (datetime.now(timezone.utc) - timedelta(minutes=minutes)).isoformat(timespec="seconds")


def _clip(value, limit):
    """Bound the size of any client-influenced string before it is stored."""
    return str(value if value is not None else "")[:limit]


def _ensure_ttl_index(coll, field, seconds):
    """Create (or retune / remove) a TTL index on a BSON-date `field`.
    seconds <= 0 means "no expiry": any existing TTL index is dropped."""
    existing = None
    for name, spec in coll.index_information().items():
        if list(spec.get("key", [])) == [(field, 1)]:
            existing = (name, spec)
    if existing:
        name, spec = existing
        if spec.get("expireAfterSeconds") == seconds:
            return
        coll.drop_index(name)
    if seconds and seconds > 0:
        coll.create_index(field, expireAfterSeconds=seconds)


def _backfill_created_at(coll, limit=20000):
    """Rows written before TTL support have no BSON `created_at`, so the TTL
    index would never expire them. Give up to `limit` of them one per boot
    (repeated boots finish the job) using their existing ISO `ts` string."""
    ops = []
    for doc in coll.find({"created_at": {"$exists": False}}, {"ts": 1}).limit(limit):
        try:
            when = datetime.fromisoformat(str(doc.get("ts", "")))
            if when.tzinfo is None:
                when = when.replace(tzinfo=timezone.utc)
        except ValueError:
            when = datetime.now(timezone.utc)
        ops.append(UpdateOne({"_id": doc["_id"]}, {"$set": {"created_at": when}}))
    if ops:
        coll.bulk_write(ops, ordered=False)


def _clean(doc):
    """Strip Mongo's internal _id (an ObjectId — not JSON-serializable)
    before a document is handed to jsonify(). Every collection here
    carries its own application-level id/token field for lookups, so
    the ObjectId itself is never needed by callers."""
    if doc is None:
        return None
    doc = dict(doc)
    doc.pop("_id", None)
    return doc


def init_db():
    """Creates indexes idempotently. Mongo collections themselves need
    no upfront schema/CREATE TABLE — they're created on first insert —
    but indexes are what keep the queries below fast and enforce
    uniqueness (meal/expense id, session token)."""
    d = _d()
    d.meals.create_index([("deleted", ASCENDING), ("entry_date", DESCENDING)])
    d.meals.create_index("id", unique=True)
    d.expenses.create_index([("deleted", ASCENDING), ("entry_date", DESCENDING)])
    d.expenses.create_index("id", unique=True)
    # access_logs / audit_logs need no explicit index: they're only ever
    # queried sorted by _id descending (see get_access_logs/get_audit_logs
    # below), and MongoDB can satisfy that directly off the default _id
    # index by scanning it in reverse — no extra index needed. (MongoDB
    # also flatly disallows creating any *additional* index on _id, even
    # just a different sort direction: attempting
    # `create_index([("_id", DESCENDING)])` fails with an OperationFailure
    # on a real server, since exactly one index is allowed on that field.)
    # Session tokens are stored ONLY as SHA-256 hashes (`token_hash`), so a
    # leaked database/backup can't be replayed as live sessions. Documents from
    # the old plaintext-token schema are deleted (they live <= SESSION_MINUTES,
    # so this just means anyone logged in at deploy time signs in again), and
    # the old unique index on the plaintext field is dropped.
    d.sessions.delete_many({"token_hash": {"$exists": False}})
    try:
        d.sessions.drop_index("token_1")
    except Exception:
        pass  # fresh database: nothing to drop
    d.sessions.create_index("token_hash", unique=True)
    d.sessions.create_index("expires_at")
    d.budgets.create_index("person_name", unique=True)
    d.rate_limit_events.create_index([("bucket", ASCENDING), ("rl_key", ASCENDING), ("ts", ASCENDING)])
    # TTL index: Mongo's background task auto-deletes rows once
    # `created_at` (a real BSON date, required for TTL) is 6 hours old —
    # this replaces the old manual "DELETE ... WHERE ts < cutoff"
    # pruning query that ran on every failed attempt.
    _ensure_ttl_index(d.rate_limit_events, "created_at", RATE_LIMIT_TTL_SECONDS)
    # AI token-usage ledger (admin-only visibility — see app.py's
    # /api/admin/token-usage* routes). Queried both as a raw log (sorted by
    # _id, like access_logs/audit_logs) and grouped by device_hash for the
    # per-device summary, so both access patterns get an index.
    d.token_usage.create_index([("device_hash", ASCENDING), ("ts", DESCENDING)])
    d.token_usage.create_index("ts")

    # Retention for the append-only logs (TTL on a real BSON date, `created_at`).
    for coll, days in ((d.access_logs, ACCESS_LOG_RETENTION_DAYS),
                       (d.token_usage, TOKEN_USAGE_RETENTION_DAYS),
                       (d.audit_logs, AUDIT_LOG_RETENTION_DAYS)):
        if days > 0:
            _backfill_created_at(coll)
        _ensure_ttl_index(coll, "created_at", days * 24 * 60 * 60)


def _next_id(counter_name):
    """Atomic, race-safe autoincrement via findAndModify — two
    concurrent requests can never be handed the same id, the same
    guarantee a SQL SERIAL column gave us."""
    d = _d()
    doc = d.counters.find_one_and_update(
        {"_id": counter_name},
        {"$inc": {"seq": 1}},
        upsert=True,
        return_document=ReturnDocument.AFTER,
    )
    return doc["seq"]


# ---------------------------------------------------------------------------
# Meals
# ---------------------------------------------------------------------------

def list_meals():
    d = _d()
    cur = d.meals.find({"deleted": 0}).sort([("entry_date", DESCENDING), ("id", DESCENDING)])
    return [_clean(m) for m in cur]


def get_meal(meal_id):
    d = _d()
    return _clean(d.meals.find_one({"id": meal_id, "deleted": 0}))


def list_meals_in_range(start_date, end_date):
    """start_date/end_date are inclusive 'YYYY-MM-DD' strings. Lexicographic
    string comparison is safe here because entry_date is always written in
    that exact zero-padded ISO form (see app.py's valid_date_str), so
    string order and calendar order always agree."""
    d = _d()
    cur = d.meals.find({
        "deleted": 0,
        "entry_date": {"$gte": start_date, "$lte": end_date},
    }).sort([("entry_date", DESCENDING), ("id", DESCENDING)])
    return [_clean(m) for m in cur]


def search_meals(q=None, person=None, start_date=None, end_date=None):
    """Filtered variant of list_meals for the search/filter UI. All filters
    are optional and AND together; omitted ones are skipped rather than
    matched-against so callers don't have to know Mongo's query syntax.
    `q` does a case-insensitive substring match against person_name (kept
    separate from `person`, which is an exact match used by the per-person
    quick-filter chips)."""
    d = _d()
    query = {"deleted": 0}
    if person:
        query["person_name"] = person  # exact match (quick-filter chip) takes priority over free-text q
    elif q:
        query["person_name"] = {"$regex": re.escape(q), "$options": "i"}
    if start_date or end_date:
        date_filter = {}
        if start_date:
            date_filter["$gte"] = start_date
        if end_date:
            date_filter["$lte"] = end_date
        query["entry_date"] = date_filter
    cur = d.meals.find(query).sort([("entry_date", DESCENDING), ("id", DESCENDING)])
    return [_clean(m) for m in cur]


def insert_meal(person_name, points, entry_date, created_at):
    d = _d()
    new_id = _next_id("meals")
    d.meals.insert_one({
        "id": new_id,
        "person_name": person_name,
        "points": points,
        "entry_date": entry_date,
        "created_at": created_at,
        "updated_at": None,
        "deleted": 0,
    })
    return new_id


def update_meal(meal_id, person_name, points, entry_date, updated_at):
    d = _d()
    d.meals.update_one(
        {"id": meal_id},
        {"$set": {
            "person_name": person_name,
            "points": points,
            "entry_date": entry_date,
            "updated_at": updated_at,
        }},
    )


def soft_delete_meal(meal_id, updated_at):
    d = _d()
    d.meals.update_one({"id": meal_id}, {"$set": {"deleted": 1, "updated_at": updated_at}})


# ---------------------------------------------------------------------------
# Expenses
# ---------------------------------------------------------------------------

def list_expenses():
    d = _d()
    cur = d.expenses.find({"deleted": 0}).sort([("entry_date", DESCENDING), ("id", DESCENDING)])
    return [_clean(x) for x in cur]


def get_expense(expense_id):
    d = _d()
    return _clean(d.expenses.find_one({"id": expense_id, "deleted": 0}))


def list_expenses_in_range(start_date, end_date):
    """See list_meals_in_range's docstring re: string-range safety."""
    d = _d()
    cur = d.expenses.find({
        "deleted": 0,
        "entry_date": {"$gte": start_date, "$lte": end_date},
    }).sort([("entry_date", DESCENDING), ("id", DESCENDING)])
    return [_clean(x) for x in cur]


def search_expenses(q=None, person=None, start_date=None, end_date=None):
    """Filtered variant of list_expenses. `q` matches against item_name OR
    buyer_name (an expense search is as likely to be "find the rice
    purchase" as "find what Karim bought"); `person` is an exact
    buyer_name match for the quick-filter chips, same as search_meals."""
    d = _d()
    query = {"deleted": 0}
    if person:
        query["buyer_name"] = person
    elif q:
        pattern = {"$regex": re.escape(q), "$options": "i"}
        query["$or"] = [{"item_name": pattern}, {"buyer_name": pattern}]
    if start_date or end_date:
        date_filter = {}
        if start_date:
            date_filter["$gte"] = start_date
        if end_date:
            date_filter["$lte"] = end_date
        query["entry_date"] = date_filter
    cur = d.expenses.find(query).sort([("entry_date", DESCENDING), ("id", DESCENDING)])
    return [_clean(x) for x in cur]


def insert_expense(item_name, amount, buyer_name, entry_date, created_at):
    d = _d()
    new_id = _next_id("expenses")
    d.expenses.insert_one({
        "id": new_id,
        "item_name": item_name,
        "amount": amount,
        "buyer_name": buyer_name,
        "entry_date": entry_date,
        "created_at": created_at,
        "updated_at": None,
        "deleted": 0,
    })
    return new_id


def update_expense(expense_id, item_name, amount, buyer_name, entry_date, updated_at):
    d = _d()
    d.expenses.update_one(
        {"id": expense_id},
        {"$set": {
            "item_name": item_name,
            "amount": amount,
            "buyer_name": buyer_name,
            "entry_date": entry_date,
            "updated_at": updated_at,
        }},
    )


def soft_delete_expense(expense_id, updated_at):
    d = _d()
    d.expenses.update_one({"id": expense_id}, {"$set": {"deleted": 1, "updated_at": updated_at}})


# ---------------------------------------------------------------------------
# Budgets — one document per person_name, upserted. Not a ledger/history
# collection like meals/expenses (no soft-delete, no audit trail needed):
# a budget cap is a current setting, not an event, so overwriting it in
# place is the correct model, same way a thermostat setpoint isn't logged
# as a new row every time you nudge it.
# ---------------------------------------------------------------------------

def list_budgets():
    d = _d()
    return [_clean(b) for b in d.budgets.find({})]


def get_budget(person_name):
    d = _d()
    return _clean(d.budgets.find_one({"person_name": person_name}))


def upsert_budget(person_name, monthly_cap, updated_at):
    d = _d()
    d.budgets.update_one(
        {"person_name": person_name},
        {"$set": {"person_name": person_name, "monthly_cap": monthly_cap, "updated_at": updated_at}},
        upsert=True,
    )


def delete_budget(person_name):
    d = _d()
    d.budgets.delete_one({"person_name": person_name})


# ---------------------------------------------------------------------------
# Access / audit logs (append-only)
# ---------------------------------------------------------------------------

def log_access(event, device_hash, ip_address, user_agent, detail=""):
    d = _d()
    # Every field is length-capped: user_agent is attacker-controlled and this
    # route family is reachable without logging in, so unbounded values would
    # let a single request write kilobytes.
    d.access_logs.insert_one({
        "ts": now_iso(),
        "created_at": datetime.now(timezone.utc),  # BSON date, drives the TTL index
        "event": _clip(event, 50),
        "device_hash": _clip(device_hash, 64),
        "ip_address": _clip(ip_address, 64),
        "user_agent": _clip(user_agent, 200),
        "detail": _clip(detail, 200),
    })


def get_access_logs(limit=200):
    d = _d()
    # Sorting by _id (an ObjectId) descending gives true insertion order —
    # finer-grained than the `ts` string, which is only second-precision.
    cur = d.access_logs.find().sort("_id", DESCENDING).limit(limit)
    return [_clean(r) for r in cur]


def log_audit(action, entity_type, entity_id, actor_name, device_hash, ip_address,
              before_data=None, after_data=None, session_ref=None):
    """`actor_name` is whatever name the client typed - it is NOT authenticated
    (the app has one shared PIN and no accounts), hence actor_verified=False.
    `session_ref` is a short hash of the server-issued session token: it can't
    be chosen by the client, so it lets an admin tell "same session" from
    "different session" even when the claimed names differ."""
    d = _d()
    d.audit_logs.insert_one({
        "ts": now_iso(),
        "created_at": datetime.now(timezone.utc),
        "session_ref": session_ref,
        "actor_verified": False,
        "action": action,
        "entity_type": entity_type,
        "entity_id": entity_id,
        "actor_name": actor_name,
        "device_hash": device_hash,
        "ip_address": ip_address,
        "before_data": before_data,
        "after_data": after_data,
    })


def get_audit_logs(limit=200):
    d = _d()
    cur = d.audit_logs.find().sort("_id", DESCENDING).limit(limit)
    return [_clean(r) for r in cur]


# ---------------------------------------------------------------------------
# AI token usage (append-only, admin-only)
#
# One row per successful /api/chat answer. Never stores the question or
# answer text (see ai_chat.py's privacy note), and never stores the session
# token itself (hashed or otherwise) — only which DEVICE asked (the same
# device_hash fingerprint used throughout access_logs/audit_logs), which
# provider/model answered, and how many tokens that answer cost. This is
# what powers the admin-only "AI Usage" tab: a per-device summary (so the
# household can see which device/person is using the most quota) plus a raw
# log for drill-down. Guests can never reach /api/chat at all (see
# auth.validate_session), so no guest rows are ever written here.
# ---------------------------------------------------------------------------

def log_token_usage(device_hash, ip_address, provider, model,
                     prompt_tokens, completion_tokens, total_tokens, intent=None):
    d = _d()
    d.token_usage.insert_one({
        "ts": now_iso(),
        "created_at": datetime.now(timezone.utc),
        "device_hash": device_hash,
        "ip_address": ip_address,
        "provider": provider,
        "model": model,
        "prompt_tokens": int(prompt_tokens or 0),
        "completion_tokens": int(completion_tokens or 0),
        "total_tokens": int(total_tokens or 0),
        "intent": intent,
    })


def get_token_usage_logs(limit=200):
    d = _d()
    cur = d.token_usage.find().sort("_id", DESCENDING).limit(limit)
    return [_clean(r) for r in cur]


def get_token_usage_summary():
    """One row per device_hash: totals + request count + first/last seen +
    which models it used. Computed with an aggregation pipeline rather than
    pulling every row into Python — this collection can grow large over a
    household's lifetime, and the admin tab only needs the rollup, not each
    individual answer (get_token_usage_logs already covers drill-down)."""
    d = _d()
    pipeline = [
        {"$sort": {"ts": 1}},
        {"$group": {
            "_id": "$device_hash",
            "total_tokens": {"$sum": "$total_tokens"},
            "prompt_tokens": {"$sum": "$prompt_tokens"},
            "completion_tokens": {"$sum": "$completion_tokens"},
            "request_count": {"$sum": 1},
            "first_seen": {"$first": "$ts"},
            "last_seen": {"$last": "$ts"},
            "last_ip": {"$last": "$ip_address"},
            "models": {"$addToSet": "$model"},
            "providers": {"$addToSet": "$provider"},
        }},
        {"$sort": {"total_tokens": -1}},
    ]
    rows = list(d.token_usage.aggregate(pipeline))
    return [{
        "device_hash": r["_id"],
        "total_tokens": r["total_tokens"],
        "prompt_tokens": r["prompt_tokens"],
        "completion_tokens": r["completion_tokens"],
        "request_count": r["request_count"],
        "first_seen": r["first_seen"],
        "last_seen": r["last_seen"],
        "last_ip": r.get("last_ip") or "",
        "models": sorted(m for m in r.get("models", []) if m),
        "providers": sorted(p for p in r.get("providers", []) if p),
    } for r in rows]


def get_token_usage_totals():
    """All-time grand totals across every device — the top-line numbers for
    the AI Usage tab's summary cards."""
    d = _d()
    pipeline = [{"$group": {
        "_id": None,
        "total_tokens": {"$sum": "$total_tokens"},
        "prompt_tokens": {"$sum": "$prompt_tokens"},
        "completion_tokens": {"$sum": "$completion_tokens"},
        "request_count": {"$sum": 1},
    }}]
    rows = list(d.token_usage.aggregate(pipeline))
    if not rows:
        return {"total_tokens": 0, "prompt_tokens": 0, "completion_tokens": 0, "request_count": 0}
    r = rows[0]
    return {
        "total_tokens": r["total_tokens"],
        "prompt_tokens": r["prompt_tokens"],
        "completion_tokens": r["completion_tokens"],
        "request_count": r["request_count"],
    }


# ---------------------------------------------------------------------------
# Sessions
# ---------------------------------------------------------------------------

def insert_session(token_hash, device_hash, created_at, expires_at, is_admin, is_guest):
    """`token_hash` is sha256(token) - the raw token is never persisted."""
    d = _d()
    d.sessions.insert_one({
        "token_hash": token_hash,
        "device_hash": device_hash,
        "created_at": created_at,
        "expires_at": expires_at,
        "is_admin": int(is_admin),
        "is_guest": int(is_guest),
        "revoked": 0,
        "step_up_expires_at": None,
    })


def get_session(token_hash):
    d = _d()
    return _clean(d.sessions.find_one({"token_hash": token_hash}))


def revoke_session(token_hash):
    d = _d()
    d.sessions.update_one({"token_hash": token_hash}, {"$set": {"revoked": 1}})


def set_step_up(token_hash, expires_at):
    d = _d()
    d.sessions.update_one({"token_hash": token_hash}, {"$set": {"step_up_expires_at": expires_at}})


def list_recent_sessions(limit=100):
    d = _d()
    cur = d.sessions.find(
        {},
        {"token_hash": 1, "device_hash": 1, "created_at": 1, "expires_at": 1,
         "is_admin": 1, "is_guest": 1, "revoked": 1},
    ).sort("created_at", DESCENDING).limit(limit)
    return [_clean(r) for r in cur]


def delete_sessions_older_than(cutoff_iso):
    """Bug fix: this used to be cleanup_expired_sessions() comparing the
    stored `expires_at` string (written by auth.create_session as
    datetime.utcnow().isoformat() + "Z", i.e. microsecond precision) against
    now_iso() (seconds precision, "+00:00" suffix). Two differently-shaped
    ISO strings can compare incorrectly under Mongo's lexicographic string
    $lt — e.g. "...30+00:00" vs "...30.500000Z" disagree in ordering at the
    fractional-second position even when the whole-second time is identical.
    The cutoff passed in by auth.cleanup_expired_sessions() is now built
    with the exact same "utcnow().isoformat() + Z" shape `expires_at` uses,
    so this is a same-format comparison and always orders correctly. This
    function was also never called anywhere before — sessions just
    accumulated forever — so it's now invoked opportunistically from
    app.py's login routes (see app.py)."""
    d = _d()
    d.sessions.delete_many({"expires_at": {"$lt": cutoff_iso}})


# ---------------------------------------------------------------------------
# Rate limiting (brute-force / anti-bot)
# ---------------------------------------------------------------------------

def count_rate_limit_events(bucket, key, cutoff_iso):
    d = _d()
    return d.rate_limit_events.count_documents(
        {"bucket": bucket, "rl_key": key, "ts": {"$gt": cutoff_iso}}
    )


def record_rate_limit_event(bucket, key):
    d = _d()
    return d.rate_limit_events.insert_one({
        "bucket": bucket,
        "rl_key": key,
        "ts": now_iso(),
        # Real BSON datetime, required by the TTL index in init_db() —
        # this is what makes old rows self-delete without a manual
        # pruning query.
        "created_at": datetime.now(timezone.utc),
    }).inserted_id


def reserve_rate_limit_slot(bucket, key, cutoff_iso, max_events):
    """Race-safe "take a slot or be refused".

    The old pattern - count, then (later) record - let a burst of concurrent
    requests all read the same count and all proceed, overshooting the limit
    by roughly the number of worker threads. Here the event is inserted FIRST
    and counted AFTER: every request's count includes every event inserted
    before its own, so at most `max_events` requests can ever be admitted per
    window, however the requests interleave. A refused request deletes its own
    event again, so refusals never extend a lockout (an attacker who keeps
    hammering can't keep the window permanently full).

    Returns the new event's _id when admitted, or None when over the limit."""
    d = _d()
    event_id = record_rate_limit_event(bucket, key)
    count = d.rate_limit_events.count_documents(
        {"bucket": bucket, "rl_key": key, "ts": {"$gt": cutoff_iso}}
    )
    if count > max_events:
        d.rate_limit_events.delete_one({"_id": event_id})
        return None
    return event_id


def delete_rate_limit_events_by_id(event_ids):
    ids = [i for i in event_ids if i is not None]
    if ids:
        _d().rate_limit_events.delete_many({"_id": {"$in": ids}})


def clear_rate_limit_events(bucket, key):
    """Called on a successful PIN so one slow-fingered success doesn't
    leave stale failure rows counting toward a future lockout window."""
    d = _d()
    d.rate_limit_events.delete_many({"bucket": bucket, "rl_key": key})
