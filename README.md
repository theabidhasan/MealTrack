# MealTrack & AI Chat — Household Ledger with Zero-Trust Access

A small self-hosted app for two things:

1. **Meal points** — log a person + points (1–4), date auto-stamped.
2. **Expenses** — log an item + amount + buyer, date auto-stamped.

Plus an **admin console** (`/admin`) with an analytics dashboard (totals,
per-person balances, who-owes-whom) and two append-only security logs:
every visit/PIN attempt, and every create/edit/delete.

Entry to the main app requires a 6-digit PIN. Entry to `/admin` requires a
**separate** 6-digit admin PIN.

---

## 1. Zero-trust architecture — what's actually implemented

"Zero trust" here means concretely:

| Principle | How it's implemented |
|---|---|
| **No implicit trust from a cookie/token alone** | Every API request's session token is looked up **server-side** in the `sessions` table on every call (`auth.validate_session`). A token isn't decoded-and-trusted — it's checked against a live DB row every time. |
| **Least privilege** | A normal session (`is_admin=0`) is rejected by every `/api/admin/*` route even if it's a perfectly valid, unexpired token. Admin requires its own PIN and its own session flag. |
| **Full mediation** | Sessions expire after `MEALTRACK_SESSION_MINUTES` (default 20). On top of that, **every** add/edit/delete requires a fresh "step-up" PIN re-check (`MEALTRACK_STEPUP_MINUTES`, default 5) — being logged in isn't enough to mutate data. |
| **Device binding** | Each session is bound to a device fingerprint (hash of User-Agent + Accept headers + IP). If the token is replayed from a different fingerprint, it's rejected (`device_mismatch`). |
| **Immutable audit trail** | `access_logs` records every visit and every PIN attempt (success *and* failure) — nothing is ever updated or deleted from this table by the app. `audit_logs` records every create/update/delete of a meal or expense, with before/after JSON snapshots, in the same request that performs the mutation (never a background job that could drift). |
| **Fail closed** | Missing/invalid/expired/device-mismatched tokens all return `401` with a machine-readable `reason` — there's no default-allow path. |
| **Secrets out of code** | Both PINs are required environment variables; the app refuses to start if they're missing, non-numeric, not 6 digits, or (recommended) identical. |

This is **application-level** zero trust. It does not replace network-level
controls (firewalls, VPN, mTLS) — see the deployment notes below for how to
layer this behind HTTPS properly.

---

## 2. Project layout

```
mealtrack/
├── app.py              # Flask routes (pages + JSON API)
├── auth.py              # Session validation, PIN checks, device fingerprinting
├── db.py                 # SQLite schema + access/audit logging helpers
├── wsgi.py               # Production entrypoint (Gunicorn)
├── requirements.txt
├── .env.example          # Copy to .env and fill in real PINs
├── .gitignore
├── templates/
│   ├── index.html        # Main app (PIN gate + meal/expense tabs)
│   └── admin.html         # Admin console (separate PIN gate)
├── static/
│   ├── css/style.css      # Shared design system
│   ├── css/admin.css      # Admin-only extensions
│   └── js/app.js, admin.js
└── data/
    └── mealtrack.db       # Created automatically on first run
```

---

## 3. Local setup

```bash
cd mealtrack
python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt

cp .env.example .env
# Edit .env: set MEALTRACK_PIN and MEALTRACK_ADMIN_PIN to two DIFFERENT
# 6-digit codes. Do not use the example values in anything real.

python app.py
```

Visit `http://localhost:5000` for the ledger, `http://localhost:5000/admin`
for the console.

---

## 4. Production deployment (HTTPS required)

Zero-trust device binding and step-up PINs are only meaningful if the
traffic itself is encrypted — **never run this over plain HTTP on a public
network.** PINs and session tokens travel in request bodies/headers, so an
unencrypted connection defeats the whole model.

### 4.1 Run the app with Gunicorn

```bash
pip install -r requirements.txt
gunicorn -w 4 -b 127.0.0.1:5000 wsgi:app
```

Bind Gunicorn to `127.0.0.1` only — it should never be reachable directly
from the internet. Nginx (below) is the public-facing edge.

### 4.2 Put Nginx in front with TLS

Example server block (replace `yourdomain.example` and cert paths — using
Let's Encrypt/certbot is the easiest path to a free cert):

```nginx
server {
    listen 443 ssl http2;
    server_name yourdomain.example;

    ssl_certificate     /etc/letsencrypt/live/yourdomain.example/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/yourdomain.example/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;

    # Security headers
    add_header Strict-Transport-Security "max-age=63072000; includeSubDomains" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header X-Frame-Options "DENY" always;
    add_header Referrer-Policy "same-origin" always;

    location / {
        proxy_pass http://127.0.0.1:5000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}

server {
    listen 80;
    server_name yourdomain.example;
    return 301 https://$host$request_uri;   # force HTTPS
}
```

`X-Forwarded-For` is what `auth.get_client_ip()` reads, so this header must
be set correctly by any reverse proxy in front of the app or IP logging
(and device fingerprinting) will be wrong.

### 4.3 Run it as a systemd service

`/etc/systemd/system/mealtrack.service`:

```ini
[Unit]
Description=MealTrack
After=network.target

[Service]
User=mealtrack
WorkingDirectory=/opt/mealtrack
EnvironmentFile=/opt/mealtrack/.env
ExecStart=/opt/mealtrack/.venv/bin/gunicorn -w 4 -b 127.0.0.1:5000 wsgi:app
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now mealtrack
```

### 4.4 Production checklist

- [ ] `.env` has two **different**, non-obvious 6-digit PINs (not `123456`).
- [ ] `.env` is **not** committed to git (`.gitignore` already excludes it) and file permissions are `600`.
- [ ] `FLASK_DEBUG=0` (the app refuses helpful stack traces in prod either way, but keep this explicit).
- [ ] HTTPS is enforced end-to-end (Nginx redirect above).
- [ ] `data/mealtrack.db` is backed up on a schedule — it holds the ledger **and** both audit tables.
- [ ] Consider firewalling port 5000 so only Nginx (localhost) can reach it.
- [ ] Rotate both PINs periodically; changing them just means editing `.env` and restarting the service — existing sessions for the old PIN remain valid only until they naturally expire (≤20 min).

---

## 5. Notes on limits / things to harden further if this grows

- Rate limiting on `/api/auth/login` and `/api/auth/admin-login` isn't
  implemented — for a small household/shared-flat deployment behind a
  private network this is usually fine, but if exposed publicly, add
  something like Flask-Limiter in front of those two routes.
- The device fingerprint is a coarse anti-replay signal (UA + Accept +
  IP hash), not a strong device identity — it will legitimately change
  if someone's ISP rotates their IP mid-session, which just means they
  re-enter the PIN. That's the intended fail-closed behavior.
- SQLite is fine for a household-scale deployment (single file, easy
  backups). If concurrent write load ever becomes an issue, migrate
  `db.py` to Postgres — the query layer is plain SQL and small enough
  to port directly.
