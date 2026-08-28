"""
wsgi.py — production entry point.

Run with Gunicorn, e.g.:
    gunicorn -w 4 -b 0.0.0.0:5000 wsgi:app

Loads .env via python-dotenv before app.py reads its required env vars,
so `app` must be imported AFTER load_dotenv() runs.
"""

from dotenv import load_dotenv
load_dotenv()

from app import app  # noqa: E402  (import after load_dotenv on purpose)

if __name__ == "__main__":
    app.run()
