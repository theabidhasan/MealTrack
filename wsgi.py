"""
wsgi.py — Production entrypoint for Gunicorn.

Render's start command (see render.yaml) is:
    gunicorn -w 2 -b 0.0.0.0:$PORT wsgi:app

Gunicorn imports this module and calls the WSGI-callable named `app`.
Keeping this as a tiny separate file (rather than pointing Gunicorn at
app:app directly) means app.py's own `if __name__ == "__main__"` block
can stay focused on the local dev server, and DB pool / init happen
exactly once at import time regardless of which entrypoint loads the
module first.
"""

from app import app  # noqa: F401  (Gunicorn looks up `app` in this module's namespace)



if __name__ == "__main__":
    app.run()
