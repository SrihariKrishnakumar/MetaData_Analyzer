from contextlib import contextmanager
from functools import wraps
import hmac
import re
import secrets
import sqlite3
import time

from flask import (
    abort,
    current_app,
    g,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash


USERNAME_PATTERN = re.compile(r"[a-zA-Z0-9_.-]{3,64}\Z")
GENERIC_LOGIN_ERROR = "Invalid username or password, or login temporarily unavailable."


@contextmanager
def _connect():
    connection = sqlite3.connect(current_app.config["DATABASE"])
    connection.row_factory = sqlite3.Row
    try:
        with connection:
            yield connection
    finally:
        connection.close()


def _csrf_token():
    token = session.get("_csrf_token")
    if token is None:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            return redirect(url_for("login"))
        return view(*args, **kwargs)

    return wrapped


def init_auth(app):
    with app.app_context():
        with _connect() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY,
                    username TEXT NOT NULL UNIQUE,
                    password_hash TEXT NOT NULL,
                    failed_login_attempts INTEGER NOT NULL DEFAULT 0,
                    locked_until REAL
                )
                """
            )

    app.extensions["dummy_password_hash"] = generate_password_hash(
        secrets.token_urlsafe(32)
    )
    from .routes import _RateLimiter

    app.extensions["login_rate_limiter"] = _RateLimiter(
        app.config["LOGIN_RATE_LIMIT_REQUESTS"],
        app.config["LOGIN_RATE_LIMIT_WINDOW_SECONDS"],
        app.config["RATE_LIMIT_MAX_CLIENTS"],
    )
    app.extensions["registration_rate_limiter"] = _RateLimiter(
        app.config["REGISTRATION_RATE_LIMIT_REQUESTS"],
        app.config["REGISTRATION_RATE_LIMIT_WINDOW_SECONDS"],
        app.config["RATE_LIMIT_MAX_CLIENTS"],
    )

    @app.before_request
    def load_user_and_check_csrf():
        session.permanent = True
        user_id = session.get("user_id")
        g.user = None
        if user_id is not None:
            with _connect() as connection:
                row = connection.execute(
                    "SELECT id, username FROM users WHERE id = ?",
                    (user_id,),
                ).fetchone()
            if row is None:
                session.clear()
            else:
                g.user = {"id": row["id"], "username": row["username"]}

        if request.endpoint == "upload" and g.user is None:
            return redirect(url_for("login"))

        if request.method not in {"GET", "HEAD", "OPTIONS", "TRACE"}:
            expected = session.get("_csrf_token")
            supplied = request.form.get("csrf_token") or request.headers.get(
                "X-CSRF-Token"
            )
            if (
                not expected
                or not supplied
                or not hmac.compare_digest(expected, supplied)
            ):
                abort(
                    400,
                    description="The form expired or was invalid. Please try again.",
                )

    @app.context_processor
    def inject_auth_helpers():
        return {"csrf_token": _csrf_token}

    @app.get("/register")
    def register():
        return render_template("register.html", error=None)

    @app.post("/register")
    def create_account():
        limiter = current_app.extensions["registration_rate_limiter"]
        if not limiter.allow(request.remote_addr or "unknown"):
            return (
                render_template(
                    "register.html",
                    error="Unable to create the account. Check the invitation code and account details.",
                ),
                429,
            )

        username = request.form.get("username", "").strip().casefold()
        password = request.form.get("password", "")
        invite_code = request.form.get("invite_code", "")
        expected_invite = current_app.config["INVITE_CODE"]
        invitation_valid = (
            expected_invite is not None
            and bool(invite_code)
            and hmac.compare_digest(expected_invite, invite_code)
        )
        input_valid = (
            USERNAME_PATTERN.fullmatch(username) is not None
            and 12 <= len(password) <= 1024
        )

        if invitation_valid and input_valid:
            password_hash = generate_password_hash(password)
            try:
                with _connect() as connection:
                    connection.execute(
                        "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                        (username, password_hash),
                    )
            except sqlite3.IntegrityError:
                pass
            else:
                return redirect(url_for("login", registered="1"))

        return (
            render_template(
                "register.html",
                error="Unable to create the account. Check the invitation code and account details.",
            ),
            400,
        )

    @app.get("/login")
    def login():
        message = (
            "Account created. You can now sign in."
            if request.args.get("registered") == "1"
            else None
        )
        return render_template("login.html", error=None, message=message)

    @app.post("/login")
    def authenticate():
        limiter = current_app.extensions["login_rate_limiter"]
        if not limiter.allow(request.remote_addr or "unknown"):
            return (
                render_template(
                    "login.html", error=GENERIC_LOGIN_ERROR, message=None
                ),
                429,
            )

        username = request.form.get("username", "").strip().casefold()
        password = request.form.get("password", "")
        with _connect() as connection:
            row = connection.execute(
                """
                SELECT id, username, password_hash, failed_login_attempts, locked_until
                FROM users WHERE username = ?
                """,
                (username,),
            ).fetchone()

            if row is None:
                check_password_hash(
                    current_app.extensions["dummy_password_hash"], password
                )
                authenticated = False
                locked = False
            else:
                password_matches = check_password_hash(row["password_hash"], password)
                locked = (
                    row["locked_until"] is not None
                    and row["locked_until"] > time.time()
                )
                authenticated = password_matches and not locked

                if authenticated:
                    cursor = connection.execute(
                        """
                        UPDATE users
                        SET failed_login_attempts = 0, locked_until = NULL
                        WHERE id = ? AND (locked_until IS NULL OR locked_until <= ?)
                        """,
                        (row["id"], time.time()),
                    )
                    authenticated = cursor.rowcount == 1

            if not authenticated:
                if row is not None and not locked:
                    now = time.time()
                    connection.execute(
                        """
                        UPDATE users
                        SET failed_login_attempts = CASE
                                WHEN locked_until IS NOT NULL AND locked_until <= ?
                                THEN 1 ELSE failed_login_attempts + 1
                            END,
                            locked_until = CASE
                                WHEN (
                                    CASE
                                        WHEN locked_until IS NOT NULL AND locked_until <= ?
                                        THEN 1 ELSE failed_login_attempts + 1
                                    END
                                ) >= ?
                                THEN ? ELSE NULL
                            END
                        WHERE id = ? AND (locked_until IS NULL OR locked_until <= ?)
                        """,
                        (
                            now,
                            now,
                            current_app.config["LOGIN_MAX_FAILED_ATTEMPTS"],
                            now + current_app.config["LOGIN_LOCKOUT_SECONDS"],
                            row["id"],
                            now,
                        ),
                    )
                return (
                    render_template(
                        "login.html", error=GENERIC_LOGIN_ERROR, message=None
                    ),
                    401,
                )

        session.clear()
        session.permanent = True
        session["user_id"] = row["id"]
        _csrf_token()
        return redirect(url_for("index"))

    @app.post("/logout")
    def logout():
        session.clear()
        return redirect(url_for("login"))

    @app.get("/account")
    @login_required
    def account():
        return render_template("account.html", username=g.user["username"])

    @app.errorhandler(400)
    def bad_request(error):
        if getattr(error, "description", "").startswith(
            "The form expired or was invalid"
        ):
            return (
                render_template(
                    "login.html",
                    error="The form expired or was invalid. Please try again.",
                    message=None,
                ),
                400,
            )
        return error
