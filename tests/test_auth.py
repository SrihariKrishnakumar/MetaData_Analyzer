from datetime import timedelta
from concurrent.futures import ThreadPoolExecutor
import secrets
import sqlite3
import time

import pytest
from werkzeug.security import check_password_hash

from app import create_app


PASSWORD = secrets.token_urlsafe(24)


def _csrf(client):
    with client.session_transaction() as session:
        return session["_csrf_token"]


def _register(client, username="tester", password=PASSWORD, invite=None):
    if invite is None:
        invite = client.application.config["INVITE_CODE"]
    client.get("/register")
    return client.post(
        "/register",
        data={
            "username": username,
            "password": password,
            "invite_code": invite,
            "csrf_token": _csrf(client),
        },
    )


def _login(client, username="tester", password=PASSWORD):
    client.get("/login")
    return client.post(
        "/login",
        data={
            "username": username,
            "password": password,
            "csrf_token": _csrf(client),
        },
    )


def test_registration_uses_invite_and_stores_only_password_hash(anonymous_client, app):
    response = _register(anonymous_client)

    assert response.status_code == 302
    with sqlite3.connect(app.config["DATABASE"]) as connection:
        username, password_hash = connection.execute(
            "SELECT username, password_hash FROM users"
        ).fetchone()
    assert username == "tester"
    assert password_hash != PASSWORD
    assert password_hash.startswith("scrypt:")
    assert check_password_hash(password_hash, PASSWORD)


def test_registration_rejects_bad_invite_and_short_password(anonymous_client):
    bad_invite = _register(anonymous_client, invite="wrong")
    short_password = _register(
        anonymous_client, username="another", password="too-short"
    )

    assert bad_invite.status_code == 400
    assert short_password.status_code == 400
    assert b"Unable to create the account" in bad_invite.data
    assert b"Unable to create the account" in short_password.data


def test_registration_rejects_duplicate_username_and_missing_invite(
    anonymous_client, app
):
    _register(anonymous_client)
    duplicate = _register(anonymous_client, username="Tester")
    app.config["INVITE_CODE"] = None
    missing_invite = _register(
        anonymous_client, username="another", invite="provided-value"
    )

    assert duplicate.status_code == 400
    assert missing_invite.status_code == 400
    assert b"Unable to create the account" in duplicate.data
    assert b"Unable to create the account" in missing_invite.data


def test_registration_rate_limits_invitation_attempts(anonymous_client, app):
    app.extensions["registration_rate_limiter"].request_limit = 1
    first = _register(anonymous_client, invite="wrong")
    limited = _register(anonymous_client, username="another", invite="wrong")

    assert first.status_code == 400
    assert limited.status_code == 429
    assert b"Unable to create the account" in limited.data


def test_application_requires_secret_key(monkeypatch, tmp_path):
    monkeypatch.delenv("METADATA_ANALYZER_SECRET_KEY", raising=False)

    with pytest.raises(RuntimeError, match="METADATA_ANALYZER_SECRET_KEY"):
        create_app({"DATABASE": str(tmp_path / "users.sqlite3")})


def test_successful_login_and_secure_session_cookie(anonymous_client, app):
    _register(anonymous_client)
    response = _login(anonymous_client)

    assert response.status_code == 302
    assert anonymous_client.get("/account").status_code == 200
    cookie = response.headers["Set-Cookie"]
    assert "Secure" in cookie
    assert "HttpOnly" in cookie
    assert "SameSite=Lax" in cookie
    assert app.config["PERMANENT_SESSION_LIFETIME"] == timedelta(minutes=30)


def test_authenticated_home_shows_tools_and_anonymous_home_does_not(client, anonymous_client):
    assert b"Choose what to analyze" in client.get("/").data
    anonymous_page = anonymous_client.get("/").data

    assert b"Sign in to your private workspace" in anonymous_page
    assert b"action=\"/upload\"" not in anonymous_page


def test_wrong_username_and_password_have_the_same_message(anonymous_client):
    _register(anonymous_client)
    wrong_password = _login(anonymous_client, password="wrong password")
    wrong_username = _login(anonymous_client, username="missing-user")

    assert wrong_password.status_code == wrong_username.status_code == 401
    assert wrong_password.data == wrong_username.data
    assert b"Invalid username or password" in wrong_password.data


def test_failed_logins_lock_account_and_correct_password_does_not_bypass_lock(
    anonymous_client, app
):
    app.config["LOGIN_MAX_FAILED_ATTEMPTS"] = 2
    _register(anonymous_client)
    _login(anonymous_client, password="incorrect one")
    locked_response = _login(anonymous_client, password="incorrect two")
    correct_password_response = _login(anonymous_client)

    assert locked_response.status_code == 401
    assert correct_password_response.status_code == 401
    assert locked_response.data == correct_password_response.data
    with sqlite3.connect(app.config["DATABASE"]) as connection:
        failed_attempts, locked_until = connection.execute(
            "SELECT failed_login_attempts, locked_until FROM users WHERE username = ?",
            ("tester",),
        ).fetchone()
    assert failed_attempts == 2
    assert locked_until > time.time()
    with sqlite3.connect(app.config["DATABASE"]) as connection:
        connection.execute(
            "UPDATE users SET locked_until = ? WHERE username = ?",
            (time.time() - 1, "tester"),
        )
    assert _login(anonymous_client).status_code == 302


def test_concurrent_failed_logins_increment_lockout_atomically(anonymous_client, app):
    _register(anonymous_client)

    def failed_login(_):
        return _login(app.test_client(), password="incorrect")

    with ThreadPoolExecutor(max_workers=5) as executor:
        responses = list(executor.map(failed_login, range(5)))

    assert all(response.status_code == 401 for response in responses)
    with sqlite3.connect(app.config["DATABASE"]) as connection:
        failed_attempts, locked_until = connection.execute(
            "SELECT failed_login_attempts, locked_until FROM users WHERE username = ?",
            ("tester",),
        ).fetchone()
    assert failed_attempts == app.config["LOGIN_MAX_FAILED_ATTEMPTS"]
    assert locked_until > time.time()


def test_login_rate_limit_uses_generic_failure_message(anonymous_client, app):
    app.extensions["login_rate_limiter"].request_limit = 1
    _register(anonymous_client)
    first = _login(anonymous_client, password="incorrect")
    limited = _login(anonymous_client, password="incorrect")

    assert first.status_code == 401
    assert limited.status_code == 429
    assert b"Invalid username or password" in limited.data


def test_missing_csrf_token_rejects_registration(anonymous_client):
    anonymous_client.get("/register")
    response = anonymous_client.post(
        "/register",
        data={
            "username": "tester",
            "password": PASSWORD,
            "invite_code": "provided-value",
        },
    )

    assert response.status_code == 400
    assert b"form expired or was invalid" in response.data


def test_missing_csrf_token_rejects_login_logout_and_upload(client):
    client.auto_csrf = False
    try:
        login_response = client.post("/login", data={"username": "trial-user"})
        logout_response = client.post("/logout")
        upload_response = client.post(
            "/upload", data={"url": "https://example.com"}
        )
    finally:
        client.auto_csrf = True

    assert login_response.status_code == 400
    assert logout_response.status_code == 400
    assert upload_response.status_code == 400


def test_expired_session_cannot_access_account(client, app):
    assert client.get("/account").status_code == 200
    app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(seconds=-1)

    response = client.get("/account")

    assert response.status_code == 302
    assert response.headers["Location"].endswith("/login")


def test_upload_and_url_checks_require_login(anonymous_client):
    upload_response = anonymous_client.post(
        "/upload",
        data={"file": (b"private test bytes", "sample.bin")},
        content_type="multipart/form-data",
    )
    url_response = anonymous_client.post(
        "/upload",
        data={"url": "https://example.com"},
    )

    assert upload_response.status_code == 302
    assert url_response.status_code == 302
    assert upload_response.headers["Location"].endswith("/login")
    assert url_response.headers["Location"].endswith("/login")
