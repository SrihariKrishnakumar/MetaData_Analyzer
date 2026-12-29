import secrets

import pytest
from flask.testing import FlaskClient

from app import create_app


class CsrfTestClient(FlaskClient):
    def open(self, *args, **kwargs):
        kwargs.setdefault("base_url", "https://localhost")
        method = kwargs.get("method", "GET").upper()
        if getattr(self, "auto_csrf", False) and method not in {
            "GET",
            "HEAD",
            "OPTIONS",
            "TRACE",
        }:
            with self.session_transaction() as session:
                token = session.get("_csrf_token")
            if token:
                headers = dict(kwargs.get("headers") or {})
                headers.setdefault("X-CSRF-Token", token)
                kwargs["headers"] = headers
        return super().open(*args, **kwargs)


@pytest.fixture
def app(tmp_path):
    upload_folder = tmp_path / "uploads"
    upload_folder.mkdir()
    app = create_app({
        "TESTING": True,
        "UPLOAD_FOLDER": str(upload_folder),
        "DATABASE": str(tmp_path / "accounts" / "metadata.sqlite3"),
        "INVITE_CODE": secrets.token_urlsafe(24),
    })
    app.test_client_class = CsrfTestClient
    return app


@pytest.fixture
def client(app):
    client = app.test_client()
    client.auto_csrf = True
    test_password = secrets.token_urlsafe(24)
    client.get("/register")
    response = client.post(
        "/register",
        data={
            "username": "trial-user",
            "password": test_password,
            "invite_code": app.config["INVITE_CODE"],
        },
    )
    assert response.status_code == 302
    client.get("/login")
    response = client.post(
        "/login",
        data={"username": "trial-user", "password": test_password},
    )
    assert response.status_code == 302
    return client


@pytest.fixture
def anonymous_client(app):
    return app.test_client()
