from datetime import timedelta
from io import BytesIO
import os

from flask import Flask, Request


class InMemoryUploadRequest(Request):
    def _get_file_stream(
        self,
        total_content_length,
        content_type,
        filename=None,
        content_length=None,
    ):
        return BytesIO()


def create_app(test_config=None):
    app = Flask(__name__)
    app.request_class = InMemoryUploadRequest

    app.config.from_mapping(
        SECRET_KEY=os.environ.get("METADATA_ANALYZER_SECRET_KEY"),
        DATABASE=os.environ.get(
            "METADATA_ANALYZER_DATABASE",
            os.path.join(app.instance_path, "metadata.sqlite3"),
        ),
        INVITE_CODE=os.environ.get("METADATA_ANALYZER_INVITE_CODE"),
        DEBUG=os.environ.get("METADATA_ANALYZER_DEBUG", "").lower() in {"1", "true", "yes"},
        TESTING=False,
        MAX_CONTENT_LENGTH=20 * 1024 * 1024,
        REQUEST_TIMEOUT_SECONDS=30,
        ANALYSIS_TIMEOUT_SECONDS=25,
        RATE_LIMIT_REQUESTS=10,
        RATE_LIMIT_WINDOW_SECONDS=60,
        RATE_LIMIT_MAX_CLIENTS=10_000,
        SESSION_COOKIE_SECURE=True,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
        LOGIN_RATE_LIMIT_REQUESTS=20,
        LOGIN_RATE_LIMIT_WINDOW_SECONDS=60,
        REGISTRATION_RATE_LIMIT_REQUESTS=5,
        REGISTRATION_RATE_LIMIT_WINDOW_SECONDS=60,
        LOGIN_MAX_FAILED_ATTEMPTS=5,
        LOGIN_LOCKOUT_SECONDS=300,
    )

    if test_config:
        app.config.update(test_config)

    if not app.config["SECRET_KEY"]:
        if app.config["TESTING"]:
            app.config["SECRET_KEY"] = os.urandom(32)
        else:
            raise RuntimeError(
                "Set METADATA_ANALYZER_SECRET_KEY before starting the application."
            )

    os.makedirs(
        os.path.dirname(os.path.abspath(app.config["DATABASE"])),
        exist_ok=True,
    )

    from .auth import init_auth
    init_auth(app)

    from .routes import register_routes

    register_routes(app)
    return app
