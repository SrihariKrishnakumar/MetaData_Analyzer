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
        SECRET_KEY=os.environ.get("METADATA_ANALYZER_SECRET_KEY", "dev-only-change-me"),
        DEBUG=os.environ.get("METADATA_ANALYZER_DEBUG", "").lower() in {"1", "true", "yes"},
        TESTING=False,
        MAX_CONTENT_LENGTH=20 * 1024 * 1024,
        REQUEST_TIMEOUT_SECONDS=30,
        ANALYSIS_TIMEOUT_SECONDS=25,
        RATE_LIMIT_REQUESTS=10,
        RATE_LIMIT_WINDOW_SECONDS=60,
        RATE_LIMIT_MAX_CLIENTS=10_000,
    )

    if test_config:
        app.config.update(test_config)

    from .routes import register_routes

    register_routes(app)
    return app
