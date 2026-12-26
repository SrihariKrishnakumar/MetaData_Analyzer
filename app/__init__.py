from pathlib import Path
import os
import tempfile

from flask import Flask


def create_app(test_config=None):
    app = Flask(__name__)

    default_upload_folder = Path(tempfile.gettempdir()) / "metadata-analyzer"
    default_upload_folder.mkdir(parents=True, exist_ok=True)

    app.config.from_mapping(
        SECRET_KEY=os.environ.get("METADATA_ANALYZER_SECRET_KEY", "dev-only-change-me"),
        DEBUG=os.environ.get("METADATA_ANALYZER_DEBUG", "").lower() in {"1", "true", "yes"},
        TESTING=False,
        MAX_CONTENT_LENGTH=20 * 1024 * 1024,
        UPLOAD_FOLDER=str(default_upload_folder),
        ANALYSIS_TIMEOUT_SECONDS=30,
    )

    if test_config:
        app.config.update(test_config)

    Path(app.config["UPLOAD_FOLDER"]).mkdir(parents=True, exist_ok=True)

    from .routes import register_routes

    register_routes(app)
    return app
