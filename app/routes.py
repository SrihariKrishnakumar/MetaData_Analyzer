from pathlib import Path
import uuid

from flask import abort, current_app, jsonify, render_template, request
from werkzeug.exceptions import RequestEntityTooLarge
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError

from .analyzers.file_metadata import analyze_file, detect_file_type
from .analyzers.dataset import analyze_csv, analyze_excel, looks_like_csv


ALLOWED_RISK_LEVELS = {
    "High risk",
    "Suspicious",
    "No warning signs found",
}


def placeholder_result(file_type="Unknown", metadata=None, findings=None, risk_level="No warning signs found"):
    if metadata is None:
        metadata = {}
    if findings is None:
        findings = []
    if risk_level not in ALLOWED_RISK_LEVELS:
        risk_level = "No warning signs found"

    return {
        "file_type": file_type,
        "metadata": metadata,
        "findings": findings,
        "risk_level": risk_level,
    }


def register_routes(app):
    @app.get("/")
    def index():
        return render_template("index.html")

    @app.get("/health")
    def health():
        return jsonify({"status": "ok"})

    @app.post("/upload")
    def upload():
        uploaded_file = request.files.get("file")
        if uploaded_file is None or not uploaded_file.filename:
            return jsonify(placeholder_result(
                findings=["No file was submitted."],
                risk_level="Suspicious",
            )), 400

        destination = Path(current_app.config["UPLOAD_FOLDER"]) / uuid.uuid4().hex
        size = 0

        try:
            with destination.open("xb") as target:
                while True:
                    chunk = uploaded_file.stream.read(64 * 1024)
                    if not chunk:
                        break
                    size += len(chunk)
                    if size > current_app.config["MAX_CONTENT_LENGTH"]:
                        abort(413)
                    target.write(chunk)

            file_data = destination.read_bytes()
            executor = ThreadPoolExecutor(max_workers=1)
            filename = (uploaded_file.filename or "").lower()
            detected_type = detect_file_type(file_data)
            if filename.endswith(".csv") or looks_like_csv(file_data):
                future = executor.submit(analyze_csv, file_data)
            elif filename.endswith(".xlsx") or detected_type == "Microsoft Excel workbook":
                future = executor.submit(analyze_excel, file_data)
            else:
                future = executor.submit(analyze_file, file_data, uploaded_file.filename)
            try:
                result = future.result(timeout=current_app.config["ANALYSIS_TIMEOUT_SECONDS"])
            except FuturesTimeoutError:
                result = placeholder_result(
                    findings=["Analysis timed out."],
                    risk_level="Suspicious",
                )
            finally:
                executor.shutdown(wait=False, cancel_futures=True)
                file_data = None

            return jsonify(result)
        except RequestEntityTooLarge:
            raise
        except Exception:
            current_app.logger.exception("Failed to process upload")
            return jsonify(placeholder_result(
                findings=["The uploaded file could not be processed."],
                risk_level="Suspicious",
            )), 500
        finally:
            try:
                destination.unlink(missing_ok=True)
            except OSError:
                current_app.logger.exception("Failed to delete temporary upload")

    @app.errorhandler(413)
    def request_too_large(_error):
        return jsonify(placeholder_result(
            findings=["The upload exceeds the maximum allowed size."],
            risk_level="Suspicious",
        )), 413
