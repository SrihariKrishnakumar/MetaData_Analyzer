from collections import OrderedDict, deque
from multiprocessing import get_context
from threading import Lock
import hashlib
import time

from flask import current_app, jsonify, render_template, request
from werkzeug.exceptions import RequestEntityTooLarge

from .analyzers.base import common_result
from .analyzers.dataset import analyze_csv, analyze_excel, looks_like_csv
from .analyzers.file_metadata import analyze_file, detect_file_type
from .analyzers.url import analyze_url


RISK_ORDER = {
    "No warning signs found": 0,
    "Suspicious": 1,
    "High risk": 2,
}


class _RateLimiter:
    def __init__(self, request_limit, window_seconds, max_clients):
        self.request_limit = request_limit
        self.window_seconds = window_seconds
        self.max_clients = max_clients
        self.clients = OrderedDict()
        self.lock = Lock()
        self.last_prune = 0.0

    def allow(self, client_ip):
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self.lock:
            if now - self.last_prune >= self.window_seconds:
                for address, timestamps in list(self.clients.items()):
                    while timestamps and timestamps[0] <= cutoff:
                        timestamps.popleft()
                    if not timestamps:
                        del self.clients[address]
                self.last_prune = now

            timestamps = self.clients.get(client_ip)
            if timestamps is None:
                if len(self.clients) >= self.max_clients:
                    self.clients.popitem(last=False)
                timestamps = deque()
                self.clients[client_ip] = timestamps
            else:
                self.clients.move_to_end(client_ip)

            while timestamps and timestamps[0] <= cutoff:
                timestamps.popleft()
            if len(timestamps) >= self.request_limit:
                return False
            timestamps.append(now)
            return True


def _error_result(message, risk_level="Unable to assess", file_type="Unknown", metadata=None):
    return common_result(
        file_type=file_type,
        metadata=metadata or {},
        findings=[{"severity": "Low", "explanation": message}],
        risk_level=risk_level,
    )


def _combine_results(file_result, dataset_result):
    metadata = dict(dataset_result["metadata"])
    metadata.update(file_result["metadata"])
    risk_level = max(
        (file_result["risk_level"], dataset_result["risk_level"]),
        key=lambda value: RISK_ORDER.get(value, -1),
    )
    if "Unable to assess" in {
        file_result["risk_level"],
        dataset_result["risk_level"],
    }:
        risk_level = "Unable to assess"
    return common_result(
        file_type=dataset_result["file_type"],
        metadata=metadata,
        findings=file_result["findings"] + dataset_result["findings"],
        risk_level=risk_level,
        sha256=file_result["sha256"],
    )


def _analyze_uploaded_file(data, filename):
    detected_type = detect_file_type(data)
    extension = filename.rsplit(".", 1)[-1].casefold() if "." in filename else ""

    if detected_type == "Microsoft Excel workbook":
        file_result = analyze_file(data, filename)
        if file_result["metadata"].get("archive_inspection_stopped"):
            return file_result
        return _combine_results(file_result, analyze_excel(data))

    if detected_type == "Unknown" and (extension == "csv" or looks_like_csv(data)):
        metadata_result = common_result(
            file_type="CSV",
            metadata={"size_bytes": len(data)},
            sha256=hashlib.sha256(data).hexdigest(),
        )
        return _combine_results(metadata_result, analyze_csv(data))

    return analyze_file(data, filename)


def _analysis_child(connection, kind, payload):
    try:
        if kind == "file":
            result = _analyze_uploaded_file(payload["data"], payload["filename"])
        elif kind == "url":
            result = analyze_url(payload)
        else:
            raise ValueError("Unsupported analyzer task.")
        outcome = {"ok": True, "result": result}
    except Exception as exc:
        outcome = {"ok": False, "error_type": type(exc).__name__}

    try:
        connection.send(outcome)
    except (BrokenPipeError, EOFError, OSError, ValueError):
        pass
    finally:
        connection.close()


def _stop_process(process, terminate):
    if process is None:
        return
    if process.is_alive() and terminate:
        process.terminate()
    process.join(timeout=0.1)
    if process.is_alive():
        process.kill()
        process.join(timeout=0.1)


def _run_analysis_process(kind, payload, deadline):
    analysis_deadline = min(
        deadline,
        time.monotonic() + current_app.config["ANALYSIS_TIMEOUT_SECONDS"],
    )
    if analysis_deadline <= time.monotonic():
        return _error_result("The analysis exceeded the request time limit.")

    context = get_context("spawn")
    receive_connection, send_connection = context.Pipe(duplex=False)
    process = context.Process(
        target=_analysis_child,
        args=(send_connection, kind, payload),
        daemon=True,
    )
    try:
        process.start()
    except (OSError, RuntimeError) as exc:
        receive_connection.close()
        send_connection.close()
        current_app.logger.error(
            "Could not start analyzer process (%s).",
            type(exc).__name__,
        )
        return _error_result("A separate analysis process could not be started.")
    finally:
        if process.pid is not None:
            send_connection.close()

    try:
        remaining = analysis_deadline - time.monotonic()
        if remaining <= 0 or not receive_connection.poll(remaining):
            _stop_process(process, terminate=True)
            return _error_result(
                "The analysis exceeded its time limit and was stopped."
            )
        try:
            outcome = receive_connection.recv()
        except (EOFError, OSError):
            outcome = {"ok": False, "error_type": "WorkerExited"}

        _stop_process(process, terminate=False)
        if not outcome.get("ok"):
            error_type = outcome.get("error_type", "UnknownError")
            current_app.logger.error(
                "Analyzer process failed (%s).",
                error_type,
            )
            return _error_result(
                "The file or website could not be analyzed."
            )
        return outcome["result"]
    finally:
        receive_connection.close()
        _stop_process(process, terminate=process.is_alive())
        if not process.is_alive():
            process.close()


def _respond(report, status=200):
    if (
        request.accept_mimetypes["text/html"]
        > request.accept_mimetypes["application/json"]
    ):
        return render_template("results.html", report=report), status
    return jsonify(report), status


def register_routes(app):
    app.extensions["analysis_rate_limiter"] = _RateLimiter(
        app.config["RATE_LIMIT_REQUESTS"],
        app.config["RATE_LIMIT_WINDOW_SECONDS"],
        app.config["RATE_LIMIT_MAX_CLIENTS"],
    )

    @app.get("/")
    def index():
        return render_template("index.html")

    @app.get("/health")
    def health():
        return jsonify({"status": "ok"})

    @app.post("/upload")
    def upload():
        deadline = time.monotonic() + current_app.config["REQUEST_TIMEOUT_SECONDS"]
        file_sha256 = None
        limiter = current_app.extensions["analysis_rate_limiter"]
        if not limiter.allow(request.remote_addr or "unknown"):
            return _respond(
                _error_result("The request limit was reached. Please try again later."),
                429,
            )

        try:
            uploaded_file = request.files.get("file")
            if uploaded_file is None or not uploaded_file.filename:
                submitted_url = request.form.get("url", "").strip()
                if not submitted_url:
                    return _respond(
                        _error_result("No file or URL was submitted."),
                        400,
                    )
                return _respond(
                    _run_analysis_process("url", submitted_url, deadline)
                )

            file_data = uploaded_file.stream.read(
                current_app.config["MAX_CONTENT_LENGTH"] + 1
            )
            if len(file_data) > current_app.config["MAX_CONTENT_LENGTH"]:
                return _respond(
                    _error_result("The upload exceeds the maximum allowed size."),
                    413,
                )
            file_sha256 = hashlib.sha256(file_data).hexdigest()
            payload = {
                "data": file_data,
                "filename": uploaded_file.filename,
            }
            report = _run_analysis_process("file", payload, deadline)
            report["sha256"] = file_sha256
            return _respond(report)
        except RequestEntityTooLarge:
            raise
        except Exception as exc:
            current_app.logger.error(
                "Request processing failed (%s).",
                type(exc).__name__,
            )
            report = _error_result("The submitted file or URL could not be processed.")
            report["sha256"] = file_sha256
            return _respond(report, 500)

    @app.errorhandler(413)
    def request_too_large(_error):
        return _respond(
            _error_result("The upload exceeds the maximum allowed size."),
            413,
        )
