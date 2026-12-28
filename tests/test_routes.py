from io import BytesIO
import hashlib
from pathlib import Path

import pytest
from flask import request

from app.analyzers.url import analyze_url


SAMPLES = Path(__file__).parent / "samples"
REPORT_KEYS = {
    "file_type",
    "metadata",
    "findings",
    "risk_level",
    "sha256",
    "limits_notice",
}


def _upload_sample(client, relative_path, accept="application/json"):
    path = SAMPLES / relative_path
    return client.post(
        "/upload",
        data={"file": (BytesIO(path.read_bytes()), path.name)},
        content_type="multipart/form-data",
        headers={"Accept": accept},
    )


def _explanations(result):
    return [finding["explanation"] for finding in result["findings"]]


def test_health_route(client):
    response = client.get("/health")

    assert response.status_code == 200
    assert response.get_json() == {"status": "ok"}


def test_upload_returns_combined_report_without_writing_file(client, app):
    content = b"name,count\nalpha,1\nbeta,2\n"
    response = client.post(
        "/upload",
        data={"file": (BytesIO(content), "clean.csv")},
        content_type="multipart/form-data",
    )

    assert response.status_code == 200
    result = response.get_json()
    assert set(result) == REPORT_KEYS
    assert result["file_type"] == "CSV"
    assert result["metadata"]["rows"] == 2
    assert result["metadata"]["size_bytes"] == len(content)
    assert result["sha256"] == hashlib.sha256(content).hexdigest()
    assert result["limits_notice"]
    assert all(set(finding) == {"severity", "explanation"} for finding in result["findings"])
    assert list(Path(app.config["UPLOAD_FOLDER"]).iterdir()) == []


def test_upload_without_file_or_url_is_unable_to_assess(client):
    response = client.post("/upload", data={}, content_type="multipart/form-data")

    assert response.status_code == 400
    result = response.get_json()
    assert set(result) == REPORT_KEYS
    assert result["risk_level"] == "Unable to assess"


def test_uploaded_file_stream_stays_in_memory(app):
    content = b"x" * (600 * 1024)
    with app.test_request_context(
        "/upload",
        method="POST",
        data={"file": (BytesIO(content), "large.bin")},
        content_type="multipart/form-data",
    ):
        uploaded_file = request.files["file"]

    assert isinstance(uploaded_file.stream, BytesIO)


@pytest.mark.parametrize(
    ("sample", "expected_risk", "expected_finding"),
    [
        ("archive/clean.zip", "No warning signs found", None),
        ("archive/suspicious.zip", "High risk", "path-traversal"),
        ("file_metadata/clean.png", "No warning signs found", None),
        ("file_metadata/suspicious.png", "Suspicious", "after its IEND"),
        ("office/clean.docx", "No warning signs found", None),
        ("office/suspicious.docx", "High risk", "embedded VBA macros"),
        ("pdf/clean.pdf", "No warning signs found", None),
        ("pdf/suspicious.pdf", "High risk", "JavaScript"),
        ("dataset/clean.csv", "No warning signs found", None),
        ("dataset/suspicious.csv", "Suspicious", "formula injection"),
    ],
)
def test_file_analyzers_end_to_end(
    client,
    sample,
    expected_risk,
    expected_finding,
):
    response = _upload_sample(client, sample)

    assert response.status_code == 200
    result = response.get_json()
    assert result["risk_level"] == expected_risk
    assert result["sha256"]
    if expected_finding:
        assert any(expected_finding in item for item in _explanations(result))
    else:
        assert result["findings"] == []


def test_excel_route_combines_dataset_metadata_and_hidden_content(client):
    response = _upload_sample(client, "dataset/suspicious.xlsx")

    assert response.status_code == 200
    result = response.get_json()
    explanations = _explanations(result)
    assert result["file_type"] == "Microsoft Excel workbook"
    assert result["metadata"]["rows"] == 1
    assert result["metadata"]["size_bytes"] > 0
    assert any("formula injection" in item for item in explanations)
    assert any("embedded VBA macros" in item for item in explanations)
    assert result["risk_level"] == "High risk"


def test_url_route_analyzes_mocked_clean_and_suspicious_pages(client, monkeypatch):
    from app.analyzers import url as url_analyzer

    def mock_fetch(url):
        sample = "url/suspicious.html" if url.endswith("/suspicious") else "url/clean.html"
        return {
            "requested_url": url,
            "final_url": url,
            "redirect_count": 0,
            "status_code": 200,
            "https": True,
            "certificate_valid": True,
            "headers": [("Content-Type", "text/html; charset=utf-8")],
            "set_cookie_headers": [],
            "body": (SAMPLES / sample).read_bytes(),
            "response_too_large": False,
            "redirect_limit_reached": False,
        }

    monkeypatch.setattr(url_analyzer, "_fetch_url", mock_fetch)
    monkeypatch.setattr(
        "app.routes._run_analysis_process",
        lambda _kind, payload, _deadline: analyze_url(payload),
    )

    clean_response = client.post(
        "/upload",
        data={"url": "https://sample.example/clean"},
        content_type="multipart/form-data",
    )
    suspicious_response = client.post(
        "/upload",
        data={"url": "https://sample.example/suspicious"},
        content_type="multipart/form-data",
    )

    clean = clean_response.get_json()
    suspicious = suspicious_response.get_json()
    assert clean["metadata"]["title"] == "Clean sample"
    assert clean["risk_level"] == "No warning signs found"
    assert all(item["severity"] == "Low" for item in clean["findings"])
    assert suspicious["risk_level"] == "High risk"
    assert any("different domain" in item for item in _explanations(suspicious))
    assert any("hidden iframe" in item for item in _explanations(suspicious))


def test_blocked_local_url_is_unable_to_assess_not_suspicious(client):
    response = client.post(
        "/upload",
        data={"url": "http://127.0.0.1/"},
        content_type="multipart/form-data",
    )

    assert response.status_code == 200
    result = response.get_json()
    assert result["risk_level"] == "Unable to assess"
    assert result["findings"][0]["explanation"] == (
        "Blocked: this address points to your own computer or network"
    )


def test_html_results_show_level_findings_details_and_limits(client):
    response = _upload_sample(
        client,
        "file_metadata/suspicious.png",
        accept="text/html",
    )

    assert response.status_code == 200
    page = response.get_data(as_text=True)
    assert response.mimetype == "text/html"
    assert "Overall assessment" in page
    assert "Suspicious" in page
    assert "Medium:" in page
    assert "Details" in page
    assert "Analysis is bounded" in page
    assert page.index("Overall assessment") < page.index("Medium:")
    assert page.index("Medium:") < page.index("Details")


def test_rate_limit_is_applied_per_client_ip(client, app):
    limiter = app.extensions["analysis_rate_limiter"]
    limiter.request_limit = 1

    first = client.post(
        "/upload",
        data={"url": "http://127.0.0.1/"},
        environ_base={"REMOTE_ADDR": "192.0.2.10"},
    )
    second = client.post(
        "/upload",
        data={"url": "http://127.0.0.1/"},
        environ_base={"REMOTE_ADDR": "192.0.2.10"},
    )
    other_ip = client.post(
        "/upload",
        data={"url": "http://127.0.0.1/"},
        environ_base={"REMOTE_ADDR": "192.0.2.11"},
    )

    assert first.status_code == 200
    assert second.status_code == 429
    assert second.get_json()["risk_level"] == "Unable to assess"
    assert other_ip.status_code == 200


def test_analysis_timeout_returns_unable_to_assess_and_stops_worker(client, app):
    app.config["ANALYSIS_TIMEOUT_SECONDS"] = 0.001

    response = _upload_sample(client, "archive/clean.zip")
    result = response.get_json()

    assert response.status_code == 200
    assert result["risk_level"] == "Unable to assess"
    assert "time limit" in result["findings"][0]["explanation"]
    sample = SAMPLES / "archive/clean.zip"
    assert result["sha256"] == hashlib.sha256(sample.read_bytes()).hexdigest()


def test_request_deadline_prevents_starting_analyzer(client, app):
    app.config["REQUEST_TIMEOUT_SECONDS"] = 0

    response = _upload_sample(client, "archive/clean.zip")

    assert response.status_code == 200
    assert response.get_json()["risk_level"] == "Unable to assess"


def test_upload_rejects_oversized_file(client, app):
    data = b"x" * (app.config["MAX_CONTENT_LENGTH"] + 1)

    response = client.post(
        "/upload",
        data={"file": (BytesIO(data), "large.bin")},
        content_type="multipart/form-data",
    )

    assert response.status_code == 413
    assert response.get_json()["risk_level"] == "Unable to assess"
