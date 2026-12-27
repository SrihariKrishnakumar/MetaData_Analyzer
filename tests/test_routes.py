from io import BytesIO
import hashlib
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

from openpyxl import Workbook


def test_health_route(client):
    response = client.get("/health")

    assert response.status_code == 200
    assert response.get_json() == {"status": "ok"}


def test_upload_returns_common_structure_and_deletes_file(client, app):
    response = client.post(
        "/upload",
        data={"file": (BytesIO(b"test upload"), "anything.exe")},
        content_type="multipart/form-data",
    )

    assert response.status_code == 200
    result = response.get_json()
    assert set(result) == {"file_type", "metadata", "findings", "risk_level", "sha256"}
    assert result["risk_level"] in {
        "High risk",
        "Suspicious",
        "No warning signs found",
        "Unable to assess",
    }
    assert result["sha256"] == hashlib.sha256(b"test upload").hexdigest()
    assert all(
        set(finding) == {"severity", "explanation"}
        for finding in result["findings"]
    )
    assert list(Path(app.config["UPLOAD_FOLDER"]).iterdir()) == []


def test_upload_rejects_missing_file(client):
    response = client.post("/upload", data={}, content_type="multipart/form-data")

    assert response.status_code == 400
    result = response.get_json()
    assert set(result) == {"file_type", "metadata", "findings", "risk_level", "sha256"}
    assert result["risk_level"] == "Suspicious"
    assert result["sha256"] is None


def test_xlsx_upload_includes_hidden_content_and_hash(client):
    workbook = Workbook()
    workbook.active.title = "Visible"
    workbook.create_sheet("Hidden").sheet_state = "hidden"
    original = BytesIO()
    workbook.save(original)

    packaged = BytesIO()
    with ZipFile(BytesIO(original.getvalue()), "r") as source:
        with ZipFile(packaged, "w", ZIP_DEFLATED) as output:
            for member in source.infolist():
                output.writestr(member.filename, source.read(member))
            output.writestr("xl/vbaProject.bin", b"harmless macro placeholder")
    data = packaged.getvalue()

    response = client.post(
        "/upload",
        data={"file": (BytesIO(data), "sample.xlsx")},
        content_type="multipart/form-data",
    )

    assert response.status_code == 200
    result = response.get_json()
    explanations = [finding["explanation"] for finding in result["findings"]]
    assert any("embedded VBA macros" in item for item in explanations)
    assert any("hidden sheet" in item for item in explanations)
    assert result["sha256"] == hashlib.sha256(data).hexdigest()


def test_upload_accepts_url_without_a_file(client, monkeypatch):
    monkeypatch.setattr(
        "app.routes.analyze_url",
        lambda url: {"file_type": "Website", "metadata": {"requested_url": url}},
    )

    response = client.post(
        "/upload",
        data={"url": "https://example.org/"},
        content_type="multipart/form-data",
    )

    assert response.status_code == 200
    assert response.get_json() == {
        "file_type": "Website",
        "metadata": {"requested_url": "https://example.org/"},
    }


def test_upload_rejects_oversized_file(client, app):
    data = b"x" * (app.config["MAX_CONTENT_LENGTH"] + 1)

    response = client.post(
        "/upload",
        data={"file": (BytesIO(data), "large.bin")},
        content_type="multipart/form-data",
    )

    assert response.status_code == 413
    assert response.get_json()["risk_level"] == "Suspicious"
    assert list(Path(app.config["UPLOAD_FOLDER"]).iterdir()) == []
