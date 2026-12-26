from io import BytesIO
from pathlib import Path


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
    assert set(result) == {"file_type", "metadata", "findings", "risk_level"}
    assert result["risk_level"] in {
        "High risk",
        "Suspicious",
        "No warning signs found",
    }
    assert list(Path(app.config["UPLOAD_FOLDER"]).iterdir()) == []


def test_upload_rejects_missing_file(client):
    response = client.post("/upload", data={}, content_type="multipart/form-data")

    assert response.status_code == 400
    result = response.get_json()
    assert set(result) == {"file_type", "metadata", "findings", "risk_level"}
    assert result["risk_level"] == "Suspicious"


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
