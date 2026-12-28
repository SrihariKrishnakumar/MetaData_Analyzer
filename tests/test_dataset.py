from io import BytesIO

from openpyxl import Workbook

from app.analyzers.dataset import analyze_csv, analyze_excel


def test_clean_csv_profile():
    data = b"name,age,active\nAlice,30,true\nBob,25,false\n"

    result = analyze_csv(data)

    assert result["file_type"] == "CSV"
    assert result["metadata"]["rows"] == 2
    assert result["metadata"]["columns"] == 3
    assert result["metadata"]["column_profiles"]["name"]["detected_type"] == "text"
    assert result["metadata"]["column_profiles"]["age"]["detected_type"] == "numeric"
    assert result["metadata"]["duplicate_rows"] == 0
    assert result["risk_level"] == "No warning signs found"


def test_csv_missing_values_and_outliers():
    data = b"value\n1\n2\n2\n3\n100\n"

    result = analyze_csv(data)

    profile = result["metadata"]["column_profiles"]["value"]
    assert profile["missing_count"] == 0
    assert profile["missing_percentage"] == 0.0
    assert profile["numeric"]["outlier_count"] == 1

    data = b"value\n1\n\n3\n"
    result = analyze_csv(data)
    profile = result["metadata"]["column_profiles"]["value"]
    assert profile["missing_count"] == 1
    assert profile["missing_percentage"] == 33.33


def test_csv_formula_injection_is_flagged_without_value():
    data = b"value\n=2+2\n+SUM(A1)\n-safe\n@command\n"

    result = analyze_csv(data)

    assert result["metadata"]["formula_injection_cell_count"] == 4
    assert any("formula injection" in finding["explanation"].lower() for finding in result["findings"])
    assert "=2+2" not in str(result)
    assert result["risk_level"] == "Suspicious"


def test_plain_signed_numbers_are_not_formula_injection():
    data = b"value\n-5\n+3.2\n-2+3\n=SUM(A1)\n"

    result = analyze_csv(data)

    assert result["metadata"]["formula_injection_cell_count"] == 2
    assert any("formula injection" in finding["explanation"].lower() for finding in result["findings"])
    assert "-5" not in str(result["metadata"]["personal_data_columns"])
    assert "+3.2" not in str(result["metadata"]["personal_data_columns"])


def test_empty_csv_returns_error_structure():
    result = analyze_csv(b"")

    assert result["file_type"] == "CSV"
    assert result["metadata"]["rows"] == 0
    assert result["findings"]
    assert result["risk_level"] == "Suspicious"


def test_csv_wrong_encoding_is_handled():
    data = "name\nJosé\nAndré\n".encode("cp1252")

    result = analyze_csv(data)

    assert result["metadata"]["encoding"] == "cp1252"
    assert result["metadata"]["rows"] == 2
    assert result["risk_level"] == "No warning signs found"


def test_clean_excel_profile():
    workbook = Workbook()
    sheet = workbook.active
    sheet.append(["email", "score"])
    sheet.append(["person@example.com", 10])
    sheet.append(["other@example.com", 20])
    output = BytesIO()
    workbook.save(output)

    result = analyze_excel(output.getvalue())

    assert result["file_type"] == "Microsoft Excel workbook"
    assert result["metadata"]["rows"] == 2
    assert result["metadata"]["columns"] == 2
    assert result["metadata"]["personal_data_columns"]
    assert "person@example.com" not in str(result)
    assert result["risk_level"] == "Suspicious"


def test_excel_formula_injection_is_flagged(monkeypatch):
    workbook = Workbook()
    sheet = workbook.active
    sheet.append(["value"])
    sheet.append(["=2+2"])
    sheet.append(["@SUM(A1)"])
    output = BytesIO()
    workbook.save(output)

    result = analyze_excel(output.getvalue())

    assert result["metadata"]["formula_injection_cell_count"] == 2
    assert any("formula injection" in finding["explanation"].lower() for finding in result["findings"])
    assert "=2+2" not in str(result)
    assert result["risk_level"] == "Suspicious"


def test_csv_truncation_is_reported(monkeypatch):
    monkeypatch.setattr("app.analyzers.dataset.MAX_DATASET_ROWS", 2)
    data = b"value\n1\n2\n3\n"

    result = analyze_csv(data)

    assert result["metadata"]["truncated"] is True
    assert result["metadata"]["rows"] == 2
    assert any("truncated" in finding["explanation"].lower() for finding in result["findings"])


def test_csv_column_limit_returns_unable_to_assess(monkeypatch):
    monkeypatch.setattr("app.analyzers.dataset.MAX_DATASET_COLUMNS", 2)

    result = analyze_csv(b"a,b,c\n1,2,3\n")

    assert result["risk_level"] == "Unable to assess"
    assert result["metadata"]["observed_columns"] == 3
    assert "column profiling limit" in result["findings"][0]["explanation"]


def test_excel_cell_limit_returns_unable_to_assess(monkeypatch):
    monkeypatch.setattr("app.analyzers.dataset.MAX_DATASET_CELLS", 1)
    workbook = Workbook()
    workbook.active.append(["value"])
    workbook.active.append([1])
    output = BytesIO()
    workbook.save(output)

    result = analyze_excel(output.getvalue())

    assert result["risk_level"] == "Unable to assess"
    assert result["metadata"]["cell_limit"] == 1
    assert "cell profiling limit" in result["findings"][0]["explanation"]
