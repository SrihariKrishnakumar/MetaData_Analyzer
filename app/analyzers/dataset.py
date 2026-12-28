import csv
import hashlib
import re
from io import BytesIO, StringIO
from zipfile import BadZipFile, ZipFile

from openpyxl import load_workbook

from .base import common_result
from .hidden_content import archive_limit_findings


MAX_DATASET_ROWS = 100_000
MAX_DATASET_COLUMNS = 1_000
MAX_DATASET_CELLS = 1_000_000
EMAIL_PATTERN = re.compile(r"(?<![\w.-])[A-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Z0-9-]+(?:\.[A-Z0-9-]+)+", re.I)
PHONE_PATTERN = re.compile(r"(?<!\d)(?:\+?\d[\d ().-]{7,}\d)(?!\d)")
NATIONAL_ID_PATTERN = re.compile(r"(?<!\d)(?:\d{3}-\d{2}-\d{4}|\d{9}|\d{12,16})(?!\d)")
FORMULA_PREFIXES = ("=", "+", "-", "@")
PLAIN_NUMBER_PATTERN = re.compile(
    r"[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?"
)


def is_formula_injection_cell(value):
    if not isinstance(value, str):
        return False

    text = value.strip()
    if not text or not text.startswith(FORMULA_PREFIXES):
        return False
    if text.startswith(("+", "-")) and PLAIN_NUMBER_PATTERN.fullmatch(text):
        return False
    return True


def looks_like_csv(data):
    if not data or data.startswith((b"%PDF-", b"\x89PNG", b"\xff\xd8\xff", b"PK\x03\x04")):
        return False
    text, _encoding = _decode_csv(data)
    if "\x00" in text:
        return False
    text = text.strip()
    if not text:
        return False
    lines = text.splitlines()
    if len(lines) < 1:
        return False
    delimiter = _detect_delimiter(text)
    return len(lines) > 1 and delimiter in text


def _decode_csv(data):
    if data.startswith(b"\xef\xbb\xbf"):
        return data.decode("utf-8-sig"), "utf-8-sig"
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            return data.decode("utf-16"), "utf-16"
        except UnicodeDecodeError:
            pass

    for encoding in ("utf-8", "cp1252", "latin-1"):
        try:
            text = data.decode(encoding)
            if encoding != "utf-8":
                printable = sum(ch.isprintable() or ch in "\r\n\t" for ch in text)
                if text and printable / len(text) < 0.85:
                    continue
            return text, encoding
        except UnicodeDecodeError:
            continue
    return data.decode("latin-1", "replace"), "latin-1 with replacement"


def _detect_delimiter(text):
    try:
        sample = text[:65536]
        dialect = csv.Sniffer().sniff(sample, delimiters=",;\t|")
        return dialect.delimiter
    except csv.Error:
        first_line = text.splitlines()[0] if text else ""
        counts = {delimiter: first_line.count(delimiter) for delimiter in (",", ";", "\t", "|")}
        return max(counts, key=counts.get) if counts and max(counts.values()) > 0 else ","


def _is_missing(value):
    return value is None or (isinstance(value, str) and value.strip() == "")


def _numeric(value):
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        return float(value)
    try:
        text = str(value).strip().replace(",", "")
        return float(text)
    except (TypeError, ValueError):
        return None


def _detect_column_type(values):
    non_missing = [value for value in values if not _is_missing(value)]
    if not non_missing:
        return "missing"

    numeric_count = sum(_numeric(value) is not None for value in non_missing)
    boolean_count = sum(str(value).strip().lower() in {"true", "false", "yes", "no", "0", "1"} for value in non_missing)
    if numeric_count == len(non_missing):
        return "numeric"
    if boolean_count == len(non_missing):
        return "boolean"
    return "text"


def _percentile(sorted_values, position):
    if not sorted_values:
        return None
    index = (len(sorted_values) - 1) * position
    lower = int(index)
    upper = min(lower + 1, len(sorted_values) - 1)
    fraction = index - lower
    return sorted_values[lower] * (1 - fraction) + sorted_values[upper] * fraction


def _numeric_profile(values):
    numbers = [number for value in values if (number := _numeric(value)) is not None]
    if not numbers:
        return {"count": 0, "outlier_count": 0, "lower_bound": None, "upper_bound": None}

    ordered = sorted(numbers)
    q1 = _percentile(ordered, 0.25)
    q3 = _percentile(ordered, 0.75)
    iqr = q3 - q1
    lower = q1 - 1.5 * iqr
    upper = q3 + 1.5 * iqr
    outliers = sum(number < lower or number > upper for number in numbers)
    return {
        "count": len(numbers),
        "outlier_count": outliers,
        "lower_bound": round(lower, 6),
        "upper_bound": round(upper, 6),
    }


def _profile_rows(rows):
    if not rows:
        return common_result(
            file_type="Dataset",
            metadata={
                "rows": 0,
                "columns": 0,
                "truncated": False,
                "column_profiles": {},
                "duplicate_rows": 0,
            },
            findings=["The dataset is empty."],
            risk_level="Suspicious",
        )

    column_count = max(len(row) for row in rows)
    normalized = [list(row) + [None] * (column_count - len(row)) for row in rows]
    column_names = [
        str(normalized[0][index]).strip() if index < len(normalized[0]) and not _is_missing(normalized[0][index])
        else f"column_{index + 1}"
        for index in range(column_count)
    ]
    data_rows = normalized[1:] if column_names else []

    seen = set()
    duplicate_rows = 0
    for row in data_rows:
        key = tuple("" if _is_missing(value) else str(value).strip() for value in row)
        if key in seen:
            duplicate_rows += 1
        seen.add(key)

    column_profiles = {}
    pii_columns = []
    formula_count = 0

    for index, name in enumerate(column_names):
        values = [row[index] if index < len(row) else None for row in data_rows]
        missing_count = sum(_is_missing(value) for value in values)
        missing_percentage = round((missing_count / len(values) * 100.0), 2) if values else 0.0
        column_type = _detect_column_type(values)
        profile = {
            "detected_type": column_type,
            "missing_count": missing_count,
            "missing_percentage": missing_percentage,
        }
        if column_type == "numeric":
            profile["numeric"] = _numeric_profile(values)

        non_missing_text = [str(value) for value in values if not _is_missing(value)]
        if any(EMAIL_PATTERN.search(text) for text in non_missing_text):
            pii_columns.append({"column": name, "type": "email"})
        if any(PHONE_PATTERN.search(text) for text in non_missing_text):
            pii_columns.append({"column": name, "type": "phone number"})
        if any(NATIONAL_ID_PATTERN.search(text) for text in non_missing_text):
            pii_columns.append({"column": name, "type": "national ID"})

        formula_count += sum(is_formula_injection_cell(value) for value in values)
        column_profiles[name] = profile

    findings = []
    if pii_columns:
        findings.append(
            f"Privacy finding: {len(pii_columns)} column pattern(s) look like personal data "
            "(email addresses, phone numbers, or national IDs). Actual values are not reported."
        )
    if formula_count:
        findings.append(
            f"Spreadsheet formula injection finding: {formula_count} cell(s) start with "
            "=, +, -, or @."
        )

    risk_level = "Suspicious" if findings or duplicate_rows else "No warning signs found"
    return common_result(
        file_type="Dataset",
        metadata={
            "rows": len(data_rows),
            "columns": column_count,
            "truncated": False,
            "column_profiles": column_profiles,
            "duplicate_rows": duplicate_rows,
            "personal_data_columns": pii_columns,
            "formula_injection_cell_count": formula_count,
        },
        findings=findings,
        risk_level=risk_level,
    )


def _analyze_csv(data):
    if not data:
        return common_result(
            file_type="CSV",
            metadata={"rows": 0, "columns": 0, "truncated": False, "column_profiles": {}, "duplicate_rows": 0},
            findings=["The CSV file is empty."],
            risk_level="Suspicious",
        )

    text, encoding = _decode_csv(data)
    if "\x00" in text:
        text = text.replace("\x00", "")

    delimiter = _detect_delimiter(text)
    parsed = []
    total_cells = 0
    truncated = False
    try:
        for index, row in enumerate(csv.reader(StringIO(text), delimiter=delimiter)):
            if len(row) > MAX_DATASET_COLUMNS:
                return common_result(
                    file_type="CSV",
                    metadata={
                        "column_limit": MAX_DATASET_COLUMNS,
                        "observed_columns": len(row),
                    },
                    findings=[{
                        "severity": "Low",
                        "explanation": (
                            f"The CSV exceeds the {MAX_DATASET_COLUMNS:,}-column "
                            "profiling limit and could not be fully analyzed."
                        ),
                    }],
                    risk_level="Unable to assess",
                )
            if total_cells + len(row) > MAX_DATASET_CELLS:
                return common_result(
                    file_type="CSV",
                    metadata={
                        "cell_limit": MAX_DATASET_CELLS,
                        "rows_scanned": len(parsed),
                    },
                    findings=[{
                        "severity": "Low",
                        "explanation": (
                            f"The CSV exceeds the {MAX_DATASET_CELLS:,}-cell "
                            "profiling limit and could not be fully analyzed."
                        ),
                    }],
                    risk_level="Unable to assess",
                )
            if index > MAX_DATASET_ROWS:
                truncated = True
                break
            parsed.append(row)
            total_cells += len(row)
    except csv.Error as exc:
        return common_result(
            file_type="CSV",
            findings=[f"CSV could not be parsed: {exc}"],
            risk_level="Unable to assess",
        )

    result = _profile_rows(parsed)
    result["file_type"] = "CSV"
    result["metadata"]["encoding"] = encoding
    result["metadata"]["delimiter"] = delimiter
    result["metadata"]["truncated"] = truncated
    if truncated:
        result["findings"].append({
            "severity": "Medium",
            "explanation": (
                f"The dataset was truncated at {MAX_DATASET_ROWS} data rows; "
                "processing was capped."
            ),
        })
        result["risk_level"] = "Suspicious"
    return result


def _analyze_excel(data):
    try:
        with ZipFile(BytesIO(data), "r") as archive:
            limit_findings, limit_metadata = archive_limit_findings(archive.infolist())
    except (BadZipFile, OSError, RuntimeError):
        limit_findings = []
        limit_metadata = {}
    if limit_findings:
        return common_result(
            file_type="Microsoft Excel workbook",
            metadata=limit_metadata,
            findings=limit_findings,
            risk_level="Suspicious",
        )

    workbook = None
    try:
        workbook = load_workbook(
            filename=BytesIO(data),
            read_only=True,
            data_only=False,
        )
        sheet = workbook.active
        if sheet is None:
            return common_result(
                file_type="Microsoft Excel workbook",
                metadata={"rows": 0, "columns": 0, "truncated": False, "column_profiles": {}, "duplicate_rows": 0},
                findings=["The Excel workbook is empty."],
                risk_level="Suspicious",
            )

        rows = []
        truncated = False
        total_cells = 0
        cell_limit_exceeded = False
        if sheet.max_column and sheet.max_column > MAX_DATASET_COLUMNS:
            observed_columns = sheet.max_column
        else:
            observed_columns = None
            for index, row in enumerate(sheet.iter_rows(values_only=True), start=1):
                if len(row) > MAX_DATASET_COLUMNS:
                    observed_columns = len(row)
                    break
                if total_cells + len(row) > MAX_DATASET_CELLS:
                    cell_limit_exceeded = True
                    break
                if index > MAX_DATASET_ROWS + 1:
                    truncated = True
                    break
                rows.append(list(row))
                total_cells += len(row)
        if observed_columns is not None:
            return common_result(
                file_type="Microsoft Excel workbook",
                metadata={
                    "column_limit": MAX_DATASET_COLUMNS,
                    "observed_columns": observed_columns,
                },
                findings=[{
                    "severity": "Low",
                    "explanation": (
                        f"The workbook exceeds the {MAX_DATASET_COLUMNS:,}-column "
                        "profiling limit and could not be fully analyzed."
                    ),
                }],
                risk_level="Unable to assess",
            )
        if cell_limit_exceeded:
            return common_result(
                file_type="Microsoft Excel workbook",
                metadata={
                    "cell_limit": MAX_DATASET_CELLS,
                    "rows_scanned": len(rows),
                },
                findings=[{
                    "severity": "Low",
                    "explanation": (
                        f"The workbook exceeds the {MAX_DATASET_CELLS:,}-cell "
                        "profiling limit and could not be fully analyzed."
                    ),
                }],
                risk_level="Unable to assess",
            )
    except Exception as exc:
        return common_result(
            file_type="Microsoft Excel workbook",
            findings=[f"Excel workbook could not be parsed: {exc.__class__.__name__}"],
            risk_level="Unable to assess",
        )
    finally:
        if workbook is not None:
            workbook.close()

    if not rows:
        return common_result(
            file_type="Microsoft Excel workbook",
            metadata={"rows": 0, "columns": 0, "truncated": False, "column_profiles": {}, "duplicate_rows": 0},
            findings=["The Excel workbook is empty."],
            risk_level="Suspicious",
        )

    result = _profile_rows(rows)
    result["file_type"] = "Microsoft Excel workbook"
    result["metadata"]["truncated"] = truncated
    if truncated:
        result["findings"].append({
            "severity": "Medium",
            "explanation": (
                f"The dataset was truncated at {MAX_DATASET_ROWS} data rows; "
                "processing was capped."
            ),
        })
        result["risk_level"] = "Suspicious"
    return result


def analyze_csv(data):
    result = _analyze_csv(data)
    result["sha256"] = hashlib.sha256(data).hexdigest()
    return result


def analyze_excel(data):
    result = _analyze_excel(data)
    result["sha256"] = hashlib.sha256(data).hexdigest()
    return result
