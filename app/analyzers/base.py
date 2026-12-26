"""Common result structure and helpers for analyzers."""


ALLOWED_RISK_LEVELS = {
    "High risk",
    "Suspicious",
    "No warning signs found",
}


def common_result(file_type="Unknown", metadata=None, findings=None, risk_level="No warning signs found"):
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
