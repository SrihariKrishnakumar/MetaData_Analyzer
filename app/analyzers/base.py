"""Common result structure and helpers for analyzers."""


ALLOWED_RISK_LEVELS = {
    "High risk",
    "Suspicious",
    "No warning signs found",
    "Unable to assess",
}

SEVERITY_LEVELS = {"High": 3, "Medium": 2, "Low": 1}
LIMITS_NOTICE = (
    "Analysis is bounded: uploads are limited to 20 MiB; archives are limited "
    "to 5,000 entries and 1 GiB of declared uncompressed content; each request "
    "has a 30-second deadline (with a 25-second analyzer timeout); dataset "
    "profiling is capped at 100,000 rows, 1,000 columns, and 1,000,000 cells; "
    "image analysis is capped at 40 million pixels; website checks allow up to "
    "five redirects, 2 MiB of response data, and 10 seconds. A clean result is "
    "not a guarantee that a file or website has no hidden risks."
)


def common_result(
    file_type="Unknown",
    metadata=None,
    findings=None,
    risk_level="No warning signs found",
    sha256=None,
):
    if metadata is None:
        metadata = {}
    if findings is None:
        findings = []
    if risk_level not in ALLOWED_RISK_LEVELS:
        risk_level = "No warning signs found"

    fallback_severity = {
        "High risk": "High",
        "Suspicious": "Medium",
        "No warning signs found": "Low",
        "Unable to assess": "Low",
    }[risk_level]
    structured_findings = []
    for finding in findings:
        if isinstance(finding, str):
            structured_findings.append({
                "severity": fallback_severity,
                "explanation": finding,
            })
            continue
        severity = finding.get("severity")
        explanation = finding.get("explanation")
        if severity not in SEVERITY_LEVELS or not isinstance(explanation, str):
            raise ValueError("Findings must include a recognized severity and explanation")
        structured_findings.append({
            "severity": severity,
            "explanation": explanation,
        })

    if structured_findings and risk_level != "Unable to assess":
        worst_severity = max(
            structured_findings,
            key=lambda item: SEVERITY_LEVELS[item["severity"]],
        )["severity"]
        risk_level = {
            "High": "High risk",
            "Medium": "Suspicious",
            "Low": "No warning signs found",
        }[worst_severity]

    return {
        "file_type": file_type,
        "metadata": metadata,
        "findings": structured_findings,
        "risk_level": risk_level,
        "sha256": sha256,
        "limits_notice": LIMITS_NOTICE,
    }
