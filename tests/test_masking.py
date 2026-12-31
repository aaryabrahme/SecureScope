import json
import logging
from pathlib import Path
import subprocess

from core.correlation import save_final_report
from intelligence.aggregator import create_security_report
from logger import RedactingFormatter
from scanner import exporter
from scanner.console import print_report
from scanner.detector import detect_sensitive_data
from scanner.masking import (
    MASKED_VALUE,
    mask_report_data,
    mask_value,
    redact_text,
)
from scanner.regex_patterns import PATTERNS
from scanner.report import scan_file


def _iter_finding_values(obj):
    if isinstance(obj, list):
        for item in obj:
            yield from _iter_finding_values(item)
    elif isinstance(obj, dict):
        for key, val in obj.items():
            if key in {"findings", "scanner_findings"} and isinstance(val, list):
                for finding in val:
                    if isinstance(finding, dict) and "value" in finding:
                        yield finding["value"]
            else:
                yield from _iter_finding_values(val)


def test_mask_value_handles_all_types_and_is_idempotent():
    assert mask_value("user@example.com", "EMAIL") == MASKED_VALUE
    assert mask_value("9876543210", "PHONE") == MASKED_VALUE
    assert mask_value("admin123", "PASSWORD_EXPOSURE") == MASKED_VALUE
    assert mask_value("random-secret-token-value", 4.5) == MASKED_VALUE
    assert mask_value("", "EMAIL") == MASKED_VALUE
    assert mask_value(None, "EMAIL") == MASKED_VALUE
    assert mask_value(MASKED_VALUE, "EMAIL") == MASKED_VALUE


def test_mask_report_data_does_not_mutate_input_and_handles_string_findings():
    original = [
        {
            "file_name": "a.txt",
            "findings": [
                {"type": "EMAIL", "value": "alice@example.com", "risk": "MEDIUM"},
                "Critical file detected",
            ],
        },
        {
            "employee_id": "EMP001",
            "scanner_findings": [
                {"type": "PHONE", "value": "9876543210", "risk": "MEDIUM"}
            ],
        },
    ]

    masked = mask_report_data(original)

    assert original[0]["findings"][0]["value"] == "alice@example.com"
    assert original[1]["scanner_findings"][0]["value"] == "9876543210"
    assert masked[0]["findings"][0]["value"] == MASKED_VALUE
    assert masked[0]["findings"][1] == "Critical file detected"
    assert masked[1]["scanner_findings"][0]["value"] == MASKED_VALUE


def test_detection_and_deduplication_keep_working_while_scan_file_masks(tmp_path):
    aws_key = "AKIA1234567890ABCDEF"
    gh_token = "ghp_" + "a1B2c3D4e5F6" * 3
    sample_file = tmp_path / "mixed.txt"
    sample_file.write_text(
        "\n".join(
            [
                "contact alice@example.com",
                "phone 9876543210",
                "pan ABCDE1234F",
                "aadhaar 2345 6789 0124",
                "password=supersecret",
                aws_key,
                gh_token,
                "X9kL2mN8pQ4rT7vW1yZ5aB3cD6",
            ]
        ),
        encoding="utf-8",
    )

    raw_findings = detect_sensitive_data(sample_file.read_text(encoding="utf-8"))
    raw_types = {item["type"] for item in raw_findings}
    assert raw_types == {
        "EMAIL",
        "PHONE",
        "PAN",
        "AADHAAR",
        "PASSWORD_EXPOSURE",
        "AWS_ACCESS_KEY",
        "GITHUB_TOKEN",
    }

    report = scan_file(sample_file)
    types = [item["type"] for item in report["findings"]]
    assert types.count("AWS_ACCESS_KEY") == 1
    assert types.count("GITHUB_TOKEN") == 1
    # 7 regex findings + 1 standalone high-entropy secret (AWS/GH tokens were deduplicated)
    assert len(report["findings"]) == 8
    assert report["risk_level"] == "CRITICAL"
    assert report["risk_score"] > 0

    for finding in report["findings"]:
        assert finding["value"] == MASKED_VALUE

    serialized = json.dumps(report)
    for raw in (
        "alice@example.com",
        "9876543210",
        "ABCDE1234F",
        "2345 6789 0124",
        "supersecret",
        aws_key,
        gh_token,
        "X9kL2mN8pQ4rT7vW1yZ5aB3cD6",
    ):
        assert raw not in serialized


def test_aadhaar_validator_rejects_invalid_and_leading_one_in_detection_and_logs():
    valid_aadhaar = "2345 6789 0124"
    bad_checksum = "2345 6789 0123"
    leading_one_verhoeff = "1234 5678 9010"
    sample_text = f"valid={valid_aadhaar} bad={bad_checksum} lead1={leading_one_verhoeff}"

    findings = detect_sensitive_data(sample_text)
    aadhaar_findings = [item for item in findings if item["type"] == "AADHAAR"]
    assert [item["value"] for item in aadhaar_findings] == [valid_aadhaar]

    redacted = redact_text(sample_text)
    assert valid_aadhaar not in redacted
    assert f"valid={MASKED_VALUE}" in redacted
    assert f"bad={bad_checksum}" in redacted
    assert f"lead1={leading_one_verhoeff}" in redacted


def test_console_print_report_masks_unmasked_values(capsys):
    report = {
        "file": "secrets.txt",
        "risk_score": 75,
        "risk_level": "HIGH",
        "findings": [
            {"type": "EMAIL", "value": "bob@example.com", "risk": "MEDIUM"},
            {
                "type": "PASSWORD_EXPOSURE",
                "value": "hunter2",
                "risk": "CRITICAL",
                "reason": "Plaintext password detected in file",
            },
        ],
    }

    print_report(report)
    output = capsys.readouterr().out

    assert "bob@example.com" not in output
    assert "hunter2" not in output
    assert output.count(MASKED_VALUE) == 2


def test_redacting_formatter_scrubs_messages_and_tracebacks():
    formatter = RedactingFormatter("%(levelname)s | %(message)s")
    aws_key = "AKIA1234567890ABCDEF"
    gh_token = "ghp_" + "A1b2C3d4E5f6" * 3

    try:
        raise ValueError(f"leak alice@example.com password=secret123 {aws_key}")
    except ValueError:
        import sys

        record = logging.LogRecord(
            name="SecureScope",
            level=logging.ERROR,
            pathname=__file__,
            lineno=1,
            msg="Error with phone %s and token %s",
            args=("9876543210", gh_token),
            exc_info=sys.exc_info(),
        )

    formatted = formatter.format(record)
    for raw in ("alice@example.com", "secret123", aws_key, "9876543210", gh_token):
        assert raw not in formatted
    assert "password=[REDACTED]" in formatted

    benign = r"Scanner report saved: C:\Aarya\SecureScope\reports\scanner\archive\scan_report_20261223_112317.json"
    assert redact_text(benign) == benign


def test_json_exporters_mask_unmasked_inputs(tmp_path, monkeypatch):
    latest_dir = tmp_path / "latest"
    archive_dir = tmp_path / "archive"
    monkeypatch.setattr(exporter, "LATEST_DIR", latest_dir)
    monkeypatch.setattr(exporter, "ARCHIVE_DIR", archive_dir)

    unmasked_scanner = [
        {
            "file_name": "employees.csv",
            "file": "employees.csv",
            "risk_score": 60,
            "risk_level": "HIGH",
            "findings": [
                {"type": "EMAIL", "value": "rahul@example.com", "risk": "MEDIUM"},
                {"type": "PASSWORD_EXPOSURE", "value": "pass1234", "risk": "CRITICAL"},
            ],
        }
    ]
    latest_path = exporter.export_json(unmasked_scanner)

    for json_file in [latest_path, *archive_dir.glob("*.json")]:
        content = json_file.read_text(encoding="utf-8")
        assert "rahul@example.com" not in content
        assert "pass1234" not in content
        assert list(_iter_finding_values(json.loads(content))) == [MASKED_VALUE, MASKED_VALUE]

    # Caller's list was not mutated
    assert unmasked_scanner[0]["findings"][0]["value"] == "rahul@example.com"

    events_path = tmp_path / "security_events.json"
    unmasked_events = [
        {
            "employee_id": "EMP001",
            "file_name": "employees.csv",
            "risk_score": 80,
            "risk_status": "ANOMALY",
            "scanner_findings": [
                {"type": "EMAIL", "value": "priya@example.com", "risk": "MEDIUM"}
            ],
        }
    ]
    save_final_report(unmasked_events, events_path)
    events_content = events_path.read_text(encoding="utf-8")
    assert "priya@example.com" not in events_content
    assert list(_iter_finding_values(json.loads(events_content))) == [MASKED_VALUE]

    anomaly_path = tmp_path / "anomaly.json"
    anomaly_path.write_text('[{"employee_id": "EMP001"}]', encoding="utf-8")
    unified_path = tmp_path / "security_report.json"
    create_security_report(latest_path, anomaly_path, events_path, unified_path)
    unified_content = unified_path.read_text(encoding="utf-8")
    assert "rahul@example.com" not in unified_content
    assert "priya@example.com" not in unified_content
    unified_values = list(_iter_finding_values(json.loads(unified_content)))
    assert unified_values and all(val == MASKED_VALUE for val in unified_values)


def test_tracked_reports_contain_no_unmasked_values():
    repo_root = Path(__file__).resolve().parent.parent
    tracked = subprocess.check_output(
        ["git", "ls-files", "reports/"],
        cwd=repo_root,
        text=True,
    ).splitlines()
    json_reports = [repo_root / rel for rel in tracked if rel.endswith(".json")]
    assert json_reports

    for report_path in json_reports:
        text = report_path.read_text(encoding="utf-8")
        data = json.loads(text)
        for val in _iter_finding_values(data):
            assert val == MASKED_VALUE, f"Unmasked finding value in {report_path}"
        for pattern_name, details in PATTERNS.items():
            assert not details["regex"].search(text), (
                f"Pattern {pattern_name} matched raw text in {report_path}"
            )
