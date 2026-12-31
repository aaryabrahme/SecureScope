import json
import math

import pytest

from constants import HIGH, HIGH_ENTROPY_SECRET, MIN_SECRET_ENTROPY, MIN_SECRET_LENGTH
from scanner.masking import MASKED_VALUE
from scanner.report import scan_file
from scanner.secret_detector import detect_high_entropy_strings


def test_entropy_constants_label_and_reachability():
    assert HIGH_ENTROPY_SECRET == "HIGH_ENTROPY_SECRET"
    assert isinstance(HIGH_ENTROPY_SECRET, str)
    assert MIN_SECRET_LENGTH == 20
    assert MIN_SECRET_ENTROPY < math.log2(MIN_SECRET_LENGTH)


@pytest.mark.parametrize(
    "secret",
    [
        "aB3k9Lp2Qx7Mz4Rn8Ty1",  # 20-char mixed-case alphanumeric
        "vK9_mQ2-xP7nL4wR8zT1",  # 20-char base64url
        "aB3+cD4/eF5+gH6/iJ7=",  # 20-char standard base64 with + / =
        "a7k9m2p4x8q1z6w3n5b0",  # 20-char lowercase + digits
        "P9@kL2#mQ7$vR4!wT8&x",  # 20-char mixed + symbols
        "qWrTyUiOpAsDfGhJkLzX",  # 20-char random mixed-case alpha
        "sk-proj-X7@kP92LmQ9zA8",  # 22-char prefixed API key (sample_data/secrets.txt)
        "X9kL2mN8pQ4rT7vW1yZ5aB3cD6",  # 26-char random secret (test_masking.py)
        "dGhpc2lzYXJhbmRvbXNlY3JldGtleQ==",  # 32-char padded base64
    ],
)
def test_detects_random_secrets_and_masks_values(secret):
    findings = detect_high_entropy_strings(f"token {secret} end")

    assert len(findings) == 1
    finding = findings[0]
    assert finding["type"] == "HIGH_ENTROPY_SECRET"
    assert finding["risk"] == HIGH
    assert finding["value"] == MASKED_VALUE
    assert isinstance(finding["entropy"], float)
    assert finding["entropy"] >= MIN_SECRET_ENTROPY
    assert secret not in json.dumps(findings)


@pytest.mark.parametrize(
    ("text", "raw_secret"),
    [
        ('"aB3k9Lp2Qx7Mz4Rn8Ty1",', "aB3k9Lp2Qx7Mz4Rn8Ty1"),
        ("(aB3k9Lp2Qx7Mz4Rn8Ty1).", "aB3k9Lp2Qx7Mz4Rn8Ty1"),
        ("[vK9_mQ2-xP7nL4wR8zT1];", "vK9_mQ2-xP7nL4wR8zT1"),
    ],
)
def test_detects_secrets_wrapped_in_punctuation_and_masks(text, raw_secret):
    findings = detect_high_entropy_strings(text)

    assert len(findings) == 1
    assert findings[0]["type"] == "HIGH_ENTROPY_SECRET"
    assert findings[0]["value"] == MASKED_VALUE
    assert raw_secret not in json.dumps(findings)


@pytest.mark.parametrize(
    "token",
    [
        # Normal long words (with and without surrounding punctuation)
        "internationalization",
        "counterrevolutionary",
        "uncharacteristically",
        "electroencephalograph",
        "disestablishmentarianism",
        "antidisestablishmentarianism",
        "telecommunicationsnetwork",
        "(counterrevolutionary).",
        # Word-based identifiers
        "database_connection_pool",
        "high_entropy_secret_detector",
        "customer-satisfaction-survey",
        "getUserAuthenticationToken",
        "processSecurityEventsReport",
        "handleRequestValidationError",
        # Label names ending in ':'
        "aadhaar_trap_bad_checksum_plain:",
        "tracking_id_chance_verhoeff_trap:",
        "customer-satisfaction-survey:",
        "getUserAuthenticationToken:",
        "telecommunicationsnetwork:",
        # URLs
        "https://example.com/api/v1/users/profile?id=12345&tab=settings",
        "https://github.com/aaryabrahme/SecureScope",
        "https://api.service.io/v2/items?sort=desc&limit=50&offset=100",
        "http://localhost:8501/dashboard/overview",
        "www.example.com/some/very/long/documentation/page",
        "ftp://files.internal.corp/releases/v2.1/archive.tar.gz",
        "(https://github.com/aaryabrahme/SecureScope).",
        # File paths
        r"C:\Aarya\SecureScope\reports\scanner\latest\scan_report.json",
        r"C:\Users\Developer\AppData\Local\Programs\Python\python.exe",
        "C:/Users/Developer/AppData/Local/Programs/Python/python.exe",
        r"\\fileserver\shared\finance\quarterly_report_2026.pdf",
        "/usr/local/share/python/site-packages/pkg/module.py",
        "./src/components/DashboardOverview.tsx",
        "../parent_dir/sub-dir/config.production.yaml",
        "reports/scanner/archive/scan_report_20261223_113443.json",
        "scanner/secret_detector.py",
        # Shorter than MIN_SECRET_LENGTH
        "aB3k9Lp2Qx7Mz4Rn8Ty",
        "aB3k9Lp2Qx7Mz4Rn8Ty:",
    ],
)
def test_ignores_words_identifiers_urls_paths_and_short_strings(token):
    assert detect_high_entropy_strings(token) == []


def test_detects_full_length_secret_followed_by_colon():
    secret = "aB3k9Lp2Qx7Mz4Rn8Ty1"
    findings = detect_high_entropy_strings(f"{secret}:")

    assert len(findings) == 1
    assert findings[0]["type"] == "HIGH_ENTROPY_SECRET"
    assert findings[0]["value"] == MASKED_VALUE
    assert secret not in json.dumps(findings)


def test_scan_file_labels_and_masks_entropy_findings_without_regex_duplicates(tmp_path):
    aws_key = "AKIA1234567890ABCDEF"
    secret = "aB3k9Lp2Qx7Mz4Rn8Ty1"
    target = tmp_path / "sample.txt"
    target.write_text(
        "\n".join(
            [
                f"aws {aws_key}",
                "visit https://example.com/api/v1/users/profile?id=12345&tab=settings",
                r"file C:\Users\Developer\AppData\Local\Programs\Python\python.exe",
                "word internationalization counterrevolutionary",
                f"key {secret}",
            ]
        ),
        encoding="utf-8",
    )

    report = scan_file(target)
    types = [item["type"] for item in report["findings"]]

    assert types.count("AWS_ACCESS_KEY") == 1
    assert types.count("HIGH_ENTROPY_SECRET") == 1
    assert len(report["findings"]) == 2
    assert all(item["value"] == MASKED_VALUE for item in report["findings"])
    serialized = json.dumps(report)
    assert aws_key not in serialized
    assert secret not in serialized
