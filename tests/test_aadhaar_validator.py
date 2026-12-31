"""Unit tests for Verhoeff checksum and Aadhaar validation."""

from __future__ import annotations

import pytest

from scanner.detector import detect_sensitive_data
from scanner.masking import MASKED_VALUE, redact_text
from scanner.validators import is_valid_aadhaar, verhoeff_validate


@pytest.mark.parametrize(
    "candidate",
    [
        "2345 6789 0124",
        "2345-6789-0124",
        "234567890124",
        "3456 7890 1238",
        "4567-8901-2341",
    ],
)
def test_valid_fake_aadhaar_formats_accepted(candidate):
    assert verhoeff_validate(candidate) is True
    assert is_valid_aadhaar(candidate) is True
    findings = detect_sensitive_data(f"id {candidate} end")
    assert [item["type"] for item in findings] == ["AADHAAR"]
    assert candidate not in redact_text(f"id {candidate} end")
    assert MASKED_VALUE in redact_text(f"id {candidate} end")


@pytest.mark.parametrize(
    "invalid_value",
    [
        "",
        "2345 6789 0123",  # Single-digit substitution error
        "2345 6789 1024",  # Adjacent transposition error
        "23456789012",  # 11 digits
        "2345678901245",  # 13 digits
        "0123 4567 8906",  # Passes Verhoeff, starts with 0
        "1234 5678 9010",  # Passes Verhoeff, starts with 1
        "9999 9999 9999",  # Passes Verhoeff, uniform digits
        "2345 6789-0124",  # Mixed separators
        "2345 6789 012A",  # Non-digit character
        "2345\n6789\n0124",  # Newlines instead of spaces
    ],
)
def test_invalid_aadhaar_traps_rejected(invalid_value):
    assert is_valid_aadhaar(invalid_value) is False
    text = f"ref {invalid_value} end"
    assert [item for item in detect_sensitive_data(text) if item["type"] == "AADHAAR"] == []
    assert redact_text(text) == text


def test_aadhaar_embedded_in_longer_digit_string_rejected():
    text = "card 2345678901249999 end"
    assert [item for item in detect_sensitive_data(text) if item["type"] == "AADHAAR"] == []
    assert redact_text(text) == text


def test_verhoeff_rejects_non_ascii_digits():
    assert verhoeff_validate("٢٣٤٥٦٧٨٩٠١٢٤") is False
    assert is_valid_aadhaar("٢٣٤٥٦٧٨٩٠١٢٤") is False
