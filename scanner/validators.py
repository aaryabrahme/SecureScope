"""Validation helpers for structured sensitive-data identifiers."""

from __future__ import annotations

import re

_VERHOEFF_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)

_VERHOEFF_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)

_SEPARATOR_RE = re.compile(r"[\s-]+")
_AADHAAR_FORMAT_RE = re.compile(r"[2-9]\d{3}(?: \d{4} \d{4}|-\d{4}-\d{4}|\d{8})")


def _normalize_digits(value: str) -> str:
    return _SEPARATOR_RE.sub("", value)


def verhoeff_validate(value: str) -> bool:
    """Return True if value contains only ASCII digits passing the Verhoeff checksum."""
    digits = _normalize_digits(value)
    if not digits or not (digits.isascii() and digits.isdigit()):
        return False

    checksum = 0
    for idx, ch in enumerate(reversed(digits)):
        checksum = _VERHOEFF_D[checksum][_VERHOEFF_P[idx % 8][int(ch)]]
    return checksum == 0


def is_valid_aadhaar(value: str) -> bool:
    """Validate a candidate Aadhaar number (12 digits, starts 2-9, non-uniform, Verhoeff)."""
    if not _AADHAAR_FORMAT_RE.fullmatch(value):
        return False
    digits = _normalize_digits(value)
    if len(set(digits)) == 1:
        return False
    return verhoeff_validate(digits)
