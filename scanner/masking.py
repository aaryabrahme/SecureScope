from __future__ import annotations

import re
from typing import Any

from scanner.regex_patterns import PATTERNS

MASKED_VALUE = "[REDACTED]"


def mask_value(value: Any, finding_type: Any = None) -> str:
    """Return a masked representation of a detected sensitive value."""
    del finding_type  # Reserved for future type-specific masking policies
    if value is None:
        return MASKED_VALUE
    text = str(value)
    if not text or text == MASKED_VALUE:
        return MASKED_VALUE
    return MASKED_VALUE


def mask_finding(finding: dict[str, Any]) -> dict[str, Any]:
    """Return a shallow copy of a finding dict with its 'value' masked."""
    masked = dict(finding)
    if "value" in masked:
        masked["value"] = mask_value(masked["value"], masked.get("type"))
    return masked


def mask_report_data(data: Any) -> Any:
    """Recursively return a copy of report JSON data with all finding values masked."""
    if isinstance(data, list):
        return [mask_report_data(item) for item in data]

    if isinstance(data, dict):
        result: dict[str, Any] = {}
        for key, val in data.items():
            if key in {"findings", "scanner_findings"} and isinstance(val, list):
                result[key] = [
                    mask_finding(item) if isinstance(item, dict) else item
                    for item in val
                ]
            else:
                result[key] = mask_report_data(val)
        if "value" in result and "type" in result:
            result["value"] = mask_value(result["value"], result.get("type"))
        return result

    return data


def redact_text(text: str) -> str:
    """Redact all regex-matched sensitive values in free-form text (e.g., logs)."""
    if not text:
        return text

    redacted = text

    # Apply PASSWORD_EXPOSURE first to preserve the key delimiter (e.g. password=[REDACTED])
    password_entry = PATTERNS.get("PASSWORD_EXPOSURE")
    if password_entry is not None:
        def _replace_password(match: re.Match[str]) -> str:
            full = match.group(0)
            start = match.start(2) - match.start(0)
            end = match.end(2) - match.start(0)
            return f"{full[:start]}{MASKED_VALUE}{full[end:]}"

        redacted = password_entry["regex"].sub(_replace_password, redacted)

    for data_type, details in PATTERNS.items():
        if data_type == "PASSWORD_EXPOSURE":
            continue
        validator = details.get("validator")
        if validator is None:
            redacted = details["regex"].sub(MASKED_VALUE, redacted)
        else:
            def _replace_validated(match: re.Match[str], _validator=validator) -> str:
                return MASKED_VALUE if _validator(match.group(0)) else match.group(0)

            redacted = details["regex"].sub(_replace_validated, redacted)

    return redacted
