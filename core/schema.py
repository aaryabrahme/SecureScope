"""Stable internal contracts for SecureScope generated reports.

Scanner records use ``file_name`` as the canonical identifier and retain
``file`` as a compatibility alias for existing dashboard consumers. Correlated
events preserve both scanner and anomaly component scores plus the original
activity context. The unified report is the dashboard's single data source.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

SEVERITY_LEVELS: tuple[str, ...] = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
RISK_SCORE_BIN_LABELS: tuple[str, ...] = (
    "0-9",
    "10-19",
    "20-29",
    "30-39",
    "40-49",
    "50-59",
    "60-69",
    "70-79",
    "80-89",
    "90-100",
)


def normalize_relative_path(value: str) -> str:
    """Normalize a file path key to POSIX relative form for matching."""
    normalized = value.strip().replace("\\", "/")
    while normalized.startswith("./"):
        normalized = normalized[2:]
    return normalized


def scanner_file_name(record: dict[str, Any]) -> str:
    """Return a scanner record's canonical file identifier."""
    return str(record.get("file_name") or record.get("file") or "")


def scanner_relative_path(
    record: dict[str, Any],
    base_dir: str | Path | None = None,
) -> str:
    """Return a scanner record's normalized relative path key."""
    explicit = record.get("relative_path")
    if explicit:
        return normalize_relative_path(str(explicit))

    raw_path = record.get("path")
    if raw_path and base_dir is not None:
        try:
            return Path(str(raw_path)).resolve().relative_to(Path(base_dir).resolve()).as_posix()
        except ValueError:
            pass

    return normalize_relative_path(scanner_file_name(record))


def normalize_reasons(value: Any) -> list[str]:
    """Normalize exported anomaly reasons into a predictable list."""
    if isinstance(value, list):
        return [str(reason).strip() for reason in value if str(reason).strip()]
    if isinstance(value, str):
        return [reason.strip() for reason in value.split(",") if reason.strip()]
    return []
