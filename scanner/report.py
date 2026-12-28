from pathlib import Path
from typing import Any

from logger import logger

from scanner.detector import detect_sensitive_data
from scanner.masking import mask_finding
from scanner.readers import read_file
from scanner.risk import calculate_risk
from scanner.secret_detector import detect_high_entropy_strings


def _relative_file_name(file_path: Path, root_dir: Path | None) -> str:
    if root_dir is not None:
        try:
            return file_path.resolve().relative_to(root_dir.resolve()).as_posix()
        except ValueError:
            pass
    return file_path.name


def scan_file(file_path: Path, root_dir: Path | None = None) -> dict[str, Any]:
    """
    Scan a single file for sensitive information and secrets.

    The scan performs:
        1. File reading
        2. Regex-based detection
        3. High-entropy secret detection
        4. Risk calculation

    Returns:
        Dictionary containing scan results.
    """

    rel_path = _relative_file_name(file_path, root_dir)
    logger.info("Scanning file: %s", rel_path)

    file_text = read_file(file_path)

    if not file_text:
        return {
            "file_name": rel_path,
            "file": rel_path,
            "relative_path": rel_path,
            "path": str(file_path),
            "findings": [],
            "risk_score": 0,
            "risk_level": "LOW",
        }

    findings = detect_sensitive_data(file_text)

    filtered_text = file_text

    for finding in findings:
        value = finding.get("value")

        if value:
            filtered_text = filtered_text.replace(value, "")

    secret_findings = detect_high_entropy_strings(filtered_text)

    findings.extend(secret_findings)

    score, level = calculate_risk(findings)
    masked_findings = [mask_finding(finding) for finding in findings]

    logger.info(
        "Completed scan for %s | Findings: %d | Score: %d",
        rel_path,
        len(findings),
        score,
    )

    return {
        "file_name": rel_path,
        "file": rel_path,
        "relative_path": rel_path,
        "path": str(file_path),
        "findings": masked_findings,
        "risk_score": score,
        "risk_level": level,
    }
