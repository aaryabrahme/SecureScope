"""Precision & recall evaluation across labelled fake scanner fixtures."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

from scanner.masking import MASKED_VALUE
from scanner.report import scan_file

FIXTURE_DIR = Path(__file__).resolve().parent / "fixtures" / "scanner"
LABELS_PATH = FIXTURE_DIR / "labels.json"

DETECTORS = (
    "EMAIL",
    "PHONE",
    "PAN",
    "AADHAAR",
    "PASSWORD_EXPOSURE",
    "AWS_ACCESS_KEY",
    "GITHUB_TOKEN",
    "HIGH_ENTROPY_SECRET",
)


def evaluate_fixtures() -> tuple[dict[str, dict[str, int | float]], list[dict]]:
    manifest = json.loads(LABELS_PATH.read_text(encoding="utf-8"))
    totals: dict[str, dict[str, int | float]] = {
        detector: {"tp": 0, "fp": 0, "fn": 0}
        for detector in DETECTORS
    }
    reports: list[dict] = []

    for rel_name, spec in manifest["files"].items():
        fixture_path = FIXTURE_DIR / rel_name
        assert fixture_path.exists(), f"Missing fixture file: {fixture_path}"

        report = scan_file(fixture_path, root_dir=FIXTURE_DIR)
        reports.append(report)

        predicted_counts = Counter(finding["type"] for finding in report["findings"])
        expected_counts = spec["expected_counts"]

        for detector in DETECTORS:
            pred = int(predicted_counts.get(detector, 0))
            exp = int(expected_counts.get(detector, 0))
            totals[detector]["tp"] += min(pred, exp)
            totals[detector]["fp"] += max(0, pred - exp)
            totals[detector]["fn"] += max(0, exp - pred)

    for detector, row in totals.items():
        tp, fp, fn = row["tp"], row["fp"], row["fn"]
        row["precision"] = tp / (tp + fp) if (tp + fp) else 0.0
        row["recall"] = tp / (tp + fn) if (tp + fn) else 0.0
        p, r = row["precision"], row["recall"]
        row["f1"] = (2 * p * r / (p + r)) if (p + r) else 0.0

    return totals, reports


def _format_metrics_table(metrics: dict[str, dict[str, int | float]]) -> str:
    lines = [
        "",
        "| Detector | TP | FP | FN | Precision | Recall | F1 |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    for detector in DETECTORS:
        row = metrics[detector]
        lines.append(
            f"| {detector} | {row['tp']} | {row['fp']} | {row['fn']} "
            f"| {row['precision']:.3f} | {row['recall']:.3f} | {row['f1']:.3f} |"
        )
    return "\n".join(lines)


def test_labelled_fixtures_mask_all_output_and_report_precision_recall():
    manifest = json.loads(LABELS_PATH.read_text(encoding="utf-8"))
    metrics, reports = evaluate_fixtures()
    print(_format_metrics_table(metrics))

    # Strict masking invariant: zero raw fake sensitive values may ever appear in output.
    for report in reports:
        for finding in report["findings"]:
            assert finding["value"] == MASKED_VALUE
        serialized = json.dumps(report)
        for raw_value in manifest["raw_values_must_not_leak"]:
            assert raw_value not in serialized, f"Leaked value in {report['file_name']}"

    # Every detector must achieve perfect recall on our labelled fake valid samples.
    for detector in DETECTORS:
        assert metrics[detector]["recall"] == 1.0, f"Missed valid {detector} sample"

    # Expected honest false positives from known limitations/chance collisions:
    # - EMAIL: 1 asset filename trap (banner_v1@2x.png) matches email regex.
    # - AADHAAR: 3 non-Aadhaar 12-digit IDs starting 2-9 that pass Verhoeff by chance.
    # - PASSWORD_EXPOSURE: forgot_password: true matches because regex has no leading \b.
    # - HIGH_ENTROPY_SECRET: 2 long snake_case label keys ending in ':' (':' not trimmed
    #   by secret_detector._TRAILING_TRIM, so they bypass _is_word_or_identifier).
    assert metrics["EMAIL"]["fp"] == 1
    assert metrics["AADHAAR"]["fp"] == 3
    assert metrics["PASSWORD_EXPOSURE"]["fp"] == 1
    assert metrics["HIGH_ENTROPY_SECRET"]["fp"] == 2

    # Detectors with zero false positives on this fixture set.
    for detector in ("PHONE", "PAN", "AWS_ACCESS_KEY", "GITHUB_TOKEN"):
        assert metrics[detector]["precision"] == 1.0, f"Unexpected FP for {detector}: {metrics[detector]}"
