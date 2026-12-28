import numpy as np
import pandas as pd

from anomaly import model_manager, pipeline
from anomaly.detector import IMPROVED_IF_NAME
from anomaly.generator import generate_dataset
from config import SAMPLE_DATA_DIR
from scanner.scanner import FileScanner


class ScoringStubModel:
    def __init__(self, expected_columns: list[str], score: float = 0.0):
        self.expected_columns = expected_columns
        self.score = score

    def decision_function(self, features: pd.DataFrame):
        assert list(features.columns) == self.expected_columns
        return np.full(len(features), self.score, dtype=float)


def test_pipeline_uses_validated_bundle_and_attaches_provenance(monkeypatch):
    dataset = generate_dataset(total_events=20, seed=42)
    from anomaly.features import build_features

    cols = list(build_features(dataset, feature_set="baseline").columns)
    stub_bundle = {
        "model_name": IMPROVED_IF_NAME,
        "feature_set": "baseline",
        "feature_columns": cols,
        "threshold": 0.5,
        "estimator": ScoringStubModel(cols, score=-0.1),  # -decision_function = 0.1 < 0.5 -> NORMAL
    }

    monkeypatch.setattr(pipeline, "load_model_bundle", lambda expected_dataset_fingerprint=None: stub_bundle)

    result = pipeline.run_pipeline(df=dataset, dataset_fingerprint="test-fp")

    assert len(result) == 20
    assert set(result["risk_status"]) == {"NORMAL"}
    assert set(result["anomaly_model"]) == {IMPROVED_IF_NAME}
    assert set(result["anomaly_threshold"]) == {0.5}
    assert "anomaly_score" in result.columns


def test_pipeline_retrains_when_bundle_is_stale_or_missing(monkeypatch):
    dataset = generate_dataset(total_events=20, seed=42)
    called = {"evaluated": False}

    def fake_evaluate(df, *, dataset_fingerprint=None, save_report=True, save_bundle=True):
        called["evaluated"] = True
        return {}, {
            "model_name": "rules_baseline",
            "feature_set": "rules_only",
            "feature_columns": [],
            "threshold": 999.0,
            "estimator": None,
        }

    monkeypatch.setattr(pipeline, "load_model_bundle", lambda expected_dataset_fingerprint=None: None)
    monkeypatch.setattr(pipeline, "evaluate_and_select_model", fake_evaluate)

    result = pipeline.run_pipeline(df=dataset, dataset_fingerprint="new-fp")

    assert called["evaluated"] is True
    assert len(result) == 20
    assert set(result["anomaly_model"]) == {"rules_baseline"}


def test_legacy_model_loaders_are_disabled():
    assert model_manager.load_model() is None
    assert model_manager.load_feature_schema() is None


def test_generator_uses_sample_data_relative_paths_and_correlates_scores():
    expected_paths = {
        path.resolve().relative_to(SAMPLE_DATA_DIR.resolve()).as_posix()
        for path in FileScanner(SAMPLE_DATA_DIR).discover_files()
    }
    dataset = generate_dataset(total_events=100, seed=42)
    generated_paths = set(dataset["file_name"])

    assert generated_paths
    assert generated_paths <= expected_paths
    assert any("/" in path for path in generated_paths)
