import os
from pathlib import Path

from dotenv import load_dotenv


# =====================================
# Project Root
# =====================================

BASE_DIR = Path(__file__).resolve().parent

ENV_FILE_PATH = BASE_DIR / ".env"


def load_local_env(dotenv_path: Path | str | None = None) -> bool:
    """Load variables from a local ``.env`` file without overriding real env vars.

    Disabled during pytest runs unless an explicit ``dotenv_path`` is provided so
    automated tests never read a developer's real ``GEMINI_API_KEY``.
    """
    if dotenv_path is None:
        if os.getenv("PYTEST_CURRENT_TEST"):
            return False
        resolved = ENV_FILE_PATH
    else:
        resolved = Path(dotenv_path)

    if not resolved.is_file():
        return False
    return bool(load_dotenv(dotenv_path=resolved, override=False))



# =====================================
# Dataset Configuration
# =====================================

DATASET_DIR = BASE_DIR / "datasets"

ACCESS_LOG_PATH = (
    DATASET_DIR /
    "access_logs.csv"
)


# Scanner sample data

SAMPLE_DATA_DIR = (
    BASE_DIR /
    "sample_data"
)



# =====================================
# Model Configuration
# =====================================

MODEL_DIR = (
    BASE_DIR /
    "models"
)


MODEL_NAME = "isolation_forest.pkl"


MODEL_PATH = (
    MODEL_DIR /
    MODEL_NAME
)


# Saved feature schema (legacy compatibility only)
FEATURE_SCHEMA_PATH = (
    MODEL_DIR /
    "feature_schema.pkl"
)

# Versioned model bundle & metadata (used by current pipeline)
MODEL_ARTIFACT_VERSION = "2.0"

FEATURE_VERSION = "causal_v1"

MODEL_BUNDLE_PATH = (
    MODEL_DIR /
    "anomaly_model_bundle.pkl"
)

MODEL_METADATA_PATH = (
    MODEL_DIR /
    "model_metadata.json"
)

LEGACY_MODEL_FILES = (
    MODEL_PATH,
    FEATURE_SCHEMA_PATH,
)



# =====================================
# Reports Configuration
# =====================================

REPORTS_DIR = (
    BASE_DIR /
    "reports"
)


SCANNER_REPORTS_DIR = (
    REPORTS_DIR /
    "scanner"
)


SCANNER_LATEST_REPORT = SCANNER_REPORTS_DIR / "latest" / "scan_report.json"
ANOMALY_LATEST_REPORT = REPORTS_DIR / "latest" / "insider_risk.json"
EVALUATION_REPORT_PATH = REPORTS_DIR / "model_evaluation.json"
UNIFIED_REPORTS_DIR = REPORTS_DIR / "unified"
CORRELATED_EVENTS_PATH = UNIFIED_REPORTS_DIR / "security_events.json"
UNIFIED_SECURITY_REPORT_PATH = UNIFIED_REPORTS_DIR / "security_report.json"



# =====================================
# Logs Configuration
# =====================================

LOGS_DIR = (
    BASE_DIR /
    "logs"
)


LOG_FILE = (
    LOGS_DIR /
    "securescope.log"
)


# =====================================
# API Database Configuration
# =====================================

API_DB_DIR = (
    BASE_DIR /
    "data"
)

API_DB_PATH = (
    API_DB_DIR /
    "securescope.db"
)


def ensure_runtime_directories() -> None:
    """Create directories required by local pipeline execution."""
    for directory in (
        DATASET_DIR,
        SAMPLE_DATA_DIR,
        MODEL_DIR,
        REPORTS_DIR,
        SCANNER_REPORTS_DIR / "latest",
        SCANNER_REPORTS_DIR / "archive",
        REPORTS_DIR / "latest",
        REPORTS_DIR / "archive",
        UNIFIED_REPORTS_DIR,
        LOGS_DIR,
    ):
        directory.mkdir(parents=True, exist_ok=True)



# =====================================
# Machine Learning Configuration
# =====================================

ANOMALY_CONTAMINATION = 0.05


ISOLATION_ESTIMATORS = 100


# Chronological split ratios (by calendar days)
TRAIN_SPLIT_RATIO = 0.60
VAL_SPLIT_RATIO = 0.20

# Validation threshold selection constraint
MAX_ALERTS_PER_DAY = 5.0

