<p align="center">
  <img src="assets/logo.png" width="120" alt="SecureScope Logo">
</p>

<h1 align="center">SecureScope</h1>

<p align="center">
  <b>Local Sensitive-Data Scanning & Insider-Risk Anomaly Detection Prototype</b>
</p>

<p align="center">
  <a href="https://securescope.streamlit.app">Live Demo</a> ·
  <a href="#measured-scanner-results">Scanner Results</a> ·
  <a href="#6-alert-explanation-assistant-intelligenceassistantpy">Alert Assistant</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#fastapi-backend--docker">API & Docker</a> ·
  <a href="#model-evaluation-test-period-only">Model Results</a> ·
  <a href="#security-score-formula-v20">Security Score</a> ·
  <a href="#limitations">Limitations</a>
</p>

---

## Overview

SecureScope is a local Python prototype that combines basic Data Security Posture Management (DSPM) concepts with unsupervised anomaly detection on synthetic access logs. It runs an offline batch pipeline across four stages and displays the resulting JSON snapshot in a Streamlit dashboard:

1. **Sensitive-data scanner (`scanner/`)** — scans local `.txt`, `.csv`, `.pdf`, `.docx` (including tables and nested tables), and `.xlsx` files for PII, credentials, cloud tokens, and high-entropy strings, validates Aadhaar candidates with the Verhoeff checksum, redacts matched values, and scores each file.
2. **Insider-risk anomaly detector (`anomaly/`)** — generates synthetic access logs, builds strictly past-only causal behavioral features, selects a model on a chronological validation split, and scores events.
3. **Risk correlation (`core/`)** — joins anomaly events with matching scanner results by relative file path and computes a combined event risk score.
4. **Unified report, assistant, API & dashboard (`intelligence/`, `api/`, `dashboard/`)** — builds `reports/unified/security_report.json` with summary metrics, event distributions, model provenance, a heuristic organizational security score, and the top 10 highest-risk events for triage in Streamlit; includes an optional single-alert explanation assistant (`intelligence/assistant.py`, Gemini REST API with deterministic rule-based fallback) and an optional FastAPI + SQLite backend (`api/`).

> **Evaluation vs. operational numbers:** Dashboard counts and scores across all dates are **operational risk indicators**, not model evaluation results. All evaluation metrics in this README come strictly from the held-out chronological test period in [`reports/model_evaluation.json`](reports/model_evaluation.json). Anomaly flags are risk indicators, not confirmed malicious activity.

---

## Live Demo

Try the deployed Streamlit dashboard: **https://securescope.streamlit.app**

---

## What It Does

### 1. Sensitive Data Scanner (`scanner/`)

- **Supported file types:** `.txt`, `.csv`, `.pdf`, `.docx` (body paragraphs and tables, including nested tables with merged-cell deduplication), and `.xlsx` (cell values across all worksheets via `openpyxl.load_workbook(..., read_only=True, data_only=True)`) — discovered recursively via `FileScanner`; unsupported files such as `sample_data/photo.jpg` are skipped. In `.xlsx` files, integer-valued floats are formatted without `.0`, sheet tab names are excluded, and formula cells without cached values are omitted.
- **Regex detectors (`scanner/regex_patterns.py`):**

  | Finding Type | Risk | Pattern Scope |
  |---|---|---|
  | `EMAIL` | `MEDIUM` | Standard email addresses (`[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}`; can also match asset filenames like `banner_v1@2x.png`) |
  | `PHONE` | `MEDIUM` | 10-digit Indian mobile numbers (`\b[6-9]\d{9}\b`) |
  | `PAN` | `HIGH` | Indian PAN format (`\b[A-Z]{5}[0-9]{4}[A-Z]\b`) |
  | `AADHAAR` | `HIGH` | 12-digit number starting with `2–9` (spaced, hyphenated, or unspaced), non-uniform digits, validated with Verhoeff checksum (`scanner/validators.py`) |
  | `PASSWORD_EXPOSURE` | `CRITICAL` | `password`, `passwd`, or `pwd` followed by `:` or `=` and a value (case-insensitive; no leading `\b`, so strings like `forgot_password: true` match) |
  | `AWS_ACCESS_KEY` | `CRITICAL` | AWS access key IDs (`\bAKIA[0-9A-Z]{16}\b`) |
  | `GITHUB_TOKEN` | `CRITICAL` | Classic GitHub PATs (`\bghp_[A-Za-z0-9]{36}\b`) |

- **High-entropy secret detector (`scanner/secret_detector.py`, `scanner/entropy.py`):** Flags tokens with length `>= 20` and Shannon entropy `>= 3.8` as `HIGH_ENTROPY_SECRET` (`HIGH`), after filtering out URLs, Windows/POSIX/relative file paths, plain words, separated alpha identifiers, and camelCase identifiers.
- **Masking and redaction (`scanner/masking.py`, `logger.py`):** Finding values are replaced with `[REDACTED]` in exported JSON reports and console output. A `RedactingFormatter` scrubs regex-matched values in rotating logs (`logs/securescope.log`, 5 MB max, 5 backups).
- **Scanner risk scoring (`scanner/risk.py`, `constants.py`):** Sums finding weights (`LOW=5`, `MEDIUM=15`, `HIGH=35`, `CRITICAL=60`) and maps totals to `CRITICAL >= 80`, `HIGH >= 60`, `MEDIUM >= 40`, `LOW < 40`.

#### Measured Scanner Results

Measured across the 5 synthetic labelled fixture files in `tests/fixtures/scanner/` (`pii_and_secrets_mixed.txt`, `employees_mixed.csv`, `hr_tables_and_traps.docx`, `finance_sheets_and_traps.xlsx`, `summary_and_traps.pdf`) via `pytest tests/test_scanner_accuracy.py -s -q`:

| Detector | TP | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| `EMAIL` | 8 | 1 | 0 | 0.889 | 1.000 | 0.941 |
| `PHONE` | 7 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| `PAN` | 6 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| `AADHAAR` | 11 | 3 | 0 | 0.786 | 1.000 | 0.880 |
| `PASSWORD_EXPOSURE` | 4 | 1 | 0 | 0.800 | 1.000 | 0.889 |
| `AWS_ACCESS_KEY` | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| `GITHUB_TOKEN` | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| `HIGH_ENTROPY_SECRET` | 2 | 0 | 0 | 1.000 | 1.000 | 1.000 |

- **Masking check:** All 40 raw fake sensitive values listed in `tests/fixtures/scanner/labels.json` (`raw_values_must_not_leak`) are verified absent from serialized scanner outputs and replaced with `[REDACTED]`.
- **Observed false positives (5 total):**
  - `EMAIL` (1 FP): asset filename trap `banner_v1@2x.png` matches the email regex.
  - `AADHAAR` (3 FPs): non-Aadhaar 12-digit identifiers starting with `2–9` (`order_id`, `tracking_id`, and a hyphenated invoice ID) that pass the Verhoeff checksum by chance.
  - `PASSWORD_EXPOSURE` (1 FP): `forgot_password: true` matches because the regex lacks a leading `\b`.
- **Scope caveat:** These numbers come from a small set of synthetic fixtures (`40` true positives across `5` fake files), not a real-world enterprise benchmark.

### 2. Synthetic Access Log Generator (`anomaly/generator.py`)

Deterministically generates (seed `42`) a simulated 90-day access-log dataset mapped to the relative paths of `sample_data/`:

- **Dataset (`datasets/access_logs.csv`):** `19,663` rows across `100` employees, `6` departments (`Engineering`, `Sales`, `Operations`, `Finance`, `HR`, `IT`), from `2026-10-01` to `2026-12-29`.
- **Anomalies:** `197` labeled anomalies (`1.00%`).
- **Scenarios:**
  - Benign routine: `normal` (`19,031`)
  - Benign unusual (hard negatives): `month_end_rush` (`236`), `admin_backup` (`116`), `after_hours_oncall` (`83`)
  - Synthetic attacks: `slow_exfiltration` (`79`), `out_of_department_access` (`69`), `bulk_exfiltration` (`29`), `habit_shift_access` (`20`)

### 3. Leak-Free Anomaly Detection (`anomaly/`)

- **Causal features (`anomaly/features.py`, `feature_version: "causal_v1"`):** For every event at timestamp `t`, rolling employee and department statistics are computed strictly from events with timestamp `< t` (same-second ties cannot inform each other).
- **Excluded columns:** `scenario`, `is_anomaly`, `employee_id`, `file_name`, `timestamp`, and `department` are explicitly blocked from all model feature matrices by `assert_no_forbidden_columns()`.
- **Feature sets evaluated:**
  - `baseline` (17): `login_hour`, `files_accessed`, and one-hot `action`, `location`, `device`, `file_sensitivity`
  - `behavioral_emp` (36): `baseline` + cyclical hour/weekend/log-volume transforms + past-only per-employee stats and 24h/7d windows
  - `behavioral_dept` (31): `baseline` + cyclical hour/weekend/log-volume transforms + past-only department stats
  - `behavioral_full` (46): `baseline` + calendar transforms + both employee and department stats
- **Model selection (`anomaly/evaluate.py`):** Chronological 60/20/20 calendar-day split. Models, feature sets, hyperparameters, and decision thresholds are chosen on **validation only** (primary metric: `validation_pr_auc`; tie-breakers: `validation_f1`, then lowest `validation_alerts_per_day`; threshold maximizes validation F1 with `alerts_per_day <= 5.0`), then evaluated once on the held-out test period.
- **Model persistence (`anomaly/model_manager.py`):** Stores a versioned bundle at `models/anomaly_model_bundle.pkl` with manifest `models/model_metadata.json` (`artifact_version: "2.0"`), validated against the dataset SHA-256 fingerprint. Legacy `models/isolation_forest.pkl` and `models/feature_schema.pkl` loaders are disabled and cleaned up on save.

### 4. Risk Scoring & Correlation (`anomaly/risk.py`, `core/`)

- **Per-event anomaly risk score (`anomaly/risk.py`, capped at `100`):**
  - After-hours (`login_hour < 6`): `+20`
  - Personal device: `+15`
  - VPN access: `+15`
  - High volume (`files_accessed > 100`): `+25`
  - Critical file sensitivity (`file_sensitivity == "CRITICAL"`): `+15`
  - ML anomaly flag (`risk_status == "ANOMALY"`): `+30`
- **Unified correlated event score (`core/correlation.py`, `core/risk_engine.py`):** Matches each anomaly event to its scanner result by POSIX relative path (defaulting missing scanner records to `risk_score=0`, `findings=[]`) and computes:
  - `final_risk_score = min(int(scanner_risk * 0.4 + anomaly_risk * 0.6), 100)`
  - Severity: `CRITICAL >= 80`, `HIGH >= 60`, `MEDIUM >= 40`, `LOW < 40`

### 5. Unified Intelligence Report & Dashboard (`intelligence/`, `dashboard/`)

- `intelligence/aggregator.py` generates `reports/unified/security_report.json`, which is the single data source read by the Streamlit app. It includes summary totals, high-risk/critical files, severity/status/score-bin distributions across **all** correlated events, model provenance, the security score v2.0 breakdown, and the **top 10** highest-risk events.
- **Dashboard pages** (sidebar labels in `dashboard/theme.py`):
  - **Overview** (`dashboard/0_Home.py`) — headline metrics, threat highlights, model caption, quick queue
  - **Security Posture** (`dashboard/pages/1_Overview.py`) — security score gauge, penalty breakdown chart and table, event distributions (note: `risk_trend` is not populated in the current snapshot report and renders an empty state)
  - **Risk Explorer** (`dashboard/pages/2_Risk_Explorer.py`) — severity, action, and location filters, rationale view over the top 10 priority events, and an on-demand **Alert explanation assistant** panel (button click, session-cached, with a `View masked evidence sent to assistant` JSON expander)
  - **Intelligence Center** (`dashboard/pages/4_Intelligence.py`) — executive posture interpretation and summary tables
  - **Reports** (`dashboard/pages/3_Reports.py`) — download buttons for the unified JSON report and the top 10 priority events CSV

*(A `Settings` entry appears in the sidebar as a disabled "Coming soon" placeholder.)*

### 6. Alert Explanation Assistant (`intelligence/assistant.py`)

Explains **one alert at a time** using a strict allow-listed dictionary of masked evidence (`build_safe_alert_evidence()`). It is invoked on button click in **Risk Explorer** or via `POST /alerts/{alert_id}/explain`.

- **Optional Gemini integration:** Calls `https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent` via stdlib `urllib.request` using `GEMINI_API_KEY` from the environment or a local gitignored `.env` file (loaded by `config.load_local_env()` with `override=False`, never logged or written, and disabled during `pytest` runs unless an explicit `dotenv_path` is passed).
- **Model & request config:** Defaults to `gemini-3.5-flash-lite` (override with `GEMINI_MODEL`, validated against `^[A-Za-z0-9._-]{1,64}$`), `10.0s` default timeout (`0.5s` min), `maxOutputTokens: 512`, structured JSON schema (`summary`, `why_flagged`, `recommended_next_steps`). Custom sampling parameters (`temperature`, `topP`, `topK`, penalties) are omitted per Gemini 3 docs, and internal `thought` parts are skipped.
- **Deterministic rule-based fallback:** Returns `mode: "rule_based"` (labeled `"Rule-based explanation (fallback)"`) whenever `GEMINI_API_KEY` is unset/blank (`missing_api_key`), `GEMINI_MODEL` is invalid (`invalid_model`), or the request fails (`timeout`, `http_error`, `network_error`, `invalid_response`). Successful Gemini responses are labeled `"AI-generated (Gemini — advisory only)"`, and all explanations include the advisory disclaimer (*risk indicators, not confirmed malicious activity*).

#### What Data Is Sent to Gemini

Only the allow-listed keys in `ALLOWED_EVIDENCE_KEYS` (up to 18 fields) are ever included in the outgoing payload. Analysts can inspect the exact dictionary in the UI expander (`View masked evidence sent to assistant`) or via `evidence_fields_sent` in the API response:

| Category | Fields Sent | Notes / Sanitization |
|---|---|---|
| Core alert metadata | `source`, `severity`, `risk_score`, `risk_status`, `scanner_risk_score`, `anomaly_risk_score`, `anomaly_model` | Enum-validated; scores clamped to `0–100` |
| **Activity time** | `timestamp`, `login_hour` | `timestamp` validated against an ISO-like pattern; `login_hour` integer `0–23` |
| **Device & location** | `device`, `location` | Category-validated (`^[A-Za-z0-9_ -]{1,40}$`), scrubbed |
| Access context | `action`, `files_accessed` | `action` category-validated; `files_accessed` integer `>= 0` |
| File descriptors | `file_extension`, `file_sensitivity` | Validated extension only (e.g. `.docx`), never the filename or path |
| Rationale | `reasons` | Up to 15 entries, max 160 chars each; regex secrets redacted and `EMP\d+` tokens replaced with `[EMPLOYEE]` |
| Masked findings *(if present)* | `findings_scope`, `findings` | `findings_scope` notes that findings came from file contents only (not the accessing user's identity); up to 25 items with `type`, `risk`, `value: "[REDACTED]"`, optional scrubbed `reason`, optional rounded `entropy` |

- **Never sent to Gemini:** file contents, raw PII or secret values, `file_name`, host paths, `employee_id`, `scenario`, or `is_anomaly`.
- **External metadata notice:** When `GEMINI_API_KEY` is configured and an explanation is requested, the operational metadata above — including **activity time (`timestamp`, `login_hour`), `device`, and `location`** — leaves the local machine and is sent to Google's Gemini API.

---

## Architecture

```mermaid
flowchart TD
    subgraph Inputs["Local Inputs"]
        SD["sample_data/ (TXT, CSV, PDF, DOCX, XLSX)"]
        GEN["anomaly.generator (seed=42)"]
        CSV["datasets/access_logs.csv (19,663 rows)"]
        GEN --> CSV
    end

    subgraph Training["Offline Model Selection"]
        EVAL["anomaly.evaluate (60/20/20 day split)"]
        EVAL_JSON["reports/model_evaluation.json"]
        BUNDLE["models/anomaly_model_bundle.pkl + model_metadata.json"]
        CSV --> EVAL
        EVAL --> EVAL_JSON
        EVAL --> BUNDLE
    end

    subgraph Pipeline["main.py Local Demo Pipeline"]
        SCAN["scanner.main (regex + entropy + masking)"]
        SCAN_OUT["reports/scanner/latest/scan_report.json"]
        ANOM["anomaly.main / pipeline (causal_v1 + LOF)"]
        ANOM_OUT["reports/latest/insider_risk.json & .csv"]
        CORR["core.correlation & core.risk_engine (0.4 scanner + 0.6 anomaly)"]
        EVENTS["reports/unified/security_events.json"]
        AGG["intelligence.aggregator (security score v2.0)"]
        UNIFIED["reports/unified/security_report.json"]

        SD --> SCAN --> SCAN_OUT
        CSV --> ANOM
        BUNDLE --> ANOM --> ANOM_OUT
        SCAN_OUT --> CORR
        ANOM_OUT --> CORR
        CORR --> EVENTS
        SCAN_OUT --> AGG
        ANOM_OUT --> AGG
        EVENTS --> AGG
        BUNDLE --> AGG
        AGG --> UNIFIED
    end

    subgraph Assistant["Optional Alert Assistant"]
        ASST["intelligence.assistant (allow-listed masked evidence)"]
        GEMINI["Gemini REST API (optional, GEMINI_API_KEY)"]
        FALLBACK["Rule-based fallback"]
        ASST --> GEMINI
        ASST --> FALLBACK
    end

    subgraph API["Optional FastAPI Backend (api/)"]
        FASTAPI["5 endpoints (127.0.0.1:8000)"]
        SQLITE[("SQLite (data/securescope.db)")]
        FASTAPI <--> SQLITE
    end

    subgraph UI["Streamlit Dashboard"]
        DASH["dashboard/ (5 pages + Plotly charts)"]
    end

    UNIFIED --> DASH
    DASH --> ASST
    UNIFIED -.->|"seed once if DB empty"| SQLITE
    SD -.->|"POST /scans only"| FASTAPI
    FASTAPI --> ASST
```

---

## Setup & Commands

CI runs on **Python 3.13** (`.github/workflows/tests.yml`); `.devcontainer/devcontainer.json` uses Python 3.11.

### Install

```bash
git clone https://github.com/aaryabrahme/SecureScope.git
cd SecureScope
python -m venv .venv
```

Activate the virtual environment:

- Windows PowerShell:
  ```powershell
  .venv\Scripts\Activate.ps1
  ```
- macOS / Linux:
  ```bash
  source .venv/bin/activate
  ```

Install dependencies:

```bash
pip install -r requirements.txt
# Include pytest for running tests:
pip install -r requirements-dev.txt
```

### Run Pipeline & Dashboard

```bash
# Run the complete local demo pipeline (scanner -> anomaly -> correlation -> unified report)
python main.py

# Launch the Streamlit dashboard (works standalone without the API)
streamlit run dashboard/0_Home.py
```

### FastAPI Backend & Docker

A small optional FastAPI backend backed by SQLite (`data/securescope.db`, gitignored, overridable via `SECURESCOPE_DB_PATH`) exposes **five** endpoints:

- `GET /health` — liveness and SQLite connectivity check (`503` if DB is unreachable)
- `GET /security-score` — latest operational Security Score (v2.0) breakdown and data origin
- `GET /alerts` — masked alerts (optional query params: `severity`, `source`, `limit` `1–200`, default `50`)
- `POST /alerts/{alert_id}/explain` — generates a single-alert explanation via `intelligence.assistant` (Gemini when configured, rule-based fallback otherwise); rejects unexpected request fields (`extra="forbid"`) and query parameters, and returns `evidence_fields_sent`
- `POST /scans` — scans `sample_data/` only and writes masked results to SQLite (rejects unexpected request fields and query parameters; does not modify `reports/`)

No arbitrary file paths, uploads, authentication, or rate limiting are supported. All finding values are redacted (`[REDACTED]`), ground-truth labels (`scenario`, `is_anomaly`) and host paths are never stored or returned, and baseline data is seeded once from `reports/unified/security_report.json` only when the database is empty (marked with `origin: "seeded_report"`, `source_report`, and `source_generated_at`). SQLite enforces `CHECK` constraints in `api/db.py` (`target = 'sample_data'`, `origin IN ('seeded_report', 'live_scan')`, `masked_value = '[REDACTED]'`, `source IN ('scanner', 'insider_risk')`, `severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')`).

Optional Gemini environment setup (copy `.env.example` to `.env`, never commit `.env`):

```env
GEMINI_API_KEY=
# Optional model override (defaults to gemini-3.5-flash-lite)
GEMINI_MODEL=
```

Run locally (binds to `127.0.0.1:8000` by default):

```bash
python -m api.main
```

Run with Docker (`python:3.13-slim`, non-root `appuser`, built-in `HEALTHCHECK` against `http://127.0.0.1:8000/health`). The image copies `config.py`, `constants.py`, `logger.py`, `api/`, `scanner/`, `core/`, `intelligence/`, `anomaly/`, `sample_data/`, `reports/unified/security_report.json`, and `reports/latest/insider_risk.csv`, and binds `0.0.0.0` only inside the container — publish strictly to localhost on the host:

```bash
docker build -t securescope-api .
docker run --rm -p 127.0.0.1:8000:8000 -v securescope_data:/app/data securescope-api
```

`.env` is excluded by `.dockerignore`. To enable Gemini explanations inside the container, pass `--env-file .env` or `-e GEMINI_API_KEY=...` (and optionally `-e GEMINI_MODEL=...`) at runtime.

### Individual Stage & ML Commands

```bash
# Regenerate synthetic access logs (datasets/access_logs.csv)
python -m anomaly.generator

# Run chronological 60/20/20 evaluation, save reports/model_evaluation.json & model bundle
python -m anomaly.evaluate

# Run individual pipeline stages
python -m scanner.main
python -m anomaly.main
python -m intelligence.main
```

### Tests

```bash
pytest

# Print the measured scanner precision/recall table across the synthetic fixtures:
pytest tests/test_scanner_accuracy.py -s -q
```

The test suite currently collects **177 tests** across `tests/` and `core/` (including leakage checks, causal feature invariance, bundle validation, scanner readers/Aadhaar Verhoeff validation/accuracy/masking/entropy/risk, security score boundaries, correlation, unified report aggregation, FastAPI endpoints and SQLite constraints, alert assistant payload/fallback/env isolation, and dashboard chart/util helpers). GitHub Actions runs `pytest` on pushes and pull requests to `main`.

---

## Model Evaluation (Test Period Only)

All metrics below are taken directly from [`reports/model_evaluation.json`](reports/model_evaluation.json) (evaluated `2026-12-28 22:08:12`, `19,663` events).

### Chronological Split

| Split | Date Range | Days | Events | Anomalies | Anomaly Rate |
|---|---|---:|---:|---:|---:|
| Train | `2026-10-01` – `2026-11-23` | 54 | 11,615 | 100 | 0.86% |
| Validation | `2026-11-24` – `2026-12-11` | 18 | 4,310 | 48 | 1.11% |
| Test | `2026-12-12` – `2026-12-29` | 18 | 3,738 | 49 | 1.31% |

**Selection policy:** Pick the candidate with the highest `validation_pr_auc` (tie-breakers: `validation_f1`, lowest `validation_alerts_per_day`), using a threshold that maximizes validation F1 subject to `alerts_per_day <= 5.0`. Because anomalies make up only 1.31% of test events, accuracy is not reported as a selection metric.

### Baselines vs. Chosen Model on the Test Period

| Model | Feature Set (Count) | Threshold | Precision | Recall | F1 | PR-AUC | Alerts/Day (Total) | TP / FP / FN / TN |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| `rules_baseline` | `rules_only` (0) | `45.0` | 0.2258 | 0.2857 | 0.2523 | 0.1760 | 3.44 (62) | 14 / 48 / 35 / 3,641 |
| `current_isolation_forest` (legacy fixed) | `baseline` (17) | `0.0000` | 0.1675 | 0.6939 | 0.2698 | 0.3852 | 11.28 (203) | 34 / 169 / 15 / 3,520 |
| `current_isolation_forest` (val-tuned) | `baseline` (17) | `0.0467` | 0.3947 | 0.3061 | 0.3448 | 0.3852 | 2.11 (38) | 15 / 23 / 34 / 3,666 |
| `improved_isolation_forest` | `behavioral_emp` (36) | `0.1323` | 0.5625 | 0.1837 | 0.2769 | 0.4704 | 0.89 (16) | 9 / 7 / 40 / 3,682 |
| **`local_outlier_factor` (chosen)** | `behavioral_dept` (31) | `-0.0504` | **0.7000** | **0.7143** | **0.7071** | **0.6553** | **2.78 (50)** | **35 / 15 / 14 / 3,674** |

Chosen model configuration: `RobustScaler` + `LocalOutlierFactor(n_neighbors=35, metric="minkowski", novelty=True, contamination="auto")` on the 31 `behavioral_dept` features. On the validation split, it scored `Precision=0.6182`, `Recall=0.7083`, `F1=0.6602`, `PR-AUC=0.6084`, `3.06 alerts/day` (`55` total).

### Per-Scenario Test Breakdown (Baselines vs. Chosen Model)

| Scenario | Type | Test Count | `rules_baseline` | `current_isolation_forest` (val-tuned) | `local_outlier_factor` (chosen) |
|---|---|---:|---:|---:|---:|
| `bulk_exfiltration` | ANOMALY (recall) | 6 | 6 / 6 (100.00%) | 5 / 6 (83.33%) | **6 / 6 (100.00%)** |
| `habit_shift_access` | ANOMALY (recall) | 6 | 4 / 6 (66.67%) | 5 / 6 (83.33%) | **6 / 6 (100.00%)** |
| `out_of_department_access` | ANOMALY (recall) | 11 | 0 / 11 (0.00%) | 0 / 11 (0.00%) | **9 / 11 (81.82%)** |
| `slow_exfiltration` | ANOMALY (recall) | 26 | 4 / 26 (15.38%) | 5 / 26 (19.23%) | **14 / 26 (53.85%)** |
| `admin_backup` | BENIGN (FPR) | 24 | 24 / 24 (100.00%) | 14 / 24 (58.33%) | **0 / 24 (0.00%)** |
| `after_hours_oncall` | BENIGN (FPR) | 16 | 0 / 16 (0.00%) | 0 / 16 (0.00%) | 1 / 16 (6.25%) |
| `month_end_rush` | BENIGN (FPR) | 34 | 0 / 34 (0.00%) | 0 / 34 (0.00%) | 6 / 34 (17.65%) |
| `normal` | BENIGN (FPR) | 3,615 | 24 / 3,615 (0.66%) | 9 / 3,615 (0.25%) | 8 / 3,615 (0.22%) |

Note: Under the legacy fixed threshold (`0.0`), `current_isolation_forest` caught 17 / 26 `slow_exfiltration` events (65.38%), but generated `11.28 alerts/day` (`169` false positives, including 23 / 24 `admin_backup` and 139 / 3,615 `normal` events).

---

## Security Score Formula (v2.0)

Implemented in [`intelligence/aggregator.py`](intelligence/aggregator.py) using constants from [`constants.py`](constants.py). Higher scores represent stronger posture; ground-truth columns (`is_anomaly`, `scenario`) are never used.

The sample data is intentionally full of exposed secrets and personal data, so a Weak rating is expected.

$$\text{score} = \text{round}\big(\max(0,\; 100 - P_{\text{crit}} - P_{\text{high\_risk}} - P_{\text{anomaly}})\big)$$

| Component | Max Penalty | Formula |
|---|---:|---|
| $P_{\text{crit}}$ (critical exposures) | 40 | `0` if `critical_files == 0`, else `min(40, 15 + 10 * critical_files)` (files with any `CRITICAL` finding) |
| $P_{\text{high\_risk}}$ (high-risk file share) | 30 | `30 * (high_risk_files / files_scanned)` where `risk_level` is `HIGH` or `CRITICAL` |
| $P_{\text{anomaly}}$ (recent anomaly rate) | 30 | `30 * min(recent_alerts_per_day / 5.0, 1.0)` over the trailing 7 calendar days ending on the latest event date (clipped to observed span; 1-day fallback if timestamps are unavailable) |

- **Posture labels:** `Strong` (`>= 80`), `Moderate` (`50–79`), `Weak` (`< 50`). If either scanner or event records are missing/empty, the score is `None` and the label is `Insufficient data`.
- **Heuristic notice:** Weights, penalty caps, posture thresholds, and the `5.0 alerts/day` saturation limit are the project author's own heuristics — not an industry-standard benchmark. The `5.0 alerts/day` limit assumes an organization of roughly this dataset's size (~100 employees / ~200 access events/day).
- **Current tracked snapshot ([`reports/unified/security_report.json`](reports/unified/security_report.json)):**
  - `6` files scanned, `10` sensitive findings, `3` high-risk files, `2` critical files (`HR/employee_offer.docx`, `salary.txt`)
  - `19,663` events analyzed, `297` operational anomalies across all dates (not an evaluation metric)
  - `19` anomalies in the trailing 7 days (`2026-12-23` – `2026-12-29`) → `2.71 alerts/day`
  - $P_{\text{crit}} = 35.0$, $P_{\text{high\_risk}} = 15.0$, $P_{\text{anomaly}} = 16.3$ → total penalty `66.3` → **Security Score: `34/100` (`Weak`)**

---

## Limitations

Please treat SecureScope as a learning prototype, not a production security tool:

- **Synthetic data with author-designed attacks:** All access logs and all four attack scenarios were generated by `anomaly/generator.py`. High metrics on this benchmark do not show how the detector would perform on real corporate logs or novel attacks.
- **Only 49 test anomalies:** The 18-day held-out test split contains just 49 labeled anomalies (`26` `slow_exfiltration`, `11` `out_of_department_access`, `6` `bulk_exfiltration`, `6` `habit_shift_access`). A handful of predictions substantially shifts precision, recall, and F1.
- **Weak slow-exfiltration detection:** Even the chosen LOF model misses **12 of 26** `slow_exfiltration` test events (**53.85% recall**) while flagging **6 of 34** benign `month_end_rush` events (**17.65% FPR**).
- **Heuristic score weights and scale assumption:** Event risk weights, unified correlation weights (`0.4 / 0.6`), and the security score v2.0 penalties, caps, thresholds, and `5.0 alerts/day` saturation limit are heuristic choices tied to a ~100-employee / ~200-event-per-day demo dataset.
- **Old secrets possibly remaining in Git history:** Earlier commits predating value masking and report untracking may still contain unmasked sample values or old secrets in Git history; history has not been rewritten.
- **Scanner extraction & detector limitations:** DOCX **headers and footers** are not extracted (body paragraphs, tables, and nested tables are covered). Excel **sheet tab names** are not extracted, and `.xlsx` formula cells without cached values are skipped (`data_only=True`). Verhoeff validation eliminates ~90% of random 12-digit false positives, but non-Aadhaar 12-digit identifiers starting with `2–9` can still pass by chance (`3` FPs in the fixture suite). The `EMAIL` regex can match asset filenames such as `banner_v1@2x.png` (`1` FP), and the `PASSWORD_EXPOSURE` regex lacks a leading `\b`, matching strings like `forgot_password: true` (`1` FP). The scanner accuracy table is measured on only `5` synthetic fixture files (`40` true positives), not real enterprise documents.
- **External metadata sent to Gemini when enabled:** If `GEMINI_API_KEY` is configured and an analyst requests an explanation, allow-listed operational metadata — including **activity time (`timestamp`, `login_hour`), `device`, `location`**, `action`, `files_accessed`, `file_extension`, `file_sensitivity`, finding types/counts, risk scores, and scrubbed reasons — leaves the local machine and is sent to Google's Gemini API. Direct identifiers (`employee_id`, `file_name`, host paths), raw secrets/PII, file contents, `scenario`, and `is_anomaly` are never sent.
- **Advisory AI explanations:** Gemini outputs are non-deterministic, based strictly on a single alert's masked context (no file contents or cross-event user history), and are advisory triage aids rather than confirmed findings.
- **Prototype-only scope:** Batch execution on local files only. There is no real-time log ingestion, SIEM integration, authentication, RBAC, rate limiting (including on `POST /alerts/{alert_id}/explain` and `POST /scans`), cloud connector, or Settings page — keep the API bound to `127.0.0.1` for local use only. The `Risk Explorer` page and `Reports` CSV export include only the top 10 highest-risk events from `reports/unified/security_report.json`.

---

## Project Structure & Generated Files

```text
SecureScope/
├── main.py                         # Orchestrates scanner -> anomaly -> correlation -> unified report
├── config.py                       # Paths, .env loader, artifact versions, split ratios, alert cap
├── constants.py                    # Risk weights, thresholds, entropy config, security score weights
├── logger.py                       # Rotating logger with RedactingFormatter
├── Dockerfile                      # Containerized FastAPI image (python:3.13-slim, non-root appuser)
├── .dockerignore                   # Excludes .env, data/, logs/, models/, tests/, dashboard/
├── .env.example                    # Empty GEMINI_API_KEY / GEMINI_MODEL template
├── pytest.ini                      # Sets pythonpath = .
├── requirements.txt                # Runtime dependencies
├── requirements-dev.txt            # Runtime + pytest + httpx
├── .github/workflows/tests.yml     # CI workflow running pytest on Python 3.13
├── .devcontainer/devcontainer.json # Codespaces / Dev Container config
├── api/                            # Optional FastAPI backend, Pydantic schemas, SQLite DB & service layer
├── scanner/                        # File discovery, TXT/CSV/PDF/DOCX/XLSX readers, regex, validators, entropy, masking, risk
├── anomaly/                        # Generator, causal features, evaluation, model manager, pipeline, risk
├── core/                           # Schema helpers, report correlation, unified event risk engine
├── intelligence/                   # Unified security report aggregator (v2.0) & single-alert assistant (assistant.py)
├── dashboard/                      # Streamlit multipage app (5 pages), Plotly charts, theme & utils
├── datasets/access_logs.csv        # Generated synthetic access logs (tracked)
├── docs/                           # Architecture diagram (docs/architecture.md)
├── sample_data/                    # Sample files for local scanner demo
├── tests/                          # Unit, API, assistant, leakage, masking, scanner accuracy/readers/risk, score & dashboard tests
│   └── fixtures/scanner/           # 5 labelled synthetic fixtures & labels.json for scanner accuracy checks
├── core/test_*.py                  # Correlation and risk-engine unit tests
├── assets/                         # Logo, icon, and dashboard UI preview images
└── reports/
    ├── model_evaluation.json       # Tracked chronological evaluation report
    ├── scanner/latest/scan_report.json
    ├── latest/insider_risk.csv
    └── unified/security_report.json
```

**Gitignored runtime outputs:** `.env`, `data/` (`securescope.db`), `models/` (`anomaly_model_bundle.pkl`, `model_metadata.json`), `logs/` (`securescope.log`), `reports/archive/`, `reports/scanner/archive/`, `reports/latest/insider_risk.json`, and `reports/unified/security_events.json`.

---

## Dashboard Screenshots

*Illustrative UI previews of the Streamlit dashboard (numbers shown in screenshots may predate the latest tracked report).*

### Overview

![Dashboard](assets/dashboard.png)

### Risk Explorer

![Risk Explorer](assets/risk_explorer.png)

### Intelligence Center

![Intelligence](assets/intelligence.png)

### Reports

![Reports](assets/reports.png)

---

## Tech Stack

- **Language:** Python (CI & Docker: 3.13; devcontainer: 3.11)
- **ML & Data:** `scikit-learn`, `pandas`, `joblib`
- **File Parsing:** `pypdf`, `python-docx`, `openpyxl`
- **API, Persistence & Container:** `fastapi`, `uvicorn`, `sqlite3` (stdlib), `python-dotenv`, Docker (`python:3.13-slim`)
- **Alert Assistant:** Optional Google Gemini REST API (`urllib.request`, default `gemini-3.5-flash-lite`) with deterministic rule-based fallback
- **Dashboard & Charts:** `streamlit`, `plotly`
- **Testing & CI:** `pytest`, `httpx` (dev test client), GitHub Actions

*(Exact pinned versions are in [`requirements.txt`](requirements.txt) and [`requirements-dev.txt`](requirements-dev.txt).)*

---

## License

MIT License — see [`LICENSE`](LICENSE).

## Author

**Aarya Brahme** — [github.com/aaryabrahme](https://github.com/aaryabrahme)
