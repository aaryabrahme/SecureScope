from __future__ import annotations

import hashlib
import math
from collections import Counter, deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

import numpy as np
import pandas as pd

from config import ACCESS_LOG_PATH
from logger import logger


REQUIRED_COLUMNS = {
    "employee_id",
    "file_name",
    "action",
    "location",
    "device",
    "file_sensitivity",
    "is_anomaly",
}

CATEGORICAL_FEATURES = [
    "action",
    "location",
    "device",
    "file_sensitivity",
]

# Columns that MUST NEVER be used as model features.
FORBIDDEN_LABEL_COLUMNS: frozenset[str] = frozenset({
    "scenario",
    "is_anomaly",
})

IDENTIFIER_METADATA_COLUMNS: frozenset[str] = frozenset({
    "employee_id",
    "file_name",
    "timestamp",
    "department",
})

DISALLOWED_FEATURE_COLUMNS: frozenset[str] = (
    FORBIDDEN_LABEL_COLUMNS | IDENTIFIER_METADATA_COLUMNS
)

DROP_COLUMNS = [
    "employee_id",
    "file_name",
    "timestamp",
    "department",
    "scenario",
    "is_anomaly",
]

FEATURE_SETS: tuple[str, ...] = (
    "baseline",
    "behavioral_emp",
    "behavioral_dept",
    "behavioral_full",
)

SENSITIVE_LEVELS = frozenset({"HIGH", "CRITICAL"})
EXFIL_ACTIONS = frozenset({"DOWNLOAD", "EXPORT", "SHARE"})

_NS_PER_HOUR = 3_600 * 1_000_000_000
_NS_24H = 24 * _NS_PER_HOUR
_NS_7D = 7 * 24 * _NS_PER_HOUR
_TWO_PI_OVER_24 = (2.0 * math.pi) / 24.0

CALENDAR_FEATURE_COLUMNS: list[str] = [
    "login_hour_sin",
    "login_hour_cos",
    "is_weekend",
    "log_files_accessed",
]

EMPLOYEE_FEATURE_COLUMNS: list[str] = [
    "emp_history_count",
    "emp_volume_z",
    "emp_volume_ratio",
    "emp_hour_diff",
    "emp_file_seen_before",
    "emp_file_freq",
    "emp_action_freq",
    "emp_location_freq",
    "emp_device_freq",
    "emp_sensitivity_freq",
    "emp_events_last_24h",
    "emp_files_last_24h",
    "emp_events_last_7d",
    "emp_files_last_7d",
    "emp_sensitive_exfil_last_7d",
]

DEPARTMENT_FEATURE_COLUMNS: list[str] = [
    "dept_history_count",
    "dept_volume_z",
    "dept_volume_ratio",
    "dept_hour_diff",
    "dept_file_seen_before",
    "dept_file_freq",
    "dept_action_freq",
    "dept_location_freq",
    "dept_device_freq",
    "dept_sensitivity_freq",
]


def assert_no_forbidden_columns(columns: Iterable[str]) -> None:
    """Raise ValueError if any label or raw identifier/metadata column is present."""
    col_set = set(columns)
    leaked = col_set & DISALLOWED_FEATURE_COLUMNS
    if leaked:
        raise ValueError(
            f"Forbidden columns detected in feature matrix: {sorted(leaked)}"
        )


def compute_dataset_fingerprint(source: Path | str | pd.DataFrame) -> str:
    """Compute a deterministic SHA-256 fingerprint for a dataset file or DataFrame."""
    hasher = hashlib.sha256()
    if isinstance(source, (Path, str)):
        path = Path(source)
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(65536), b""):
                hasher.update(chunk)
        return hasher.hexdigest()

    hasher.update(",".join(str(c) for c in source.columns).encode("utf-8"))
    hasher.update(b"\n")
    row_hashes = pd.util.hash_pandas_object(source, index=False).to_numpy(dtype=np.uint64)
    hasher.update(row_hashes.tobytes())
    return hasher.hexdigest()


def load_dataset(path: Path = ACCESS_LOG_PATH) -> pd.DataFrame:
    """Load access log dataset from CSV."""
    logger.info("Loading dataset from %s", path)

    if not path.exists():
        raise FileNotFoundError(
            f"Access-log dataset not found: {path}. "
            "Generate or provide datasets/access_logs.csv before running the anomaly pipeline."
        )

    df = pd.read_csv(path)

    missing_columns = REQUIRED_COLUMNS - set(df.columns)
    if missing_columns:
        raise ValueError(f"Missing required columns: {missing_columns}")

    logger.info(
        "Dataset loaded successfully | Rows=%d Columns=%d",
        len(df),
        len(df.columns),
    )

    return df


def prepare_features(df: pd.DataFrame) -> pd.DataFrame:
    """Convert raw access logs into the legacy baseline ML feature matrix.

    Removes identifiers, metadata, and labels, then applies one-hot encoding.
    """
    logger.info("Preparing baseline ML features...")

    features = df.copy()
    features = features.drop(columns=DROP_COLUMNS, errors="ignore")
    features = pd.get_dummies(features, columns=CATEGORICAL_FEATURES)
    assert_no_forbidden_columns(features.columns)

    logger.info(
        "Feature preparation complete | Features=%d",
        len(features.columns),
    )
    return features


@dataclass
class _EntityStats:
    """Online running statistics for one employee or department (no labels stored)."""

    count: int = 0
    vol_mean: float = 0.0
    vol_m2: float = 0.0
    hour_sin_sum: float = 0.0
    hour_cos_sum: float = 0.0
    file_counts: Counter = field(default_factory=Counter)
    action_counts: Counter = field(default_factory=Counter)
    location_counts: Counter = field(default_factory=Counter)
    device_counts: Counter = field(default_factory=Counter)
    sensitivity_counts: Counter = field(default_factory=Counter)
    window_24h: deque = field(default_factory=deque)
    files_24h_sum: float = 0.0
    window_7d: deque = field(default_factory=deque)
    files_7d_sum: float = 0.0
    sensitive_exfil_7d_sum: int = 0

    def prune_windows(self, ts_ns: int) -> None:
        cutoff_24h = ts_ns - _NS_24H
        while self.window_24h and self.window_24h[0][0] <= cutoff_24h:
            _, old_vol = self.window_24h.popleft()
            self.files_24h_sum -= old_vol

        cutoff_7d = ts_ns - _NS_7D
        while self.window_7d and self.window_7d[0][0] <= cutoff_7d:
            _, old_vol, old_exfil = self.window_7d.popleft()
            self.files_7d_sum -= old_vol
            self.sensitive_exfil_7d_sum -= old_exfil

    def volume_std(self) -> float:
        if self.count < 2:
            return 0.0
        variance = max(0.0, self.vol_m2 / (self.count - 1))
        return math.sqrt(variance)

    def hour_distance(self, hour: float) -> float:
        if self.count == 0:
            return 0.0
        if self.hour_sin_sum == 0.0 and self.hour_cos_sum == 0.0:
            return 0.0
        mean_angle = math.atan2(self.hour_sin_sum, self.hour_cos_sum)
        mean_hour = (mean_angle / _TWO_PI_OVER_24) % 24.0
        diff = abs(hour - mean_hour) % 24.0
        return min(diff, 24.0 - diff)

    def update(
        self,
        ts_ns: int,
        hour: float,
        volume: float,
        file_name: str,
        action: str,
        location: str,
        device: str,
        sensitivity: str,
        track_windows: bool,
    ) -> None:
        self.count += 1
        delta = volume - self.vol_mean
        self.vol_mean += delta / self.count
        delta2 = volume - self.vol_mean
        self.vol_m2 += delta * delta2

        angle = hour * _TWO_PI_OVER_24
        self.hour_sin_sum += math.sin(angle)
        self.hour_cos_sum += math.cos(angle)

        self.file_counts[file_name] += 1
        self.action_counts[action] += 1
        self.location_counts[location] += 1
        self.device_counts[device] += 1
        self.sensitivity_counts[sensitivity] += 1

        if track_windows:
            is_sens_exfil = (
                1 if (sensitivity in SENSITIVE_LEVELS and action in EXFIL_ACTIONS) else 0
            )
            self.window_24h.append((ts_ns, volume))
            self.files_24h_sum += volume
            self.window_7d.append((ts_ns, volume, is_sens_exfil))
            self.files_7d_sum += volume
            self.sensitive_exfil_7d_sum += is_sens_exfil


def compute_causal_behavioral_features(df: pd.DataFrame) -> pd.DataFrame:
    """Compute calendar, per-employee, and department features strictly from past events.

    For every event at timestamp ``t``, features are computed solely from events with
    timestamp strictly less than ``t`` (``prev.timestamp < t``). Same-second ties never
    inform each other, and neither ``scenario`` nor ``is_anomaly`` is ever accessed.

    Returns a numeric DataFrame aligned to ``df.index``.
    """
    if "timestamp" not in df.columns:
        raise ValueError("Column 'timestamp' is required to compute causal behavioral features.")

    n_rows = len(df)
    all_cols = CALENDAR_FEATURE_COLUMNS + EMPLOYEE_FEATURE_COLUMNS + DEPARTMENT_FEATURE_COLUMNS
    if n_rows == 0:
        return pd.DataFrame(columns=all_cols, index=df.index, dtype=float)

    timestamps = pd.to_datetime(df["timestamp"], errors="raise")
    ts_ns_arr = timestamps.dt.as_unit("ns").astype("int64").to_numpy()
    weekdays = timestamps.dt.dayofweek.to_numpy()

    hours = df["login_hour"].to_numpy(dtype=float) if "login_hour" in df.columns else timestamps.dt.hour.to_numpy(dtype=float)
    volumes = df["files_accessed"].to_numpy(dtype=float) if "files_accessed" in df.columns else np.zeros(n_rows, dtype=float)
    employees = df["employee_id"].astype(str).to_numpy()
    departments = (
        df["department"].astype(str).to_numpy()
        if "department" in df.columns
        else np.full(n_rows, "__unknown__", dtype=object)
    )
    file_names = df["file_name"].astype(str).to_numpy()
    actions = df["action"].astype(str).to_numpy()
    locations = df["location"].astype(str).to_numpy()
    devices = df["device"].astype(str).to_numpy()
    sensitivities = df["file_sensitivity"].astype(str).to_numpy()

    # Stable chronological order by exact timestamp.
    order = np.argsort(ts_ns_arr, kind="mergesort")

    out = np.zeros((n_rows, len(all_cols)), dtype=np.float64)

    emp_state: dict[str, _EntityStats] = {}
    dept_state: dict[str, _EntityStats] = {}

    pos = 0
    while pos < n_rows:
        curr_ts = int(ts_ns_arr[order[pos]])
        batch_end = pos + 1
        while batch_end < n_rows and int(ts_ns_arr[order[batch_end]]) == curr_ts:
            batch_end += 1

        # Pass 1: score every row at timestamp curr_ts using ONLY events strictly < curr_ts.
        for idx_pos in range(pos, batch_end):
            row_i = int(order[idx_pos])
            hour = float(hours[row_i])
            vol = float(volumes[row_i])
            emp_id = employees[row_i]
            dept_id = departments[row_i]
            fname = file_names[row_i]
            act = actions[row_i]
            loc = locations[row_i]
            dev = devices[row_i]
            sens = sensitivities[row_i]

            angle = hour * _TWO_PI_OVER_24
            hour_sin = math.sin(angle)
            hour_cos = math.cos(angle)
            is_weekend = 1.0 if int(weekdays[row_i]) >= 5 else 0.0
            log_vol = math.log1p(max(0.0, vol))

            e = emp_state.get(emp_id)
            if e is None or e.count == 0:
                emp_hist = 0.0
                emp_vol_z = 0.0
                emp_vol_ratio = 1.0
                emp_hour_diff = 0.0
                emp_file_seen = 0.0
                emp_file_freq = 0.0
                emp_act_freq = 0.0
                emp_loc_freq = 0.0
                emp_dev_freq = 0.0
                emp_sens_freq = 0.0
                emp_ev_24h = 0.0
                emp_fl_24h = 0.0
                emp_ev_7d = 0.0
                emp_fl_7d = 0.0
                emp_exfil_7d = 0.0
            else:
                e.prune_windows(curr_ts)
                inv_n = 1.0 / e.count
                emp_hist = math.log1p(e.count)
                emp_vol_z = (vol - e.vol_mean) / max(e.volume_std(), 1.0) if e.count >= 2 else 0.0
                emp_vol_ratio = vol / max(e.vol_mean, 1.0)
                emp_hour_diff = e.hour_distance(hour)
                f_cnt = e.file_counts.get(fname, 0)
                emp_file_seen = 1.0 if f_cnt > 0 else 0.0
                emp_file_freq = f_cnt * inv_n
                emp_act_freq = e.action_counts.get(act, 0) * inv_n
                emp_loc_freq = e.location_counts.get(loc, 0) * inv_n
                emp_dev_freq = e.device_counts.get(dev, 0) * inv_n
                emp_sens_freq = e.sensitivity_counts.get(sens, 0) * inv_n
                emp_ev_24h = float(len(e.window_24h))
                emp_fl_24h = max(0.0, e.files_24h_sum)
                emp_ev_7d = float(len(e.window_7d))
                emp_fl_7d = max(0.0, e.files_7d_sum)
                emp_exfil_7d = float(e.sensitive_exfil_7d_sum)

            d = dept_state.get(dept_id)
            if d is None or d.count == 0:
                dept_hist = 0.0
                dept_vol_z = 0.0
                dept_vol_ratio = 1.0
                dept_hour_diff = 0.0
                dept_file_seen = 0.0
                dept_file_freq = 0.0
                dept_act_freq = 0.0
                dept_loc_freq = 0.0
                dept_dev_freq = 0.0
                dept_sens_freq = 0.0
            else:
                inv_dn = 1.0 / d.count
                dept_hist = math.log1p(d.count)
                dept_vol_z = (vol - d.vol_mean) / max(d.volume_std(), 1.0) if d.count >= 2 else 0.0
                dept_vol_ratio = vol / max(d.vol_mean, 1.0)
                dept_hour_diff = d.hour_distance(hour)
                df_cnt = d.file_counts.get(fname, 0)
                dept_file_seen = 1.0 if df_cnt > 0 else 0.0
                dept_file_freq = df_cnt * inv_dn
                dept_act_freq = d.action_counts.get(act, 0) * inv_dn
                dept_loc_freq = d.location_counts.get(loc, 0) * inv_dn
                dept_dev_freq = d.device_counts.get(dev, 0) * inv_dn
                dept_sens_freq = d.sensitivity_counts.get(sens, 0) * inv_dn

            out[row_i] = (
                hour_sin,
                hour_cos,
                is_weekend,
                log_vol,
                emp_hist,
                emp_vol_z,
                emp_vol_ratio,
                emp_hour_diff,
                emp_file_seen,
                emp_file_freq,
                emp_act_freq,
                emp_loc_freq,
                emp_dev_freq,
                emp_sens_freq,
                emp_ev_24h,
                emp_fl_24h,
                emp_ev_7d,
                emp_fl_7d,
                emp_exfil_7d,
                dept_hist,
                dept_vol_z,
                dept_vol_ratio,
                dept_hour_diff,
                dept_file_seen,
                dept_file_freq,
                dept_act_freq,
                dept_loc_freq,
                dept_dev_freq,
                dept_sens_freq,
            )

        # Pass 2: update running state AFTER all rows at curr_ts have been featurized.
        for idx_pos in range(pos, batch_end):
            row_i = int(order[idx_pos])
            emp_id = employees[row_i]
            dept_id = departments[row_i]
            hour = float(hours[row_i])
            vol = float(volumes[row_i])
            fname = file_names[row_i]
            act = actions[row_i]
            loc = locations[row_i]
            dev = devices[row_i]
            sens = sensitivities[row_i]

            e = emp_state.get(emp_id)
            if e is None:
                e = _EntityStats()
                emp_state[emp_id] = e
            e.update(curr_ts, hour, vol, fname, act, loc, dev, sens, track_windows=True)

            d = dept_state.get(dept_id)
            if d is None:
                d = _EntityStats()
                dept_state[dept_id] = d
            d.update(curr_ts, hour, vol, fname, act, loc, dev, sens, track_windows=False)

        pos = batch_end

    result = pd.DataFrame(out, columns=all_cols, index=df.index)
    assert_no_forbidden_columns(result.columns)
    return result


def build_features(
    df: pd.DataFrame,
    feature_set: str = "behavioral_full",
    reference_columns: list[str] | None = None,
    causal_cache: pd.DataFrame | None = None,
) -> pd.DataFrame:
    """Build a named ML feature matrix guaranteed free of labels and raw identifiers.

    Supported feature sets:
        - ``baseline``: legacy raw ``login_hour``, ``files_accessed``, and one-hot categoricals.
        - ``behavioral_emp``: baseline + calendar/log transforms + past-only per-employee features.
        - ``behavioral_dept``: baseline + calendar/log transforms + past-only department features.
        - ``behavioral_full``: baseline + calendar/log transforms + past-only employee and department features.
    """
    if feature_set not in FEATURE_SETS:
        raise ValueError(
            f"Unknown feature_set={feature_set!r}. Expected one of {FEATURE_SETS}."
        )

    base = prepare_features(df).astype(float)

    if feature_set == "baseline":
        result = base
    else:
        causal = causal_cache if causal_cache is not None else compute_causal_behavioral_features(df)
        parts = [base, causal[CALENDAR_FEATURE_COLUMNS]]
        if feature_set in ("behavioral_emp", "behavioral_full"):
            parts.append(causal[EMPLOYEE_FEATURE_COLUMNS])
        if feature_set in ("behavioral_dept", "behavioral_full"):
            parts.append(causal[DEPARTMENT_FEATURE_COLUMNS])
        result = pd.concat(parts, axis=1)

    if reference_columns is not None:
        result = result.reindex(columns=list(reference_columns), fill_value=0.0)

    assert_no_forbidden_columns(result.columns)
    return result
