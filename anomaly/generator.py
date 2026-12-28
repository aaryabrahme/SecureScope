from __future__ import annotations

import calendar
import math
import random
from dataclasses import dataclass
from datetime import date, timedelta
from pathlib import Path

import pandas as pd

from config import (
    ACCESS_LOG_PATH,
    SAMPLE_DATA_DIR,
    TRAIN_SPLIT_RATIO,
    VAL_SPLIT_RATIO,
)
from scanner.scanner import FileScanner


# ==============================
# Dataset Configuration
# ==============================

DEFAULT_NUM_EMPLOYEES = 100
DEFAULT_DAYS = 90
DEFAULT_START_DATE = date(2026, 10, 1)
DEFAULT_SEED = 42
DEFAULT_ANOMALY_RATE = 0.01

OUTPUT_COLUMNS = [
    "timestamp",
    "employee_id",
    "department",
    "login_hour",
    "file_name",
    "file_sensitivity",
    "action",
    "location",
    "device",
    "files_accessed",
    "scenario",
    "is_anomaly",
]

SAMPLE_FILE_SENSITIVITY = {
    "salary.txt": "CRITICAL",
    "secrets.txt": "CRITICAL",
    "HR/passwords.txt": "CRITICAL",
    "HR/employee_offer.docx": "HIGH",
    "employees.csv": "HIGH",
    "report.pdf": "LOW",
}

DEFAULT_FILE_SENSITIVITY = "MEDIUM"

ACTIONS = [
    "READ",
    "WRITE",
    "DOWNLOAD",
    "DELETE",
    "UPLOAD",
    "EXPORT",
    "SHARE",
]

LOCATIONS = [
    "Office",
    "Remote",
    "VPN",
]

DEVICES = [
    "Managed",
    "Personal",
]

# Fixed department distribution for 100 employees (scaled proportionally otherwise).
DEPARTMENT_QUOTAS: dict[str, int] = {
    "Engineering": 30,
    "Sales": 20,
    "Operations": 20,
    "Finance": 12,
    "HR": 10,
    "IT": 8,
}

# Department-scoped normal file access mapped strictly to sample_data relative paths.
DEPARTMENT_FILES: dict[str, list[str]] = {
    "HR": ["HR/employee_offer.docx", "employees.csv", "salary.txt", "report.pdf"],
    "Finance": ["salary.txt", "employees.csv", "report.pdf"],
    "Engineering": ["secrets.txt", "report.pdf"],
    "Sales": ["report.pdf"],
    "Operations": ["report.pdf", "employees.csv"],
    "IT": ["secrets.txt", "HR/passwords.txt", "report.pdf"],
}

DEPARTMENT_ACTION_WEIGHTS: dict[str, list[float]] = {
    # READ, WRITE, DOWNLOAD, DELETE, UPLOAD, EXPORT, SHARE
    "Engineering": [40, 32, 7, 3, 12, 3, 3],
    "Sales": [52, 18, 12, 2, 4, 5, 7],
    "Operations": [54, 22, 8, 3, 5, 4, 4],
    "Finance": [50, 20, 10, 2, 3, 11, 4],
    "HR": [52, 22, 8, 2, 5, 6, 5],
    "IT": [46, 20, 10, 5, 7, 8, 4],
}

BENIGN_UNUSUAL_SCENARIOS = (
    "month_end_rush",
    "admin_backup",
    "after_hours_oncall",
)

ANOMALY_SCENARIOS = (
    "slow_exfiltration",
    "out_of_department_access",
    "bulk_exfiltration",
    "habit_shift_access",
)

SHIFT_ARCHETYPES: list[tuple[int, int]] = [
    (7, 15),   # Early bird
    (8, 16),   # Early standard
    (9, 17),   # Standard
    (10, 18),  # Late starter
    (10, 19),  # Extended late
]

LOCATION_ARCHETYPES: dict[str, list[float]] = {
    "onsite": [85, 10, 5],
    "hybrid": [50, 40, 10],
    "remote": [15, 70, 15],
    "it_vpn": [28, 30, 42],
}


@dataclass(frozen=True)
class EmployeeProfile:
    employee_id: str
    department: str
    shift_start_hour: int
    shift_end_hour: int
    preferred_hour_mean: float
    preferred_hour_std: float
    location_weights: tuple[float, float, float]
    personal_device_prob: float
    action_weights: tuple[float, ...]
    base_daily_events: float
    base_volume_mean: float
    base_volume_std: float
    weekend_work_prob: float
    allowed_files: tuple[tuple[str, str], ...]


# ==============================
# File Discovery & Date Helpers
# ==============================

def discover_sample_files(sample_dir: Path = SAMPLE_DATA_DIR) -> list[tuple[str, str]]:
    """Discover supported sample_data files as (relative_posix_path, sensitivity)."""
    resolved_root = sample_dir.resolve()
    discovered = FileScanner(resolved_root).discover_files()
    if not discovered:
        raise FileNotFoundError(
            f"No supported files found under sample data directory: {sample_dir}"
        )

    files: list[tuple[str, str]] = []
    for file_path in discovered:
        rel_path = file_path.resolve().relative_to(resolved_root).as_posix()
        sensitivity = SAMPLE_FILE_SENSITIVITY.get(rel_path, DEFAULT_FILE_SENSITIVITY)
        files.append((rel_path, sensitivity))
    return files


def last_business_days_of_months(
    start_date: date,
    end_date: date,
    count: int = 3,
) -> set[date]:
    """Return the last `count` weekdays of every calendar month in [start_date, end_date]."""
    rush_days: set[date] = set()
    year, month = start_date.year, start_date.month

    while (year, month) <= (end_date.year, end_date.month):
        last_day = calendar.monthrange(year, month)[1]
        found: list[date] = []
        day = last_day
        while day >= 1 and len(found) < count:
            candidate = date(year, month, day)
            if candidate.weekday() < 5:
                found.append(candidate)
            day -= 1
        for candidate in found:
            if start_date <= candidate <= end_date:
                rush_days.add(candidate)

        if month == 12:
            year += 1
            month = 1
        else:
            month += 1

    return rush_days


def _poisson_sample(lam: float, rng: random.Random) -> int:
    """Knuth algorithm for sampling a Poisson integer count."""
    if lam <= 0:
        return 0
    limit = math.exp(-lam)
    k = 0
    product = 1.0
    while product > limit:
        k += 1
        product *= rng.random()
    return k - 1


def _format_timestamp(event_date: date, hour: int, rng: random.Random) -> tuple[str, int]:
    """Build an ISO-like timestamp string and its matching login_hour (0-23)."""
    clamped_hour = max(0, min(23, int(hour)))
    minute = rng.randint(0, 59)
    second = rng.randint(0, 59)
    ts = f"{event_date.isoformat()} {clamped_hour:02d}:{minute:02d}:{second:02d}"
    return ts, clamped_hour


def _build_department_assignments(
    num_employees: int,
    rng: random.Random,
) -> list[str]:
    """Assign departments deterministically to employees matching DEPARTMENT_QUOTAS."""
    if num_employees <= 0:
        raise ValueError("num_employees must be positive.")

    total_quota = sum(DEPARTMENT_QUOTAS.values())
    if num_employees == total_quota:
        departments = [
            dept
            for dept, count in DEPARTMENT_QUOTAS.items()
            for _ in range(count)
        ]
    else:
        raw_shares = {
            dept: (count / total_quota) * num_employees
            for dept, count in DEPARTMENT_QUOTAS.items()
        }
        counts = {dept: int(math.floor(share)) for dept, share in raw_shares.items()}
        remainder = num_employees - sum(counts.values())
        by_fraction = sorted(
            DEPARTMENT_QUOTAS.keys(),
            key=lambda dept: raw_shares[dept] - counts[dept],
            reverse=True,
        )
        for dept in by_fraction[:remainder]:
            counts[dept] += 1
        departments = [
            dept
            for dept, count in counts.items()
            for _ in range(count)
        ]

    rng.shuffle(departments)
    return departments


def _resolve_department_files(
    files: list[tuple[str, str]],
) -> dict[str, tuple[tuple[str, str], ...]]:
    """Map departments to discovered sample_data files with fallback for unknown paths."""
    by_path = {rel_path: (rel_path, sensitivity) for rel_path, sensitivity in files}
    known_mapped = {
        path for dept_paths in DEPARTMENT_FILES.values() for path in dept_paths
    }
    unmapped_files = [
        item for item in files if item[0] not in known_mapped
    ]

    resolved: dict[str, tuple[tuple[str, str], ...]] = {}
    for dept, dept_paths in DEPARTMENT_FILES.items():
        allowed = [by_path[path] for path in dept_paths if path in by_path]
        allowed.extend(unmapped_files)
        if not allowed:
            allowed = list(files)
        resolved[dept] = tuple(allowed)
    return resolved


def build_employee_profiles(
    files: list[tuple[str, str]],
    num_employees: int = DEFAULT_NUM_EMPLOYEES,
    rng: random.Random | None = None,
) -> list[EmployeeProfile]:
    """Create persistent per-employee department and behavioural habit profiles."""
    if rng is None:
        rng = random.Random(DEFAULT_SEED)

    departments = _build_department_assignments(num_employees, rng)
    dept_files = _resolve_department_files(files)
    pad_width = max(3, len(str(num_employees)))

    profiles: list[EmployeeProfile] = []
    for idx, department in enumerate(departments, start=1):
        employee_id = f"EMP{str(idx).zfill(pad_width)}"
        shift_start, shift_end = rng.choice(SHIFT_ARCHETYPES)
        preferred_mean = rng.uniform(shift_start + 1.0, shift_end - 1.0)
        preferred_std = rng.uniform(1.1, 2.2)

        if department == "IT":
            loc_base = LOCATION_ARCHETYPES["it_vpn"]
        else:
            archetype = rng.choices(
                ["onsite", "hybrid", "remote"],
                weights=[45, 38, 17],
            )[0]
            loc_base = LOCATION_ARCHETYPES[archetype]

        loc_weights = tuple(
            max(1.0, weight + rng.uniform(-4.0, 4.0))
            for weight in loc_base
        )

        personal_device_prob = round(rng.uniform(0.02, 0.22), 3)
        action_base = DEPARTMENT_ACTION_WEIGHTS[department]
        action_weights = tuple(
            max(1.0, weight * rng.uniform(0.75, 1.25))
            for weight in action_base
        )

        # Target ~2.95 weekday events/employee so 100 employees x 90 days ≈ 20,000 rows.
        base_daily_events = rng.uniform(2.2, 3.7)
        base_volume_mean = rng.uniform(5.0, 16.0)
        base_volume_std = rng.uniform(2.0, 5.0)

        if department in {"IT", "Finance", "Operations"}:
            weekend_prob = rng.uniform(0.03, 0.09)
        else:
            weekend_prob = rng.uniform(0.008, 0.035)

        profiles.append(
            EmployeeProfile(
                employee_id=employee_id,
                department=department,
                shift_start_hour=shift_start,
                shift_end_hour=shift_end,
                preferred_hour_mean=preferred_mean,
                preferred_hour_std=preferred_std,
                location_weights=(loc_weights[0], loc_weights[1], loc_weights[2]),
                personal_device_prob=personal_device_prob,
                action_weights=action_weights,
                base_daily_events=base_daily_events,
                base_volume_mean=base_volume_mean,
                base_volume_std=base_volume_std,
                weekend_work_prob=weekend_prob,
                allowed_files=dept_files[department],
            )
        )

    return profiles


# ==============================
# Event Builders
# ==============================

def _make_event(
    *,
    event_date: date,
    hour: int,
    profile: EmployeeProfile,
    file_item: tuple[str, str],
    action: str,
    location: str,
    device: str,
    files_accessed: int,
    scenario: str,
    is_anomaly: int,
    rng: random.Random,
) -> dict:
    timestamp, login_hour = _format_timestamp(event_date, hour, rng)
    file_name, file_sensitivity = file_item
    return {
        "timestamp": timestamp,
        "employee_id": profile.employee_id,
        "department": profile.department,
        "login_hour": login_hour,
        "file_name": file_name,
        "file_sensitivity": file_sensitivity,
        "action": action,
        "location": location,
        "device": device,
        "files_accessed": int(max(1, files_accessed)),
        "scenario": scenario,
        "is_anomaly": int(is_anomaly),
    }


def _sample_normal_hour(profile: EmployeeProfile, rng: random.Random) -> int:
    hour = round(rng.gauss(profile.preferred_hour_mean, profile.preferred_hour_std))
    return max(profile.shift_start_hour, min(profile.shift_end_hour, hour))


def _sample_normal_volume(profile: EmployeeProfile, rng: random.Random) -> int:
    volume = round(rng.gauss(profile.base_volume_mean, profile.base_volume_std))
    return max(1, min(35, volume))


def generate_normal_event(
    profile: EmployeeProfile,
    event_date: date,
    rng: random.Random,
) -> dict:
    """Routine activity adhering to an employee's department and personal habits."""
    file_item = rng.choice(profile.allowed_files)
    hour = _sample_normal_hour(profile, rng)
    action = rng.choices(ACTIONS, weights=profile.action_weights)[0]
    location = rng.choices(LOCATIONS, weights=profile.location_weights)[0]
    device = "Personal" if rng.random() < profile.personal_device_prob else "Managed"
    volume = _sample_normal_volume(profile, rng)

    return _make_event(
        event_date=event_date,
        hour=hour,
        profile=profile,
        file_item=file_item,
        action=action,
        location=location,
        device=device,
        files_accessed=volume,
        scenario="normal",
        is_anomaly=0,
        rng=rng,
    )


def generate_month_end_rush_event(
    profile: EmployeeProfile,
    event_date: date,
    rng: random.Random,
) -> dict:
    """Harmless unusual: busy end-of-month close with late hours and elevated volume."""
    file_item = rng.choice(profile.allowed_files)
    hour = rng.randint(17, 22)
    action = rng.choices(
        ACTIONS,
        weights=[22, 24, 18, 1, 3, 27, 5],
    )[0]
    location = rng.choices(LOCATIONS, weights=[45, 35, 20])[0]
    device = "Personal" if rng.random() < 0.08 else "Managed"
    volume = rng.randint(35, 95)

    return _make_event(
        event_date=event_date,
        hour=hour,
        profile=profile,
        file_item=file_item,
        action=action,
        location=location,
        device=device,
        files_accessed=volume,
        scenario="month_end_rush",
        is_anomaly=0,
        rng=rng,
    )


def generate_admin_backup_event(
    profile: EmployeeProfile,
    event_date: date,
    all_files: list[tuple[str, str]],
    rng: random.Random,
) -> dict:
    """Harmless unusual: scheduled overnight IT backup across all files over VPN."""
    file_item = rng.choice(all_files)
    hour = rng.randint(1, 4)
    action = rng.choices(["READ", "EXPORT", "DOWNLOAD"], weights=[35, 45, 20])[0]
    volume = rng.randint(120, 320)

    return _make_event(
        event_date=event_date,
        hour=hour,
        profile=profile,
        file_item=file_item,
        action=action,
        location="VPN",
        device="Managed",
        files_accessed=volume,
        scenario="admin_backup",
        is_anomaly=0,
        rng=rng,
    )


def generate_oncall_event(
    profile: EmployeeProfile,
    event_date: date,
    rng: random.Random,
) -> dict:
    """Harmless unusual: brief after-hours on-call check on department files."""
    file_item = rng.choice(profile.allowed_files)
    hour = rng.choice([5, 6, 7, 20, 21, 22, 23])
    action = rng.choices(["READ", "WRITE", "DOWNLOAD"], weights=[68, 26, 6])[0]
    location = rng.choices(["VPN", "Remote"], weights=[70, 30])[0]
    volume = rng.randint(1, 12)

    return _make_event(
        event_date=event_date,
        hour=hour,
        profile=profile,
        file_item=file_item,
        action=action,
        location=location,
        device="Managed",
        files_accessed=volume,
        scenario="after_hours_oncall",
        is_anomaly=0,
        rng=rng,
    )


def _sensitive_files(files: list[tuple[str, str]]) -> list[tuple[str, str]]:
    sensitive = [item for item in files if item[1] in {"HIGH", "CRITICAL"}]
    return sensitive or list(files)


def _out_of_department_files(
    profile: EmployeeProfile,
    all_files: list[tuple[str, str]],
) -> list[tuple[str, str]]:
    allowed_paths = {item[0] for item in profile.allowed_files}
    outside = [item for item in all_files if item[0] not in allowed_paths]
    outside_sensitive = [item for item in outside if item[1] in {"HIGH", "CRITICAL"}]
    if outside_sensitive:
        return outside_sensitive
    if outside:
        return outside
    return _sensitive_files(all_files)


def generate_slow_exfiltration_event(
    profile: EmployeeProfile,
    event_date: date,
    all_files: list[tuple[str, str]],
    rng: random.Random,
) -> dict:
    """Subtle attack: low-and-slow multi-day data theft staying below >100 volume rule."""
    sensitive_allowed = [item for item in profile.allowed_files if item[1] in {"HIGH", "CRITICAL"}]
    file_item = rng.choice(sensitive_allowed or _sensitive_files(all_files))
    # Slightly nudged towards the edge of normal shift hours.
    if rng.random() < 0.65:
        hour = _sample_normal_hour(profile, rng)
    else:
        hour = rng.choice([
            max(0, profile.shift_start_hour - 1),
            min(23, profile.shift_end_hour + 1),
            min(23, profile.shift_end_hour + 2),
        ])
    action = rng.choices(["DOWNLOAD", "EXPORT", "SHARE"], weights=[45, 35, 20])[0]
    location = rng.choices(["Remote", "VPN", "Office"], weights=[45, 35, 20])[0]
    device = rng.choices(["Managed", "Personal"], weights=[60, 40])[0]
    volume = rng.randint(18, 55)

    return _make_event(
        event_date=event_date,
        hour=hour,
        profile=profile,
        file_item=file_item,
        action=action,
        location=location,
        device=device,
        files_accessed=volume,
        scenario="slow_exfiltration",
        is_anomaly=1,
        rng=rng,
    )


def generate_out_of_department_event(
    profile: EmployeeProfile,
    event_date: date,
    all_files: list[tuple[str, str]],
    rng: random.Random,
) -> dict:
    """Subtle attack: employee quietly accessing sensitive files outside their department."""
    file_item = rng.choice(_out_of_department_files(profile, all_files))
    hour = _sample_normal_hour(profile, rng)
    action = rng.choices(["READ", "DOWNLOAD", "EXPORT", "SHARE"], weights=[35, 35, 20, 10])[0]
    location = rng.choices(LOCATIONS, weights=profile.location_weights)[0]
    device = "Personal" if rng.random() < max(profile.personal_device_prob, 0.15) else "Managed"
    volume = rng.randint(3, 25)

    return _make_event(
        event_date=event_date,
        hour=hour,
        profile=profile,
        file_item=file_item,
        action=action,
        location=location,
        device=device,
        files_accessed=volume,
        scenario="out_of_department_access",
        is_anomaly=1,
        rng=rng,
    )


def generate_bulk_exfiltration_event(
    profile: EmployeeProfile,
    event_date: date,
    all_files: list[tuple[str, str]],
    rng: random.Random,
) -> dict:
    """Classic insider attack: after-hours high-volume extraction over VPN/personal device."""
    file_item = rng.choice(_sensitive_files(all_files))
    hour = rng.randint(0, 5)
    action = rng.choices(["DOWNLOAD", "EXPORT", "SHARE"], weights=[65, 25, 10])[0]
    location = rng.choices(["VPN", "Remote"], weights=[80, 20])[0]
    device = rng.choices(["Personal", "Managed"], weights=[80, 20])[0]
    volume = rng.randint(150, 450)

    return _make_event(
        event_date=event_date,
        hour=hour,
        profile=profile,
        file_item=file_item,
        action=action,
        location=location,
        device=device,
        files_accessed=volume,
        scenario="bulk_exfiltration",
        is_anomaly=1,
        rng=rng,
    )


def generate_habit_shift_event(
    profile: EmployeeProfile,
    event_date: date,
    all_files: list[tuple[str, str]],
    rng: random.Random,
) -> dict:
    """Subtle takeover/habit shift: sudden off-hours VPN/personal access by daytime user."""
    file_item = rng.choice(_sensitive_files(all_files))
    hour = rng.choice([0, 1, 2, 3, 4, 5, 22, 23])
    action = rng.choices(["READ", "DOWNLOAD", "EXPORT"], weights=[35, 45, 20])[0]
    location = rng.choices(["VPN", "Remote"], weights=[65, 35])[0]
    volume = rng.randint(15, 60)

    return _make_event(
        event_date=event_date,
        hour=hour,
        profile=profile,
        file_item=file_item,
        action=action,
        location=location,
        device="Personal",
        files_accessed=volume,
        scenario="habit_shift_access",
        is_anomaly=1,
        rng=rng,
    )


# ==============================
# Dataset Assembly
# ==============================

def _allocate_anomaly_counts(total_anomalies: int) -> dict[str, int]:
    """Split anomaly budget across subtle and classic attack scenarios."""
    if total_anomalies <= 0:
        return {name: 0 for name in ANOMALY_SCENARIOS}

    weights = {
        "slow_exfiltration": 0.40,
        "out_of_department_access": 0.35,
        "bulk_exfiltration": 0.15,
        "habit_shift_access": 0.10,
    }
    raw = {name: total_anomalies * weight for name, weight in weights.items()}
    counts = {name: int(math.floor(val)) for name, val in raw.items()}
    remainder = total_anomalies - sum(counts.values())
    order = sorted(ANOMALY_SCENARIOS, key=lambda name: raw[name] - counts[name], reverse=True)
    for name in order[:remainder]:
        counts[name] += 1
    return counts


def _generate_anomaly_events(
    anomaly_count: int,
    profiles: list[EmployeeProfile],
    all_dates: list[date],
    all_files: list[tuple[str, str]],
    rng: random.Random,
) -> list[dict]:
    if anomaly_count <= 0:
        return []

    counts = _allocate_anomaly_counts(anomaly_count)
    events: list[dict] = []

    non_it_profiles = [p for p in profiles if p.department != "IT"] or profiles
    sensitive_holders = [
        p for p in non_it_profiles
        if any(item[1] in {"HIGH", "CRITICAL"} for item in p.allowed_files)
    ] or profiles
    out_of_dept_candidates = [
        p for p in non_it_profiles
        if len(p.allowed_files) < len(all_files)
    ] or non_it_profiles
    onsite_daytime_candidates = [
        p for p in non_it_profiles
        if p.location_weights[0] >= 40 and p.personal_device_prob <= 0.18
    ] or non_it_profiles

    # Slow exfiltration: concentrated across 4-6 compromised employees over multi-day windows.
    # Place campaigns across train, validation, and test periods with no campaign crossing a split boundary.
    slow_total = counts["slow_exfiltration"]
    if slow_total > 0:
        train_end = int(math.floor(len(all_dates) * TRAIN_SPLIT_RATIO))
        val_end = int(math.floor(len(all_dates) * (TRAIN_SPLIT_RATIO + VAL_SPLIT_RATIO)))
        split_periods = [
            period
            for period in (
                all_dates[:train_end],
                all_dates[train_end:val_end],
                all_dates[val_end:],
            )
            if period
        ]
        if not split_periods:
            split_periods = [all_dates]

        num_culprits = min(len(sensitive_holders), max(1, min(6, round(slow_total / 14))))
        culprits = rng.sample(sensitive_holders, k=num_culprits)
        culprit_windows: list[tuple[EmployeeProfile, list[date]]] = []
        target_window_len = max(10, min(21, len(all_dates) // 4))
        for idx, culprit in enumerate(culprits):
            period = split_periods[idx % len(split_periods)]
            window_len = min(len(period), target_window_len)
            start_idx = rng.randint(0, max(0, len(period) - window_len))
            culprit_windows.append((culprit, period[start_idx : start_idx + window_len]))
        for idx in range(slow_total):
            culprit, window = culprit_windows[idx % len(culprit_windows)]
            events.append(
                generate_slow_exfiltration_event(culprit, rng.choice(window), all_files, rng)
            )

    # Out-of-department access: a focused subset of non-IT employees probing restricted files.
    ood_total = counts["out_of_department_access"]
    if ood_total > 0:
        num_actors = min(len(out_of_dept_candidates), max(1, min(10, round(ood_total / 7))))
        actors = rng.sample(out_of_dept_candidates, k=num_actors)
        for idx in range(ood_total):
            actor = actors[idx % len(actors)]
            events.append(
                generate_out_of_department_event(actor, rng.choice(all_dates), all_files, rng)
            )

    # Bulk exfiltration: classic high-volume off-hours incidents.
    for _ in range(counts["bulk_exfiltration"]):
        events.append(
            generate_bulk_exfiltration_event(rng.choice(profiles), rng.choice(all_dates), all_files, rng)
        )

    # Habit-shift access: daytime office/managed employees suddenly active off-hours on VPN/personal.
    for _ in range(counts["habit_shift_access"]):
        events.append(
            generate_habit_shift_event(
                rng.choice(onsite_daytime_candidates),
                rng.choice(all_dates),
                all_files,
                rng,
            )
        )

    return events


def _generate_full_simulation(
    profiles: list[EmployeeProfile],
    all_dates: list[date],
    all_files: list[tuple[str, str]],
    anomaly_rate: float,
    rng: random.Random,
) -> list[dict]:
    start_date, end_date = all_dates[0], all_dates[-1]
    rush_days = last_business_days_of_months(start_date, end_date, count=3)
    rush_departments = {"Finance", "HR", "Sales", "Operations"}
    oncall_departments = {"IT", "Engineering", "Operations"}
    it_profiles = [p for p in profiles if p.department == "IT"] or profiles

    events: list[dict] = []

    for current_date in all_dates:
        is_weekend = current_date.weekday() >= 5
        is_rush_day = current_date in rush_days

        # Scheduled nightly IT admin backups (harmless unusual).
        if it_profiles:
            backup_jobs = 1 if rng.random() < 0.7 else 2
            for _ in range(backup_jobs):
                events.append(
                    generate_admin_backup_event(
                        rng.choice(it_profiles),
                        current_date,
                        all_files,
                        rng,
                    )
                )

        for profile in profiles:
            if not is_weekend:
                count = max(1, _poisson_sample(profile.base_daily_events, rng))
                for _ in range(count):
                    events.append(generate_normal_event(profile, current_date, rng))

                if is_rush_day and profile.department in rush_departments and rng.random() < 0.55:
                    events.append(generate_month_end_rush_event(profile, current_date, rng))

                if profile.department in oncall_departments and rng.random() < 0.014:
                    events.append(generate_oncall_event(profile, current_date, rng))
            else:
                if rng.random() < profile.weekend_work_prob:
                    if profile.department in oncall_departments and rng.random() < 0.35:
                        events.append(generate_oncall_event(profile, current_date, rng))
                    else:
                        events.append(generate_normal_event(profile, current_date, rng))

    if anomaly_rate > 0:
        benign_count = len(events)
        anomaly_count = max(1, round(benign_count * anomaly_rate / (1.0 - anomaly_rate)))
        events.extend(
            _generate_anomaly_events(anomaly_count, profiles, all_dates, all_files, rng)
        )

    return events


def _generate_fixed_count(
    total_events: int,
    profiles: list[EmployeeProfile],
    all_dates: list[date],
    all_files: list[tuple[str, str]],
    anomaly_rate: float,
    rng: random.Random,
) -> list[dict]:
    if total_events <= 0:
        return []

    if anomaly_rate <= 0:
        anomaly_count = 0
    elif total_events >= 50:
        anomaly_count = max(1, round(total_events * anomaly_rate))
    else:
        anomaly_count = round(total_events * anomaly_rate)
    anomaly_count = min(anomaly_count, total_events)
    benign_count = total_events - anomaly_count

    rush_days = sorted(last_business_days_of_months(all_dates[0], all_dates[-1], count=3)) or all_dates
    rush_profiles = [p for p in profiles if p.department in {"Finance", "HR", "Sales", "Operations"}] or profiles
    it_profiles = [p for p in profiles if p.department == "IT"] or profiles
    oncall_profiles = [p for p in profiles if p.department in {"IT", "Engineering", "Operations"}] or profiles

    events: list[dict] = []

    unusual_target = min(benign_count, max(0, round(benign_count * 0.03)))
    normal_target = benign_count - unusual_target

    for _ in range(normal_target):
        events.append(generate_normal_event(rng.choice(profiles), rng.choice(all_dates), rng))

    for idx in range(unusual_target):
        kind = BENIGN_UNUSUAL_SCENARIOS[idx % len(BENIGN_UNUSUAL_SCENARIOS)]
        if kind == "month_end_rush":
            events.append(generate_month_end_rush_event(rng.choice(rush_profiles), rng.choice(rush_days), rng))
        elif kind == "admin_backup":
            events.append(generate_admin_backup_event(rng.choice(it_profiles), rng.choice(all_dates), all_files, rng))
        else:
            events.append(generate_oncall_event(rng.choice(oncall_profiles), rng.choice(all_dates), rng))

    events.extend(_generate_anomaly_events(anomaly_count, profiles, all_dates, all_files, rng))
    return events


def generate_dataset(
    total_events: int | None = None,
    seed: int = DEFAULT_SEED,
    sample_dir: Path = SAMPLE_DATA_DIR,
    num_employees: int = DEFAULT_NUM_EMPLOYEES,
    days: int = DEFAULT_DAYS,
    start_date: date = DEFAULT_START_DATE,
    anomaly_rate: float = DEFAULT_ANOMALY_RATE,
) -> pd.DataFrame:
    """Generate a deterministic access-log dataset with departments, habits, and scenarios.

    When `total_events` is None, simulates `num_employees` employees across `days`
    calendar days (~20,000 events with default settings). Pass `total_events` to
    generate an exact number of rows (used by lightweight tests).
    """
    if days <= 0:
        raise ValueError("days must be positive.")
    if not (0.0 <= anomaly_rate < 1.0):
        raise ValueError("anomaly_rate must be in [0.0, 1.0).")

    rng = random.Random(seed)
    files = discover_sample_files(sample_dir)
    profiles = build_employee_profiles(files, num_employees=num_employees, rng=rng)
    all_dates = [start_date + timedelta(days=offset) for offset in range(days)]

    if total_events is None:
        events = _generate_full_simulation(profiles, all_dates, files, anomaly_rate, rng)
    else:
        events = _generate_fixed_count(total_events, profiles, all_dates, files, anomaly_rate, rng)

    df = pd.DataFrame(events, columns=OUTPUT_COLUMNS)
    if not df.empty:
        df = df.sort_values(by=["timestamp", "employee_id"], kind="mergesort").reset_index(drop=True)
    return df


# ==============================
# Dataset Export
# ==============================

def save_dataset(df: pd.DataFrame, output_path: Path = ACCESS_LOG_PATH) -> Path:
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(output_path, index=False)
    return output_path


# ==============================
# CLI Entrypoint
# ==============================

if __name__ == "__main__":
    dataset = generate_dataset()
    path = save_dataset(dataset)
    file_size = path.stat().st_size

    print(dataset.head())
    print()
    print(f"Dataset saved to: {path} ({file_size:,} bytes / {file_size / (1024 * 1024):.2f} MB)")
    print(f"Total events: {len(dataset):,}")
    print(f"Unique employees: {dataset['employee_id'].nunique()}")
    print(f"Date range: {dataset['timestamp'].min()} -> {dataset['timestamp'].max()}")
    print()
    print("Scenario Distribution:")
    print(dataset["scenario"].value_counts().to_string())
    print()
    print("Class Distribution:")
    print(dataset["is_anomaly"].value_counts().to_string())
    anomaly_pct = (dataset["is_anomaly"].mean() * 100) if len(dataset) else 0.0
    print(f"Anomaly rate: {anomaly_pct:.2f}%")
