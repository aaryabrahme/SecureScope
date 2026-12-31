"""Strict allowlisted Pydantic schemas for the SecureScope API."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

Severity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]
AlertSource = Literal["scanner", "insider_risk"]
DataOrigin = Literal["seeded_report", "live_scan"]


class ScanRequest(BaseModel):
    """Empty request model that rejects arbitrary paths or unexpected fields."""

    model_config = ConfigDict(extra="forbid")


class ExplainRequest(BaseModel):
    """Empty request model for explaining a single alert by ID."""

    model_config = ConfigDict(extra="forbid")


class HealthResponse(BaseModel):
    status: Literal["ok", "error"]
    database: Literal["ok", "error"]
    service: str = "securescope-api"


class FindingResponse(BaseModel):
    type: str
    value: str
    risk: str
    reason: str | None = None
    entropy: float | None = None


class AlertResponse(BaseModel):
    id: int
    source: AlertSource
    origin: DataOrigin
    source_report: str | None = None
    source_generated_at: str | None = None
    scan_id: int | None = None
    timestamp: str | None = None
    severity: Severity
    risk_score: int
    file_name: str
    employee_id: str | None = None
    action: str | None = None
    location: str | None = None
    device: str | None = None
    risk_status: str | None = None
    reasons: list[str] = Field(default_factory=list)
    findings: list[FindingResponse] = Field(default_factory=list)


class AlertsListResponse(BaseModel):
    count: int
    alerts: list[AlertResponse]


class SecurityScoreResponse(BaseModel):
    scan_id: int | None = None
    target: Literal["sample_data"] = "sample_data"
    origin: DataOrigin | None = None
    source_report: str | None = None
    source_generated_at: str | None = None
    score: int | None = None
    label: str
    formula_version: str | None = None
    total_penalty: float | None = None
    missing_sources: list[str] = Field(default_factory=list)
    heuristic_notice: str | None = None
    components: dict[str, Any] = Field(default_factory=dict)
    updated_at: str | None = None


class ScanResponse(BaseModel):
    scan_id: int
    target: Literal["sample_data"] = "sample_data"
    status: Literal["completed"] = "completed"
    origin: Literal["live_scan"] = "live_scan"
    files_scanned: int
    sensitive_findings: int
    high_risk_files: int
    critical_files: int
    security_score: int | None = None
    security_score_label: str
    created_at: str


class AlertExplanationResponse(BaseModel):
    alert_id: int
    mode: Literal["ai", "rule_based"]
    is_ai_generated: bool
    label: str
    provider: str | None = None
    model: str | None = None
    fallback_reason: str | None = None
    summary: str
    why_flagged: list[str]
    recommended_next_steps: list[str]
    disclaimer: str
    evidence_fields_sent: list[str]
    generated_at: str
