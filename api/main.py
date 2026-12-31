"""Minimal FastAPI application for SecureScope.

Exposes only five endpoints:
- GET /health
- GET /security-score
- GET /alerts
- POST /alerts/{alert_id}/explain (masked single-alert explanation with fallback)
- POST /scans (scans sample_data/ only; no arbitrary paths, uploads, or auth)
"""

from __future__ import annotations

import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import uvicorn
from fastapi import FastAPI, HTTPException, Path as FastAPIPath, Query, Request, status

from config import load_local_env
from api.db import check_db_health, init_db
from api.schemas import (
    AlertExplanationResponse,
    AlertSource,
    AlertsListResponse,
    ExplainRequest,
    HealthResponse,
    ScanRequest,
    ScanResponse,
    SecurityScoreResponse,
    Severity,
)
from api.service import (
    explain_alert_by_id,
    get_alerts,
    get_security_score,
    run_sample_data_scan,
    seed_from_unified_report_if_empty,
)


def get_bind_host() -> str:
    """Return bind host, defaulting to localhost for local execution."""
    return os.getenv("SECURESCOPE_HOST", "127.0.0.1")


def get_bind_port() -> int:
    """Return bind port, defaulting to 8000."""
    return int(os.getenv("SECURESCOPE_PORT", "8000"))


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    load_local_env()
    init_db()
    seed_from_unified_report_if_empty()
    yield


def create_app() -> FastAPI:
    """Create and configure the SecureScope FastAPI app."""
    application = FastAPI(
        title="SecureScope API",
        version="1.0.0",
        description=(
            "Small local API backed by SQLite for health checks, operational security score, "
            "masked alerts, single-alert explanations, and sample_data-only scanning."
        ),
        lifespan=lifespan,
    )

    @application.get("/health", response_model=HealthResponse)
    def health() -> HealthResponse:
        if not check_db_health():
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Database connectivity check failed.",
            )
        return HealthResponse(status="ok", database="ok")

    @application.get("/security-score", response_model=SecurityScoreResponse)
    def security_score() -> SecurityScoreResponse:
        return get_security_score()

    @application.get("/alerts", response_model=AlertsListResponse)
    def alerts(
        severity: Severity | None = Query(default=None),
        source: AlertSource | None = Query(default=None),
        limit: int = Query(default=50, ge=1, le=200),
    ) -> AlertsListResponse:
        return get_alerts(severity=severity, source=source, limit=limit)

    @application.post(
        "/alerts/{alert_id}/explain",
        response_model=AlertExplanationResponse,
    )
    def explain_single_alert(
        request: Request,
        alert_id: int = FastAPIPath(..., ge=1),
        payload: ExplainRequest | None = None,
    ) -> AlertExplanationResponse:
        del payload  # Empty schema enforced via extra="forbid".
        if request.query_params:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Query parameters are not allowed; explain accepts only a single alert ID.",
            )
        explanation = explain_alert_by_id(alert_id)
        if explanation is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Alert {alert_id} not found.",
            )
        return explanation

    @application.post(
        "/scans",
        response_model=ScanResponse,
        status_code=status.HTTP_201_CREATED,
    )
    def start_scan(request: Request, payload: ScanRequest | None = None) -> ScanResponse:
        del payload  # Empty schema enforced via extra="forbid".
        if request.query_params:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Query parameters are not allowed; /scans only scans sample_data.",
            )
        try:
            return run_sample_data_scan()
        except FileNotFoundError as exc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=str(exc),
            ) from exc

    return application


app = create_app()


if __name__ == "__main__":
    load_local_env()
    uvicorn.run(
        "api.main:app",
        host=get_bind_host(),
        port=get_bind_port(),
    )
