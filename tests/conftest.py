"""Shared pytest fixtures isolating all tests from local .env files and real keys."""

from __future__ import annotations

from pathlib import Path

import pytest

import config


@pytest.fixture(autouse=True)
def _isolate_tests_from_local_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Prevent any test from reading a developer's real .env or GEMINI_API_KEY."""
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("GEMINI_MODEL", raising=False)
    monkeypatch.setattr(config, "ENV_FILE_PATH", tmp_path / ".env.disabled")
