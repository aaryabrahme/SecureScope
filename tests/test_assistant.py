from __future__ import annotations

import io
import json
import socket
import urllib.error
import urllib.request
from typing import Any

import pytest

from intelligence import assistant
from scanner.masking import MASKED_VALUE


class _FakeHTTPResponse:
    def __init__(self, payload: dict[str, Any]) -> None:
        self._body = json.dumps(payload).encode("utf-8")

    def read(self) -> bytes:
        return self._body

    def __enter__(self) -> _FakeHTTPResponse:
        return self

    def __exit__(self, *_args: Any) -> bool:
        return False


def _gemini_json_reply(
    summary: str = "High-risk indicator involving a masked credential exposure.",
    why_flagged: list[str] | None = None,
    recommended_next_steps: list[str] | None = None,
    *,
    include_thought_part: bool = False,
) -> dict[str, Any]:
    parts: list[dict[str, Any]] = []
    if include_thought_part:
        parts.append({"thought": True, "text": "internal reasoning not json"})
    parts.append(
        {
            "text": json.dumps(
                {
                    "summary": summary,
                    "why_flagged": why_flagged or ["After-hours login on personal device."],
                    "recommended_next_steps": recommended_next_steps
                    or ["Rotate affected credentials and review audit logs."],
                }
            )
        }
    )
    return {"candidates": [{"content": {"parts": parts}}]}


def _poisoned_alert() -> dict[str, Any]:
    return {
        "id": 7,
        "source": "insider_risk",
        "origin": "seeded_report",
        "source_report": "reports/unified/security_report.json",
        "source_generated_at": "2026-12-29 14:16:33",
        "scan_id": 1,
        "timestamp": "2026-12-29 03:15:00",
        "severity": "CRITICAL",
        "risk_score": 90,
        "scanner_risk_score": 75,
        "anomaly_risk_score": 100,
        "final_risk_score": 90,
        "risk_status": "ANOMALY",
        "anomaly_model": "local_outlier_factor",
        "file_name": "HR/employee_offer_secret.docx",
        "path": r"C:\Users\SecretHost\sample_data\HR\employee_offer_secret.docx",
        "file_content": "TOP SECRET SALARY DOCUMENT BODY",
        "content": "password=SuperSecretFileBody99!",
        "raw_text": "confidential text line",
        "employee_id": "EMP042",
        "employee_name": "Alice Secret",
        "user": "alice.secret",
        "email": "alice.secret@example.com",
        "action": "EXPORT",
        "location": "VPN",
        "device": "Personal",
        "file_sensitivity": "HIGH",
        "login_hour": 3,
        "files_accessed": 250,
        "scenario": "bulk_exfiltration",
        "is_anomaly": 1,
        "reasons": [
            "After-hours login",
            "Triggered for EMP042 using alice.secret@example.com",
        ],
        "scanner_findings": [
            {
                "type": "AWS_ACCESS_KEY",
                "value": "AKIA1234567890ABCDEF",
                "risk": "CRITICAL",
                "reason": "Credential found in file",
                "line": "aws_key=AKIA1234567890ABCDEF",
            },
            {
                "type": "HIGH_ENTROPY_SECRET",
                "value": "X9kL2mN8pQ4rT7vW1yZ5aB3cD6",
                "entropy": 4.55,
                "risk": "HIGH",
            },
        ],
    }


def test_exact_outgoing_gemini_payload_contains_no_forbidden_fields(monkeypatch):
    fake_key = "fake-gemini-key-for-unit-test"
    monkeypatch.setenv("GEMINI_API_KEY", fake_key)
    monkeypatch.delenv("GEMINI_MODEL", raising=False)

    captured: dict[str, Any] = {}

    def fake_urlopen(request: urllib.request.Request, timeout: float):
        captured["url"] = request.full_url
        captured["method"] = request.get_method()
        captured["headers"] = {k.lower(): v for k, v in request.header_items()}
        captured["timeout"] = timeout
        captured["body"] = json.loads(request.data.decode("utf-8"))
        return _FakeHTTPResponse(_gemini_json_reply(include_thought_part=True))

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)

    explanation = assistant.explain_alert(_poisoned_alert(), timeout=7.5)

    assert explanation.mode == "ai"
    assert explanation.is_ai_generated is True
    assert "AI-generated" in explanation.label
    assert explanation.provider == "gemini"
    assert explanation.model == "gemini-3.5-flash-lite"
    assert explanation.fallback_reason is None
    assert "file_name" not in explanation.evidence_fields_sent
    assert "file_extension" in explanation.evidence_fields_sent
    assert "file_sensitivity" in explanation.evidence_fields_sent

    # Request transport & Gemini 3.5 Flash-Lite contract checks.
    assert (
        captured["url"]
        == "https://generativelanguage.googleapis.com/v1beta/models/gemini-3.5-flash-lite:generateContent"
    )
    assert captured["method"] == "POST"
    assert captured["headers"]["x-goog-api-key"] == fake_key
    assert captured["headers"]["content-type"] == "application/json"
    assert captured["timeout"] == 7.5
    assert fake_key not in captured["url"]
    assert fake_key not in json.dumps(explanation.__dict__)

    body = captured["body"]
    assert "systemInstruction" in body
    assert body["contents"][0]["role"] == "user"
    gen_cfg = body["generationConfig"]
    assert gen_cfg["responseMimeType"] == "application/json"
    assert gen_cfg["responseSchema"]["type"] == "OBJECT"
    # Gemini 3.5 Flash-Lite unsupported/ignored sampling params must not be sent.
    for forbidden_param in (
        "temperature",
        "topP",
        "topK",
        "frequencyPenalty",
        "presencePenalty",
    ):
        assert forbidden_param not in gen_cfg

    # Parse the EXACT JSON evidence embedded in the outgoing user prompt.
    prompt_text = body["contents"][0]["parts"][0]["text"]
    evidence_json_text = prompt_text.split("\n\n", 1)[1]
    outgoing_evidence = json.loads(evidence_json_text)

    assert outgoing_evidence == {
        "source": "insider_risk",
        "severity": "CRITICAL",
        "risk_score": 90,
        "risk_status": "ANOMALY",
        "scanner_risk_score": 75,
        "anomaly_risk_score": 100,
        "anomaly_model": "local_outlier_factor",
        "action": "EXPORT",
        "location": "VPN",
        "device": "Personal",
        "file_sensitivity": "HIGH",
        "file_extension": ".docx",
        "timestamp": "2026-12-29 03:15:00",
        "login_hour": 3,
        "files_accessed": 250,
        "reasons": [
            "After-hours login",
            "Triggered for [EMPLOYEE] using [REDACTED]",
        ],
        "findings_scope": assistant.FINDINGS_SCOPE_NOTE,
        "findings": [
            {
                "type": "AWS_ACCESS_KEY",
                "risk": "CRITICAL",
                "value": MASKED_VALUE,
                "reason": "Credential found in file",
            },
            {
                "type": "HIGH_ENTROPY_SECRET",
                "risk": "HIGH",
                "value": MASKED_VALUE,
                "entropy": 4.55,
            },
        ],
    }

    serialized_body = json.dumps(body)
    for forbidden_value in (
        "file_name",
        "employee_offer_secret",
        "SecretHost",
        "TOP SECRET SALARY DOCUMENT BODY",
        "SuperSecretFileBody99!",
        "confidential text line",
        "EMP042",
        "Alice Secret",
        "alice.secret",
        "alice.secret@example.com",
        "bulk_exfiltration",
        "is_anomaly",
        "scenario",
        "AKIA1234567890ABCDEF",
        "X9kL2mN8pQ4rT7vW1yZ5aB3cD6",
        "aws_key=",
        "seeded_report",
        "security_report.json",
    ):
        assert forbidden_value not in serialized_body, f"Leaked forbidden value: {forbidden_value}"


def test_gemini_model_env_override_and_invalid_model_fallback(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "fake-key")
    monkeypatch.setenv("GEMINI_MODEL", "gemini-3.5-flash")

    captured_urls: list[str] = []

    def fake_urlopen(request: urllib.request.Request, timeout: float):
        del timeout
        captured_urls.append(request.full_url)
        return _FakeHTTPResponse(_gemini_json_reply())

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)

    ok = assistant.explain_alert(_poisoned_alert())
    assert ok.mode == "ai"
    assert ok.model == "gemini-3.5-flash"
    assert captured_urls == [
        "https://generativelanguage.googleapis.com/v1beta/models/gemini-3.5-flash:generateContent"
    ]

    # Invalid model names (path/query injection attempts) fall back without calling network.
    monkeypatch.setenv("GEMINI_MODEL", "gemini-3.5-flash?key=bad")
    bad = assistant.explain_alert(_poisoned_alert())
    assert bad.mode == "rule_based"
    assert bad.is_ai_generated is False
    assert bad.fallback_reason == "invalid_model"
    assert len(captured_urls) == 1


@pytest.mark.parametrize("key_value", [None, "", "   "])
def test_missing_api_key_uses_rule_based_fallback_without_network(monkeypatch, key_value):
    if key_value is None:
        monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    else:
        monkeypatch.setenv("GEMINI_API_KEY", key_value)

    called = False

    def fail_if_called(*_args: Any, **_kwargs: Any):
        nonlocal called
        called = True
        raise AssertionError("urlopen must not be called without GEMINI_API_KEY")

    monkeypatch.setattr(urllib.request, "urlopen", fail_if_called)

    explanation = assistant.explain_alert(_poisoned_alert())
    assert called is False
    assert explanation.mode == "rule_based"
    assert explanation.is_ai_generated is False
    assert "Rule-based" in explanation.label
    assert explanation.fallback_reason == "missing_api_key"
    assert explanation.provider is None
    assert explanation.model is None
    assert ".docx" in explanation.summary
    assert "HIGH sensitivity" in explanation.summary
    assert explanation.why_flagged
    assert explanation.recommended_next_steps
    assert "EMP042" not in json.dumps(explanation.__dict__)
    assert "employee_offer_secret" not in json.dumps(explanation.__dict__)
    assert "bulk_exfiltration" not in json.dumps(explanation.__dict__)


@pytest.mark.parametrize(
    ("exc", "expected_reason"),
    [
        (
            urllib.error.HTTPError(
                "https://example.com",
                429,
                "Too Many Requests",
                {},
                io.BytesIO(b"secret upstream body with fake-key"),
            ),
            "http_error",
        ),
        (TimeoutError("timed out"), "timeout"),
        (socket.timeout("timed out"), "timeout"),
        (urllib.error.URLError(TimeoutError("read timeout")), "timeout"),
        (urllib.error.URLError("dns failure"), "network_error"),
    ],
)
def test_gemini_errors_fall_back_safely_without_leaking_key_or_body(
    monkeypatch, exc: Exception, expected_reason: str
):
    fake_key = "fake-key-must-not-leak"
    monkeypatch.setenv("GEMINI_API_KEY", fake_key)

    def raise_error(*_args: Any, **_kwargs: Any):
        raise exc

    monkeypatch.setattr(urllib.request, "urlopen", raise_error)

    explanation = assistant.explain_alert(_poisoned_alert())
    assert explanation.mode == "rule_based"
    assert explanation.is_ai_generated is False
    assert explanation.fallback_reason == expected_reason
    serialized = json.dumps(explanation.__dict__)
    assert fake_key not in serialized
    assert "secret upstream body" not in serialized


@pytest.mark.parametrize(
    "bad_payload",
    [
        {},
        {"candidates": []},
        {"candidates": [{"content": {"parts": [{"thought": True, "text": "{}"}]}}]},
        {"candidates": [{"content": {"parts": [{"text": "not valid json"}]}}]},
        {"candidates": [{"content": {"parts": [{"text": json.dumps({"summary": "only"})}]}}]},
        {
            "candidates": [
                {
                    "content": {
                        "parts": [
                            {
                                "text": json.dumps(
                                    {
                                        "summary": "ok",
                                        "why_flagged": [],
                                        "recommended_next_steps": ["do thing"],
                                    }
                                )
                            }
                        ]
                    }
                }
            ]
        },
    ],
)
def test_malformed_gemini_response_falls_back(monkeypatch, bad_payload: dict[str, Any]):
    monkeypatch.setenv("GEMINI_API_KEY", "fake-key")
    monkeypatch.setattr(
        urllib.request,
        "urlopen",
        lambda *_args, **_kwargs: _FakeHTTPResponse(bad_payload),
    )

    explanation = assistant.explain_alert(_poisoned_alert())
    assert explanation.mode == "rule_based"
    assert explanation.is_ai_generated is False
    assert explanation.fallback_reason == "invalid_response"


def test_single_alert_contract_and_scanner_fallback():
    with pytest.raises(ValueError):
        assistant.explain_alert([_poisoned_alert()])  # type: ignore[arg-type]

    scanner_alert = {
        "source": "scanner",
        "severity": "HIGH",
        "risk_score": 60,
        "file_name": "salary.txt",
        "reasons": ["PASSWORD_EXPOSURE"],
        "findings": [
            {"type": "PASSWORD_EXPOSURE", "value": "hunter2", "risk": "CRITICAL"},
            {"type": "EMAIL", "value": "alice@example.com", "risk": "MEDIUM"},
        ],
    }
    evidence = assistant.build_safe_alert_evidence(scanner_alert)
    assert "file_name" not in evidence
    assert evidence["file_extension"] == ".txt"
    explanation = assistant.build_rule_based_explanation(evidence)
    assert "scanner exposure alert" in explanation.summary
    assert ".txt file" in explanation.summary
    assert any("Rotate or revoke" in step for step in explanation.recommended_next_steps)
    assert any("PII retention" in step for step in explanation.recommended_next_steps)
    assert "salary.txt" not in json.dumps(explanation.__dict__)
    assert "hunter2" not in json.dumps(explanation.__dict__)
    assert "alice@example.com" not in json.dumps(explanation.__dict__)


def test_load_local_env_respects_override_false_and_pytest_isolation(tmp_path, monkeypatch):
    import config

    env_file = tmp_path / ".env"
    env_file.write_text("GEMINI_API_KEY=from-dotenv-file\nGEMINI_MODEL=gemini-3.5-flash\n", encoding="utf-8")

    # Implicit load_local_env() must refuse to read a .env file during pytest.
    monkeypatch.setattr(config, "ENV_FILE_PATH", env_file)
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("GEMINI_MODEL", raising=False)
    assert config.load_local_env() is False
    assert config.os.getenv("GEMINI_API_KEY") is None

    # Explicit dotenv_path loads missing keys without overriding existing env vars.
    monkeypatch.setenv("GEMINI_MODEL", "already-set-model")
    assert config.load_local_env(dotenv_path=env_file) is True
    assert config.os.getenv("GEMINI_API_KEY") == "from-dotenv-file"
    assert config.os.getenv("GEMINI_MODEL") == "already-set-model"
    # Clean up key set by explicit test load.
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)


def test_env_example_is_empty_and_ignore_files_cover_dotenv():
    from pathlib import Path

    repo_root = Path(__file__).resolve().parent.parent
    env_example = (repo_root / ".env.example").read_text(encoding="utf-8")
    assert "GEMINI_API_KEY=\n" in env_example
    assert ".env" in (repo_root / ".gitignore").read_text(encoding="utf-8").splitlines()
    assert ".env" in (repo_root / ".dockerignore").read_text(encoding="utf-8").splitlines()


def test_email_finding_clarifies_file_content_scope_without_new_data(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "fake-key")
    captured: dict[str, Any] = {}

    def fake_urlopen(request: urllib.request.Request, timeout: float):
        del timeout
        captured["body"] = json.loads(request.data.decode("utf-8"))
        return _FakeHTTPResponse(_gemini_json_reply())

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)

    alert = {
        "source": "insider_risk",
        "severity": "HIGH",
        "risk_score": 75,
        "risk_status": "ANOMALY",
        "file_name": "HR/employee_offer.docx",
        "file_sensitivity": "HIGH",
        "employee_id": "EMP012",
        "email": "accessor@example.com",
        "scenario": "slow_exfiltration",
        "is_anomaly": 1,
        "findings": [
            {"type": "EMAIL", "value": "candidate.in.doc@example.com", "risk": "MEDIUM"},
        ],
    }

    explanation = assistant.explain_alert(alert)
    assert explanation.mode == "ai"

    body = captured["body"]
    system_text = body["systemInstruction"]["parts"][0]["text"]
    prompt_text = body["contents"][0]["parts"][0]["text"]
    evidence = json.loads(prompt_text.split("\n\n", 1)[1])

    # System instruction, prompt, and evidence must all state findings are file contents only.
    assert "inside the accessed file's contents only" in system_text
    assert "nothing about the identity of the user who accessed the file" in system_text
    assert "EMAIL" in system_text
    assert "inside the accessed file's contents only" in prompt_text
    assert "nothing about the identity of the user who accessed it" in prompt_text
    assert evidence["findings_scope"] == assistant.FINDINGS_SCOPE_NOTE

    # No new alert data beyond the existing allow-list may be sent.
    assert evidence == {
        "source": "insider_risk",
        "severity": "HIGH",
        "risk_score": 75,
        "risk_status": "ANOMALY",
        "file_sensitivity": "HIGH",
        "file_extension": ".docx",
        "findings_scope": assistant.FINDINGS_SCOPE_NOTE,
        "findings": [
            {"type": "EMAIL", "risk": "MEDIUM", "value": MASKED_VALUE},
        ],
    }
    serialized = json.dumps(body)
    for forbidden in (
        "employee_offer.docx",
        "file_name",
        "EMP012",
        "accessor@example.com",
        "candidate.in.doc@example.com",
        "slow_exfiltration",
        "scenario",
        "is_anomaly",
    ):
        assert forbidden not in serialized

    # Rule-based fallback wording also disambiguates file contents from user identity.
    fallback = assistant.build_rule_based_explanation(evidence)
    assert any(
        "EMAIL" in line
        and "inside file contents" in line
        and "not the accessing user's identity" in line
        for line in fallback.why_flagged
    )
