"""End-to-end mocked triage pipeline and SQLite + FastAPI verification tests."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.db import IncidentStore
from app.llm_client import LLMCompletionResult
from app.main import create_app
from app.schemas import LLMTriagePayload
from app.triager import triage_error_log


class MockSparkClient:
    """Deterministic fake Spark client that captures the prompt sent by the triager."""

    def __init__(self) -> None:
        self.captured_messages: list[dict[str, str]] = []
        self.captured_stage: str = ""

    async def complete_json(
        self,
        messages: list[dict[str, str]],
        response_model: type[LLMTriagePayload],
        *,
        stage: str = "triage",
        temperature: float = 0.1,
    ) -> tuple[LLMTriagePayload, LLMCompletionResult]:
        self.captured_messages = messages
        self.captured_stage = stage
        payload = response_model(
            summary_headline="ZeroDivisionError in billing.py when item list is empty.",
            root_cause_explanation=(
                "average_price divides total by len(items) without checking for zero items."
            ),
            suspect_file="billing.py",
            suspect_line=3,
            suspect_commit=None,
            suggested_fix_steps=[
                "Return 0.0 when len(items) == 0 before dividing.",
                "Add a unit test covering an empty cart.",
            ],
            suggested_patch=(
                "--- a/billing.py\n+++ b/billing.py\n@@ -2,2 +2,4 @@\n"
                "+    if not items:\n+        return 0.0\n"
                "     return sum(items) / len(items)"
            ),
            confidence=0.94,
        )
        completion = LLMCompletionResult(
            content="{}",
            prompt_tokens=210,
            completion_tokens=90,
            total_tokens=300,
            trace_id="mock-trace-1",
        )
        return payload, completion


@pytest.mark.asyncio
async def test_triage_end_to_end_redacts_correlates_and_persists(tmp_path: Path) -> None:
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    billing = repo_dir / "billing.py"
    billing.write_text(
        "def average_price(items):\n"
        '    token = "ej_super_secret_token_999"\n'
        "    return sum(items) / len(items)\n",
        encoding="utf-8",
    )

    db_path = tmp_path / "data" / "trace_radar.db"
    cfg = Settings(
        _env_file=None,
        LLM_API_KEY="ej_test_key_0001",
        DATABASE_PATH=db_path,
        DEFAULT_REPO_PATH=repo_dir,
    )
    mock_client = MockSparkClient()

    raw_log = (
        "Traceback (most recent call last):\n"
        '  File "billing.py", line 3, in average_price\n'
        "    return sum(items) / len(items)\n"
        "ZeroDivisionError: division by zero for user ops@acme.io "
        "Authorization: Bearer secret_jwt_xyz\n"
    )

    card = await triage_error_log(
        raw_log=raw_log,
        repo_root=repo_dir,
        config=cfg,
        llm_client=mock_client,  # type: ignore[arg-type]
    )

    # Secrets must never reach the LLM prompt
    user_prompt = mock_client.captured_messages[1]["content"]
    assert mock_client.captured_stage == "triage"
    assert "ops@acme.io" not in user_prompt
    assert "secret_jwt_xyz" not in user_prompt
    assert "ej_super_secret_token_999" not in user_prompt
    assert "return sum(items) / len(items)" in user_prompt

    # Verify TriageCard fields
    assert card.incident_id.startswith("tr-")
    assert card.detected_runtime == "python"
    assert card.exception_type == "ZeroDivisionError"
    assert card.suspect_file == "billing.py"
    assert card.suspect_line == 3
    assert card.confidence == 0.94
    assert card.redactions_applied >= 3
    assert card.total_tokens == 300

    # Verify SQLite persistence and FastAPI read endpoints
    store = IncidentStore(db_path)
    recent = store.list_recent()
    assert len(recent) == 1
    assert recent[0].incident_id == card.incident_id

    detail = store.get_incident(card.incident_id)
    assert detail is not None
    assert "ops@acme.io" not in detail.redacted_log
    assert len(detail.snippets) == 1

    # Verify FastAPI REST API (`GET /api/state` and `GET /api/incidents/{id}`)
    api_app = create_app(cfg)
    with TestClient(api_app) as http:
        state_resp = http.get("/api/state")
        assert state_resp.status_code == 200
        state_json: dict[str, Any] = state_resp.json()
        assert state_json["provider_badge"] == "Spark · ornith-1.5-35b"
        assert len(state_json["recent_incidents"]) == 1

        inc_resp = http.get(f"/api/incidents/{card.incident_id}")
        assert inc_resp.status_code == 200
        assert inc_resp.json()["card"]["incident_id"] == card.incident_id

        hud_resp = http.get("/")
        assert hud_resp.status_code == 200
        assert "TRACE-RADAR" in hud_resp.text
