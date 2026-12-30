"""Tests for Spark auto-detection, telemetry headers, SSE reassembly, and JSON extraction."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from openai import APIStatusError

from app.config import SPARK_DEFAULT_BASE_URL, SPARK_DEFAULT_MODEL, Settings
from app.llm_client import (
    SparkLLMClient,
    build_spark_headers,
    extract_json_from_text,
    reassemble_sse_stream,
)
from app.schemas import LLMTriagePayload


def test_spark_auto_detection_by_key_url_and_model() -> None:
    s_key = Settings(_env_file=None, LLM_API_KEY="ej_test_key_123")
    assert s_key.resolved_provider == "spark"
    assert s_key.resolved_base_url == SPARK_DEFAULT_BASE_URL
    assert s_key.resolved_model == SPARK_DEFAULT_MODEL
    assert s_key.resolved_stream is True
    assert s_key.provider_badge == "Spark · ornith-1.5-35b"

    s_env_alias = Settings(_env_file=None, ELENJICAL_API_KEY="custom_key")
    assert s_env_alias.resolved_provider == "spark"
    assert s_env_alias.resolved_api_key == "custom_key"

    s_url = Settings(
        _env_file=None,
        LLM_BASE_URL="https://spark.elenjical.com/",
        LLM_MODEL="elenjical/ornith-1.5-35b",
    )
    assert s_url.resolved_provider == "spark"
    assert s_url.resolved_base_url == "https://spark.elenjical.com/v1"
    assert s_url.resolved_model == "ornith-1.5-35b"

    s_openai = Settings(_env_file=None, LLM_API_KEY="sk-live-abcdef12345678")
    assert s_openai.resolved_provider == "openai"
    assert s_openai.resolved_stream is False


def test_build_spark_headers() -> None:
    headers = build_spark_headers(stage="triage", trace_id="trace-123")
    assert headers == {
        "X-Elenjical-Client": "trace-radar",
        "X-Elenjical-Prompt": "trace-radar:triage",
        "X-Elenjical-Prompt-Version": "1.0.0",
        "X-Elenjical-Trace": "trace-123",
    }


@pytest.mark.asyncio
async def test_reassemble_sse_stream_collects_content_reasoning_and_usage() -> None:
    async def fake_stream() -> Any:
        yield SimpleNamespace(
            choices=[
                SimpleNamespace(
                    delta=SimpleNamespace(content=None, reasoning_content="checking frame... ")
                )
            ],
            usage=None,
        )
        yield SimpleNamespace(
            choices=[
                SimpleNamespace(
                    delta=SimpleNamespace(content='```json\n{"a": ', reasoning_content="done")
                )
            ],
            usage=None,
        )
        yield SimpleNamespace(
            choices=[
                SimpleNamespace(
                    delta=SimpleNamespace(content="1}\n```", reasoning_content=None)
                )
            ],
            usage=SimpleNamespace(prompt_tokens=120, completion_tokens=45, total_tokens=165),
        )

    result = await reassemble_sse_stream(fake_stream(), trace_id="abc")
    assert result.content == '```json\n{"a": 1}\n```'
    assert result.reasoning_content == "checking frame... done"
    assert result.prompt_tokens == 120
    assert result.completion_tokens == 45
    assert result.total_tokens == 165
    assert result.trace_id == "abc"


def test_extract_json_prefers_last_fenced_block() -> None:
    model_output = """Here is the broken snippet from the traceback:
```json
{"not_the_answer": true}
```
After analyzing the stack trace, here is the final triage card:
```json
{
  "summary_headline": "Zero division in calc.py",
  "root_cause_explanation": "Denominator is zero.",
  "confidence": 0.91
}
```
"""
    extracted = extract_json_from_text(model_output)
    assert extracted["summary_headline"] == "Zero division in calc.py"
    assert extracted["confidence"] == 0.91


@pytest.mark.asyncio
async def test_complete_json_uses_spark_headers_sse_and_repair_retry() -> None:
    calls: list[dict[str, Any]] = []

    async def stream_chunks(text: str, tokens: int) -> Any:
        yield SimpleNamespace(
            choices=[
                SimpleNamespace(
                    delta=SimpleNamespace(content=text, reasoning_content="step")
                )
            ],
            usage=SimpleNamespace(
                prompt_tokens=tokens - 10, completion_tokens=10, total_tokens=tokens
            ),
        )

    class FakeCompletions:
        async def create(self, **kwargs: Any) -> Any:
            calls.append(kwargs)
            if len(calls) == 1:
                return stream_chunks("Sorry, here is prose without JSON.", 50)
            valid_json = (
                '```json\n'
                '{"summary_headline": "Division by zero in app/calc.py", '
                '"root_cause_explanation": "count was 0 when computing mean.", '
                '"suspect_file": "app/calc.py", "suspect_line": 12, '
                '"suspect_commit": null, "suggested_fix_steps": ["Guard count == 0"], '
                '"suggested_patch": null, "confidence": 0.88}\n'
                "```"
            )
            return stream_chunks(valid_json, 70)

    fake_openai = SimpleNamespace(chat=SimpleNamespace(completions=FakeCompletions()))
    cfg = Settings(_env_file=None, LLM_API_KEY="ej_test_123456")
    llm = SparkLLMClient(cfg, client=fake_openai)  # type: ignore[arg-type]

    payload, result = await llm.complete_json(
        [{"role": "user", "content": "triage this"}],
        LLMTriagePayload,
        stage="triage",
    )

    assert len(calls) == 2
    assert calls[0]["stream"] is True
    assert calls[0]["extra_headers"]["X-Elenjical-Client"] == "trace-radar"
    assert calls[0]["extra_headers"]["X-Elenjical-Prompt"] == "trace-radar:triage"
    assert calls[0]["extra_headers"]["X-Elenjical-Prompt-Version"] == "1.0.0"
    trace_first = calls[0]["extra_headers"]["X-Elenjical-Trace"]
    trace_second = calls[1]["extra_headers"]["X-Elenjical-Trace"]
    assert trace_first != trace_second
    assert payload.suspect_file == "app/calc.py"
    assert payload.confidence == 0.88
    assert result.total_tokens == 120


@pytest.mark.asyncio
async def test_complete_chat_retries_429_with_retry_after() -> None:
    attempts = 0

    class FlakyCompletions:
        async def create(self, **kwargs: Any) -> Any:
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                req = httpx.Request("POST", "https://spark.test/v1/chat/completions")
                resp = httpx.Response(429, headers={"Retry-After": "0.01"}, request=req)
                raise APIStatusError("rate limited", response=resp, body=None)
            return SimpleNamespace(
                choices=[
                    SimpleNamespace(
                        message=SimpleNamespace(content='{"ok": true}', reasoning_content="")
                    )
                ],
                usage=SimpleNamespace(prompt_tokens=10, completion_tokens=5, total_tokens=15),
            )

    fake_openai = SimpleNamespace(chat=SimpleNamespace(completions=FlakyCompletions()))
    cfg = Settings(_env_file=None, LLM_API_KEY="ej_test_123456", LLM_STREAM="false")
    llm = SparkLLMClient(cfg, client=fake_openai, base_backoff=0.01)  # type: ignore[arg-type]

    result = await llm.complete_chat([{"role": "user", "content": "ping"}])
    assert attempts == 2
    assert result.content == '{"ok": true}'
    assert result.total_tokens == 15
