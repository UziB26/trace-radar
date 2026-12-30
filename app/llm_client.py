"""Async SSE-enabled Spark by Elenjical & provider-agnostic LLM client."""

from __future__ import annotations

import asyncio
import json
import random
import re
import uuid
from collections.abc import AsyncIterable
from dataclasses import dataclass
from typing import Any, TypeVar

import httpx
from openai import APIConnectionError, APIStatusError, APITimeoutError, AsyncOpenAI
from pydantic import BaseModel, ValidationError

from app.config import Settings

TModel = TypeVar("TModel", bound=BaseModel)

_FENCED_BLOCK_RE = re.compile(r"```(?:json)?\s*\n?(.*?)```", re.DOTALL | re.IGNORECASE)


class LLMConfigurationError(RuntimeError):
    """Raised when LLM credentials or configuration are incomplete."""


class LLMResponseError(RuntimeError):
    """Raised when the LLM returns an unparseable or invalid structured response."""


@dataclass
class LLMCompletionResult:
    """Reassembled completion payload from streaming or non-streaming calls."""

    content: str
    reasoning_content: str = ""
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0
    trace_id: str = ""


def build_spark_headers(
    stage: str = "triage",
    *,
    trace_id: str | None = None,
    prompt_version: str = "1.0.0",
) -> dict[str, str]:
    """Construct `X-Elenjical-*` telemetry headers for Spark API requests."""
    resolved_trace = trace_id or str(uuid.uuid4())
    return {
        "X-Elenjical-Client": "trace-radar",
        "X-Elenjical-Prompt": f"trace-radar:{stage}",
        "X-Elenjical-Prompt-Version": prompt_version,
        "X-Elenjical-Trace": resolved_trace,
    }


def _extract_balanced_json_objects_reverse(text: str) -> list[str]:
    """Scan backwards for balanced top-level JSON objects `{...}`."""
    candidates: list[str] = []
    depth = 0
    end_idx: int | None = None
    in_string = False
    escape = False

    # Forward scan to collect balanced object spans cleanly, then reverse
    start_idx: int | None = None
    for i, ch in enumerate(text):
        if escape:
            escape = False
            continue
        if ch == "\\" and in_string:
            escape = True
            continue
        if ch == '"':
            in_string = not in_string
            continue
        if in_string:
            continue
        if ch == "{":
            if depth == 0:
                start_idx = i
            depth += 1
        elif ch == "}":
            if depth > 0:
                depth -= 1
                if depth == 0 and start_idx is not None:
                    end_idx = i + 1
                    candidates.append(text[start_idx:end_idx])
                    start_idx = None

    candidates.reverse()
    return candidates


def extract_json_from_text(text: str) -> dict[str, Any]:
    """Extract a JSON object using reverse fenced-block search, then raw/balanced fallback.

    Tuned for `ornith-1.5-35b`, which may show reasoning or intermediate code snippets
    before emitting the final fenced JSON block.
    """
    if not text or not text.strip():
        raise LLMResponseError("Model returned an empty response.")

    # 1. Reverse fenced-block extraction (last fenced block wins)
    blocks = _FENCED_BLOCK_RE.findall(text)
    for block in reversed(blocks):
        candidate = block.strip()
        if not candidate:
            continue
        try:
            parsed = json.loads(candidate)
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            continue

    # 2. Direct full-body parse
    stripped = text.strip()
    try:
        parsed = json.loads(stripped)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass

    # 3. Reverse balanced `{...}` object extraction
    for obj_str in _extract_balanced_json_objects_reverse(text):
        try:
            parsed = json.loads(obj_str)
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            continue

    raise LLMResponseError("Could not extract a valid JSON object from model output.")


def _parse_retry_after(exc: APIStatusError) -> float | None:
    """Extract numeric Retry-After seconds from an HTTP error response if present."""
    response = getattr(exc, "response", None)
    if response is None:
        return None
    header = response.headers.get("retry-after") or response.headers.get("Retry-After")
    if not header:
        return None
    try:
        return max(0.0, float(header.strip()))
    except ValueError:
        return None


async def reassemble_sse_stream(
    stream: AsyncIterable[Any],
    *,
    trace_id: str = "",
) -> LLMCompletionResult:
    """Reassemble OpenAI-compatible SSE chunks into content, reasoning, and usage."""
    content_parts: list[str] = []
    reasoning_parts: list[str] = []
    prompt_tokens = 0
    completion_tokens = 0
    total_tokens = 0

    async for chunk in stream:
        usage = getattr(chunk, "usage", None)
        if usage is not None:
            prompt_tokens = getattr(usage, "prompt_tokens", prompt_tokens) or prompt_tokens
            completion_tokens = (
                getattr(usage, "completion_tokens", completion_tokens) or completion_tokens
            )
            total_tokens = getattr(usage, "total_tokens", total_tokens) or total_tokens

        choices = getattr(chunk, "choices", None) or []
        if not choices:
            continue
        delta = getattr(choices[0], "delta", None)
        if delta is None:
            continue

        piece = getattr(delta, "content", None)
        if piece:
            content_parts.append(piece)

        reasoning = getattr(delta, "reasoning_content", None)
        if reasoning is None:
            extra = getattr(delta, "model_extra", None) or {}
            reasoning = extra.get("reasoning_content")
        if reasoning:
            reasoning_parts.append(str(reasoning))

    if total_tokens == 0 and (prompt_tokens or completion_tokens):
        total_tokens = prompt_tokens + completion_tokens

    return LLMCompletionResult(
        content="".join(content_parts),
        reasoning_content="".join(reasoning_parts),
        prompt_tokens=prompt_tokens,
        completion_tokens=completion_tokens,
        total_tokens=total_tokens,
        trace_id=trace_id,
    )


class SparkLLMClient:
    """Provider-agnostic async LLM client with Spark SSE & telemetry support."""

    def __init__(
        self,
        settings: Settings,
        *,
        client: AsyncOpenAI | None = None,
        max_attempts: int = 4,
        base_backoff: float = 0.75,
    ) -> None:
        self.settings = settings
        self.max_attempts = max_attempts
        self.base_backoff = base_backoff
        self._client = client

    def _get_client(self) -> AsyncOpenAI:
        if self._client is not None:
            return self._client

        api_key = self.settings.resolved_api_key
        if not api_key:
            raise LLMConfigurationError(
                "No LLM API key configured. Set LLM_API_KEY (e.g. `ej_...` for Spark) "
                "or ELENJICAL_API_KEY in your environment or `.env` file."
            )

        self._client = AsyncOpenAI(
            api_key=api_key,
            base_url=self.settings.resolved_base_url,
            timeout=self.settings.LLM_TIMEOUT_SECONDS,
            max_retries=0,
        )
        return self._client

    def _build_request_kwargs(
        self,
        messages: list[dict[str, str]],
        *,
        stage: str,
        trace_id: str,
        temperature: float,
    ) -> dict[str, Any]:
        provider = self.settings.resolved_provider
        stream = self.settings.resolved_stream

        kwargs: dict[str, Any] = {
            "model": self.settings.resolved_model,
            "messages": messages,
            "temperature": temperature,
            "stream": stream,
        }

        if stream:
            kwargs["stream_options"] = {"include_usage": True}

        if provider == "spark":
            kwargs["extra_headers"] = build_spark_headers(stage=stage, trace_id=trace_id)
            if self.settings.LLM_REASONING_EFFORT:
                kwargs["extra_body"] = {"reasoning_effort": self.settings.LLM_REASONING_EFFORT}

        return kwargs

    async def complete_chat(
        self,
        messages: list[dict[str, str]],
        *,
        stage: str = "triage",
        temperature: float = 0.1,
    ) -> LLMCompletionResult:
        """Send a chat completion request with Retry-After + jittered exponential backoff."""
        client = self._get_client()
        last_exc: Exception | None = None

        for attempt in range(1, self.max_attempts + 1):
            trace_id = str(uuid.uuid4())
            kwargs = self._build_request_kwargs(
                messages,
                stage=stage,
                trace_id=trace_id,
                temperature=temperature,
            )
            try:
                response = await client.chat.completions.create(**kwargs)
                if kwargs["stream"]:
                    return await reassemble_sse_stream(response, trace_id=trace_id)

                choice = response.choices[0]
                message = choice.message
                content = getattr(message, "content", None) or ""
                reasoning = getattr(message, "reasoning_content", None)
                if reasoning is None:
                    extra = getattr(message, "model_extra", None) or {}
                    reasoning = extra.get("reasoning_content") or ""
                usage = getattr(response, "usage", None)
                prompt_tokens = getattr(usage, "prompt_tokens", 0) if usage else 0
                completion_tokens = getattr(usage, "completion_tokens", 0) if usage else 0
                total_tokens = getattr(usage, "total_tokens", 0) if usage else 0
                if total_tokens == 0 and (prompt_tokens or completion_tokens):
                    total_tokens = prompt_tokens + completion_tokens
                return LLMCompletionResult(
                    content=content,
                    reasoning_content=str(reasoning),
                    prompt_tokens=prompt_tokens,
                    completion_tokens=completion_tokens,
                    total_tokens=total_tokens,
                    trace_id=trace_id,
                )
            except APIStatusError as exc:
                status = getattr(exc, "status_code", 0)
                retryable = status == 429 or 500 <= status < 600
                if not retryable or attempt >= self.max_attempts:
                    raise
                last_exc = exc
                retry_after = _parse_retry_after(exc)
                delay = (
                    retry_after
                    if retry_after is not None
                    else self.base_backoff * (2 ** (attempt - 1))
                )
                jitter = random.uniform(0.0, 0.25 * max(delay, 0.5))
                await asyncio.sleep(delay + jitter)
            except (APIConnectionError, APITimeoutError) as exc:
                if attempt >= self.max_attempts:
                    raise
                last_exc = exc
                delay = self.base_backoff * (2 ** (attempt - 1))
                jitter = random.uniform(0.0, 0.25 * delay)
                await asyncio.sleep(delay + jitter)

        if last_exc is not None:
            raise last_exc
        raise LLMResponseError("LLM completion failed without a response.")

    async def complete_json(
        self,
        messages: list[dict[str, str]],
        response_model: type[TModel],
        *,
        stage: str = "triage",
        temperature: float = 0.1,
    ) -> tuple[TModel, LLMCompletionResult]:
        """Request structured JSON matching `response_model` with 1 repair retry."""
        first_result = await self.complete_chat(messages, stage=stage, temperature=temperature)
        total_tokens = first_result.total_tokens

        try:
            data = extract_json_from_text(first_result.content)
            return response_model.model_validate(data), first_result
        except (LLMResponseError, ValidationError) as first_err:
            # 1 automatic format-repair retry tuned for ornith-1.5-35b
            repair_messages = [
                *messages,
                {"role": "assistant", "content": first_result.content or "(empty response)"},
                {
                    "role": "user",
                    "content": (
                        "Your previous output could not be parsed as valid JSON matching the "
                        f"required structure ({first_err}). "
                        "Reply ONLY with a single valid ```json fenced object matching the "
                        "exact field names and value types from the template. No extra prose."
                    ),
                },
            ]
            repair_result = await self.complete_chat(
                repair_messages,
                stage=f"{stage}:repair",
                temperature=0.0,
            )
            repair_result.total_tokens = total_tokens + repair_result.total_tokens
            try:
                data = extract_json_from_text(repair_result.content)
                return response_model.model_validate(data), repair_result
            except (LLMResponseError, ValidationError) as repair_err:
                raise LLMResponseError(
                    f"Model failed JSON validation after format-repair retry: {repair_err}"
                ) from repair_err

    async def check_connectivity(self) -> tuple[bool, str]:
        """Verify live API reachability against the configured provider endpoint."""
        api_key = self.settings.resolved_api_key
        if not api_key:
            return (
                False,
                "API key not set (set LLM_API_KEY=ej_... or ELENJICAL_API_KEY for Spark)",
            )

        url = f"{self.settings.resolved_base_url}/models"
        headers: dict[str, str] = {"Authorization": f"Bearer {api_key}"}
        if self.settings.resolved_provider == "spark":
            headers.update(build_spark_headers(stage="doctor"))

        try:
            timeout = min(self.settings.LLM_TIMEOUT_SECONDS, 15.0)
            async with httpx.AsyncClient(timeout=timeout) as http:
                resp = await http.get(url, headers=headers)
            if resp.status_code < 400:
                badge = self.settings.provider_badge
                return True, f"Connected ({badge} @ {self.settings.resolved_base_url})"
            return False, f"HTTP {resp.status_code} from {url}"
        except httpx.HTTPError as exc:
            return False, f"Connection failed to {url}: {exc}"
