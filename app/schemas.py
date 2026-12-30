"""Pydantic v2 models for parsed stack frames, git correlation, and triage cards."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

RuntimeKind = Literal["python", "pytest", "javascript", "java", "docker", "unknown"]


class StackFrame(BaseModel):
    """Structured stack frame extracted from a traceback."""

    file_path: str
    line_number: int | None = None
    function_name: str | None = None
    code_line: str | None = None
    is_in_repo: bool = False


class ParsedCrash(BaseModel):
    """Deterministic parse output for a raw error log or stack trace."""

    detected_runtime: RuntimeKind = "unknown"
    exception_type: str = "UnknownError"
    error_message: str = ""
    frames: list[StackFrame] = Field(default_factory=list)
    bounded_log: str = ""
    truncated: bool = False


class CodeSnippet(BaseModel):
    """Source context read around a failing in-repo stack frame."""

    file_path: str
    focus_line: int
    start_line: int
    end_line: int
    snippet: str
    recent_commits: list[str] = Field(default_factory=list)
    redactions_applied: int = 0


class GitCorrelation(BaseModel):
    """Local source snippets and recent git commit metadata for a crash."""

    is_git_repo: bool = False
    snippets: list[CodeSnippet] = Field(default_factory=list)
    recent_repo_commits: list[str] = Field(default_factory=list)
    total_redactions: int = 0


class LLMTriagePayload(BaseModel):
    """Expected JSON payload returned by the LLM triage prompt."""

    summary_headline: str = Field(min_length=1)
    root_cause_explanation: str = Field(min_length=1)
    suspect_file: str | None = None
    suspect_line: int | None = None
    suspect_commit: str | None = None
    suggested_fix_steps: list[str] = Field(default_factory=list)
    suggested_patch: str | None = None
    confidence: float = Field(default=0.7, ge=0.0, le=1.0)


class TriageCard(BaseModel):
    """Actionable 5-second triage card persisted to SQLite and shown in CLI/HUD."""

    incident_id: str
    detected_runtime: str
    exception_type: str
    summary_headline: str
    root_cause_explanation: str
    suspect_file: str | None = None
    suspect_line: int | None = None
    suspect_commit: str | None = None
    suggested_fix_steps: list[str] = Field(default_factory=list)
    suggested_patch: str | None = None
    confidence: float = Field(ge=0.0, le=1.0)
    redactions_applied: int = 0
    total_tokens: int = 0
    elapsed_seconds: float = 0.0
    created_at: datetime


class IncidentDetail(BaseModel):
    """Full stored incident including redacted traceback and local correlation."""

    card: TriageCard
    redacted_log: str
    repo_path: str
    provider_badge: str
    frames: list[StackFrame] = Field(default_factory=list)
    snippets: list[CodeSnippet] = Field(default_factory=list)


class TriageRequest(BaseModel):
    """REST payload for `POST /api/triage`."""

    raw_log: str = Field(min_length=1, description="Raw error log or stack trace")
    repo_path: str | None = Field(
        default=None,
        description="Optional repository root path to correlate stack frames against",
    )


class AppStateResponse(BaseModel):
    """REST payload for `GET /api/state`."""

    provider_badge: str
    provider: str
    model: str
    stream_enabled: bool
    api_key_configured: bool
    default_repo_path: str
    recent_incidents: list[TriageCard] = Field(default_factory=list)
