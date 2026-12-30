"""Triage orchestration pipeline: redact -> parse -> git correlate -> Spark -> SQLite."""

from __future__ import annotations

import time
import uuid
from datetime import UTC, datetime
from pathlib import Path

from app.config import Settings
from app.db import IncidentStore
from app.git_correlator import correlate_with_repo
from app.llm_client import SparkLLMClient
from app.log_parser import parse_error_log
from app.schemas import GitCorrelation, LLMTriagePayload, ParsedCrash, TriageCard
from app.security import redact_sensitive_data

_TRIAGE_JSON_TEMPLATE = (
    "```json\n"
    "{\n"
    '  "summary_headline": "One crisp sentence naming what broke and where.",\n'
    '  "root_cause_explanation": "Plain-English root cause citing code evidence.",\n'
    '  "suspect_file": "app/service.py",\n'
    '  "suspect_line": 42,\n'
    '  "suspect_commit": "a1b2c3d Refactor order discount calculation",\n'
    '  "suggested_fix_steps": [\n'
    '    "First smallest concrete step to resolve or verify the root cause.",\n'
    '    "Second concrete step including a test or command to confirm the fix."\n'
    "  ],\n"
    '  "suggested_patch": "--- a/app/service.py\\n+++ b/app/service.py\\n'
    '@@ -40,3 +40,4 @@\\n-    return total / count\\n+    if count == 0:\\n'
    '+        return 0.0\\n+    return total / count",\n'
    '  "confidence": 0.92\n'
    "}\n"
    "```"
)

_SYSTEM_PROMPT = (
    "You are Trace-Radar, a senior staff software engineer specializing in rapid 5-second "
    "root-cause crash triage. Analyze the redacted traceback, local source context, and recent "
    "git commits. Be precise, concrete, and concise. Never invent file paths, line numbers, "
    "or commit hashes that are not present in the provided evidence—use null when unknown. "
    "Always return your final answer as a single valid ```json fenced object matching the "
    "provided concrete template."
)


def _build_triage_prompt(parsed: ParsedCrash, correlation: GitCorrelation) -> str:
    """Format parsed crash details, source snippets, and git history for Spark."""
    sections: list[str] = [
        f"## Crash Metadata\n"
        f"- Detected Runtime: {parsed.detected_runtime}\n"
        f"- Exception Type: {parsed.exception_type}\n"
        f"- Error Message: {parsed.error_message or '(none extracted)'}\n"
        f"- Log Truncated: {parsed.truncated}",
        f"## Redacted Traceback / Log\n```text\n{parsed.bounded_log}\n```",
    ]

    if correlation.snippets:
        snippet_blocks: list[str] = []
        for item in correlation.snippets:
            commits_text = (
                "\n".join(f"  - {c}" for c in item.recent_commits)
                if item.recent_commits
                else "  - (no recent file commits available)"
            )
            snippet_blocks.append(
                f"### {item.file_path} (focus line {item.focus_line}, "
                f"lines {item.start_line}-{item.end_line})\n"
                f"Recent commits touching this file:\n{commits_text}\n"
                f"```text\n{item.snippet}\n```"
            )
        sections.append("## Local Source Context\n" + "\n\n".join(snippet_blocks))
    else:
        sections.append(
            "## Local Source Context\n"
            "No matching local repository source files were found."
        )

    if correlation.recent_repo_commits:
        commits_summary = "\n".join(correlation.recent_repo_commits[:25])
        sections.append(
            "## Recent Repository Commits (`git log -n 5 --stat`)\n"
            f"```text\n{commits_summary}\n```"
        )

    sections.append(
        "## Required Output Format\n"
        "Respond with a single ```json fenced block matching this exact concrete template "
        "(use `null` for `suspect_file`, `suspect_line`, `suspect_commit`, or `suggested_patch` "
        "if not supported by evidence; `confidence` must be a float between 0.0 and 1.0):\n"
        f"{_TRIAGE_JSON_TEMPLATE}"
    )

    return "\n\n".join(sections)


async def triage_error_log(
    raw_log: str,
    repo_root: Path,
    config: Settings,
    *,
    llm_client: SparkLLMClient | None = None,
    store: IncidentStore | None = None,
) -> TriageCard:
    """Run the full crash triage pipeline and persist the resulting TriageCard to SQLite."""
    started = time.perf_counter()

    # 1. Redact secrets and PII before any parsing or external LLM call
    redacted_log, log_redactions = redact_sensitive_data(raw_log)

    # 2. Deterministic parse & line bounding
    resolved_repo = Path(repo_root).resolve(strict=False)
    parsed = parse_error_log(
        redacted_log,
        max_lines=config.MAX_LOG_LINES,
        repo_root=resolved_repo,
    )

    # 3. Correlate top in-repo stack frames with local code snippets and git history
    correlation = correlate_with_repo(parsed, resolved_repo)
    total_redactions = log_redactions + correlation.total_redactions

    # 4. Call Spark / configured LLM with structured JSON template + repair retry
    client = llm_client or SparkLLMClient(config)
    messages = [
        {"role": "system", "content": _SYSTEM_PROMPT},
        {"role": "user", "content": _build_triage_prompt(parsed, correlation)},
    ]
    payload, completion = await client.complete_json(
        messages,
        LLMTriagePayload,
        stage="triage",
        temperature=0.1,
    )

    elapsed = round(time.perf_counter() - started, 3)
    incident_id = f"tr-{uuid.uuid4().hex[:12]}"

    card = TriageCard(
        incident_id=incident_id,
        detected_runtime=parsed.detected_runtime,
        exception_type=parsed.exception_type,
        summary_headline=payload.summary_headline.strip(),
        root_cause_explanation=payload.root_cause_explanation.strip(),
        suspect_file=payload.suspect_file,
        suspect_line=payload.suspect_line,
        suspect_commit=payload.suspect_commit,
        suggested_fix_steps=[step.strip() for step in payload.suggested_fix_steps if step.strip()],
        suggested_patch=payload.suggested_patch,
        confidence=max(0.0, min(1.0, float(payload.confidence))),
        redactions_applied=total_redactions,
        total_tokens=completion.total_tokens,
        elapsed_seconds=elapsed,
        created_at=datetime.now(UTC),
    )

    # 5. Persist incident to SQLite
    incident_store = store or IncidentStore(config.DATABASE_PATH)
    incident_store.save_incident(
        card=card,
        redacted_log=parsed.bounded_log,
        repo_path=str(resolved_repo),
        provider_badge=config.provider_badge,
        frames=parsed.frames,
        snippets=correlation.snippets,
    )

    return card
