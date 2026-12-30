"""Workspace path jailing and deterministic secret/PII redaction."""

from __future__ import annotations

import re
from pathlib import Path

_ALREADY_REDACTED = "[REDACTED_"

# Ordered carefully so prefixed secrets & structured assignments are masked first
# without interfering with later generic patterns.
_BEARER_RE = re.compile(r"(?i)(\bBearer\s+)([A-Za-z0-9\-._~+/]+=*)")

_API_KEY_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\bej_[A-Za-z0-9_\-]{6,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_\-]{8,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\bghp_[A-Za-z0-9]{10,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{10,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\bglpat-[A-Za-z0-9_\-]{10,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"\bgsk_[A-Za-z0-9]{10,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\bAIza[0-9A-Za-z_\-]{20,}\b"), "[REDACTED_API_KEY]"),
]

# `.env`-style, JSON-style, and inline key=value secrets
_ENV_ASSIGNMENT_RE = re.compile(
    r"(?i)(\b(?:export\s+)?[A-Z0-9_]*(?:SECRET|PASSWORD|PASSWD|TOKEN|API_KEY|PRIVATE_KEY|ACCESS_KEY|AUTH_KEY)[A-Z0-9_]*[\"']?\s*[=:]\s*)"
    r"([\"']?)([^\s\"'#,;)}\]&]+)\2"
)

# Sensitive query params (trade IDs, UUIDs, account/session identifiers when tagged)
_SENSITIVE_QUERY_RE = re.compile(
    r"(?i)([?&](?:trade_id|order_id|account_id|client_id|session_id|ssn|tax_id|uuid|secret|token|api_key|password)=)"
    r"([^&\s\"'#)]+)"
)

# Tagged UUID / trade-ID key=value in logs
_TAGGED_SENSITIVE_ID_RE = re.compile(
    r"(?i)(\b(?:trade_id|order_id|account_id|ssn|tax_id|sensitive_uuid)\s*[=:]\s*)"
    r"([\"']?)([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[A-Za-z0-9_\-]{6,})\2"
)

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")

_IPV4_RE = re.compile(
    r"(?<![vV0-9.])\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}"
    r"(?:25[0-5]|2[0-4]\d|1?\d?\d)\b(?![0-9.])"
)

_PHONE_RE = re.compile(
    r"(?<!\w)(?:\+\d{1,3}[\s.-]?)?(?:\(\d{2,4}\)[\s.-]?|\d{3}[\s.-])\d{3}[\s.-]\d{4}\b"
)


def resolve_safe_path(repo_root: Path, rel_path: str) -> Path:
    """Resolve `rel_path` strictly inside `repo_root`, following symlinks.

    Raises:
        PermissionError: If `rel_path` is empty, contains null bytes, or resolves
            outside `repo_root` (including via `..` traversal or symlinks).
    """
    if not rel_path or "\x00" in rel_path:
        raise PermissionError("Invalid empty or null-containing path.")

    root = Path(repo_root).resolve(strict=False)
    raw = Path(rel_path)
    candidate = (raw if raw.is_absolute() else (root / raw)).resolve(strict=False)

    try:
        candidate.relative_to(root)
    except ValueError as exc:
        raise PermissionError(
            f"Path '{rel_path}' escapes workspace root '{root}'."
        ) from exc

    return candidate


def _replace_group(
    pattern: re.Pattern[str],
    text: str,
    replacement_token: str,
    value_group: int = 2,
    prefix_group: int = 1,
) -> tuple[str, int]:
    """Replace matched secret values while skipping already-redacted placeholders."""
    count = 0

    def _sub(match: re.Match[str]) -> str:
        nonlocal count
        val = match.group(value_group)
        if _ALREADY_REDACTED in val:
            return match.group(0)
        count += 1
        return f"{match.group(prefix_group)}{replacement_token}"

    return pattern.sub(_sub, text), count


def redact_sensitive_data(text: str) -> tuple[str, int]:
    """Mask secrets, tokens, credentials, and PII before sending data to an LLM.

    Returns:
        A tuple of `(redacted_text, redaction_count)`.
    """
    if not text:
        return text, 0

    total = 0
    redacted = text

    # 1. Authorization Bearer tokens
    redacted, n = _replace_group(_BEARER_RE, redacted, "[REDACTED_TOKEN]", value_group=2)
    total += n

    # 2. Prefixed API keys & cloud keys
    for pattern, token in _API_KEY_PATTERNS:
        redacted, n = pattern.subn(token, redacted)
        total += n

    # 3. `.env`-style and inline secret/password/token/api_key assignments
    redacted, n = _replace_group(
        _ENV_ASSIGNMENT_RE, redacted, "[REDACTED_SECRET]", value_group=3, prefix_group=1
    )
    total += n

    # 4. Sensitive query parameters (e.g. ?trade_id=..., &uuid=...)
    redacted, n = _replace_group(
        _SENSITIVE_QUERY_RE, redacted, "[REDACTED_PARAM]", value_group=2, prefix_group=1
    )
    total += n

    # 5. Tagged UUID / trade ID key=value fields
    redacted, n = _replace_group(
        _TAGGED_SENSITIVE_ID_RE, redacted, "[REDACTED_ID]", value_group=3, prefix_group=1
    )
    total += n

    # 6. Email addresses
    redacted, n = _EMAIL_RE.subn("[REDACTED_EMAIL]", redacted)
    total += n

    # 7. IPv4 addresses
    redacted, n = _IPV4_RE.subn("[REDACTED_IP]", redacted)
    total += n

    # 8. Phone numbers
    redacted, n = _PHONE_RE.subn("[REDACTED_PHONE]", redacted)
    total += n

    return redacted, total
