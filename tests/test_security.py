"""Tests for workspace path jailing and secret/PII redaction."""

from __future__ import annotations

from pathlib import Path

import pytest

from app.security import redact_sensitive_data, resolve_safe_path


def test_resolve_safe_path_allows_in_repo_file(tmp_path: Path) -> None:
    target = tmp_path / "app" / "service.py"
    target.parent.mkdir(parents=True)
    target.write_text("print('ok')\n", encoding="utf-8")

    resolved = resolve_safe_path(tmp_path, "app/service.py")
    assert resolved == target.resolve()


def test_resolve_safe_path_rejects_parent_traversal(tmp_path: Path) -> None:
    with pytest.raises(PermissionError):
        resolve_safe_path(tmp_path, "../outside.txt")

    with pytest.raises(PermissionError):
        resolve_safe_path(tmp_path, "nested/../../etc/passwd")


def test_resolve_safe_path_rejects_absolute_escape(tmp_path: Path) -> None:
    with pytest.raises(PermissionError):
        resolve_safe_path(tmp_path, "/etc/passwd")


def test_resolve_safe_path_rejects_symlink_escape(tmp_path: Path) -> None:
    outside = tmp_path.parent / "outside_secret.txt"
    outside.write_text("TOP_SECRET", encoding="utf-8")

    workspace = tmp_path / "repo"
    workspace.mkdir()
    link = workspace / "evil_link.txt"
    link.symlink_to(outside)

    try:
        with pytest.raises(PermissionError):
            resolve_safe_path(workspace, "evil_link.txt")
    finally:
        outside.unlink(missing_ok=True)


def test_redact_api_keys_and_bearer_tokens() -> None:
    raw = (
        "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig\n"
        "Spark key: ej_live_1234567890abcdef\n"
        "OpenAI: sk-proj-abcd1234efgh5678\n"
        "GitHub: ghp_1234567890abcdef1234567890\n"
        "PAT: github_pat_11AAAAAA_bbbbbbbbbb\n"
        "GitLab: glpat-abcdefghij123456\n"
        "AWS: AKIAIOSFODNN7EXAMPLE\n"
    )
    redacted, count = redact_sensitive_data(raw)

    assert count >= 7
    assert "eyJhbGciOiJIUzI1NiJ9" not in redacted
    assert "ej_live_1234567890abcdef" not in redacted
    assert "sk-proj-abcd1234efgh5678" not in redacted
    assert "ghp_1234567890abcdef1234567890" not in redacted
    assert "github_pat_11AAAAAA_bbbbbbbbbb" not in redacted
    assert "glpat-abcdefghij123456" not in redacted
    assert "AKIAIOSFODNN7EXAMPLE" not in redacted
    assert "Authorization: Bearer [REDACTED_TOKEN]" in redacted
    assert "[REDACTED_AWS_KEY]" in redacted


def test_redact_env_assignments_and_pii() -> None:
    raw = (
        "DB_PASSWORD=super_secret_pw\n"
        "CLIENT_SECRET='my-client-secret'\n"
        "API_KEY=custom_raw_value_999\n"
        "Contact: alice.smith@example.com or +1-555-867-5309 from 192.168.1.42\n"
        "GET /api/trades?trade_id=550e8400-e29b-41d4-a716-446655440000&ok=1\n"
    )
    redacted, count = redact_sensitive_data(raw)

    assert count >= 7
    assert "super_secret_pw" not in redacted
    assert "my-client-secret" not in redacted
    assert "custom_raw_value_999" not in redacted
    assert "alice.smith@example.com" not in redacted
    assert "555-867-5309" not in redacted
    assert "192.168.1.42" not in redacted
    assert "550e8400-e29b-41d4-a716-446655440000" not in redacted
    assert "[REDACTED_SECRET]" in redacted
    assert "[REDACTED_EMAIL]" in redacted
    assert "[REDACTED_PHONE]" in redacted
    assert "[REDACTED_IP]" in redacted
    assert "[REDACTED_PARAM]" in redacted


def test_redact_json_style_secrets_and_preserve_versions() -> None:
    raw = (
        '{"api_key": "raw_json_secret_abc", "db_password": "pw_value_42"}\n'
        "Runtime: Python 3.12.16 release v1.2.3.4\n"
    )
    redacted, count = redact_sensitive_data(raw)

    assert count == 2
    assert "raw_json_secret_abc" not in redacted
    assert "pw_value_42" not in redacted
    assert "Python 3.12.16" in redacted
    assert "v1.2.3.4" in redacted
