"""Tests for local source snippet reading and git commit correlation."""

from __future__ import annotations

import subprocess
from pathlib import Path

from app.git_correlator import correlate_with_repo
from app.log_parser import parse_error_log


def test_correlator_reads_snippet_and_redacts_outside_git_repo(tmp_path: Path) -> None:
    src = tmp_path / "service.py"
    code_lines = [f"x_{i} = {i}" for i in range(1, 30)]
    code_lines[14] = 'API_KEY = "ej_secret_should_be_masked_12345"'
    code_lines[15] = "result = 1 / 0"
    src.write_text("\n".join(code_lines) + "\n", encoding="utf-8")

    trace = """Traceback (most recent call last):
  File "service.py", line 16, in run
    result = 1 / 0
ZeroDivisionError: division by zero
"""
    parsed = parse_error_log(trace, repo_root=tmp_path)
    corr = correlate_with_repo(parsed, tmp_path)

    assert corr.is_git_repo is False
    assert corr.recent_repo_commits == []
    assert len(corr.snippets) == 1
    snippet = corr.snippets[0]
    assert snippet.file_path == "service.py"
    assert snippet.focus_line == 16
    assert ">>> 16 | result = 1 / 0" in snippet.snippet
    assert "ej_secret_should_be_masked_12345" not in snippet.snippet
    assert snippet.redactions_applied >= 1
    assert corr.total_redactions >= 1


def test_correlator_rejects_traversal_frame_safely(tmp_path: Path) -> None:
    outside = tmp_path / "secret.py"
    outside.write_text("SECRET = 'nope'\n", encoding="utf-8")
    repo = tmp_path / "workspace"
    repo.mkdir()

    trace = """Traceback (most recent call last):
  File "../secret.py", line 1, in leak
    SECRET = 'nope'
RuntimeError: boom
"""
    parsed = parse_error_log(trace, repo_root=repo)
    corr = correlate_with_repo(parsed, repo)

    assert corr.snippets == []


def test_correlator_extracts_git_commits_in_git_repo(tmp_path: Path) -> None:
    subprocess.run(["git", "init"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(
        ["git", "config", "user.email", "dev@local.test"],
        cwd=tmp_path,
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "config", "user.name", "Local Dev"],
        cwd=tmp_path,
        check=True,
        capture_output=True,
    )

    app_file = tmp_path / "calc.py"
    app_file.write_text("def div(a, b):\n    return a / b\n", encoding="utf-8")
    subprocess.run(["git", "add", "calc.py"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(
        ["git", "commit", "-m", "Add division helper"],
        cwd=tmp_path,
        check=True,
        capture_output=True,
    )

    trace = """Traceback (most recent call last):
  File "calc.py", line 2, in div
    return a / b
ZeroDivisionError: division by zero
"""
    parsed = parse_error_log(trace, repo_root=tmp_path)
    corr = correlate_with_repo(parsed, tmp_path)

    assert corr.is_git_repo is True
    assert len(corr.snippets) == 1
    assert any("Add division helper" in c for c in corr.snippets[0].recent_commits)
    assert any("Add division helper" in c for c in corr.recent_repo_commits)
