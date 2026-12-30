"""Correlate parsed stack frames with local repository source lines and git history."""

from __future__ import annotations

import subprocess
from pathlib import Path

from app.schemas import CodeSnippet, GitCorrelation, ParsedCrash, StackFrame
from app.security import redact_sensitive_data, resolve_safe_path

_CONTAINER_PREFIXES = ("/app/", "/workspace/", "/usr/src/app/", "/src/")
_JAVA_SOURCE_ROOTS = ("src/main/java/", "src/test/java/", "src/")


def _run_git(repo_root: Path, args: list[str], timeout: float = 5.0) -> tuple[bool, str]:
    """Execute a read-only git command safely without raising if git is absent."""
    try:
        proc = subprocess.run(
            ["git", "-C", str(repo_root), *args],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (FileNotFoundError, OSError, subprocess.TimeoutExpired):
        return False, ""
    if proc.returncode != 0:
        return False, ""
    return True, proc.stdout.strip()


def is_git_repository(repo_root: Path) -> bool:
    """Return True if `repo_root` is inside a valid git working tree."""
    ok, out = _run_git(repo_root, ["rev-parse", "--is-inside-work-tree"])
    return ok and out.lower() == "true"


def _resolve_frame_file(repo_root: Path, frame: StackFrame, runtime: str) -> Path | None:
    """Resolve a frame's file path inside `repo_root`, rejecting any escape."""
    raw = frame.file_path.strip()
    if not raw or ".." in Path(raw).parts:
        return None

    candidates: list[str] = [raw]

    # Support container mount prefixes if the traceback came from Docker
    normalized = raw.replace("\\", "/")
    for prefix in _CONTAINER_PREFIXES:
        if normalized.startswith(prefix):
            candidates.append(normalized[len(prefix) :])

    if runtime == "java" and not Path(raw).is_absolute():
        for src_root in _JAVA_SOURCE_ROOTS:
            candidates.append(f"{src_root}{normalized}")

    for candidate in candidates:
        try:
            resolved = resolve_safe_path(repo_root, candidate)
        except PermissionError:
            continue
        if resolved.is_file():
            return resolved

    return None


def _read_numbered_snippet(
    file_path: Path, focus_line: int, context_lines: int
) -> tuple[int, int, str]:
    """Read `±context_lines` around `focus_line` and format with line numbers."""
    text = file_path.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()
    if not lines:
        return 1, 1, ""

    clamped_focus = max(1, min(focus_line, len(lines)))
    start = max(1, clamped_focus - context_lines)
    end = min(len(lines), clamped_focus + context_lines)

    width = len(str(end))
    formatted: list[str] = []
    for line_no in range(start, end + 1):
        marker = ">>>" if line_no == clamped_focus else "   "
        formatted.append(f"{marker} {line_no:>{width}} | {lines[line_no - 1]}")

    return start, end, "\n".join(formatted)


def _select_top_in_repo_frames(parsed: ParsedCrash, max_frames: int) -> list[StackFrame]:
    """Select up to `max_frames` unique in-repo frames closest to the crash site."""
    in_repo = [f for f in parsed.frames if f.is_in_repo and f.line_number is not None]
    # In Python/pytest tracebacks, the deepest (bottom) frame is closest to the crash.
    ordered = (
        list(reversed(in_repo))
        if parsed.detected_runtime in ("python", "pytest")
        else in_repo
    )

    selected: list[StackFrame] = []
    seen: set[tuple[str, int | None]] = set()
    for frame in ordered:
        key = (frame.file_path, frame.line_number)
        if key in seen:
            continue
        seen.add(key)
        selected.append(frame)
        if len(selected) >= max_frames:
            break
    return selected


def correlate_with_repo(
    parsed: ParsedCrash,
    repo_root: Path,
    *,
    context_lines: int = 12,
    max_frames: int = 3,
) -> GitCorrelation:
    """Read local source context (`±12` lines) and recent git commits for top in-repo frames."""
    root = Path(repo_root).resolve(strict=False)
    git_available = root.exists() and is_git_repository(root)

    snippets: list[CodeSnippet] = []
    total_redactions = 0

    for frame in _select_top_in_repo_frames(parsed, max_frames=max_frames):
        resolved = _resolve_frame_file(root, frame, parsed.detected_runtime)
        if resolved is None or frame.line_number is None:
            continue

        rel_display = str(resolved.relative_to(root))
        try:
            start, end, raw_snippet = _read_numbered_snippet(
                resolved, frame.line_number, context_lines=context_lines
            )
        except OSError:
            continue

        redacted_snippet, red_count = redact_sensitive_data(raw_snippet)
        total_redactions += red_count

        file_commits: list[str] = []
        if git_available:
            ok, out = _run_git(root, ["log", "-n", "5", "--oneline", "--", rel_display])
            if ok and out:
                redacted_commits, c_red = redact_sensitive_data(out)
                total_redactions += c_red
                file_commits = [
                    line.strip()
                    for line in redacted_commits.splitlines()
                    if line.strip()
                ]

        snippets.append(
            CodeSnippet(
                file_path=rel_display,
                focus_line=frame.line_number,
                start_line=start,
                end_line=end,
                snippet=redacted_snippet,
                recent_commits=file_commits,
                redactions_applied=red_count,
            )
        )

    recent_repo_commits: list[str] = []
    if git_available:
        ok, stat_out = _run_git(root, ["log", "-n", "5", "--stat", "--oneline"])
        if ok and stat_out:
            redacted_stat, s_red = redact_sensitive_data(stat_out)
            total_redactions += s_red
            recent_repo_commits = [
                line.rstrip() for line in redacted_stat.splitlines() if line.strip()
            ]

    return GitCorrelation(
        is_git_repo=git_available,
        snippets=snippets,
        recent_repo_commits=recent_repo_commits,
        total_redactions=total_redactions,
    )
