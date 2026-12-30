"""Deterministic log and stack-trace parser for Python, pytest, Node/TS, Java, and Docker."""

from __future__ import annotations

import re
from pathlib import Path

from app.schemas import ParsedCrash, RuntimeKind, StackFrame

_PY_FRAME_RE = re.compile(
    r'^\s*File "(?P<file>[^"]+)", line (?P<line>\d+)(?:, in (?P<func>[^\r\n]+))?'
)
_PYTEST_FRAME_RE = re.compile(
    r"^(?P<file>[^\s:]+\.py):(?P<line>\d+):(?:\s+in\s+(?P<func>\S+)|\s+(?P<exc>[A-Za-z_][\w.]*))?"
)
_PY_EXC_RE = re.compile(
    r"^(?P<exc>[A-Za-z_][\w.]*(?:Error|Exception|Warning|Exit|Interrupt|Failure|Timeout))(?::\s*(?P<msg>.*))?$"
)
_PYTEST_E_LINE_RE = re.compile(
    r"^E\s+(?P<exc>[A-Za-z_][\w.]*(?:Error|Exception|AssertionError|Warning))(?::\s*(?P<msg>.*))?$"
)

# Node.js / V8 / TypeScript stack frames
_JS_FRAME_WITH_FN_RE = re.compile(
    r"^\s*at\s+(?:async\s+)?(?P<func>[^\s(]+(?:\s+\[as [^\]]+\])?)"
    r"\s+\((?P<file>.+?):(?P<line>\d+)(?::\d+)?\)\s*$"
)
_JS_FRAME_BARE_RE = re.compile(
    r"^\s*at\s+(?:async\s+)?(?P<file>(?:file://)?[^\s()]+):(?P<line>\d+)(?::\d+)?\s*$"
)
_JS_EXC_RE = re.compile(
    r"^(?P<exc>[A-Za-z_$][\w$]*(?:Error|Exception)):\s*(?P<msg>.*)$"
)

# Java stack frames
_JAVA_FRAME_RE = re.compile(
    r"^\s*at\s+(?P<cls>[\w.$]+)\.(?P<func>[\w$<>]+)\((?P<file>[^:()]+\.java):(?P<line>\d+)\)"
)
_JAVA_EXC_RE = re.compile(
    r'^(?:Exception in thread "[^"]+"\s+|Caused by:\s+)?'
    r"(?P<exc>[\w.$]+(?:Exception|Error|Throwable))(?::\s*(?P<msg>.*))?$"
)

# Docker build / runtime markers
_DOCKER_LINE_RE = re.compile(r"(?P<file>Dockerfile(?:\.[\w.-]+)?):(?P<line>\d+)")
_DOCKER_ERROR_RE = re.compile(
    r"(?:ERROR\s+\[[^\]]+\]\s*(?P<msg1>.+)|"
    r"failed to solve:\s*(?P<msg2>.+)|"
    r"executor failed running\s*(?P<msg3>.+))",
    re.IGNORECASE,
)

_THIRD_PARTY_PATH_MARKERS = (
    "site-packages/",
    "site-packages\\",
    "dist-packages/",
    "dist-packages\\",
    "node_modules/",
    "node_modules\\",
    "node:internal/",
    "internal/modules/",
    "internal/process/",
    "/.venv/",
    "\\.venv\\",
    ".venv/",
    ".venv\\",
    "/venv/",
    "\\venv\\",
    "/usr/lib/python",
    "/usr/local/lib/python",
    "/lib/python3.",
    "/.pyenv/",
    "/_pytest/",
    "/pluggy/",
    "<frozen ",
    "<string>",
    "<stdin>",
    "<module>",
)

_JAVA_THIRD_PARTY_PREFIXES = (
    "java.",
    "javax.",
    "jakarta.",
    "sun.",
    "com.sun.",
    "jdk.",
    "org.junit.",
    "org.springframework.",
    "org.apache.",
    "org.hibernate.",
    "io.netty.",
    "kotlin.",
    "scala.",
)


def bound_log_lines(raw_log: str, max_lines: int = 400) -> tuple[str, bool]:
    """Keep the most relevant top header and bottom exception tail within `max_lines`."""
    lines = raw_log.splitlines()
    if len(lines) <= max_lines:
        return "\n".join(lines), False

    head_count = max(1, int(max_lines * 0.30))
    tail_count = max(1, max_lines - head_count - 1)
    dropped = len(lines) - head_count - tail_count
    bounded = (
        lines[:head_count]
        + [f"... [trace-radar truncated {dropped} middle lines] ..."]
        + lines[-tail_count:]
    )
    return "\n".join(bounded), True


def _detect_runtime(text: str) -> RuntimeKind:
    """Heuristically identify the runtime/tooling that emitted the log."""
    has_pytest_markers = any(
        marker in text
        for marker in (
            "=== FAILURES ===",
            "=== short test summary info ===",
            "==== FAILURES ====",
            "__ test_",
        )
    ) or bool(re.search(r"(?m)^FAILED\s+\S+::\S+", text)) or bool(
        re.search(r"(?m)^platform\s+.+--\s+pytest-", text)
    )
    if has_pytest_markers:
        return "pytest"

    # Also treat `E   AssertionError` + `file.py:12:` as pytest
    if re.search(r"(?m)^E\s+\S+", text) and re.search(r"(?m)^[^\s:]+\.py:\d+:", text):
        return "pytest"

    has_java_frame = bool(
        re.search(r"(?m)^\s*at\s+[\w.$]+\([\w.$]+\.java:\d+\)", text)
        or re.search(r'(?m)^Exception in thread "', text)
        or re.search(r"(?m)^Caused by:\s+[\w.$]+(?:Exception|Error)", text)
    )
    if has_java_frame:
        return "java"

    has_python_tb = "Traceback (most recent call last):" in text or bool(
        re.search(r'(?m)^\s*File "[^"]+", line \d+', text)
    )
    if has_python_tb:
        return "python"

    has_js_frame = bool(
        re.search(r"(?m)^\s*at\s+.*\.(?:[cm]?js|tsx?|jsx):\d+", text)
        or re.search(r"(?m)^\s*at\s+.*\(node:internal/", text)
        or re.search(r"(?m)^\s*at\s+\S+\s+\([^)]+:\d+:\d+\)\s*$", text)
    )
    if has_js_frame:
        return "javascript"

    has_docker = any(
        marker in text
        for marker in (
            "failed to solve:",
            "executor failed running",
            "OCI runtime",
            "Dockerfile",
            "docker-compose",
        )
    ) or bool(re.search(r"(?m)^(?:ERROR\s+\[[^\]]+\]|#\d+\s+ERROR|Step\s+\d+/\d+\s*:)", text))
    if has_docker:
        return "docker"

    return "unknown"


def _classify_in_repo(
    file_path: str,
    *,
    runtime: RuntimeKind,
    repo_root: Path | None = None,
    java_class: str | None = None,
) -> bool:
    """Return True if a frame belongs to user repository code rather than stdlib/vendor."""
    normalized = file_path.replace("\\", "/").strip()
    lower = normalized.lower()

    if not normalized or normalized.startswith("<"):
        return False

    if any(marker in lower for marker in _THIRD_PARTY_PATH_MARKERS):
        return False

    if runtime == "java" and java_class:
        if any(java_class.startswith(prefix) for prefix in _JAVA_THIRD_PARTY_PREFIXES):
            return False

    if runtime == "javascript" and (
        lower.startswith("node:") or lower.startswith("internal/")
    ):
        return False

    if repo_root is not None:
        root = repo_root.resolve(strict=False)
        raw_path = Path(normalized)
        if raw_path.is_absolute():
            resolved = raw_path.resolve(strict=False)
            try:
                resolved.relative_to(root)
                return True
            except ValueError:
                # Could be a container path (e.g. /app/src/foo.py); check suffix match
                for prefix in ("/app/", "/workspace/", "/usr/src/app/", "/src/"):
                    if normalized.startswith(prefix):
                        rel = normalized[len(prefix) :]
                        if (root / rel).exists():
                            return True
                return False

    return True


def _parse_python_and_pytest(
    lines: list[str], runtime: RuntimeKind, repo_root: Path | None
) -> tuple[list[StackFrame], str, str]:
    frames: list[StackFrame] = []
    exception_type = "UnknownError"
    error_message = ""

    for idx, line in enumerate(lines):
        py_match = _PY_FRAME_RE.match(line)
        if py_match:
            file_path = py_match.group("file").strip()
            line_num = int(py_match.group("line"))
            func = (py_match.group("func") or "").strip() or None
            code_line: str | None = None
            if idx + 1 < len(lines):
                nxt = lines[idx + 1]
                if nxt.startswith(("    ", "\t")) and not _PY_FRAME_RE.match(nxt):
                    code_line = nxt.strip()
            frames.append(
                StackFrame(
                    file_path=file_path,
                    line_number=line_num,
                    function_name=func,
                    code_line=code_line,
                    is_in_repo=_classify_in_repo(
                        file_path, runtime=runtime, repo_root=repo_root
                    ),
                )
            )
            continue

        if runtime == "pytest":
            pt_match = _PYTEST_FRAME_RE.match(line.strip())
            if pt_match:
                file_path = pt_match.group("file").strip()
                line_num = int(pt_match.group("line"))
                func = pt_match.group("func")
                exc = pt_match.group("exc")
                code_line = None
                # Look backwards briefly for pytest's `>   failing_code()` indicator
                for back in range(max(0, idx - 8), idx):
                    if lines[back].startswith(">"):
                        code_line = lines[back].lstrip(">").strip()
                if exc and exception_type == "UnknownError":
                    exception_type = exc
                frames.append(
                    StackFrame(
                        file_path=file_path,
                        line_number=line_num,
                        function_name=func,
                        code_line=code_line,
                        is_in_repo=_classify_in_repo(
                            file_path, runtime=runtime, repo_root=repo_root
                        ),
                    )
                )

    # Extract exception type & message (prefer pytest E-lines or bottom exception line)
    for line in lines:
        e_match = _PYTEST_E_LINE_RE.match(line.strip())
        if e_match:
            exception_type = e_match.group("exc")
            error_message = (e_match.group("msg") or "").strip()

    if exception_type == "UnknownError":
        for line in reversed(lines):
            stripped = line.strip()
            if not stripped or stripped.startswith("===") or stripped.startswith("---"):
                continue
            exc_match = _PY_EXC_RE.match(stripped)
            if exc_match:
                exception_type = exc_match.group("exc")
                error_message = (exc_match.group("msg") or "").strip()
                break

    if not error_message:
        for line in reversed(lines):
            stripped = line.strip()
            if stripped.startswith("E   "):
                error_message = stripped[1:].strip()
                break

    return frames, exception_type, error_message


def _parse_javascript(
    lines: list[str], repo_root: Path | None
) -> tuple[list[StackFrame], str, str]:
    frames: list[StackFrame] = []
    exception_type = "UnknownError"
    error_message = ""

    for line in lines:
        stripped = line.strip()
        if exception_type == "UnknownError":
            exc_match = _JS_EXC_RE.match(stripped)
            if exc_match:
                exception_type = exc_match.group("exc")
                error_message = exc_match.group("msg").strip()

        fn_match = _JS_FRAME_WITH_FN_RE.match(line)
        if fn_match:
            raw_file = fn_match.group("file").strip().removeprefix("file://")
            frames.append(
                StackFrame(
                    file_path=raw_file,
                    line_number=int(fn_match.group("line")),
                    function_name=fn_match.group("func").strip(),
                    code_line=None,
                    is_in_repo=_classify_in_repo(
                        raw_file, runtime="javascript", repo_root=repo_root
                    ),
                )
            )
            continue

        bare_match = _JS_FRAME_BARE_RE.match(line)
        if bare_match:
            raw_file = bare_match.group("file").strip().removeprefix("file://")
            frames.append(
                StackFrame(
                    file_path=raw_file,
                    line_number=int(bare_match.group("line")),
                    function_name=None,
                    code_line=None,
                    is_in_repo=_classify_in_repo(
                        raw_file, runtime="javascript", repo_root=repo_root
                    ),
                )
            )

    return frames, exception_type, error_message


def _parse_java(
    lines: list[str], repo_root: Path | None
) -> tuple[list[StackFrame], str, str]:
    frames: list[StackFrame] = []
    exception_type = "UnknownError"
    error_message = ""

    for line in lines:
        stripped = line.strip()
        exc_match = _JAVA_EXC_RE.match(stripped)
        if exc_match:
            # Prefer `Caused by:` root cause if present
            if stripped.startswith("Caused by:") or exception_type == "UnknownError":
                exception_type = exc_match.group("exc")
                error_message = (exc_match.group("msg") or "").strip()

        frame_match = _JAVA_FRAME_RE.match(line)
        if frame_match:
            cls = frame_match.group("cls")
            func = frame_match.group("func")
            file_name = frame_match.group("file")
            line_num = int(frame_match.group("line"))

            pkg_parts = cls.split(".")[:-1]
            rel_java_path = "/".join([*pkg_parts, file_name]) if pkg_parts else file_name

            frames.append(
                StackFrame(
                    file_path=rel_java_path,
                    line_number=line_num,
                    function_name=f"{cls}.{func}",
                    code_line=None,
                    is_in_repo=_classify_in_repo(
                        rel_java_path,
                        runtime="java",
                        repo_root=repo_root,
                        java_class=cls,
                    ),
                )
            )

    return frames, exception_type, error_message


def _parse_docker(
    lines: list[str], repo_root: Path | None
) -> tuple[list[StackFrame], str, str]:
    frames: list[StackFrame] = []
    exception_type = "DockerBuildError"
    error_message = ""

    for line in lines:
        dock_match = _DOCKER_LINE_RE.search(line)
        if dock_match:
            file_path = dock_match.group("file")
            frames.append(
                StackFrame(
                    file_path=file_path,
                    line_number=int(dock_match.group("line")),
                    function_name="Dockerfile",
                    code_line=line.strip(),
                    is_in_repo=_classify_in_repo(
                        file_path, runtime="docker", repo_root=repo_root
                    ),
                )
            )
        err_match = _DOCKER_ERROR_RE.search(line)
        if err_match:
            msg = err_match.group("msg1") or err_match.group("msg2") or err_match.group("msg3")
            if msg:
                error_message = msg.strip()

    # Also capture any embedded Python/JS frames inside container stderr
    py_frames, py_exc, py_msg = _parse_python_and_pytest(lines, "python", repo_root)
    if py_frames:
        frames.extend(py_frames)
        if py_exc != "UnknownError":
            exception_type = py_exc
        if py_msg and not error_message:
            error_message = py_msg

    if not error_message:
        for line in reversed(lines):
            if "error" in line.lower() or "exit code" in line.lower():
                error_message = line.strip()
                break

    return frames, exception_type, error_message


def parse_error_log(
    raw_log: str,
    *,
    max_lines: int = 400,
    repo_root: Path | None = None,
) -> ParsedCrash:
    """Parse raw error logs or stack traces into structured frames and metadata."""
    bounded_log, truncated = bound_log_lines(raw_log, max_lines=max_lines)
    lines = bounded_log.splitlines()
    runtime = _detect_runtime(bounded_log)

    if runtime in ("python", "pytest"):
        frames, exception_type, error_message = _parse_python_and_pytest(
            lines, runtime, repo_root
        )
    elif runtime == "javascript":
        frames, exception_type, error_message = _parse_javascript(lines, repo_root)
    elif runtime == "java":
        frames, exception_type, error_message = _parse_java(lines, repo_root)
    elif runtime == "docker":
        frames, exception_type, error_message = _parse_docker(lines, repo_root)
    else:
        frames = []
        exception_type = "RuntimeError"
        error_message = ""
        for line in reversed(lines):
            stripped = line.strip()
            if stripped and any(
                kw in stripped.lower() for kw in ("error", "exception", "fatal", "failed", "panic")
            ):
                error_message = stripped
                break
        if not error_message:
            non_empty = [ln.strip() for ln in lines if ln.strip()]
            error_message = non_empty[-1] if non_empty else ""

    return ParsedCrash(
        detected_runtime=runtime,
        exception_type=exception_type,
        error_message=error_message,
        frames=frames,
        bounded_log=bounded_log,
        truncated=truncated,
    )
