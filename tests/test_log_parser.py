"""Tests for deterministic stack-trace parsing across runtimes."""

from __future__ import annotations

from app.log_parser import parse_error_log


def test_parse_python_traceback_and_frame_classification() -> None:
    trace = """Traceback (most recent call last):
  File "/usr/local/lib/python3.12/site-packages/uvicorn/main.py", line 112, in run
    server.run()
  File "app/orders.py", line 42, in calculate_total
    return total / count
ZeroDivisionError: division by zero
"""
    parsed = parse_error_log(trace)

    assert parsed.detected_runtime == "python"
    assert parsed.exception_type == "ZeroDivisionError"
    assert parsed.error_message == "division by zero"
    assert len(parsed.frames) == 2
    assert parsed.frames[0].is_in_repo is False
    assert parsed.frames[1].is_in_repo is True
    assert parsed.frames[1].file_path == "app/orders.py"
    assert parsed.frames[1].line_number == 42
    assert parsed.frames[1].function_name == "calculate_total"
    assert parsed.frames[1].code_line == "return total / count"


def test_parse_pytest_failure() -> None:
    trace = """============================= FAILURES ==============================
__________________________ test_discount ___________________________

    def test_discount():
>       assert apply_discount(100, 1.5) == 50
E       ValueError: discount rate must be <= 1.0

tests/test_pricing.py:18: ValueError
app/pricing.py:27: in apply_discount
FAILED tests/test_pricing.py::test_discount - ValueError: discount rate must be <= 1.0
"""
    parsed = parse_error_log(trace)

    assert parsed.detected_runtime == "pytest"
    assert parsed.exception_type == "ValueError"
    assert "discount rate" in parsed.error_message
    repo_files = [f.file_path for f in parsed.frames if f.is_in_repo]
    assert "tests/test_pricing.py" in repo_files
    assert "app/pricing.py" in repo_files


def test_parse_javascript_node_traceback() -> None:
    trace = """TypeError: Cannot read properties of undefined (reading 'amount')
    at computeInvoice (src/billing/invoice.ts:64:19)
    at processTicksAndRejections (node:internal/process/task_queues:95:5)
    at Layer.handle (/project/node_modules/express/lib/router/layer.js:95:5)
"""
    parsed = parse_error_log(trace)

    assert parsed.detected_runtime == "javascript"
    assert parsed.exception_type == "TypeError"
    assert "amount" in parsed.error_message
    assert len(parsed.frames) == 3
    assert parsed.frames[0].is_in_repo is True
    assert parsed.frames[0].file_path == "src/billing/invoice.ts"
    assert parsed.frames[0].line_number == 64
    assert parsed.frames[1].is_in_repo is False
    assert parsed.frames[2].is_in_repo is False


def test_parse_java_stacktrace() -> None:
    trace = (
        'Exception in thread "main" java.lang.NullPointerException: '
        'Cannot invoke "String.trim()" because "user" is null\n'
        "\tat com.acme.auth.TokenValidator.validate(TokenValidator.java:51)\n"
        "\tat java.base/java.util.Optional.map(Optional.java:260)\n"
        "\tat org.springframework.web.servlet.FrameworkServlet.service("
        "FrameworkServlet.java:885)\n"
    )
    parsed = parse_error_log(trace)

    assert parsed.detected_runtime == "java"
    assert parsed.exception_type == "java.lang.NullPointerException"
    assert len(parsed.frames) >= 2
    assert parsed.frames[0].is_in_repo is True
    assert parsed.frames[0].file_path == "com/acme/auth/TokenValidator.java"
    assert parsed.frames[0].line_number == 51
    # Spring frame should be flagged as third-party
    spring_frames = [f for f in parsed.frames if "springframework" in (f.function_name or "")]
    assert spring_frames and spring_frames[0].is_in_repo is False


def test_log_line_bounding_preserves_header_and_tail() -> None:
    lines = ["HEADER_START"] + [f"noise line {i}" for i in range(600)] + ["ValueError: tail boom"]
    parsed = parse_error_log("\n".join(lines), max_lines=50)

    assert parsed.truncated is True
    assert "HEADER_START" in parsed.bounded_log
    assert "ValueError: tail boom" in parsed.bounded_log
    assert len(parsed.bounded_log.splitlines()) <= 50


def test_parse_docker_build_failure() -> None:
    trace = (
        "#8 [builder 4/6] RUN uv sync --frozen\n"
        "#8 ERROR: process \"/bin/sh -c uv sync --frozen\" did not complete successfully\n"
        "------\n"
        "Dockerfile:14\n"
        "ERROR: failed to solve: executor failed running [/bin/sh -c uv sync --frozen]\n"
    )
    parsed = parse_error_log(trace)

    assert parsed.detected_runtime == "docker"
    assert any(f.file_path == "Dockerfile" and f.line_number == 14 for f in parsed.frames)
    assert "uv sync" in parsed.error_message


def test_parse_generic_stderr_fallback() -> None:
    trace = "2026-12-30 INFO Booting worker\n2026-12-30 FATAL Database connection refused\n"
    parsed = parse_error_log(trace)

    assert parsed.detected_runtime == "unknown"
    assert "Database connection refused" in parsed.error_message
