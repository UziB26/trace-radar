"""Typer CLI for Trace-Radar: `pipe`, `analyze`, `ui`, and `doctor`."""

from __future__ import annotations

import asyncio
import shutil
import sys
import threading
import webbrowser
from pathlib import Path

import typer
import uvicorn
from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.syntax import Syntax
from rich.table import Table
from rich.text import Text

from app.config import Settings, load_settings
from app.db import IncidentStore
from app.git_correlator import is_git_repository
from app.llm_client import LLMConfigurationError, LLMResponseError, SparkLLMClient
from app.main import create_app
from app.schemas import TriageCard
from app.security import redact_sensitive_data
from app.triager import triage_error_log

cli = typer.Typer(
    name="trace-radar",
    help="Trace-Radar: Smart Log & Crash Explainer powered by Spark by Elenjical.",
    no_args_is_help=True,
)
console = Console()


def _render_triage_card(card: TriageCard, provider_badge: str) -> None:
    """Render a crisp, high-contrast Rich Triage Card in the terminal."""
    confidence_pct = round(card.confidence * 100)
    if confidence_pct >= 80:
        conf_color = "bright_green"
    elif confidence_pct >= 55:
        conf_color = "cyan"
    else:
        conf_color = "yellow"

    header = Text()
    header.append(f" {card.detected_runtime.upper()} ", style="bold black on bright_cyan")
    header.append(" ")
    header.append(f" {card.exception_type} ", style="bold white on red")
    header.append("  ")
    header.append(f"Confidence: {confidence_pct}%", style=f"bold {conf_color}")
    header.append(f"  |  Masked: {card.redactions_applied}", style="green")
    header.append(f"  |  {card.total_tokens} tok · {card.elapsed_seconds:.2f}s", style="dim")

    body_lines: list[str] = [
        f"[bold white]{card.summary_headline}[/bold white]",
        "",
    ]

    if card.suspect_file:
        loc = f"{card.suspect_file}:{card.suspect_line}" if card.suspect_line else card.suspect_file
        body_lines.append(f"[bold cyan]Suspect Target:[/bold cyan] [white]{loc}[/white]")
    if card.suspect_commit:
        body_lines.append(
            f"[bold yellow]Suspect Commit:[/bold yellow] [white]{card.suspect_commit}[/white]"
        )
    if card.suspect_file or card.suspect_commit:
        body_lines.append("")

    body_lines.append("[bold cyan]Root Cause[/bold cyan]")
    body_lines.append(card.root_cause_explanation)

    if card.suggested_fix_steps:
        body_lines.append("")
        body_lines.append("[bold cyan]Smallest Fix to Try First[/bold cyan]")
        for idx, step in enumerate(card.suggested_fix_steps, start=1):
            body_lines.append(f"  [bold bright_cyan]{idx}.[/bold bright_cyan] {step}")

    console.print()
    console.print(header)
    console.print(
        Panel(
            "\n".join(body_lines),
            title=f"[bold bright_cyan]TRACE-RADAR // {card.incident_id}[/bold bright_cyan]",
            subtitle=f"[dim]{provider_badge}[/dim]",
            border_style="bright_cyan",
            box=box.ROUNDED,
            padding=(1, 2),
        )
    )

    if card.suggested_patch and card.suggested_patch.strip():
        is_diff = "--- " in card.suggested_patch or "@@" in card.suggested_patch
        lexer = "diff" if is_diff else "python"
        console.print(
            Panel(
                Syntax(card.suggested_patch.strip(), lexer, theme="monokai", word_wrap=True),
                title="[bold cyan]Suggested Patch[/bold cyan]",
                border_style="blue",
                box=box.ROUNDED,
            )
        )


def _execute_triage(raw_log: str, repo: Path) -> None:
    cfg = load_settings()
    if not raw_log.strip():
        console.print("[bold red]Error:[/bold red] Empty log input. Nothing to analyze.")
        raise typer.Exit(code=1)

    if not repo.exists() or not repo.is_dir():
        console.print(f"[bold red]Error:[/bold red] Repo path is not a valid directory: {repo}")
        raise typer.Exit(code=1)

    with console.status(
        f"[bold cyan]Scanning crash with {cfg.provider_badge}...[/bold cyan]",
        spinner="dots",
    ):
        try:
            card = asyncio.run(triage_error_log(raw_log=raw_log, repo_root=repo, config=cfg))
        except LLMConfigurationError as exc:
            console.print(f"[bold yellow]Configuration required:[/bold yellow] {exc}")
            raise typer.Exit(code=2) from exc
        except (LLMResponseError, Exception) as exc:
            console.print(f"[bold red]Triage failed:[/bold red] {exc}")
            raise typer.Exit(code=1) from exc

    _render_triage_card(card, cfg.provider_badge)


@cli.command("pipe")
def pipe_command(
    repo: Path = typer.Option(
        Path("."),
        "--repo",
        "-r",
        help="Local repository root used for source & git correlation.",
    ),
) -> None:
    """Read a traceback directly from stdin and print a Rich Triage Card."""
    if sys.stdin.isatty():
        console.print(
            "[yellow]No piped input detected.[/yellow] Example:\n"
            "  [cyan]pytest 2>&1 | uv run python cli.py pipe[/cyan]"
        )
        raise typer.Exit(code=1)

    raw_log = sys.stdin.read()
    _execute_triage(raw_log, repo)


@cli.command("analyze")
def analyze_command(
    log_file: Path = typer.Argument(..., help="Path to a saved log or traceback file."),
    repo: Path = typer.Option(
        Path("."),
        "--repo",
        "-r",
        help="Local repository root used for source & git correlation.",
    ),
) -> None:
    """Analyze a saved log file and print a Rich Triage Card."""
    if not log_file.is_file():
        console.print(f"[bold red]Error:[/bold red] Log file not found: {log_file}")
        raise typer.Exit(code=1)

    raw_log = log_file.read_text(encoding="utf-8", errors="replace")
    _execute_triage(raw_log, repo)


@cli.command("ui")
def ui_command(
    port: int = typer.Option(8088, "--port", "-p", help="Port for the local HUD server."),
    host: str = typer.Option("127.0.0.1", "--host", help="Bind host for the local HUD server."),
    repo: Path = typer.Option(
        Path("."),
        "--repo",
        "-r",
        help="Default local repository path pre-populated in the HUD.",
    ),
    no_browser: bool = typer.Option(
        False,
        "--no-browser",
        help="Do not auto-open the web browser on launch.",
    ),
) -> None:
    """Launch the FastAPI J.A.R.V.I.S.-style diagnostic HUD and open your browser."""
    cfg = load_settings()
    resolved_repo = repo.resolve(strict=False)
    updated_cfg = Settings(
        **{
            **cfg.model_dump(),
            "DEFAULT_REPO_PATH": resolved_repo,
        }
    )
    app = create_app(updated_cfg)
    url = f"http://{host}:{port}"

    console.print(
        Panel(
            f"[bold bright_cyan]TRACE-RADAR HUD[/bold bright_cyan] "
            f"running at [link={url}]{url}[/link]\n"
            f"[dim]LLM:[/dim] [white]{updated_cfg.provider_badge}[/white]   "
            f"[dim]Repo:[/dim] [white]{resolved_repo}[/white]",
            border_style="bright_cyan",
            box=box.ROUNDED,
        )
    )

    if not no_browser:
        timer = threading.Timer(0.9, webbrowser.open, args=[url])
        timer.daemon = True
        timer.start()

    uvicorn.run(app, host=host, port=port, log_level="info")


@cli.command("doctor")
def doctor_command(
    repo: Path = typer.Option(
        Path("."),
        "--repo",
        "-r",
        help="Repository path to check for git availability.",
    ),
) -> None:
    """Verify SQLite storage, git availability, secret redaction, and Spark connectivity."""
    cfg = load_settings()
    store = IncidentStore(cfg.DATABASE_PATH)

    # 1. SQLite check
    db_ok, db_detail = store.check_health()

    # 2. Git check
    git_bin = shutil.which("git")
    in_git_repo = is_git_repository(repo) if git_bin else False
    if git_bin and in_git_repo:
        git_ok, git_detail = True, f"git found ({git_bin}); repo detected at {repo.resolve()}"
    elif git_bin:
        git_ok = True
        git_detail = (
            f"git found ({git_bin}); {repo.resolve()} is not a git repo "
            "(graceful fallback active)"
        )
    else:
        git_ok, git_detail = False, "git binary not found in PATH"

    # 3. Secret redaction self-test
    sample = (
        "Authorization: Bearer tok_secret12345 "
        "LLM_API_KEY=ej_demo987654321 "
        "DB_PASSWORD=supersecret "
        "user=dev@example.com ip=10.24.8.15"
    )
    redacted, red_count = redact_sensitive_data(sample)
    redaction_ok = (
        red_count >= 5
        and "tok_secret12345" not in redacted
        and "ej_demo987654321" not in redacted
        and "supersecret" not in redacted
        and "dev@example.com" not in redacted
        and "10.24.8.15" not in redacted
    )
    redaction_detail = (
        f"Self-test passed ({red_count} patterns masked)"
        if redaction_ok
        else f"Self-test failed: {redacted}"
    )

    # 4. Spark / LLM connectivity check
    client = SparkLLMClient(cfg)
    llm_ok, llm_detail = asyncio.run(client.check_connectivity())

    table = Table(
        title="TRACE-RADAR // SYSTEM DIAGNOSTICS",
        box=box.ROUNDED,
        border_style="bright_cyan",
        header_style="bold cyan",
    )
    table.add_column("Check", style="bold white", width=22)
    table.add_column("Status", width=10)
    table.add_column("Details")

    checks = [
        ("SQLite History", db_ok, db_detail),
        ("Git Correlator", git_ok, git_detail),
        ("Secret/PII Redactor", redaction_ok, redaction_detail),
        (f"LLM ({cfg.provider_badge})", llm_ok, llm_detail),
    ]

    for name, ok, detail in checks:
        badge = "[bold green]PASS[/bold green]" if ok else "[bold yellow]WARN[/bold yellow]"
        table.add_row(name, badge, detail)

    console.print()
    console.print(table)
    console.print(
        f"[dim]Provider={cfg.resolved_provider} | Model={cfg.resolved_model} | "
        f"Stream={'on' if cfg.resolved_stream else 'off'} | BaseURL={cfg.resolved_base_url}[/dim]\n"
    )


if __name__ == "__main__":
    cli()
