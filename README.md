# Trace-Radar — Smart Log & Crash Explainer

**Trace-Radar** is a lightweight, local-first debugging assistant powered by **Spark by Elenjical (`ornith-1.5-35b`)**. Pipe or paste raw error logs and stack traces (Python, `pytest`, Node.js/TypeScript, Java, Docker, or generic `stderr`), and Trace-Radar automatically:

1. **Redacts secrets & PII locally** (`ej_`, `sk-`, `ghp_`, `AKIA`, `Bearer` tokens, `.env` secrets, emails, phone numbers, IPv4 addresses, and tagged trade/UUID parameters).
2. **Deterministically parses stack frames** and separates in-repo code from third-party libraries (`site-packages`, `node_modules`, stdlib).
3. **Correlates local source context (`±12` lines, path-jailed)** and recent `git log` commits touching the failing files.
4. **Generates a 5-Second Triage Card** via Spark SSE streaming with plain-English root cause, probable offending file/line/commit, confidence score, and the smallest fix to try first — persisted in local SQLite history.

## Quickstart

```bash
cd trace-radar
cp .env.example .env
# Add your Spark API key (ej_...) to .env
uv sync
```

### Verify Environment

```bash
uv run python cli.py doctor
```

### Pipe Live Failures Straight from Your Terminal

```bash
pytest 2>&1 | uv run python cli.py pipe
```

### Analyze a Saved Log File

```bash
uv run python cli.py analyze path/to/crash.log --repo .
```

### Launch the Dark Diagnostic HUD

```bash
uv run python cli.py ui --port 8088 --repo .
```

## Spark Auto-Detection

`LLM_PROVIDER=auto` automatically resolves to **Spark by Elenjical** (`ornith-1.5-35b` with SSE streaming and `X-Elenjical-*` telemetry headers) whenever any of the following is present:

- `LLM_API_KEY` starts with `ej_`
- `ELENJICAL_API_KEY` or `SPARK_API_KEY` is set
- `LLM_BASE_URL` or `ELENJICAL_API_URL` contains `spark.elenjical` or `appproxyspark-elenjicalsolutions.msappproxy.net`
- `LLM_MODEL` starts with `ornith` or `elenjical/` (the `elenjical/` prefix is stripped automatically)

## Development & Tests

```bash
uv run pytest
uv run ruff check .
```
