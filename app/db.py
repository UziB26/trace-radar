"""Lightweight SQLite persistence for crash incidents and triage cards."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from app.schemas import CodeSnippet, IncidentDetail, StackFrame, TriageCard

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS incidents (
    incident_id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    repo_path TEXT NOT NULL,
    provider_badge TEXT NOT NULL,
    detected_runtime TEXT NOT NULL,
    exception_type TEXT NOT NULL,
    summary_headline TEXT NOT NULL,
    confidence REAL NOT NULL,
    redactions_applied INTEGER NOT NULL,
    total_tokens INTEGER NOT NULL,
    elapsed_seconds REAL NOT NULL,
    card_json TEXT NOT NULL,
    redacted_log TEXT NOT NULL,
    frames_json TEXT NOT NULL,
    snippets_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_incidents_created_at
ON incidents (created_at DESC);
"""


class IncidentStore:
    """SQLite-backed store for historical crash diagnoses."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)

    def _connect(self) -> sqlite3.Connection:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def init_db(self) -> None:
        """Ensure the SQLite database file and schema exist."""
        with self._connect() as conn:
            conn.executescript(_SCHEMA_SQL)

    def save_incident(
        self,
        *,
        card: TriageCard,
        redacted_log: str,
        repo_path: str,
        provider_badge: str,
        frames: list[StackFrame] | None = None,
        snippets: list[CodeSnippet] | None = None,
    ) -> None:
        """Persist a completed TriageCard and its redacted evidence."""
        self.init_db()
        frames_json = json.dumps([f.model_dump(mode="json") for f in (frames or [])])
        snippets_json = json.dumps([s.model_dump(mode="json") for s in (snippets or [])])

        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO incidents (
                    incident_id,
                    created_at,
                    repo_path,
                    provider_badge,
                    detected_runtime,
                    exception_type,
                    summary_headline,
                    confidence,
                    redactions_applied,
                    total_tokens,
                    elapsed_seconds,
                    card_json,
                    redacted_log,
                    frames_json,
                    snippets_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    card.incident_id,
                    card.created_at.isoformat(),
                    repo_path,
                    provider_badge,
                    card.detected_runtime,
                    card.exception_type,
                    card.summary_headline,
                    card.confidence,
                    card.redactions_applied,
                    card.total_tokens,
                    card.elapsed_seconds,
                    card.model_dump_json(),
                    redacted_log,
                    frames_json,
                    snippets_json,
                ),
            )

    def list_recent(self, limit: int = 25) -> list[TriageCard]:
        """Return the most recent stored triage cards."""
        self.init_db()
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT card_json
                FROM incidents
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [TriageCard.model_validate_json(row["card_json"]) for row in rows]

    def get_incident(self, incident_id: str) -> IncidentDetail | None:
        """Retrieve a full incident record by ID."""
        self.init_db()
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT card_json, redacted_log, repo_path, provider_badge,
                       frames_json, snippets_json
                FROM incidents
                WHERE incident_id = ?
                """,
                (incident_id,),
            ).fetchone()

        if row is None:
            return None

        frames = [StackFrame.model_validate(item) for item in json.loads(row["frames_json"])]
        snippets = [CodeSnippet.model_validate(item) for item in json.loads(row["snippets_json"])]
        return IncidentDetail(
            card=TriageCard.model_validate_json(row["card_json"]),
            redacted_log=row["redacted_log"],
            repo_path=row["repo_path"],
            provider_badge=row["provider_badge"],
            frames=frames,
            snippets=snippets,
        )

    def check_health(self) -> tuple[bool, str]:
        """Verify SQLite schema initialization and read/write access."""
        try:
            self.init_db()
            with self._connect() as conn:
                count = conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
            return True, f"{self.db_path} ({count} stored incidents)"
        except Exception as exc:
            return False, f"SQLite error: {exc}"
