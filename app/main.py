"""FastAPI server and REST API for Trace-Radar."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from app.config import Settings, load_settings
from app.db import IncidentStore
from app.llm_client import LLMConfigurationError, LLMResponseError
from app.schemas import AppStateResponse, IncidentDetail, TriageCard, TriageRequest
from app.triager import triage_error_log

STATIC_DIR = Path(__file__).resolve().parent / "static"


def create_app(settings: Settings | None = None) -> FastAPI:
    """Create and configure the Trace-Radar FastAPI application."""
    cfg = settings or load_settings()
    store = IncidentStore(cfg.DATABASE_PATH)
    store.init_db()

    api = FastAPI(
        title="Trace-Radar",
        description="Smart Log & Crash Explainer powered by Spark by Elenjical",
        version="0.1.0",
    )
    api.state.settings = cfg
    api.state.store = store

    if STATIC_DIR.is_dir():
        api.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @api.get("/", include_in_schema=False)
    async def serve_hud() -> FileResponse:
        return FileResponse(STATIC_DIR / "index.html")

    @api.get("/api/state", response_model=AppStateResponse)
    async def get_state() -> AppStateResponse:
        active_cfg: Settings = api.state.settings
        active_store: IncidentStore = api.state.store
        recent = active_store.list_recent(limit=25)
        return AppStateResponse(
            provider_badge=active_cfg.provider_badge,
            provider=active_cfg.resolved_provider,
            model=active_cfg.resolved_model,
            stream_enabled=active_cfg.resolved_stream,
            api_key_configured=bool(active_cfg.resolved_api_key),
            default_repo_path=str(active_cfg.DEFAULT_REPO_PATH.resolve(strict=False)),
            recent_incidents=recent,
        )

    @api.post("/api/triage", response_model=TriageCard)
    async def run_triage(req: TriageRequest) -> TriageCard:
        active_cfg: Settings = api.state.settings
        active_store: IncidentStore = api.state.store

        raw_log = req.raw_log.strip()
        if not raw_log:
            raise HTTPException(status_code=422, detail="raw_log must not be empty.")

        repo_path = (
            Path(req.repo_path.strip())
            if req.repo_path and req.repo_path.strip()
            else active_cfg.DEFAULT_REPO_PATH
        )
        if not repo_path.exists() or not repo_path.is_dir():
            raise HTTPException(
                status_code=400,
                detail=f"Repository path does not exist or is not a directory: {repo_path}",
            )

        try:
            return await triage_error_log(
                raw_log=raw_log,
                repo_root=repo_path,
                config=active_cfg,
                store=active_store,
            )
        except LLMConfigurationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except LLMResponseError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc
        except Exception as exc:
            raise HTTPException(
                status_code=502,
                detail=f"Triage analysis failed: {exc}",
            ) from exc

    @api.get("/api/incidents/{incident_id}", response_model=IncidentDetail)
    async def get_incident(incident_id: str) -> IncidentDetail:
        active_store: IncidentStore = api.state.store
        detail = active_store.get_incident(incident_id)
        if detail is None:
            raise HTTPException(status_code=404, detail=f"Incident '{incident_id}' not found.")
        return detail

    return api


app = create_app()
