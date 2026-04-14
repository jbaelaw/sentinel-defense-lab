from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import uvicorn
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from . import database
from .api import create_router
from .config import settings
from .metadata import SAFE_SCOPE
from .services.run_coordinator import RunCoordinator
from .services.seed import seed_demo_data


def create_app() -> FastAPI:
    coordinator = RunCoordinator(
        database.SessionLocal, max_parallel_runs=settings.max_parallel_runs
    )

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        database.init_database()
        with database.SessionLocal() as session:
            if settings.demo_seed_enabled:
                seed_demo_data(session)
        app.state.run_coordinator = coordinator
        try:
            yield
        finally:
            coordinator.shutdown()

    app = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        summary="Lab-only multi-agent security defense planning platform for sites, "
        "programs, and databases.",
        lifespan=lifespan,
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.frontend_origin,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    app.include_router(create_router(coordinator))

    @app.get("/")
    def index() -> dict[str, Any]:
        return {
            "name": settings.app_name,
            "version": settings.app_version,
            "release_series": settings.release_series,
            "docs": "/docs",
            "health": "/api/health",
            "scope": SAFE_SCOPE,
        }

    return app


app = create_app()


def run() -> None:
    uvicorn.run(
        "sentinel_defense_lab.main:app",
        host=settings.api_host,
        port=settings.api_port,
        reload=False,
    )
