from __future__ import annotations

import asyncio
import contextlib
import os

from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from . import __version__
from .api import router
from .config import settings
from .db import init_engine, session_scope
from .state import ensure_initialized


def create_app(start_background: bool = True) -> FastAPI:
    init_engine()
    with session_scope() as s:
        ensure_initialized(s)

    @contextlib.asynccontextmanager
    async def lifespan(_app: FastAPI):
        tasks = []
        if start_background and os.environ.get("CASCADE_NO_LOOP") != "1":
            from . import rufallback, sysstat, traffic
            from .monitor import loop

            tasks = [asyncio.create_task(loop()), asyncio.create_task(rufallback.loop()),
                     asyncio.create_task(traffic.loop()), asyncio.create_task(sysstat.loop())]
        yield
        for task in tasks:
            task.cancel()

    app = FastAPI(title="Cascade", version=__version__, lifespan=lifespan, docs_url=None, redoc_url=None)

    @app.get("/api/health")
    def health():
        return {"ok": True, "version": __version__}

    @app.get("/api/lists/presets")
    def presets():
        from .lists import PRESETS

        return PRESETS

    app.include_router(router)

    dist = settings.frontend_dir
    if (dist / "index.html").exists():
        app.mount("/assets", StaticFiles(directory=dist / "assets"), name="assets")

        @app.get("/{path:path}", include_in_schema=False)
        def spa(path: str):
            f = dist / path
            if path and f.is_file() and dist in f.resolve().parents:
                return FileResponse(f)
            return FileResponse(dist / "index.html")

    if settings.base_path:
        # panel lives under a secret prefix; everything else answers 404
        outer = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
        outer.mount(settings.base_path, app)
        return outer
    return app
