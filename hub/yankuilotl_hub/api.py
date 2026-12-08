from __future__ import annotations

import logging
import threading
from contextlib import asynccontextmanager

from fastapi import FastAPI, Query
from fastapi.responses import JSONResponse

from . import __version__, store
from .config import load_config
from .poller import run_poller

LOG = logging.getLogger("yankuilotl.hub.api")


def create_app(config_path=None) -> FastAPI:
    config = load_config(config_path)
    stop_event = threading.Event()
    poller_thread = None

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        nonlocal poller_thread
        store.initialize(config.database_url, tuple(endpoint.agent_id for endpoint in config.agents))
        poller_thread = threading.Thread(target=run_poller, args=(config, stop_event), name="agent-poller", daemon=True)
        poller_thread.start()
        yield
        stop_event.set()
        if poller_thread:
            poller_thread.join(timeout=10)

    app = FastAPI(title="Yankuilotl Hub API", version=__version__, lifespan=lifespan)

    @app.get("/healthz")
    def healthz():
        return {"status": "ok", "service": "yankuilotl-hub"}

    @app.get("/readyz")
    def readyz():
        with store.connect(config.database_url) as db:
            db.execute("SELECT 1")
        return {"status": "ok", "service": "yankuilotl-hub", "database": "ok"}

    @app.get("/api/v1/agents")
    def agents():
        return {"agents": store.list_agents(config.database_url)}

    @app.get("/api/v1/events")
    def events(
        after: int = Query(default=0, ge=0),
        limit: int = Query(default=100, ge=1, le=1000),
        host_id: str | None = None,
        event_type: str | None = None,
        severity_lte: int | None = Query(default=None, ge=0, le=10),
    ):
        rows = store.query_events(config.database_url, after=after, limit=limit, host_id=host_id, event_type=event_type, severity_lte=severity_lte)
        return {"events": rows, "next_cursor": rows[-1]["ingest_id"] if rows else after}

    @app.get("/api/v1/reports/summary")
    def summary():
        return store.report_summary(config.database_url)

    @app.get("/api/v1/ingest-errors")
    def ingest_errors(limit: int = Query(default=100, ge=1, le=500)):
        with store.connect(config.database_url) as db:
            rows = db.execute(
                "SELECT error_id, agent_id, agent_seq, message, created_at FROM ingest_errors ORDER BY error_id DESC LIMIT %s",
                (limit,),
            ).fetchall()
        return {"errors": [dict(row) for row in rows]}

    @app.exception_handler(Exception)
    async def unexpected_error(_request, exc):
        LOG.exception("Error procesando solicitud del hub", exc_info=exc)
        return JSONResponse(status_code=500, content={"detail": "Error interno del hub"})

    return app


app = create_app()
