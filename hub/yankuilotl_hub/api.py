from __future__ import annotations

import logging
import os
import threading
import time
from contextlib import asynccontextmanager

import re

from fastapi import FastAPI, HTTPException, Path, Query
from fastapi.responses import JSONResponse

from . import __version__, store
from .config import load_config
from .poller import run_poller
from .threat_intel import run_threatfox_worker

LOG = logging.getLogger("yankuilotl.hub.api")
SUMMARY_CACHE_SECONDS = 20


def run_retention_worker(database_url: str, stop_event: threading.Event, retention_days: int,
                         traffic_retention_days: int | None = None) -> None:
    while not stop_event.is_set():
        try:
            removed = store.purge_expired_data(database_url, retention_days, traffic_retention_days=traffic_retention_days)
            if removed["traffic_events"]:
                LOG.info("Retención de tráfico Suricata %s días: eliminados %s eventos http/dns/tls",
                         traffic_retention_days, removed["traffic_events"])
            if removed["events"] or removed["ingest_errors"]:
                LOG.info("Retención %s días: eliminados %s eventos y %s errores de ingesta antiguos",
                         retention_days, removed["events"], removed["ingest_errors"])
        except Exception:
            LOG.exception("Falló la purga automática de datos vencidos")
        stop_event.wait(24 * 60 * 60)


def create_app(config_path=None) -> FastAPI:
    config = load_config(config_path)
    try:
        retention_days = int(os.environ.get("YANKUILOTL_EVENT_RETENTION_DAYS", "60"))
    except ValueError:
        raise ValueError("YANKUILOTL_EVENT_RETENTION_DAYS debe ser un número entero") from None
    if not 1 <= retention_days <= 3650:
        raise ValueError("YANKUILOTL_EVENT_RETENTION_DAYS debe estar entre 1 y 3650 días")
    try:
        traffic_retention_days = int(os.environ.get("YANKUILOTL_TRAFFIC_RETENTION_DAYS", "7"))
    except ValueError:
        raise ValueError("YANKUILOTL_TRAFFIC_RETENTION_DAYS debe ser un número entero") from None
    if not 1 <= traffic_retention_days <= 3650:
        raise ValueError("YANKUILOTL_TRAFFIC_RETENTION_DAYS debe estar entre 1 y 3650 días")
    stop_event = threading.Event()
    poller_thread = None
    threat_intel_thread = None
    retention_thread = None
    threatfox_auth_key = os.environ.get("YANKUILOTL_THREATFOX_AUTH_KEY", "").strip()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        nonlocal poller_thread, threat_intel_thread, retention_thread
        store.initialize(config.database_url, tuple(endpoint.agent_id for endpoint in config.agents))
        poller_thread = threading.Thread(target=run_poller, args=(config, stop_event), name="agent-poller", daemon=True)
        poller_thread.start()
        retention_thread = threading.Thread(
            target=run_retention_worker,
            args=(config.database_url, stop_event, retention_days, traffic_retention_days),
            name="event-retention", daemon=True,
        )
        retention_thread.start()
        if threatfox_auth_key:
            threat_intel_thread = threading.Thread(
                target=run_threatfox_worker,
                args=(config.database_url, threatfox_auth_key, stop_event),
                name="threatfox-sync", daemon=True,
            )
            threat_intel_thread.start()
        yield
        stop_event.set()
        if poller_thread:
            poller_thread.join(timeout=10)
        if threat_intel_thread:
            threat_intel_thread.join(timeout=10)
        if retention_thread:
            retention_thread.join(timeout=10)

    app = FastAPI(title="Yankuilotl Hub API", version=__version__, lifespan=lifespan)

    @app.get("/healthz")
    def healthz():
        return {"status": "ok", "service": "yankuilotl-hub"}

    @app.get("/readyz")
    def readyz():
        with store.connect(config.database_url) as db:
            db.execute("SELECT 1")
        return {"status": "ok", "service": "yankuilotl-hub", "database": "ok", "event_retention_days": retention_days,
                "traffic_retention_days": min(traffic_retention_days, retention_days)}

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
        source_kind: list[str] | None = Query(default=None),
        latest: bool = False,
    ):
        rows = store.query_events(config.database_url, after=after, limit=limit, host_id=host_id, event_type=event_type, severity_lte=severity_lte, source_kind=source_kind, latest=latest)
        next_cursor = rows[0]["ingest_id"] if latest and rows else rows[-1]["ingest_id"] if rows else after
        return {"events": rows, "next_cursor": next_cursor}

    # El resumen recorre toda la tabla de eventos. Cada pestaña abierta lo pide cada 30 s;
    # con un candado por alcance solo se calcula una vez a la vez y el resultado se reutiliza.
    summary_cache: dict[str, tuple[float, dict]] = {}
    summary_locks: dict[str, threading.Lock] = {}
    summary_locks_guard = threading.Lock()

    @app.get("/api/v1/reports/summary")
    def summary(host_id: str | None = Query(default=None, min_length=1, max_length=128)):
        key = host_id or ""
        with summary_locks_guard:
            lock = summary_locks.setdefault(key, threading.Lock())
        with lock:
            cached = summary_cache.get(key)
            if cached and time.monotonic() - cached[0] < SUMMARY_CACHE_SECONDS:
                return cached[1]
            result = store.report_summary(config.database_url, host_id=host_id)
            summary_cache[key] = (time.monotonic(), result)
            return result

    @app.get("/api/v1/reports/saved-periods")
    def saved_report_periods(
        section_id: str = Query(..., min_length=1, max_length=64),
        host_id: str | None = Query(default=None, min_length=1, max_length=128),
    ):
        if section_id not in store.REPORT_SECTIONS:
            raise HTTPException(status_code=404, detail="Sección de reporte desconocida")
        return {"periods": store.list_monthly_report_periods(config.database_url, section_id, host_id=host_id)}

    @app.get("/api/v1/reports/hosts/{host_id}/{period}")
    def host_monthly_report(host_id: str = Path(..., min_length=1, max_length=128), period: str = Path(..., min_length=7, max_length=7)):
        if not re.fullmatch(r"\d{4}-(0[1-9]|1[0-2])", period):
            raise HTTPException(status_code=422, detail="El periodo debe tener formato YYYY-MM")
        report = store.get_monthly_report(config.database_url, "host", period, host_id=host_id)
        if report is None:
            raise HTTPException(status_code=404, detail="Aún no se ha generado el reporte de este servidor para este mes")
        return report

    @app.post("/api/v1/reports/hosts/{host_id}/{period}")
    def create_host_monthly_report(host_id: str = Path(..., min_length=1, max_length=128), period: str = Path(..., min_length=7, max_length=7)):
        if not re.fullmatch(r"\d{4}-(0[1-9]|1[0-2])", period):
            raise HTTPException(status_code=422, detail="El periodo debe tener formato YYYY-MM")
        try:
            return store.generate_monthly_report(config.database_url, "host", period, host_id=host_id)
        except ValueError as exc:
            raise HTTPException(status_code=404 if "no está registrado" in str(exc) else 422, detail=str(exc)) from None

    @app.get("/api/v1/reports/hosts/{host_id}/sections/{section_id}/{period}")
    def host_section_monthly_report(
        host_id: str = Path(..., min_length=1, max_length=128),
        section_id: str = Path(..., min_length=1, max_length=64),
        period: str = Path(..., min_length=7, max_length=7),
    ):
        if section_id not in store.REPORT_SECTIONS:
            raise HTTPException(status_code=404, detail="Sección de reporte desconocida")
        if not re.fullmatch(r"\d{4}-(0[1-9]|1[0-2])", period):
            raise HTTPException(status_code=422, detail="El periodo debe tener formato YYYY-MM")
        report = store.get_monthly_report(config.database_url, section_id, period, host_id=host_id)
        if report is None:
            raise HTTPException(status_code=404, detail="Aún no se ha generado el reporte de esta sección para este servidor y mes")
        return report

    @app.post("/api/v1/reports/hosts/{host_id}/sections/{section_id}/{period}")
    def create_host_section_monthly_report(
        host_id: str = Path(..., min_length=1, max_length=128),
        section_id: str = Path(..., min_length=1, max_length=64),
        period: str = Path(..., min_length=7, max_length=7),
    ):
        if section_id not in store.REPORT_SECTIONS:
            raise HTTPException(status_code=404, detail="Sección de reporte desconocida")
        if not re.fullmatch(r"\d{4}-(0[1-9]|1[0-2])", period):
            raise HTTPException(status_code=422, detail="El periodo debe tener formato YYYY-MM")
        try:
            return store.generate_monthly_report(config.database_url, section_id, period, host_id=host_id)
        except ValueError as exc:
            raise HTTPException(status_code=404 if "no está registrado" in str(exc) else 422, detail=str(exc)) from None

    @app.get("/api/v1/reports/{section_id}/{period}")
    def monthly_report(section_id: str, period: str):
        if not re.fullmatch(r"\d{4}-(0[1-9]|1[0-2])", period):
            raise HTTPException(status_code=422, detail="El periodo debe tener formato YYYY-MM")
        report = store.get_monthly_report(config.database_url, section_id, period)
        if report is None:
            raise HTTPException(status_code=404, detail="Aún no se ha generado el reporte de este mes")
        return report

    @app.post("/api/v1/reports/{section_id}/{period}")
    def create_monthly_report(section_id: str, period: str):
        if not re.fullmatch(r"\d{4}-(0[1-9]|1[0-2])", period):
            raise HTTPException(status_code=422, detail="El periodo debe tener formato YYYY-MM")
        try:
            return store.generate_monthly_report(config.database_url, section_id, period)
        except ValueError as exc:
            raise HTTPException(status_code=404 if section_id not in store.REPORT_SECTIONS else 422, detail=str(exc)) from None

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
