from __future__ import annotations

import json
import ipaddress
from datetime import datetime, timezone
from typing import Any
from uuid import UUID

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb


SCHEMA = """
CREATE TABLE IF NOT EXISTS agents (
    agent_id TEXT PRIMARY KEY,
    status TEXT NOT NULL DEFAULT 'unknown',
    last_seen_at TIMESTAMPTZ,
    last_polled_at TIMESTAMPTZ,
    last_error TEXT,
    health JSONB NOT NULL DEFAULT '{}'::jsonb
);
CREATE TABLE IF NOT EXISTS agent_cursors (
    agent_id TEXT PRIMARY KEY REFERENCES agents(agent_id) ON DELETE CASCADE,
    last_seq BIGINT NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS security_events (
    ingest_id BIGSERIAL PRIMARY KEY,
    event_id UUID NOT NULL UNIQUE,
    agent_id TEXT NOT NULL REFERENCES agents(agent_id),
    host_id TEXT NOT NULL,
    hostname TEXT NOT NULL,
    observed_at TIMESTAMPTZ,
    collected_at TIMESTAMPTZ NOT NULL,
    source_kind TEXT NOT NULL,
    source_product TEXT NOT NULL,
    source_stream TEXT,
    event_type TEXT NOT NULL,
    severity SMALLINT,
    src_ip INET,
    src_port INTEGER,
    dest_ip INET,
    dest_port INTEGER,
    protocol TEXT,
    rule_id TEXT,
    rule_name TEXT,
    payload JSONB NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_security_events_observed_at ON security_events(observed_at DESC, ingest_id DESC);
CREATE INDEX IF NOT EXISTS ix_security_events_host ON security_events(host_id, observed_at DESC);
CREATE INDEX IF NOT EXISTS ix_security_events_type ON security_events(event_type, observed_at DESC);
CREATE INDEX IF NOT EXISTS ix_security_events_src_ip ON security_events(src_ip);
CREATE TABLE IF NOT EXISTS ingest_errors (
    error_id BIGSERIAL PRIMARY KEY,
    agent_id TEXT NOT NULL REFERENCES agents(agent_id),
    agent_seq BIGINT NOT NULL,
    message TEXT NOT NULL,
    payload JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE(agent_id, agent_seq)
);
"""


def connect(database_url: str):
    return psycopg.connect(database_url, row_factory=dict_row)


def initialize(database_url: str, agent_ids: tuple[str, ...]) -> None:
    with connect(database_url) as db:
        db.execute(SCHEMA)
        for agent_id in agent_ids:
            db.execute("INSERT INTO agents(agent_id) VALUES(%s) ON CONFLICT(agent_id) DO NOTHING", (agent_id,))
            db.execute("INSERT INTO agent_cursors(agent_id) VALUES(%s) ON CONFLICT(agent_id) DO NOTHING", (agent_id,))


def get_cursor(database_url: str, agent_id: str) -> int:
    with connect(database_url) as db:
        row = db.execute("SELECT last_seq FROM agent_cursors WHERE agent_id=%s", (agent_id,)).fetchone()
        return int(row["last_seq"]) if row else 0


def persist_page(database_url: str, agent_id: str, events: list[dict[str, Any]], new_cursor: int) -> None:
    with connect(database_url) as db:
        for item in events:
            seq = int(item["seq"])
            event = item["event"]
            try:
                _validate_event(event)
                host = event["host"]
                source = event["source"]
                if host["host_id"] != agent_id:
                    raise ValueError("host_id del evento no coincide con el agente autenticado")
            except (ValueError, TypeError, KeyError) as exc:
                db.execute("""
                    INSERT INTO ingest_errors(agent_id, agent_seq, message, payload)
                    VALUES(%s,%s,%s,%s) ON CONFLICT(agent_id, agent_seq) DO NOTHING
                """, (agent_id, seq, str(exc)[:1000], Jsonb(item)))
                continue

            try:
                db.execute("""
                    INSERT INTO security_events(
                        event_id, agent_id, host_id, hostname, observed_at, collected_at,
                        source_kind, source_product, source_stream, event_type, severity,
                        src_ip, src_port, dest_ip, dest_port, protocol, rule_id, rule_name, payload
                    ) VALUES(
                        %s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s
                    ) ON CONFLICT(event_id) DO NOTHING
                """, (
                    UUID(event["event_id"]), agent_id, host["host_id"], host["hostname"],
                    _as_datetime(event.get("observed_at")), _as_datetime(event["collected_at"]), source["kind"], source["product"],
                    source.get("stream"), event["event_type"], event.get("severity"), event.get("src_ip"),
                    event.get("src_port"), event.get("dest_ip"), event.get("dest_port"), event.get("protocol"),
                    event.get("rule_id"), event.get("rule_name"), Jsonb(event),
                ))
            except psycopg.Error:
                raise
        db.execute(
            "UPDATE agent_cursors SET last_seq=GREATEST(last_seq,%s) WHERE agent_id=%s",
            (new_cursor, agent_id),
        )


def _validate_event(event: Any) -> None:
    if not isinstance(event, dict):
        raise ValueError("event debe ser un objeto JSON")
    required = ("schema_version", "event_id", "collected_at", "host", "source", "event_type", "attributes")
    missing = [key for key in required if key not in event]
    if missing:
        raise ValueError("faltan campos: " + ", ".join(missing))
    UUID(event["event_id"])
    if event["schema_version"] != "1.0":
        raise ValueError("schema_version no soportada")
    if not isinstance(event["host"], dict) or not {"host_id", "hostname"}.issubset(event["host"]):
        raise ValueError("host requiere host_id y hostname")
    if not all(isinstance(event["host"][key], str) and event["host"][key] for key in ("host_id", "hostname")):
        raise ValueError("host_id y hostname deben ser textos no vacíos")
    if not isinstance(event["source"], dict) or not {"kind", "product"}.issubset(event["source"]):
        raise ValueError("source requiere kind y product")
    if event["source"].get("stream") is not None and not isinstance(event["source"]["stream"], str):
        raise ValueError("source.stream debe ser texto o null")
    if not isinstance(event["attributes"], dict):
        raise ValueError("attributes debe ser un objeto")
    if not isinstance(event["event_type"], str) or not event["event_type"]:
        raise ValueError("event_type debe ser texto no vacío")
    for key in ("src_ip", "dest_ip"):
        if event.get(key) is not None:
            if not isinstance(event[key], str):
                raise ValueError(f"{key} debe ser texto o null")
            ipaddress.ip_address(event[key])
    for key in ("src_port", "dest_port"):
        value = event.get(key)
        if value is not None and (not isinstance(value, int) or not 0 <= value <= 65535):
            raise ValueError(f"{key} fuera del rango permitido")
    if event.get("severity") is not None and (not isinstance(event["severity"], int) or isinstance(event["severity"], bool)):
        raise ValueError("severity debe ser entero o null")
    if event.get("severity") is not None and not 0 <= event["severity"] <= 10:
        raise ValueError("severity fuera del rango 0..10")
    if not isinstance(event["collected_at"], str) or not event["collected_at"]:
        raise ValueError("collected_at debe ser una fecha ISO no vacía")
    allowed_kinds = {"network", "auth", "system", "web", "firewall", "dns", "telemetry", "threat_intel", "unknown"}
    if event["source"]["kind"] not in allowed_kinds:
        raise ValueError("source.kind no está permitido")
    if not isinstance(event["source"]["product"], str) or not event["source"]["product"]:
        raise ValueError("source.product debe ser texto no vacío")
    for key in ("collected_at", "observed_at"):
        value = event.get(key)
        if value is not None:
            _as_datetime(value)


def _as_datetime(value):
    if value is None:
        return None
    parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def mark_agent(database_url: str, agent_id: str, status: str, *, health=None, error=None) -> None:
    now = datetime.now(timezone.utc)
    with connect(database_url) as db:
        db.execute("""
            INSERT INTO agents(agent_id, status, last_seen_at, last_polled_at, last_error, health)
            VALUES(%s,%s,%s,%s,%s,%s)
            ON CONFLICT(agent_id) DO UPDATE SET
                status=excluded.status,
                last_seen_at=CASE WHEN excluded.last_error IS NULL THEN excluded.last_seen_at ELSE agents.last_seen_at END,
                last_polled_at=excluded.last_polled_at,
                last_error=excluded.last_error,
                health=CASE WHEN excluded.health='{}'::jsonb THEN agents.health ELSE excluded.health END
        """, (agent_id, status, now, now, error, Jsonb(health or {})))


def list_agents(database_url: str) -> list[dict[str, Any]]:
    with connect(database_url) as db:
        rows = db.execute("""
            SELECT a.agent_id, a.status, a.last_seen_at, a.last_polled_at, a.last_error, a.health,
                   c.last_seq AS cursor
            FROM agents a LEFT JOIN agent_cursors c USING(agent_id)
            ORDER BY a.agent_id
        """).fetchall()
    return [dict(row) for row in rows]


def query_events(database_url: str, *, after: int = 0, limit: int = 100, host_id=None, event_type=None, severity_lte=None) -> list[dict[str, Any]]:
    clauses = ["ingest_id > %s"]
    params: list[Any] = [after]
    if host_id:
        clauses.append("host_id=%s")
        params.append(host_id)
    if event_type:
        clauses.append("event_type=%s")
        params.append(event_type)
    if severity_lte is not None:
        clauses.append("severity IS NOT NULL AND severity <= %s")
        params.append(severity_lte)
    params.append(limit)
    with connect(database_url) as db:
        rows = db.execute(
            "SELECT ingest_id, event_id, agent_id, observed_at, payload FROM security_events WHERE "
            + " AND ".join(clauses) + " ORDER BY ingest_id LIMIT %s",
            params,
        ).fetchall()
    result = []
    for row in rows:
        item = dict(row)
        item["payload"] = item["payload"] if isinstance(item["payload"], dict) else json.loads(item["payload"])
        result.append(item)
    return result


def report_summary(database_url: str) -> dict[str, Any]:
    with connect(database_url) as db:
        totals = db.execute("""
            SELECT count(*) AS events,
                   count(*) FILTER (WHERE event_type IN ('alert','crowdsec_alert')) AS security_alerts,
                   count(DISTINCT host_id) AS hosts
            FROM security_events
        """).fetchone()
        severity = db.execute("""
            SELECT severity, count(*) AS count FROM security_events
            WHERE severity IS NOT NULL GROUP BY severity ORDER BY severity
        """).fetchall()
        recent_critical_events = db.execute(
            "SELECT ingest_id, event_id, agent_id, observed_at, payload FROM security_events "
            "WHERE severity = 1 ORDER BY ingest_id DESC LIMIT 3"
        ).fetchall()
        top_rules = db.execute("""
            SELECT rule_name, count(*) AS count FROM security_events
            WHERE rule_name IS NOT NULL GROUP BY rule_name ORDER BY count DESC LIMIT 10
        """).fetchall()
        agents = db.execute("SELECT agent_id, status, health, last_seen_at, last_error FROM agents ORDER BY agent_id").fetchall()
        correlations = db.execute("""
            SELECT count(DISTINCT s.src_ip) AS shared_ips FROM security_events s
            WHERE s.src_ip IS NOT NULL AND s.source_product='suricata'
              AND EXISTS (SELECT 1 FROM security_events c WHERE c.src_ip=s.src_ip AND c.source_product='crowdsec')
        """).fetchone()
    recent_critical = []
    for row in recent_critical_events:
        item = dict(row)
        item["payload"] = item["payload"] if isinstance(item["payload"], dict) else json.loads(item["payload"])
        recent_critical.append(item)
    return {
        "volume_and_severity": {
            "events": totals["events"], "security_alerts": totals["security_alerts"], "hosts": totals["hosts"],
            "by_severity": [dict(row) for row in severity], "top_rules": [dict(row) for row in top_rules],
        },
        "recent_critical_events": recent_critical,
        "effectiveness_and_response": {"status": "pending_bouncer_data", "note": "Requiere ingesta de decisiones y confirmaciones del bouncer."},
        "impact_and_correlation": {"shared_suricata_crowdsec_ips": correlations["shared_ips"], "auth_correlation": "pending_auth_sources"},
        "sensor_health": {"agents": [dict(row) for row in agents]},
    }
