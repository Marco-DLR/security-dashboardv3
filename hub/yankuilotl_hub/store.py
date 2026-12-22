from __future__ import annotations

import json
import ipaddress
import os
from datetime import datetime, timezone
from typing import Any
from uuid import UUID

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from .noise import refine, sanitize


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
CREATE INDEX IF NOT EXISTS ix_security_events_collected_at_null_observed ON security_events(collected_at) WHERE observed_at IS NULL;
CREATE INDEX IF NOT EXISTS ix_security_events_host ON security_events(host_id, observed_at DESC);
CREATE INDEX IF NOT EXISTS ix_security_events_type ON security_events(event_type, observed_at DESC);
CREATE INDEX IF NOT EXISTS ix_security_events_src_ip ON security_events(src_ip);
CREATE INDEX IF NOT EXISTS ix_security_events_source_kind ON security_events(source_kind, observed_at DESC);
CREATE TABLE IF NOT EXISTS ingest_errors (
    error_id BIGSERIAL PRIMARY KEY,
    agent_id TEXT NOT NULL REFERENCES agents(agent_id),
    agent_seq BIGINT NOT NULL,
    message TEXT NOT NULL,
    payload JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE(agent_id, agent_seq)
);
CREATE INDEX IF NOT EXISTS ix_ingest_errors_created_at ON ingest_errors(created_at);
CREATE TABLE IF NOT EXISTS threat_indicators (
    provider TEXT NOT NULL,
    indicator TEXT NOT NULL,
    indicator_type TEXT NOT NULL,
    value TEXT NOT NULL,
    threat_type TEXT,
    malware TEXT,
    confidence INTEGER,
    first_seen TIMESTAMPTZ,
    last_seen TIMESTAMPTZ,
    reference TEXT,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY(provider, indicator)
);
CREATE INDEX IF NOT EXISTS ix_threat_indicators_value ON threat_indicators(value);
CREATE TABLE IF NOT EXISTS threat_feed_status (
    provider TEXT PRIMARY KEY,
    status TEXT NOT NULL,
    last_success_at TIMESTAMPTZ,
    indicator_count INTEGER NOT NULL DEFAULT 0,
    last_error TEXT
);
CREATE TABLE IF NOT EXISTS monthly_reports (
    section_id TEXT NOT NULL,
    period TEXT NOT NULL,
    generated_at TIMESTAMPTZ NOT NULL,
    report JSONB NOT NULL,
    PRIMARY KEY (section_id, period)
);
-- Último resumen calculado por alcance ('' = todos los hosts). Permite responder al instante
-- tras un reinicio del servidor mientras el resumen nuevo se recalcula en segundo plano.
CREATE TABLE IF NOT EXISTS summary_cache (
    scope TEXT PRIMARY KEY,
    generated_at TIMESTAMPTZ NOT NULL,
    report JSONB NOT NULL
);
-- Conteo diario del detalle rutinario ya purgado: mantiene completos los reportes mensuales.
CREATE TABLE IF NOT EXISTS event_rollups (
    observed_at TIMESTAMPTZ NOT NULL,
    host_id TEXT NOT NULL,
    source_kind TEXT NOT NULL,
    source_product TEXT NOT NULL,
    source_stream TEXT,
    event_type TEXT NOT NULL,
    severity SMALLINT,
    rule_name TEXT,
    src_ip INET,
    dest_ip INET,
    n BIGINT NOT NULL,
    UNIQUE NULLS NOT DISTINCT (observed_at, host_id, source_kind, source_product, source_stream, event_type, severity, rule_name, src_ip, dest_ip)
);
CREATE TABLE IF NOT EXISTS ip_whitelist (
    network TEXT PRIMARY KEY,
    note TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    discarded_events BIGINT NOT NULL DEFAULT 0,
    last_discarded_at TIMESTAMPTZ
);
"""

REPORT_SECTIONS = {
    "general": ("Reporte general", None),
    "authentication": ("Autenticación y sistema", ["auth", "system"]),
    "web": ("Proxy y servidor web", ["web"]),
    "telemetry": ("Telemetría de hosts", ["telemetry"]),
    "firewall": ("Firewall y bouncers", ["firewall"]),
    "dns": ("Consultas DNS", ["dns"]),
    "threat_intel": ("Inteligencia de amenazas", None),
}


# Ninguna consulta debe quedarse corriendo indefinidamente: si el cliente HTTP se va,
# PostgreSQL no se entera y la consulta sigue ocupando una conexión y CPU.
DEFAULT_STATEMENT_TIMEOUT_MS = 60_000
REPORT_STATEMENT_TIMEOUT_MS = 180_000
# El resumen se calcula en segundo plano: ningún navegador espera por él.
SUMMARY_STATEMENT_TIMEOUT_MS = 180_000


def connect(database_url: str, *, statement_timeout_ms: int = DEFAULT_STATEMENT_TIMEOUT_MS):
    return psycopg.connect(database_url, row_factory=dict_row, options=f"-c statement_timeout={int(statement_timeout_ms)}")


SURICATA_TRAFFIC_EVENT_TYPES = ("http", "dns", "tls")
# Detalle rutinario: pasado el plazo corto solo queda su conteo diario en event_rollups.
ROUTINE_EVENT_TYPES = ("web_request", "host_telemetry", "suricata_info", "auth_session", "crowdsec_engine_log")

# Lo que cuentan los reportes: eventos vigentes (n = 1) más los conteos diarios. Conserva el nombre
# security_events para que las condiciones de cada sección sirvan igual.
REPORT_EVENTS = """(
    SELECT observed_at, host_id, source_kind, source_product, source_stream, event_type, severity,
           rule_name, src_ip, dest_ip, payload, 1::bigint AS n FROM security_events
    UNION ALL
    SELECT observed_at, host_id, source_kind, source_product, source_stream, event_type, severity,
           rule_name, src_ip, dest_ip, NULL::jsonb, n FROM event_rollups
) AS security_events"""


def purge_expired_data(database_url: str, retention_days: int, *, traffic_retention_days: int | None = None,
                       batch_size: int = 10000) -> dict[str, int]:
    """Delete old normalized events and rejected ingestion payloads in small committed batches.

    Suricata http/dns/tls and routine events (normal web requests, telemetry, sessions...) use the
    shorter traffic_retention_days window. Routine events leave a daily count in event_rollups, in
    the same statement that deletes them, so monthly reports stay complete.
    """
    from datetime import timedelta

    if retention_days < 1 or batch_size < 1:
        raise ValueError("retention_days y batch_size deben ser al menos 1")
    if traffic_retention_days is not None and traffic_retention_days < 1:
        raise ValueError("traffic_retention_days debe ser al menos 1")
    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(days=retention_days)
    deleted_traffic = 0
    if traffic_retention_days is not None and traffic_retention_days < retention_days:
        traffic_cutoff = now - timedelta(days=traffic_retention_days)
        while True:
            with connect(database_url) as db:
                batch_traffic = db.execute("""
                    WITH expired AS (
                        SELECT ingest_id FROM security_events
                        WHERE (event_type = ANY(%s) OR (event_type = ANY(%s) AND source_product='suricata')
                               OR (event_type='crowdsec_config_snapshot' AND source_product='crowdsec_data'))
                          AND (observed_at < %s OR (observed_at IS NULL AND collected_at < %s))
                        LIMIT %s
                    ), gone AS (
                        DELETE FROM security_events AS events USING expired
                        WHERE events.ingest_id=expired.ingest_id
                        RETURNING events.*
                    ), rolled AS (
                        INSERT INTO event_rollups(observed_at, host_id, source_kind, source_product, source_stream,
                                                  event_type, severity, rule_name, src_ip, dest_ip, n)
                        SELECT date_trunc('day', observed_at, 'UTC'), host_id, source_kind, source_product, source_stream,
                               event_type, severity, left(rule_name, 200), src_ip, dest_ip, count(*)
                        FROM gone WHERE observed_at IS NOT NULL AND event_type <> ALL(%s)
                        GROUP BY 1,2,3,4,5,6,7,8,9,10
                        ON CONFLICT (observed_at, host_id, source_kind, source_product, source_stream, event_type, severity,
                                     rule_name, src_ip, dest_ip) DO UPDATE SET n = event_rollups.n + excluded.n
                    )
                    SELECT count(*) AS removed FROM gone
                """, (list(ROUTINE_EVENT_TYPES), list(SURICATA_TRAFFIC_EVENT_TYPES), traffic_cutoff, traffic_cutoff,
                      batch_size, list(SURICATA_TRAFFIC_EVENT_TYPES))).fetchone()["removed"]
            deleted_traffic += batch_traffic
            if batch_traffic < batch_size:
                break
    with connect(database_url) as db:
        db.execute("DELETE FROM event_rollups WHERE observed_at < date_trunc('day', %s::timestamptz, 'UTC')", (cutoff,))
    deleted_events = 0
    deleted_errors = 0
    while True:
        with connect(database_url) as db:
            result = db.execute("""
                WITH expired AS (
                    SELECT ingest_id FROM security_events
                    WHERE observed_at < %s OR (observed_at IS NULL AND collected_at < %s)
                    LIMIT %s
                )
                DELETE FROM security_events AS events USING expired
                WHERE events.ingest_id=expired.ingest_id
            """, (cutoff, cutoff, batch_size))
            batch_events = result.rowcount
        deleted_events += batch_events

        with connect(database_url) as db:
            result = db.execute("""
                WITH expired AS (
                    SELECT error_id FROM ingest_errors WHERE created_at < %s
                    LIMIT %s
                )
                DELETE FROM ingest_errors AS errors USING expired
                WHERE errors.error_id=expired.error_id
            """, (cutoff, batch_size))
            batch_errors = result.rowcount
        deleted_errors += batch_errors
        if batch_events < batch_size and batch_errors < batch_size:
            break
    return {"events": deleted_events, "traffic_events": deleted_traffic, "ingest_errors": deleted_errors}


def initialize(database_url: str, agent_ids: tuple[str, ...]) -> None:
    with connect(database_url) as db:
        db.execute(SCHEMA)
        for agent_id in agent_ids:
            db.execute("INSERT INTO agents(agent_id) VALUES(%s) ON CONFLICT(agent_id) DO NOTHING", (agent_id,))
            db.execute("INSERT INTO agent_cursors(agent_id) VALUES(%s) ON CONFLICT(agent_id) DO NOTHING", (agent_id,))


def _monthly_report_storage_scope(section_id: str, host_id: str | None) -> str:
    if host_id is None:
        return section_id
    return f"host:{host_id}" if section_id == "general" else f"host:{host_id}:section:{section_id}"


def get_monthly_report(database_url: str, section_id: str, period: str, *, host_id: str | None = None) -> dict[str, Any] | None:
    storage_scope = _monthly_report_storage_scope(section_id, host_id)
    with connect(database_url) as db:
        row = db.execute("SELECT report FROM monthly_reports WHERE section_id=%s AND period=%s", (storage_scope, period)).fetchone()
    if not row:
        return None
    report = row["report"]
    return report if isinstance(report, dict) else json.loads(report)


def list_monthly_report_periods(database_url: str, section_id: str, *, host_id: str | None = None) -> list[dict[str, Any]]:
    """Saved report months for one scope, newest first (same storage scopes as the GET endpoints)."""
    storage_scope = _monthly_report_storage_scope(section_id, host_id)
    with connect(database_url) as db:
        rows = db.execute(
            "SELECT period, generated_at FROM monthly_reports WHERE section_id=%s ORDER BY period DESC LIMIT 240",
            (storage_scope,),
        ).fetchall()
    return [{"period": row["period"], "generated_at": row["generated_at"].isoformat() if row["generated_at"] else None} for row in rows]


def generate_monthly_report(database_url: str, section_id: str, period: str, *, host_id: str | None = None) -> dict[str, Any]:
    from datetime import date

    if section_id not in REPORT_SECTIONS:
        raise ValueError("Sección de reporte desconocida")
    if host_id is not None and (not host_id or len(host_id) > 128):
        raise ValueError("ID de servidor inválido")
    try:
        year, month = (int(part) for part in period.split("-", 1))
        start_date = date(year, month, 1)
    except (ValueError, TypeError):
        raise ValueError("El periodo debe tener formato YYYY-MM") from None
    if not 1 <= month <= 12 or len(period) != 7:
        raise ValueError("El periodo debe tener formato YYYY-MM")
    end_date = date(year + (month == 12), 1 if month == 12 else month + 1, 1)
    start_at = datetime(start_date.year, start_date.month, start_date.day, tzinfo=timezone.utc)
    end_at = datetime(end_date.year, end_date.month, end_date.day, tzinfo=timezone.utc)
    title, kinds = REPORT_SECTIONS[section_id]
    conditions = ["observed_at >= %s", "observed_at < %s"]
    params: list[Any] = [start_at, end_at]
    if host_id is not None:
        conditions.append("host_id = %s")
        params.append(host_id)
    if section_id == "firewall":
        conditions.append("(source_kind='firewall' OR source_stream IN ('crowdsec-config','crowdsec-acquis-config','crowdsec-collections','crowdsec-parsers','crowdsec-data'))")
    elif section_id == "authentication":
        conditions.append("source_stream IN ('linux-auth','linux-syslog')")
    elif kinds is not None:
        conditions.append("source_kind = ANY(%s)")
        params.append(kinds)
    elif section_id == "threat_intel":
        conditions.append("EXISTS (SELECT 1 FROM threat_indicators ti WHERE ti.provider='threatfox' AND ("
                          "(ti.indicator_type IN ('ip','ip:port') AND (ti.value=host(security_events.src_ip) OR ti.value=host(security_events.dest_ip))) OR "
                          "(ti.indicator_type IN ('domain','fqdn','url') AND ti.value=lower(trim(trailing '.' from coalesce("
                          "payload->'attributes'->>'domain', payload->'attributes'->>'request_host', "
                          "payload->'attributes'->'dns'->>'rrname', payload->'attributes'->'dns'->>'query', "
                          "payload->'attributes'->'http'->>'hostname', ''))))))")
    where_sql = " AND ".join(conditions)
    with connect(database_url, statement_timeout_ms=REPORT_STATEMENT_TIMEOUT_MS) as db:
        if host_id is not None:
            registered = db.execute("SELECT agent_id FROM agents WHERE agent_id=%s", (host_id,)).fetchone()
            if registered is None:
                raise ValueError("El servidor no está registrado en el hub")
            latest_name = db.execute("SELECT hostname FROM security_events WHERE host_id=%s ORDER BY observed_at DESC NULLS LAST, ingest_id DESC LIMIT 1", (host_id,)).fetchone()
            hostname = latest_name['hostname'] if latest_name else host_id
            title = f"Reporte mensual · {hostname}" if section_id == "general" else f"{title} · {hostname}"
        totals = db.execute(f"""SELECT sum(n) AS events, count(DISTINCT host_id) AS hosts,
            sum(n) FILTER (WHERE event_type IN ('alert','crowdsec_alert','crowdsec_engine_error','authentication_failure','privilege_escalation','service_error','web_http_error','web_server_error','nginx_bouncer_block','dns_error')) AS security_alerts,
            sum(n) FILTER (WHERE severity=1) AS critical_events FROM {REPORT_EVENTS} WHERE {where_sql}""", params).fetchone()
        severities = db.execute(f"SELECT severity, sum(n) AS count FROM {REPORT_EVENTS} WHERE {where_sql} AND severity IS NOT NULL GROUP BY severity ORDER BY severity", params).fetchall()
        event_types = db.execute(f"SELECT event_type, sum(n) AS count FROM {REPORT_EVENTS} WHERE {where_sql} GROUP BY event_type ORDER BY count DESC, event_type LIMIT 20", params).fetchall()
        top_rules = db.execute(f"SELECT rule_name, sum(n) AS count FROM {REPORT_EVENTS} WHERE {where_sql} AND rule_name IS NOT NULL GROUP BY rule_name ORDER BY count DESC, rule_name LIMIT 10", params).fetchall()
        daily = db.execute(f"SELECT date_trunc('day', observed_at)::date AS day, sum(n) AS events FROM {REPORT_EVENTS} WHERE {where_sql} GROUP BY day ORDER BY day", params).fetchall()
        top_ips = db.execute(f"""SELECT ip, sum(n) AS count FROM (
            SELECT src_ip AS ip, n FROM {REPORT_EVENTS} WHERE {where_sql} AND src_ip IS NOT NULL
            UNION ALL SELECT dest_ip AS ip, n FROM {REPORT_EVENTS} WHERE {where_sql} AND dest_ip IS NOT NULL
        ) addresses GROUP BY ip ORDER BY count DESC, ip LIMIT 10""", params + params).fetchall()
        recent = db.execute(f"SELECT event_id, agent_id, host_id, hostname, observed_at, event_type, severity, rule_name, src_ip, payload FROM security_events WHERE {where_sql} ORDER BY observed_at DESC, ingest_id DESC LIMIT 20", params).fetchall()
        product_rows = db.execute(f"SELECT source_product, sum(n) AS count FROM {REPORT_EVENTS} WHERE {where_sql} GROUP BY source_product ORDER BY count DESC, source_product LIMIT 10", params).fetchall()
    generated_at = datetime.now(timezone.utc)
    report = {
        "section_id": section_id, "title": title, "period": period,
        "starts_at": start_at.isoformat(), "ends_at": end_at.isoformat(),
        "generated_at": generated_at.isoformat(),
        "events": int(totals["events"] or 0), "hosts": int(totals["hosts"]),
        "security_alerts": int(totals["security_alerts"] or 0), "critical_events": int(totals["critical_events"] or 0),
        "by_severity": [{"severity": int(row["severity"]), "count": int(row["count"])} for row in severities],
        "event_types": [{"event_type": row["event_type"], "count": int(row["count"])} for row in event_types],
        "top_rules": [{"rule_name": row["rule_name"], "count": int(row["count"])} for row in top_rules],
        "top_ips": [{"ip": str(row["ip"]), "count": int(row["count"])} for row in top_ips],
        "daily_volume": [{"day": row["day"].isoformat(), "events": int(row["events"])} for row in daily],
        "sources": [{"product": row["source_product"], "events": int(row["count"])} for row in product_rows],
        "recent_events": [{"event_id": str(row["event_id"]), "agent_id": row["agent_id"], "host_id": row["host_id"],
                           "hostname": row["hostname"], "observed_at": row["observed_at"].isoformat() if row["observed_at"] else None,
                           "event_type": row["event_type"], "severity": row["severity"], "rule_name": row["rule_name"],
                           "src_ip": str(row["src_ip"]) if row["src_ip"] else None,
                           "attributes": (row["payload"] if isinstance(row["payload"], dict) else json.loads(row["payload"])).get("attributes", {})}
                          for row in recent],
    }
    if host_id is not None:
        report["host_id"] = host_id
    storage_scope = _monthly_report_storage_scope(section_id, host_id)
    with connect(database_url) as db:
        db.execute("""INSERT INTO monthly_reports(section_id,period,generated_at,report) VALUES(%s,%s,%s,%s)
            ON CONFLICT(section_id,period) DO UPDATE SET generated_at=excluded.generated_at,report=excluded.report""",
                   (storage_scope, period, generated_at, Jsonb(report)))
    return report


def set_threat_feed_status(database_url: str, status: str, *, last_success_at=None, indicator_count=0, error=None) -> None:
    with connect(database_url) as db:
        db.execute("""
            INSERT INTO threat_feed_status(provider,status,last_success_at,indicator_count,last_error)
            VALUES('threatfox',%s,%s,%s,%s)
            ON CONFLICT(provider) DO UPDATE SET status=excluded.status,
                last_success_at=COALESCE(excluded.last_success_at,threat_feed_status.last_success_at),
                indicator_count=CASE WHEN excluded.status='healthy' THEN excluded.indicator_count ELSE threat_feed_status.indicator_count END,
                last_error=excluded.last_error
        """, (status, last_success_at, indicator_count, error[:1000] if error else None))


def replace_threat_indicators(database_url: str, indicators: list[dict[str, Any]]) -> None:
    now = datetime.now(timezone.utc)
    with connect(database_url) as db:
        db.execute("DELETE FROM threat_indicators WHERE provider='threatfox'")
        for item in indicators:
            db.execute("""
                INSERT INTO threat_indicators(provider,indicator,indicator_type,value,threat_type,malware,confidence,first_seen,last_seen,reference,updated_at)
                VALUES('threatfox',%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
                ON CONFLICT(provider, indicator) DO UPDATE SET
                    first_seen=LEAST(threat_indicators.first_seen, excluded.first_seen),
                    last_seen=GREATEST(threat_indicators.last_seen, excluded.last_seen),
                    confidence=GREATEST(threat_indicators.confidence, excluded.confidence),
                    malware=COALESCE(threat_indicators.malware, excluded.malware),
                    threat_type=COALESCE(threat_indicators.threat_type, excluded.threat_type),
                    reference=COALESCE(threat_indicators.reference, excluded.reference),
                    updated_at=excluded.updated_at
            """, (item["indicator"], item["indicator_type"], item["value"], item.get("threat_type"),
                  item.get("malware"), item.get("confidence"), _as_datetime(item.get("first_seen")),
                  _as_datetime(item.get("last_seen")), item.get("reference"), now))
        db.execute("""
            INSERT INTO threat_feed_status(provider,status,last_success_at,indicator_count,last_error)
            VALUES('threatfox','healthy',%s,%s,NULL)
            ON CONFLICT(provider) DO UPDATE SET status='healthy',last_success_at=excluded.last_success_at,
                indicator_count=excluded.indicator_count,last_error=NULL
        """, (now, len(indicators)))


def get_cursor(database_url: str, agent_id: str) -> int:
    with connect(database_url) as db:
        row = db.execute("SELECT last_seq FROM agent_cursors WHERE agent_id=%s", (agent_id,)).fetchone()
        return int(row["last_seq"]) if row else 0


def ignored_signature_ids() -> frozenset[str]:
    """SIDs de Suricata que se descartan por ser falsos positivos en este entorno (separados por coma)."""
    return frozenset(os.environ.get("YANKUILOTL_IGNORE_SIGNATURE_IDS", "").replace(",", " ").split())


def normalize_whitelist_network(value: str) -> str:
    """IP o rango CIDR en forma canónica; una IP sola se guarda sin /32 ni /128."""
    try:
        network = ipaddress.ip_network(value.strip(), strict=False)
    except ValueError:
        raise ValueError("Escribe una IP o un rango válido, por ejemplo 203.0.113.10 o 203.0.113.0/24") from None
    # Un rango enorme (0.0.0.0/0) dejaría ciego al monitoreo por un error de captura.
    minimum = 16 if network.version == 4 else 32
    if network.prefixlen < minimum:
        raise ValueError(f"El rango es demasiado amplio; usa /{minimum} o más específico")
    return str(network.network_address) if network.prefixlen == network.max_prefixlen else str(network)


def list_whitelist(database_url: str) -> list[dict[str, Any]]:
    with connect(database_url) as db:
        return [dict(row) for row in db.execute(
            "SELECT network, note, created_at, discarded_events, last_discarded_at FROM ip_whitelist ORDER BY created_at DESC, network")]


def add_to_whitelist(database_url: str, network: str, note: str) -> None:
    with connect(database_url) as db:
        db.execute("INSERT INTO ip_whitelist(network, note) VALUES(%s,%s) ON CONFLICT(network) DO UPDATE SET note=excluded.note",
                   (normalize_whitelist_network(network), sanitize(note).strip()))


def remove_from_whitelist(database_url: str, network: str) -> bool:
    with connect(database_url) as db:
        return bool(db.execute("DELETE FROM ip_whitelist WHERE network=%s", (network,)).rowcount)


def load_whitelist(db) -> list[tuple[str, Any]]:
    return [(row["network"], ipaddress.ip_network(row["network"])) for row in db.execute("SELECT network FROM ip_whitelist").fetchall()]


def whitelist_match(whitelist: list[tuple[str, Any]], src_ip: Any) -> str | None:
    """Entrada que cubre la IP de origen, o None."""
    if not whitelist or not src_ip:
        return None
    address = ipaddress.ip_address(str(src_ip))
    address = getattr(address, "ipv4_mapped", None) or address
    return next((name for name, network in whitelist if address in network), None)


def persist_page(database_url: str, agent_id: str, events: list[dict[str, Any]], new_cursor: int) -> None:
    ignored = ignored_signature_ids()
    discarded: dict[str, int] = {}
    with connect(database_url) as db:
        whitelist = load_whitelist(db)
        for item in events:
            item = sanitize(item)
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
                """, (agent_id, seq, str(exc)[:1000], Jsonb({"raw": json.dumps(item, ensure_ascii=False)[:20000]})))
                continue

            if match := whitelist_match(whitelist, event.get("src_ip")):
                discarded[match] = discarded.get(match, 0) + 1
                continue
            event = refine(event, ignored)
            if event is None:
                continue
            host, source = event["host"], event["source"]
            try:
                # Savepoint por evento: uno que PostgreSQL rechace se aparta en ingest_errors. Si tumbara
                # la página, el cursor no avanzaría y el agente quedaría bloqueado para siempre.
                with db.transaction():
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
            except (psycopg.DataError, psycopg.IntegrityError, psycopg.errors.ProgramLimitExceeded) as exc:
                db.execute("""
                    INSERT INTO ingest_errors(agent_id, agent_seq, message, payload)
                    VALUES(%s,%s,%s,%s) ON CONFLICT(agent_id, agent_seq) DO NOTHING
                """, (agent_id, seq, sanitize(str(exc))[:1000], Jsonb({"raw": json.dumps(item, ensure_ascii=False)[:20000]})))
        for network, count in discarded.items():
            db.execute("UPDATE ip_whitelist SET discarded_events=discarded_events+%s, last_discarded_at=now() WHERE network=%s",
                       (count, network))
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


def load_summary_cache(database_url: str) -> dict[str, dict[str, Any]]:
    with connect(database_url) as db:
        rows = db.execute("SELECT scope, report FROM summary_cache").fetchall()
    return {row["scope"]: row["report"] if isinstance(row["report"], dict) else json.loads(row["report"]) for row in rows}


def save_summary_cache(database_url: str, scope: str, report: dict[str, Any]) -> None:
    with connect(database_url) as db:
        db.execute(
            "INSERT INTO summary_cache(scope, generated_at, report) VALUES(%s, now(), %s) "
            "ON CONFLICT(scope) DO UPDATE SET generated_at=EXCLUDED.generated_at, report=EXCLUDED.report",
            (scope, Jsonb(report)),
        )


def list_agents(database_url: str) -> list[dict[str, Any]]:
    with connect(database_url) as db:
        rows = db.execute("""
            SELECT a.agent_id, a.status, a.last_seen_at, a.last_polled_at, a.last_error, a.health,
                   c.last_seq AS cursor
            FROM agents a LEFT JOIN agent_cursors c USING(agent_id)
            ORDER BY a.agent_id
        """).fetchall()
    return [dict(row) for row in rows]


def query_events(database_url: str, *, after: int = 0, limit: int = 100, host_id=None, event_type=None, severity_lte=None, source_kind=None, latest: bool = False,
                 before: int | None = None, product_prefix: str | None = None) -> list[dict[str, Any]]:
    clauses = ["ingest_id > %s"]
    params: list[Any] = [after]
    if host_id:
        clauses.append("host_id=%s")
        params.append(host_id)
    if event_type:
        clauses.append("event_type = ANY(%s)")
        params.append([event_type] if isinstance(event_type, str) else event_type)
    if severity_lte is not None:
        clauses.append("severity IS NOT NULL AND severity <= %s")
        params.append(severity_lte)
    if source_kind:
        clauses.append("source_kind = ANY(%s)")
        params.append(source_kind)
    if before is not None:
        clauses.append("ingest_id < %s")
        params.append(before)
    if product_prefix:
        clauses.append("starts_with(source_product, %s)")
        params.append(product_prefix)
    params.append(limit)
    with connect(database_url) as db:
        rows = db.execute(
            "SELECT ingest_id, event_id, agent_id, observed_at, payload FROM security_events WHERE "
            + " AND ".join(clauses) + (" ORDER BY ingest_id DESC" if latest else " ORDER BY ingest_id") + " LIMIT %s",
            params,
        ).fetchall()
    result = []
    for row in rows:
        item = dict(row)
        item["payload"] = item["payload"] if isinstance(item["payload"], dict) else json.loads(item["payload"])
        result.append(item)
    return result


def list_active_decisions(database_url: str, *, host_id: str | None = None, limit: int = 500) -> dict[str, Any]:
    """Decisiones de CrowdSec sin vencer: una por host, objetivo y acción, con el vencimiento más lejano."""
    with connect(database_url) as db:
        rows = db.execute("""
            WITH active AS (
                SELECT host_id, hostname, observed_at, ingest_id, rule_name,
                       coalesce(payload->'attributes'->>'decision_target', host(src_ip)) AS target,
                       payload->'attributes'->>'decision_type' AS type,
                       payload->'attributes'->>'country' AS country, payload->'attributes'->>'as_name' AS as_name,
                       (payload->'attributes'->>'decision_expires_at')::timestamptz AS expires_at
                FROM security_events
                WHERE event_type='crowdsec_alert' AND payload->'attributes'->>'decision_type' IS NOT NULL
                  AND (%s::text IS NULL OR host_id=%s)
            ), latest AS (
                SELECT DISTINCT ON (host_id, target, type) *, count(*) OVER (PARTITION BY host_id, target, type) AS alerts
                FROM active WHERE expires_at > now() AND target IS NOT NULL
                ORDER BY host_id, target, type, expires_at DESC, ingest_id DESC
            )
            SELECT host_id, hostname, target, type, rule_name AS scenario, country, as_name, observed_at, expires_at, alerts,
                   count(*) OVER () AS total
            FROM latest ORDER BY observed_at DESC NULLS LAST, target LIMIT %s
        """, (host_id, host_id, limit)).fetchall()
    total = rows[0]["total"] if rows else 0
    return {"decisions": [{key: value for key, value in row.items() if key != "total"} for row in rows], "total": total,
            "server_time": datetime.now(timezone.utc)}


def report_summary(database_url: str, *, host_id: str | None = None) -> dict[str, Any]:
    with connect(database_url, statement_timeout_ms=SUMMARY_STATEMENT_TIMEOUT_MS) as db:
        # Shadow the base relation for this connection so every summary query,
        # including correlations, uses the same host scope without duplicating
        # subtly different filters across the report's SQL statements.
        if host_id:
            db.execute(
                "CREATE TEMP TABLE security_events ON COMMIT DROP AS "
                "SELECT * FROM public.security_events WHERE host_id=%s",
                (host_id,),
            )
            # La copia no hereda índices ni estadísticas. Sin ellos, cada correlación por IP
            # recorre la copia completa por cada evento y el resumen del host no termina.
            db.execute("CREATE INDEX ON pg_temp.security_events(src_ip, source_kind, event_type)")
            db.execute("CREATE INDEX ON pg_temp.security_events(ingest_id)")
            db.execute("ANALYZE pg_temp.security_events")
        totals = db.execute("""
            SELECT count(*) AS events,
                   count(*) FILTER (WHERE event_type IN ('alert','crowdsec_alert','crowdsec_engine_error','authentication_failure','privilege_escalation','service_error','web_http_error','web_server_error','nginx_bouncer_block','dns_error')) AS security_alerts,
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
            WHERE rule_name IS NOT NULL AND source_kind <> 'web' GROUP BY rule_name ORDER BY count DESC LIMIT 10
        """).fetchall()
        agents = db.execute(
            "SELECT agent_id, status, health, last_seen_at, last_error FROM agents "
            "WHERE (%s::text IS NULL OR agent_id=%s) ORDER BY agent_id",
            (host_id, host_id),
        ).fetchall()
        correlations = db.execute("""
            SELECT count(DISTINCT s.src_ip) AS shared_ips FROM security_events s
            WHERE s.src_ip IS NOT NULL AND s.source_product='suricata'
              AND EXISTS (SELECT 1 FROM security_events c WHERE c.src_ip=s.src_ip AND c.source_product='crowdsec')
        """).fetchone()
        auth_metrics = db.execute("""
            SELECT count(*) AS events,
                   count(*) FILTER (WHERE event_type='authentication_failure') AS failed_logins,
                   count(*) FILTER (WHERE event_type='authentication_success') AS successful_logins,
                   count(*) FILTER (WHERE event_type='privilege_escalation') AS privilege_escalations,
                   count(*) FILTER (WHERE event_type='service_error') AS service_errors,
                   count(DISTINCT a.src_ip) FILTER (WHERE a.event_type='authentication_failure' AND a.src_ip IS NOT NULL
                       AND EXISTS (SELECT 1 FROM security_events n WHERE n.src_ip=a.src_ip AND n.source_kind='network'
                           AND n.event_type IN ('alert','crowdsec_alert'))) AS correlated_ips
            FROM security_events a WHERE a.source_kind IN ('auth','system')
        """).fetchone()
        web_metrics = db.execute("""
            SELECT count(*) AS events,
                   count(*) FILTER (WHERE payload->'attributes'->>'status' IS NOT NULL) AS requests,
                   count(*) FILTER (WHERE event_type IN ('web_http_error','web_server_error')) AS http_errors,
                   count(DISTINCT w.src_ip) FILTER (WHERE w.src_ip IS NOT NULL AND w.event_type IN ('web_http_error','web_server_error')
                       AND (EXISTS (SELECT 1 FROM security_events n WHERE n.src_ip=w.src_ip AND n.source_kind='network'
                                    AND n.event_type IN ('alert','crowdsec_alert'))
                            OR EXISTS (SELECT 1 FROM security_events a WHERE a.src_ip=w.src_ip AND a.event_type='authentication_failure'))) AS correlated_ips
            FROM security_events w WHERE w.source_kind='web'
        """).fetchone()
        web_status_codes = db.execute("""
            SELECT payload->'attributes'->>'status' AS status, count(*) AS count
            FROM security_events WHERE source_kind='web' AND payload->'attributes'->>'status' IS NOT NULL
            GROUP BY status ORDER BY count DESC, status LIMIT 10
        """).fetchall()
        web_top_paths = db.execute("""
            SELECT payload->'attributes'->>'path' AS path, count(*) AS count
            FROM security_events WHERE source_kind='web' AND payload->'attributes'->>'path' IS NOT NULL
            GROUP BY path ORDER BY count DESC, path LIMIT 10
        """).fetchall()
        web_top_user_agents = db.execute("""
            SELECT payload->'attributes'->>'user_agent' AS user_agent, count(*) AS count
            FROM security_events WHERE source_kind='web' AND payload->'attributes'->>'user_agent' IS NOT NULL
            GROUP BY user_agent ORDER BY count DESC, user_agent LIMIT 10
        """).fetchall()
        telemetry_rows = db.execute("""
            SELECT DISTINCT ON (host_id) host_id, hostname, observed_at, payload
            FROM security_events WHERE source_kind='telemetry' AND event_type='host_telemetry'
            ORDER BY host_id, observed_at DESC NULLS LAST, ingest_id DESC
        """).fetchall()
        firewall_metrics = db.execute("""
            SELECT count(*) FILTER (WHERE event_type='crowdsec_alert' AND payload->'attributes'->>'decision_type' IS NOT NULL) AS decisions,
                   count(*) FILTER (WHERE event_type='crowdsec_alert' AND payload->'attributes'->>'decision_type' IS NOT NULL
                       AND payload->'attributes'->>'decision_expires_at' IS NOT NULL
                       AND (payload->'attributes'->>'decision_expires_at')::timestamptz > now()) AS active_decisions,
                   count(*) FILTER (WHERE event_type='crowdsec_alert' AND payload->'attributes'->>'decision_type' IS NOT NULL
                       AND payload->'attributes'->>'decision_expires_at' IS NOT NULL
                       AND (payload->'attributes'->>'decision_expires_at')::timestamptz <= now()) AS expired_decisions,
                   count(*) FILTER (WHERE event_type='crowdsec_alert' AND payload->'attributes'->>'decision_type' IS NOT NULL
                       AND payload->'attributes'->>'decision_expires_at' IS NULL) AS decisions_without_expiry,
                   count(*) FILTER (WHERE event_type='nginx_bouncer_block') AS nginx_blocks,
                   count(*) FILTER (WHERE event_type='firewall_bouncer_error') AS bouncer_errors,
                   count(*) FILTER (WHERE event_type='crowdsec_engine_error') AS crowdsec_engine_errors
            FROM security_events WHERE source_kind='firewall'
        """).fetchone()
        firewall_actions = db.execute("""
            SELECT payload->'attributes'->>'action' AS action,
                   COALESCE(sum((payload->'attributes'->>'decision_count')::bigint), count(*)) AS count
            FROM security_events WHERE event_type='firewall_bouncer_activity'
            GROUP BY action ORDER BY action
        """).fetchall()
        nginx_response_metrics = db.execute("""
            SELECT count(*) FILTER (WHERE payload->'attributes'->>'status'='403') AS responses_403,
                   count(DISTINCT w.src_ip) FILTER (WHERE w.src_ip IS NOT NULL AND payload->'attributes'->>'status'='403'
                       AND EXISTS (SELECT 1 FROM security_events d
                           WHERE d.source_kind='firewall' AND d.event_type='crowdsec_alert' AND d.src_ip=w.src_ip
                             AND d.observed_at <= w.observed_at
                             AND (d.payload->'attributes'->>'decision_expires_at' IS NULL
                                  OR (d.payload->'attributes'->>'decision_expires_at')::timestamptz >= w.observed_at))) AS correlated_ips
            FROM security_events w WHERE w.source_kind='web' AND w.source_product LIKE 'nginx%'
        """).fetchone()
        ufw_rows = db.execute("""
            SELECT DISTINCT ON (host_id) host_id, hostname, observed_at, payload
            FROM security_events WHERE source_kind='firewall' AND event_type='ufw_rules_snapshot'
            ORDER BY host_id, observed_at DESC NULLS LAST, ingest_id DESC
        """).fetchall()
        dns_metrics = db.execute("""
            SELECT count(*) AS events,
                   count(*) FILTER (WHERE event_type='dns_query') AS queries,
                   count(*) FILTER (WHERE event_type='dns_response') AS responses,
                   count(*) FILTER (WHERE event_type='dns_error') AS errors,
                   count(DISTINCT payload->'attributes'->>'domain') FILTER (WHERE payload->'attributes'->>'domain' IS NOT NULL) AS domains,
                   count(DISTINCT src_ip) FILTER (WHERE event_type='dns_query' AND src_ip IS NOT NULL) AS hosts
            FROM security_events WHERE source_kind='dns'
        """).fetchone()
        dns_top_domains = db.execute("""
            SELECT payload->'attributes'->>'domain' AS domain, count(*) AS count
            FROM security_events WHERE source_kind='dns' AND event_type='dns_query'
              AND payload->'attributes'->>'domain' IS NOT NULL
            GROUP BY domain ORDER BY count DESC, domain LIMIT 10
        """).fetchall()
        dns_query_types = db.execute("""
            SELECT payload->'attributes'->>'query_type' AS query_type, count(*) AS count
            FROM security_events WHERE source_kind='dns' AND event_type='dns_query'
              AND payload->'attributes'->>'query_type' IS NOT NULL
            GROUP BY query_type ORDER BY count DESC, query_type LIMIT 10
        """).fetchall()
        dns_top_hosts = db.execute("""
            SELECT src_ip AS hostname, count(*) AS count
            FROM security_events WHERE source_kind='dns' AND event_type='dns_query' AND src_ip IS NOT NULL
            GROUP BY src_ip ORDER BY count DESC, src_ip LIMIT 10
        """).fetchall()
        feed_status = db.execute("SELECT status,last_success_at,indicator_count,last_error FROM threat_feed_status WHERE provider='threatfox'").fetchone()
        threat_countries = db.execute("""
            SELECT payload->'attributes'->>'country' AS country, count(*) AS count,
                   count(DISTINCT src_ip) FILTER (WHERE src_ip IS NOT NULL) AS ips
            FROM security_events WHERE event_type='crowdsec_alert'
              AND nullif(payload->'attributes'->>'country','') IS NOT NULL
            GROUP BY country ORDER BY count DESC, country LIMIT 10
        """).fetchall()
        threat_asns = db.execute("""
            SELECT payload->'attributes'->>'as_number' AS as_number,
                   payload->'attributes'->>'as_name' AS as_name, count(*) AS count,
                   count(DISTINCT src_ip) FILTER (WHERE src_ip IS NOT NULL) AS ips
            FROM security_events WHERE event_type='crowdsec_alert'
              AND nullif(payload->'attributes'->>'as_number','') IS NOT NULL
            GROUP BY as_number, as_name ORDER BY count DESC, as_number LIMIT 10
        """).fetchall()
        # Coincidencias IOC ↔ eventos con uniones por igualdad (hash join, una pasada por tabla).
        # Un JOIN con OR obligaba a comparar cada indicador contra cada evento.
        db.execute("""
            CREATE TEMP TABLE threat_hits ON COMMIT DROP AS
            WITH ip_ti AS MATERIALIZED (
                SELECT indicator, value FROM threat_indicators WHERE provider='threatfox' AND indicator_type IN ('ip','ip:port')
            ), domain_ti AS MATERIALIZED (
                SELECT indicator, value FROM threat_indicators WHERE provider='threatfox' AND indicator_type IN ('domain','fqdn','url')
            )
            SELECT ip_ti.indicator, e.ingest_id FROM ip_ti JOIN security_events e ON host(e.src_ip)=ip_ti.value
            UNION
            SELECT ip_ti.indicator, e.ingest_id FROM ip_ti JOIN security_events e ON host(e.dest_ip)=ip_ti.value
            UNION
            SELECT domain_ti.indicator, e.ingest_id FROM domain_ti JOIN security_events e ON lower(trim(trailing '.' from coalesce(e.payload->'attributes'->>'domain', e.payload->'attributes'->>'request_host', e.payload->'attributes'->'dns'->>'rrname', e.payload->'attributes'->'dns'->>'query', e.payload->'attributes'->'http'->>'hostname', '')))=domain_ti.value
        """)
        threat_matches = db.execute("""
            SELECT ti.indicator, ti.indicator_type, ti.value, ti.threat_type, ti.malware,
                   ti.confidence, ti.first_seen, ti.last_seen, ti.reference,
                   count(DISTINCT e.ingest_id) AS event_count,
                   count(DISTINCT e.host_id) AS host_count,
                   max(e.observed_at) AS last_observed_at,
                   (array_agg(e.hostname ORDER BY e.observed_at DESC NULLS LAST, e.ingest_id DESC))[1] AS hostname,
                   (array_agg(e.payload->'attributes'->>'country' ORDER BY e.observed_at DESC NULLS LAST, e.ingest_id DESC))[1] AS country,
                   (array_agg(e.payload->'attributes'->>'as_number' ORDER BY e.observed_at DESC NULLS LAST, e.ingest_id DESC))[1] AS as_number,
                   (array_agg(e.payload->'attributes'->>'as_name' ORDER BY e.observed_at DESC NULLS LAST, e.ingest_id DESC))[1] AS as_name
            FROM threat_hits h
            JOIN threat_indicators ti ON ti.provider='threatfox' AND ti.indicator=h.indicator
            JOIN security_events e ON e.ingest_id=h.ingest_id
            WHERE (ti.first_seen IS NULL OR e.observed_at >= ti.first_seen)
            GROUP BY ti.indicator,ti.indicator_type,ti.value,ti.threat_type,ti.malware,ti.confidence,ti.first_seen,ti.last_seen,ti.reference
            ORDER BY max(e.observed_at) DESC NULLS LAST, count(DISTINCT e.ingest_id) DESC LIMIT 100
        """).fetchall()
        threat_totals = db.execute("""
            SELECT count(DISTINCT ti.value) AS indicators,
                   count(DISTINCT e.ingest_id) AS events,
                   count(DISTINCT e.host_id) AS hosts
            FROM threat_hits h
            JOIN threat_indicators ti ON ti.provider='threatfox' AND ti.indicator=h.indicator
            JOIN security_events e ON e.ingest_id=h.ingest_id
            WHERE (ti.first_seen IS NULL OR e.observed_at >= ti.first_seen)
        """).fetchone()
    recent_critical = []
    for row in recent_critical_events:
        item = dict(row)
        item["payload"] = item["payload"] if isinstance(item["payload"], dict) else json.loads(item["payload"])
        recent_critical.append(item)
    latest_telemetry = []
    for row in telemetry_rows:
        payload = row["payload"] if isinstance(row["payload"], dict) else json.loads(row["payload"])
        latest_telemetry.append({"host_id": row["host_id"], "hostname": row["hostname"],
                                 "observed_at": row["observed_at"].isoformat() if row["observed_at"] else None,
                                 "metrics": payload.get("attributes", {})})
    ufw_hosts = []
    for row in ufw_rows:
        payload = row["payload"] if isinstance(row["payload"], dict) else json.loads(row["payload"])
        attributes = payload.get("attributes", {})
        ufw_hosts.append({
            "host_id": row["host_id"], "hostname": row["hostname"],
            "observed_at": row["observed_at"].isoformat() if row["observed_at"] else None,
            "enabled": attributes.get("enabled"), "rule_count": int(attributes.get("rule_count", 0)),
            "rules": attributes.get("rules", []),
        })
    return {
        "volume_and_severity": {
            "events": totals["events"], "security_alerts": totals["security_alerts"], "hosts": totals["hosts"],
            "by_severity": [dict(row) for row in severity], "top_rules": [dict(row) for row in top_rules],
        },
        "recent_critical_events": recent_critical,
        "effectiveness_and_response": {"status": "available" if firewall_metrics["decisions"] or firewall_metrics["nginx_blocks"] or firewall_actions else "pending_bouncer_data", "note": "Las decisiones de CrowdSec se comparan con su vencimiento; los bloqueos se cuentan solo cuando el log del bouncer Nginx los registra."},
        "impact_and_correlation": {"shared_suricata_crowdsec_ips": correlations["shared_ips"], "auth_correlation": "available" if auth_metrics["events"] else "pending_auth_sources"},
        "authentication_and_system": {key: int(auth_metrics[key]) for key in ("events", "failed_logins", "successful_logins", "privilege_escalations", "service_errors", "correlated_ips")},
        "web": {
            "events": int(web_metrics["events"]), "requests": int(web_metrics["requests"]),
            "http_errors": int(web_metrics["http_errors"]), "correlated_ips": int(web_metrics["correlated_ips"]),
            "status_codes": [{"status": row["status"], "count": int(row["count"])} for row in web_status_codes],
            "top_paths": [{"path": row["path"], "count": int(row["count"])} for row in web_top_paths],
            "top_user_agents": [{"user_agent": row["user_agent"], "count": int(row["count"])} for row in web_top_user_agents],
        },
        "host_telemetry": {"samples": len(latest_telemetry), "latest": latest_telemetry},
        "firewall": {
            "decisions": int(firewall_metrics["decisions"]),
            "active_decisions": int(firewall_metrics["active_decisions"]),
            "expired_decisions": int(firewall_metrics["expired_decisions"]),
            "decisions_without_expiry": int(firewall_metrics["decisions_without_expiry"]),
            "nginx_blocks_observed": int(firewall_metrics["nginx_blocks"]),
            "nginx_403_responses": int(nginx_response_metrics["responses_403"]),
            "nginx_decision_correlated_ips": int(nginx_response_metrics["correlated_ips"]),
            "bouncer_errors": int(firewall_metrics["bouncer_errors"]),
            "crowdsec_engine_errors": int(firewall_metrics["crowdsec_engine_errors"]),
            "bouncer_actions": [{"action": row["action"], "count": int(row["count"])} for row in firewall_actions],
            "ufw_hosts": ufw_hosts,
        },
        "dns": {
            "events": int(dns_metrics["events"]), "queries": int(dns_metrics["queries"]),
            "responses": int(dns_metrics["responses"]), "errors": int(dns_metrics["errors"]),
            "domains": int(dns_metrics["domains"]), "hosts": int(dns_metrics["hosts"]),
            "top_domains": [{"domain": row["domain"], "count": int(row["count"])} for row in dns_top_domains],
            "query_types": [{"query_type": row["query_type"], "count": int(row["count"])} for row in dns_query_types],
            "top_hosts": [{"hostname": row["hostname"], "count": int(row["count"])} for row in dns_top_hosts],
        },
        "threat_intel": {
            "provider": "ThreatFox",
            "status": feed_status["status"] if feed_status else "not_configured",
            "last_synced_at": feed_status["last_success_at"].isoformat() if feed_status and feed_status["last_success_at"] else None,
            "indicators": int(feed_status["indicator_count"]) if feed_status else 0,
            "matched_indicators": int(threat_totals["indicators"]),
            "matched_events": int(threat_totals["events"]),
            "affected_hosts": int(threat_totals["hosts"]),
            "last_error": feed_status["last_error"] if feed_status else None,
            "top_countries": [{"country": row["country"], "count": int(row["count"]), "ips": int(row["ips"])} for row in threat_countries],
            "top_asns": [{"as_number": row["as_number"], "as_name": row["as_name"], "count": int(row["count"]), "ips": int(row["ips"])} for row in threat_asns],
            "matches": [{
                "indicator": row["indicator"], "indicator_type": row["indicator_type"], "value": row["value"],
                "threat_type": row["threat_type"], "malware": row["malware"], "confidence": row["confidence"],
                "first_seen": row["first_seen"].isoformat() if row["first_seen"] else None,
                "last_seen": row["last_seen"].isoformat() if row["last_seen"] else None,
                "reference": row["reference"], "event_count": int(row["event_count"]),
                "host_count": int(row["host_count"]), "last_observed_at": row["last_observed_at"].isoformat() if row["last_observed_at"] else None,
                "hostname": row["hostname"], "country": row["country"], "as_number": row["as_number"], "as_name": row["as_name"],
            } for row in threat_matches],
        },
        "sensor_health": {"agents": [dict(row) for row in agents]},
    }
