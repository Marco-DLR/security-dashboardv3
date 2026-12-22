from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Any


class AgentStore:
    def __init__(self, path: Path, max_queue_events: int):
        self.path = path
        self.max_queue_events = max_queue_events
        self._lock = threading.RLock()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=NORMAL")
            db.executescript("""
                CREATE TABLE IF NOT EXISTS events (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL UNIQUE,
                    source_id TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
                );
                CREATE TABLE IF NOT EXISTS checkpoints (
                    source_id TEXT NOT NULL,
                    path TEXT NOT NULL,
                    file_id TEXT NOT NULL,
                    byte_offset INTEGER NOT NULL,
                    PRIMARY KEY (source_id, path)
                );
                CREATE TABLE IF NOT EXISTS source_snapshots (
                    source_id TEXT PRIMARY KEY,
                    fingerprint TEXT NOT NULL,
                    revision INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS source_health (
                    source_id TEXT PRIMARY KEY,
                    status TEXT NOT NULL DEFAULT 'degraded',
                    lines_read INTEGER NOT NULL DEFAULT 0,
                    events_parsed INTEGER NOT NULL DEFAULT 0,
                    parse_errors INTEGER NOT NULL DEFAULT 0,
                    last_event_at TEXT,
                    ingest_lag_seconds REAL,
                    message TEXT,
                    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
                );
                CREATE TABLE IF NOT EXISTS agent_stats (
                    name TEXT PRIMARY KEY,
                    value INTEGER NOT NULL DEFAULT 0
                );
                INSERT OR IGNORE INTO agent_stats(name, value) VALUES('dropped_events', 0);
            """)

    @contextmanager
    def _connect(self):
        db = sqlite3.connect(self.path, timeout=10)
        db.row_factory = sqlite3.Row
        try:
            with db:
                yield db
        finally:
            db.close()

    def get_checkpoint(self, source_id: str, path: str) -> tuple[str, int] | None:
        with self._lock, self._connect() as db:
            row = db.execute(
                "SELECT file_id, byte_offset FROM checkpoints WHERE source_id=? AND path=?",
                (source_id, path),
            ).fetchone()
        return (row["file_id"], row["byte_offset"]) if row else None

    def save_checkpoint(self, source_id: str, path: str, file_id: str, byte_offset: int) -> None:
        with self._lock, self._connect() as db:
            db.execute("""
                INSERT INTO checkpoints(source_id, path, file_id, byte_offset) VALUES(?,?,?,?)
                ON CONFLICT(source_id, path) DO UPDATE SET file_id=excluded.file_id, byte_offset=excluded.byte_offset
            """, (source_id, path, file_id, byte_offset))

    def get_source_snapshot(self, source_id: str) -> tuple[str, int] | None:
        with self._lock, self._connect() as db:
            row = db.execute("SELECT fingerprint, revision FROM source_snapshots WHERE source_id=?", (source_id,)).fetchone()
        return (row["fingerprint"], int(row["revision"])) if row else None

    def save_source_snapshot(self, source_id: str, fingerprint: str, revision: int) -> None:
        with self._lock, self._connect() as db:
            db.execute("""
                INSERT INTO source_snapshots(source_id, fingerprint, revision) VALUES(?,?,?)
                ON CONFLICT(source_id) DO UPDATE SET fingerprint=excluded.fingerprint, revision=excluded.revision
            """, (source_id, fingerprint, revision))

    def add_event(self, event_id: str, source_id: str, payload: dict[str, Any]) -> bool:
        with self._lock, self._connect() as db:
            before = db.total_changes
            db.execute(
                "INSERT OR IGNORE INTO events(event_id, source_id, payload) VALUES(?,?,?)",
                (event_id, source_id, json.dumps(payload, separators=(",", ":"), ensure_ascii=False)),
            )
            return db.total_changes > before

    def set_source_health(self, source_id: str, **values: Any) -> None:
        allowed = {"status", "lines_read", "events_parsed", "parse_errors", "last_event_at", "ingest_lag_seconds", "message"}
        fields = {key: value for key, value in values.items() if key in allowed}
        if not fields:
            return
        fields["source_id"] = source_id
        columns = [key for key in fields if key != "source_id"]
        counters = {"lines_read", "events_parsed", "parse_errors"}
        assignments = ",".join(
            f"{column}=source_health.{column}+excluded.{column}" if column in counters else f"{column}=excluded.{column}"
            for column in columns
        )
        sql = (
            "INSERT INTO source_health(source_id," + ",".join(columns) + ") VALUES("
            + ",".join("?" for _ in range(len(columns) + 1)) + ") "
            + "ON CONFLICT(source_id) DO UPDATE SET " + assignments
            + ",updated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now')"
        )
        with self._lock, self._connect() as db:
            db.execute(sql, [fields[key] for key in ["source_id", *columns]])

    def list_events(self, after: int, limit: int) -> list[dict[str, Any]]:
        with self._lock, self._connect() as db:
            rows = db.execute(
                "SELECT seq, event_id, payload FROM events WHERE seq>? ORDER BY seq LIMIT ?",
                (after, limit),
            ).fetchall()
        return [{"seq": row["seq"], "event_id": row["event_id"], "event": json.loads(row["payload"])} for row in rows]

    def acknowledge(self, through: int) -> int:
        with self._lock, self._connect() as db:
            cursor = db.execute("DELETE FROM events WHERE seq<=?", (through,))
            return cursor.rowcount

    def health(self, agent_id: str, agent_version: str, queue_depth: int) -> dict[str, Any]:
        with self._lock, self._connect() as db:
            sources = [dict(row) for row in db.execute(
                "SELECT source_id, status, lines_read, events_parsed, parse_errors, last_event_at, ingest_lag_seconds, message "
                "FROM source_health ORDER BY source_id"
            ).fetchall()]
        status = "healthy" if sources and all(source["status"] == "healthy" for source in sources) else "degraded"
        with self._lock, self._connect() as db:
            dropped = int(db.execute("SELECT value FROM agent_stats WHERE name='dropped_events'").fetchone()[0])
        return {
            "schema_version": "1.0",
            "agent_id": agent_id,
            "reported_at": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(),
            "agent_version": agent_version,
            "status": status,
            "queue_depth": queue_depth,
            "dropped_events": dropped,
            "sources": sources,
        }

    def queue_depth(self) -> int:
        with self._lock, self._connect() as db:
            return int(db.execute("SELECT COUNT(*) FROM events").fetchone()[0])

    def trim_queue(self) -> int:
        with self._lock, self._connect() as db:
            excess = int(db.execute("SELECT MAX(COUNT(*)-?, 0) FROM events", (self.max_queue_events,)).fetchone()[0])
            if excess:
                # Margen del 5 % para no ordenar la cola en cada ciclo. Primero sale el tráfico rutinario:
                # una alerta de la madrugada vale más que una petición web normal reciente.
                excess = min(excess + self.max_queue_events // 20, excess + self.max_queue_events - 1)
                db.execute("""
                    DELETE FROM events WHERE seq IN (
                        SELECT seq FROM events ORDER BY
                            json_extract(payload, '$.event_type') NOT IN
                                ('web_request','http','dns','tls','dns_query','dns_response','host_telemetry'),
                            seq
                        LIMIT ?)
                """, (excess,))
                db.execute("UPDATE agent_stats SET value=value+? WHERE name='dropped_events'", (excess,))
            return excess
