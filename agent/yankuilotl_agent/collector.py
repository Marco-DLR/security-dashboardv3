from __future__ import annotations

import glob
import hashlib
import json
import logging
import os
import uuid
from datetime import datetime, timezone
from typing import Any

from .config import AgentConfig, SourceConfig
from .storage import AgentStore

LOG = logging.getLogger("yankuilotl.agent.collector")
EVENT_NAMESPACE = uuid.UUID("2547d07c-15a1-4ff3-a026-c0297dd3d6b3")


def _timestamp(value: Any) -> str | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc).isoformat()
    except (TypeError, ValueError):
        return None


def _event_id(source_id: str, file_id: str, offset: int, raw: bytes) -> str:
    digest = hashlib.sha256(raw).hexdigest()[:16]
    return str(uuid.uuid5(EVENT_NAMESPACE, f"{source_id}:{file_id}:{offset}:{digest}"))


def _suricata_event(log: dict[str, Any], config: AgentConfig, source: SourceConfig, event_id: str) -> dict[str, Any] | None:
    event_type = log.get("event_type")
    if event_type not in {"alert", "http", "dns", "tls"}:
        return None
    alert = log.get("alert") if isinstance(log.get("alert"), dict) else {}
    attributes: dict[str, Any] = {"app_proto": log.get("app_proto"), "alert_category": alert.get("category")}
    for key in ("http", "dns", "tls"):
        value = log.get(key)
        if isinstance(value, dict):
            attributes[key] = value
    return {
        "schema_version": "1.0", "event_id": event_id,
        "observed_at": _timestamp(log.get("timestamp")), "collected_at": datetime.now(timezone.utc).isoformat(),
        "host": {"host_id": config.agent_id, "hostname": config.hostname},
        "source": {"kind": source.kind, "product": source.product, "stream": source.source_id},
        "event_type": event_type,
        "severity": alert.get("severity") if isinstance(alert.get("severity"), int) else None,
        "src_ip": log.get("src_ip"), "src_port": log.get("src_port"),
        "dest_ip": log.get("dest_ip"), "dest_port": log.get("dest_port"),
        "protocol": log.get("proto"), "rule_id": str(alert.get("signature_id")) if alert.get("signature_id") is not None else None,
        "rule_name": alert.get("signature"), "attributes": attributes,
    }


def _crowdsec_records(payload: Any) -> list[dict[str, Any]]:
    if isinstance(payload, dict):
        records = payload.get("alerts") or payload.get("data")
        if records is None:
            records = [payload]
    else:
        records = payload
    return [record for record in records if isinstance(record, dict)] if isinstance(records, list) else []


def _crowdsec_event(alert: dict[str, Any], config: AgentConfig, source: SourceConfig, event_id: str) -> dict[str, Any]:
    origin = alert.get("source") if isinstance(alert.get("source"), dict) else {}
    decisions = alert.get("decisions") if isinstance(alert.get("decisions"), list) else []
    decision = decisions[0] if decisions and isinstance(decisions[0], dict) else {}
    ip = origin.get("ip") or origin.get("value") or decision.get("value")
    return {
        "schema_version": "1.0", "event_id": event_id,
        "observed_at": _timestamp(alert.get("created_at") or alert.get("start_at")),
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "host": {"host_id": config.agent_id, "hostname": config.hostname},
        "source": {"kind": source.kind, "product": source.product, "stream": source.source_id},
        "event_type": "crowdsec_alert", "severity": None,
        "src_ip": ip, "src_port": None, "dest_ip": None, "dest_port": None, "protocol": None,
        "rule_id": None, "rule_name": alert.get("scenario") or decision.get("scenario"),
        "attributes": {
            "country": origin.get("country") or origin.get("cn"), "as_name": origin.get("as_name"),
            "as_number": origin.get("as_number"), "source_range": origin.get("range"),
            "events_count": alert.get("events_count"), "decision_type": decision.get("type"),
            "decision_duration": decision.get("duration"), "message": alert.get("message"),
        },
    }


class Collector:
    def __init__(self, config: AgentConfig, store: AgentStore):
        self.config = config
        self.store = store

    def run_forever(self, stop_event) -> None:
        while not stop_event.is_set():
            for source in self.config.sources:
                if stop_event.is_set():
                    break
                try:
                    if source.format == "suricata_eve":
                        self._collect_suricata(source)
                    else:
                        self._collect_crowdsec(source)
                except Exception as exc:
                    LOG.exception("Fallo al recolectar fuente %s", source.source_id)
                    self.store.set_source_health(source.source_id, status="degraded", message=str(exc)[:1024])
            self.store.trim_queue()
            stop_event.wait(self.config.poll_interval_seconds)

    def _paths(self, pattern: str) -> list[str]:
        return sorted(glob.glob(pattern)) or ([pattern] if os.path.isfile(pattern) else [])

    def _collect_suricata(self, source: SourceConfig) -> None:
        paths = self._paths(source.path)
        if not paths:
            self.store.set_source_health(source.source_id, status="unavailable", message="No se encontró el archivo configurado")
            return
        had_error = False
        for path in paths:
            if path.lower().endswith(".gz"):
                had_error = True
                self.store.set_source_health(source.source_id, message="Los archivos Suricata .gz aún no se importan")
                continue  # Los archivos rotados comprimidos se importarán en una fase posterior.
            stat = os.stat(path)
            file_id = f"{stat.st_dev}:{stat.st_ino}"
            checkpoint = self.store.get_checkpoint(source.source_id, path)
            offset = checkpoint[1] if checkpoint and checkpoint[0] == file_id and stat.st_size >= checkpoint[1] else 0
            with open(path, "rb") as stream:
                stream.seek(offset)
                while True:
                    start = stream.tell()
                    raw = stream.readline(self.config.max_file_bytes + 1)
                    if not raw:
                        break
                    if len(raw) > self.config.max_file_bytes:
                        if not raw.endswith(b"\n"):
                            while True:
                                chunk = stream.readline(65536)
                                if not chunk or chunk.endswith(b"\n"):
                                    break
                        end = stream.tell()
                        had_error = True
                        self.store.set_source_health(source.source_id, parse_errors=1, message="Línea supera max_file_bytes")
                        self.store.save_checkpoint(source.source_id, path, file_id, end)
                        continue
                    if not raw.endswith(b"\n"):
                        break
                    end = stream.tell()
                    event, parse_error = self._parse_suricata_line(raw, source, file_id, start)
                    had_error = had_error or parse_error
                    self.store.save_checkpoint(source.source_id, path, file_id, end)
                    self.store.set_source_health(source.source_id, lines_read=1)
                    if event:
                        self.store.add_event(event["event_id"], source.source_id, event)
        self.store.set_source_health(
            source.source_id,
            status="degraded" if had_error else "healthy",
            message="Se encontraron registros inválidos o sobredimensionados" if had_error else None,
        )

    def _parse_suricata_line(self, raw: bytes, source: SourceConfig, file_id: str, offset: int) -> tuple[dict[str, Any] | None, bool]:
        line = raw.strip()
        brace = line.find(b"{")
        if brace < 0:
            return None, False
        try:
            record = json.loads(line[brace:])
        except (json.JSONDecodeError, UnicodeDecodeError):
            self.store.set_source_health(source.source_id, parse_errors=1, message="Registro JSON inválido")
            return None, True
        if not isinstance(record, dict):
            return None, False
        event = _suricata_event(record, self.config, source, _event_id(source.source_id, file_id, offset, raw))
        if event:
            self.store.set_source_health(source.source_id, events_parsed=1, last_event_at=event["observed_at"])
        return event, False

    def _collect_crowdsec(self, source: SourceConfig) -> None:
        paths = self._paths(source.path)
        if not paths:
            self.store.set_source_health(source.source_id, status="unavailable", message="No se encontró el archivo configurado")
            return
        had_error = False
        for path in paths:
            stat = os.stat(path)
            if stat.st_size > self.config.max_file_bytes:
                self.store.set_source_health(source.source_id, status="degraded", parse_errors=1, message="Archivo supera max_file_bytes")
                had_error = True
                continue
            file_id = f"{stat.st_dev}:{stat.st_ino}:{stat.st_size}:{stat.st_mtime_ns}"
            if self.store.get_checkpoint(source.source_id, path) == (file_id, stat.st_size):
                continue
            import gzip
            opener = gzip.open if path.lower().endswith(".gz") else open
            with opener(path, "rb") as stream:
                raw_file = stream.read(self.config.max_file_bytes + 1)
            if len(raw_file) > self.config.max_file_bytes:
                self.store.set_source_health(source.source_id, status="degraded", parse_errors=1, message="Archivo descomprimido supera max_file_bytes")
                had_error = True
                continue
            try:
                payload = json.loads(raw_file)
            except (json.JSONDecodeError, UnicodeDecodeError):
                self.store.set_source_health(source.source_id, status="degraded", parse_errors=1, message="JSON CrowdSec inválido")
                had_error = True
                continue
            self.store.set_source_health(source.source_id, lines_read=1)
            for index, alert in enumerate(_crowdsec_records(payload)):
                raw = json.dumps(alert, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
                event_id = str(uuid.uuid5(EVENT_NAMESPACE, f"{source.source_id}:crowdsec:{hashlib.sha256(raw).hexdigest()}"))
                event = _crowdsec_event(alert, self.config, source, event_id)
                self.store.add_event(event["event_id"], source.source_id, event)
                self.store.set_source_health(source.source_id, events_parsed=1, last_event_at=event["observed_at"])
            self.store.save_checkpoint(source.source_id, path, file_id, stat.st_size)
        self.store.set_source_health(
            source.source_id,
            status="degraded" if had_error else "healthy",
            message="Se encontraron archivos inválidos o sobredimensionados" if had_error else None,
        )
