from __future__ import annotations

import os
import socket
import tomllib
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class SourceConfig:
    source_id: str
    kind: str
    product: str
    path: str
    format: str
    mount_paths: tuple[str, ...] = ()
    services: tuple[str, ...] = ()
    event_types: tuple[str, ...] = ()


@dataclass(frozen=True)
class AgentConfig:
    agent_id: str
    hostname: str
    bind_host: str
    port: int
    token: str
    database_path: Path
    poll_interval_seconds: float
    telemetry_interval_seconds: int
    max_file_bytes: int
    max_queue_events: int
    tls_cert: Path
    tls_key: Path
    sources: tuple[SourceConfig, ...]


def load_config(path: str | Path) -> AgentConfig:
    config_path = Path(path)
    with config_path.open("rb") as config_file:
        raw = tomllib.load(config_file)

    agent = raw.get("agent", {})
    token = os.environ.get("YANKUILOTL_AGENT_TOKEN", agent.get("token", ""))
    if len(token) < 32:
        raise ValueError("El token debe tener al menos 32 caracteres; configúralo fuera del repositorio.")

    port = int(agent.get("port", 9081))
    if not 1 <= port <= 65535:
        raise ValueError("agent.port debe estar entre 1 y 65535.")

    poll_interval = float(agent.get("poll_interval_seconds", 2))
    if poll_interval < 0.25:
        raise ValueError("agent.poll_interval_seconds no puede ser menor a 0.25.")

    max_file_bytes = int(agent.get("max_file_bytes", 50 * 1024 * 1024))
    telemetry_interval = int(agent.get("telemetry_interval_seconds", 60))
    if telemetry_interval < 10:
        raise ValueError("agent.telemetry_interval_seconds no puede ser menor a 10.")
    max_queue_events = int(agent.get("max_queue_events", 100_000))
    if max_file_bytes <= 0 or max_queue_events <= 0:
        raise ValueError("Los límites de archivo y cola deben ser positivos.")

    sources = []
    seen_ids = set()
    allowed_kinds = {"network", "auth", "system", "web", "firewall", "dns", "telemetry", "threat_intel", "unknown"}
    for item in raw.get("sources", []):
        source_id = str(item["source_id"])
        kind = str(item["kind"])
        source_format = str(item["format"])
        if source_format == "suricata_eve":
            event_types = item.get("event_types", ["alert"])
            if not isinstance(event_types, list) or not event_types:
                raise ValueError(f"event_types debe ser una lista no vacía para {source_id}")
            if any(not isinstance(value, str) for value in event_types):
                raise ValueError(f"event_types solo admite nombres de eventos para {source_id}")
            if len(event_types) != len(set(event_types)):
                raise ValueError(f"event_types no debe tener duplicados para {source_id}")
            unsupported = set(event_types) - {"alert", "http", "dns", "tls"}
            if unsupported:
                raise ValueError(f"Tipos Suricata no soportados para {source_id}: {', '.join(sorted(unsupported))}")
        else:
            if "event_types" in item:
                raise ValueError(f"event_types solo se permite en fuentes suricata_eve ({source_id})")
            event_types = []
        if source_id in seen_ids:
            raise ValueError(f"source_id repetido: {source_id}")
        if source_format not in {"suricata_eve", "crowdsec_json", "auth_syslog", "web_access", "web_error", "host_telemetry", "nginx_bouncer", "crowdsec_firewall_bouncer", "ufw_rules", "dnsmasq_syslog", "crowdsec_log", "crowdsec_metadata"}:
            raise ValueError(f"Formato no soportado para {source_id}: {source_format}")
        if source_format == "host_telemetry" and kind != "telemetry":
            raise ValueError(f"host_telemetry requiere kind = 'telemetry' para {source_id}")
        if source_format in {"nginx_bouncer", "crowdsec_firewall_bouncer"} and kind != "firewall":
            raise ValueError(f"Los logs de bouncer requieren kind = 'firewall' para {source_id}")
        if source_format == "ufw_rules" and kind != "firewall":
            raise ValueError(f"ufw_rules requiere kind = 'firewall' para {source_id}")
        if source_format == "dnsmasq_syslog" and kind != "dns":
            raise ValueError(f"dnsmasq_syslog requiere kind = 'dns' para {source_id}")
        if source_format == "crowdsec_log" and kind != "firewall":
            raise ValueError(f"crowdsec_log requiere kind = 'firewall' para {source_id}")
        if source_format == "crowdsec_metadata" and kind != "system":
            raise ValueError(f"crowdsec_metadata requiere kind = 'system' para {source_id}")
        if source_format != "host_telemetry" and not item.get("path"):
            raise ValueError(f"path es obligatorio para {source_id}")
        if source_format == "auth_syslog" and kind not in {"auth", "system"}:
            raise ValueError(f"auth_syslog requiere kind = 'auth' o 'system' para {source_id}")
        if source_format in {"web_access", "web_error"} and kind != "web":
            raise ValueError(f"Los formatos de proxy requieren kind = 'web' para {source_id}")
        if kind not in allowed_kinds:
            raise ValueError(f"Tipo de fuente no soportado para {source_id}: {kind}")
        seen_ids.add(source_id)
        sources.append(SourceConfig(
            source_id=source_id,
            kind=kind,
            product=str(item["product"]),
            path=str(item.get("path", "")),
            format=source_format,
            mount_paths=tuple(str(value) for value in item.get("mount_paths", ["/"])),
            services=tuple(str(value) for value in item.get("services", [])),
            event_types=tuple(event_types),
        ))

    if not sources:
        raise ValueError("Configura al menos una fuente en [[sources]].")

    database_path = Path(agent.get("database_path", "/var/lib/yankuilotl-agent/agent.sqlite3"))
    tls_cert = Path(agent.get("tls_cert", "/etc/yankuilotl-agent/agent.crt"))
    tls_key = Path(agent.get("tls_key", "/etc/yankuilotl-agent/agent.key"))
    return AgentConfig(
        agent_id=str(agent.get("agent_id", socket.gethostname())),
        hostname=str(agent.get("hostname", socket.gethostname())),
        bind_host=str(agent.get("bind_host", "0.0.0.0")),
        port=port,
        token=token,
        database_path=database_path,
        poll_interval_seconds=poll_interval,
        telemetry_interval_seconds=telemetry_interval,
        max_file_bytes=max_file_bytes,
        max_queue_events=max_queue_events,
        tls_cert=tls_cert,
        tls_key=tls_key,
        sources=tuple(sources),
    )
