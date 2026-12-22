"""Filtro de ruido y falsos positivos sobre eventos ya normalizados.

Este archivo es idéntico en agent/yankuilotl_agent/ y hub/yankuilotl_hub/ (se instalan por separado).
El agente lo aplica antes de encolar; el hub lo repite para agentes sin actualizar. Por eso
``refine`` debe ser idempotente: refinar un evento ya refinado no lo cambia.
"""
from __future__ import annotations

import ipaddress
import re
import uuid
from typing import Any

NAMESPACE = uuid.UUID("6f0f1f0c-5d0e-4c55-9d0b-0a2f7d2b8e11")
STATIC_PATH = re.compile(r"\.(?:css|js|mjs|map|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|eot)$", re.IGNORECASE)
HEALTH_PATH = re.compile(r"^/(?:healthz?|readyz|livez|ping|nginx_status|server-status)/?$", re.IGNORECASE)
# Errores de Nginx causados por el cliente o por escáneres que piden archivos inexistentes.
WEB_CLIENT_NOISE = re.compile(
    r"\(2: No such file or directory\)|SSL_do_handshake\(\) failed|SSL_read\(\) failed|"
    r"client (?:prematurely )?closed|client timed out", re.IGNORECASE)
ZERO_ERRORS = re.compile(
    r"\b(?:0|no|without)\s+(?:errors?|failed|failures?)\b|\b(?:errors?|failed|failures?)\s*[=:]\s*0\b", re.IGNORECASE)
REAL_ERROR = re.compile(
    r"\b(?:error|failed|failure|panic|segfault|out of memory|oom-kill|killed process|denied)\b", re.IGNORECASE)


def sanitize(value: Any) -> Any:
    """Quita lo que PostgreSQL no puede guardar: bytes nulos y sustitutos UTF-16 sueltos."""
    if isinstance(value, str):
        return value.replace("\x00", "").encode("utf-8", "replace").decode("utf-8")
    if isinstance(value, dict):
        return {sanitize(key): sanitize(item) for key, item in value.items()}
    if isinstance(value, list):
        return [sanitize(item) for item in value]
    return value


def _is_internal(value: Any) -> bool:
    try:
        return ipaddress.ip_address(str(value)).is_private
    except ValueError:
        return False


def _shape(message: Any) -> str:
    """Mensaje sin números ni datos del cliente, para reconocer repeticiones del mismo problema."""
    text = re.split(r",\s*client:", str(message or ""), maxsplit=1)[0]
    return re.sub(r"\d+", "#", text)[:300]


def _once_per_hour(event: dict[str, Any], *key: Any) -> dict[str, Any]:
    """Un ID determinista por hora: las repeticiones chocan con el primero y no se guardan."""
    hour = str(event.get("observed_at") or event.get("collected_at"))[:13]
    parts = [event["host"]["host_id"], event["source"].get("stream"), hour, *key]
    return {**event, "event_id": str(uuid.uuid5(NAMESPACE, "|".join(str(part) for part in parts)))}


def refine(event: dict[str, Any], ignored_signature_ids: frozenset[str] = frozenset()) -> dict[str, Any] | None:
    """Devuelve el evento (quizá reclasificado) o None si es ruido."""
    event_type = event["event_type"]
    product = event["source"]["product"]
    attributes = event["attributes"]
    message = str(attributes.get("message") or "")

    if event_type in {"alert", "suricata_info"} and event["source"]["kind"] == "network":
        rule = str(event.get("rule_name") or "")
        if str(event.get("rule_id")) in ignored_signature_ids:
            return None
        # Eventos internos del motor (stream, checksum, decodificador): no describen un ataque.
        if rule.upper().startswith("SURICATA "):
            return None
        if rule.upper().startswith("ET INFO "):
            # Informativo por definición. Solo interesa si lo origina un equipo propio.
            if not _is_internal(event.get("src_ip")):
                return None
            event = {**event, "event_type": "suricata_info", "severity": 3}
        return _once_per_hour(event, "suricata", event.get("rule_id") or rule, event.get("src_ip"), event.get("dest_ip"))

    if event_type == "web_server_error":
        if str(attributes.get("level") or "").lower() in {"debug", "info", "notice", "warn", "warning"}:
            return None
        # Los mensajes del bouncer ya llegan por la fuente nginx-bouncer.
        if "[crowdsec]" in message.lower() or WEB_CLIENT_NOISE.search(message):
            return None
        return _once_per_hour(event, "web_error", attributes.get("level"), event.get("src_ip"), _shape(message))

    if event_type == "web_request":
        path = str(attributes.get("path") or "")
        status = attributes.get("status")
        if isinstance(status, int) and status < 400 and (STATIC_PATH.search(path) or HEALTH_PATH.match(path)):
            return None
        return event

    if event_type == "service_error":
        if not REAL_ERROR.search(ZERO_ERRORS.sub("", message)):
            return None
        return _once_per_hour(event, "service_error", attributes.get("process"), _shape(message))

    if event_type == "auth_session" and re.search(r"\((?:cron|systemd-user):session\)", message):
        return None

    if event_type == "dns_error" and re.search(r"\b(?:NXDOMAIN|NODATA)", str(attributes.get("answer") or ""), re.IGNORECASE):
        # Un dominio sin registro es una respuesta normal, no una falla.
        return {**event, "event_type": "dns_response", "severity": None}

    if event_type == "crowdsec_engine_log" and event.get("severity") is None \
            and not re.search(r"\b(?:decisions?|alerts?|ban(?:ned)?|failed|error)\b", message, re.IGNORECASE):
        return None
    if event_type in {"crowdsec_engine_log", "crowdsec_engine_error"}:
        return _once_per_hour(event, "crowdsec", attributes.get("level"), event.get("src_ip"), message[:300])

    if event_type == "crowdsec_config_snapshot" and product == "crowdsec_data":
        return _once_per_hour(event, "crowdsec_data")
    return event
