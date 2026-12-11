from __future__ import annotations

import ipaddress
import logging
import re
import threading
from datetime import datetime, timezone
from urllib.parse import urlsplit

import httpx

from . import store

LOG = logging.getLogger("yankuilotl.hub.threat_intel")
THREATFOX_URL = "https://threatfox-api.abuse.ch/api/v1/"
SYNC_INTERVAL_SECONDS = 6 * 60 * 60


def _feed_time(value):
    if not value:
        return None
    raw = str(value).replace(" UTC", "").strip()
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S%z"):
        try:
            parsed = datetime.strptime(raw, fmt)
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            return parsed.astimezone(timezone.utc).isoformat()
        except ValueError:
            continue
    return None


def _normalized_indicator(record):
    original = str(record.get("ioc", "")).strip()
    ioc_type = str(record.get("ioc_type", "")).lower()
    if not original:
        return None
    value = None
    if ioc_type in {"ip", "ip:port"}:
        candidate = original
        if candidate.startswith("[") and "]" in candidate:
            candidate = candidate[1:candidate.index("]")]
        try:
            value = str(ipaddress.ip_address(candidate))
        except ValueError:
            if ioc_type == "ip:port" and ":" in candidate:
                host, port = candidate.rsplit(":", 1)
                if port.isdigit():
                    try:
                        value = str(ipaddress.ip_address(host))
                    except ValueError:
                        return None
            if value is None:
                return None
    elif ioc_type in {"domain", "fqdn", "url"}:
        candidate = urlsplit(original if "://" in original else f"//{original}")
        host = candidate.hostname
        if not host:
            return None
        value = host.rstrip(".").lower()
        if len(value) > 253 or not re.fullmatch(r"[a-z0-9.-]+", value):
            return None
    else:
        return None
    try:
        confidence = int(record.get("confidence_level")) if record.get("confidence_level") is not None else None
    except (TypeError, ValueError):
        confidence = None
    return {
        "indicator": original[:2048], "indicator_type": ioc_type, "value": value,
        "threat_type": str(record.get("threat_type") or "")[:128] or None,
        "malware": str(record.get("malware_printable") or record.get("malware") or "")[:128] or None,
        "confidence": max(0, min(100, confidence)) if confidence is not None else None,
        "first_seen": _feed_time(record.get("first_seen")), "last_seen": _feed_time(record.get("last_seen")),
        "reference": str(record.get("reference") or "")[:2048] or None,
    }


def _merge_duplicate_indicators(indicators):
    """ThreatFox puede repetir el mismo IOC en varias entradas (p. ej. varias familias de malware).
    Se conserva una sola fila por indicador combinando sus datos."""
    merged = {}
    for item in indicators:
        current = merged.get(item["indicator"])
        if current is None:
            merged[item["indicator"]] = dict(item)
            continue
        firsts = [value for value in (current["first_seen"], item["first_seen"]) if value]
        lasts = [value for value in (current["last_seen"], item["last_seen"]) if value]
        current["first_seen"] = min(firsts) if firsts else None
        current["last_seen"] = max(lasts) if lasts else None
        confidences = [value for value in (current["confidence"], item["confidence"]) if value is not None]
        current["confidence"] = max(confidences) if confidences else None
        for key in ("malware", "threat_type"):
            if item[key] and item[key] not in (current[key] or "").split(", "):
                current[key] = f"{current[key]}, {item[key]}"[:128] if current[key] else item[key]
        current["reference"] = current["reference"] or item["reference"]
    return list(merged.values())


def sync_threatfox(database_url: str, auth_key: str) -> int:
    with httpx.Client(timeout=httpx.Timeout(30.0, connect=10.0), follow_redirects=False) as client:
        response = client.post(
            THREATFOX_URL,
            headers={"Auth-Key": auth_key, "Accept": "application/json", "User-Agent": "Yankuilotl-SOC/0.1"},
            json={"query": "get_iocs", "days": 7},
        )
        response.raise_for_status()
    if len(response.content) > 25 * 1024 * 1024:
        raise ValueError("La respuesta de ThreatFox excede el máximo permitido (25 MiB)")
    payload = response.json()
    if not isinstance(payload, dict) or payload.get("query_status") not in {"ok", "no_result"}:
        raise ValueError("ThreatFox devolvió un estado de consulta no válido")
    records = payload.get("data") or []
    if not isinstance(records, list):
        raise ValueError("El campo data de ThreatFox no es una lista")
    indicators = []
    for record in records:
        if isinstance(record, dict):
            parsed = _normalized_indicator(record)
            if parsed:
                indicators.append(parsed)
    indicators = _merge_duplicate_indicators(indicators)
    store.replace_threat_indicators(database_url, indicators)
    return len(indicators)


def run_threatfox_worker(database_url: str, auth_key: str | None, stop_event: threading.Event) -> None:
    if not auth_key:
        return
    while not stop_event.is_set():
        try:
            count = sync_threatfox(database_url, auth_key)
            LOG.info("ThreatFox actualizado: %s indicadores", count)
        except Exception as exc:
            LOG.warning("No se pudo actualizar ThreatFox: %s", str(exc)[:500])
            try:
                store.set_threat_feed_status(database_url, "degraded", error=str(exc)[:500])
            except Exception:
                LOG.exception("No se pudo registrar el estado de ThreatFox")
        stop_event.wait(SYNC_INTERVAL_SECONDS)
