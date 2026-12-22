#!/usr/bin/env python3
"""Exporta las alertas recientes de CrowdSec a un JSON que lee el agente Yankuilotl.

Lo ejecuta yankuilotl-crowdsec-export.timer como root, porque cscli necesita las credenciales
locales de CrowdSec. Solo consulta: no crea, cambia ni borra alertas o decisiones.
"""
from __future__ import annotations

import grp
import json
import os
import re
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

OUTPUT = Path(os.environ.get("YANKUILOTL_CROWDSEC_EXPORT", "/var/log/crowdsec/yankuilotl-alerts.json"))
ALERT_FIELDS = ("id", "uuid", "created_at", "start_at", "stop_at", "scenario", "message", "events_count", "simulated")
SOURCE_FIELDS = ("ip", "value", "scope", "range", "cn", "as_name", "as_number")
DECISION_FIELDS = ("id", "origin", "scenario", "scope", "type", "value")
UNITS = {"h": 3600, "m": 60, "s": 1}


def duration_seconds(value) -> float | None:
    """Duración de Go: 3h59m58s, -2m3s, 0s."""
    text = str(value or "")
    parts = re.findall(r"(\d+(?:\.\d+)?)([hms])", text)
    if not parts or "".join(a + b for a, b in parts) != text.lstrip("+-"):
        return None
    seconds = sum(float(amount) * UNITS[unit] for amount, unit in parts)
    return -seconds if text.startswith("-") else seconds


def compact(alert: dict, now: datetime) -> dict:
    record = {key: alert[key] for key in ALERT_FIELDS if alert.get(key) is not None}
    source = alert.get("source") or {}
    record["source"] = {key: source[key] for key in SOURCE_FIELDS if source.get(key)}
    record["decisions"] = []
    for decision in alert.get("decisions") or []:
        item = {key: decision[key] for key in DECISION_FIELDS if decision.get(key) is not None}
        # cscli informa el tiempo RESTANTE; se convierte en vencimiento y duración originales.
        remaining = duration_seconds(decision.get("duration"))
        if remaining is not None:
            until = now + timedelta(seconds=remaining)
            item["until"] = until.isoformat(timespec="seconds")
            try:
                created = datetime.fromisoformat(str(alert.get("created_at")).replace("Z", "+00:00"))
                minutes = max(0, round((until - created).total_seconds() / 60))
                hours, rest = divmod(minutes, 60)
                item["duration"] = "".join([f"{hours}h" if hours else "", f"{rest}m" if rest or not hours else ""])
            except (TypeError, ValueError):
                pass
        record["decisions"].append(item)
    return record


def key_of(alert: dict) -> str:
    return str(alert.get("uuid") or f"{alert.get('id')}:{alert.get('created_at')}")


def main() -> int:
    previous: dict[str, dict] = {}
    try:
        previous = {key_of(item): item for item in json.loads(OUTPUT.read_text(encoding="utf-8"))}
    except (OSError, ValueError, TypeError, AttributeError):
        pass
    # La primera vez trae una semana; después basta con el último día.
    since = "24h" if OUTPUT.exists() else "168h"
    result = subprocess.run(["cscli", "alerts", "list", "--since", since, "--limit", "0", "-o", "json"],
                            capture_output=True, text=True, timeout=50)
    if result.returncode:
        print(f"cscli falló: {result.stderr.strip()[-500:]}", file=sys.stderr)
        return 1
    try:
        alerts = json.loads(result.stdout or "[]") or []
    except ValueError as exc:
        print(f"cscli no devolvió JSON válido: {exc}", file=sys.stderr)
        return 1
    now = datetime.now(timezone.utc)
    # Se reutiliza el registro ya exportado para que el archivo solo cambie cuando hay alertas nuevas.
    records = [previous.get(key_of(alert)) or compact(alert, now) for alert in alerts if isinstance(alert, dict)]
    records.sort(key=key_of)
    if OUTPUT.exists() and records == sorted(previous.values(), key=key_of):
        return 0
    descriptor, temporary = tempfile.mkstemp(dir=OUTPUT.parent, prefix=".yankuilotl-")
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            json.dump(records, stream, ensure_ascii=False)
        os.chown(temporary, 0, grp.getgrnam("yankuilotl-agent").gr_gid)
        os.chmod(temporary, 0o640)
        os.replace(temporary, OUTPUT)
    except BaseException:
        os.unlink(temporary)
        raise
    print(f"{len(records)} alertas exportadas")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
