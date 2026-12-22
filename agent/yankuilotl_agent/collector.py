from __future__ import annotations

import glob
import hashlib
import ipaddress
import json
import logging
import os
import re
import shlex
import shutil
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urlsplit

from .config import AgentConfig, SourceConfig
from .noise import refine, sanitize
from .storage import AgentStore

LOG = logging.getLogger("yankuilotl.agent.collector")
EVENT_NAMESPACE = uuid.UUID("2547d07c-15a1-4ff3-a026-c0297dd3d6b3")
SYSLOG_PATTERN = re.compile(
    r"^(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d\d:\d\d:\d\d|"
    r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)?)\s+"
    r"(?P<hostname>\S+)\s+(?P<process>[\w./@-]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<message>.*)$"
)
IP_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b|\b[0-9a-fA-F:]{3,}\b")
USER_PATTERN = re.compile(r"\b(?:for|user=|user\s+)\s*(?:invalid user\s+)?([A-Za-z0-9_.@-]+)")
SYSTEM_ERROR_PATTERN = re.compile(
    r"\b(error|failed|failure|panic|segfault|out of memory|oom-kill|killed process|denied)\b",
    re.IGNORECASE,
)
WEB_ACCESS_PATTERN = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+(?P<user>\S+)\s+\[(?P<time>[^\]]+)\]\s+'
    r'"(?P<request>[^"]*)"\s+(?P<status>\d{3})\s+(?P<bytes>\S+)'
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<user_agent>[^"]*)")?'
)
WEB_ERROR_LEVEL = re.compile(r"\[(?:[^\]:]+:)?(?P<level>emerg|alert|crit|error|warn|notice|info|debug)\]", re.IGNORECASE)
DNSMASQ_QUERY = re.compile(r"\bquery\[(?P<type>[A-Z0-9]+)\]\s+(?P<domain>\S+)\s+from\s+(?P<client>\S+)", re.IGNORECASE)
DNSMASQ_REPLY = re.compile(r"\b(?:reply|cached|config)\s+(?P<domain>\S+)\s+is\s+(?P<answer>.+)$", re.IGNORECASE)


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


def _syslog_timestamp(value: str) -> str | None:
    parsed = _timestamp(value)
    if parsed:
        return parsed
    try:
        now = datetime.now(timezone.utc)
        parsed_date = datetime.strptime(f"{now.year} {value}", "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc)
        if (parsed_date - now).total_seconds() > 86_400:
            parsed_date = parsed_date.replace(year=now.year - 1)
        return parsed_date.isoformat()
    except ValueError:
        return None


def _auth_syslog_event(raw: bytes, config: AgentConfig, source: SourceConfig, file_id: str, offset: int) -> tuple[dict[str, Any] | None, bool]:
    try:
        line = raw.decode("utf-8").rstrip("\r\n")
    except UnicodeDecodeError:
        return None, True
    match = SYSLOG_PATTERN.match(line)
    if not match:
        return None, False

    observed_at = _syslog_timestamp(match.group("timestamp"))
    if not observed_at:
        return None, True
    process = match.group("process")
    message = match.group("message")[:4000]
    lower = message.lower()
    kind = source.kind
    event_type = None
    outcome = None

    if kind == "auth":
        if re.search(r"\bAccepted\s+\S+\s+for\s+", message, re.IGNORECASE):
            event_type, outcome = "authentication_success", "success"
        elif re.search(r"\b(Failed\s+\S+\s+for|Invalid user|authentication failure|maximum authentication attempts exceeded)\b", message, re.IGNORECASE):
            event_type, outcome = "authentication_failure", "failure"
        elif "sudo:" in lower and "command=" in lower:
            event_type = "privilege_escalation"
        elif re.search(r"\bsu:.*\bsession opened\b|\bsudo:.*\bcommand=", message, re.IGNORECASE):
            event_type = "privilege_escalation"
        elif re.search(r"\bsession (opened|closed) for user\b", message, re.IGNORECASE):
            event_type = "auth_session"
        elif re.search(r"\b(sshd|pam|sudo|su|login)\b", process, re.IGNORECASE) and SYSTEM_ERROR_PATTERN.search(message):
            event_type = "authentication_failure" if re.search(r"\b(fail|invalid|denied)\b", message, re.IGNORECASE) else "auth_activity"
            outcome = "failure" if event_type == "authentication_failure" else None
        else:
            return None, False
    elif kind == "system":
        if re.search(r"^(sshd|sudo|su|login|pam)(?:\.|$)", process, re.IGNORECASE):
            return None, False
        if SYSTEM_ERROR_PATTERN.search(message):
            event_type = "service_error"
        else:
            return None, False
    else:
        return None, False

    ip_match = IP_PATTERN.search(message)
    ip_value = ip_match.group(0) if ip_match else None
    if ip_value:
        try:
            ip_value = str(ipaddress.ip_address(ip_value))
        except ValueError:
            ip_value = None
    sudo_actor = re.search(r"\bsudo:\s*([A-Za-z0-9_.@-]+)\s+:", message, re.IGNORECASE) if event_type == "privilege_escalation" else None
    su_actor = re.search(r"\bsession opened for user\s+[A-Za-z0-9_.@-]+.*\bby\s+([A-Za-z0-9_.@-]+)", message, re.IGNORECASE) if event_type == "privilege_escalation" else None
    user_match = sudo_actor or su_actor or USER_PATTERN.search(message)
    target_match = re.search(r"\bUSER=([A-Za-z0-9_.@-]+)", message, re.IGNORECASE) if event_type == "privilege_escalation" else None
    if not target_match and event_type == "privilege_escalation" and su_actor:
        target_match = re.search(r"\bsession opened for user\s+([A-Za-z0-9_.@-]+)", message, re.IGNORECASE)
    safe_message = re.sub(r"\bCOMMAND=.*$", "COMMAND=[argumentos omitidos]", message, flags=re.IGNORECASE)
    attributes = {
        "outcome": outcome,
        "user": user_match.group(1) if user_match else None,
        "target_user": target_match.group(1) if target_match else None,
        "process": process,
        "pid": int(match.group("pid")) if match.group("pid") else None,
        "service_host": match.group("hostname"),
        "message": safe_message,
    }
    if "command=" in lower:
        command = re.search(r"\bCOMMAND=(.*)$", message, re.IGNORECASE)
        if command:
            attributes["command"] = command.group(1).strip().split(maxsplit=1)[0][:256]
    event_id = _event_id(source.source_id, file_id, offset, raw)
    return ({
        "schema_version": "1.0", "event_id": event_id,
        "observed_at": observed_at, "collected_at": datetime.now(timezone.utc).isoformat(),
        "host": {"host_id": config.agent_id, "hostname": config.hostname},
        "source": {"kind": source.kind, "product": source.product, "stream": source.source_id},
        "event_type": event_type, "severity": None,
        "src_ip": ip_value, "src_port": None, "dest_ip": None, "dest_port": None, "protocol": None,
        "rule_id": None, "rule_name": f"{process}: {event_type}", "attributes": attributes,
    }, False)


def _web_time(value: Any) -> str | None:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        timestamp = float(value)
        if timestamp > 10_000_000_000:
            timestamp /= 1000
        try:
            return datetime.fromtimestamp(timestamp, timezone.utc).isoformat()
        except (OverflowError, OSError, ValueError):
            return None
    parsed = _timestamp(value)
    if parsed:
        return parsed
    try:
        parsed_date = datetime.strptime(str(value), "%d/%b/%Y:%H:%M:%S %z")
        return parsed_date.astimezone(timezone.utc).isoformat()
    except (TypeError, ValueError):
        return None


def _web_ip(value: Any) -> str | None:
    if not isinstance(value, str) or not value.strip():
        return None
    candidate = value.strip()
    if candidate.startswith("[") and "]" in candidate:
        candidate = candidate[1:candidate.index("]")]
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        if candidate.count(":") == 1:
            host, port = candidate.rsplit(":", 1)
            if port.isdigit():
                try:
                    return str(ipaddress.ip_address(host))
                except ValueError:
                    pass
        return None


def _web_request_parts(value: Any, method: Any = None) -> tuple[str | None, str | None]:
    if not isinstance(value, str):
        return (str(method) if method else None), None
    pieces = value.strip().split()
    if len(pieces) >= 2 and pieces[0].isalpha() and (pieces[1].startswith("/") or "://" in pieces[1]):
        method = method or pieces[0]
        target = pieces[1]
    elif value.startswith("/") or "://" in value:
        target = value
    else:
        return (str(method) if method else None), None
    try:
        path = urlsplit(target).path or "/"
    except ValueError:
        return (str(method)[:24] if method else None), None
    return (str(method)[:24] if method else None), path[:512]


def _nested_value(record: dict[str, Any], *keys: str) -> Any:
    for key in keys:
        value: Any = record
        for part in key.split("."):
            if not isinstance(value, dict):
                value = None
                break
            value = value.get(part)
        if value is not None:
            return value
    return None


def _web_access_event(record: dict[str, Any], config: AgentConfig, source: SourceConfig, event_id: str) -> dict[str, Any] | None:
    request = _nested_value(record, "RequestLine", "request", "request_line", "Request")
    method = _nested_value(record, "RequestMethod", "method", "request.method")
    path_value = _nested_value(record, "RequestPath", "request.uri", "path", "uri")
    if isinstance(request, dict):
        method = method or request.get("method")
        path_value = path_value or request.get("uri") or request.get("url")
        request = None
    if path_value and not request:
        request = path_value
    method, path = _web_request_parts(str(request) if request is not None else None, method)
    status_value = _nested_value(record, "DownstreamStatus", "status", "status_code", "Status", "response.status")
    try:
        status = int(status_value)
    except (TypeError, ValueError):
        return None
    if not 100 <= status <= 599:
        return None
    ip = _web_ip(_nested_value(record, "ClientHost", "client_ip", "remote_addr", "remote_ip", "request.remote_ip", "client.ip"))
    if not ip:
        # Combined Nginx/Apache records are normalized by the caller into these keys.
        ip = _web_ip(record.get("src_ip"))
    user_agent = _nested_value(record, "RequestUserAgent", "user_agent", "http_user_agent", "request.user_agent")
    if not user_agent:
        headers = _nested_value(record, "request.headers")
        if isinstance(headers, dict):
            user_agent = next((value for key, value in headers.items() if key.lower() == "user-agent"), None)
            if isinstance(user_agent, list):
                user_agent = user_agent[0] if user_agent else None
    remote_user = _nested_value(record, "user", "remote_user")
    byte_count = _nested_value(record, "DownstreamContentSize", "bytes_sent", "body_bytes_sent", "size")
    try:
        byte_count = int(byte_count) if byte_count not in (None, "-") else None
    except (TypeError, ValueError):
        byte_count = None
    observed_at = _web_time(_nested_value(record, "StartUTC", "StartLocal", "time", "timestamp", "@timestamp", "observed_at"))
    event_type = "web_http_error" if status in {401, 403} or status >= 500 else "web_request"
    attributes = {
        "status": status, "method": method, "path": path,
        "user_agent": str(user_agent)[:512] if user_agent else None,
        "remote_user": str(remote_user)[:128] if remote_user and remote_user != "-" else None,
        "bytes_sent": byte_count,
    }
    request_host = _nested_value(record, "RequestHost", "request.host", "host")
    if request_host:
        attributes["request_host"] = str(request_host)[:255]
    return {
        "schema_version": "1.0", "event_id": event_id,
        "observed_at": observed_at, "collected_at": datetime.now(timezone.utc).isoformat(),
        "host": {"host_id": config.agent_id, "hostname": config.hostname},
        "source": {"kind": "web", "product": source.product, "stream": source.source_id},
        "event_type": event_type, "severity": None,
        "src_ip": ip, "src_port": None, "dest_ip": None, "dest_port": None, "protocol": "http",
        "rule_id": None, "rule_name": f"HTTP {status} {method or ''} {path or ''}".strip(), "attributes": attributes,
    }


def _web_error_event(line: str, config: AgentConfig, source: SourceConfig, event_id: str) -> dict[str, Any] | None:
    if line.lstrip().startswith("{"):
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            return None
        if not isinstance(record, dict):
            return None
        observed_at = _web_time(_nested_value(record, "ts", "time", "timestamp", "@timestamp"))
        level = _nested_value(record, "level", "severity", "level_name")
        message = _nested_value(record, "msg", "message", "error")
        ip = _web_ip(_nested_value(record, "client_ip", "remote_addr", "request.remote_ip", "ClientHost"))
        request = _nested_value(record, "request", "Request", "request.uri", "RequestPath")
    else:
        observed_at = None
        prefix = re.match(r"^(\d{4}/\d\d/\d\d\s+\d\d:\d\d:\d\d)", line)
        if prefix:
            try:
                observed_at = datetime.strptime(prefix.group(1), "%Y/%m/%d %H:%M:%S").replace(tzinfo=timezone.utc).isoformat()
            except ValueError:
                return None
        else:
            apache_time = re.match(r"^\[[A-Za-z]{3}\s+(?P<time>[A-Z][a-z]{2}\s+\d{1,2}\s+\d\d:\d\d:\d\d(?:\.\d+)?\s+\d{4})\]", line)
            if apache_time:
                raw_time = apache_time.group("time")
                for fmt in ("%b %d %H:%M:%S.%f %Y", "%b %d %H:%M:%S %Y"):
                    try:
                        observed_at = datetime.strptime(raw_time, fmt).replace(tzinfo=timezone.utc).isoformat()
                        break
                    except ValueError:
                        continue
        level_match = WEB_ERROR_LEVEL.search(line)
        level = level_match.group("level").lower() if level_match else None
        message = line
        ip_match = re.search(r"(?:client|remote_ip|client_ip)[:= ]+\[?([0-9a-fA-F:.]+)", line, re.IGNORECASE)
        ip = _web_ip(ip_match.group(1)) if ip_match else None
        request_match = re.search(r'\brequest:\s*"([^"]+)"', line, re.IGNORECASE)
        request = request_match.group(1) if request_match else None
    if not message:
        return None
    if isinstance(request, dict):
        method, path = _web_request_parts(request.get("uri") or request.get("url"), request.get("method"))
        request_for_redaction = f"{request.get('method') or ''} {request.get('uri') or request.get('url') or ''}".strip()
    else:
        method, path = _web_request_parts(str(request))
        request_for_redaction = str(request) if request else None
    safe_message = str(message)[:1500]
    if request_for_redaction:
        _, safe_path = _web_request_parts(request_for_redaction, method)
        safe_message = safe_message.replace(request_for_redaction, f"{method or ''} {safe_path or '[ruta omitida]'}")
    attributes = {"level": str(level).lower()[:32] if level else None, "message": safe_message, "method": method, "path": path}
    return {
        "schema_version": "1.0", "event_id": event_id,
        "observed_at": observed_at, "collected_at": datetime.now(timezone.utc).isoformat(),
        "host": {"host_id": config.agent_id, "hostname": config.hostname},
        "source": {"kind": "web", "product": source.product, "stream": source.source_id},
        "event_type": "web_server_error", "severity": None,
        "src_ip": ip, "src_port": None, "dest_ip": None, "dest_port": None, "protocol": "http",
        "rule_id": None, "rule_name": f"{source.product}: {level or 'error'}", "attributes": attributes,
    }


def _event_id(source_id: str, file_id: str, offset: int, raw: bytes) -> str:
    digest = hashlib.sha256(raw).hexdigest()[:16]
    return str(uuid.uuid5(EVENT_NAMESPACE, f"{source_id}:{file_id}:{offset}:{digest}"))


def _suricata_event(log: dict[str, Any], config: AgentConfig, source: SourceConfig, event_id: str, event_types: tuple[str, ...] = ("alert",)) -> dict[str, Any] | None:
    event_type = log.get("event_type")
    if event_type not in event_types:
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


def _duration_seconds(value: Any) -> int | None:
    if not isinstance(value, str):
        return None
    matches = re.findall(r"(\d+)\s*(d|h|m|s)", value.lower())
    if not matches or "".join(amount + unit for amount, unit in matches) != re.sub(r"\s+", "", value.lower()):
        return None
    factors = {"d": 86400, "h": 3600, "m": 60, "s": 1}
    return sum(int(amount) * factors[unit] for amount, unit in matches)


def _bouncer_event(line: str, config: AgentConfig, source: SourceConfig, event_id: str) -> dict[str, Any] | None:
    lower = line.lower()
    if source.format == "nginx_bouncer":
        if "crowdsec" not in lower:
            return None
        denied = bool(re.search(r"\b(?:403|blocked|blocking|banned|denied|deny)\b", lower))
        decision_seen = bool(re.search(r"\bdecision\b|\bban(?:ned)?\b|\bblock(?:ed|ing)?\b", lower))
        if not denied and not decision_seen:
            return None
        match = re.match(r"^\[(?P<time>\d{4}/\d\d/\d\d\s+\d\d:\d\d:\d\d)\]", line)
        observed_at = None
        if match:
            try:
                observed_at = datetime.strptime(match.group("time"), "%Y/%m/%d %H:%M:%S").replace(tzinfo=timezone.utc).isoformat()
            except ValueError:
                pass
        addresses = []
        for candidate in IP_PATTERN.findall(line):
            try:
                addresses.append(str(ipaddress.ip_address(candidate)))
            except ValueError:
                continue
        safe_message = re.sub(r"(/[^\s?'\"]+)\?[^\s'\"]+", r"\1?[query omitida]", line[:1500])
        return {
            "schema_version": "1.0", "event_id": event_id,
            "observed_at": observed_at or datetime.now(timezone.utc).isoformat(),
            "collected_at": datetime.now(timezone.utc).isoformat(),
            "host": {"host_id": config.agent_id, "hostname": config.hostname},
            "source": {"kind": "firewall", "product": source.product, "stream": source.source_id},
            "event_type": "nginx_bouncer_block" if denied else "nginx_bouncer_decision",
            "severity": None, "src_ip": addresses[0] if addresses else None,
            "src_port": None, "dest_ip": None, "dest_port": None, "protocol": "http",
            "rule_id": None, "rule_name": "CrowdSec bouncer de Nginx",
            "attributes": {"action": "blocked_observed" if denied else "decision_seen", "service": "nginx",
                           "message": safe_message},
        }

    match = re.search(r"\b(?P<count>\d+)\s+decisions?\s+(?P<action>added|removed|deleted|expired)\b", line, re.IGNORECASE)
    if not match and re.search(r"decision successfully added", line, re.IGNORECASE):
        count, action = 1, "added"
    elif match:
        count, action = int(match.group("count")), match.group("action").lower()
    else:
        is_error = bool(re.search(r"\b(level=error|level=fatal|failed|unable|error)\b", lower))
        if not is_error:
            return None
        count, action = 0, "error"
    time_match = re.search(r'time="(?P<time>[^"]+)"', line)
    observed_at = _timestamp(time_match.group("time")) if time_match else None
    if not observed_at and time_match:
        try:
            observed_at = datetime.strptime(time_match.group("time"), "%d-%m-%Y %H:%M:%S").replace(tzinfo=timezone.utc).isoformat()
        except ValueError:
            pass
    if not observed_at:
        legacy_time = re.match(r"^(?P<time>[A-Z][a-z]{2}\s+\d{1,2}\s+\d\d:\d\d:\d\d)", line)
        observed_at = _syslog_timestamp(legacy_time.group("time")) if legacy_time else None
    return {
        "schema_version": "1.0", "event_id": event_id,
        "observed_at": observed_at or datetime.now(timezone.utc).isoformat(),
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "host": {"host_id": config.agent_id, "hostname": config.hostname},
        "source": {"kind": "firewall", "product": source.product, "stream": source.source_id},
        "event_type": "firewall_bouncer_error" if action == "error" else "firewall_bouncer_activity",
        "severity": None, "src_ip": None, "src_port": None, "dest_ip": None, "dest_port": None,
        "protocol": None, "rule_id": None, "rule_name": "CrowdSec firewall bouncer",
        "attributes": {"action": action, "decision_count": count, "message": line[:1200]},
    }


def _parse_ufw_rules(contents: str, family: str) -> list[dict[str, Any]]:
    rules = []
    for line in contents.splitlines():
        tuple_line = line.strip()
        if not tuple_line.startswith("### tuple ###"):
            continue
        try:
            fields = shlex.split(tuple_line.removeprefix("### tuple ###").strip())
        except ValueError:
            continue
        if len(fields) < 6:
            continue
        action, protocol, ports, source, source_port, destination = fields[:6]
        extras = fields[6:]
        direction = next((value.lower() for value in extras if value.lower() in {"in", "out", "routed"}), "—")
        non_direction = [value for value in extras if value.lower() not in {"in", "out", "routed"} and value != "-"]
        application = non_direction[0] if non_direction else None
        comment = " ".join(non_direction[1:]) or None
        rules.append({
            "number": len(rules) + 1, "family": family, "action": action.upper(),
            "protocol": protocol, "ports": ports, "source": source,
            "source_port": source_port, "destination": destination,
            "direction": direction, "application": application, "comment": comment,
        })
    return rules


def _crowdsec_event(alert: dict[str, Any], config: AgentConfig, source: SourceConfig, event_id: str) -> dict[str, Any]:
    origin = alert.get("source") if isinstance(alert.get("source"), dict) else {}
    decisions = alert.get("decisions") if isinstance(alert.get("decisions"), list) else []
    decision = decisions[0] if decisions and isinstance(decisions[0], dict) else {}
    target = origin.get("ip") or origin.get("value") or decision.get("value")
    try:
        ip = str(ipaddress.ip_address(str(target))) if target else None
    except ValueError:
        ip = None
    decision_created_at = _timestamp(decision.get("created_at") or decision.get("start_at"))
    observed_at = _timestamp(alert.get("created_at") or alert.get("start_at"))
    expires_at = _timestamp(decision.get("until") or decision.get("expires_at"))
    if not expires_at and (decision_created_at or observed_at) and (duration := _duration_seconds(decision.get("duration"))) is not None:
        expires_at = (datetime.fromisoformat(decision_created_at or observed_at) + timedelta(seconds=duration)).isoformat()
    return {
        "schema_version": "1.0", "event_id": event_id,
        "observed_at": observed_at,
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "host": {"host_id": config.agent_id, "hostname": config.hostname},
        "source": {"kind": "firewall" if decisions else source.kind, "product": source.product, "stream": source.source_id},
        "event_type": "crowdsec_alert", "severity": None,
        "src_ip": ip, "src_port": None, "dest_ip": None, "dest_port": None, "protocol": None,
        "rule_id": None, "rule_name": alert.get("scenario") or decision.get("scenario"),
        "attributes": {
            "country": origin.get("country") or origin.get("cn"), "as_name": origin.get("as_name"),
            "as_number": origin.get("as_number"), "source_range": origin.get("range"),
            "events_count": alert.get("events_count"), "decision_type": decision.get("type"),
            "decision_duration": decision.get("duration"), "decision_created_at": decision_created_at,
            "decision_expires_at": expires_at,
            "decision_target": str(target)[:128] if target else None,
            "decision_scope": decision.get("scope"), "decision_origin": decision.get("origin"),
            "scenario": alert.get("scenario"), "message": alert.get("message"),
        },
    }


class Collector:
    def __init__(self, config: AgentConfig, store: AgentStore):
        self.config = config
        self.store = store
        self._telemetry_due: dict[str, float] = {}
        self._telemetry_previous: dict[str, dict[str, Any]] = {}
        self._inventory_due: dict[str, float] = {}
        self._recent_ids: set[str] = set()

    def _filter(self, event: dict[str, Any] | None) -> dict[str, Any] | None:
        """Descarta ruido y repeticiones de la misma hora antes de ocupar la cola."""
        if event is None:
            return None
        refined = refine(sanitize(event))
        if refined is None or refined["event_id"] == event["event_id"]:
            return refined
        if refined["event_id"] in self._recent_ids:
            return None
        if len(self._recent_ids) >= 50_000:
            self._recent_ids.clear()  # El hub también ignora repeticiones; aquí solo se ahorra trabajo.
        self._recent_ids.add(refined["event_id"])
        return refined

    def run_forever(self, stop_event) -> None:
        while not stop_event.is_set():
            for source in self.config.sources:
                if stop_event.is_set():
                    break
                try:
                    if source.format == "suricata_eve":
                        self._collect_suricata(source)
                    elif source.format == "crowdsec_json":
                        self._collect_crowdsec(source)
                    elif source.format == "crowdsec_log":
                        self._collect_crowdsec_log(source)
                    elif source.format == "crowdsec_metadata":
                        if time.monotonic() >= self._inventory_due.get(source.source_id, 0):
                            self._collect_crowdsec_metadata(source)
                            self._inventory_due[source.source_id] = time.monotonic() + 60
                    elif source.format == "auth_syslog":
                        self._collect_auth_syslog(source)
                    elif source.format in {"web_access", "web_error"}:
                        self._collect_web_logs(source)
                    elif source.format in {"nginx_bouncer", "crowdsec_firewall_bouncer"}:
                        self._collect_bouncer_logs(source)
                    elif source.format == "ufw_rules":
                        self._collect_ufw_rules(source)
                    elif source.format == "dnsmasq_syslog":
                        self._collect_dnsmasq_syslog(source)
                    elif source.format == "host_telemetry":
                        if time.monotonic() >= self._telemetry_due.get(source.source_id, 0):
                            self._collect_host_telemetry(source)
                            self._telemetry_due[source.source_id] = time.monotonic() + self.config.telemetry_interval_seconds
                except Exception as exc:
                    LOG.exception("Fallo al recolectar fuente %s", source.source_id)
                    self.store.set_source_health(source.source_id, status="degraded", message=str(exc)[:1024])
            self.store.trim_queue()
            stop_event.wait(self.config.poll_interval_seconds)

    def _collect_ufw_rules(self, source: SourceConfig) -> None:
        directory = source.path
        status_path = os.path.join(directory, "ufw.conf")
        rule_files = (("user.rules", "IPv4"), ("user6.rules", "IPv6"))
        try:
            with open(status_path, "r", encoding="utf-8") as stream:
                settings = stream.read(self.config.max_file_bytes + 1)
            if len(settings.encode("utf-8")) > self.config.max_file_bytes:
                raise ValueError("ufw.conf supera max_file_bytes")
            enabled_match = re.search(r"^\s*ENABLED\s*=\s*(yes|no)\s*$", settings, re.IGNORECASE | re.MULTILINE)
            enabled = enabled_match.group(1).lower() == "yes" if enabled_match else None
            rules = []
            fingerprints = [settings]
            total_lines = len(settings.splitlines())
            found_rule_file = False
            for filename, family in rule_files:
                path = os.path.join(directory, filename)
                try:
                    stat = os.stat(path)
                except FileNotFoundError:
                    fingerprints.append(f"{filename}:missing")
                    continue
                found_rule_file = True
                if stat.st_size > self.config.max_file_bytes:
                    raise ValueError(f"{filename} supera max_file_bytes")
                with open(path, "r", encoding="utf-8") as stream:
                    contents = stream.read(self.config.max_file_bytes + 1)
                if len(contents.encode("utf-8")) > self.config.max_file_bytes:
                    raise ValueError(f"{filename} supera max_file_bytes")
                fingerprints.append(contents)
                total_lines += len(contents.splitlines())
                parsed = _parse_ufw_rules(contents, family)
                for rule in parsed:
                    rule["number"] = len(rules) + 1
                rules.extend(parsed)
            if not found_rule_file:
                raise FileNotFoundError("No se encontraron user.rules ni user6.rules")
        except (OSError, UnicodeError, ValueError) as exc:
            self.store.set_source_health(source.source_id, status="unavailable" if isinstance(exc, (OSError, PermissionError)) else "degraded", message=str(exc)[:1024])
            return

        fingerprint = hashlib.sha256("\0".join(fingerprints).encode("utf-8")).hexdigest()
        self.store.set_source_health(source.source_id, status="healthy", message=None)
        previous_snapshot = self.store.get_source_snapshot(source.source_id)
        if previous_snapshot and previous_snapshot[0] == fingerprint:
            return
        revision = previous_snapshot[1] + 1 if previous_snapshot else 1
        observed_at = datetime.now(timezone.utc).isoformat()
        event_id = str(uuid.uuid5(EVENT_NAMESPACE, f"{self.config.agent_id}:{source.source_id}:ufw:{revision}:{fingerprint}"))
        event = {
            "schema_version": "1.0", "event_id": event_id,
            "observed_at": observed_at, "collected_at": observed_at,
            "host": {"host_id": self.config.agent_id, "hostname": self.config.hostname},
            "source": {"kind": "firewall", "product": source.product, "stream": source.source_id},
            "event_type": "ufw_rules_snapshot", "severity": None,
            "src_ip": None, "src_port": None, "dest_ip": None, "dest_port": None, "protocol": None,
            "rule_id": None, "rule_name": "Reglas configuradas en UFW",
            "attributes": {"enabled": enabled, "rules": rules, "rule_count": len(rules), "directory": directory},
        }
        self.store.add_event(event_id, source.source_id, event)
        self.store.save_source_snapshot(source.source_id, fingerprint, revision)
        self.store.set_source_health(source.source_id, lines_read=total_lines, events_parsed=1, last_event_at=observed_at)

    def _collect_host_telemetry(self, source: SourceConfig) -> None:
        now = datetime.now(timezone.utc)
        elapsed = self.config.telemetry_interval_seconds
        cpu = None
        try:
            fields = open("/proc/stat", encoding="ascii").readline().split()
            counters = [int(value) for value in fields[1:]]
            total = sum(counters)
            idle = counters[3] + (counters[4] if len(counters) > 4 else 0)
            previous = self._telemetry_previous.get(source.source_id, {}).get("cpu")
            if previous:
                delta_total, delta_idle = total - previous[0], idle - previous[1]
                if delta_total > 0:
                    cpu = round(max(0.0, min(100.0, (delta_total - delta_idle) * 100 / delta_total)), 1)
            current = self._telemetry_previous.setdefault(source.source_id, {})
            current["cpu"] = (total, idle)
        except (OSError, ValueError, IndexError):
            LOG.exception("No se pudo leer CPU para %s", source.source_id)

        memory = None
        try:
            meminfo = {}
            with open("/proc/meminfo", encoding="ascii") as stream:
                for line in stream:
                    key, value = line.split(":", 1)
                    meminfo[key] = int(value.strip().split()[0]) * 1024
            total = meminfo["MemTotal"]
            available = meminfo.get("MemAvailable", meminfo.get("MemFree", 0))
            used = max(0, total - available)
            memory = {"used_bytes": used, "total_bytes": total, "used_percent": round(used * 100 / total, 1) if total else None}
        except (OSError, ValueError, KeyError, IndexError):
            LOG.exception("No se pudo leer memoria para %s", source.source_id)

        disks = []
        for mount in source.mount_paths or ("/",):
            try:
                usage = shutil.disk_usage(mount)
                disks.append({"mount": mount, "used_bytes": usage.used, "total_bytes": usage.total,
                              "used_percent": round(usage.used * 100 / usage.total, 1) if usage.total else None})
            except OSError:
                disks.append({"mount": mount, "error": "No disponible"})

        network = []
        try:
            current_net = {}
            with open("/proc/net/dev", encoding="ascii") as stream:
                for line in stream.readlines()[2:]:
                    iface, raw_values = line.split(":", 1)
                    values = [int(value) for value in raw_values.split()]
                    current_net[iface.strip()] = (values[0], values[8])
            previous_state = self._telemetry_previous.setdefault(source.source_id, {})
            old_net = previous_state.get("network", {})
            previous_elapsed = max(1.0, time.monotonic() - previous_state.get("sampled_at", time.monotonic() - elapsed))
            for iface, (rx_bytes, tx_bytes) in current_net.items():
                old_rx, old_tx = old_net.get(iface, (rx_bytes, tx_bytes))
                network.append({"interface": iface, "rx_bytes_per_second": round(max(0, rx_bytes - old_rx) / previous_elapsed, 1),
                                "tx_bytes_per_second": round(max(0, tx_bytes - old_tx) / previous_elapsed, 1)})
            previous_state["network"] = current_net
            previous_state["sampled_at"] = time.monotonic()
        except (OSError, ValueError, IndexError):
            LOG.exception("No se pudo leer red para %s", source.source_id)

        wanted = set(source.services)
        active = set()
        if wanted:
            try:
                for proc in os.scandir("/proc"):
                    if not proc.name.isdigit():
                        continue
                    try:
                        with open(os.path.join(proc.path, "comm"), encoding="utf-8") as stream:
                            name = stream.read().strip()
                        if name in wanted:
                            active.add(name)
                    except (OSError, UnicodeError):
                        continue
            except OSError:
                LOG.exception("No se pudieron enumerar procesos para %s", source.source_id)
        services = [{"name": name, "active": name in active} for name in sorted(wanted)]

        attributes = {"cpu": {"used_percent": cpu}, "memory": memory, "disks": disks, "network": network,
                      "services": services, "sampling_interval_seconds": self.config.telemetry_interval_seconds}
        bucket = int(now.timestamp()) // self.config.telemetry_interval_seconds
        event_id = str(uuid.uuid5(EVENT_NAMESPACE, f"{self.config.agent_id}:{source.source_id}:telemetry:{bucket}"))
        event = {
            "schema_version": "1.0", "event_id": event_id, "observed_at": now.isoformat(), "collected_at": now.isoformat(),
            "host": {"host_id": self.config.agent_id, "hostname": self.config.hostname},
            "source": {"kind": "telemetry", "product": source.product, "stream": source.source_id},
            "event_type": "host_telemetry", "severity": None,
            "src_ip": None, "src_port": None, "dest_ip": None, "dest_port": None, "protocol": None,
            "rule_id": None, "rule_name": "Muestra de telemetría del host", "attributes": attributes,
        }
        self.store.add_event(event_id, source.source_id, event)
        self.store.set_source_health(source.source_id, status="healthy", lines_read=1, events_parsed=1,
                                     last_event_at=now.isoformat(), message=None)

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

    def _collect_auth_syslog(self, source: SourceConfig) -> None:
        paths = self._paths(source.path)
        if not paths:
            self.store.set_source_health(source.source_id, status="unavailable", message="No se encontró el archivo configurado")
            return
        had_error = False
        for path in paths:
            if path.lower().endswith(".gz"):
                had_error = True
                self.store.set_source_health(source.source_id, message="Los logs comprimidos no se importan")
                continue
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
                    event, parse_error = _auth_syslog_event(raw, self.config, source, file_id, start)
                    event = self._filter(event)
                    had_error = had_error or parse_error
                    self.store.save_checkpoint(source.source_id, path, file_id, end)
                    self.store.set_source_health(source.source_id, lines_read=1)
                    if parse_error:
                        self.store.set_source_health(source.source_id, parse_errors=1, message="Línea syslog no válida")
                    if event:
                        self.store.add_event(event["event_id"], source.source_id, event)
                        self.store.set_source_health(source.source_id, events_parsed=1, last_event_at=event["observed_at"])
        self.store.set_source_health(
            source.source_id,
            status="degraded" if had_error else "healthy",
            message="Se encontraron líneas inválidas o sobredimensionadas" if had_error else None,
        )

    def _collect_dnsmasq_syslog(self, source: SourceConfig) -> None:
        paths = self._paths(source.path)
        if not paths:
            self.store.set_source_health(source.source_id, status="unavailable", message="No se encontró el archivo configurado")
            return
        had_error = False
        for path in paths:
            if path.lower().endswith(".gz"):
                continue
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
                        while not raw.endswith(b"\n"):
                            raw = stream.readline(65536)
                            if not raw:
                                break
                        self.store.save_checkpoint(source.source_id, path, file_id, stream.tell())
                        self.store.set_source_health(source.source_id, parse_errors=1, message="Línea supera max_file_bytes")
                        had_error = True
                        continue
                    if not raw.endswith(b"\n"):
                        break
                    end = stream.tell()
                    event, parse_error = self._parse_dnsmasq_line(raw, source, file_id, start)
                    event = self._filter(event)
                    self.store.save_checkpoint(source.source_id, path, file_id, end)
                    self.store.set_source_health(source.source_id, lines_read=1)
                    if parse_error:
                        had_error = True
                        self.store.set_source_health(source.source_id, parse_errors=1, message="Registro dnsmasq no válido")
                    if event:
                        self.store.add_event(event["event_id"], source.source_id, event)
                        self.store.set_source_health(source.source_id, events_parsed=1, last_event_at=event["observed_at"])
        self.store.set_source_health(source.source_id, status="degraded" if had_error else "healthy", message="Se encontraron líneas inválidas o sobredimensionadas" if had_error else None)

    def _parse_dnsmasq_line(self, raw: bytes, source: SourceConfig, file_id: str, offset: int) -> tuple[dict[str, Any] | None, bool]:
        try:
            line = raw.decode("utf-8").rstrip("\r\n")
        except UnicodeDecodeError:
            return None, True
        match = SYSLOG_PATTERN.match(line)
        if not match or not re.search(r"\bdnsmasq(?:[-\w]*)?(?:\[\d+\])?:", line, re.IGNORECASE):
            return None, False
        message = match.group("message")
        query = DNSMASQ_QUERY.search(message)
        reply = DNSMASQ_REPLY.search(message)
        if not query and not reply:
            return None, False
        observed_at = _syslog_timestamp(match.group("timestamp"))
        if not observed_at:
            return None, True
        domain = (query.group("domain") if query else reply.group("domain")).rstrip(".").lower()[:253]
        if not domain:
            return None, True
        answer = reply.group("answer").strip()[:1024] if reply else None
        is_error = bool(answer and re.search(r"\b(NXDOMAIN|SERVFAIL|REFUSED|NODATA)\b", answer, re.IGNORECASE))
        event_type = "dns_query" if query else "dns_error" if is_error else "dns_response"
        client_ip = _web_ip(query.group("client")) if query else None
        attributes = {
            "domain": domain,
            "query_type": query.group("type").upper() if query else None,
            "answer": answer,
            "response_status": "error" if is_error else "success" if reply else None,
            "resolver": "dnsmasq",
            "message": message[:1000],
        }
        event_id = _event_id(source.source_id, file_id, offset, raw)
        return ({
            "schema_version": "1.0", "event_id": event_id,
            "observed_at": observed_at, "collected_at": datetime.now(timezone.utc).isoformat(),
            "host": {"host_id": self.config.agent_id, "hostname": self.config.hostname},
            "source": {"kind": "dns", "product": source.product, "stream": source.source_id},
            "event_type": event_type, "severity": 2 if is_error else None,
            "src_ip": client_ip, "src_port": None, "dest_ip": None, "dest_port": 53, "protocol": "dns",
            "rule_id": None, "rule_name": f"DNS {attributes['query_type'] or 'respuesta'} {domain}", "attributes": attributes,
        }, False)

    def _parse_web_line(self, raw: bytes, source: SourceConfig, file_id: str, offset: int) -> tuple[dict[str, Any] | None, bool]:
        try:
            line = raw.decode("utf-8").rstrip("\r\n")
        except UnicodeDecodeError:
            return None, True
        event_id = _event_id(source.source_id, file_id, offset, raw)
        if source.format == "web_access":
            if line.lstrip().startswith("{"):
                try:
                    record = json.loads(line)
                except json.JSONDecodeError:
                    return None, True
                if not isinstance(record, dict):
                    return None, True
            else:
                match = WEB_ACCESS_PATTERN.match(line)
                if not match:
                    return None, True
                record = {
                    "src_ip": match.group("ip"), "user": match.group("user"),
                    "time": match.group("time"), "request": match.group("request"),
                    "status": match.group("status"), "bytes_sent": match.group("bytes"),
                    "user_agent": match.group("user_agent"),
                }
            event = _web_access_event(record, self.config, source, event_id)
            return event, event is None
        if line.lstrip().startswith("{"):
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                return None, True
            if not isinstance(record, dict):
                return None, True
            level = _nested_value(record, "level", "severity", "level_name")
            if level and str(level).lower() not in {"warn", "warning", "error", "critical", "fatal", "panic", "emerg", "alert", "crit"}:
                return None, False
        event = _web_error_event(line, self.config, source, event_id)
        if line.lstrip().startswith("{"):
            try:
                json.loads(line)
            except json.JSONDecodeError:
                return None, True
        return event, event is None

    def _collect_web_logs(self, source: SourceConfig) -> None:
        paths = self._paths(source.path)
        if not paths:
            self.store.set_source_health(source.source_id, status="unavailable", message="No se encontró el archivo configurado")
            return
        had_error = False
        for path in paths:
            if path.lower().endswith(".gz"):
                had_error = True
                self.store.set_source_health(source.source_id, message="Los logs web comprimidos no se importan")
                continue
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
                    event, parse_error = self._parse_web_line(raw, source, file_id, start)
                    event = self._filter(event)
                    had_error = had_error or parse_error
                    self.store.save_checkpoint(source.source_id, path, file_id, end)
                    self.store.set_source_health(source.source_id, lines_read=1)
                    if parse_error:
                        self.store.set_source_health(source.source_id, parse_errors=1, message="Línea con formato web no válido")
                    if event:
                        self.store.add_event(event["event_id"], source.source_id, event)
                        self.store.set_source_health(source.source_id, events_parsed=1, last_event_at=event["observed_at"])
        self.store.set_source_health(
            source.source_id,
            status="degraded" if had_error else "healthy",
            message="Se encontraron líneas inválidas o sobredimensionadas" if had_error else None,
        )

    def _collect_bouncer_logs(self, source: SourceConfig) -> None:
        paths = self._paths(source.path)
        if not paths:
            self.store.set_source_health(source.source_id, status="unavailable", message="No se encontró el log del bouncer configurado")
            return
        had_error = False
        for path in paths:
            if path.lower().endswith(".gz"):
                had_error = True
                self.store.set_source_health(source.source_id, message="Los logs comprimidos de bouncers no se importan")
                continue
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
                    try:
                        line = raw.decode("utf-8").rstrip("\r\n")
                        event = _bouncer_event(line, self.config, source, _event_id(source.source_id, file_id, start, raw))
                        event = self._filter(event)
                    except UnicodeDecodeError:
                        event, had_error = None, True
                    self.store.save_checkpoint(source.source_id, path, file_id, end)
                    self.store.set_source_health(source.source_id, lines_read=1)
                    if event:
                        self.store.add_event(event["event_id"], source.source_id, event)
                        self.store.set_source_health(source.source_id, events_parsed=1, last_event_at=event["observed_at"])
                        if event["event_type"] == "firewall_bouncer_error":
                            had_error = True
        self.store.set_source_health(source.source_id, status="degraded" if had_error else "healthy",
                                     message="El log contiene errores o líneas no válidas" if had_error else None)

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
        event_types = source.event_types or ("alert",)
        event = _suricata_event(record, self.config, source, _event_id(source.source_id, file_id, offset, raw), event_types)
        event = self._filter(event)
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
                # Una alerta exportada varias veces es la misma aunque cambien otros campos del JSON.
                identity = alert.get("uuid") or (f"{alert['id']}:{alert.get('created_at')}" if alert.get("id") is not None else None)
                name = (f"{self.config.agent_id}:crowdsec:{identity}" if identity
                        else f"{source.source_id}:crowdsec:{hashlib.sha256(raw).hexdigest()}")
                event_id = str(uuid.uuid5(EVENT_NAMESPACE, name))
                if event_id in self._recent_ids:
                    continue
                self._recent_ids.add(event_id)
                event = sanitize(_crowdsec_event(alert, self.config, source, event_id))
                self.store.add_event(event["event_id"], source.source_id, event)
                self.store.set_source_health(source.source_id, events_parsed=1, last_event_at=event["observed_at"])
            self.store.save_checkpoint(source.source_id, path, file_id, stat.st_size)
        self.store.set_source_health(
            source.source_id,
            status="degraded" if had_error else "healthy",
            message="Se encontraron archivos inválidos o sobredimensionados" if had_error else None,
        )

    def _collect_crowdsec_log(self, source: SourceConfig) -> None:
        paths = self._paths(source.path)
        if not paths:
            self.store.set_source_health(source.source_id, status="unavailable", message="No se encontró /var/log/crowdsec.log")
            return
        had_error = False
        for path in paths:
            if path.lower().endswith(".gz"):
                continue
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
                        while not raw.endswith(b"\n"):
                            raw = stream.readline(65536)
                            if not raw:
                                break
                        self.store.save_checkpoint(source.source_id, path, file_id, stream.tell())
                        self.store.set_source_health(source.source_id, parse_errors=1, message="Línea CrowdSec supera max_file_bytes")
                        had_error = True
                        continue
                    if not raw.endswith(b"\n"):
                        break
                    end = stream.tell()
                    event, parse_error = self._parse_crowdsec_log_line(raw, source, file_id, start)
                    event = self._filter(event)
                    self.store.save_checkpoint(source.source_id, path, file_id, end)
                    self.store.set_source_health(source.source_id, lines_read=1)
                    if parse_error:
                        had_error = True
                        self.store.set_source_health(source.source_id, parse_errors=1, message="Línea CrowdSec inválida")
                    if event:
                        self.store.add_event(event["event_id"], source.source_id, event)
                        self.store.set_source_health(source.source_id, events_parsed=1, last_event_at=event["observed_at"])
        self.store.set_source_health(source.source_id, status="degraded" if had_error else "healthy",
                                     message="Hay líneas CrowdSec inválidas o sobredimensionadas" if had_error else None)

    def _parse_crowdsec_log_line(self, raw: bytes, source: SourceConfig, file_id: str, offset: int) -> tuple[dict[str, Any] | None, bool]:
        try:
            line = raw.decode("utf-8").strip()
        except UnicodeDecodeError:
            return None, True
        if not line:
            return None, False
        if line.startswith("{"):
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                return None, True
            if not isinstance(record, dict):
                return None, True
            fields = record
            timestamp_value = record.get("time") or record.get("timestamp")
            message_value = record.get("msg") or record.get("message")
        else:
            if "level=" not in line:
                return None, False
            try:
                fields = {}
                for token in shlex.split(line):
                    if "=" in token:
                        key, value = token.split("=", 1)
                        fields[key] = value
            except ValueError:
                return None, True
            timestamp_value = fields.get("time") or fields.get("timestamp")
            message_value = fields.get("msg") or fields.get("message")
        level = str(fields.get("level", "info")).strip("\"'").lower()
        message = str(message_value or "").strip()
        if not timestamp_value or not message:
            return None, True
        timestamp_text = str(timestamp_value).replace(" UTC", "+00:00")
        observed_at = _timestamp(timestamp_text)
        if not observed_at:
            return None, True
        if level not in {"warning", "warn", "error", "fatal", "panic", "critical"} and not re.search(r"\b(decision|alert|acquisition|parser|scenario|bouncer|error|failed)\b", message, re.IGNORECASE):
            return None, False
        message = re.sub(r"(?i)\b(password|secret|token|api[_-]?key|credentials?)\s*=\s*(\"[^\"]*\"|'[^']*'|\S+)", r"\1=[redacted]", message)[:2000]
        severity = 1 if level in {"fatal", "panic", "critical"} else 2 if level == "error" else 3 if level in {"warning", "warn"} else None
        event_type = "crowdsec_engine_error" if severity is not None and severity <= 2 else "crowdsec_engine_log"
        ip_value = None
        for key in ("source_ip", "src_ip", "ip"):
            ip_value = _web_ip(str(fields.get(key, "")))
            if ip_value:
                break
        safe_fields = {key: str(fields[key])[:512] for key in ("type", "file", "source", "stage") if fields.get(key)}
        event_id = _event_id(source.source_id, file_id, offset, raw)
        return ({
            "schema_version": "1.0", "event_id": event_id,
            "observed_at": observed_at, "collected_at": datetime.now(timezone.utc).isoformat(),
            "host": {"host_id": self.config.agent_id, "hostname": self.config.hostname},
            "source": {"kind": "firewall", "product": source.product, "stream": source.source_id},
            "event_type": event_type, "severity": severity,
            "src_ip": ip_value, "src_port": None, "dest_ip": None, "dest_port": None, "protocol": None,
            "rule_id": None, "rule_name": f"CrowdSec {level}: {message[:160]}",
            "attributes": {"level": level, "message": message, **safe_fields},
        }, False)

    def _collect_crowdsec_metadata(self, source: SourceConfig) -> None:
        root = source.path
        if not os.path.exists(root):
            self.store.set_source_health(source.source_id, status="unavailable", message="No se encontró la ruta configurada")
            return
        try:
            entries: list[dict[str, Any]] = []
            total_bytes = 0
            truncated = False
            if os.path.isfile(root) or os.path.islink(root):
                candidates = [(root, os.path.basename(root))]
            else:
                candidates = []
                root_depth = root.rstrip(os.sep).count(os.sep)
                for current, dirs, files in os.walk(root, followlinks=False):
                    depth = current.count(os.sep) - root_depth
                    dirs[:] = sorted(name for name in dirs if not os.path.islink(os.path.join(current, name))) if depth < 3 else []
                    for name in sorted(dirs + files):
                        if name in dirs:
                            full_path = os.path.join(current, name)
                        else:
                            full_path = os.path.join(current, name)
                        candidates.append((full_path, os.path.relpath(full_path, root)))
                        if len(candidates) >= 501:
                            truncated = True
                            break
                    if truncated:
                        break
            for full_path, display_path in candidates[:500]:
                try:
                    stat = os.lstat(full_path)
                except OSError:
                    continue
                is_link = os.path.islink(full_path)
                is_directory = os.path.isdir(full_path) and not is_link
                size = 0 if is_directory else int(stat.st_size)
                total_bytes += size
                entries.append({
                    "path": display_path.replace("\\", "/")[:512],
                    "type": "symlink" if is_link else "directory" if is_directory else "file",
                    "size_bytes": size,
                    "modified_at": datetime.fromtimestamp(stat.st_mtime, timezone.utc).isoformat(),
                })
            # La base de datos de CrowdSec cambia de tamaño y fecha cada minuto: ahí solo importa
            # que aparezcan o desaparezcan archivos. SQLite crea y borra -wal/-shm/-journal todo el tiempo.
            relevant = entries if source.product != "crowdsec_data" else [
                {"path": item["path"], "type": item["type"]} for item in entries
                if not item["path"].endswith(("-wal", "-shm", "-journal"))]
            fingerprint_data = json.dumps(relevant, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
            fingerprint = hashlib.sha256(fingerprint_data.encode("utf-8")).hexdigest()
        except OSError as exc:
            self.store.set_source_health(source.source_id, status="degraded", message=f"No se pudo inspeccionar CrowdSec: {str(exc)[:300]}")
            return
        previous = self.store.get_source_snapshot(source.source_id)
        if previous and previous[0] == fingerprint:
            self.store.set_source_health(source.source_id, status="healthy", message=f"{len(entries)} elementos; solo metadatos")
            return
        revision = previous[1] + 1 if previous else 1
        observed_at = datetime.now(timezone.utc).isoformat()
        event_id = str(uuid.uuid5(EVENT_NAMESPACE, f"{self.config.agent_id}:{source.source_id}:{revision}:{fingerprint}"))
        event = {
            "schema_version": "1.0", "event_id": event_id,
            "observed_at": observed_at, "collected_at": observed_at,
            "host": {"host_id": self.config.agent_id, "hostname": self.config.hostname},
            "source": {"kind": "system", "product": source.product, "stream": source.source_id},
            "event_type": "crowdsec_config_snapshot", "severity": None,
            "src_ip": None, "src_port": None, "dest_ip": None, "dest_port": None, "protocol": None,
            "rule_id": None, "rule_name": f"CrowdSec metadata: {root}",
            "attributes": {"path": root, "entry_count": len(entries), "total_size_bytes": total_bytes,
                           "truncated": truncated, "entries": entries, "content_collected": False},
        }
        self.store.add_event(event_id, source.source_id, event)
        self.store.save_source_snapshot(source.source_id, fingerprint, revision)
        self.store.set_source_health(source.source_id, status="healthy", lines_read=len(entries), events_parsed=1,
                                     last_event_at=observed_at, message=f"{len(entries)} elementos; solo metadatos")
