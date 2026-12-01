import json
import gzip
from collections import deque

import pandas as pd


VALID_EVENTS = {"alert", "http", "dns", "tls"}
MAX_EVENTS_IN_MEMORY = 2000000


def _extract_json_payload(line):
    line = line.strip()
    if not line or line in {"{", "}"}:
        return None

    # Some exports prefix each event with the original file path, e.g.
    # /var/log/suricata/eve.json:{...event...}
    json_start = line.find("{")
    if json_start == -1:
        return None

    payload = line[json_start:].strip().rstrip(",")
    if not payload.startswith("{"):
        return None

    return payload


def _normalize_event(log):
    event_type = log.get("event_type")
    if event_type not in VALID_EVENTS:
        return None

    alert = log.get("alert", {})
    http = log.get("http", {})
    dns = log.get("dns", {})
    tls = log.get("tls", {})

    event = {
        "timestamp": log.get("timestamp"),
        "src_ip": log.get("src_ip"),
        "dest_ip": log.get("dest_ip"),
        "event_type": event_type,
        "severity": alert.get("severity"),
        "signature": alert.get("signature"),
        "alert_category": alert.get("category"),
        "proto": log.get("proto"),
        "dest_port": log.get("dest_port"),
        "app_proto": log.get("app_proto"),
    }

    if event_type == "http":
        event.update({
            "http_hostname": http.get("hostname"),
            "http_url": http.get("url"),
            "http_method": http.get("http_method"),
            "http_status": http.get("status"),
            "http_user_agent": http.get("http_user_agent"),
        })
    elif event_type == "dns":
        event.update({
            "dns_type": dns.get("type"),
            "dns_rrname": dns.get("rrname"),
            "dns_rrtype": dns.get("rrtype"),
            "dns_rcode": dns.get("rcode"),
        })
    elif event_type == "tls":
        event.update({
            "tls_sni": tls.get("sni"),
            "tls_version": tls.get("version"),
            "tls_ja3": (tls.get("ja3") or {}).get("hash"),
            "tls_ja3s": (tls.get("ja3s") or {}).get("hash"),
        })
    elif event_type == "alert":
        # Alerts may include protocol-specific context. Keeping it helps reports
        # explain why an alert fired without listing the whole raw event.
        if http:
            event.update({
                "http_hostname": http.get("hostname"),
                "http_url": http.get("url"),
                "http_method": http.get("http_method"),
                "http_status": http.get("status"),
                "http_user_agent": http.get("http_user_agent"),
            })
        if dns:
            event.update({
                "dns_type": dns.get("type"),
                "dns_rrname": dns.get("rrname"),
                "dns_rrtype": dns.get("rrtype"),
                "dns_rcode": dns.get("rcode"),
            })
        if tls:
            event.update({
                "tls_sni": tls.get("sni"),
                "tls_version": tls.get("version"),
                "tls_ja3": (tls.get("ja3") or {}).get("hash"),
                "tls_ja3s": (tls.get("ja3s") or {}).get("hash"),
            })

    return event


def _load_suricata_lines(lines, max_events=MAX_EVENTS_IN_MEMORY, stop_after_limit=False):
    recent_events = [] if stop_after_limit else deque(maxlen=max_events)
    total_valid_events = 0
    parse_errors = 0
    partial_scan = False

    for line in lines:
        payload = _extract_json_payload(line)
        if payload is None:
            continue

        try:
            log = json.loads(payload)
        except json.JSONDecodeError:
            parse_errors += 1
            continue

        normalized = _normalize_event(log)
        if normalized is None:
            continue

        recent_events.append(normalized)
        total_valid_events += 1

        if stop_after_limit and len(recent_events) >= max_events:
            partial_scan = True
            break

    df = pd.DataFrame(list(recent_events))

    if not df.empty:
        df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")

    df.attrs["total_valid_events"] = total_valid_events
    df.attrs["loaded_events"] = len(df)
    df.attrs["truncated"] = partial_scan or total_valid_events > len(df)
    df.attrs["parse_errors"] = parse_errors
    df.attrs["partial_scan"] = partial_scan

    return df


def load_suricata_logs(path, max_events=MAX_EVENTS_IN_MEMORY, stop_after_limit=False):

    if str(path).lower().endswith(".gz"):
        f = gzip.open(path, "rt", encoding="utf-8", errors="ignore")
    else:
        f = open(path, "r", encoding="utf-8")

    with f:
        df = _load_suricata_lines(f, max_events=max_events, stop_after_limit=stop_after_limit)

    df.attrs["source_files"] = [path]
    return df


def load_suricata_stream(stream, source_name="ssh", max_events=MAX_EVENTS_IN_MEMORY, stop_after_limit=False):
    if str(source_name).lower().endswith(".gz"):
        lines = gzip.open(stream, "rt", encoding="utf-8", errors="ignore")
        try:
            df = _load_suricata_lines(lines, max_events=max_events, stop_after_limit=stop_after_limit)
        finally:
            lines.close()
    else:
        lines = (raw.decode("utf-8", errors="ignore") for raw in stream)
        df = _load_suricata_lines(lines, max_events=max_events, stop_after_limit=stop_after_limit)

    df.attrs["source_files"] = [source_name]
    return df


def combine_suricata_dataframes(dataframes):
    valid_frames = [df for df in dataframes if df is not None and not df.empty]
    if not valid_frames:
        return pd.DataFrame()

    combined = pd.concat(valid_frames, ignore_index=True)
    total_valid_events = sum(df.attrs.get("total_valid_events", len(df)) for df in valid_frames)
    parse_errors = sum(df.attrs.get("parse_errors", 0) for df in valid_frames)
    loaded_events = len(combined)
    source_files = []
    for df in valid_frames:
        source_files.extend(df.attrs.get("source_files", []))

    combined.attrs["total_valid_events"] = total_valid_events
    combined.attrs["loaded_events"] = loaded_events
    combined.attrs["truncated"] = any(df.attrs.get("truncated", False) for df in valid_frames)
    combined.attrs["parse_errors"] = parse_errors
    combined.attrs["partial_scan"] = any(df.attrs.get("partial_scan", False) for df in valid_frames)
    combined.attrs["source_files"] = source_files
    return combined
