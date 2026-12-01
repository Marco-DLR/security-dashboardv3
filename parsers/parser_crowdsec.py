import gzip
import json

import pandas as pd


def _normalize_alert(alert):
    source = alert.get("source", {}) or {}
    decisions = alert.get("decisions") or []
    first_decision = decisions[0] if decisions else {}

    return {
        "timestamp": alert.get("created_at") or alert.get("start_at"),
        "start_at": alert.get("start_at"),
        "stop_at": alert.get("stop_at"),
        "ip": source.get("ip") or source.get("value") or first_decision.get("value"),
        "scenario": alert.get("scenario") or first_decision.get("scenario"),
        "country": source.get("country") or source.get("cn"),
        "as_name": source.get("as_name"),
        "as_number": source.get("as_number"),
        "source_range": source.get("range"),
        "events_count": alert.get("events_count"),
        "decision_type": first_decision.get("type"),
        "decision_duration": first_decision.get("duration"),
        "message": alert.get("message"),
    }


def _load_crowdsec_alerts(alerts):
    data = []
    if isinstance(alerts, dict):
        alerts = alerts.get("alerts") or alerts.get("data") or [alerts]

    for alert in alerts or []:
        if isinstance(alert, dict):
            data.append(_normalize_alert(alert))

    df = pd.DataFrame(data)
    if not df.empty and "timestamp" in df.columns:
        df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")
    return df


def load_crowdsec_logs(path):
    try:
        if str(path).lower().endswith(".gz"):
            f = gzip.open(path, "rt", encoding="utf-8", errors="ignore")
        else:
            f = open(path, "r", encoding="utf-8")

        with f:
            df = _load_crowdsec_alerts(json.load(f))

        df.attrs["source_files"] = [path]
        return df
    except Exception as exc:
        print("Error leyendo CrowdSec:", exc)
        return pd.DataFrame()


def load_crowdsec_stream(stream, source_name="ssh"):
    try:
        if str(source_name).lower().endswith(".gz"):
            f = gzip.open(stream, "rt", encoding="utf-8", errors="ignore")
        else:
            f = stream

        try:
            if str(source_name).lower().endswith(".gz"):
                alerts = json.load(f)
            else:
                alerts = json.loads(f.read().decode("utf-8", errors="ignore"))
        finally:
            if str(source_name).lower().endswith(".gz"):
                f.close()

        df = _load_crowdsec_alerts(alerts)
        df.attrs["source_files"] = [source_name]
        return df
    except Exception as exc:
        print("Error leyendo CrowdSec remoto:", exc)
        return pd.DataFrame()


def combine_crowdsec_dataframes(dataframes):
    valid_frames = [df for df in dataframes if df is not None and not df.empty]
    if not valid_frames:
        return pd.DataFrame()

    combined = pd.concat(valid_frames, ignore_index=True)
    source_files = []
    for df in valid_frames:
        source_files.extend(df.attrs.get("source_files", []))

    combined.attrs["source_files"] = source_files
    combined.attrs["loaded_events"] = len(combined)
    return combined
