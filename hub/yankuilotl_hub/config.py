from __future__ import annotations

import os
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class AgentEndpoint:
    agent_id: str
    base_url: str
    token: str
    ca_file: str | None = None


@dataclass(frozen=True)
class HubConfig:
    database_url: str
    agent_config_path: Path
    poll_interval_seconds: float
    request_timeout_seconds: float
    agent_proxy_url: str | None
    agents: tuple[AgentEndpoint, ...]


def load_config(path: str | Path | None = None) -> HubConfig:
    config_path = Path(path or os.environ.get("YANKUILOTL_HUB_CONFIG", "/etc/yankuilotl-hub/hub.toml"))
    with config_path.open("rb") as config_file:
        raw = tomllib.load(config_file)
    hub = raw.get("hub", {})
    database_url = os.environ.get("YANKUILOTL_DATABASE_URL", hub.get("database_url", ""))
    if not database_url.startswith(("postgresql://", "postgres://")):
        raise ValueError("Configura YANKUILOTL_DATABASE_URL con una URL PostgreSQL.")

    poll_interval = float(hub.get("poll_interval_seconds", 5))
    timeout = float(hub.get("request_timeout_seconds", 10))
    if poll_interval < 1 or timeout <= 0:
        raise ValueError("Los intervalos de polling y timeout deben ser positivos (polling mínimo 1 s).")

    agents = []
    for agent_id, item in raw.get("agents", {}).items():
        base_url = str(item["base_url"]).rstrip("/")
        if not base_url.startswith("https://"):
            raise ValueError(f"El agente {agent_id} debe usar HTTPS.")
        token_env = str(item.get("token_env", ""))
        token = os.environ.get(token_env, "") if token_env else ""
        if len(token) < 32:
            env_suffix = re.sub(r"[^A-Za-z0-9]", "_", agent_id).upper()
            token = os.environ.get(f"YANKUILOTL_AGENT_TOKEN_{env_suffix}", token)
        if len(token) < 32:
            raise ValueError(f"Falta token individual de 32+ caracteres para el agente {agent_id}.")
        agents.append(AgentEndpoint(agent_id, base_url, token, item.get("ca_file")))

    return HubConfig(
        database_url=database_url,
        agent_config_path=config_path,
        poll_interval_seconds=poll_interval,
        request_timeout_seconds=timeout,
        agent_proxy_url=os.environ.get("YANKUILOTL_AGENT_PROXY", hub.get("agent_proxy_url")) or None,
        agents=tuple(agents),
    )
