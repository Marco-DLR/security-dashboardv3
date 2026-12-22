from __future__ import annotations

import json
import logging
import ssl

import httpx

from . import store

LOG = logging.getLogger("yankuilotl.hub.poller")


class AgentClient:
    def __init__(self, endpoint, timeout: float, proxy_url: str | None = None):
        self.endpoint = endpoint
        ssl_context = ssl.create_default_context(cafile=endpoint.ca_file)
        self.client = httpx.Client(
            timeout=timeout,
            proxy=proxy_url,
            verify=ssl_context,
            trust_env=False,
        )

    def _request(self, method: str, path: str, body=None):
        response = self.client.request(
            method,
            self.endpoint.base_url + path,
            json=body,
            headers={"Authorization": f"Bearer {self.endpoint.token}", "Accept": "application/json"},
        )
        response.raise_for_status()
        return response.json()

    def get_events(self, cursor: int, limit: int = 1000):
        return self._request("GET", f"/v1/events?after={cursor}&limit={limit}")

    def acknowledge(self, cursor: int):
        return self._request("POST", "/v1/ack", {"through": cursor})

    def health(self):
        return self._request("GET", "/v1/health")

    def close(self):
        self.client.close()


def poll_agent(database_url: str, endpoint, timeout: float, proxy_url: str | None = None) -> None:
    client = AgentClient(endpoint, timeout, proxy_url)
    try:
        cursor = store.get_cursor(database_url, endpoint.agent_id)
        # Reintenta una confirmación que pudo fallar después de persistir el cursor en PostgreSQL.
        if cursor:
            client.acknowledge(cursor)

        while True:
            page = client.get_events(cursor, 1000)
            items = page.get("events", [])
            next_cursor = int(page.get("next_cursor", cursor))
            if not isinstance(items, list) or next_cursor < cursor:
                raise ValueError("Respuesta de eventos inválida o cursor regresivo")
            if items:
                item_cursor = max(int(item["seq"]) for item in items)
                if item_cursor > next_cursor:
                    raise ValueError("El cursor de respuesta no cubre sus eventos")
                store.persist_page(database_url, endpoint.agent_id, items, item_cursor)
                cursor = item_cursor
                client.acknowledge(cursor)
            if len(items) < 1000:
                break

        health = client.health()
        store.mark_agent(database_url, endpoint.agent_id, health.get("status", "degraded"), health=health)
    finally:
        client.close()


def run_poller(config, stop_event) -> None:
    while not stop_event.is_set():
        for endpoint in config.agents:
            if stop_event.is_set():
                break
            try:
                poll_agent(config.database_url, endpoint, config.request_timeout_seconds, config.agent_proxy_url)
            except (httpx.HTTPError, TimeoutError, ValueError, KeyError, json.JSONDecodeError) as exc:
                LOG.warning("No se pudo consultar agente %s: %s", endpoint.agent_id, exc)
                try:
                    store.mark_agent(config.database_url, endpoint.agent_id, "degraded", error=str(exc)[:1000])
                except Exception:
                    LOG.exception("No se pudo guardar el estado del agente %s", endpoint.agent_id)
            except Exception as exc:
                LOG.exception("Error inesperado consultando agente %s", endpoint.agent_id)
                try:
                    store.mark_agent(config.database_url, endpoint.agent_id, "degraded", error=f"Error inesperado del hub ({type(exc).__name__}); revisa los logs del hub")
                except Exception:
                    LOG.exception("No se pudo guardar el estado del agente %s", endpoint.agent_id)
        stop_event.wait(config.poll_interval_seconds)
