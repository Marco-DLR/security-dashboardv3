from __future__ import annotations

import hmac
import json
import logging
import ssl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

LOG = logging.getLogger("yankuilotl.agent.http")


def make_server(config, store):
    class Handler(BaseHTTPRequestHandler):
        server_version = "YankuilotlAgent/0.1"

        def log_message(self, format, *args):
            LOG.info("%s - %s", self.client_address[0], format % args)

        def _authorized(self) -> bool:
            supplied = self.headers.get("Authorization", "")
            expected = f"Bearer {config.token}"
            if not hmac.compare_digest(supplied.encode(), expected.encode()):
                self._json(401, {"error": "unauthorized"})
                return False
            return True

        def _json(self, status: int, value):
            body = json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode("utf-8", "replace")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            parsed = urlparse(self.path)
            if parsed.path == "/healthz":
                self._json(200, {"status": "ok"})
                return
            if not self._authorized():
                return
            if parsed.path == "/v1/health":
                self._json(200, store.health(config.agent_id, "0.1.0", store.queue_depth()))
                return
            if parsed.path == "/v1/events":
                query = parse_qs(parsed.query)
                try:
                    after = max(0, int(query.get("after", ["0"])[0]))
                    limit = min(1000, max(1, int(query.get("limit", ["250"])[0])))
                except ValueError:
                    self._json(400, {"error": "after and limit must be integers"})
                    return
                events = store.list_events(after, limit)
                self._json(200, {"events": events, "next_cursor": events[-1]["seq"] if events else after})
                return
            self._json(404, {"error": "not_found"})

        def do_POST(self):
            if not self._authorized():
                return
            if urlparse(self.path).path != "/v1/ack":
                self._json(404, {"error": "not_found"})
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if length <= 0 or length > 4096:
                    raise ValueError("invalid body size")
                body = json.loads(self.rfile.read(length))
                through = int(body["through"])
                if through < 0:
                    raise ValueError("cursor must be non-negative")
            except (ValueError, KeyError, json.JSONDecodeError, TypeError):
                self._json(400, {"error": "invalid_ack"})
                return
            self._json(200, {"deleted": store.acknowledge(through)})

    server = ThreadingHTTPServer((config.bind_host, config.port), Handler)
    server.daemon_threads = True
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(str(config.tls_cert), str(config.tls_key))
    server.socket = context.wrap_socket(server.socket, server_side=True)
    return server
