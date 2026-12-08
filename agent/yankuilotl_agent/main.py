from __future__ import annotations

import argparse
import logging
import signal
import threading

from . import __version__
from .collector import Collector
from .config import load_config
from .server import make_server
from .storage import AgentStore


def main() -> None:
    parser = argparse.ArgumentParser(description="Agente local Yankuilotl")
    parser.add_argument("--config", default="/etc/yankuilotl-agent/agent.toml")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    logging.getLogger("yankuilotl.agent").info("Iniciando agente %s", __version__)

    config = load_config(args.config)
    store = AgentStore(config.database_path, config.max_queue_events)
    stop_event = threading.Event()
    collector = Collector(config, store)
    worker = threading.Thread(target=collector.run_forever, args=(stop_event,), name="collector", daemon=True)
    worker.start()

    server = make_server(config, store)
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda _signum, _frame: threading.Thread(target=server.shutdown, daemon=True).start())
    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        stop_event.set()
        server.server_close()
        worker.join(timeout=10)


if __name__ == "__main__":
    main()
