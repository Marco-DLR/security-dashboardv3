"""Aplica el filtro de ruido a los eventos ya guardados.

    python -m yankuilotl_hub.cleanup            # solo muestra qué se borraría
    python -m yankuilotl_hub.cleanup --apply    # borra (irreversible: respalda antes)
"""
from __future__ import annotations

import argparse
import os
from collections import Counter

from psycopg.types.json import Jsonb

from . import store
from .noise import refine


def clean(database_url: str, *, apply: bool = False, batch_size: int = 2000) -> tuple[int, Counter, Counter]:
    ignored = store.ignored_signature_ids()
    removed: Counter = Counter()
    relabeled: Counter = Counter()
    seen: set[str] = set()
    total = last_id = 0
    with store.connect(database_url) as db:
        whitelist = store.load_whitelist(db)
        max_id = db.execute("SELECT coalesce(max(ingest_id), 0) AS id FROM security_events").fetchone()["id"]
    while True:
        with store.connect(database_url) as db:
            rows = db.execute("SELECT ingest_id, event_id, payload FROM security_events WHERE ingest_id > %s AND ingest_id <= %s "
                              "ORDER BY ingest_id LIMIT %s", (last_id, max_id, batch_size)).fetchall()
            if not rows:
                return total, removed, relabeled
            doomed = []
            for row in rows:
                event = row["payload"]
                match = store.whitelist_match(whitelist, event.get("src_ip"))
                refined = None if match else refine(event, ignored)
                label = f"whitelist · {match}" if match else f"{event['event_type']} · {event.get('rule_name') or 'sin regla'}"
                if refined is None or refined["event_id"] in seen:
                    removed[label] += 1
                    doomed.append(row["ingest_id"])
                    continue
                if refined is event:
                    continue
                seen.add(refined["event_id"])
                if refined["event_type"] != event["event_type"]:
                    relabeled[f"{label} → {refined['event_type']}"] += 1
                if apply and refined != event:
                    result = db.execute(
                        "UPDATE security_events SET event_id=%s, event_type=%s, severity=%s, payload=%s WHERE ingest_id=%s "
                        "AND NOT EXISTS (SELECT 1 FROM security_events o WHERE o.event_id=%s AND o.ingest_id<>%s)",
                        (refined["event_id"], refined["event_type"], refined["severity"], Jsonb(refined),
                         row["ingest_id"], refined["event_id"], row["ingest_id"]))
                    if not result.rowcount:  # El hub ya guardó la misma repetición mientras limpiábamos.
                        removed[label] += 1
                        doomed.append(row["ingest_id"])
            if apply and doomed:
                db.execute("DELETE FROM security_events WHERE ingest_id = ANY(%s)", (doomed,))
            total += len(rows)
            last_id = rows[-1]["ingest_id"]


def main() -> None:
    parser = argparse.ArgumentParser(description="Limpia ruido histórico de security_events")
    parser.add_argument("--apply", action="store_true", help="borra de verdad; sin esto solo informa")
    args = parser.parse_args()
    total, removed, relabeled = clean(os.environ["YANKUILOTL_DATABASE_URL"], apply=args.apply)
    count = sum(removed.values())
    print(f"Eventos revisados: {total:,}\n{'Borrados' if args.apply else 'Se borrarían'}: {count:,}\nQuedan: {total - count:,}\n")
    for label, amount in removed.most_common(40):
        print(f"{amount:>10,}  {label[:150]}")
    if relabeled:
        print("\nReclasificados:")
        for label, amount in relabeled.most_common(20):
            print(f"{amount:>10,}  {label[:150]}")
    if not args.apply:
        print("\nSimulación: no se modificó nada. Usa --apply para borrar.")


if __name__ == "__main__":
    main()
