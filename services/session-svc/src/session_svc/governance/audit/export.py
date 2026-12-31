from __future__ import annotations

import json
import logging
from datetime import UTC, datetime
from typing import Any

from conclave_db import Database
from conclave_service import new_id

from session_svc.governance.audit.storage import (
    AUDIT_LOCK_KEY,
    GENESIS_HASH,
    _audit_base,
    _chain_hash,
    _head_uri,
    _read_blob,
    _read_head_anchor,
    _write_blob,
)
from session_svc.governance.audit.surveillance import _deliver_surveillance, _retry_unsent_surveillance

log = logging.getLogger("conclave.audit")


def export_audit_batch(db: Database) -> dict[str, Any]:
    """Export all committed, unexported ``audit_event`` rows as one serialized, hash-chained WORM bundle."""
    now = datetime.now(UTC)
    exported_row: dict[str, Any] | None = None
    anchor_to_write: dict[str, Any] | None = None
    jsonl_bytes = b""
    space_kinds: dict[str, str] = {}

    with db.tx() as conn:
        conn.execute("select pg_advisory_xact_lock(%s)", (AUDIT_LOCK_KEY,))
        last_export = conn.execute(
            "select batch_seq, export_id, prev_hash, bundle_hash, s3_uri, to_ts from audit_export order by batch_seq desc limit 1"
        ).fetchone()
        prev_hash = last_export["bundle_hash"] if last_export else GENESIS_HASH
        from_ts = last_export["to_ts"] if last_export else None

        prior_anchor = _read_head_anchor()
        if prior_anchor is not None and (
            not last_export
            or prior_anchor.get("bundle_hash") != prev_hash
            or prior_anchor.get("batch_seq") != last_export["batch_seq"]
        ):
            can_heal = (
                last_export is not None
                and isinstance(prior_anchor.get("batch_seq"), int)
                and prior_anchor["batch_seq"] < last_export["batch_seq"]
                and prior_anchor.get("bundle_hash") == last_export["prev_hash"]
            )
            healed = False
            if can_heal:
                try:
                    blob = _read_blob(last_export["s3_uri"])
                    if _chain_hash(last_export["prev_hash"], blob) == last_export["bundle_hash"]:
                        _write_blob(
                            _head_uri(),
                            json.dumps(
                                {
                                    "batch_seq": last_export["batch_seq"],
                                    "export_id": last_export["export_id"],
                                    "bundle_hash": last_export["bundle_hash"],
                                    "updated_at": now.isoformat(),
                                },
                                indent=2,
                                sort_keys=True,
                            ).encode("utf-8"),
                            "application/json",
                        )
                        healed = True
                except Exception as exc:
                    log.warning("could not self-heal WORM head anchor: %s", exc)
            if not healed:
                raise RuntimeError(
                    f"refusing audit export: DB head {prev_hash} disagrees with external WORM anchor {prior_anchor.get('bundle_hash')}"
                )
        elif prior_anchor is None and last_export is not None and last_export["prev_hash"] == GENESIS_HASH:
            try:
                blob = _read_blob(last_export["s3_uri"])
                if _chain_hash(GENESIS_HASH, blob) == last_export["bundle_hash"]:
                    _write_blob(
                        _head_uri(),
                        json.dumps(
                            {
                                "batch_seq": last_export["batch_seq"],
                                "export_id": last_export["export_id"],
                                "bundle_hash": last_export["bundle_hash"],
                                "updated_at": now.isoformat(),
                            },
                            indent=2,
                            sort_keys=True,
                        ).encode("utf-8"),
                        "application/json",
                    )
            except Exception as exc:
                log.warning("could not self-heal initial WORM head anchor: %s", exc)

        events = conn.execute(
            """
            select seq, stream, record_id, op, record, recorded_at
            from audit_event
            where not exported and txid < pg_snapshot_xmin(pg_current_snapshot())
            order by seq asc
            limit 10000
            """
        ).fetchall()

        if not events:
            result = {"exported": False, "record_count": 0, "prev_hash": prev_hash}
        else:
            counts: dict[str, int] = {}
            lines: list[str] = []
            for e in events:
                counts[e["stream"]] = counts.get(e["stream"], 0) + 1
                lines.append(
                    json.dumps(
                        {
                            "seq": e["seq"],
                            "stream": e["stream"],
                            "record_id": e["record_id"],
                            "op": e["op"],
                            "recorded_at": e["recorded_at"],
                            "record": e["record"],
                        },
                        sort_keys=True,
                        default=str,
                        separators=(",", ":"),
                    )
                )
            jsonl_bytes = ("\n".join(lines) + "\n").encode("utf-8")
            bundle_hash = _chain_hash(prev_hash, jsonl_bytes)
            export_id = new_id("aud")
            stamp = now.strftime("%Y/%m/%d/%H%M%S")
            base = _audit_base()
            jsonl_uri = f"{base}/{stamp}-{export_id}.jsonl"
            manifest_uri = f"{base}/{stamp}-{export_id}.manifest.json"

            _write_blob(jsonl_uri, jsonl_bytes, "application/x-ndjson")
            manifest = {
                "export_id": export_id,
                "prev_hash": prev_hash,
                "bundle_hash": bundle_hash,
                "record_count": len(events),
                "counts": counts,
                "seq_range": [events[0]["seq"], events[-1]["seq"]],
                "from_ts": from_ts.isoformat() if from_ts else None,
                "to_ts": now.isoformat(),
                "jsonl_uri": jsonl_uri,
            }
            _write_blob(
                manifest_uri,
                json.dumps(manifest, indent=2, sort_keys=True).encode("utf-8"),
                "application/json",
            )

            exported_row = conn.execute(
                """
                insert into audit_export (export_id, prev_hash, bundle_hash, record_count, counts, s3_uri, from_ts, to_ts)
                values (%s, %s, %s, %s, %s, %s, %s, %s)
                returning *
                """,
                (export_id, prev_hash, bundle_hash, len(events), json.dumps(counts), jsonl_uri, from_ts, now),
            ).fetchone()
            assert exported_row is not None
            conn.execute(
                "update audit_event set exported = true where seq = any(%s)", ([e["seq"] for e in events],)
            )
            space_kinds = {
                r["space_id"]: r["kind"] for r in conn.execute("select space_id, kind from space").fetchall()
            }

            anchor_to_write = {
                "batch_seq": exported_row["batch_seq"],
                "export_id": export_id,
                "bundle_hash": bundle_hash,
                "updated_at": now.isoformat(),
            }
            result = {"exported": True, **exported_row}

    if anchor_to_write is not None:
        _write_blob(
            _head_uri(),
            json.dumps(anchor_to_write, indent=2, sort_keys=True).encode("utf-8"),
            "application/json",
        )

    if exported_row is not None:
        sent = False
        try:
            sent = _deliver_surveillance(
                exported_row["export_id"], exported_row["bundle_hash"], jsonl_bytes, space_kinds
            )
            if sent:
                db.execute(
                    "update audit_export set surveillance_sent = true where export_id = %s",
                    exported_row["export_id"],
                )
        except Exception as exc:
            log.warning("surveillance webhook failed for %s (will retry): %s", exported_row["export_id"], exc)
        result["surveillance_sent"] = sent
    _retry_unsent_surveillance(db)
    return result
