from __future__ import annotations

import json
import logging
import os

import httpx
from conclave_db import Database

from session_svc.governance.audit.storage import _read_blob

log = logging.getLogger("conclave.audit")


def _deliver_surveillance(
    export_id: str, bundle_hash: str, jsonl_bytes: bytes, space_kinds: dict[str, str]
) -> bool:
    webhook = os.environ.get("CONCLAVE_SURVEILLANCE_WEBHOOK_URL", "").strip()
    if not webhook:
        return False
    comms = []
    for line in jsonl_bytes.decode("utf-8").splitlines():
        if not line.strip():
            continue
        item = json.loads(line)
        if item.get("stream") in ("message", "channel_delivery"):
            rec = item["record"]
            if space_kinds.get(rec.get("space_id", "")) in ("private", "division"):
                comms.append({"stream": item["stream"], **rec})
    if not comms:
        return True
    headers = {"Content-Type": "application/json"}
    secret = os.environ.get("CONCLAVE_SURVEILLANCE_TOKEN", "").strip()
    if secret:
        headers["Authorization"] = f"Bearer {secret}"
    httpx.post(
        webhook,
        headers=headers,
        json={"export_id": export_id, "bundle_hash": bundle_hash, "records": comms},
        timeout=15,
    ).raise_for_status()
    return True


def _retry_unsent_surveillance(db: Database) -> int:
    webhook = os.environ.get("CONCLAVE_SURVEILLANCE_WEBHOOK_URL", "").strip()
    if not webhook:
        return 0
    pending = db.all(
        "select export_id, bundle_hash, s3_uri from audit_export where not surveillance_sent order by batch_seq asc limit 20"
    )
    if not pending:
        return 0
    space_kinds = {r["space_id"]: r["kind"] for r in db.all("select space_id, kind from space")}
    retried = 0
    for row in pending:
        try:
            blob = _read_blob(row["s3_uri"])
            if _deliver_surveillance(row["export_id"], row["bundle_hash"], blob, space_kinds):
                db.execute(
                    "update audit_export set surveillance_sent = true where export_id = %s", row["export_id"]
                )
                retried += 1
        except Exception as exc:
            log.warning("surveillance retry failed for %s: %s", row["export_id"], exc)
    return retried
