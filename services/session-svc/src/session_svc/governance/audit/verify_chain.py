from __future__ import annotations

from typing import Any

from conclave_db import Database

from session_svc.governance.audit.storage import GENESIS_HASH, _chain_hash, _read_blob, _read_head_anchor


def verify_audit_chain(db: Database, *, verify_blobs: bool = True) -> dict[str, Any]:
    """Verify hash-chain continuity, WORM blob integrity, and external head anchor against RDS truncation."""
    rows = db.all("select * from audit_export order by batch_seq asc")
    expected_prev = GENESIS_HASH
    checked = 0
    for r in rows:
        if r["prev_hash"] != expected_prev:
            return {"valid": False, "checked": checked, "error": f"broken chain at batch {r['batch_seq']}"}
        if verify_blobs:
            try:
                blob = _read_blob(r["s3_uri"])
            except Exception as exc:
                return {
                    "valid": False,
                    "checked": checked,
                    "error": f"missing WORM blob {r['s3_uri']}: {exc}",
                }
            recomputed = _chain_hash(r["prev_hash"], blob)
            if recomputed != r["bundle_hash"]:
                return {
                    "valid": False,
                    "checked": checked,
                    "error": f"tampered WORM blob at batch {r['batch_seq']}",
                }
        expected_prev = r["bundle_hash"]
        checked += 1

    if verify_blobs:
        anchor = _read_head_anchor()
        if anchor is not None:
            if (
                not rows
                or anchor.get("bundle_hash") != expected_prev
                or anchor.get("batch_seq") != rows[-1]["batch_seq"]
            ):
                return {
                    "valid": False,
                    "checked": checked,
                    "error": f"audit_export head {expected_prev} does not match external WORM anchor {anchor.get('bundle_hash')}",
                }
        elif rows:
            return {"valid": False, "checked": checked, "error": "missing external WORM head anchor"}

    return {"valid": True, "checked": checked, "head_hash": expected_prev}
