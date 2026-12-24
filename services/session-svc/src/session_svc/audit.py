"""Tamper-evident WORM Audit Exporter (SEC 17a-4 / FINRA 4511) & Comms Surveillance forwarder.

Lossless & fork-free design:
  - DB triggers append every insert/update across all 8 compliance streams into ``audit_event`` inside the same
    transaction, stamped with Postgres ``pg_current_xact_id()``.
  - ``export_audit_batch`` acquires a transaction-scoped Postgres advisory lock (serializing concurrent exports
    even on an empty table) and only exports rows with ``txid < pg_snapshot_xmin(pg_current_snapshot())`` so
    in-flight long transactions or pod clock skew can NEVER drop a record.
  - Each exported batch updates an external WORM chain-head anchor (``head.json`` in S3 / file storage) so
    truncation of ``audit_export`` rows in RDS is detected immediately by ``verify_audit_chain``.
  - Surveillance webhook forwarding is tracked durably on ``audit_export.surveillance_sent`` and retried.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx
from conclave_db import Database
from conclave_service import EdgeOrCoreCaller, new_id
from fastapi import APIRouter, HTTPException

log = logging.getLogger("conclave.audit")
GENESIS_HASH = "sha256:" + ("0" * 64)
AUDIT_LOCK_KEY = 88421077


def _audit_base() -> str:
    return os.environ.get("CONCLAVE_AUDIT_BASE", "file:///tmp/conclave-audit").rstrip("/")


def _head_uri() -> str:
    return f"{_audit_base()}/head.json"


def _write_blob(uri: str, data: bytes, content_type: str) -> None:
    parsed = urlparse(uri)
    if parsed.scheme == "file":
        path = Path(parsed.path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    elif parsed.scheme == "s3":
        import boto3

        boto3.client("s3").put_object(
            Bucket=parsed.netloc,
            Key=parsed.path.lstrip("/"),
            Body=data,
            ContentType=content_type,
            ServerSideEncryption="aws:kms",
        )
    else:
        raise ValueError(f"unsupported audit base {uri}")


def _read_blob(uri: str) -> bytes:
    parsed = urlparse(uri)
    if parsed.scheme == "file":
        return Path(parsed.path).read_bytes()
    if parsed.scheme == "s3":
        import boto3

        obj = boto3.client("s3").get_object(Bucket=parsed.netloc, Key=parsed.path.lstrip("/"))
        return obj["Body"].read()
    raise ValueError(f"unsupported audit uri {uri}")


def _read_head_anchor() -> dict[str, Any] | None:
    try:
        return json.loads(_read_blob(_head_uri()).decode("utf-8"))
    except FileNotFoundError:
        return None
    except Exception as exc:
        # Distinguish S3 NoSuchKey (no anchor written yet) from genuine S3/network/permission failures (M8).
        code = getattr(exc, "response", {}).get("Error", {}).get("Code")
        if code in ("NoSuchKey", "404"):
            return None
        raise


def _chain_hash(prev_hash: str, payload_bytes: bytes) -> str:
    h = hashlib.sha256()
    h.update(prev_hash.encode())
    h.update(b"\n")
    h.update(payload_bytes)
    return "sha256:" + h.hexdigest()


def _deliver_surveillance(
    export_id: str, bundle_hash: str, jsonl_bytes: bytes, space_kinds: dict[str, str]
) -> bool:
    webhook = os.environ.get("CONCLAVE_SURVEILLANCE_WEBHOOK_URL", "").strip()
    if not webhook:
        return False  # leave surveillance_sent=false so configuring a webhook later forwards queued batches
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
        except Exception as exc:  # noqa: BLE001
            log.warning("surveillance retry failed for %s: %s", row["export_id"], exc)
    return retried


def export_audit_batch(db: Database) -> dict[str, Any]:
    """Export all committed, unexported ``audit_event`` rows as one serialized, hash-chained WORM bundle."""
    now = datetime.now(UTC)
    exported_row: dict[str, Any] | None = None
    anchor_to_write: dict[str, Any] | None = None
    jsonl_bytes = b""
    space_kinds: dict[str, str] = {}

    with db.tx() as conn:
        # Serialize all concurrent exporters (including on an empty table) so prev_hash can never fork.
        conn.execute("select pg_advisory_xact_lock(%s)", (AUDIT_LOCK_KEY,))
        last_export = conn.execute(
            "select batch_seq, export_id, prev_hash, bundle_hash, s3_uri, to_ts from audit_export order by batch_seq desc limit 1"
        ).fetchone()
        prev_hash = last_export["bundle_hash"] if last_export else GENESIS_HASH
        from_ts = last_export["to_ts"] if last_export else None

        # Verify external WORM head anchor BEFORE extending the chain so RDS truncation cannot be masked (M8).
        # Pass2-#21: Self-heal if head.json failed to write right after the immediately preceding commit,
        # provided the anchor matches `last_export["prev_hash"]` AND the WORM blob re-hashes identically.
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
                except Exception as exc:  # noqa: BLE001
                    log.warning("could not self-heal WORM head anchor: %s", exc)
            if not healed:
                raise RuntimeError(
                    f"refusing audit export: DB head {prev_hash} disagrees with external WORM anchor {prior_anchor.get('bundle_hash')}"
                )
        elif prior_anchor is None and last_export is not None and last_export["prev_hash"] == GENESIS_HASH:
            # First batch committed before initial head.json write succeeded: verify blob & heal.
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
            except Exception as exc:  # noqa: BLE001
                log.warning("could not self-heal initial WORM head anchor: %s", exc)

        # Only export rows whose creating transaction has committed strictly before the oldest active snapshot.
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

    # Write the external head anchor ONLY AFTER the DB transaction commits (N5).
    if anchor_to_write is not None:
        _write_blob(
            _head_uri(),
            json.dumps(anchor_to_write, indent=2, sort_keys=True).encode("utf-8"),
            "application/json",
        )

    # Attempt surveillance delivery for the new batch + retry any prior unsent batches.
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
        except Exception as exc:  # noqa: BLE001 - kept surveillance_sent=false for next retry
            log.warning("surveillance webhook failed for %s (will retry): %s", exported_row["export_id"], exc)
        result["surveillance_sent"] = sent
    _retry_unsent_surveillance(db)
    return result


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
            except Exception as exc:  # noqa: BLE001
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


def _require_compliance_actor(conn, actor: str | None) -> None:
    if not actor:
        raise HTTPException(403, "compliance_admin actor required")
    row = conn.execute(
        "select active, is_compliance from principal where principal_id = %s", (actor,)
    ).fetchone()
    if not row or not row.get("active", True):
        raise HTTPException(403, "account is inactive")
    if row.get("is_compliance"):
        return
    has_comp = conn.execute(
        "select 1 from principal_role where principal_id = %s and role = 'compliance_admin' limit 1",
        (actor,),
    ).fetchone()
    if not has_comp:
        raise HTTPException(403, "compliance_admin role required")


# What people wrote or a run read, by stream. Who did what and when stays visible to compliance.
_CONTENT_FIELDS: dict[str, tuple[str, ...]] = {
    "agent_launch": ("prompt",),
    "monitor": ("name", "state_reason", "subjects", "figures", "conditions", "sources", "pending", "tripped"),
    "monitor_check": ("problem", "documents"),
    "monitor_reading": ("value", "step", "shown", "as_of", "as_of_text", "evidence", "how", "problem"),
    "monitor_alert": ("summary", "before_shown", "after_shown", "evidence"),
    "monitor_draft": ("request", "proposal", "readings", "problem"),
}


def _sanitize_audit_record(
    stream: str,
    record: Any,
    private_or_personal_spaces: set[str],
    released_msg_ids: set[str],
) -> Any:
    """Preserve zero-god-mode on personal/private workspace content inside Compliance Investigation queries."""
    if not isinstance(record, dict):
        return record
    out = dict(record)
    out.pop("signing_secret", None)
    sid = str(out.get("space_id") or "")
    if stream == "message" and sid in private_or_personal_spaces:
        mid = str(out.get("message_id") or "")
        if mid not in released_msg_ids and isinstance(out.get("body"), dict):
            redacted_body = {
                k: v
                for k, v in out["body"].items()
                if k not in ("text", "prompt", "body", "preview", "origin_prompt")
            }
            redacted_body["_redacted"] = True
            out["body"] = redacted_body
    elif stream == "memory" and sid in private_or_personal_spaces:
        out.pop("body", None)
        out["_redacted"] = True
    elif stream == "artifact" and sid in private_or_personal_spaces:
        out.pop("inline_content", None)
    elif stream in _CONTENT_FIELDS and sid in private_or_personal_spaces:
        for field in _CONTENT_FIELDS[stream]:
            out.pop(field, None)
        out["_redacted"] = True
    return out


def build_audit_router(db: Database) -> APIRouter:
    router = APIRouter()

    @router.post("/v1/audit/export")
    def trigger_export(_=EdgeOrCoreCaller) -> dict:
        return export_audit_batch(db)

    @router.get("/v1/audit/exports")
    def list_exports(limit: int = 50, _=EdgeOrCoreCaller) -> list[dict]:
        return db.all("select * from audit_export order by batch_seq desc limit %s", max(1, min(limit, 200)))

    @router.get("/v1/audit/verify")
    def verify_exports(verify_blobs: bool = True, _=EdgeOrCoreCaller) -> dict:
        return verify_audit_chain(db, verify_blobs=verify_blobs)

    @router.get("/v1/audit/events")
    def query_audit_events(
        actor: str,
        stream: str | None = None,
        op: str | None = None,
        record_id: str | None = None,
        q: str | None = None,
        exported: bool | None = None,
        limit: int = 100,
        offset: int = 0,
        _=EdgeOrCoreCaller,
    ) -> dict:
        """Compliance-scoped investigation query over WORM audit_event (zero private/personal content leakage)."""
        cap = max(1, min(limit, 250))
        off = max(0, offset)
        with db.tx() as conn:
            _require_compliance_actor(conn, actor)
            clauses: list[str] = []
            params: list[Any] = []
            if stream:
                clauses.append("stream = %s")
                params.append(stream)
            if op:
                clauses.append("op = %s")
                params.append(op.upper())
            if record_id:
                clauses.append("record_id = %s")
                params.append(record_id)
            if exported is not None:
                clauses.append("exported = %s")
                params.append(exported)
            if q and q.strip():
                clauses.append(
                    """(
                        record_id ilike %s
                        or stream ilike %s
                        or coalesce(record->>'space_id', '') ilike %s
                        or coalesce(record->>'task_id', '') ilike %s
                        or (
                            not (
                                stream = any(%s::text[])
                                and coalesce(record->>'space_id', '') in (
                                    select space_id from space where kind in ('personal', 'private')
                                )
                            )
                            and record::text ilike %s
                        )
                    )"""
                )
                pat = f"%{q.strip()}%"
                params.extend([pat, pat, pat, pat, ["message", "memory", "artifact", *_CONTENT_FIELDS], pat])
            where = f"where {' and '.join(clauses)}" if clauses else ""
            rows = conn.execute(
                f"""select seq, stream, record_id, op, record, exported, recorded_at
                    from audit_event {where}
                    order by seq desc limit %s offset %s""",
                (*params, cap, off),
            ).fetchall()
            streams = [
                r["stream"]
                for r in conn.execute("select distinct stream from audit_event order by stream").fetchall()
            ]
            # Redact personal/private message bodies to uphold zero-god-mode (except released items).
            priv_spaces = {
                r["space_id"]
                for r in conn.execute(
                    "select space_id from space where kind in ('personal', 'private')"
                ).fetchall()
            }
            released_msgs = {
                r["mid"]
                for r in conn.execute(
                    """select source_message_id as mid from release_request where source_message_id is not null
                       union select released_message_id as mid from release_request where released_message_id is not null"""
                ).fetchall()
            }
            items = [
                {
                    "seq": r["seq"],
                    "stream": r["stream"],
                    "record_id": r["record_id"],
                    "op": r["op"],
                    "exported": r["exported"],
                    "recorded_at": r["recorded_at"],
                    "record": _sanitize_audit_record(r["stream"], r["record"], priv_spaces, released_msgs),
                }
                for r in rows
            ]
        return {"events": items, "streams": streams, "limit": cap, "offset": off}

    @router.get("/v1/audit/token-mints")
    def query_token_mints(
        actor: str,
        task_id: str | None = None,
        tool: str | None = None,
        decision: str | None = None,
        principal_id: str | None = None,
        space_id: str | None = None,
        limit: int = 100,
        _=EdgeOrCoreCaller,
    ) -> dict:
        """Compliance-scoped investigation query over KMS broker token_mint_log (maze view)."""
        cap = max(1, min(limit, 250))
        with db.tx() as conn:
            _require_compliance_actor(conn, actor)
            clauses: list[str] = []
            params: list[Any] = []
            if task_id:
                clauses.append("(m.task_id = %s or t.root_task_id = %s)")
                params.extend([task_id, task_id])
            if tool:
                clauses.append("m.tool ilike %s")
                params.append(f"%{tool.strip()}%")
            if decision in ("allowed", "denied"):
                clauses.append("m.decision = %s")
                params.append(decision)
            if principal_id:
                clauses.append("t.requested_by = %s")
                params.append(principal_id)
            if space_id:
                clauses.append("t.space_id = %s")
                params.append(space_id)
            where = f"where {' and '.join(clauses)}" if clauses else ""
            rows = conn.execute(
                f"""select m.jti, m.task_id, t.root_task_id, t.space_id, t.epoch, t.requested_by, t.agent_role,
                           m.audience, m.tool, m.decision, m.reason, m.created_at
                    from token_mint_log m
                    left join task t on t.task_id = m.task_id
                    {where}
                    order by m.created_at desc
                    limit %s""",
                (*params, cap),
            ).fetchall()
            summary = conn.execute(
                """select count(*) filter (where decision = 'allowed')::int as allowed,
                          count(*) filter (where decision = 'denied')::int as denied
                   from token_mint_log"""
            ).fetchone()
        return {"mints": rows, "summary": summary or {"allowed": 0, "denied": 0}}

    @router.get("/v1/audit/entitlements")
    def query_entitlement_events(
        actor: str,
        principal_id: str | None = None,
        group_id: str | None = None,
        op: str | None = None,
        limit: int = 100,
        _=EdgeOrCoreCaller,
    ) -> dict:
        """Compliance-scoped investigation query over IdP/SCIM entitlement_event history."""
        cap = max(1, min(limit, 250))
        with db.tx() as conn:
            _require_compliance_actor(conn, actor)
            clauses: list[str] = []
            params: list[Any] = []
            if principal_id:
                clauses.append("principal_id = %s")
                params.append(principal_id)
            if group_id:
                clauses.append("group_id = %s")
                params.append(group_id)
            if op in ("add", "remove"):
                clauses.append("op = %s")
                params.append(op)
            where = f"where {' and '.join(clauses)}" if clauses else ""
            rows = conn.execute(
                f"""select id as event_id, principal_id, group_id, op, received_at
                    from entitlement_event {where}
                    order by id desc limit %s""",
                (*params, cap),
            ).fetchall()
        return {"events": rows}

    return router


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Export tamper-evident WORM audit bundles and expire wall-crossings"
    )
    parser.add_argument(
        "--expire-wall-crossings", action="store_true", help="also expire overdue wall-crossings"
    )
    args = parser.parse_args()
    db = Database()
    out: dict[str, Any] = {}
    if args.expire_wall_crossings:
        from .compliance import expire_wall_crossings

        with db.tx() as conn:
            out["expired_wall_crossings"] = expire_wall_crossings(conn)
    out["audit"] = export_audit_batch(db)
    print(json.dumps(out, default=str))
