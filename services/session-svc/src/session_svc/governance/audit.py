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

from session_svc.access.permissions import can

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


def _require_compliance_actor(conn, actor: str | None) -> None:
    if not actor:
        raise HTTPException(403, "compliance_admin actor required")
    from session_svc.access.viewer_access import require_active_principal

    try:
        require_active_principal(conn, actor)
    except HTTPException as exc:
        if exc.status_code == 404:
            raise HTTPException(403, "account is inactive") from exc
        raise
    if not can(conn, actor, "audit.view"):
        raise HTTPException(403, "you need the 'see the audit log' permission")


_GLOBAL_GOVERNANCE_STREAMS: frozenset[str] = frozenset(
    {
        "platform_config",
        "division",
        "connector_config",
        "principal",
        "principal_role",
        "access_role",
        "access_role_member",
        "spend_cap",
        "room_keeping",
        "feature_flag_settings",
        "legal_hold",
        "room_export",
        "file_source",
        "entitlement_event",
        "barrier_conflict",
        "notification_channel",
        "notification_delivery",
        "chat_account",
        "wall_crossing",
        "release_request",
        "token_mint_log",
        "lineage_access",
        "citation_access",
        "calculator_approval_policy",
    }
)

_DEFAULT_SAFE_FIELDS: frozenset[str] = frozenset(
    {
        "space_id",
        "epoch",
        "label_ids",
        "status",
        "kind",
        "op",
        "version",
        "created_by",
        "updated_by",
        "actor",
        "author",
        "principal_id",
        "requested_by",
        "approved_by",
        "created_at",
        "updated_at",
        "ended_at",
        "finished_at",
        "started_at",
        "deleted_at",
        "task_id",
        "root_task_id",
        "message_id",
        "artifact_id",
        "series_id",
    }
)

_SAFE_MESSAGE_BODY_FIELDS: frozenset[str] = frozenset(
    {
        "kind_detail",
        "role",
        "release_id",
        "released",
        "no_reshare",
        "shared_by",
        "shared_from_message_id",
        "forked_from_space_id",
        "forked_from_message_id",
    }
)

_SAFE_FIELDS: dict[str, frozenset[str]] = {
    "message": frozenset(
        {
            "message_id",
            "space_id",
            "epoch",
            "author",
            "kind",
            "label_ids",
            "task_id",
            "thread_root_id",
            "created_at",
        }
    ),
    "memory": frozenset(
        {
            "memory_id",
            "space_id",
            "epoch",
            "task_id",
            "source_message_id",
            "label_ids",
            "created_by",
            "pinned",
            "untrusted",
            "truncated",
            "created_at",
        }
    ),
    "artifact": frozenset(
        {
            "artifact_id",
            "space_id",
            "epoch",
            "task_id",
            "label_ids",
            "kind",
            "size_bytes",
            "uploaded_by",
            "page_count",
            "series_id",
            "version",
            "parent_artifact_id",
            "mime_type",
            "content_sha256",
            "render_mode",
            "deleted_at",
            "deleted_by",
            "created_at",
        }
    ),
    "artifact_comment": frozenset(
        {
            "comment_id",
            "artifact_id",
            "series_id",
            "space_id",
            "epoch",
            "label_ids",
            "author",
            "status",
            "resolved_by",
            "resolved_at",
            "created_at",
            "parent_comment_id",
            "edited_at",
            "deleted_at",
            "settled_by_artifact_id",
        }
    ),
    "artifact_review": frozenset(
        {
            "review_id",
            "space_id",
            "epoch",
            "label_ids",
            "series_id",
            "artifact_id",
            "requested_by",
            "role",
            "comment_ids",
            "status",
            "new_artifact_id",
            "attempts",
            "created_at",
            "updated_at",
        }
    ),
    "calculator_def": frozenset(
        {
            "calc_id",
            "scope",
            "space_id",
            "group_id",
            "division_id",
            "created_epoch",
            "label_ids",
            "agent_discoverable",
            "required_for",
            "status",
            "active_version",
            "origin_calc_id",
            "is_builtin",
            "created_by",
            "updated_by",
            "created_at",
            "updated_at",
        }
    ),
    "calculator_def_version": frozenset(
        {
            "calc_version_id",
            "calc_id",
            "version",
            "document_sha256",
            "approved_request_id",
            "created_by",
            "created_at",
        }
    ),
    "calculator_promotion_request": frozenset(
        {
            "request_id",
            "request_kind",
            "source_calc_id",
            "source_version",
            "target_scope",
            "target_space_id",
            "target_group_id",
            "target_division_id",
            "target_slug",
            "target_calc_id",
            "desired_agent_discoverable",
            "desired_required_for",
            "document_sha256",
            "requested_by",
            "workflow_id",
            "current_stage",
            "allow_self_approve",
            "reminder_hours",
            "ttl_hours",
            "status",
            "applied_calc_id",
            "applied_version",
            "applied_at",
            "created_at",
            "updated_at",
        }
    ),
    "calculator_approval_policy": frozenset(
        {
            "policy_id",
            "target_scope",
            "division_id",
            "stages",
            "allow_self_approve",
            "reminder_hours",
            "ttl_hours",
            "updated_by",
            "updated_at",
        }
    ),
    "shared_page": frozenset(
        {
            "page_id",
            "space_id",
            "owner_id",
            "audience",
            "current_version",
            "archived_at",
            "created_at",
            "updated_at",
        }
    ),
    "widget": frozenset(
        {
            "widget_id",
            "owner_id",
            "share_id",
            "size",
            "position",
            "refresh_minutes",
            "created_at",
            "updated_at",
        }
    ),
    "widget_share": frozenset(
        {
            "share_id",
            "widget_id",
            "board_id",
            "kind",
            "content_sha256",
            "label_ids",
            "targets",
            "requested_by",
            "current_stage",
            "reminder_hours",
            "ttl_hours",
            "reminded_at",
            "status",
            "decided_by",
            "decided_at",
            "ended_by",
            "created_at",
            "updated_at",
        }
    ),
    "shared_page_item": frozenset(
        {
            "item_id",
            "page_id",
            "private_to",
            "saved_by",
            "rev",
            "created_at",
            "updated_at",
        }
    ),
    "shared_page_share": frozenset(
        {
            "share_id",
            "page_id",
            "version",
            "content_sha256",
            "targets",
            "requested_by",
            "current_stage",
            "reminder_hours",
            "ttl_hours",
            "reminded_at",
            "status",
            "decided_by",
            "decided_at",
            "ended_by",
            "created_at",
            "updated_at",
        }
    ),
    "agent_made": frozenset(
        {
            "made_id",
            "tool",
            "made_for",
            "task_id",
            "root_task_id",
            "call_id",
            "approval_id",
            "object_kind",
            "object_id",
            "created_at",
        }
    ),
    "run_stop": frozenset({"task_id", "space_id", "requested_by", "stopped_by", "reason", "stopped_at"}),
    "agent_launch": frozenset(
        {
            "launch_id",
            "space_id",
            "requested_by",
            "role",
            "purpose",
            "purpose_ref",
            "group_key",
            "group_limit",
            "status",
            "task_id",
            "attempts",
            "not_before",
            "claimed_at",
            "created_at",
        }
    ),
    "question_set": frozenset(
        {
            "set_id",
            "owner_id",
            "space_id",
            "epoch",
            "label_ids",
            "updated_by",
            "created_at",
            "updated_at",
        }
    ),
    "grid": frozenset(
        {
            "grid_id",
            "space_id",
            "epoch",
            "label_ids",
            "created_by",
            "created_at",
            "updated_at",
        }
    ),
    "grid_column": frozenset(
        {
            "column_id",
            "grid_id",
            "space_id",
            "epoch",
            "label_ids",
            "position",
            "answer_type",
            "created_by",
            "updated_by",
            "created_at",
            "updated_at",
        }
    ),
    "grid_row": frozenset(
        {
            "row_id",
            "grid_id",
            "space_id",
            "epoch",
            "label_ids",
            "artifact_id",
            "position",
            "added_by",
            "created_at",
        }
    ),
    "grid_answer": frozenset(
        {
            "answer_id",
            "grid_id",
            "row_id",
            "column_id",
            "space_id",
            "epoch",
            "label_ids",
            "attempt",
            "kind",
            "stated",
            "confidence",
            "agent_flag",
            "check_flag",
            "created_by",
            "task_id",
            "created_at",
        }
    ),
    "grid_export": frozenset(
        {
            "export_id",
            "grid_id",
            "space_id",
            "epoch",
            "label_ids",
            "exported_by",
            "artifact_id",
            "created_at",
        }
    ),
    "scenario_export": frozenset(
        {
            "export_id",
            "scenario_id",
            "series_id",
            "space_id",
            "epoch",
            "label_ids",
            "exported_by",
            "actor",
            "artifact_id",
            "created_at",
        }
    ),
    "content_check": frozenset(
        {
            "check_id",
            "subject_kind",
            "subject_id",
            "space_id",
            "epoch",
            "label_ids",
            "content_sha256",
            "root_task_id",
            "requested_by",
            "required",
            "status",
            "agent_task_id",
            "claims_total",
            "claims_passed",
            "claims_by_agent",
            "current",
            "created_at",
            "finished_at",
        }
    ),
    "content_claim": frozenset(
        {
            "check_id",
            "n",
            "start_at",
            "end_at",
            "kind",
            "verdict",
            "method",
            "accepted_by",
            "accepted_at",
        }
    ),
    "claim_acceptance": frozenset(
        {
            "acceptance_id",
            "check_id",
            "n",
            "accepted_by",
            "created_at",
        }
    ),
    "desk_approval": frozenset(
        {
            "desk_approval_id",
            "subject_kind",
            "subject_id",
            "series_id",
            "space_id",
            "epoch",
            "label_ids",
            "content_sha256",
            "approved_by",
            "created_at",
            "withdrawn_at",
            "withdrawn_by",
            "withdrawn_reason",
        }
    ),
    "citation_report": frozenset(
        {
            "report_id",
            "message_id",
            "task_id",
            "space_id",
            "epoch",
            "label_ids",
            "claim_n",
            "server",
            "reported_by",
            "created_at",
        }
    ),
    "space_verification": frozenset(
        {
            "space_id",
            "mode",
            "changed_by",
            "changed_at",
        }
    ),
    "monitor": frozenset(
        {
            "monitor_id",
            "space_id",
            "epoch",
            "label_ids",
            "created_by",
            "run_as",
            "state",
            "schedule",
            "on_changes",
            "tell",
            "post_in_room",
            "daily_limit",
            "baseline_at",
            "next_check_at",
            "event_due_at",
            "retry_at",
            "fail_count",
            "told_attention",
            "source_task_id",
            "source_message_id",
            "created_at",
            "updated_at",
        }
    ),
    "monitor_check": frozenset(
        {
            "check_id",
            "monitor_id",
            "space_id",
            "epoch",
            "label_ids",
            "trigger",
            "status",
            "launch_id",
            "task_id",
            "usage",
            "created_at",
            "ended_at",
        }
    ),
    "monitor_reading": frozenset(
        {
            "reading_id",
            "monitor_id",
            "check_id",
            "space_id",
            "epoch",
            "label_ids",
            "subject_id",
            "figure_id",
            "status",
            "kind",
            "currency",
            "created_at",
        }
    ),
    "monitor_alert": frozenset(
        {
            "alert_id",
            "monitor_id",
            "check_id",
            "space_id",
            "epoch",
            "label_ids",
            "subject_id",
            "figure_id",
            "condition_id",
            "created_at",
        }
    ),
    "monitor_draft": frozenset(
        {
            "draft_id",
            "space_id",
            "requested_by",
            "epoch",
            "label_ids",
            "message_id",
            "status",
            "launch_id",
            "task_id",
            "created_at",
            "ended_at",
        }
    ),
    "approval": frozenset(
        {
            "approval_id",
            "task_id",
            "approver",
            "tool",
            "args_digest",
            "status",
            "decided_at",
            "created_at",
            "policy_id",
            "stages",
            "current_stage",
            "expires_at",
            "delivery_outbox_id",
            "delivery_status",
            "delivery_reported_at",
        }
    ),
    "agent_question": frozenset(
        {
            "question_id",
            "task_id",
            "call_id",
            "workflow_id",
            "space_id",
            "epoch",
            "thread_root_id",
            "message_id",
            "label_ids",
            "kind",
            "status",
            "answered_by",
            "via",
            "settled_at",
            "expires_at",
            "created_at",
        }
    ),
    "read_log": frozenset(
        {
            "id",
            "task_id",
            "root_task_id",
            "label_id",
            "server",
            "read_at",
        }
    ),
    "sandbox_audit_event": frozenset(
        {
            "event_id",
            "space_id",
            "epoch",
            "task_id",
            "root_task_id",
            "session_id",
            "session_kind",
            "sandbox_id",
            "parent_session_id",
            "event_kind",
            "occurred_at",
            "created_at",
        }
    ),
    "skill": frozenset(
        {
            "skill_id",
            "scope",
            "owner_id",
            "kind",
            "preferred_role",
            "enabled",
            "created_by",
            "updated_by",
            "created_at",
            "updated_at",
        }
    ),
    "space": frozenset(
        {
            "space_id",
            "kind",
            "created_by",
            "barriers",
            "current_epoch",
            "created_at",
            "division_id",
            "label_mode",
            "archived_at",
            "closed_by",
            "held_at",
            "held_by",
            "verification_mode",
            "verification_changed_by",
            "verification_changed_at",
        }
    ),
    "playbook": frozenset(
        {
            "playbook_id",
            "division_id",
            "space_id",
            "slug",
            "version",
            "role",
            "schedule_enabled",
            "created_by",
            "created_at",
            "updated_at",
        }
    ),
    "playbook_run": frozenset(
        {
            "run_id",
            "playbook_id",
            "playbook_slug",
            "division_id",
            "space_id",
            "task_id",
            "trigger_kind",
            "triggered_by",
            "status",
            "delivered_message_id",
            "previous_run_id",
            "material_change",
            "started_at",
            "completed_at",
            "epoch",
            "label_ids",
        }
    ),
    "channel_binding": frozenset(
        {
            "binding_id",
            "space_id",
            "provider",
            "post_agent_answers",
            "post_approvals",
            "enabled",
            "created_by",
            "created_at",
            "updated_at",
            "deleted_at",
        }
    ),
    "channel_delivery": frozenset(
        {
            "delivery_id",
            "binding_id",
            "space_id",
            "epoch",
            "provider",
            "kind",
            "reference_id",
            "status",
            "created_at",
        }
    ),
    "approval_policy": frozenset(
        {
            "policy_id",
            "owner_tier",
            "division_id",
            "space_kind",
            "space_id",
            "tool_pattern",
            "require_when_untrusted_only",
            "enabled",
            "version",
            "created_by",
            "created_at",
            "updated_at",
            "ttl_minutes",
            "decide_outside_app",
        }
    ),
}


def _is_non_private_audit_record(
    stream: str,
    record: dict[str, Any],
    *,
    division_spaces: set[str],
    division_check_ids: set[str],
    division_task_ids: set[str],
    released_msg_ids: set[str],
) -> bool:
    """True only when the record provably belongs to firm governance or a division (non-personal/private) space."""
    if stream in _GLOBAL_GOVERNANCE_STREAMS:
        return True
    if stream == "skill":
        return record.get("scope") in ("division", "global")
    if stream in ("approval_policy", "playbook"):
        sid = str(record.get("space_id") or "")
        return (not sid) or (sid in division_spaces)
    if stream == "message":
        mid = str(record.get("message_id") or "")
        if mid and mid in released_msg_ids:
            return True
    if stream in ("content_claim", "claim_acceptance"):
        cid = str(record.get("check_id") or "")
        return bool(cid and cid in division_check_ids)
    if stream in ("approval", "read_log"):
        tid = str(record.get("task_id") or "")
        return bool(tid and tid in division_task_ids)
    sid = str(record.get("space_id") or "")
    return bool(sid and sid in division_spaces)


def _sanitize_audit_record(
    stream: str,
    record: Any,
    *,
    division_spaces: set[str],
    division_check_ids: set[str],
    division_task_ids: set[str],
    released_msg_ids: set[str],
) -> Any:
    """Fail-closed allow-list sanitizer for Compliance Investigation queries (zero personal/private god-mode)."""
    if not isinstance(record, dict):
        return record
    if _is_non_private_audit_record(
        stream,
        record,
        division_spaces=division_spaces,
        division_check_ids=division_check_ids,
        division_task_ids=division_task_ids,
        released_msg_ids=released_msg_ids,
    ):
        out = dict(record)
        out.pop("signing_secret", None)
        out.pop("webhook_url", None)
        return out

    allowed = _SAFE_FIELDS.get(stream, _DEFAULT_SAFE_FIELDS) | {"_trace_id", "trace_id"}
    out = {k: v for k, v in record.items() if k in allowed and k != "signing_secret"}
    if stream == "message" and isinstance(record.get("body"), dict):
        redacted_body = {k: v for k, v in record["body"].items() if k in _SAFE_MESSAGE_BODY_FIELDS}
        redacted_body["_redacted"] = True
        out["body"] = redacted_body
    else:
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
        """Compliance-scoped investigation query over WORM audit_event (fail-closed allow-list redaction)."""
        cap = max(1, min(limit, 250))
        off = max(0, offset)
        needle = (q or "").strip()
        with db.tx() as conn:
            _require_compliance_actor(conn, actor)
            clauses: list[str] = []
            params: list[Any] = []
            if stream:
                clauses.append("stream = %s")
                params.append(stream)
            if op:
                clauses.append("lower(op) = %s")
                params.append(op.lower())
            if record_id:
                clauses.append("record_id = %s")
                params.append(record_id)
            if exported is not None:
                clauses.append("exported = %s")
                params.append(exported)
            if needle:
                clauses.append(
                    """(
                        record_id ilike %s
                        or stream ilike %s
                        or coalesce(record->>'space_id', '') ilike %s
                        or coalesce(record->>'task_id', '') ilike %s
                        or (
                            (
                                stream = any(%s::text[])
                                or (stream = 'skill' and record->>'scope' in ('division', 'global'))
                                or (
                                    stream in ('approval_policy', 'playbook')
                                    and (
                                        coalesce(record->>'space_id', '') = ''
                                        or record->>'space_id' in (select space_id from space where kind = 'division')
                                    )
                                )
                                or (
                                    stream = 'message'
                                    and record->>'message_id' in (
                                        select source_message_id from release_request where source_message_id is not null
                                        union select released_message_id from release_request where released_message_id is not null
                                    )
                                )
                                or (
                                    stream in ('content_claim', 'claim_acceptance')
                                    and record->>'check_id' in (
                                        select cc.check_id from content_check cc join space s using (space_id) where s.kind = 'division'
                                    )
                                )
                                or (
                                    stream in ('approval', 'read_log')
                                    and record->>'task_id' in (
                                        select t.task_id from task t join space s using (space_id) where s.kind = 'division'
                                    )
                                )
                                or (
                                    coalesce(record->>'space_id', '') in (select space_id from space where kind = 'division')
                                )
                            )
                            and record::text ilike %s
                        )
                    )"""
                )
                pat = f"%{needle}%"
                params.extend([pat, pat, pat, pat, sorted(_GLOBAL_GOVERNANCE_STREAMS), pat])
            where = f"where {' and '.join(clauses)}" if clauses else ""
            division_spaces = {
                r["space_id"]
                for r in conn.execute("select space_id from space where kind = 'division'").fetchall()
            }
            released_msgs = {
                r["mid"]
                for r in conn.execute(
                    """select source_message_id as mid from release_request where source_message_id is not null
                       union select released_message_id as mid from release_request where released_message_id is not null"""
                ).fetchall()
            }
            streams = [
                r["stream"]
                for r in conn.execute("select distinct stream from audit_event order by stream").fetchall()
            ]
            rows = conn.execute(
                f"""select seq, stream, record_id, op, record, exported, recorded_at
                    from audit_event {where}
                    order by seq desc limit %s offset %s""",
                (*params, cap, off),
            ).fetchall()

            check_ids = sorted(
                {
                    str(r["record"].get("check_id"))
                    for r in rows
                    if r["stream"] in ("content_claim", "claim_acceptance")
                    and isinstance(r["record"], dict)
                    and r["record"].get("check_id")
                }
            )
            division_check_ids = (
                {
                    r["check_id"]
                    for r in conn.execute(
                        """select cc.check_id from content_check cc join space s using (space_id)
                           where cc.check_id = any(%s) and s.kind = 'division'""",
                        (check_ids,),
                    ).fetchall()
                }
                if check_ids
                else set()
            )
            task_ids = sorted(
                {
                    str(r["record"].get("task_id"))
                    for r in rows
                    if r["stream"] in ("approval", "read_log")
                    and isinstance(r["record"], dict)
                    and r["record"].get("task_id")
                }
            )
            division_task_ids = (
                {
                    r["task_id"]
                    for r in conn.execute(
                        """select t.task_id from task t join space s using (space_id)
                           where t.task_id = any(%s) and s.kind = 'division'""",
                        (task_ids,),
                    ).fetchall()
                }
                if task_ids
                else set()
            )

            needle_cf = needle.casefold()
            items: list[dict[str, Any]] = []
            for r in rows:
                sanitized = _sanitize_audit_record(
                    r["stream"],
                    r["record"],
                    division_spaces=division_spaces,
                    division_check_ids=division_check_ids,
                    division_task_ids=division_task_ids,
                    released_msg_ids=released_msgs,
                )
                if needle_cf:
                    haystack = (
                        f"{r['record_id']}\n{r['stream']}\n{json.dumps(sanitized, default=str)}"
                    ).casefold()
                    if needle_cf not in haystack:
                        continue
                items.append(
                    {
                        "seq": r["seq"],
                        "stream": r["stream"],
                        "record_id": r["record_id"],
                        "op": r["op"],
                        "exported": r["exported"],
                        "recorded_at": r["recorded_at"],
                        "record": sanitized,
                    }
                )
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
    from conclave_telemetry import setup_telemetry, shutdown_telemetry, start_span

    setup_telemetry("conclave-audit-exporter")
    try:
        parser = argparse.ArgumentParser(
            description="Export tamper-evident WORM audit bundles and expire wall-crossings"
        )
        parser.add_argument(
            "--expire-wall-crossings", action="store_true", help="also expire overdue wall-crossings"
        )
        args = parser.parse_args()
        db = Database()
        out: dict[str, Any] = {}
        with start_span("audit.cron"):
            if args.expire_wall_crossings:
                from session_svc.governance.compliance import expire_wall_crossings

                with db.tx() as conn:
                    out["expired_wall_crossings"] = expire_wall_crossings(conn)
            out["audit"] = export_audit_batch(db)
        print(json.dumps(out, default=str))
    finally:
        shutdown_telemetry()
