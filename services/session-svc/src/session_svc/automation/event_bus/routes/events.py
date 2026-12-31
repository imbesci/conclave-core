from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted
from conclave_service import EdgeOrCoreCaller, ServiceIdentity, new_id
from fastapi import APIRouter, HTTPException, Request

from session_svc.access.permissions import can_any, permission_scopes
from session_svc.access.viewer_access.rooms import require_active_principal
from session_svc.automation.event_bus.bus_events import _BUS_ROWS, as_bus_events
from session_svc.automation.event_bus.matching import (
    _BRIDGED_DOMAIN_KINDS,
    _BUS_VISIBLE_KINDS,
    _EMIT_CALLER,
    _EVENT_TYPE_RE,
    _RESERVED_INTERNAL_PREFIXES,
    MAX_CHAIN_DEPTH,
    MAX_WEBHOOK_BYTES,
    _extract_path,
    _verify_webhook_auth,
)
from session_svc.automation.event_bus.schemas import BusEventEmitIn
from session_svc.config.playbook_access import workflow_for_task
from session_svc.config.secrets.encryption_by_kind import decrypt_event_source_secret
from session_svc.config.secrets.store import load_secret
from session_svc.governance.compliance.wall_crossings import expire_wall_crossings
from session_svc.spaces.membership.task_context import _context_label_set, _task
from session_svc.spaces.membership.untrusted_reads import task_has_untrusted_reads


def add_events_routes(router: APIRouter, db: Database) -> None:
    @router.post("/v1/events/ingest/{source_id}")
    async def ingest_webhook_event(source_id: str, request: Request, caller=EdgeOrCoreCaller) -> dict:
        """Source-agnostic authenticated webhook receiver: uniform 401 on auth failure, signed-body dedup, namespace isolation."""
        import asyncio

        raw_body = await request.body()
        if len(raw_body) > MAX_WEBHOOK_BYTES:
            raise HTTPException(413, "webhook payload exceeds 256 KB limit")
        headers = dict(request.headers)
        via_edge = getattr(caller, "name", "") in ("edge", "conclave-edge-api")

        def _process_ingest() -> dict:
            with db.tx() as conn:
                src = conn.execute("select * from event_source where source_id = %s", (source_id,)).fetchone()
                if not src or not src.get("enabled") or src["kind"] != "webhook":
                    raise HTTPException(401, "invalid webhook credentials")
                sec_row = load_secret(conn, "event_source", event_source_id=source_id)
                if not sec_row:
                    raise HTTPException(401, "invalid webhook credentials")
                secret = decrypt_event_source_secret(source_id, sec_row["ciphertext"], sec_row["nonce"])
                if not _verify_webhook_auth(src, secret, raw_body, headers, via_edge=via_edge):
                    raise HTTPException(401, "invalid webhook credentials")

                try:
                    body_json = json.loads(raw_body.decode("utf-8")) if raw_body.strip() else {}
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    raise HTTPException(400, "webhook body must be valid UTF-8 JSON") from exc
                from conclave_service import _validate_json_tree

                tree_err = _validate_json_tree(body_json)
                if tree_err:
                    raise HTTPException(400, tree_err)
                if not isinstance(body_json, dict):
                    body_json = {"data": body_json}

                mapping = src.get("mapping") or {}
                raw_type = (
                    _extract_path(body_json, mapping.get("event_type_path"))
                    or body_json.get("event_type")
                    or body_json.get("type")
                    or mapping.get("default_event_type")
                    or "webhook.received"
                )
                event_type = (
                    re.sub(r"[^a-z0-9._-]+", "_", str(raw_type).strip().lower()).strip("._-")[:96]
                    or "webhook.received"
                )
                if event_type.startswith(_RESERVED_INTERNAL_PREFIXES):
                    event_type = f"ext.{source_id}.{event_type}"[:96]
                subject_ref = str(
                    _extract_path(body_json, mapping.get("subject_path"))
                    or body_json.get("subject_ref")
                    or body_json.get("id")
                    or ""
                )[:200]
                space_id = (
                    _extract_path(body_json, mapping.get("space_id_path"))
                    or mapping.get("default_space_id")
                    or body_json.get("space_id")
                )
                space_id = str(space_id).strip() if space_id else None
                principal_id = _extract_path(body_json, mapping.get("principal_id_path")) or body_json.get(
                    "principal_id"
                )
                principal_id = str(principal_id).strip() if principal_id else None
                raw_idemp = _extract_path(body_json, mapping.get("idempotency_path")) or body_json.get(
                    "idempotency_key"
                )
                idemp = (
                    str(raw_idemp).strip()[:200]
                    if raw_idemp
                    else ("sha256:" + hashlib.sha256(raw_body).hexdigest())
                )

                allowed_spaces = list(src.get("allowed_spaces") or [])
                sp_epoch: int | None = None
                if space_id:
                    if allowed_spaces and space_id not in allowed_spaces:
                        raise HTTPException(403, "event source is not permitted to target this space")
                    sp = conn.execute(
                        "select space_id, division_id, current_epoch from space where space_id = %s",
                        (space_id,),
                    ).fetchone()
                    if not sp:
                        raise HTTPException(400, "unknown target space_id")
                    if src.get("division_id") and sp.get("division_id") != src["division_id"]:
                        raise HTTPException(403, "event source division does not match target space")
                    sp_epoch = int(sp["current_epoch"])
                if (
                    principal_id
                    and not conn.execute(
                        "select 1 from principal where principal_id = %s and active = true and not is_service",
                        (principal_id,),
                    ).fetchone()
                ):
                    principal_id = None

                inserted = conn.execute(
                    """
                    insert into domain_event (
                      kind, bus_event_id, source_id, bus_event_type, subject_ref, space_id, epoch, principal_id,
                      label_ids, payload, trust_level, idempotency_key, chain_depth
                    )
                    values ('bus.external', %s, %s, %s, %s, %s, %s, %s, '{}', %s::jsonb, 'external_untrusted', %s, 0)
                    on conflict (source_id, coalesce(space_id, ''), idempotency_key) where idempotency_key <> '' do nothing
                    returning bus_event_id, bus_event_type as event_type, created_at as received_at
                    """,
                    (
                        new_id("bev"),
                        source_id,
                        event_type,
                        subject_ref,
                        space_id,
                        sp_epoch,
                        principal_id,
                        json.dumps(body_json, default=str),
                        idemp,
                    ),
                ).fetchone()
                if not inserted:
                    return {
                        "accepted": True,
                        "duplicate": True,
                        "source_id": source_id,
                        "event_type": event_type,
                    }
            return {
                "accepted": True,
                "duplicate": False,
                "bus_event_id": inserted["bus_event_id"],
                "source_id": source_id,
                "event_type": inserted["event_type"],
            }

        return await asyncio.to_thread(_process_ingest)

    @router.post("/v1/bus-events/emit")
    def emit_bus_event(body: BusEventEmitIn, caller: ServiceIdentity = _EMIT_CALLER) -> dict:
        """Emit a bus event from a running agent task (enforces chain_depth, namespace, and IFC taint).

        Always for a task, and always as source ``agent``: there is no way to write an event of the platform's own
        through here."""
        if caller.name in ("edge", "conclave-edge-api", "data", "sandbox", "conclave-sandbox-mcp"):
            raise HTTPException(403, f"service {caller.name!r} is not authorized to emit bus events")
        et = body.event_type.strip().lower()
        if not _EVENT_TYPE_RE.fullmatch(et):
            raise HTTPException(400, "event_type must be 2-96 lowercase letters, digits, '.', '-' or '_'")
        raw_payload = json.dumps(body.payload or {}, default=str)
        if len(raw_payload) > 32_000:
            raise HTTPException(400, "event payload exceeds 32 KB limit")
        if not body.task_id:
            raise HTTPException(400, "task_id is required: a bus event is emitted for a running task")
        if et.startswith(_RESERVED_INTERNAL_PREFIXES):
            raise HTTPException(400, f"event_type {et!r} uses a reserved internal prefix")
        with db.tx() as conn:
            chain_depth = 0
            principal_id: str | None = None
            task = _task(conn, body.task_id)
            if task["status"] != "running":
                raise HTTPException(409, f"task is {task['status']}")
            space = conn.execute("select * from space where space_id = %s", (task["space_id"],)).fetchone()
            if not space:
                raise HTTPException(404, "unknown space")
            from session_svc.config.tool_policy import check_tool_policy_allowed

            blocked = check_tool_policy_allowed(conn, task, space, "events.emit", check_scope=False)
            if blocked:
                raise HTTPException(403, blocked)
            causation_id = task["task_id"]
            label_ids = _context_label_set(conn, task)
            tainted = task_has_untrusted_reads(conn, task["root_task_id"], exempt_history=False)
            p = conn.execute(
                "select is_service from principal where principal_id = %s", (task["requested_by"],)
            ).fetchone()
            wf = workflow_for_task(conn, task)
            if wf:
                causation_id = f"wf:{wf['workflow_id']}:{task['task_id']}"
                chain_depth = int(wf.get("chain_depth") or 0) + 1
                if chain_depth > MAX_CHAIN_DEPTH:
                    raise HTTPException(409, f"workflow event chain depth limit ({MAX_CHAIN_DEPTH}) exceeded")
            is_clean_service_wf = bool(
                p and p.get("is_service") and wf and not wf.get("untrusted_trigger") and not tainted
            )
            trust_level = "internal_verified" if is_clean_service_wf else "external_untrusted"
            if p and not p.get("is_service"):
                principal_id = task["requested_by"]

            row = conn.execute(
                """
                insert into domain_event (
                  kind, bus_event_id, source_id, bus_event_type, subject_ref, space_id, epoch, principal_id,
                  label_ids, payload, trust_level, idempotency_key, causation_id, chain_depth
                )
                values ('bus.external', %s, 'agent', %s, %s, %s, %s, %s, %s, %s::jsonb, %s, %s, %s, %s)
                on conflict (source_id, coalesce(space_id, ''), idempotency_key) where idempotency_key <> '' do nothing
                returning bus_event_id, bus_event_type as event_type, chain_depth, created_at as received_at
                """,
                (
                    new_id("bev"),
                    et,
                    body.subject_ref[:200],
                    task["space_id"],
                    int(task["epoch"]),
                    principal_id,
                    label_ids,
                    raw_payload,
                    trust_level,
                    body.idempotency_key[:200],
                    causation_id,
                    chain_depth,
                ),
            ).fetchone()
            if not row:
                return {"ok": True, "duplicate": True, "event_type": et}
        return {"ok": True, "duplicate": False, **row}

    @router.get("/v1/bus-events")
    def list_bus_events(
        viewer: str,
        event_type: str | None = None,
        source_id: str | None = None,
        limit: int = 50,
        _=EdgeOrCoreCaller,
    ) -> list[dict]:
        """List recent bus events visible to ``viewer`` (strict membership, private joined_epoch, division & IFC filtering)."""
        cap = max(1, min(limit, 100))
        with db.tx() as conn:
            require_active_principal(conn, viewer)
            expire_wall_crossings(conn, principal_id=viewer)
            is_plat_or_comp = can_any(conn, viewer, "automations.manage", "audit.view")
            my_admin_divs = permission_scopes(conn, viewer, "automations.manage")
            mine = viewer_permitted(conn, viewer)
            my_memberships = {
                r["space_id"]: (r["kind"], int(r["joined_epoch"]))
                for r in conn.execute(
                    """select sm.space_id, s.kind, sm.joined_epoch
                       from space_member sm join space s using (space_id)
                       where sm.principal_id = %s""",
                    (viewer,),
                ).fetchall()
            }
            source_divs = {
                r["source_id"]: r["division_id"]
                for r in conn.execute("select source_id, division_id from event_source").fetchall()
            }
            clauses = ["e.kind = any(%s)"]
            params: list[Any] = [sorted(_BUS_VISIBLE_KINDS)]
            if event_type:
                et = event_type.strip().lower()
                own = [k for k, shown in _BRIDGED_DOMAIN_KINDS.items() if shown == et]
                clauses.append("((e.kind = 'bus.external' and e.bus_event_type = %s) or e.kind = any(%s))")
                params += [et, own + (["workflow.completed"] if et == "workflow.completed" else [])]
            if source_id:
                clauses.append("e.source_id = %s")
                params.append(source_id.strip().lower())
            params.append(cap * 4)
            rows = conn.execute(
                f"{_BUS_ROWS} where {' and '.join(clauses)} order by e.created_at desc, e.event_id desc limit %s",
                tuple(params),
            ).fetchall()
            shown: list[dict] = []
            for row in rows:
                if not label_set_readable(row["label_ids"], mine):
                    continue
                if row["space_id"]:
                    mem = my_memberships.get(row["space_id"])
                    if not mem:
                        continue
                    sp_kind, joined_ep = mem
                    if sp_kind == "private" and (row.get("epoch") is None or int(row["epoch"]) < joined_ep):
                        continue
                shown.append(row)
            out: list[dict] = []
            for r in as_bus_events(conn, shown):
                if not r["space_id"]:
                    if r.get("principal_id"):
                        if r["principal_id"] != viewer:
                            continue
                    else:
                        if r["source_id"] not in source_divs:
                            if not (r["source_id"] == "internal" and is_plat_or_comp):
                                continue
                        else:
                            src_div = source_divs[r["source_id"]]
                            if src_div:
                                if not (is_plat_or_comp or src_div in my_admin_divs):
                                    continue
                            elif not is_plat_or_comp:
                                continue
                out.append(r)
                if len(out) >= cap:
                    break
            return out
