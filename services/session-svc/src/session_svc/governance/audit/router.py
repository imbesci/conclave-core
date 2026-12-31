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

import json
from typing import Any

from conclave_db import Database
from conclave_service import EdgeOrCoreCaller
from fastapi import APIRouter, HTTPException

from session_svc.access.permissions import can
from session_svc.governance.audit.export import export_audit_batch
from session_svc.governance.audit.redaction import _sanitize_audit_record
from session_svc.governance.audit.safe_fields.common import _GLOBAL_GOVERNANCE_STREAMS
from session_svc.governance.audit.verify_chain import verify_audit_chain


def _require_compliance_actor(conn, actor: str | None) -> None:
    if not actor:
        raise HTTPException(403, "compliance_admin actor required")
    from session_svc.access.viewer_access.rooms import require_active_principal

    try:
        require_active_principal(conn, actor)
    except HTTPException as exc:
        if exc.status_code == 404:
            raise HTTPException(403, "account is inactive") from exc
        raise
    if not can(conn, actor, "audit.view"):
        raise HTTPException(403, "you need the 'see the audit log' permission")


def _load_visible_events(cap, off, needle, conn, clauses: list[str], params: list[Any]):
    where = f"where {' and '.join(clauses)}" if clauses else ""
    division_spaces = {
        r["space_id"] for r in conn.execute("select space_id from space where kind = 'division'").fetchall()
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
            haystack = (f"{r['record_id']}\n{r['stream']}\n{json.dumps(sanitized, default=str)}").casefold()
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
    return streams, items


def _query_audit_events(
    actor: str,
    stream: str | None,
    op: str | None,
    record_id: str | None,
    q: str | None,
    exported: bool | None,
    limit: int,
    offset: int,
    db: Database,
) -> dict:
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
        streams, items = _load_visible_events(cap, off, needle, conn, clauses, params)
    return {"events": items, "streams": streams, "limit": cap, "offset": off}


def _query_token_mints(
    actor: str,
    task_id: str | None,
    tool: str | None,
    decision: str | None,
    principal_id: str | None,
    space_id: str | None,
    limit: int,
    db: Database,
) -> dict:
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


def _query_entitlement_events(
    actor: str, principal_id: str | None, group_id: str | None, op: str | None, limit: int, db: Database
) -> dict:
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
        return _query_audit_events(actor, stream, op, record_id, q, exported, limit, offset, db)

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
        return _query_token_mints(actor, task_id, tool, decision, principal_id, space_id, limit, db)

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
        return _query_entitlement_events(actor, principal_id, group_id, op, limit, db)

    return router
