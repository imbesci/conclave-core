from __future__ import annotations

import json

from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted
from fastapi import APIRouter, HTTPException

from session_svc.files.room_files import AgentsOrCoreCaller
from session_svc.governance.audit.redaction import _sanitize_audit_record
from session_svc.governance.compliance.wall_crossings import expire_wall_crossings
from session_svc.platform_tools.reading.common import _require_operator_task
from session_svc.platform_tools.reading.schemas import ComplianceAuditSearchIn, ComplianceLineageIn


def add_compliance_routes(router: APIRouter, db: Database) -> None:
    @router.post("/v1/tasks/{task_id}/compliance/audit-search")
    def compliance_audit_search_for_task(
        task_id: str, body: ComplianceAuditSearchIn, _=AgentsOrCoreCaller
    ) -> dict:
        with db.tx() as conn:
            _task, _space, _actor = _require_operator_task(
                conn, task_id, "compliance.audit_search", "audit.view"
            )
            if body.kind == "token_mints":
                rows = conn.execute(
                    """select jti, task_id, audience, tool, decision, reason, created_at
                       from token_mint_log
                       where (%s::text is null or task_id = %s)
                         and (%s = 'all' or decision = %s)
                       order by created_at desc limit %s""",
                    (body.task_id, body.task_id, body.decision, body.decision, body.limit),
                ).fetchall()
                return {"kind": "token_mints", "items": rows, "count": len(rows)}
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
            if body.kind == "entitlements":
                rows = conn.execute(
                    """select seq, stream, record_id, op, record, recorded_at
                       from audit_event where stream in ('principal', 'principal_group', 'principal_role', 'wall_crossing')
                         and (%s::text is null or record_id = %s)
                       order by seq desc limit %s""",
                    (body.record_id, body.record_id, body.limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    """select seq, stream, record_id, op, record, recorded_at
                       from audit_event
                       where (%s::text is null or stream = %s)
                         and (%s::text is null or record_id = %s)
                       order by seq desc limit %s""",
                    (body.stream, body.stream, body.record_id, body.record_id, body.limit),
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
            items = [
                {
                    "seq": r["seq"],
                    "stream": r["stream"],
                    "record_id": r["record_id"],
                    "op": r["op"],
                    "recorded_at": r["recorded_at"],
                    "record": _sanitize_audit_record(
                        r["stream"],
                        r["record"],
                        division_spaces=division_spaces,
                        division_check_ids=division_check_ids,
                        division_task_ids=division_task_ids,
                        released_msg_ids=released_msgs,
                    ),
                }
                for r in rows
            ]
            return {"kind": body.kind, "items": items, "count": len(items)}

    @router.post("/v1/tasks/{task_id}/compliance/lineage")
    def compliance_lineage_for_task(task_id: str, body: ComplianceLineageIn, _=AgentsOrCoreCaller) -> dict:
        with db.tx() as conn:
            from session_svc.access.viewer_access.approvals import compliance_may_see_space_item
            from session_svc.access.viewer_access.rooms import require_active_principal
            from session_svc.access.viewer_access.threads import thread_root_visible

            _task, _space, actor = _require_operator_task(conn, task_id, "compliance.lineage", "audit.view")
            person = require_active_principal(conn, actor)
            expire_wall_crossings(conn, principal_id=actor)
            mine = set(viewer_permitted(conn, actor))
            if body.task_id:
                t = conn.execute("select * from task where task_id = %s", (body.task_id,)).fetchone()
                if not t:
                    raise HTTPException(404, "not found")
                sp = conn.execute("select * from space where space_id = %s", (t["space_id"],)).fetchone()
                if not sp:
                    raise HTTPException(404, "not found")
                allow_comp = compliance_may_see_space_item(
                    conn, sp, actor, person=person, task_id=t["root_task_id"]
                )
                if not allow_comp:
                    mem = conn.execute(
                        "select joined_epoch from space_member where space_id = %s and principal_id = %s",
                        (sp["space_id"], actor),
                    ).fetchone()
                    min_ep = int(mem["joined_epoch"]) if (mem and sp["kind"] == "private") else 0
                    t_labels = [
                        r["label_id"]
                        for r in conn.execute(
                            "select distinct label_id from read_log where root_task_id = %s",
                            (t["root_task_id"],),
                        ).fetchall()
                    ]
                    if (
                        not mem
                        or int(t["epoch"]) < min_ep
                        or not label_set_readable(t_labels, mine)
                        or not thread_root_visible(conn, sp, min_ep, mine, t.get("thread_root_id"))
                    ):
                        raise HTTPException(404, "not found")
                else:
                    conn.execute(
                        "insert into audit_event (stream, record_id, op, record) values ('lineage_access', %s, 'read', %s)",
                        (
                            body.task_id,
                            json.dumps(
                                {"viewer": actor, "task_id": body.task_id, "via": "compliance.lineage"}
                            ),
                        ),
                    )
                reads = conn.execute(
                    """select distinct server, object_ref, label_id
                       from read_log where root_task_id = %s or task_id = %s limit %s""",
                    (t["root_task_id"], body.task_id, body.limit),
                ).fetchall()
                artifacts = conn.execute(
                    """select artifact_id, space_id, kind, name, created_at
                       from artifact where task_id = %s and deleted_at is null limit %s""",
                    (body.task_id, body.limit),
                ).fetchall()
                approvals = conn.execute(
                    """select approval_id, tool, status, approver, created_at
                       from approval where task_id = %s order by created_at desc limit %s""",
                    (body.task_id, body.limit),
                ).fetchall()
                return {
                    "task_id": body.task_id,
                    "reads": reads,
                    "artifacts": artifacts,
                    "approvals": approvals,
                }
            if body.source_ref:
                clean_ref = body.source_ref.strip()
                if len(clean_ref) < 2:
                    raise HTTPException(422, "source_ref must be at least 2 characters")
                escaped = clean_ref.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
                conn.execute(
                    "insert into audit_event (stream, record_id, op, record) values ('lineage_access', %s, 'read', %s)",
                    (
                        clean_ref[:160],
                        json.dumps({"viewer": actor, "source_ref": clean_ref, "via": "compliance.lineage"}),
                    ),
                )
                cand_rows = conn.execute(
                    """select distinct rl.root_task_id, rl.server, rl.object_ref, t.space_id, t.requested_by,
                              t.agent_role, t.status, t.created_at
                       from read_log rl join task t on t.task_id = rl.root_task_id
                       where rl.object_ref = %s or rl.object_ref ilike %s escape '\\'
                       order by t.created_at desc limit %s""",
                    (clean_ref, f"%{escaped}%", body.limit * 4),
                ).fetchall()
                space_cache: dict[str, dict | None] = {}
                visible_rows = []
                for r in cand_rows:
                    sid = r["space_id"]
                    if sid not in space_cache:
                        space_cache[sid] = conn.execute(
                            "select * from space where space_id = %s", (sid,)
                        ).fetchone()
                    sp = space_cache[sid]
                    if not sp:
                        continue
                    if compliance_may_see_space_item(
                        conn, sp, actor, person=person, task_id=r["root_task_id"]
                    ):
                        visible_rows.append(r)
                        if len(visible_rows) >= body.limit:
                            break
                return {"source_ref": clean_ref, "downstream_tasks": visible_rows, "count": len(visible_rows)}
            raise HTTPException(422, "provide either source_ref or task_id")
