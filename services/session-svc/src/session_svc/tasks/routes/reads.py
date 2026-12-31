from __future__ import annotations

from conclave_db import Database
from conclave_labels import Label
from conclave_policy import intern_label
from conclave_service import ServiceCaller
from fastapi import APIRouter, HTTPException

from session_svc.spaces.epochs import epoch_info
from session_svc.spaces.membership.task_context import _context_label_set, _task
from session_svc.spaces.membership.untrusted_reads import task_has_untrusted_reads
from session_svc.tasks.evidence_limits import _cap_evidence
from session_svc.tasks.internal_servers import _INTERNAL_READ_SERVERS
from session_svc.tasks.schemas import ReadsIn


def add_reads_routes(router: APIRouter, db: Database) -> None:
    @router.post("/v1/tasks/{task_id}/reads")
    def record_reads(task_id: str, body: ReadsIn, _=ServiceCaller) -> dict:
        """Data servers (and external MCP connectors) report reads: label high-water mark, taint, and citation evidence."""
        with db.tx() as conn:
            task = _task(conn, task_id)
            cc = conn.execute(
                "select enabled, auth_type, label_groups, is_public_data from connector_config where server_id = %s",
                (body.server,),
            ).fetchone()
            is_custom_server = body.server not in _INTERNAL_READ_SERVERS
            if is_custom_server:
                if not cc or not cc.get("enabled"):
                    raise HTTPException(403, "connector is no longer available")
                if (
                    cc.get("auth_type") != "user_oauth"
                    and not cc.get("label_groups")
                    and not cc.get("is_public_data")
                ):
                    raise HTTPException(403, "connector data classification is required")
            connector_lids: list[int] = []
            if cc and cc.get("label_groups"):
                connector_lids.append(int(intern_label(conn, Label.of(all_of=sorted(cc["label_groups"])))))
            if cc and cc.get("auth_type") == "user_oauth":
                sp_row = conn.execute(
                    "select kind from space where space_id = %s", (task["space_id"],)
                ).fetchone()
                if sp_row and sp_row["kind"] == "division":
                    raise HTTPException(403, "per-user OAuth connectors cannot be used in division spaces")
                if sp_row and sp_row["kind"] in ("personal", "private"):
                    ep = epoch_info(conn, task["space_id"], int(task["epoch"]))
                    parts = (
                        sorted(set(ep["participants"]))
                        if (ep and ep.get("participants"))
                        else [task["requested_by"]]
                    )
                    user_groups = [f"user:{p}" for p in parts if not str(p).startswith("svc:")]
                    if user_groups:
                        connector_lids.append(int(intern_label(conn, Label.of(any_of=user_groups))))
            public_lid: int | None = None
            rows_to_insert = []
            for i in body.items:
                ev_json = _cap_evidence(i.evidence)
                lids_for_item: list[int] = []
                if i.label_id is not None:
                    lids_for_item.append(int(i.label_id))
                for clid in connector_lids:
                    if clid not in lids_for_item:
                        lids_for_item.append(clid)
                if not lids_for_item:
                    if public_lid is None:
                        public_lid = intern_label(conn, Label())
                    lids_for_item.append(public_lid)
                for idx, lid in enumerate(lids_for_item):
                    rows_to_insert.append(
                        (
                            task_id,
                            task["root_task_id"],
                            lid,
                            body.server,
                            i.object_ref,
                            ev_json if idx == 0 else "{}",
                        )
                    )
            with conn.cursor() as cur:
                cur.executemany(
                    "insert into read_log (task_id, root_task_id, label_id, server, object_ref, evidence) values (%s, %s, %s, %s, %s, %s)",
                    rows_to_insert,
                )
        return {"recorded": len(body.items)}

    @router.get("/v1/tasks/{task_id}/label-set")
    def label_set(task_id: str, _=ServiceCaller) -> dict:
        with db.tx() as conn:
            task = _task(conn, task_id)
            ids = _context_label_set(conn, task)
            tainted = task_has_untrusted_reads(conn, task["root_task_id"], exempt_history=True)
            return {"label_ids": ids, "untrusted_data_read": tainted}
