from __future__ import annotations

import json
from typing import Any

from conclave_db import Database
from conclave_labels import label_set_readable
from fastapi import APIRouter, HTTPException

from session_svc.access.viewer_access.threads import effective_thread_visibility
from session_svc.diagrams.access import (
    DIAGRAM_KIND,
    AgentsOrCoreCaller,
    _can_task_read_row,
    _scan_diagram_dlp,
    _true_latest_meta,
)
from session_svc.diagrams.model import describing, limits, patching, validation
from session_svc.diagrams.schemas import AgentDiagramUpdateIn
from session_svc.diagrams.versions import (
    _conflict_409_opaque,
    _insert_diagram_version,
    _require_active_task,
    _resolve_agent_series,
)
from session_svc.documents.artifacts.content_validation import _task_taint_labels
from session_svc.files.room_files import log_reads
from session_svc.governance.content_guard.checking import classify_and_check_room_content
from session_svc.spaces.epochs import epoch_info


def add_agent_updates_routes(router: APIRouter, db: Database) -> None:
    @router.post("/v1/tasks/{task_id}/diagrams/{diagram_id}/update", status_code=201)
    def agent_update_diagram(
        task_id: str, diagram_id: str, body: AgentDiagramUpdateIn, _=AgentsOrCoreCaller
    ) -> dict[str, Any]:
        """Agent tool `diagrams.update`: collaboratively update latest diagram version into v(N+1) (M6, H3, L11)."""
        raw_body = body.model_dump()
        validation.validate_diagram_payload(task_id, diagram_id, raw_body)

        has_mutation = any(
            x is not None
            for x in (
                body.title,
                body.description,
                body.elements,
            )
        ) or any(
            bool(x)
            for x in (
                body.add_nodes,
                body.update_nodes,
                body.remove_ids,
                body.add_edges,
                body.update_edges,
            )
        )
        if not has_mutation:
            raise HTTPException(
                422,
                {
                    "message": "diagrams.update requires at least one change",
                    "problems": [
                        "provide at least one of title, description, add_nodes, update_nodes, remove_ids, add_edges, update_edges, or elements"
                    ],
                },
            )

        with db.tx() as conn:
            task, space, min_ep, permitted = _require_active_task(conn, task_id, "diagrams.update")
            series_id, true_latest, visible_latest = _resolve_agent_series(
                conn, diagram_id, space, task, min_ep, permitted
            )
            assert visible_latest is not None
            if true_latest["artifact_id"] != visible_latest["artifact_id"]:
                raise _conflict_409_opaque()
            if body.expected_version is not None and int(true_latest["version"]) != body.expected_version:
                raise HTTPException(
                    409,
                    {
                        "code": "version_conflict",
                        "message": (
                            f"Diagram is at version {true_latest['version']} (expected {body.expected_version}); "
                            "call diagrams.read and retry."
                        ),
                        "version": int(true_latest["version"]),
                        "diagram_id": true_latest["artifact_id"],
                    },
                )
            log_reads(
                conn,
                task,
                "artifacts",
                [
                    (
                        true_latest["artifact_id"],
                        list(true_latest["label_ids"] or []),
                        {
                            "kind": DIAGRAM_KIND,
                            "artifact_id": true_latest["artifact_id"],
                            "title": true_latest["title"],
                        },
                    )
                ],
            )

        with db.tx() as conn:
            task, space, min_ep, permitted = _require_active_task(conn, task_id, "diagrams.update")
            conn.execute("select artifact_id from artifact where series_id = %s for update", (series_id,))
            true_latest = _true_latest_meta(conn, space["space_id"], series_id)
            if not true_latest:
                raise HTTPException(404, "diagram not found")
            if not _can_task_read_row(space, task, min_ep, permitted, true_latest):
                raise _conflict_409_opaque()
            if body.expected_version is not None and int(true_latest["version"]) != body.expected_version:
                raise HTTPException(
                    409,
                    {
                        "code": "version_conflict",
                        "message": (
                            f"Diagram is at version {true_latest['version']} (expected {body.expected_version}); "
                            "call diagrams.read and retry."
                        ),
                        "version": int(true_latest["version"]),
                        "diagram_id": true_latest["artifact_id"],
                    },
                )

            full_row = conn.execute(
                "select inline_content from artifact where artifact_id = %s",
                (true_latest["artifact_id"],),
            ).fetchone()
            parent_doc = json.loads(full_row["inline_content"])

            extra_live_labels: list[int] = []
            live_vis_epoch: int | None = None
            if body.merge_live and body.elements is None:
                lr = conn.execute(
                    """
                    select base_artifact_id, base_version, vis_epoch, vis_labels, elements, dirty
                    from diagram_live_state
                    where series_id = %s
                    for update
                    """,
                    (series_id,),
                ).fetchone()
                if (
                    lr
                    and bool(lr["dirty"])
                    and lr["base_artifact_id"] == true_latest["artifact_id"]
                    and int(lr["base_version"]) == int(true_latest["version"])
                ):
                    live_readable = label_set_readable(lr["vis_labels"], permitted) and (
                        space["kind"] != "private" or (min_ep <= int(lr["vis_epoch"]) <= int(task["epoch"]))
                    )
                    if not live_readable:
                        raise _conflict_409_opaque()
                    if isinstance(lr["elements"], list):
                        parent_doc = {**parent_doc, "elements": lr["elements"]}
                    extra_live_labels = list(lr["vis_labels"] or [])
                    live_vis_epoch = int(lr["vis_epoch"])
                    if extra_live_labels:
                        log_reads(
                            conn,
                            task,
                            "artifacts",
                            [
                                (
                                    f"{true_latest['artifact_id']}:live",
                                    extra_live_labels,
                                    {
                                        "kind": DIAGRAM_KIND,
                                        "artifact_id": true_latest["artifact_id"],
                                        "op": "merge_live",
                                    },
                                )
                            ],
                        )

            try:
                doc = patching.apply_patch(
                    parent_doc,
                    title=body.title,
                    description=body.description,
                    add_nodes=body.add_nodes,
                    update_nodes=body.update_nodes,
                    remove_ids=body.remove_ids,
                    add_edges=body.add_edges,
                    update_edges=body.update_edges,
                    replace_elements=body.elements,
                )
            except limits.DiagramProblems as exc:
                raise HTTPException(422, {"message": str(exc), "problems": exc.problems}) from exc

            _scan_diagram_dlp(conn, raw_input=raw_body, doc=doc, extra=(body.note,))
            base_lids = sorted(
                set(_task_taint_labels(conn, task, space))
                | set(true_latest["label_ids"] or [])
                | set(extra_live_labels)
            )
            lids = classify_and_check_room_content(
                conn,
                space=space,
                actor=None,
                texts=describing.dlp_scan_corpus(raw_input=raw_body, canonical_doc=doc, extra=(body.note,)),
                existing_label_ids=base_lids,
                epoch=int(task["epoch"]),
                enforce_actor=False,
                enforce_epoch=True,
                enforce_epoch_on_existing=False,
                include_space_admission=False,
            )
            ep_after = epoch_info(conn, space["space_id"], int(task["epoch"]))
            permitted_after = set(ep_after["permitted_label_ids"]) if ep_after else set()
            if not label_set_readable(lids, permitted_after):
                raise HTTPException(403, "task labels exceed current room epoch")
            upd_epoch = (
                min(
                    int(task["epoch"]),
                    int(true_latest["epoch"]),
                    *([] if live_vis_epoch is None else [live_vis_epoch]),
                )
                if space["kind"] == "private"
                else int(task["epoch"])
            )
            eff_epoch, lids, root_id = effective_thread_visibility(
                conn, space, epoch=upd_epoch, label_ids=lids, task=task
            )

            art = _insert_diagram_version(
                conn,
                space=space,
                epoch=eff_epoch,
                doc=doc,
                label_ids=lids,
                actor_id=task["requested_by"],
                actor_name=f"Agent ({task['agent_role']})",
                task_id=task_id,
                author_role=task["agent_role"],
                parent=true_latest,
                save_note=body.note,
                thread_root_id=root_id,
                replace_scene=body.elements is not None,
                series_locked=True,
            )
            sem = describing.summarize_semantic(doc)
            return {
                "diagram_id": art["artifact_id"],
                "artifact_id": art["artifact_id"],
                "series_id": art["series_id"],
                "version": int(art["version"]),
                "parent_diagram_id": true_latest["artifact_id"],
                "title": doc["title"],
                "url": f"/diagrams/{art['artifact_id']}",
                "summary": sem,
                "label_ids": lids,
            }
