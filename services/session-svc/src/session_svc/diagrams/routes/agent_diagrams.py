from __future__ import annotations

import json
from typing import Any

from conclave_db import Database
from conclave_labels import label_set_readable
from fastapi import APIRouter, HTTPException

from session_svc.access.viewer_access.threads import effective_thread_visibility
from session_svc.diagrams.access import DIAGRAM_KIND, AgentsOrCoreCaller, _scan_diagram_dlp
from session_svc.diagrams.live_state import _read_live_state_readonly
from session_svc.diagrams.model import compiling, describing, limits, validation
from session_svc.diagrams.schemas import AgentDiagramCreateIn
from session_svc.diagrams.versions import _insert_diagram_version, _require_active_task, _resolve_agent_series
from session_svc.documents.artifacts.content_validation import _task_taint_labels
from session_svc.documents.comments_router import comment_labels, load_comments
from session_svc.documents.comments_router import for_agent as comments_for_agent
from session_svc.files.room_files import log_reads
from session_svc.governance.content_guard.checking import classify_and_check_room_content
from session_svc.spaces.epochs import epoch_info


def add_agent_diagrams_routes(router: APIRouter, db: Database) -> None:
    @router.get("/v1/tasks/{task_id}/diagrams")
    def agent_list_diagrams(task_id: str, q: str | None = None, _=AgentsOrCoreCaller) -> dict[str, Any]:
        """Agent tool `diagrams.list`: list visible diagrams in the task's room and record read taint (M1)."""
        validation.validate_diagram_payload(task_id, q)
        needle = (q or "").strip().casefold()
        with db.tx() as conn:
            task, space, min_ep, permitted = _require_active_task(conn, task_id, "diagrams.list")
            rows = conn.execute(
                """
                select artifact_id, series_id, version, title, epoch, meta, label_ids, created_at
                from artifact
                where space_id = %s and kind = %s and epoch >= %s
                order by series_id, version desc, created_at desc
                """,
                (space["space_id"], DIAGRAM_KIND, min_ep if space["kind"] == "private" else 0),
            ).fetchall()
            latest: dict[str, dict[str, Any]] = {}
            for r in rows:
                if space["kind"] == "private" and r["epoch"] > task["epoch"]:
                    continue
                if not label_set_readable(r["label_ids"], permitted):
                    continue
                sid = r["series_id"]
                if sid not in latest:
                    latest[sid] = dict(r)
            matched_rows: list[dict[str, Any]] = []
            for r in latest.values():
                meta = r["meta"] if isinstance(r["meta"], dict) else {}
                title = r["title"] or ""
                desc = str(meta.get("description") or "")
                if needle and needle not in title.casefold() and needle not in desc.casefold():
                    continue
                matched_rows.append(r)
            matched_rows.sort(
                key=lambda x: (
                    x["created_at"].isoformat()
                    if hasattr(x["created_at"], "isoformat")
                    else str(x["created_at"])
                ),
                reverse=True,
            )
            capped = matched_rows[:50]

            if capped:
                log_reads(
                    conn,
                    task,
                    "artifacts",
                    [
                        (
                            r["artifact_id"],
                            list(r["label_ids"] or []),
                            {
                                "kind": DIAGRAM_KIND,
                                "artifact_id": r["artifact_id"],
                                "title": r["title"],
                                "op": "list",
                            },
                        )
                        for r in capped
                    ],
                )
            all_lids = sorted({lid for r in capped for lid in (r["label_ids"] or [])})

            items: list[dict[str, Any]] = []
            for r in capped:
                meta = r["meta"] if isinstance(r["meta"], dict) else {}
                items.append(
                    {
                        "diagram_id": r["artifact_id"],
                        "series_id": r["series_id"],
                        "version": int(r["version"]),
                        "title": r["title"] or "",
                        "description": str(meta.get("description") or ""),
                        "node_count": int(meta.get("node_count") or 0),
                        "edge_count": int(meta.get("edge_count") or 0),
                        "url": f"/diagrams/{r['artifact_id']}",
                        "created_at": (
                            r["created_at"].isoformat()
                            if hasattr(r["created_at"], "isoformat")
                            else str(r["created_at"])
                        ),
                    }
                )
            return {"diagrams": items, "count": len(matched_rows), "label_ids": all_lids}

    @router.post("/v1/tasks/{task_id}/diagrams", status_code=201)
    def agent_create_diagram(
        task_id: str, body: AgentDiagramCreateIn, _=AgentsOrCoreCaller
    ) -> dict[str, Any]:
        """Agent tool `diagrams.create`: compile semantic nodes/edges into Excalidraw v2 and store v1."""
        raw_body = body.model_dump()
        validation.validate_diagram_payload(task_id, raw_body)
        with db.tx() as conn:
            task, space, _min_ep, _permitted = _require_active_task(conn, task_id, "diagrams.create")
            try:
                doc = compiling.compile_semantic_spec(
                    title=body.title,
                    description=body.description,
                    nodes=body.nodes,
                    edges=body.edges,
                    raw_elements=body.elements,
                    layout=body.layout,
                )
            except limits.DiagramProblems as exc:
                raise HTTPException(422, {"message": str(exc), "problems": exc.problems}) from exc
            _scan_diagram_dlp(conn, raw_input=raw_body, doc=doc, extra=(body.note,))
            base_lids = sorted(set(_task_taint_labels(conn, task, space)))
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
            eff_epoch, lids, root_id = effective_thread_visibility(
                conn, space, epoch=int(task["epoch"]), label_ids=lids, task=task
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
                save_note=body.note,
                thread_root_id=root_id,
            )
            sem = describing.summarize_semantic(doc)
            return {
                "diagram_id": art["artifact_id"],
                "artifact_id": art["artifact_id"],
                "series_id": art["series_id"],
                "version": int(art["version"]),
                "title": doc["title"],
                "url": f"/diagrams/{art['artifact_id']}",
                "summary": sem,
                "label_ids": lids,
            }

    @router.get("/v1/tasks/{task_id}/diagrams/{diagram_id}")
    def agent_read_diagram(
        task_id: str,
        diagram_id: str,
        include_raw: bool = False,
        _=AgentsOrCoreCaller,
    ) -> dict[str, Any]:
        """Agent tool `diagrams.read`: read latest readable version in series (plus shared PG live edits) & record taint."""
        validation.validate_diagram_payload(task_id, diagram_id)
        with db.tx() as conn:
            task, space, min_ep, permitted = _require_active_task(conn, task_id, "diagrams.read")
            series_id, true_latest, art = _resolve_agent_series(
                conn, diagram_id, space, task, min_ep, permitted
            )
            assert art is not None

            full_row = conn.execute(
                "select inline_content from artifact where artifact_id = %s",
                (art["artifact_id"],),
            ).fetchone()
            doc = json.loads(full_row["inline_content"])

            read_lids: set[int] = set(art["label_ids"] or [])
            has_live_edits = False
            if art["artifact_id"] == true_latest["artifact_id"]:
                live_state = _read_live_state_readonly(conn, true_latest)
                live_readable = (
                    live_state["dirty"]
                    and int(live_state["base_version"]) == int(art["version"])
                    and label_set_readable(live_state["vis_labels"], permitted)
                    and (
                        space["kind"] != "private"
                        or (min_ep <= int(live_state["vis_epoch"]) <= int(task["epoch"]))
                    )
                )
                if live_readable:
                    doc = {**doc, "elements": live_state["elements"]}
                    has_live_edits = True
                    read_lids.update(live_state["vis_labels"])

            log_reads(
                conn,
                task,
                "artifacts",
                [
                    (
                        art["artifact_id"],
                        sorted(read_lids),
                        {"kind": DIAGRAM_KIND, "artifact_id": art["artifact_id"], "title": art["title"]},
                    )
                ],
            )
            sem = describing.summarize_semantic(doc)
            raw_comments = load_comments(
                conn,
                space["space_id"],
                [series_id],
                min_epoch=min_ep if space["kind"] == "private" else 0,
                readers=[permitted],
                open_only=True,
                limit=25,
            )
            cmt_lids = sorted(comment_labels(raw_comments))
            if cmt_lids:
                log_reads(
                    conn,
                    task,
                    "artifacts",
                    [
                        (
                            f"{art['artifact_id']}:comments",
                            cmt_lids,
                            {"kind": "diagram_comments", "artifact_id": art["artifact_id"]},
                        )
                    ],
                )
            open_cmts = [comments_for_agent(c) for c in raw_comments]
            all_lids = sorted(read_lids | set(cmt_lids))
            out: dict[str, Any] = {
                "diagram_id": art["artifact_id"],
                "artifact_id": art["artifact_id"],
                "series_id": series_id,
                "version": int(art["version"]),
                "title": doc.get("title") or art["title"] or "",
                "description": doc.get("description") or "",
                "url": f"/diagrams/{art['artifact_id']}",
                "has_unsaved_live_edits": has_live_edits,
                "summary": sem,
                "open_comments": open_cmts,
                "label_ids": all_lids,
            }
            if include_raw:
                out["elements"] = doc.get("elements") or []
            return out
