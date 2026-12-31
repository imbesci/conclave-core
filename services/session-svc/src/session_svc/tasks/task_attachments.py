from __future__ import annotations

import json

from conclave_labels import Label, label_set_readable
from conclave_policy import intern_label
from fastapi import HTTPException

from session_svc.spaces.epochs import epoch_info
from session_svc.spaces.membership.lookups import _space

MAX_ATTACHED_ARTIFACTS = 50


def _attach_files(
    conn, space_id: str | None, epoch, root, task_id, extra_taint_lids, valid_source_aids
) -> None:
    from session_svc.files.uploads.room_files import _room_file_min_epoch

    sp_row = _space(conn, space_id, for_update=False)
    ep_row = epoch_info(conn, space_id, int(epoch))
    if not ep_row:
        raise HTTPException(409, "space epoch unavailable")
    permitted = set(ep_row["permitted_label_ids"])
    min_ep = _room_file_min_epoch(conn, sp_row)
    if extra_taint_lids and not label_set_readable(extra_taint_lids, permitted):
        raise HTTPException(403, "preflight source labels exceed current room epoch")
    seen_aids: set[str] = set()
    stamped_extra = False
    for aid in valid_source_aids:
        if aid in seen_aids:
            continue
        seen_aids.add(aid)
        art = conn.execute(
            "select * from artifact where artifact_id = %s and space_id = %s and deleted_at is null",
            (aid, space_id),
        ).fetchone()
        if not art:
            raise HTTPException(404, "unknown source artifact")
        if sp_row["kind"] == "private" and art["epoch"] < min_ep:
            raise HTTPException(
                403,
                "cannot reference an artifact created before newer room members joined",
            )
        if not label_set_readable(art["label_ids"], permitted):
            raise HTTPException(403, "source artifact labels exceed current room epoch")
        taint_lids = set(art["label_ids"] or [])
        if not stamped_extra and extra_taint_lids:
            taint_lids |= set(extra_taint_lids)
            stamped_extra = True
        if art.get("kind") == "diagram" and art.get("series_id"):
            lr = conn.execute(
                """
                    select base_artifact_id, base_version, vis_epoch, vis_labels, dirty
                    from diagram_live_state
                    where series_id = %s
                    """,
                (art["series_id"],),
            ).fetchone()
            if (
                lr
                and bool(lr["dirty"])
                and lr["base_artifact_id"] == art["artifact_id"]
                and int(lr["base_version"]) == int(art["version"])
                and label_set_readable(lr["vis_labels"], permitted)
                and (sp_row["kind"] != "private" or min_ep <= int(lr["vis_epoch"]) <= int(epoch))
            ):
                taint_lids |= set(lr["vis_labels"] or [])
        cmt_rows = conn.execute(
            """
                select c.label_ids, pa.label_ids as parent_label_ids
                from artifact_comment c
                join artifact pa on pa.artifact_id = c.artifact_id
                where c.space_id = %s and c.series_id = %s
                  and c.epoch >= %s and pa.epoch >= %s
                """,
            (space_id, art["series_id"], min_ep, min_ep),
        ).fetchall()
        for cr in cmt_rows:
            if label_set_readable(cr["label_ids"], permitted) and label_set_readable(
                cr["parent_label_ids"], permitted
            ):
                taint_lids |= set(cr["label_ids"] or [])
                taint_lids |= set(cr["parent_label_ids"] or [])
        if not taint_lids:
            taint_lids.add(int(intern_label(conn, Label.of([], []))))
        for idx, lid in enumerate(sorted(taint_lids)):
            conn.execute(
                """
                    insert into read_log (task_id, root_task_id, label_id, server, object_ref, evidence)
                    values (%s, %s, %s, 'artifacts', %s, %s)
                    """,
                (
                    task_id,
                    root or task_id,
                    int(lid),
                    aid,
                    json.dumps({"kind": "artifact", "title": art.get("title") or art["name"]})
                    if idx == 0
                    else "{}",
                ),
            )
