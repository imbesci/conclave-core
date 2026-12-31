from __future__ import annotations

import json
from collections.abc import Iterable
from functools import partial

from conclave_labels import label_set_readable
from fastapi import HTTPException

from session_svc.governance.content_guard.admission import space_admission_labels
from session_svc.governance.content_guard.checking import classify_and_check_room_content
from session_svc.governance.content_guard.normalizing import NEUTRAL_RESTRICTED_MSG, normalized_text_sha256
from session_svc.spaces.epochs import epoch_info


def _find_same_content(conn, text_hash, peek):
    cand_rows = conn.execute(
        """select artifact_id from artifact
           where artifact_id = %s
              or (space_id = %s and %s::text is not null and series_id = %s)
              or (%s::text is not null and content_sha256 <> '' and content_sha256 = %s)
              or (%s::text is not null and text_sha256 is not null and text_sha256 = %s)
              or (%s::text is not null and uri <> '' and uri = %s)""",
        (
            peek["artifact_id"],
            peek["space_id"],
            peek.get("series_id"),
            peek.get("series_id"),
            peek.get("content_sha256"),
            peek.get("content_sha256"),
            text_hash or peek.get("text_sha256"),
            text_hash or peek.get("text_sha256"),
            peek.get("uri"),
            peek.get("uri"),
        ),
    ).fetchall()
    return cand_rows


def _propagate_labels(
    conn,
    compute_text_hash: bool,
    locked_by_id,
    locked_art,
    existing,
    text_only,
    meta_only,
    content_only,
    updated,
    ep_permitted,
    added_to_self,
    _propagate_to_artifacts,
) -> tuple[list[int], bool, bool]:
    my_aid = locked_art["artifact_id"]
    my_sp = locked_art["space_id"]
    my_series = locked_art.get("series_id")
    my_sha = locked_art.get("content_sha256") or ""
    my_uri = locked_art.get("uri") or ""
    same_file_ids = [
        aid
        for aid, r in locked_by_id.items()
        if aid == my_aid
        or (r["space_id"] == my_sp and my_series is not None and r.get("series_id") == my_series)
        or (my_sha and (r.get("content_sha256") or "") == my_sha)
        or (my_uri and (r.get("uri") or "") == my_uri)
    ]
    all_related_ids = sorted(locked_by_id)

    propagated_labels: set[int] = set()
    inherited_only = sorted(set(added_to_self) - set(content_only))
    if inherited_only:
        _propagate_to_artifacts([my_aid], inherited_only)
        propagated_labels.update(inherited_only)

    if text_only:
        if compute_text_hash:
            text_targets = [
                aid
                for aid in all_related_ids
                if aid == my_aid
                and (set(text_only) - set(existing))
                or (
                    aid != my_aid
                    and not (set(text_only) <= {int(x) for x in (locked_by_id[aid].get("label_ids") or [])})
                )
            ]
        else:
            text_targets = all_related_ids if (set(text_only) - set(existing)) else []
        if text_targets:
            _propagate_to_artifacts(text_targets, text_only)
            propagated_labels.update(text_only)

    if meta_only:
        meta_targets = [
            aid
            for aid in same_file_ids
            if aid == my_aid
            and (set(meta_only) - set(existing))
            or (
                aid != my_aid
                and not (set(meta_only) <= {int(x) for x in (locked_by_id[aid].get("label_ids") or [])})
            )
        ]
        if meta_targets:
            _propagate_to_artifacts(meta_targets, meta_only)
            propagated_labels.update(meta_only)

    if not propagated_labels and not added_to_self:
        return updated, False, ep_permitted

    conn.execute(
        """insert into audit_event (stream, record_id, op, record)
           values ('content_guard', %s, 'reclassify', %s)""",
        (
            locked_art["artifact_id"],
            json.dumps(
                {
                    "artifact_id": locked_art["artifact_id"],
                    "space_id": locked_art["space_id"],
                    "epoch": int(locked_art["epoch"]),
                    "added_label_ids": sorted(propagated_labels | set(added_to_self)),
                    "label_ids": updated,
                    "epoch_permitted": ep_permitted,
                }
            ),
        ),
    )
    return updated, bool(added_to_self or propagated_labels), ep_permitted


def _settle_epoch_and_audience(
    conn, mark_ready_if_permitted: bool, text_hash, locked_by_id, locked_art, space, existing, updated_set
):
    if text_hash:
        prior_hash_rows = [
            r
            for aid, r in locked_by_id.items()
            if aid != locked_art["artifact_id"] and r.get("text_sha256") == text_hash
        ]
        for r in prior_hash_rows:
            pm = r["meta"] if isinstance(r["meta"], dict) else {}
            if pm.get("no_reshare") or pm.get("released"):
                raise HTTPException(403, NEUTRAL_RESTRICTED_MSG)
            updated_set |= {int(x) for x in (r["label_ids"] or [])}

    updated = sorted(updated_set)
    ep = epoch_info(conn, locked_art["space_id"], int(locked_art["epoch"]))
    own_div_adm = set(space_admission_labels(conn, space)) if space.get("kind") == "division" else set()
    ep_permitted = bool(
        ep and label_set_readable(sorted(updated_set - own_div_adm), set(ep["permitted_label_ids"]))
    )

    added_to_self = sorted(updated_set - set(existing))
    next_state = (
        "ready"
        if (mark_ready_if_permitted and ep_permitted)
        else ("failed" if not ep_permitted else locked_art.get("classification_state") or "ready")
    )
    conn.execute(
        """update artifact
              set label_ids = array(select distinct unnest(label_ids || %s::int[]) order by 1),
                  classification_state = %s,
                  text_sha256 = coalesce(%s, text_sha256)
            where artifact_id = %s""",
        (updated, next_state, text_hash, locked_art["artifact_id"]),
    )
    return updated, ep_permitted, added_to_self


def _relabel_dependents(
    labels_to_add: list[int], conn, locked_art, ordered_ids, touched_msg_ids: set[str]
) -> bool:
    conn.execute(
        """update artifact_comment
                  set label_ids = array(select distinct unnest(label_ids || %s::int[]) order by 1)
                where artifact_id = any(%s)""",
        (labels_to_add, ordered_ids),
    )
    conn.execute(
        """update grid_row
                  set label_ids = array(select distinct unnest(label_ids || %s::int[]) order by 1)
                where artifact_id = any(%s)""",
        (labels_to_add, ordered_ids),
    )
    conn.execute(
        """update grid_cell c
                  set label_ids = array(select distinct unnest(c.label_ids || %s::int[]) order by 1)
                 from grid_row r
                where c.row_id = r.row_id and r.artifact_id = any(%s)""",
        (labels_to_add, ordered_ids),
    )
    conn.execute("select set_config('conclave.system_memory_op', '1', true)")
    if touched_msg_ids:
        conn.execute(
            """update memory
                      set label_ids = array(select distinct unnest(label_ids || %s::int[]) order by 1),
                          shared_room_opt_in = false
                    where source_message_id = any(%s)
                       or memory_id in (select memory_id from memory_evidence where message_id = any(%s))""",
            (labels_to_add, sorted(touched_msg_ids), sorted(touched_msg_ids)),
        )
    conn.execute(
        """update memory
                  set label_ids = array(select distinct unnest(label_ids || %s::int[]) order by 1),
                      shared_room_opt_in = false
                where memory_id in (select memory_id from memory_evidence where artifact_id = any(%s))""",
        (labels_to_add, ordered_ids),
    )
    reader_tasks = conn.execute(
        """select distinct t.task_id, t.root_task_id, t.space_id, t.epoch, t.status
               from read_log rl join task t on t.task_id = rl.task_id
               where rl.object_ref = any(%s)
                  or rl.evidence ->> 'artifact_id' = any(%s)""",
        (ordered_ids, ordered_ids),
    ).fetchall()
    for t in reader_tasks:
        for lid in labels_to_add:
            conn.execute(
                """insert into read_log (task_id, root_task_id, label_id, server, object_ref, evidence)
                       values (%s, %s, %s, 'room_files', %s, %s)""",
                (
                    t["task_id"],
                    t["root_task_id"],
                    lid,
                    locked_art["artifact_id"],
                    json.dumps({"reclassified": True, "artifact_id": locked_art["artifact_id"]}),
                ),
            )
        relabelled_msgs = conn.execute(
            """update message
                      set label_ids = array(select distinct unnest(label_ids || %s::int[]) order by 1)
                    where task_id = %s
                    returning message_id""",
            (labels_to_add, t["task_id"]),
        ).fetchall()
        relabelled_msg_ids = [r["message_id"] for r in relabelled_msgs]
        conn.execute("select set_config('conclave.system_memory_op', '1', true)")
        conn.execute(
            """update memory
                      set label_ids = array(select distinct unnest(label_ids || %s::int[]) order by 1),
                          shared_room_opt_in = false
                    where task_id = %s
                       or source_message_id = any(%s)
                       or memory_id in (
                            select memory_id from memory_evidence
                            where task_id = %s or message_id = any(%s)
                          )""",
            (labels_to_add, t["task_id"], relabelled_msg_ids, t["task_id"], relabelled_msg_ids),
        )
        if t["status"] == "running":
            t_ep = epoch_info(conn, t["space_id"], int(t["epoch"]))
            if not (t_ep and label_set_readable(labels_to_add, set(t_ep["permitted_label_ids"]))):
                conn.execute(
                    "update task set status = 'cancelled', ended_at = now() where root_task_id = %s and status = 'running'",
                    (t["root_task_id"],),
                )
    return True


def _propagate_to_artifacts(
    conn, locked_by_id, locked_art, target_ids: list[str], labels_to_add: list[int]
) -> bool:
    """Monotonically stamp ``labels_to_add`` onto ``target_ids``, their room derivatives, reader tasks, and delivered answers."""
    if not target_ids or not labels_to_add:
        return False
    ordered_ids = sorted(set(target_ids))
    conn.execute(
        """update artifact
                  set label_ids = array(select distinct unnest(label_ids || %s::int[]) order by 1)
                where artifact_id = any(%s)""",
        (labels_to_add, ordered_ids),
    )
    touched_msg_ids: set[str] = set()
    for aid in ordered_ids:
        row_a = locked_by_id.get(aid)
        if not row_a:
            continue
        m_rows = conn.execute(
            """update message
                      set label_ids = array(select distinct unnest(label_ids || %s::int[]) order by 1)
                    where space_id = %s and body -> 'attachments' @> %s::jsonb
                    returning message_id""",
            (labels_to_add, row_a["space_id"], json.dumps([{"artifact_id": aid}])),
        ).fetchall()
        touched_msg_ids.update(r["message_id"] for r in m_rows)
    return _relabel_dependents(labels_to_add, conn, locked_art, ordered_ids, touched_msg_ids)


def reclassify_artifact_content(
    conn,
    art: dict,
    *,
    texts: Iterable[str] = (),
    extra_scan_texts: Iterable[str] = (),
    sensitivity_labels: Iterable[str] = (),
    mark_ready_if_permitted: bool = True,
    compute_text_hash: bool = True,
) -> tuple[list[int], bool, bool]:
    """Lock artifact, monotonically add newly discovered restricted labels, and propagate across all derivatives (P2-H6, P1-H3).

    Returns ``(updated_label_ids, labels_changed, epoch_permitted)``.
    Raises HTTPException(403) if an unmapped sensitivity label is found.
    """
    text_list = list(texts)
    extra_list = list(extra_scan_texts)
    text_hash = normalized_text_sha256(text_list) if compute_text_hash else None
    peek = conn.execute(
        "select artifact_id, space_id, series_id, content_sha256, text_sha256, uri from artifact where artifact_id = %s",
        (art["artifact_id"],),
    ).fetchone()
    if not peek:
        return sorted(art.get("label_ids") or []), False, False
    cand_rows = _find_same_content(conn, text_hash, peek)
    cand_ids = sorted({r["artifact_id"] for r in cand_rows} | {peek["artifact_id"]})
    locked_rows = conn.execute(
        "select * from artifact where artifact_id = any(%s) order by artifact_id for update",
        (cand_ids,),
    ).fetchall()
    locked_by_id = {r["artifact_id"]: r for r in locked_rows}
    locked_art = locked_by_id.get(art["artifact_id"])
    if not locked_art:
        return sorted(art.get("label_ids") or []), False, False
    space = conn.execute("select * from space where space_id = %s", (locked_art["space_id"],)).fetchone()
    if not space:
        return sorted(locked_art.get("label_ids") or []), False, False
    existing = sorted({int(x) for x in (locked_art.get("label_ids") or [])})
    text_only = classify_and_check_room_content(
        conn,
        space=space,
        actor=None,
        texts=text_list,
        sensitivity_labels=(),
        existing_label_ids=(),
        enforce_actor=False,
        enforce_epoch=False,
        include_space_admission=False,
    )
    meta_only_raw = (
        classify_and_check_room_content(
            conn,
            space=space,
            actor=None,
            texts=extra_list,
            sensitivity_labels=sensitivity_labels,
            existing_label_ids=(),
            enforce_actor=False,
            enforce_epoch=False,
            include_space_admission=False,
        )
        if (extra_list or sensitivity_labels)
        else []
    )
    meta_only = sorted(set(meta_only_raw) - set(text_only))
    content_only = sorted(set(text_only) | set(meta_only))
    updated_set = set(existing) | set(content_only)

    updated, ep_permitted, added_to_self = _settle_epoch_and_audience(
        conn, mark_ready_if_permitted, text_hash, locked_by_id, locked_art, space, existing, updated_set
    )

    return _propagate_labels(
        conn,
        compute_text_hash,
        locked_by_id,
        locked_art,
        existing,
        text_only,
        meta_only,
        content_only,
        updated,
        ep_permitted,
        added_to_self,
        partial(_propagate_to_artifacts, conn, locked_by_id, locked_art),
    )
