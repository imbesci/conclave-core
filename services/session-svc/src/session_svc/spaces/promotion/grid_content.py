from __future__ import annotations

import json

from conclave_labels import label_set_readable
from conclave_service import new_id

from session_svc.governance.content_guard.normalizing import extract_text_values
from session_svc.live.hub.live_hub import hub
from session_svc.spaces.promotion.collecting import _collect_artifact_data
from session_svc.spaces.promotion.schemas import _raise_promote_blocked


def _collect_grid_content(
    conn,
    space_id: str,
    mine,
    combined_labels: set[int],
    combined_texts: list[str],
    combined_mips: list[str],
    reader,
    cols,
    rows,
    cells,
):
    row_arts: list[dict] = []
    for c in cols:
        if int(c["epoch"]) < reader.floor or not label_set_readable(c["label_ids"], mine):
            _raise_promote_blocked()
        combined_labels |= set(c["label_ids"] or [])
        combined_texts.extend(
            [
                str(c.get("title") or ""),
                str(c.get("question") or ""),
                str(c.get("guidance") or ""),
                *extract_text_values(c.get("options")),
                *extract_text_values(c.get("flag_rule")),
            ]
        )
    for r in rows:
        if int(r["epoch"]) < reader.floor or not label_set_readable(r["label_ids"], mine):
            _raise_promote_blocked()
        combined_labels |= set(r["label_ids"] or [])
        art = conn.execute(
            "select * from artifact where artifact_id = %s and deleted_at is null for update",
            (r["artifact_id"],),
        ).fetchone()
        if not art or int(art["epoch"]) < reader.floor or not label_set_readable(art["label_ids"], mine):
            _raise_promote_blocked()
        locked_art, a_labels, a_texts, a_mips, _live = _collect_artifact_data(
            conn, dict(art), space_id=space_id, lock=False, check_screened=True
        )
        combined_labels |= a_labels
        combined_texts.extend(a_texts)
        combined_mips.extend(a_mips)
        row_arts.append(locked_art)
    active_ans_ids = {aid for ce in cells for aid in (ce.get("answer_id"), ce.get("correction_id")) if aid}
    answers_by_id: dict[str, dict] = {}
    if active_ans_ids:
        ans_rows = conn.execute(
            "select * from grid_answer where answer_id = any(%s)", (sorted(active_ans_ids),)
        ).fetchall()
        for a in ans_rows:
            if int(a["epoch"]) < reader.floor or not label_set_readable(a["label_ids"], mine):
                _raise_promote_blocked()
            combined_labels |= set(a["label_ids"] or [])
            combined_texts.extend(
                [
                    str(a.get("display") or ""),
                    str(a.get("reason") or ""),
                    str(a.get("question") or ""),
                    str(a.get("stated") or ""),
                    *extract_text_values(a.get("value")),
                    *extract_text_values(a.get("reasons")),
                ]
            )
            combined_texts.extend(extract_text_values(a.get("evidence")))
            answers_by_id[a["answer_id"]] = a
    for ce in cells:
        combined_labels |= set(ce["label_ids"] or [])
    return combined_labels, row_arts, answers_by_id


def _copy_grid(
    conn,
    space_id: str,
    cur_ep,
    promoted_ids: list[str],
    final_labels: list[int],
    grid,
    cells,
    answers_by_id: dict[str, dict],
) -> None:
    conn.execute(
        """update grid
                  set epoch = greatest(epoch, %s),
                      label_ids = array(select distinct unnest(label_ids || %s::int[]) order by 1),
                      updated_at = now()
                where grid_id = %s""",
        (cur_ep, final_labels, grid["grid_id"]),
    )
    conn.execute(
        """update grid_column
                  set epoch = greatest(epoch, %s),
                      label_ids = array(select distinct unnest(label_ids || %s::int[]) order by 1),
                      updated_at = now()
                where grid_id = %s""",
        (cur_ep, final_labels, grid["grid_id"]),
    )
    conn.execute(
        """update grid_row
                  set epoch = greatest(epoch, %s),
                      label_ids = array(select distinct unnest(label_ids || %s::int[]) order by 1),
                      changed_txid = pg_current_xact_id()
                where grid_id = %s""",
        (cur_ep, final_labels, grid["grid_id"]),
    )
    new_ans_id_map: dict[str, str] = {}
    for old_id, a in answers_by_id.items():
        if int(a["epoch"]) >= cur_ep:
            new_ans_id_map[old_id] = old_id
            continue
        promoted_ans_id = new_id("gan")
        ans_labels = sorted(set(a["label_ids"] or []) | set(final_labels))
        conn.execute(
            """insert into grid_answer (
                     answer_id, grid_id, row_id, column_id, space_id, epoch, label_ids, attempt, kind,
                     question, stated, value, display, confidence, reasons, agent_flag, check_flag,
                     evidence, created_by, reason, task_id, created_at, promoted_from
                   ) values (
                     %s, %s, %s, %s, %s, %s, %s, %s, %s,
                     %s, %s, %s, %s, %s, %s, %s, %s,
                     %s, %s, %s, %s, %s, %s
                   )""",
            (
                promoted_ans_id,
                a["grid_id"],
                a["row_id"],
                a["column_id"],
                a["space_id"],
                cur_ep,
                ans_labels,
                a["attempt"],
                a["kind"],
                a["question"],
                a["stated"],
                json.dumps(a["value"]) if a["value"] is not None else None,
                a["display"],
                a["confidence"],
                a["reasons"] or [],
                a["agent_flag"],
                a["check_flag"],
                json.dumps(a["evidence"] or []),
                a["created_by"],
                a["reason"],
                a["task_id"],
                a["created_at"],
                old_id,
            ),
        )
        new_ans_id_map[old_id] = promoted_ans_id
    for ce in cells:
        next_ans = new_ans_id_map.get(ce["answer_id"], ce["answer_id"]) if ce.get("answer_id") else None
        next_corr = (
            new_ans_id_map.get(ce["correction_id"], ce["correction_id"]) if ce.get("correction_id") else None
        )
        conn.execute(
            """update grid_cell
                      set epoch = greatest(epoch, %s),
                          label_ids = array(select distinct unnest(label_ids || %s::int[]) order by 1),
                          answer_id = %s,
                          correction_id = %s,
                          changed_txid = pg_current_xact_id()
                    where row_id = %s and column_id = %s""",
            (cur_ep, final_labels, next_ans, next_corr, ce["row_id"], ce["column_id"]),
        )
    promoted_ids.append(grid["grid_id"])
    hub.publish_space_event(
        space_id, "grid", epoch=cur_ep, vis_epoch=cur_ep, vis_labels=final_labels, conn=conn
    )
