from __future__ import annotations

import json

import psycopg
from conclave_db import Database
from conclave_service import EdgeOrCoreCaller, new_id
from fastapi import APIRouter, HTTPException

from session_svc.files.text.schemas import AppendIn, ClaimIn, FailIn, FinishIn
from session_svc.files.text.storage import (
    MAX_ATTEMPTS,
    MAX_SECTIONS,
    STALE_SECONDS,
    _announce,
    _clean,
    _insert_sections,
)
from session_svc.governance.content_guard.normalizing import chunk_texts_for_hash
from session_svc.governance.content_guard.reclassifying import reclassify_artifact_content
from session_svc.live.hub.live_hub import hub


def add_reading_jobs_routes(router: APIRouter, db: Database) -> None:
    @router.post("/v1/file-text/claim")
    def claim_file(body: ClaimIn, _=EdgeOrCoreCaller) -> dict:
        """The next file to read, or ``{"file": null}``. Rooms take turns, so one huge upload doesn't hold up the rest."""
        with db.tx() as conn:
            for lost in conn.execute(
                """update file_text f set state = 'failed', claim = null, finished_at = now(),
                          sections = 0, pages_read = 0,
                          error = 'Reading this file kept stopping part-way. It may be damaged or too complex.'
                   from artifact a
                   where a.artifact_id = f.artifact_id and f.state = 'reading' and f.attempts >= %s
                     and f.claimed_at < now() - make_interval(secs => %s)
                   returning a.artifact_id, a.space_id, a.epoch, a.label_ids, a.kind, a.uploaded_by""",
                (MAX_ATTEMPTS, STALE_SECONDS),
            ).fetchall():
                conn.execute("delete from space_file_chunk where artifact_id = %s", (lost["artifact_id"],))
                conn.execute(
                    "update artifact set classification_state = 'failed' where artifact_id = %s and classification_state <> 'ready'",
                    (lost["artifact_id"],),
                )
                _announce(conn, lost, "failed")
                hub.publish_space_event(
                    lost["space_id"],
                    "file_text",
                    epoch=lost["epoch"],
                    vis_epoch=lost["epoch"],
                    vis_labels=lost["label_ids"],
                    conn=conn,
                )
            row = conn.execute(
                """
                select f.artifact_id from file_text f
                where f.state = 'waiting'
                   or (f.state = 'reading' and f.claimed_at < now() - make_interval(secs => %s))
                order by f.later,
                         (select count(*) from file_text b where b.space_id = f.space_id and b.state = 'reading'),
                         f.created_at
                limit 1 for update of f skip locked
                """,
                (STALE_SECONDS,),
            ).fetchone()
            if not row:
                return {"file": None}
            claim = new_id("rdc")
            conn.execute(
                """update file_text set state = 'reading', claim = %s, claimed_at = now(), attempts = attempts + 1,
                          sections = 0, pages_read = 0, error = '', notice = '' where artifact_id = %s""",
                (claim, row["artifact_id"]),
            )
            conn.execute("delete from space_file_chunk where artifact_id = %s", (row["artifact_id"],))
            conn.execute("delete from file_page_layout where artifact_id = %s", (row["artifact_id"],))
            art = conn.execute(
                "select artifact_id, space_id, epoch, label_ids, uri, name, kind, size_bytes, uploaded_by from artifact where artifact_id = %s",
                (row["artifact_id"],),
            ).fetchone()
            from session_svc.features.evaluation import is_feature_enabled, is_firm_feature_enabled

            if art.get("uploaded_by"):
                ocr_enabled = is_feature_enabled(
                    conn, "ocr_scans", art["uploaded_by"], space_id=art["space_id"]
                )
            else:
                ocr_enabled = is_firm_feature_enabled(conn, "ocr_scans")
            hub.publish_space_event(
                art["space_id"],
                "file_text",
                epoch=art["epoch"],
                vis_epoch=art["epoch"],
                vis_labels=art["label_ids"],
                conn=conn,
            )
            return {
                "file": {k: v for k, v in art.items() if k != "label_ids"}
                | {"claim": claim, "ocr_enabled": ocr_enabled}
            }

    def _claimed(conn, artifact_id: str, claim: str) -> tuple[dict, dict]:
        row = conn.execute(
            "select * from file_text where artifact_id = %s for update", (artifact_id,)
        ).fetchone()
        if not row or row["state"] != "reading" or row["claim"] != claim:
            raise HTTPException(409, "someone else is reading this file now")
        art = conn.execute("select * from artifact where artifact_id = %s", (artifact_id,)).fetchone()
        return row, art

    @router.post("/v1/file-text/{artifact_id}/sections")
    def append_sections(artifact_id: str, body: AppendIn, _=EdgeOrCoreCaller) -> dict:
        """Add the next batch. Sending the same batch twice adds it once. An empty batch just says "still reading"."""
        for _attempt in range(3):
            try:
                with db.tx() as conn:
                    row, art = _claimed(conn, artifact_id, body.claim)
                    if body.from_ord > row["sections"]:
                        raise HTTPException(409, "a batch is missing")
                    total = max(row["sections"], body.from_ord + len(body.sections))
                    if total > MAX_SECTIONS:
                        raise HTTPException(413, "too many sections")
                    _insert_sections(conn, art, [s.model_dump() for s in body.sections], start=body.from_ord)
                    if body.sections:
                        batch_texts = chunk_texts_for_hash(body.sections)
                        new_labels, changed, _ep_ok = reclassify_artifact_content(
                            conn,
                            art,
                            texts=batch_texts,
                            mark_ready_if_permitted=False,
                            compute_text_hash=False,
                        )
                        if changed:
                            art = {**dict(art), "label_ids": new_labels}
                            hub.publish_space_event(
                                art["space_id"],
                                "file_text",
                                epoch=art["epoch"],
                                vis_epoch=art["epoch"],
                                vis_labels=new_labels,
                                conn=conn,
                            )
                    for lay in body.layouts:
                        conn.execute(
                            """insert into file_page_layout (artifact_id, page, lines) values (%s, %s, %s)
                               on conflict (artifact_id, page) do update set lines = excluded.lines""",
                            (artifact_id, lay.page, json.dumps(lay.lines).replace("\\u0000", "")),
                        )
                    conn.execute(
                        "update file_text set sections = %s, pages_read = %s, claimed_at = now() where artifact_id = %s",
                        (total, max(row["pages_read"], body.pages_read), artifact_id),
                    )
                    return {"sections": total}
            except psycopg.errors.DeadlockDetected:
                if _attempt == 2:
                    raise
        raise HTTPException(500, "unexpected retry exhaustion")

    @router.post("/v1/file-text/{artifact_id}/finish")
    def finish_file(artifact_id: str, body: FinishIn, _=EdgeOrCoreCaller) -> dict:
        for _attempt in range(3):
            try:
                with db.tx() as conn:
                    row, art = _claimed(conn, artifact_id, body.claim)
                    meta_mips = body.meta.get("sensitivity_labels") if isinstance(body.meta, dict) else None
                    mip_list = (
                        [str(s) for s in meta_mips if isinstance(s, str)]
                        if isinstance(meta_mips, list)
                        else []
                    )
                    raw_sheets = body.meta.get("sheets") if isinstance(body.meta, dict) else None
                    sheet_names = (
                        [str(x) for x in raw_sheets if isinstance(x, str)]
                        if isinstance(raw_sheets, list)
                        else []
                    )
                    all_chunks = conn.execute(
                        "select heading, text from space_file_chunk where artifact_id = %s order by ord",
                        (artifact_id,),
                    ).fetchall()
                    all_texts = chunk_texts_for_hash(all_chunks)
                    state = "ready" if row["sections"] else "no_text"
                    incomplete_meta = bool(
                        isinstance(body.meta, dict)
                        and (
                            body.meta.get("no_text")
                            or body.meta.get("truncated")
                            or body.meta.get("unreadable_pages")
                        )
                    )
                    was_ready = (art.get("classification_state") or "") == "ready"
                    complete_read = state == "ready" and not incomplete_meta
                    try:
                        new_labels, changed, ep_permitted = reclassify_artifact_content(
                            conn,
                            art,
                            texts=all_texts,
                            extra_scan_texts=sheet_names,
                            sensitivity_labels=mip_list,
                            mark_ready_if_permitted=(complete_read or was_ready),
                        )
                        if changed:
                            art = {**dict(art), "label_ids": new_labels}
                        if not complete_read and ep_permitted and not was_ready:
                            conn.execute(
                                "update artifact set classification_state = 'failed' where artifact_id = %s",
                                (artifact_id,),
                            )
                    except HTTPException:
                        shared = conn.execute(
                            "select 1 from artifact where uri = %s and artifact_id <> %s limit 1",
                            (art["uri"], artifact_id),
                        ).fetchone()
                        conn.execute("delete from space_file_chunk where artifact_id = %s", (artifact_id,))
                        conn.execute(
                            """update file_text set state = 'failed', claim = null, finished_at = now(),
                                      sections = 0, pages_read = 0,
                                      error = 'This content is restricted and cannot be shared in this room.'
                               where artifact_id = %s""",
                            (artifact_id,),
                        )
                        conn.execute(
                            "update artifact set uri = '', classification_state = 'failed' where artifact_id = %s",
                            (artifact_id,),
                        )
                        _announce(conn, art, "failed")
                        hub.publish_space_event(
                            art["space_id"],
                            "file_text",
                            epoch=art["epoch"],
                            vis_epoch=art["epoch"],
                            vis_labels=art["label_ids"],
                            conn=conn,
                        )
                        return {"state": "failed", "delete_bytes": not shared}
                    conn.execute(
                        """update file_text set state = %s, notice = %s, claim = null, finished_at = now() where artifact_id = %s""",
                        (state, _clean(body.notice), artifact_id),
                    )
                    conn.execute(
                        "update artifact set page_count = coalesce(%s, page_count), meta = meta || %s::jsonb where artifact_id = %s",
                        (body.page_count, json.dumps(body.meta).replace("\\u0000", ""), artifact_id),
                    )
                    _announce(conn, art, state)
                    hub.publish_space_event(
                        art["space_id"],
                        "file_text",
                        epoch=art["epoch"],
                        vis_epoch=art["epoch"],
                        vis_labels=art["label_ids"],
                        conn=conn,
                    )
                    return {"state": state}
            except psycopg.errors.DeadlockDetected:
                if _attempt == 2:
                    raise
        raise HTTPException(500, "unexpected retry exhaustion")

    @router.post("/v1/file-text/{artifact_id}/fail")
    def fail_file(artifact_id: str, body: FailIn, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            row, art = _claimed(conn, artifact_id, body.claim)
            again = body.retry and row["attempts"] < MAX_ATTEMPTS
            conn.execute(
                """update file_text set state = %s, error = %s, claim = null,
                          finished_at = case when %s then null else now() end where artifact_id = %s""",
                ("waiting" if again else "failed", "" if again else _clean(body.error), again, artifact_id),
            )
            if not again:
                conn.execute("delete from space_file_chunk where artifact_id = %s", (artifact_id,))
                conn.execute(
                    "update file_text set sections = 0, pages_read = 0 where artifact_id = %s", (artifact_id,)
                )
                shared = conn.execute(
                    "select 1 from artifact where uri = %s and artifact_id <> %s limit 1",
                    (art["uri"], artifact_id),
                ).fetchone()
                if body.discard:
                    conn.execute(
                        "update artifact set uri = '', classification_state = 'failed' where artifact_id = %s",
                        (artifact_id,),
                    )
                elif (art.get("classification_state") or "") != "ready":
                    conn.execute(
                        "update artifact set classification_state = 'failed' where artifact_id = %s",
                        (artifact_id,),
                    )
                _announce(conn, art, "failed")
                hub.publish_space_event(
                    art["space_id"],
                    "file_text",
                    epoch=art["epoch"],
                    vis_epoch=art["epoch"],
                    vis_labels=art["label_ids"],
                    conn=conn,
                )
                return {"state": "failed", "delete_bytes": body.discard and not shared}
            return {"state": "waiting", "delete_bytes": False}
