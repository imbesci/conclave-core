from __future__ import annotations

from conclave_db import Database
from conclave_service import EdgeOrCoreCaller
from fastapi import APIRouter, HTTPException

from session_svc.files.text.storage import text_status
from session_svc.grids.checks import Checked
from session_svc.grids.contents import _changed, _flag_now, _no_nul, _one_cell
from session_svc.grids.questions.dates import display_value, parse_answer
from session_svc.grids.reading import can_read, open_grid, public_column, read_rows
from session_svc.grids.runs.results import add_answer
from session_svc.grids.schemas import CorrectIn


def add_cells_routes(router: APIRouter, db: Database) -> None:
    @router.get("/v1/grids/{grid_id}/cells/{row_id}/{column_id}")
    def get_cell(grid_id: str, row_id: str, column_id: str, viewer: str, _=EdgeOrCoreCaller) -> dict:
        """Everything about one answer: its sources, why it is or isn't trusted, and who changed it when."""
        with db.tx() as conn:
            _grid, _space_row, reader = open_grid(conn, grid_id, viewer)
            row, column, cell = _one_cell(conn, grid_id, row_id, column_id, reader)
            history = [
                h
                for h in conn.execute(
                    """select n.*, coalesce(p.display_name, n.created_by) as created_by_name
                       from grid_answer n left join principal p on p.principal_id = n.created_by
                       where n.row_id = %s and n.column_id = %s order by n.created_at desc, n.answer_id limit 50""",
                    (row_id, column_id),
                ).fetchall()
                if can_read(reader, h)
            ]
            keep = ("answer_id", "attempt", "kind", "question", "stated", "value", "display", "confidence", "reasons",
                    "evidence", "agent_flag", "check_flag", "created_by", "created_by_name", "reason", "created_at")  # fmt: skip
            shown = {h["answer_id"]: {k: h[k] for k in keep} for h in history}
            return {
                "row": {k: row[k] for k in ("row_id", "artifact_id", "name", "kind", "page_count")},
                "file": text_status(conn, row["artifact_id"]),
                "column": public_column(column),
                "state": cell["state"],
                "error": cell["error"],
                "flag": cell["flag"],
                "flag_reason": cell["flag_reason"],
                "answer": shown.get(cell["correction_id"] or cell["answer_id"]),
                "agent_answer": shown.get(cell["answer_id"]),
                "history": list(shown.values()),
            }

    @router.post("/v1/grids/{grid_id}/cells/{row_id}/{column_id}")
    def change_cell(grid_id: str, row_id: str, column_id: str, body: CorrectIn, _=EdgeOrCoreCaller) -> dict:
        """Correct an answer, confirm the agent's, or go back to the agent's. Each is recorded; nothing is overwritten."""
        _no_nul(
            body.reason,
            body.source.quote if body.source else "",
            *([body.value] if isinstance(body.value, str) else body.value),
        )
        with db.tx() as conn:
            grid, space, reader = open_grid(conn, grid_id, body.actor, lock=True)
            row, column, cell = _one_cell(conn, grid_id, row_id, column_id, reader)
            theirs = conn.execute(
                "select * from grid_answer where answer_id = %s", (cell["answer_id"],)
            ).fetchone()
            seen = [
                (body.answer_id, cell["correction_id"] or cell["answer_id"]),
                (body.agent_answer_id, cell["answer_id"]),
            ]
            if any(shown and shown != now for shown, now in seen):
                raise HTTPException(409, "This answer changed while you were looking at it. Check it again.")
            if body.action != "correct" and not theirs:
                raise HTTPException(409, "There is no answer from an agent here yet.")
            if body.action == "withdraw" and not cell["correction_id"]:
                raise HTTPException(409, "This is already the agent's answer.")
            if body.action == "correct":
                try:
                    kind, unit = column["answer_type"], column["unit"]
                    value = parse_answer(body.value, kind, unit, column["options"]) if body.stated else None
                except ValueError as exc:
                    raise HTTPException(422, f"To correct this answer, {exc}.") from exc
                said = Checked(body.stated, value, display_value(value, kind, unit))
                if body.source and body.stated and body.source.quote.strip():
                    file_id = row["artifact_id"]
                    said.evidence = [
                        {
                            "server": "room_files",
                            "object_ref": file_id,
                            "artifact_id": file_id,
                            "page": body.source.page,
                            "quote": body.source.quote.strip(),
                        }
                    ]
            else:
                said = Checked(
                    theirs["stated"],
                    theirs["value"],
                    theirs["display"],
                    evidence=theirs["evidence"],
                    agent_flag=theirs["agent_flag"],
                    check_flag=theirs["check_flag"],
                )
            from session_svc.governance.content_guard.checking import classify_and_check_room_content

            record = {"correct": "correction", "confirm": "confirmation", "withdraw": "withdrawal"}[
                body.action
            ]
            cell_texts = [
                body.reason,
                body.source.quote if body.source else "",
                *([body.value] if isinstance(body.value, str) else list(body.value)),
            ]
            ans_labels = classify_and_check_room_content(
                conn,
                space=space,
                actor=body.actor,
                texts=cell_texts,
                existing_label_ids=sorted({*row["label_ids"], *column["label_ids"], *grid["label_ids"]}),
                epoch=int(space["current_epoch"]),
                enforce_actor=True,
                enforce_epoch=True,
                enforce_epoch_on_existing=False,
                include_space_admission=True,
            )
            answer_id = add_answer(
                conn,
                row=row,
                column=column,
                attempt=cell["attempt"],
                kind=record,
                checked=said,
                by=body.actor,
                label_ids=ans_labels,
                epoch=space["current_epoch"],
                reason=body.reason.strip(),
            )
            flag, why = _flag_now(
                column, {"kind": "agent" if body.action == "withdraw" else record, **vars(said)}
            )
            conn.execute(
                """update grid_cell set correction_id = %s, flag = %s, flag_reason = %s, error = '',
                          state = case when state in ('queued', 'running') then state else 'answered' end,
                          replace_correction = false
                   where row_id = %s and column_id = %s""",
                (None if body.action == "withdraw" else answer_id, flag, why, row_id, column_id),
            )
            _changed(conn, grid)
            return {"rows": read_rows(conn, grid_id, reader, row_ids=[row_id])}
