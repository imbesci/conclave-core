from __future__ import annotations

import json

from conclave_db import Database
from conclave_labels import label_set_readable
from fastapi import APIRouter, HTTPException

from session_svc.agents.skills.access import may_read_draft
from session_svc.agents.skills.definitions import _validate_params
from session_svc.agents.skills.text_cleaning import _PLACEHOLDER_RE, _clean_single_line
from session_svc.automation.scheduler.metrics import extract_metrics
from session_svc.automation.scheduler.run_diff import compute_run_diff
from session_svc.calculators.house.delivery import text_with_notes
from session_svc.config.playbook_access import can_view_playbook
from session_svc.documents.artifacts.content_scan import _scan_inline_dlp
from session_svc.documents.diffs.hunks import _build_hunks, _text_lines
from session_svc.documents.diffs.router import _load_visible_run
from session_svc.files.room_files import AgentsOrCoreCaller, log_reads
from session_svc.governance.content_guard.checking import classify_text_to_label_ids
from session_svc.platform_tools.reading.common import _require_task_tool
from session_svc.platform_tools.reading.schemas import PlaybookDiffIn, SkillUpdateDraftIn
from session_svc.platform_tools.task_access import NOT_PRIVATE, acting_for_task, check_person
from session_svc.spaces.membership.task_context import _context_label_set


def add_playbooks_routes(router: APIRouter, db: Database) -> None:
    @router.post("/v1/tasks/{task_id}/skills/{skill_id}/update-draft")
    def update_skill_draft_for_task(
        task_id: str, skill_id: str, body: SkillUpdateDraftIn, _=AgentsOrCoreCaller
    ) -> dict:
        with db.tx() as conn:
            task, space, _min_ep, _permitted = _require_task_tool(conn, task_id, "skills.update_draft")
            who = check_person(conn, task, space, "skills.update_draft")
            sk = conn.execute("select * from skill where skill_id = %s for update", (skill_id,)).fetchone()
            if (
                not sk
                or sk["scope"] != "personal"
                or sk.get("owner_id") != who.principal_id
                or not may_read_draft(conn, sk, who.principal_id)
            ):
                raise HTTPException(404, "draft skill not found")
            if sk["enabled"]:
                raise HTTPException(409, "only disabled draft skills can be edited directly by an agent")
            next_instr = body.instructions.strip() if body.instructions is not None else sk["instructions"]
            next_params = (
                _validate_params(body.inputs) if body.inputs is not None else (sk.get("parameters") or [])
            )
            unknown_ph = set(_PLACEHOLDER_RE.findall(next_instr)) - {p["name"] for p in next_params}
            if unknown_ph:
                raise HTTPException(
                    422, f"list these placeholders in inputs: {', '.join(sorted(unknown_ph))}"
                )
            texts = [x for x in (body.name, body.description, body.instructions) if x]
            if texts and (hit := _scan_inline_dlp(conn, "\n".join(texts))):
                raise HTTPException(400, f"text blocked by data loss prevention policy ({hit})")
            new_labels = sorted(
                set(sk.get("label_ids") or [])
                | set(_context_label_set(conn, task))
                | set(classify_text_to_label_ids(conn, texts))
            )
            if new_labels and not label_set_readable(new_labels, who.labels):
                raise HTTPException(403, "draft includes restricted information")
            conn.execute("select set_config('conclave.actor', %s, true)", (who.principal_id,))
            updated = conn.execute(
                """update skill
                   set name = coalesce(%s, name),
                       description = coalesce(%s, description),
                       instructions = %s,
                       parameters = %s::jsonb,
                       label_ids = %s,
                       updated_at = now()
                   where skill_id = %s returning skill_id, slug, name, description, enabled""",
                (
                    _clean_single_line(body.name, 120) if body.name else None,
                    _clean_single_line(body.description, 400) if body.description is not None else None,
                    next_instr,
                    json.dumps(next_params),
                    new_labels,
                    skill_id,
                ),
            ).fetchone()
            return {**dict(updated), "link": f"/skills/{updated['skill_id']}"}

    @router.get("/v1/tasks/{task_id}/playbooks")
    def list_playbooks_for_task(task_id: str, _=AgentsOrCoreCaller) -> dict:
        with db.tx() as conn:
            task, acting = acting_for_task(conn, task_id, "playbooks.list")
            space = conn.execute("select * from space where space_id = %s", (task["space_id"],)).fetchone()
            who = acting.reach
            alone = acting.alone
            rows = conn.execute("select * from playbook order by name limit 100").fetchall()
            items = []
            for pb in rows:
                if not alone and pb.get("space_id") and pb["space_id"] != space["space_id"]:
                    continue
                if not can_view_playbook(conn, pb, who.principal_id):
                    continue
                cand_runs = conn.execute(
                    """select run_id, trigger_kind, status, started_at, completed_at
                       from playbook_run where playbook_id = %s order by started_at desc limit 20""",
                    (pb["playbook_id"],),
                ).fetchall()
                runs = []
                for cr in cand_runs:
                    try:
                        vis = _load_visible_run(conn, cr["run_id"], who.principal_id, who.labels)
                    except HTTPException:
                        continue
                    if vis["space_id"] not in acting.reach.rooms:
                        continue
                    runs.append(cr)
                    if len(runs) >= 5:
                        break
                items.append(
                    {
                        "playbook_id": pb["playbook_id"],
                        "slug": pb["slug"],
                        "name": pb["name"],
                        "description": pb["description"],
                        "space_id": pb.get("space_id"),
                        "division_id": pb.get("division_id"),
                        "schedule_cron": pb.get("schedule_cron"),
                        "schedule_enabled": pb.get("schedule_enabled"),
                        "recent_runs": runs,
                    }
                )
            return {"playbooks": items, "count": len(items)}

    @router.post("/v1/tasks/{task_id}/playbooks/{playbook_id}/diff")
    def diff_playbook_for_task(
        task_id: str, playbook_id: str, body: PlaybookDiffIn, _=AgentsOrCoreCaller
    ) -> dict:
        with db.tx() as conn:
            task, acting = acting_for_task(conn, task_id, "playbooks.diff")
            space = conn.execute("select * from space where space_id = %s", (task["space_id"],)).fetchone()
            who = acting.reach
            pb = conn.execute("select * from playbook where playbook_id = %s", (playbook_id,)).fetchone()
            if not pb or not can_view_playbook(conn, pb, who.principal_id):
                raise HTTPException(404, "unknown playbook")
            if not acting.alone and pb.get("space_id") and pb["space_id"] != space["space_id"]:
                raise HTTPException(403, NOT_PRIVATE)
            if body.left_run_id and body.right_run_id:
                left = _load_visible_run(conn, body.left_run_id, who.principal_id, who.labels)
                right = _load_visible_run(conn, body.right_run_id, who.principal_id, who.labels)
                if left["playbook_id"] != playbook_id or right["playbook_id"] != playbook_id:
                    raise HTTPException(404, "playbook run not found")
                if left["space_id"] not in acting.reach.rooms or right["space_id"] not in acting.reach.rooms:
                    raise HTTPException(404, "playbook run not found")
            else:
                cand = conn.execute(
                    """select run_id from playbook_run
                       where playbook_id = %s and status = 'done'
                       order by started_at desc limit 20""",
                    (playbook_id,),
                ).fetchall()
                visible: list[dict] = []
                for row in cand:
                    try:
                        vis = _load_visible_run(conn, row["run_id"], who.principal_id, who.labels)
                    except HTTPException:
                        continue
                    if vis["space_id"] not in acting.reach.rooms:
                        continue
                    visible.append(vis)
                    if len(visible) >= 2:
                        break
                if len(visible) < 2:
                    raise HTTPException(404, "playbook needs at least two visible completed runs to diff")
                right, left = visible[0], visible[1]
            l_body = left.get("message_body")
            r_body = right.get("message_body")
            if not isinstance(l_body, dict) or not isinstance(r_body, dict):
                raise HTTPException(404, "playbook run outputs unavailable")
            eff_labels = sorted(
                set(left.get("message_label_ids") or []) | set(right.get("message_label_ids") or [])
            )
            if not label_set_readable(eff_labels, acting.reach.labels):
                raise HTTPException(404, "playbook runs outside permitted scope")
            l_text, r_text = text_with_notes(l_body), text_with_notes(r_body)
            metric_diff = compute_run_diff(extract_metrics(l_text), extract_metrics(r_text))
            ll, lt = _text_lines(l_text)
            rl, rt = _text_lines(r_text)
            hunks, counts, htrunc = _build_hunks(ll, rl)
            log_reads(
                conn,
                task,
                "playbooks",
                [
                    (
                        f"{playbook_id}:{left['run_id']}:{right['run_id']}",
                        eff_labels,
                        {"kind": "passage", "title": pb["name"], "untrusted": True},
                    )
                ],
            )
            return {
                "playbook_id": playbook_id,
                "name": pb["name"],
                "left_run_id": left["run_id"],
                "right_run_id": right["run_id"],
                "metric_diff": metric_diff,
                "counts": counts,
                "hunks": hunks[:30],
                "truncated": lt or rt or htrunc or len(hunks) > 30,
                "label_ids": eff_labels,
            }
