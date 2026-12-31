from __future__ import annotations

from typing import Any, Literal

from conclave_labels import label_set_readable
from fastapi import APIRouter, HTTPException

from session_svc.agents.skills.access import AgentsOrCoreCaller, log_skill
from session_svc.agents.skills.schemas import TaskSkillLoadIn
from session_svc.config.tool_policy import check_tool_policy_allowed
from session_svc.files.room_files import active_task, log_reads


def add_agent_skills_routes(router: APIRouter, db) -> None:
    def _task_visible_skills(
        conn, task: dict, space: dict, permitted: set[int], *, scope_filter: str = "all"
    ) -> list[dict]:
        """Skills visible to an agent task: global + space's division (if division space) + personal (ONLY in personal space)."""
        div_id = space.get("division_id") if space["kind"] == "division" else None
        rows = conn.execute(
            """
            select * from skill
            where enabled = true
              and (%s = 'all' or scope = %s)
              and (
                scope = 'global'
                or (scope = 'division' and %s::text is not null and division_id = %s::text)
                or (scope = 'personal' and %s::text = 'personal' and owner_id = %s::text)
              )
            order by
              case scope when 'personal' then 0 when 'division' then 1 else 2 end,
              name asc
            """,
            (scope_filter, scope_filter, div_id, div_id, space["kind"], task["requested_by"]),
        ).fetchall()
        seen: set[str] = set()
        out: list[dict] = []
        for r in rows:
            if r["slug"] not in seen and label_set_readable(r["label_ids"], permitted):
                seen.add(r["slug"])
                out.append(r)
        return out

    @router.get("/v1/tasks/{task_id}/skills")
    def list_task_skills(task_id: str, _=AgentsOrCoreCaller) -> list[dict]:
        with db.tx() as conn:
            task, space, _min_ep, permitted = active_task(conn, task_id)
            if (
                check_tool_policy_allowed(conn, task, space, "skills.load", enforce_promoted_approval=False)
                is not None
            ):
                return []
            anybody = {
                r["label_id"]
                for r in conn.execute(
                    "select label_id from label where any_of = '{}' and all_of = '{}' and none_of = '{}'"
                ).fetchall()
            }
            skills = [
                s
                for s in _task_visible_skills(conn, task, space, permitted)
                if set(s["label_ids"]) <= anybody
            ]
            return [
                {
                    "skill_id": s["skill_id"],
                    "slug": s["slug"],
                    "scope": s["scope"],
                    "kind": s["kind"],
                    "name": s["name"],
                    "description": s["description"],
                    "preferred_role": s["preferred_role"],
                    "tags": list(s.get("tags") or []),
                }
                for s in skills[:30]
            ]

    @router.get("/v1/tasks/{task_id}/skills/list")
    def list_task_skills_tool(
        task_id: str,
        q: str = "",
        scope: Literal["all", "personal", "division", "global"] = "all",
        include_disabled: bool = False,
        _=AgentsOrCoreCaller,
    ) -> dict[str, Any]:
        """`skills.list`: parameterized skill catalog visible to this task (including disabled personal drafts in private sessions)."""
        with db.tx() as conn:
            task, space, _min_ep, permitted = active_task(conn, task_id)
            blocked = check_tool_policy_allowed(conn, task, space, "skills.list")
            if blocked is not None:
                raise HTTPException(403, blocked)
            skills = list(_task_visible_skills(conn, task, space, permitted, scope_filter=scope))
            if include_disabled and scope in ("all", "personal") and space["kind"] == "personal":
                member_cnt = conn.execute(
                    "select count(*) as n from space_member where space_id = %s", (space["space_id"],)
                ).fetchone()["n"]
                if member_cnt == 1:
                    drafts = conn.execute(
                        """select * from skill
                           where scope = 'personal' and owner_id = %s and enabled = false
                           order by updated_at desc, name asc""",
                        (task["requested_by"],),
                    ).fetchall()
                    seen_ids = {s["skill_id"] for s in skills}
                    for d in drafts:
                        if d["skill_id"] not in seen_ids and label_set_readable(d["label_ids"], permitted):
                            skills.append(d)
            needle = q.strip().casefold()
            filtered: list[dict[str, Any]] = []
            reads: list[tuple[str, list[int], dict[str, Any]]] = []
            for s in skills:
                if scope != "all" and s["scope"] != scope:
                    continue
                if (
                    needle
                    and needle not in s["name"].casefold()
                    and needle not in s["slug"].casefold()
                    and needle not in (s.get("description") or "").casefold()
                ):
                    continue
                filtered.append(
                    {
                        "skill_id": s["skill_id"],
                        "slug": s["slug"],
                        "scope": s["scope"],
                        "kind": s["kind"],
                        "name": s["name"],
                        "description": s["description"],
                        "enabled": bool(s.get("enabled", True)),
                        "parameters": s.get("parameters") or [],
                        "preferred_role": s["preferred_role"],
                        "tags": list(s.get("tags") or []),
                    }
                )
                if s.get("label_ids"):
                    reads.append(
                        (
                            s["skill_id"],
                            list(s["label_ids"]),
                            {
                                "kind": "skill",
                                "skill_id": s["skill_id"],
                                "slug": s["slug"],
                                "title": s["name"],
                            },
                        )
                    )
                if len(filtered) >= 50:
                    break
            if reads:
                log_reads(conn, task, "skills", reads)
            return {"skills": filtered, "count": len(filtered)}

    @router.post("/v1/tasks/{task_id}/skills/load")
    def load_task_skill(task_id: str, body: TaskSkillLoadIn, _=AgentsOrCoreCaller) -> dict:
        with db.tx() as conn:
            task, space, _min_ep, permitted = active_task(conn, task_id)
            blocked = check_tool_policy_allowed(conn, task, space, "skills.load")
            if blocked is not None:
                raise HTTPException(403, blocked)
            if not body.slug and not body.skill_id:
                raise HTTPException(400, "provide slug or skill_id")
            skills = _task_visible_skills(conn, task, space, permitted)
            slug_norm = (body.slug or "").strip().lower().lstrip("/")
            match = next(
                (
                    s
                    for s in skills
                    if (body.skill_id and s["skill_id"] == body.skill_id)
                    or (slug_norm and s["slug"] == slug_norm)
                ),
                None,
            )
            if not match:
                raise HTTPException(404, "skill not available in this space")
            log_skill(conn, task, match)
            return {
                "skill_id": match["skill_id"],
                "slug": match["slug"],
                "scope": match["scope"],
                "kind": match["kind"],
                "name": match["name"],
                "description": match["description"],
                "instructions": match["instructions"],
                "parameters": match.get("parameters") or [],
                "preferred_role": match["preferred_role"],
                "tags": list(match.get("tags") or []),
            }
