"""Daily Digest curated news & intelligence feed with user-adjustable relevance sensitivity and feedback."""

from __future__ import annotations

from typing import Literal
from urllib.parse import urlparse

from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted
from conclave_service import EdgeOrCoreCaller, ServiceCaller, new_id
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from .compliance import expire_wall_crossings
from .config_common import workflow_for_task
from .epochs import epoch_info
from .helpers import _context_label_set, _task
from .uploads import _room_file_min_epoch
from .viewer_access import require_active_principal, room_scope


class DigestPublishIn(BaseModel):
    title: str = Field(min_length=2, max_length=240)
    summary: str = Field(default="", max_length=3000)
    source_name: str = Field(default="", max_length=120)
    source_url: str = Field(default="", max_length=1000)
    relevance_score: int = Field(default=60, ge=0, le=100)
    tags: list[str] = Field(default_factory=list, max_length=15)
    suggested_action: str = Field(default="", max_length=200)
    suggested_prompt: str = Field(default="", max_length=2000)
    dedupe_key: str = Field(default="", max_length=200)


class DigestStatePatchIn(BaseModel):
    actor: str
    status: Literal["active", "saved", "dismissed", "acted"]


def _validate_http_url(raw: str) -> str:
    url = (raw or "").strip()
    if not url:
        return ""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise HTTPException(400, "source_url must be a valid http:// or https:// URL")
    return url


def build_digest_router(db: Database) -> APIRouter:
    router = APIRouter()

    @router.post("/v1/tasks/{task_id}/digest")
    def publish_digest_item(task_id: str, body: DigestPublishIn, _=ServiceCaller) -> dict:
        """Publish a relevance-scored digest item from an agent task (stamps IFC labels and epoch)."""
        clean_url = _validate_http_url(body.source_url)
        clean_tags = [str(t).strip()[:40] for t in body.tags if str(t).strip()][:15]
        with db.tx() as conn:
            task = _task(conn, task_id)
            if task["status"] != "running":
                raise HTTPException(409, f"task is {task['status']}")
            space = conn.execute("select * from space where space_id = %s", (task["space_id"],)).fetchone()
            if not space:
                raise HTTPException(404, "unknown space")
            from .config_common import check_tool_policy_allowed

            blocked = check_tool_policy_allowed(conn, task, space, "digest.publish")
            if blocked:
                raise HTTPException(403, blocked)
            ep = epoch_info(conn, task["space_id"], task["epoch"])
            if not ep or ep.get("end_reason") == "revocation":
                raise HTTPException(409, "epoch ended by an entitlement change")
            label_ids = _context_label_set(conn, task)
            if not label_set_readable(label_ids, set(ep["permitted_label_ids"])):
                raise HTTPException(403, "digest item labels exceed epoch scope")
            wf = workflow_for_task(conn, task)
            # M9: Never publish personal user_oauth data into a shared room's digest feed.
            if space["kind"] != "personal":
                read_oauth = conn.execute(
                    """select 1 from read_log rl
                       join connector_config cc on cc.server_id = rl.server
                       where rl.root_task_id = %s and cc.auth_type = 'user_oauth' limit 1""",
                    (task["root_task_id"],),
                ).fetchone()
                if read_oauth:
                    raise HTTPException(403, "cannot publish personal OAuth data to a shared room digest")
            principal_id = task["requested_by"] if space["kind"] == "personal" else None
            item_id = new_id("dig")
            dedupe_key = body.dedupe_key.strip()[:200]
            if dedupe_key:
                row = conn.execute(
                    """
                    insert into digest_item (
                      item_id, space_id, principal_id, workflow_id, task_id, epoch, label_ids,
                      title, summary, source_name, source_url, relevance_score, tags,
                      suggested_action, suggested_prompt, dedupe_key
                    )
                    values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    on conflict (space_id, coalesce(principal_id, ''), coalesce(workflow_id, ''), dedupe_key) where dedupe_key <> '' do update
                      set title = excluded.title,
                          summary = excluded.summary,
                          source_name = excluded.source_name,
                          source_url = excluded.source_url,
                          relevance_score = excluded.relevance_score,
                          tags = excluded.tags,
                          suggested_action = excluded.suggested_action,
                          suggested_prompt = excluded.suggested_prompt,
                          epoch = excluded.epoch,
                          label_ids = excluded.label_ids,
                          updated_at = now()
                    returning *
                    """,
                    (
                        item_id,
                        task["space_id"],
                        principal_id,
                        wf["workflow_id"] if wf else None,
                        task["task_id"],
                        task["epoch"],
                        label_ids,
                        body.title.strip(),
                        body.summary.strip(),
                        body.source_name.strip(),
                        clean_url,
                        body.relevance_score,
                        clean_tags,
                        body.suggested_action.strip(),
                        body.suggested_prompt.strip(),
                        dedupe_key,
                    ),
                ).fetchone()
            else:
                row = conn.execute(
                    """
                    insert into digest_item (
                      item_id, space_id, principal_id, workflow_id, task_id, epoch, label_ids,
                      title, summary, source_name, source_url, relevance_score, tags,
                      suggested_action, suggested_prompt, dedupe_key
                    )
                    values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, '')
                    returning *
                    """,
                    (
                        item_id,
                        task["space_id"],
                        principal_id,
                        wf["workflow_id"] if wf else None,
                        task["task_id"],
                        task["epoch"],
                        label_ids,
                        body.title.strip(),
                        body.summary.strip(),
                        body.source_name.strip(),
                        clean_url,
                        body.relevance_score,
                        clean_tags,
                        body.suggested_action.strip(),
                        body.suggested_prompt.strip(),
                    ),
                ).fetchone()
        return {"ok": True, "item_id": row["item_id"], "relevance_score": row["relevance_score"]}

    @router.get("/v1/tasks/{task_id}/digest/feedback")
    def get_digest_feedback(task_id: str, limit: int = 30, _=ServiceCaller) -> dict:
        """Let the Daily Digest agent inspect feedback with strict epoch, IFC read_log taint, and per-user privacy (M8)."""
        cap = max(1, min(limit, 50))
        with db.tx() as conn:
            task = _task(conn, task_id)
            if task["status"] != "running":
                raise HTTPException(409, f"task is {task['status']}")
            space = conn.execute("select * from space where space_id = %s", (task["space_id"],)).fetchone()
            if not space:
                raise HTTPException(404, "unknown space")
            from .config_common import check_tool_policy_allowed

            blocked = check_tool_policy_allowed(conn, task, space, "digest.feedback")
            if blocked:
                raise HTTPException(403, blocked)
            ep = epoch_info(conn, task["space_id"], task["epoch"])
            if not ep or ep.get("end_reason") == "revocation":
                raise HTTPException(409, "epoch ended by an entitlement change")
            permitted = set(ep["permitted_label_ids"])
            min_ep = _room_file_min_epoch(conn, space) if space["kind"] == "private" else 0
            req_p = conn.execute(
                "select is_service from principal where principal_id = %s", (task["requested_by"],)
            ).fetchone()
            is_service = bool(req_p and req_p.get("is_service"))

            if is_service:
                # Service workflows receive anonymous aggregated tag/source preference counts only — never individual members' choices!
                rows = conn.execute(
                    """
                    select d.tags, d.source_name, d.epoch, d.label_ids, us.status as feedback_status
                    from digest_item d
                    join digest_user_state us on us.item_id = d.item_id
                    where d.space_id = %s and us.status in ('dismissed', 'saved', 'acted')
                    order by us.updated_at desc
                    limit 200
                    """,
                    (task["space_id"],),
                ).fetchall()
                dismissed_tags: dict[str, int] = {}
                saved_tags: dict[str, int] = {}
                seen_lids: set[int] = set()
                for r in rows:
                    if space["kind"] == "private" and int(r["epoch"]) < min_ep:
                        continue
                    if not label_set_readable(r["label_ids"], permitted):
                        continue
                    seen_lids.update(int(x) for x in (r["label_ids"] or []))
                    bucket = dismissed_tags if r["feedback_status"] == "dismissed" else saved_tags
                    for tag in r["tags"] or []:
                        bucket[tag] = bucket.get(tag, 0) + 1
                for lid in sorted(seen_lids):
                    conn.execute(
                        """insert into read_log (task_id, root_task_id, label_id, server, object_ref, evidence)
                           values (%s, %s, %s, 'digest', 'feedback_agg', '{}')""",
                        (task["task_id"], task["root_task_id"], lid),
                    )
                return {
                    "feedback": [],
                    "aggregated": {
                        "dismissed_tags": dismissed_tags,
                        "saved_tags": saved_tags,
                    },
                }

            # Human-owned workflow: strictly scoped to the requester's OWN digest_user_state!
            rows = conn.execute(
                """
                select d.item_id, d.title, d.source_name, d.tags, d.relevance_score, d.epoch, d.label_ids,
                       us.status as feedback_status
                from digest_item d
                join digest_user_state us on us.item_id = d.item_id and us.principal_id = %s
                where d.space_id = %s
                  and (d.principal_id is null or d.principal_id = %s)
                  and us.status in ('dismissed', 'saved', 'acted')
                order by us.updated_at desc
                limit %s
                """,
                (task["requested_by"], task["space_id"], task["requested_by"], cap * 2),
            ).fetchall()
            items: list[dict] = []
            seen_lids = set()
            for r in rows:
                if space["kind"] == "private" and int(r["epoch"]) < min_ep:
                    continue
                if not label_set_readable(r["label_ids"], permitted):
                    continue
                seen_lids.update(int(x) for x in (r["label_ids"] or []))
                items.append(
                    {
                        "title": r["title"],
                        "source_name": r["source_name"],
                        "tags": r["tags"],
                        "relevance_score": r["relevance_score"],
                        "status": r["feedback_status"],
                    }
                )
                if len(items) >= cap:
                    break
            for lid in sorted(seen_lids):
                conn.execute(
                    """insert into read_log (task_id, root_task_id, label_id, server, object_ref, evidence)
                       values (%s, %s, %s, 'digest', 'feedback', '{}')""",
                    (task["task_id"], task["root_task_id"], lid),
                )
        return {"feedback": items}

    @router.get("/v1/digest")
    def list_digest(
        viewer: str,
        min_score: int | None = None,
        status: Literal["active", "saved", "dismissed", "acted", "all"] = "active",
        limit: int = 40,
        _=EdgeOrCoreCaller,
    ) -> dict:
        """Return viewer-scoped Daily Digest items filtered by membership, epoch, IFC labels, and sensitivity."""
        cap = max(1, min(limit, 100))
        with db.tx() as conn:
            require_active_principal(conn, viewer)
            expire_wall_crossings(conn, principal_id=viewer)
            mine = sorted(viewer_permitted(conn, viewer))
            saved_sensitivity = 50
            pref = conn.execute(
                "select extras from user_preference where principal_id = %s", (viewer,)
            ).fetchone()
            if pref and isinstance(pref.get("extras"), dict):
                raw_s = pref["extras"].get("digest_sensitivity")
                if isinstance(raw_s, int) and 0 <= raw_s <= 100:
                    saved_sensitivity = raw_s
            threshold = max(0, min(100, min_score)) if min_score is not None else saved_sensitivity

            rows = conn.execute(
                """
                select d.item_id, d.space_id, s.name as space_name, s.kind as space_kind,
                       d.principal_id, d.workflow_id, d.task_id, d.title, d.summary,
                       d.source_name, d.source_url, d.relevance_score, d.tags,
                       d.suggested_action, d.suggested_prompt, d.created_at, d.updated_at,
                       coalesce(us.status, d.status) as status
                from digest_item d
                join space s on s.space_id = d.space_id
                join space_member sm on sm.space_id = d.space_id and sm.principal_id = %s
                left join digest_user_state us on us.item_id = d.item_id and us.principal_id = %s
                where (d.principal_id is null or d.principal_id = %s)
                  and (s.kind <> 'private' or d.epoch >= sm.joined_epoch)
                  and d.label_ids <@ %s::int[]
                order by d.created_at desc
                limit 300
                """,
                (viewer, viewer, viewer, mine),
            ).fetchall()

            suppressed = 0
            items: list[dict] = []
            for r in rows:
                st = r["status"]
                if status == "active":
                    if st not in ("active", "saved"):
                        continue
                    if int(r["relevance_score"]) < threshold:
                        suppressed += 1
                        continue
                elif status != "all" and st != status:
                    continue
                items.append(r)
                if len(items) >= cap:
                    break
        return {
            "items": items,
            "sensitivity": threshold,
            "saved_sensitivity": saved_sensitivity,
            "suppressed_count": suppressed,
        }

    @router.patch("/v1/digest/{item_id}")
    def update_digest_item_state(item_id: str, body: DigestStatePatchIn, _=EdgeOrCoreCaller) -> dict:
        """Record per-user digest feedback (saved / dismissed / acted / active) without affecting other users."""
        with db.tx() as conn:
            item = conn.execute("select * from digest_item where item_id = %s", (item_id,)).fetchone()
            if not item:
                raise HTTPException(404, "unknown digest item")
            space, min_epoch, mine = room_scope(conn, item["space_id"], body.actor)
            if item["principal_id"] and item["principal_id"] != body.actor:
                raise HTTPException(404, "unknown digest item")
            if space["kind"] == "private" and item["epoch"] < min_epoch:
                raise HTTPException(404, "unknown digest item")
            if not label_set_readable(item["label_ids"], mine):
                raise HTTPException(404, "unknown digest item")
            conn.execute(
                """
                insert into digest_user_state (item_id, principal_id, status, updated_at)
                values (%s, %s, %s, now())
                on conflict (item_id, principal_id) do update
                  set status = excluded.status, updated_at = now()
                """,
                (item_id, body.actor, body.status),
            )
        return {"ok": True, "item_id": item_id, "status": body.status}

    return router
