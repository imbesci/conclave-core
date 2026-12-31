from __future__ import annotations

from typing import Any, Literal

from conclave_db import Database
from fastapi import APIRouter, HTTPException

from session_svc.files.room_files import AgentsOrCoreCaller, log_reads
from session_svc.platform_tools.reading.common import _require_task_tool
from session_svc.platform_tools.task_access import NOT_PRIVATE, acting_for_task, check_person


def add_activity_routes(router: APIRouter, db: Database) -> None:
    @router.get("/v1/tasks/{task_id}/conclave/list-channels")
    def list_channels_for_task(
        task_id: str,
        provider: Literal["all", "teams", "slack"] = "all",
        _=AgentsOrCoreCaller,
    ) -> dict:
        """List active external chat channel bindings (binding_id) linked to this room (no secrets/webhooks)."""
        from session_svc.features.evaluation import is_feature_enabled

        with db.tx() as conn:
            task, space, _min_ep, _permitted = _require_task_tool(conn, task_id, "conclave.list_channels")
            who = check_person(conn, task, space, "conclave.list_channels")
            teams_on = is_feature_enabled(
                conn, "microsoft_teams", who.principal_id, space_id=space["space_id"]
            )
            rows = conn.execute(
                """select binding_id, provider, external_channel_name, space_id,
                          post_agent_answers, post_approvals, enabled
                   from channel_binding
                   where space_id = %s and enabled = true and deleted_at is null
                     and (%s = 'all' or provider = %s)
                   order by external_channel_name, binding_id""",
                (space["space_id"], provider, provider),
            ).fetchall()
            channels = [
                {
                    "binding_id": r["binding_id"],
                    "provider": r["provider"],
                    "external_channel_name": r["external_channel_name"],
                    "space_id": r["space_id"],
                    "post_agent_answers": bool(r["post_agent_answers"]),
                    "post_approvals": bool(r["post_approvals"]),
                    "enabled": bool(r["enabled"]),
                }
                for r in rows
                if r["provider"] != "teams" or teams_on
            ]
            if channels:
                log_reads(
                    conn,
                    task,
                    "conclave",
                    [
                        (
                            f"channels:{space['space_id']}",
                            [],
                            {
                                "kind": "passage",
                                "title": "Linked channels",
                                "text": ", ".join(c["external_channel_name"] for c in channels)[:4000],
                                "from_space": space["space_id"],
                            },
                        )
                    ],
                )
            return {"channels": channels, "count": len(channels), "space_id": space["space_id"]}

    @router.get("/v1/tasks/{task_id}/notifications")
    def list_notifications_for_task(
        task_id: str,
        unread: bool = False,
        category: str = "",
        limit: int = 25,
        _=AgentsOrCoreCaller,
    ) -> dict:
        """List the acting person's visible notifications (notification_id) for notifications.manage (private session only)."""
        from session_svc.notifications.delivery.visibility import approval_notification_visible
        from session_svc.notifications.preferences import category_of
        from session_svc.spaces.read_state import VISIBLE_SQL

        cap = max(1, min(limit, 50))
        with db.tx() as conn:
            task, acting = acting_for_task(conn, task_id, "notifications.list")
            if not acting.alone:
                raise HTTPException(403, NOT_PRIVATE)
            viewer = acting.reach.principal_id
            permitted = acting.reach.labels
            vis_cache: dict[tuple[Any, ...], bool] = {}
            items: list[dict[str, Any]] = []
            seen_labels: set[int] = set()
            reads: list[tuple[str, list[int], dict[str, Any]]] = []
            unread_count = 0
            cursor_at = None
            cursor_id = ""
            batch_size = 200
            for _page in range(10):
                rows = conn.execute(
                    f"""select n.*, s.name as space_name
                        from notification n left join space s using (space_id)
                        where n.principal_id = %(pid)s and n.cleared_at is null
                          and (not %(unread)s or n.read_at is null)
                          and (%(at)s::timestamptz is null or (n.updated_at, n.notification_id) < (%(at)s, %(id)s))
                          and {VISIBLE_SQL}
                        order by n.updated_at desc, n.notification_id desc
                        limit %(lim)s""",
                    {
                        "pid": viewer,
                        "unread": unread,
                        "at": cursor_at,
                        "id": cursor_id,
                        "permitted": sorted(permitted),
                        "lim": batch_size,
                    },
                ).fetchall()
                if not rows:
                    break
                for r in rows:
                    cat = category_of(r["kind"], r["severity"])
                    if category and cat != category:
                        continue
                    if not approval_notification_visible(conn, r, for_delivery=False, cache=vis_cache):
                        continue
                    if r["read_at"] is None:
                        unread_count += 1
                    if len(items) < cap:
                        r_labels = [int(x) for x in (r["label_ids"] or [])]
                        open_body = set(r_labels) <= permitted
                        eff_labels = r_labels if open_body else []
                        seen_labels.update(eff_labels)
                        ev: dict[str, Any] = {"kind": "passage", "title": r["title"], "untrusted": True}
                        if r.get("space_id"):
                            ev["from_space"] = r["space_id"]
                        reads.append((r["notification_id"], eff_labels, ev))
                        items.append(
                            {
                                "notification_id": r["notification_id"],
                                "kind": r["kind"],
                                "category": cat,
                                "severity": r["severity"],
                                "title": r["title"],
                                "body": r["body"] if open_body else "",
                                "link": r["link"],
                                "count": r["group_count"],
                                "settled": bool(r["settled"]),
                                "space_id": r["space_id"],
                                "space_name": r.get("space_name"),
                                "read": r["read_at"] is not None,
                                "updated_at": r["updated_at"],
                            }
                        )
                if len(rows) < batch_size or len(items) >= cap:
                    break
                cursor_at = rows[-1]["updated_at"]
                cursor_id = rows[-1]["notification_id"]
            if reads:
                log_reads(conn, task, "notifications", reads)
            return {
                "notifications": items,
                "count": len(items),
                "unread_count": unread_count,
                "label_ids": sorted(seen_labels),
            }

    @router.get("/v1/tasks/{task_id}/artifacts")
    def list_artifacts_for_task(
        task_id: str,
        kind: str = "",
        query: str = "",
        limit: int = 50,
        _=AgentsOrCoreCaller,
    ) -> dict:
        cap = max(1, min(limit, 100))
        with db.tx() as conn:
            task, space, min_ep, permitted = _require_task_tool(conn, task_id, "artifacts.list")
            rows = conn.execute(
                """select artifact_id, series_id, version, title, name, kind, render_mode, size_bytes,
                          uploaded_by, task_id, label_ids, created_at
                   from artifact
                   where space_id = %s and deleted_at is null and classification_state = 'ready'
                     and epoch >= %s and epoch <= %s and label_ids <@ %s::int[]
                   order by created_at desc limit 300""",
                (space["space_id"], min_ep, task["epoch"], sorted(permitted)),
            ).fetchall()
            q = query.strip().lower()
            k = kind.strip().lower()
            items = []
            seen_labels: set[int] = set()
            for r in rows:
                if k and (r["kind"] or "").lower() != k and (r.get("render_mode") or "").lower() != k:
                    continue
                title = r.get("title") or r["name"]
                if q and q not in title.lower() and q not in (r["name"] or "").lower():
                    continue
                seen_labels.update(int(x) for x in (r["label_ids"] or []))
                items.append(
                    {
                        "artifact_id": r["artifact_id"],
                        "series_id": r["series_id"],
                        "version": r["version"],
                        "title": title,
                        "name": r["name"],
                        "kind": r["kind"],
                        "render_mode": r.get("render_mode"),
                        "size_bytes": r.get("size_bytes"),
                        "source": "uploaded" if r.get("uploaded_by") else "agent",
                        "created_at": r["created_at"],
                        "link": f"/spaces/{space['space_id']}/artifacts/{r['artifact_id']}",
                    }
                )
                if len(items) >= cap:
                    break
            if seen_labels:
                log_reads(
                    conn,
                    task,
                    "artifacts",
                    [
                        (
                            "artifacts_list",
                            sorted(seen_labels),
                            {"kind": "artifact", "title": "Room artifacts list"},
                        )
                    ],
                )
            return {"items": items, "count": len(items), "label_ids": sorted(seen_labels)}
