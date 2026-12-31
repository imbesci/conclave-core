from __future__ import annotations

from typing import Any

from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted
from conclave_service import EdgeOrCoreCaller, new_id
from fastapi import APIRouter, HTTPException

from session_svc.access.viewer_access.rooms import require_active_principal
from session_svc.memory.route_helpers import _require_memory_enabled
from session_svc.memory.schemas import ShareCreateIn, ShareRespondIn
from session_svc.memory.sharing_barriers import share_barriers_compatible
from session_svc.notifications.notify import notify
from session_svc.spaces.membership.acting_for import act_as


def add_sharing_routes(router: APIRouter, db: Database) -> None:
    @router.post("/v1/memories/{memory_id}/shares", status_code=201)
    def share_memory(memory_id: str, body: ShareCreateIn, _=EdgeOrCoreCaller) -> dict[str, Any]:
        """Share a personal memory with named colleagues (M4: barrier checks + neutral error to prevent entitlement probing)."""
        with db.tx() as conn:
            actor = require_active_principal(conn, body.actor)
            _require_memory_enabled(conn, body.actor)
            mem = conn.execute("select * from memory where memory_id = %s", (memory_id,)).fetchone()
            if (
                not mem
                or mem["scope"] != "personal"
                or mem.get("owner_id") != body.actor
                or mem["status"] != "active"
            ):
                raise HTTPException(404, "unknown shareable personal memory")
            m_labels = list(mem.get("label_ids") or [])
            recipients: list[dict[str, Any]] = []
            for rid in dict.fromkeys(body.recipient_ids):
                if rid == body.actor:
                    continue
                rec = conn.execute(
                    "select principal_id, display_name, active, is_service from principal where principal_id = %s",
                    (rid,),
                ).fetchone()
                if (
                    not rec
                    or not rec["active"]
                    or rec["is_service"]
                    or not share_barriers_compatible(conn, body.actor, rid)
                    or (m_labels and not label_set_readable(m_labels, set(viewer_permitted(conn, rid))))
                ):
                    raise HTTPException(
                        400,
                        "Unable to share this memory with one or more selected recipients.",
                    )
                recipients.append(dict(rec))

            created: list[dict[str, Any]] = []
            act_as(conn, body.actor)
            for rec in recipients:
                rid = rec["principal_id"]
                share_id = new_id("msh")
                row = conn.execute(
                    """
                    insert into memory_share (share_id, memory_id, owner_id, recipient_id, status, note)
                    values (%s, %s, %s, %s, 'offered', %s)
                    on conflict (memory_id, recipient_id) do update
                      set status = case when memory_share.status in ('declined', 'revoked') then 'offered' else memory_share.status end,
                          note = excluded.note,
                          updated_at = now()
                    returning *
                    """,
                    (share_id, memory_id, body.actor, rid, body.note.strip()[:400]),
                ).fetchone()
                created.append({**dict(row), "recipient_name": rec["display_name"]})
                notify(
                    conn,
                    [rid],
                    kind="memory_share_offer",
                    title=f"{actor['display_name']} shared a memory with you",
                    safe_title=f"{actor['display_name']} shared a memory with you",
                    body=f'Review and accept "{mem["title"]}" in Memories to inherit it.',
                    severity="action",
                    label_ids=m_labels,
                    source={"kind": "memory_share", "id": row["share_id"]},
                    dedupe_key=f"mem_share:{row['share_id']}",
                    link="/memories?tab=shared",
                )
            return {"shares": created}

    @router.get("/v1/memory-shares")
    def list_memory_shares(viewer: str, _=EdgeOrCoreCaller) -> dict[str, Any]:
        with db.tx() as conn:
            require_active_principal(conn, viewer)
            _require_memory_enabled(conn, viewer)
            mine = set(viewer_permitted(conn, viewer))
            incoming_rows = conn.execute(
                """
                select sh.*, m.title, m.body, m.kind, m.authority, m.version, m.body_sha256,
                       m.label_ids, m.status as memory_status,
                       coalesce(p.display_name, sh.owner_id) as owner_name
                from memory_share sh
                join memory m on m.memory_id = sh.memory_id
                join principal p on p.principal_id = sh.owner_id
                where sh.recipient_id = %s
                  and p.active
                  and not p.is_service
                  and sh.status <> 'revoked'
                  and m.status = 'active'
                order by sh.updated_at desc limit 100
                """,
                (viewer,),
            ).fetchall()
            incoming = []
            for r in incoming_rows:
                rd = dict(r)
                if not label_set_readable(rd.get("label_ids") or [], mine):
                    continue
                if not share_barriers_compatible(conn, rd["owner_id"], viewer):
                    continue
                if rd["status"] == "declined":
                    rd["body"] = ""
                    rd["accepted_body"] = None
                    rd["accepted_title"] = None
                rd["needs_reacceptance"] = bool(
                    rd["status"] == "accepted"
                    and rd.get("accepted_version") is not None
                    and int(rd["version"]) > int(rd["accepted_version"])
                )
                incoming.append(rd)
            outgoing = [
                dict(r)
                for r in conn.execute(
                    """
                    select sh.*, m.title, m.version, coalesce(p.display_name, sh.recipient_id) as recipient_name
                    from memory_share sh
                    join memory m on m.memory_id = sh.memory_id
                    left join principal p on p.principal_id = sh.recipient_id
                    where sh.owner_id = %s and sh.status <> 'revoked'
                    order by sh.updated_at desc limit 100
                    """,
                    (viewer,),
                ).fetchall()
            ]
            return {"incoming": incoming, "outgoing": outgoing}

    @router.post("/v1/memory-shares/{share_id}/respond")
    def respond_memory_share(share_id: str, body: ShareRespondIn, _=EdgeOrCoreCaller) -> dict[str, Any]:
        with db.tx() as conn:
            require_active_principal(conn, body.actor)
            _require_memory_enabled(conn, body.actor)
            row = conn.execute(
                """select sh.*, m.title, m.body, m.authority, m.version, m.body_sha256, m.label_ids, m.status as mem_status,
                          p.active as owner_active, p.is_service as owner_is_service
                   from memory_share sh
                   join memory m on m.memory_id = sh.memory_id
                   join principal p on p.principal_id = sh.owner_id
                   where sh.share_id = %s for update""",
                (share_id,),
            ).fetchone()
            if (
                not row
                or row["recipient_id"] != body.actor
                or row["status"] == "revoked"
                or row["mem_status"] != "active"
                or not row["owner_active"]
                or row["owner_is_service"]
            ):
                raise HTTPException(404, "unknown memory share")
            if not share_barriers_compatible(conn, row["owner_id"], body.actor):
                raise HTTPException(403, "ethical wall conflict prevents inheriting this shared memory")
            if not label_set_readable(row.get("label_ids") or [], set(viewer_permitted(conn, body.actor))):
                raise HTTPException(403, "you lack required entitlements for this shared memory")
            act_as(conn, body.actor)
            if body.action in ("accept", "reaccept"):
                updated = conn.execute(
                    """
                    update memory_share
                    set status = 'accepted',
                        accepted_version = %s,
                        accepted_sha256 = %s,
                        accepted_title = %s,
                        accepted_body = %s,
                        accepted_authority = %s,
                        updated_at = now()
                    where share_id = %s
                    returning *
                    """,
                    (
                        row["version"],
                        row["body_sha256"],
                        row["title"],
                        row["body"],
                        row["authority"],
                        share_id,
                    ),
                ).fetchone()
            elif body.action == "decline":
                updated = conn.execute(
                    """
                    update memory_share
                    set status = 'declined',
                        accepted_version = null,
                        accepted_sha256 = null,
                        accepted_title = null,
                        accepted_body = null,
                        accepted_authority = null,
                        updated_at = now()
                    where share_id = %s
                    returning *
                    """,
                    (share_id,),
                ).fetchone()
            else:
                updated = conn.execute(
                    "update memory_share set status = 'muted', updated_at = now() where share_id = %s returning *",
                    (share_id,),
                ).fetchone()
            return dict(updated)

    @router.delete("/v1/memory-shares/{share_id}")
    def revoke_memory_share(share_id: str, actor: str, _=EdgeOrCoreCaller) -> dict[str, Any]:
        with db.tx() as conn:
            require_active_principal(conn, actor)
            _require_memory_enabled(conn, actor)
            row = conn.execute(
                "select * from memory_share where share_id = %s for update", (share_id,)
            ).fetchone()
            if not row or actor not in (row["owner_id"], row["recipient_id"]):
                raise HTTPException(404, "unknown memory share")
            act_as(conn, actor)
            conn.execute(
                """
                update memory_share
                set status = 'revoked',
                    accepted_version = null,
                    accepted_sha256 = null,
                    accepted_title = null,
                    accepted_body = null,
                    accepted_authority = null,
                    updated_at = now()
                where share_id = %s
                """,
                (share_id,),
            )
            return {"revoked": True, "share_id": share_id}
