"""Epoch lifecycle: a space's scope is fixed for the life of an epoch.

* Private and personal spaces: any membership or entitlement change ends the epoch and starts a new one.
* Division spaces: scope is declared, so joins and leaves change nothing; a member who stops meeting the
  admission policy is removed. A new epoch starts only when the admission policy itself changes.
"""

from __future__ import annotations

import json

import psycopg
from conclave_policy import compute_scope

from .live import hub


def members(conn: psycopg.Connection, space_id: str) -> list[str]:
    rows = conn.execute("select principal_id from space_member where space_id = %s order by principal_id", (space_id,))
    return [r["principal_id"] for r in rows.fetchall()]


def settle_entitlements(conn: psycopg.Connection, principal_ids: list[str]) -> None:
    """Wait for changes of these people's groups that are being saved, and hold off new ones until this is saved. A
    change locks the person's spaces first, so it can't see a join that isn't saved yet. The caller holds the space."""
    if isinstance(principal_ids, (str, bytes)):
        raise TypeError("settle_entitlements expects a list of principal IDs, not a string")
    ids = sorted({str(p) for p in principal_ids if p})
    if not ids:
        return
    conn.execute(
        "select 1 from principal where principal_id = any(%s) order by principal_id for share", (ids,)
    ).fetchall()


def start_new_epoch(conn: psycopg.Connection, space: dict, end_reason: str | None) -> dict:
    """End the current epoch (if any) and start the next one, computed from who is in the space now."""
    space_id = space["space_id"]
    current = space["current_epoch"]
    if current:
        conn.execute(
            "update epoch set ended_at = now(), end_reason = %s where space_id = %s and epoch = %s and ended_at is null",
            (end_reason or "membership_changed", space_id, current),
        )
        if end_reason == "revocation":
            # Someone lost access: running work may hold data they can no longer see. That includes work still pinned to
            # an earlier epoch, which a join or a leave had left running: its epoch now counts as revoked too, so no
            # token is issued, nothing is read and nothing is sent under it.
            cancelled = conn.execute(
                """update task set status = 'cancelled', ended_at = now()
                   where space_id = %s and status = 'running'
                   returning task_id, root_task_id, epoch""",
                (space_id,),
            ).fetchall()
            if cancelled:
                conn.execute(
                    """update epoch set end_reason = 'revocation'
                       where space_id = %s and epoch = any(%s) and end_reason is distinct from 'revocation'""",
                    (space_id, sorted({r["epoch"] for r in cancelled})),
                )
                conn.execute(
                    "update approval set status = 'cancelled', decided_at = now() where task_id = any(%s) and status = 'pending'",
                    ([r["task_id"] for r in cancelled],),
                )
                for root_tid, ep in {(r["root_task_id"], r["epoch"]) for r in cancelled}:
                    hub.clear_task(space_id, root_tid, ep, terminal=True, conn=conn)
    participants = members(conn, space_id)
    if space["kind"] != "division":
        settle_entitlements(conn, participants)
    scope = compute_scope(conn, space, participants)
    nxt = current + 1
    conn.execute(
        """
        insert into epoch (space_id, epoch, participants, audience, permitted_label_ids, plabels_hash)
        values (%s, %s, %s, %s, %s, %s)
        """,
        (space_id, nxt, scope.participants, json.dumps(scope.audience), scope.permitted_label_ids, scope.plabels_hash),
    )
    conn.execute("update space set current_epoch = %s where space_id = %s", (nxt, space_id))
    space["current_epoch"] = nxt
    hub.publish_space_event(space_id, "epoch", epoch=nxt, conn=conn)
    return epoch_info(conn, space_id, nxt)


def epoch_info(conn: psycopg.Connection, space_id: str, epoch: int) -> dict:
    row = conn.execute(
        """
        select e.space_id, e.epoch, s.kind, e.participants, e.permitted_label_ids, e.plabels_hash,
               e.ended_at is not null as ended, e.end_reason, s.division_id
        from epoch e join space s using (space_id)
        where e.space_id = %s and e.epoch = %s
        """,
        (space_id, epoch),
    ).fetchone()
    return row
