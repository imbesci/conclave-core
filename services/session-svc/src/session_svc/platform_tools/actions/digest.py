from __future__ import annotations

from typing import Any, Literal

from conclave_labels import label_set_readable
from fastapi import HTTPException

from session_svc.access.viewer_access.rooms import room_scope
from session_svc.platform_tools.actions.common import ShortStr
from session_svc.platform_tools.making.inputs import Input
from session_svc.platform_tools.making.proposals import Ask, Proposal


class DigestMarkIn(Input):
    item_id: ShortStr
    status: Literal["active", "saved", "dismissed", "acted"]


def _digest_mark_find(conn, ask: Ask) -> dict:
    item = conn.execute("select * from digest_item where item_id = %s", (ask.args.item_id,)).fetchone()
    if not item:
        raise HTTPException(404, "unknown digest item")
    return {"item_id": item["item_id"], "space_id": item["space_id"]}


def _digest_mark_card(conn, ask: Ask, plan: dict) -> Proposal:
    person = ask.who.principal_id
    item = conn.execute("select * from digest_item where item_id = %s", (plan["item_id"],)).fetchone()
    if not item:
        raise HTTPException(404, "unknown digest item")
    space, min_epoch, mine = room_scope(conn, item["space_id"], person)
    if (
        (item["principal_id"] and item["principal_id"] != person)
        or (space["kind"] == "private" and item["epoch"] < min_epoch)
        or not label_set_readable(item["label_ids"], mine)
    ):
        raise HTTPException(404, "unknown digest item")
    return Proposal(
        [("Digest item", item["title"]), ("New status", ask.args.status)],
        f"Mark Daily Digest item '{item['title']}' as {ask.args.status}.",
        plan,
        elsewhere=True,
        labels=sorted({*ask.labels, *(item["label_ids"] or [])}),
    )


def _digest_mark_make(conn, ask: Ask, plan: dict) -> tuple[str, str, dict[str, Any]]:
    person = ask.who.principal_id
    item = conn.execute("select * from digest_item where item_id = %s", (plan["item_id"],)).fetchone()
    if not item:
        raise HTTPException(404, "unknown digest item")
    space, min_epoch, mine = room_scope(conn, item["space_id"], person)
    if (
        (item["principal_id"] and item["principal_id"] != person)
        or (space["kind"] == "private" and item["epoch"] < min_epoch)
        or not label_set_readable(item["label_ids"], mine)
    ):
        raise HTTPException(404, "unknown digest item")
    conn.execute(
        """insert into digest_user_state (item_id, principal_id, status, updated_at)
           values (%s, %s, %s, now())
           on conflict (item_id, principal_id) do update
             set status = excluded.status, updated_at = now()""",
        (plan["item_id"], person, ask.args.status),
    )
    return "digest_item", plan["item_id"], {"item_id": plan["item_id"], "status": ask.args.status}
