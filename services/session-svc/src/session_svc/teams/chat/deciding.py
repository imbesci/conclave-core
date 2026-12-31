from __future__ import annotations

from conclave_db import Database
from fastapi import HTTPException

from session_svc.approvals.deciding import _decide_approval_in_tx
from session_svc.notifications.event_notices.settling import load_approval
from session_svc.teams.bridge.cards import approval_outcome, reply_binding
from session_svc.teams.bridge.publishing import publish_approval_to_bridges
from session_svc.teams.chat.linking import _open, _reply
from session_svc.teams.chat.schemas import ChatEventIn
from session_svc.teams.chat.service_urls import NAMES
from session_svc.teams.chat.visibility import outside_block


def _can_view_approval(conn, a: dict, pid: str) -> bool:
    """True only when ``pid`` is a live authorized party to ``a`` (via the shared ``viewer_access`` rule)."""
    from session_svc.access.viewer_access.approvals import viewer_may_read_approval

    return viewer_may_read_approval(conn, a, pid, include_future_stages=True, allow_division_compliance=False)


def _decide(conn, db: Database, provider: str, e: ChatEventIn, pid: str) -> list[dict]:
    a = load_approval(conn, e.approval_id) if e.approval_id and e.allow is not None else None
    gone = [_reply("This approval isn’t available to you.", private=True)]
    if not a:
        return gone
    if e.scope == "channel" and not reply_binding(conn, provider, e.conversation_id, a["space_id"]):
        return gone
    if not _can_view_approval(conn, a, pid):
        return gone
    if a["status"] != "pending":
        return [_reply(approval_outcome(conn, a), replace=True, links=_open(f"/inbox/{a['approval_id']}"))]
    if outside_block(conn, provider, a, in_channel=e.scope == "channel"):
        return [
            _reply(
                "This one has to be decided in Conclave.",
                private=True,
                links=_open(f"/inbox/{a['approval_id']}"),
            )
        ]
    conn.execute("select set_config('conclave.actor', %s, true)", (f"{pid} (via {NAMES[provider]})",))
    before = int(a["current_stage"] or 0)
    try:
        with conn.transaction():
            done = _decide_approval_in_tx(conn, a["approval_id"], pid, bool(e.allow))
    except HTTPException as exc:
        if exc.status_code == 403:
            return [_reply("You can’t decide this approval.", private=True)]
        if (
            exc.status_code == 409
            and isinstance(exc.detail, dict)
            and exc.detail.get("error") == "check_required"
        ):
            return [
                _reply(
                    str(exc.detail.get("reason") or "This must be checked in Conclave first."),
                    private=True,
                    links=_open(f"/inbox/{a['approval_id']}"),
                )
            ]
        return [
            _reply(
                "This approval is no longer waiting.", private=True, links=_open(f"/inbox/{a['approval_id']}")
            )
        ]
    if done["status"] != "pending" or int(done["current_stage"] or 0) != before:
        space = conn.execute("select * from space where space_id = %s", (a["space_id"],)).fetchone()
        publish_approval_to_bridges(conn, space=space, epoch=a["epoch"], approval=done, is_update=True)
    if done["status"] != "pending":
        conn.execute(
            "insert into run_wake (kind, ref_id) values ('approval', %s) on conflict do nothing",
            (a["approval_id"],),
        )
    return [
        _reply(approval_outcome(conn, {**a, **done}), replace=True, links=_open(f"/inbox/{a['approval_id']}"))
    ]
