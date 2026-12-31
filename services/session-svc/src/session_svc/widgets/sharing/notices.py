from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from session_svc.approvals.stage_approval import resolve_target_principals
from session_svc.memory.sharing_barriers import member_divisions
from session_svc.notifications.event_notices.common import principal_name
from session_svc.notifications.notify import notify
from session_svc.pages.sharing import _target_words
from session_svc.widgets.sharing.rules import _opens, can_decide_widget_share
from session_svc.widgets.sharing.schemas import APPROVE_STAGE


def _words(share: dict[str, Any]) -> tuple[str, str]:
    """What it is called, and where it is."""
    return (
        ("board", f"/board/{share['board_id']}")
        if share["kind"] == "board"
        else ("widget", f"/board#{share['widget_id']}")
    )


def _ask_approvers(conn, share: dict[str, Any], *, reminder: bool = False) -> list[str]:
    people: set[str] = set()
    for division in [*member_divisions(conn, share["requested_by"]), None]:
        people.update(resolve_target_principals(conn, APPROVE_STAGE, division_id=division))
    able = [p for p in sorted(people) if can_decide_widget_share(conn, share, p)[0]]
    when, what = datetime.now(UTC).strftime("%Y%m%d%H"), _words(share)[0]
    notify(
        conn,
        able,
        kind="widget.approval_requested",
        severity="action",
        title=f"{'Reminder: ' if reminder else ''}Check a {what} before it is shared: {share['title']}",
        safe_title=f"A {what} is waiting for your check before it is shared",
        body=f"{principal_name(conn, share['requested_by'])} wants to share it with {_target_words(conn, share['targets'])}.",
        link="/inbox",
        label_ids=share["label_ids"],
        dedupe_key=f"widget_share:{share['share_id']}:{when if reminder else 'first'}",
        source={"widget_share_id": share["share_id"], "stage": int(share["current_stage"]) + 1},
    )
    return able


def _tell_named(conn, share: dict[str, Any]) -> None:
    """Only people who were named: a whole team finds it on Home. No title, as a notification can't check it."""
    named = [t.removeprefix("user:") for t in share["targets"] if t.startswith("user:")]
    what, where = _words(share)
    board = share["board_id"]
    notify(
        conn,
        [p for p in named if _opens(conn, share | ({"label_ids": []} if board else {}), p)],
        kind="widget.shared",
        title=f"{principal_name(conn, share['requested_by'])} shared a {what} with you",
        link=where if board else f"/board#{share['share_id']}",
        dedupe_key=f"widget_shared:{board or share['share_id']}",
        source={"share_id": share["share_id"]},
    )
