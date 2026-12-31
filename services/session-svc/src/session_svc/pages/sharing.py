from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted

from session_svc.approvals.stage_approval import (
    can_decide_staged_request,
    resolve_target_principals,
    window_over,
)
from session_svc.memory.sharing_barriers import member_divisions
from session_svc.notifications.event_notices.common import principal_name
from session_svc.notifications.event_notices.settling import settle_page_share
from session_svc.notifications.notify import notify
from session_svc.pages.access import _behind_a_wall, _page, _version
from session_svc.pages.schemas import APPROVE_STAGE
from session_svc.tasks.supervised import supervise


def _deciding_divisions(conn, share: dict[str, Any], page: dict[str, Any]) -> list[str | None]:
    """A division's approver covers pages from its rooms. Other sessions have no division, so the owner's count."""
    space = conn.execute("select division_id from space where space_id = %s", (page["space_id"],)).fetchone()
    if space and space["division_id"]:
        return [space["division_id"]]
    return [*sorted(member_divisions(conn, share["requested_by"])), None]


def can_decide_page_share(conn, share: dict[str, Any], person: str) -> tuple[bool, str | None]:
    """A second person who holds `pages.approve` here and could read the version without this share."""
    page, ver = _page(conn, share["page_id"]), _version(conn, share["page_id"], share["version"])
    if page["archived_at"] or not ver:
        return False, "the page is gone"
    if person == page["owner_id"]:
        return False, "somebody else has to check your own page"
    why: str | None = None
    for division in _deciding_divisions(conn, share, page):
        ok, why = can_decide_staged_request(
            conn,
            share,
            person,
            division_id=division,
            self_deny_msg="somebody else has to check your own page",
        )
        if ok:
            break
    else:
        return False, why
    if _behind_a_wall(conn, page["owner_id"], person, ver["label_ids"]) or not label_set_readable(
        ver["label_ids"], viewer_permitted(conn, person)
    ):
        return False, "you can't read what this page was made from"
    return True, None


def _approvers(conn, share: dict[str, Any]) -> list[str]:
    page = _page(conn, share["page_id"])
    people: set[str] = set()
    for division in _deciding_divisions(conn, share, page):
        people.update(resolve_target_principals(conn, APPROVE_STAGE, division_id=division))
    return [p for p in sorted(people) if can_decide_page_share(conn, share, p)[0]]


def _ask_approvers(conn, share: dict[str, Any], *, reminder: bool = False) -> list[str]:
    ver = _version(conn, share["page_id"], share["version"])
    people = _approvers(conn, share)
    when = datetime.now(UTC).strftime("%Y%m%d%H")
    notify(
        conn,
        people,
        kind="page.approval_requested",
        severity="action",
        title=f"{'Reminder: ' if reminder else ''}Check a page before it is shared: {ver['title']}",
        safe_title="A page is waiting for your check before it is shared",
        body=f"{principal_name(conn, share['requested_by'])} wants to share it with {_target_words(conn, share['targets'])}.",
        link="/inbox",
        label_ids=ver["label_ids"],
        dedupe_key=f"page_share:{share['share_id']}:{when if reminder else 'first'}",
        source={"page_share_id": share["share_id"], "stage": int(share["current_stage"]) + 1},
    )
    return people


def _target_names(conn, targets: list[str]) -> list[dict[str, str]]:
    ids: dict[str, list[str]] = {"user": [], "group": [], "division": []}
    for t in targets:
        kind, _, tid = t.partition(":")
        if kind in ids:
            ids[kind].append(tid)
    names: dict[str, str] = {"firm": "Everyone at the firm"}
    for kind, table, key in (
        ("user", "principal", "principal_id"),
        ("group", "acg_group", "group_id"),
        ("division", "division", "division_id"),
    ):
        if ids[kind]:
            for r in conn.execute(
                f"select {key} as id, display_name from {table} where {key} = any(%s)", (ids[kind],)
            ).fetchall():
                names[f"{kind}:{r['id']}"] = r["display_name"] or r["id"]
    return [
        {"target": t, "kind": t.partition(":")[0], "name": names.get(t, t.partition(":")[2])} for t in targets
    ]


def _target_words(conn, targets: list[str]) -> str:
    names = [t["name"] for t in _target_names(conn, targets)]
    return (
        names[0]
        if len(names) == 1
        else f"{', '.join(names[:3])}{f' and {len(names) - 3} more' if len(names) > 3 else ''}"
    )


def _share_out(conn, share: dict[str, Any], *, viewer: str | None = None) -> dict[str, Any]:
    keep = (
        "share_id", "page_id", "version", "content_sha256", "reason", "requested_by", "status", "decision_reason",
        "decided_by", "decided_at", "ended_by", "created_at", "ttl_hours",
    )  # fmt: skip
    out = {k: share[k] for k in keep}
    out["targets"] = _target_names(conn, share["targets"])
    out["requested_by_name"] = principal_name(conn, share["requested_by"])
    out["decided_by_name"] = principal_name(conn, share["decided_by"]) if share["decided_by"] else ""
    if viewer:
        out["can_decide"] = share["status"] == "pending" and can_decide_page_share(conn, share, viewer)[0]
    return out


def _end_share(
    conn, share: dict[str, Any], status: str, why: str, *, by: str | None = None
) -> dict[str, Any]:
    row = conn.execute(
        """update shared_page_share set status = %s, decision_reason = %s, ended_by = %s, updated_at = now()
           where share_id = %s returning *""",
        (status, why, by, share["share_id"]),
    ).fetchone()
    settle_page_share(conn, share["share_id"], why)
    return dict(row)


def _expire(conn, share: dict[str, Any]) -> None:
    _end_share(conn, share, "expired", "Nobody decided in time")
    ver = _version(conn, share["page_id"], share["version"])
    notify(
        conn,
        [share["requested_by"]],
        kind="approval.decided",
        title=f"Nobody checked your page in time: {ver['title']}",
        safe_title="A request to share a page ran out of time",
        body="It was not shared. You can ask again.",
        link=f"/a/{share['page_id']}",
        dedupe_key=f"page_share_dec:{share['share_id']}:expired",
        label_ids=ver["label_ids"],
        source={"page_share_id": share["share_id"]},
    )


def _open_shares(conn) -> list[dict]:
    return conn.execute(
        "select share_id as id, status as rev from shared_page_share where status = 'pending' order by created_at"
    ).fetchall()


def tend_share(conn, share_id: str) -> float | None:
    """Remind, or end what ran out of time. Seconds until the next look, or None once it is decided."""
    row = conn.execute(
        "select * from shared_page_share where share_id = %s for update", (share_id,)
    ).fetchone()
    if not row or row["status"] != "pending":
        return None
    share, now = dict(row), datetime.now(UTC)
    if window_over(share, share["ttl_hours"]):
        _expire(conn, share)
        return None
    due = (share["reminded_at"] or share["created_at"]) + timedelta(hours=share["reminder_hours"])
    if due <= now:
        _ask_approvers(conn, share, reminder=True)
        conn.execute("update shared_page_share set reminded_at = now() where share_id = %s", (share_id,))
        due = now + timedelta(hours=share["reminder_hours"])
    end = share["created_at"] + timedelta(hours=share["ttl_hours"])
    return (min(due, end) - now).total_seconds() + 1


supervise("page_share", open=_open_shares, tend=tend_share)
