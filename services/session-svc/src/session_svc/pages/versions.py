from __future__ import annotations

import hashlib
import json
import secrets
from typing import Any

from conclave_labels import label_set_readable
from fastapi import HTTPException

from session_svc.documents.artifacts.content_scan import _scan_inline_dlp
from session_svc.features.evaluation import is_feature_enabled
from session_svc.governance.compliance.release_rules import never_released_groups
from session_svc.governance.content_guard.checking import (
    check_text_dlp_global,
    classify_and_check_room_content,
)
from session_svc.notifications.event_notices.common import principal_name
from session_svc.pages.access import _page, _version
from session_svc.pages.schemas import (
    FEATURE,
    MAX_HTML_BYTES,
    MAX_VERSIONS,
    NOT_FOUND,
    SAVED_STAYS,
    STORE_FEATURE,
)
from session_svc.pages.sharing import _share_out, can_decide_page_share
from session_svc.spaces.epochs import epoch_info
from session_svc.spaces.membership.acting_for import act_as


def _labels_for(
    conn, *, space: dict, epoch: int, actor: str | None, texts: list[str], existing: list[int]
) -> list[int]:
    hit = _scan_inline_dlp(conn, *texts)
    if hit:
        raise HTTPException(400, f"page blocked by data loss prevention policy ({hit})")
    labels = classify_and_check_room_content(
        conn,
        space=space,
        actor=actor,
        texts=texts,
        existing_label_ids=existing,
        epoch=epoch,
        enforce_actor=actor is not None,
        enforce_epoch=True,
        enforce_epoch_on_existing=False,
        include_space_admission=actor is not None,
    )
    info = epoch_info(conn, space["space_id"], epoch)
    if not label_set_readable(labels, set(info["permitted_label_ids"]) if info else set()):
        raise HTTPException(403, "this page holds data that not everyone in the session may see")
    return labels


def _save_version(
    conn,
    *,
    space_id: str,
    owner: str,
    page_id: str | None,
    title: str,
    description: str,
    html: str,
    epoch: int,
    label_ids: list[int],
    audience: str | None,
    note: str,
    task_id: str | None = None,
) -> dict[str, Any]:
    data = html.encode("utf-8")
    if len(data) > MAX_HTML_BYTES:
        raise HTTPException(413, f"a page can be at most {MAX_HTML_BYTES // 1_000_000} MB")
    act_as(conn, owner)
    if page_id:
        page = _page(conn, page_id, lock=True)
        if page["owner_id"] != owner or page["space_id"] != space_id or page["archived_at"]:
            raise HTTPException(404, NOT_FOUND)
        label_ids = sorted(
            set(label_ids) | set(_version(conn, page_id, page["current_version"])["label_ids"])
        )
        version = page["current_version"] + 1
        if version > MAX_VERSIONS:
            raise HTTPException(409, "this page has too many versions; publish a new page")
        conn.execute(
            """update shared_page set current_version = %s, audience = coalesce(%s, audience), updated_at = now()
               where page_id = %s""",
            (version, audience, page_id),
        )
    else:
        page_id, version = f"pg_{secrets.token_hex(12)}", 1
        conn.execute(
            "insert into shared_page (page_id, space_id, owner_id, audience) values (%s, %s, %s, %s)",
            (page_id, space_id, owner, audience or "session"),
        )
    conn.execute(
        """insert into shared_page_version (page_id, version, title, description, html, content_sha256, size_bytes, epoch,
                                            label_ids, task_id, created_by, note)
           values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
        (
            page_id,
            version,
            title.strip(),
            description.strip(),
            html,
            hashlib.sha256(data).hexdigest(),
            len(data),
            epoch,
            label_ids,
            task_id,
            owner,
            note.strip(),
        ),
    )
    return {
        "page_id": page_id,
        "version": version,
        "title": title.strip(),
        "url": f"/a/{page_id}",
        "label_ids": label_ids,
    }


def _page_out(
    conn, page: dict[str, Any], viewer: str, found: dict[int, dict[str, Any]], via: str
) -> dict[str, Any]:
    newest = found[max(found)]
    mine = page["owner_id"] == viewer
    space = conn.execute("select name, kind from space where space_id = %s", (page["space_id"],)).fetchone()
    out: dict[str, Any] = {
        "page_id": page["page_id"],
        "title": newest["title"],
        "description": newest["description"],
        "version": newest["version"],
        "content_sha256": newest["content_sha256"],
        "updated_at": newest["created_at"],
        "owner_id": page["owner_id"],
        "owner_name": principal_name(conn, page["owner_id"]),
        "via": via,
        "is_owner": mine,
        "audience": page["audience"],
        "archived": bool(page["archived_at"]),
    }
    if via != "shared":
        out.update(
            space_id=page["space_id"],
            space_name=space["name"],
            space_kind=space["kind"],
            current_version=page["current_version"],
            versions=[
                {
                    "version": v["version"],
                    "title": v["title"],
                    "note": v["note"],
                    "created_at": v["created_at"],
                }
                for v in sorted(found.values(), key=lambda v: -v["version"])
            ],
        )
    if mine:
        shares = conn.execute(
            "select * from shared_page_share where page_id = %s order by created_at desc limit 50",
            (page["page_id"],),
        ).fetchall()
        out["shares"] = [_share_out(conn, dict(s)) for s in shares]
        out["never_widens"] = bool(never_released_groups(conn, newest["label_ids"]))
        out["opened_by"] = conn.execute(
            """select v.principal_id, p.display_name, max(v.last_seen_at) as last_seen_at, sum(v.opens)::int as opens
               from shared_page_view v join principal p using (principal_id)
               where v.page_id = %s and v.principal_id <> %s
               group by v.principal_id, p.display_name order by 3 desc limit 50""",
            (page["page_id"], viewer),
        ).fetchall()
    return out


def store_enabled(conn, page: dict[str, Any], principal_id: str) -> bool:
    """Whether this person can use what is saved on the page. The room it was made in can have a rule of its own."""
    return is_feature_enabled(conn, STORE_FEATURE, principal_id, space_id=page["space_id"])


def _saves(conn, page_id: str, version: int) -> bool:
    """Whether people can save things on it (`saved_items`), which whoever checks it is told. However its code gets there."""
    row = conn.execute(
        "select html like %s and html like %s as yes from shared_page_version where page_id = %s and version = %s",
        ("%conclave%", "%store%", page_id, version),
    ).fetchone()
    return bool(row and row["yes"])


def _check_saved(conn, page_id: str) -> None:
    """What people saved goes out with a page, and until then it was only checked for its own session."""
    texts = [
        f"{r['key']}\n{json.dumps(r['value'], ensure_ascii=False)}"
        for r in conn.execute(
            "select key, value from shared_page_item where page_id = %s and private_to = '' and value is not null",
            (page_id,),
        ).fetchall()
    ]
    try:
        hit = _scan_inline_dlp(conn, *texts)
        check_text_dlp_global(conn, texts=texts, actor=None)
    except HTTPException as exc:
        raise HTTPException(409, SAVED_STAYS) from exc
    if hit:
        raise HTTPException(409, SAVED_STAYS)


def _lock_share(conn, share_id: str) -> dict[str, Any]:
    row = conn.execute(
        "select * from shared_page_share where share_id = %s for update", (share_id,)
    ).fetchone()
    if not row:
        raise HTTPException(404, "request not found")
    return dict(row)


def pending_for(conn, viewer: str) -> list[dict[str, Any]]:
    """The requests this person can decide now, for the inbox and its count."""
    if not is_feature_enabled(conn, FEATURE, viewer):
        return []
    rows = conn.execute(
        """select s.*, v.title, v.size_bytes from shared_page_share s join shared_page_version v using (page_id, version)
           where s.status = 'pending' and s.requested_by <> %s
             and exists (select 1 from principal_permission where principal_id = %s and permission = 'pages.approve')
           order by s.created_at desc limit 200""",
        (viewer, viewer),
    ).fetchall()
    return [
        {**_share_out(conn, dict(r)), "title": r["title"], "can_decide": True}
        for r in rows
        if can_decide_page_share(conn, dict(r), viewer)[0]
    ]


def published_in_run(conn, root_task_id: str) -> list[dict[str, str]]:
    """The pages a run made or changed, its subagents' too, in the order it first did."""
    rows = conn.execute(
        """select v.page_id from shared_page_version v join task t on t.task_id = v.task_id
           join shared_page p on p.page_id = v.page_id
           where t.root_task_id = %s and p.archived_at is null
           group by v.page_id order by min(v.created_at), v.page_id limit 6""",
        (root_task_id,),
    ).fetchall()
    return [{"page_id": r["page_id"]} for r in rows]
