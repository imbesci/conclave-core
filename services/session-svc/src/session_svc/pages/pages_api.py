"""Pages: web pages people and agents publish from a session, each opened at a link of its own.

Who may open one:
* Its session. Where a page is made sets who it starts with: the people in that session who may read what the page was
  made from (`audience` 'session'), or its owner alone ('owner'). The room's own rules decide, through `room_scope`.
* People it was shared with. Sharing past the session is a request for ONE version, and a second person who can read that
  version and holds `pages.approve` decides it. Once approved, the people named may open that version even if they couldn't
  read the data behind it. Temporal looks after the request (`supervise`): reminders, and an end when nobody decides.

What a share can't do, checked at every opening and not only when it was asked for:
* It never crosses an ethical wall between the owner and the viewer, nor a label's `none_of`.
* Content of a group marked "never release" (deal walls) stays with people who may read that content anyway.
* A new version is not covered by an old approval. People the page was shared with stay on the version that was checked.

The page's HTML leaves here only for a ticket (`/open`), which lives two minutes: its frame has no way to sign in.
"""

from __future__ import annotations

import hashlib
import json
import secrets
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_policy import groups_of, viewer_permitted
from conclave_service import EdgeOrCoreCaller, new_id, require_caller_roles
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field, field_validator

from session_svc.access.viewer_access import (
    effective_thread_visibility,
    own_rooms_scope,
    require_active_principal,
    room_scope,
    visible_artifact,
)
from session_svc.approvals.stage_approval import (
    WINDOW_OVER,
    advance_stage_decision,
    can_decide_staged_request,
    resolve_target_principals,
    window_over,
)
from session_svc.calculators.library import require_active_human
from session_svc.diagrams.diagrams_api import _require_active_task
from session_svc.documents.artifacts_api import _scan_inline_dlp, _task_taint_labels, _validate_clean_strings
from session_svc.features.features import is_feature_enabled
from session_svc.files.room_files import log_reads
from session_svc.governance.compliance import never_released_groups
from session_svc.governance.content_guard import check_text_dlp_global, classify_and_check_room_content
from session_svc.memory.engine import member_divisions, share_barriers_compatible
from session_svc.notifications.event_notices import principal_name, settle_page_share
from session_svc.notifications.notify import notify
from session_svc.pages.libraries import check_scripts
from session_svc.spaces.epochs import epoch_info
from session_svc.spaces.membership import act_as
from session_svc.tasks.supervised import supervise

AgentsOrCoreCaller = require_caller_roles(
    "agents:conclave-agents-worker", "agents:conclave-agents-api", "core:conclave-core"
)

FEATURE = "pages"
STORE_FEATURE = "pages.store"
LIBRARIES_FEATURE = "pages.libraries"
SAVED_STAYS = "something people saved on this page may not leave its session; remove it from the page first"
MAX_HTML_BYTES = 2_000_000
MAX_VERSIONS = 200
TICKET_SECONDS = 120
APPROVE_STAGE = {"kind": "permission", "id": "pages.approve", "label": "Page approver"}
NOT_FOUND = "page not found"


class PublishIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    title: str = Field(min_length=1, max_length=160)
    description: str = Field(default="", max_length=600)
    html: str | None = Field(default=None, min_length=1, max_length=MAX_HTML_BYTES)
    artifact_id: str | None = Field(default=None, max_length=120)
    page_id: str | None = Field(default=None, max_length=120)
    audience: Literal["session", "owner"] = "session"
    note: str = Field(default="", max_length=300)


class AgentPublishIn(BaseModel):
    title: str = Field(min_length=1, max_length=160)
    description: str = Field(default="", max_length=600)
    html: str = Field(min_length=1, max_length=MAX_HTML_BYTES)
    page_id: str | None = Field(default=None, max_length=120)
    only_me: bool = False
    note: str = Field(default="", max_length=300)


class PagePatchIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    audience: Literal["session", "owner"] | None = None
    archived: bool | None = None


class OpenIn(BaseModel):
    viewer: str = Field(min_length=1, max_length=120)
    version: int | None = Field(default=None, ge=1)
    share_id: str | None = Field(default=None, max_length=120)


class ShareIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    version: int = Field(ge=1)
    targets: list[str] = Field(min_length=1, max_length=20)
    reason: str = Field(default="", max_length=500)

    @field_validator("targets")
    @classmethod
    def _clean(cls, v: list[str]) -> list[str]:
        out = sorted({t.strip() for t in v if t.strip()})
        for t in out:
            kind, _, tid = t.partition(":")
            if t != "firm" and (kind not in ("user", "group", "division") or not tid or len(tid) > 160):
                raise ValueError("each target must be user:<id>, group:<id>, division:<id> or firm")
        if not out:
            raise ValueError("choose who to share with")
        return out


class ShareDecisionIn(BaseModel):
    principal_id: str = Field(min_length=1, max_length=120)
    allow: bool
    reviewed_sha256: str = Field(default="", max_length=80)
    reason: str = Field(default="", max_length=500)


class ShareEndIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)


def _require_enabled(conn, principal_id: str, space_id: str | None = None) -> None:
    if not is_feature_enabled(conn, FEATURE, principal_id, space_id=space_id):
        raise HTTPException(403, "pages are turned off")


def _page(conn, page_id: str, *, lock: bool = False) -> dict[str, Any]:
    row = conn.execute(
        f"select * from shared_page where page_id = %s{' for update' if lock else ''}", (page_id,)
    ).fetchone()
    if not row:
        raise HTTPException(404, NOT_FOUND)
    return dict(row)


_VERSION_META = "page_id, version, title, description, content_sha256, size_bytes, epoch, label_ids, task_id, created_by, note, created_at"


def _version(conn, page_id: str, version: int) -> dict[str, Any] | None:
    row = conn.execute(
        f"select {_VERSION_META} from shared_page_version where page_id = %s and version = %s",
        (page_id, version),
    ).fetchone()
    return dict(row) if row else None


def _through_session(conn, page: dict[str, Any], viewer: str) -> list[dict[str, Any]]:
    """The versions this person may open as somebody in the page's session, newest first."""
    if page["audience"] == "owner" and page["owner_id"] != viewer:
        return []
    try:
        _space, min_epoch, mine = room_scope(conn, page["space_id"], viewer)
    except HTTPException as exc:
        if exc.status_code == 404:
            return []
        raise
    rows = conn.execute(
        f"select {_VERSION_META} from shared_page_version where page_id = %s and epoch >= %s order by version desc",
        (page["page_id"], min_epoch),
    ).fetchall()
    return [dict(r) for r in rows if label_set_readable(r["label_ids"], mine)]


def viewer_targets(conn, viewer: str) -> list[str]:
    """Everything a share could name that means this person."""
    groups = [f"group:{g}" for g in groups_of(conn, viewer) if not g.startswith("user:")]
    divisions = [f"division:{d}" for d in member_divisions(conn, viewer)]
    return ["firm", f"user:{viewer}", *groups, *divisions]


def _behind_a_wall(conn, owner: str, viewer: str, label_ids: list[int]) -> bool:
    """Walls no approval opens: a conflict between the two people's sides, or a label that shuts the viewer's group out."""
    if not share_barriers_compatible(conn, owner, viewer):
        return True
    return bool(
        label_ids
        and conn.execute(
            "select 1 from label where label_id = any(%s) and none_of && %s::text[] limit 1",
            (label_ids, sorted(groups_of(conn, viewer))),
        ).fetchone()
    )


def _share_opens(conn, page: dict[str, Any], ver: dict[str, Any], viewer: str) -> bool:
    if _behind_a_wall(conn, page["owner_id"], viewer, ver["label_ids"]):
        return False
    if never_released_groups(conn, ver["label_ids"]):
        return label_set_readable(ver["label_ids"], viewer_permitted(conn, viewer))
    return True


def _through_shares(conn, page: dict[str, Any], viewer: str) -> list[dict[str, Any]]:
    """The versions an approved share opens to this person, newest first."""
    rows = conn.execute(
        f"""select {", ".join("v." + c.strip() for c in _VERSION_META.split(","))}
            from shared_page_version v
            where v.page_id = %s and exists (
              select 1 from shared_page_share s
              where s.page_id = v.page_id and s.version = v.version and s.status = 'approved'
                and s.content_sha256 = v.content_sha256 and s.targets && %s::text[])
            order by v.version desc""",
        (page["page_id"], viewer_targets(conn, viewer)),
    ).fetchall()
    return [dict(r) for r in rows if _share_opens(conn, page, dict(r), viewer)]


def resolve_access(conn, page: dict[str, Any], viewer: str) -> tuple[dict[int, dict[str, Any]], str]:
    """Every version this person may open, by number, and how they got in: 'owner', 'session' or 'shared'."""
    require_active_principal(conn, viewer)
    if page["archived_at"] and page["owner_id"] != viewer:
        raise HTTPException(404, NOT_FOUND)
    inside = _through_session(conn, page, viewer)
    found = {v["version"]: v for v in ([] if page["archived_at"] else _through_shares(conn, page, viewer))}
    found.update({v["version"]: v for v in inside})
    if not found:
        raise HTTPException(404, NOT_FOUND)
    via = "shared" if not inside else "owner" if page["owner_id"] == viewer else "session"
    return found, via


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
    """Whether people can save things on it (`page_items`), which whoever checks it is told. However its code gets there."""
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


def build_pages_router(db: Database) -> APIRouter:
    router = APIRouter()

    @router.post("/v1/spaces/{space_id}/pages", status_code=201)
    def publish(space_id: str, body: PublishIn, _=EdgeOrCoreCaller) -> dict[str, Any]:
        """Publish a page, or a new version of one, from HTML or from an HTML file in the session."""
        _validate_clean_strings(body.model_dump())
        if (body.html is None) == (body.artifact_id is None):
            raise HTTPException(422, "give either html or artifact_id")
        with db.tx() as conn:
            require_active_human(conn, body.actor)
            space, _min, _mine = room_scope(conn, space_id, body.actor)
            _require_enabled(conn, body.actor, space_id)
            if space.get("archived_at"):
                raise HTTPException(409, "this session is closed")
            epoch, existing, html = int(space["current_epoch"]), [], body.html
            if body.artifact_id:
                art, _space, _labels = visible_artifact(conn, body.artifact_id, body.actor, space_id=space_id)
                if art["render_mode"] != "html" or not art["inline_content"]:
                    raise HTTPException(422, "only an HTML file can become a page")
                html, existing = art["inline_content"], list(art["label_ids"])
                epoch = min(epoch, int(art["epoch"])) if space["kind"] == "private" else epoch
            labels = _labels_for(
                conn,
                space=space,
                epoch=int(space["current_epoch"]),
                actor=body.actor,
                texts=[html, body.title, body.description, body.note],
                existing=existing,
            )
            return _save_version(
                conn,
                space_id=space_id,
                owner=body.actor,
                page_id=body.page_id,
                title=body.title,
                description=body.description,
                html=html,
                epoch=epoch,
                label_ids=labels,
                note=body.note,
                audience=body.audience if "audience" in body.model_fields_set else None,
            )

    @router.get("/v1/pages")
    def list_pages(viewer: str, _=EdgeOrCoreCaller) -> list[dict[str, Any]]:
        """The pages this person can open: their own, their sessions', and those shared with them."""
        with db.tx() as conn:
            own_rooms_scope(conn, viewer)
            _require_enabled(conn, viewer)
            rows = conn.execute(
                """select p.* from shared_page p
                   where (p.archived_at is null or p.owner_id = %(me)s)
                     and (p.space_id in (select space_id from space_member where principal_id = %(me)s)
                          or exists (select 1 from shared_page_share s where s.page_id = p.page_id and s.status = 'approved'
                                       and s.targets && %(targets)s::text[]))
                   order by p.updated_at desc limit 200""",
                {"me": viewer, "targets": viewer_targets(conn, viewer)},
            ).fetchall()
            out = []
            for r in rows:
                try:
                    found, via = resolve_access(conn, dict(r), viewer)
                except HTTPException:
                    continue
                item = _page_out(conn, dict(r), viewer, found, via)
                shares = item.pop("shares", [])
                item["share_state"] = next(
                    (s for s in ("pending", "approved") if any(x["status"] == s for x in shares)), ""
                )
                for heavy in ("versions", "opened_by", "never_widens"):
                    item.pop(heavy, None)
                out.append(item)
            return out

    @router.get("/v1/pages/share-targets")
    def share_targets(viewer: str, _=EdgeOrCoreCaller) -> dict[str, Any]:
        """Teams a person can name. Only their own: a group's name can give a deal away."""
        with db.tx() as conn:
            require_active_human(conn, viewer)
            _require_enabled(conn, viewer)
            named = [t for t in viewer_targets(conn, viewer) if t != "firm" and not t.startswith("user:")]
            return {
                "targets": [
                    *_target_names(conn, ["firm"]),
                    *sorted(_target_names(conn, named), key=lambda t: t["name"].lower()),
                ]
            }

    @router.get("/v1/pages/{page_id}")
    def get_page(
        page_id: str, viewer: str, share_id: str | None = None, _=EdgeOrCoreCaller
    ) -> dict[str, Any]:
        with db.tx() as conn:
            require_active_principal(conn, viewer)
            _require_enabled(conn, viewer)
            page = _page(conn, page_id)
            if share_id:
                share = _lock_share(conn, share_id)
                if share["page_id"] != page_id or not can_decide_page_share(conn, share, viewer)[0]:
                    raise HTTPException(404, NOT_FOUND)
                ver = _version(conn, page_id, share["version"])
                return {
                    **_page_out(conn, page, viewer, {ver["version"]: ver}, "shared"),
                    "via": "review",
                    "review": _share_out(conn, share, viewer=viewer),
                    "saves": _saves(conn, page_id, ver["version"]),
                    "store": store_enabled(conn, page, viewer),
                }
            found, via = resolve_access(conn, page, viewer)
            store = store_enabled(conn, page, viewer)
            frozen = conn.execute(
                "select held_at is not null as yes from space where space_id = %s", (page["space_id"],)
            ).fetchone()["yes"]
            out = _page_out(conn, page, viewer, found, via)
            return {
                **out,
                "store": store,
                "frozen": frozen,
                "saves": (frozen or not store) and _saves(conn, page_id, out["version"]),
            }

    @router.post("/v1/pages/{page_id}/open")
    def open_page(page_id: str, body: OpenIn, _=EdgeOrCoreCaller) -> dict[str, Any]:
        """A ticket for one version's HTML, good for two minutes."""
        with db.tx() as conn:
            require_active_principal(conn, body.viewer)
            _require_enabled(conn, body.viewer)
            page = _page(conn, page_id)
            if body.share_id:
                share = _lock_share(conn, body.share_id)
                if share["page_id"] != page_id or not can_decide_page_share(conn, share, body.viewer)[0]:
                    raise HTTPException(404, NOT_FOUND)
                version = share["version"]
            else:
                found, _via = resolve_access(conn, page, body.viewer)
                version = body.version or max(found)
                if version not in found:
                    raise HTTPException(404, NOT_FOUND)
                conn.execute(
                    """insert into shared_page_view (page_id, principal_id, version) values (%s, %s, %s)
                       on conflict (page_id, principal_id, version)
                       do update set last_seen_at = now(), opens = shared_page_view.opens + 1""",
                    (page_id, body.viewer, version),
                )
            ticket = secrets.token_urlsafe(32)
            conn.execute("delete from ephemeral_token where kind = 'page_open' and expires_at < now()")
            conn.execute(
                """insert into ephemeral_token (kind, token_key, principal_id, payload, expires_at)
                   values ('page_open', %s, %s, %s::jsonb, now() + make_interval(secs => %s))""",
                (
                    hashlib.sha256(ticket.encode()).hexdigest(),
                    body.viewer,
                    json.dumps({"page_id": page_id, "version": version}),
                    TICKET_SECONDS,
                ),
            )
            return {"ticket": ticket, "version": version, "expires_in": TICKET_SECONDS}

    @router.get("/v1/page-content/{ticket}")
    def page_content(ticket: str, _=EdgeOrCoreCaller) -> dict[str, Any]:
        with db.tx() as conn:
            row = conn.execute(
                """select v.html, v.content_sha256 from ephemeral_token t
                   join principal p on p.principal_id = t.principal_id and p.active
                   join shared_page_version v on v.page_id = t.payload ->> 'page_id' and v.version = (t.payload ->> 'version')::int
                   where t.kind = 'page_open' and t.token_key = %s and t.expires_at > now()""",
                (hashlib.sha256(ticket.encode()).hexdigest(),),
            ).fetchone()
            if not row:
                raise HTTPException(404, NOT_FOUND)
            return dict(row)

    @router.patch("/v1/pages/{page_id}")
    def change_page(page_id: str, body: PagePatchIn, _=EdgeOrCoreCaller) -> dict[str, Any]:
        with db.tx() as conn:
            require_active_human(conn, body.actor)
            page = _page(conn, page_id, lock=True)
            if page["owner_id"] != body.actor:
                raise HTTPException(404, NOT_FOUND)
            act_as(conn, body.actor)
            conn.execute(
                """update shared_page set audience = coalesce(%s, audience), updated_at = now(),
                     archived_at = case when %s::boolean is null then archived_at when %s then coalesce(archived_at, now()) end
                   where page_id = %s""",
                (body.audience, body.archived, body.archived, page_id),
            )
            if body.archived:
                for s in conn.execute(
                    "select * from shared_page_share where page_id = %s and status in ('pending', 'approved') for update",
                    (page_id,),
                ).fetchall():
                    _end_share(
                        conn,
                        dict(s),
                        "revoked" if s["status"] == "approved" else "cancelled",
                        "The page was taken down",
                        by=body.actor,
                    )
            return {
                "page_id": page_id,
                "audience": body.audience or page["audience"],
                "archived": bool(page["archived_at"]) if body.archived is None else body.archived,
            }

    @router.post("/v1/pages/{page_id}/shares", status_code=201)
    def request_share(page_id: str, body: ShareIn, _=EdgeOrCoreCaller) -> dict[str, Any]:
        with db.tx() as conn:
            require_active_human(conn, body.actor)
            _require_enabled(conn, body.actor)
            page = _page(conn, page_id, lock=True)
            if page["owner_id"] != body.actor or page["archived_at"]:
                raise HTTPException(404, NOT_FOUND)
            ver = next(
                (v for v in _through_session(conn, page, body.actor) if v["version"] == body.version), None
            )
            if not ver:
                raise HTTPException(404, NOT_FOUND)
            allowed = set(viewer_targets(conn, body.actor))
            for t in body.targets:
                kind, _sep, tid = t.partition(":")
                if kind == "user":
                    known = conn.execute(
                        "select 1 from principal where principal_id = %s and active and not is_service",
                        (tid,),
                    ).fetchone()
                    if (
                        not known
                        or tid == body.actor
                        or _behind_a_wall(conn, body.actor, tid, ver["label_ids"])
                    ):
                        raise HTTPException(422, "this page can't be shared with everyone you picked")
                elif t not in allowed:
                    raise HTTPException(
                        422, "you can only share with teams you belong to, or with the whole firm"
                    )
            if conn.execute(
                """select 1 from message where space_id = %s and created_at <= %s
                     and (body ->> 'no_reshare' = 'true' or body ->> 'released' = 'true') limit 1""",
                (page["space_id"], ver["created_at"]),
            ).fetchone():
                raise HTTPException(
                    403,
                    "This session holds content that Compliance released to it alone, so its pages can't be shared further.",
                )
            _check_saved(conn, page_id)
            reason = body.reason.strip()
            check_text_dlp_global(conn, texts=[reason], actor=body.actor)
            if conn.execute(
                "select 1 from shared_page_share where page_id = %s and status = 'pending' limit 1",
                (page_id,),
            ).fetchone():
                raise HTTPException(409, "a request to share this page is already waiting; cancel it first")
            act_as(conn, body.actor)
            share = dict(
                conn.execute(
                    """insert into shared_page_share (share_id, page_id, version, content_sha256, targets, reason, requested_by, stages)
                   values (%s, %s, %s, %s, %s, %s, %s, %s::jsonb) returning *""",
                    (
                        new_id("pgs"),
                        page_id,
                        ver["version"],
                        ver["content_sha256"],
                        body.targets,
                        reason,
                        body.actor,
                        json.dumps([{**APPROVE_STAGE, "status": "pending"}]),
                    ),
                ).fetchone()
            )
            if not _ask_approvers(conn, share):
                raise HTTPException(
                    409,
                    "Nobody else who can approve pages is allowed to read what this one was made from, so it can't be shared.",
                )
            return _share_out(conn, share)

    @router.get("/v1/page-shares")
    def list_waiting(viewer: str, _=EdgeOrCoreCaller) -> list[dict[str, Any]]:
        with db.tx() as conn:
            require_active_principal(conn, viewer)
            return pending_for(conn, viewer)

    @router.post("/v1/page-shares/{share_id}/decide")
    def decide(share_id: str, body: ShareDecisionIn, _=EdgeOrCoreCaller) -> dict[str, Any]:
        with db.tx() as conn:
            require_active_human(conn, body.principal_id)
            late = _lock_share(conn, share_id)
            expired = window_over(late, late["ttl_hours"])
            if expired:
                _expire(conn, late)
        if expired:
            raise HTTPException(409, WINDOW_OVER)
        with db.tx() as conn:
            share = _lock_share(conn, share_id)
            page_id = share["page_id"]
            ok, why = can_decide_page_share(conn, share, body.principal_id)
            if not ok:
                raise HTTPException(
                    409 if share["status"] != "pending" else 403, why or "you can't decide this"
                )
            page, ver = _page(conn, page_id), _version(conn, page_id, share["version"])
            owner = page["owner_id"]
            if body.allow:
                if body.reviewed_sha256 != share["content_sha256"]:
                    raise HTTPException(409, "open the page and check it first")
                require_active_human(conn, owner)
                if not label_set_readable(ver["label_ids"], viewer_permitted(conn, owner)):
                    raise HTTPException(409, "the page's owner may no longer read what it was made from")
                _check_saved(conn, page_id)
            reason = body.reason.strip()
            check_text_dlp_global(conn, texts=[reason], actor=body.principal_id)
            act_as(conn, body.principal_id)
            stages, _outcome, idx = advance_stage_decision(
                share["stages"],
                share["current_stage"],
                principal_id=body.principal_id,
                allow=body.allow,
                reason=reason or None,
            )
            done = dict(
                conn.execute(
                    """update shared_page_share set status = %s, stages = %s::jsonb, current_stage = %s, decision_reason = %s,
                     decided_by = %s, decided_at = now(), updated_at = now() where share_id = %s returning *""",
                    (
                        "approved" if body.allow else "declined",
                        json.dumps(stages),
                        idx,
                        reason,
                        body.principal_id,
                        share_id,
                    ),
                ).fetchone()
            )
            who = principal_name(conn, body.principal_id)
            settle_page_share(
                conn,
                share_id,
                f"{'Approved' if body.allow else 'Declined'} by {who}",
                notify_users=(body.principal_id,),
            )
            notify(
                conn,
                [owner],
                kind="approval.decided",
                title=f"{'Your page is shared' if body.allow else 'Your page was not shared'}: {ver['title']}",
                safe_title="Your request to share a page was decided",
                link=f"/a/{page_id}",
                label_ids=ver["label_ids"],
                body=f"{who} {'approved' if body.allow else 'declined'} it.{f' {reason}' if reason else ''}",
                dedupe_key=f"page_share_dec:{share_id}",
                source={"page_share_id": share_id},
            )
            if body.allow:
                named = [t.removeprefix("user:") for t in share["targets"] if t.startswith("user:")]
                notify(
                    conn,
                    [p for p in named if _share_opens(conn, page, ver, p)],
                    kind="page.shared",
                    title=f"{principal_name(conn, owner)} shared a page with you",
                    link=f"/a/{page_id}",
                    dedupe_key=f"page_shared:{share_id}",
                    source={"page_id": page_id},
                )
            return _share_out(conn, done)

    @router.post("/v1/page-shares/{share_id}/end")
    def end_share(share_id: str, body: ShareEndIn, _=EdgeOrCoreCaller) -> dict[str, Any]:
        """Withdraw a request that waits, or take back a share: by the page's owner, or whoever approved it."""
        with db.tx() as conn:
            require_active_human(conn, body.actor)
            share = _lock_share(conn, share_id)
            if body.actor not in (share["requested_by"], share["decided_by"]):
                raise HTTPException(404, "request not found")
            if share["status"] not in ("pending", "approved"):
                raise HTTPException(409, f"this share is already {share['status']}")
            act_as(conn, body.actor)
            taken_back = share["status"] == "approved"
            why = f"{'Taken back' if taken_back else 'Withdrawn'} by {principal_name(conn, body.actor)}"
            return _share_out(
                conn, _end_share(conn, share, "revoked" if taken_back else "cancelled", why, by=body.actor)
            )

    @router.get("/v1/tasks/{task_id}/pages")
    def agent_list_pages(task_id: str, q: str = "", _=AgentsOrCoreCaller) -> dict[str, Any]:
        """`pages.list`: list active pages published in this session that the task may read."""
        from session_svc.files.uploads import _escape_ilike
        from session_svc.platform_tools.task_access import is_alone

        with db.tx() as conn:
            task, space, min_epoch, permitted = _require_active_task(conn, task_id, "pages.list")
            _require_enabled(conn, task["requested_by"], space["space_id"])
            alone = is_alone(conn, space)
            needle = q.strip()
            like = f"%{_escape_ilike(needle)}%" if needle else ""
            rows = conn.execute(
                """select p.page_id, p.owner_id, p.audience, p.current_version, p.updated_at,
                          v.title, v.description, v.epoch, v.label_ids, v.note
                   from shared_page p
                   join shared_page_version v
                     on v.page_id = p.page_id and v.version = p.current_version
                   where p.space_id = %(space)s and p.archived_at is null
                     and (p.audience <> 'owner' or (%(alone)s and p.owner_id = %(owner)s))
                     and (%(kind)s <> 'private' or (v.epoch >= %(min_ep)s and v.epoch <= %(max_ep)s))
                     and v.label_ids <@ %(permitted)s::int[]
                     and (%(like)s = '' or v.title ilike %(like)s escape '\\' or coalesce(v.description, '') ilike %(like)s escape '\\')
                   order by p.updated_at desc, p.page_id asc
                   limit 50""",
                {
                    "space": space["space_id"],
                    "alone": alone,
                    "owner": task["requested_by"],
                    "kind": space["kind"],
                    "min_ep": min_epoch,
                    "max_ep": int(task["epoch"]),
                    "permitted": sorted(permitted),
                    "like": like,
                },
            ).fetchall()
            items: list[dict[str, Any]] = []
            reads: list[tuple[str, list[int], dict[str, Any]]] = []
            for r in rows:
                items.append(
                    {
                        "page_id": r["page_id"],
                        "title": r["title"],
                        "description": r["description"],
                        "version": r["current_version"],
                        "audience": r["audience"],
                        "owner_id": r["owner_id"],
                        "url": f"/a/{r['page_id']}",
                        "updated_at": r["updated_at"],
                    }
                )
                reads.append(
                    (r["page_id"], list(r["label_ids"] or []), {"kind": "page", "title": r["title"]})
                )
            if reads:
                log_reads(conn, task, "artifacts", reads)
            return {"pages": items, "count": len(items)}

    @router.post("/v1/tasks/{task_id}/pages", status_code=201)
    def agent_publish(task_id: str, body: AgentPublishIn, _=AgentsOrCoreCaller) -> dict[str, Any]:
        """`pages.publish`: a page for the person who asked, or the next version of theirs. It can't share one."""
        _validate_clean_strings(body.model_dump())
        with db.tx() as conn:
            task, space, _min, _permitted = _require_active_task(conn, task_id, "pages.publish")
            require_active_human(conn, task["requested_by"])
            _require_enabled(conn, task["requested_by"], space["space_id"])
            check_scripts(
                body.html,
                libraries=is_feature_enabled(
                    conn, LIBRARIES_FEATURE, task["requested_by"], space_id=space["space_id"]
                ),
            )
            labels = _labels_for(
                conn,
                space=space,
                epoch=int(task["epoch"]),
                actor=None,
                texts=[body.html, body.title, body.description, body.note],
                existing=_task_taint_labels(conn, task, space),
            )
            epoch, labels, _root = effective_thread_visibility(
                conn, space, epoch=int(task["epoch"]), label_ids=labels, task=task
            )
            return _save_version(
                conn,
                space_id=space["space_id"],
                owner=task["requested_by"],
                page_id=body.page_id,
                title=body.title,
                description=body.description,
                html=body.html,
                epoch=epoch,
                label_ids=labels,
                note=body.note,
                task_id=task_id,
                audience="owner" if body.only_me else None,
            )

    @router.get("/v1/tasks/{task_id}/pages/{page_id}")
    def agent_read(task_id: str, page_id: str, _=AgentsOrCoreCaller) -> dict[str, Any]:
        """`pages.read`: the newest version's HTML, to change it. Only pages of this session, by the session's rules."""
        from session_svc.platform_tools.task_access import is_alone

        with db.tx() as conn:
            task, space, min_epoch, permitted = _require_active_task(conn, task_id, "pages.read")
            page = _page(conn, page_id)
            ver = _version(conn, page_id, page["current_version"])
            if (
                page["space_id"] != space["space_id"]
                or page["archived_at"]
                or (
                    page["audience"] == "owner"
                    and (not is_alone(conn, space) or page["owner_id"] != task["requested_by"])
                )
                or (space["kind"] == "private" and not min_epoch <= ver["epoch"] <= task["epoch"])
                or not label_set_readable(ver["label_ids"], permitted)
            ):
                raise HTTPException(404, NOT_FOUND)
            html = conn.execute(
                "select html from shared_page_version where page_id = %s and version = %s",
                (page_id, ver["version"]),
            ).fetchone()["html"]
            log_reads(
                conn,
                task,
                "artifacts",
                [(page_id, ver["label_ids"], {"kind": "page", "title": ver["title"]})],
            )
            return {
                "page_id": page_id,
                "title": ver["title"],
                "description": ver["description"],
                "version": ver["version"],
                "url": f"/a/{page_id}",
                "html": html,
                "label_ids": ver["label_ids"],
            }

    return router
