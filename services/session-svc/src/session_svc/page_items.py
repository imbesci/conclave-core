"""What people save on a published page: ticked tasks, votes, names on a list.

Whoever can open a page can read its shared items and add, change and remove them, and each item says who saved it last.
Items under `mine` are for one person. The page's own code never gets here: its frame is sealed. It asks the app's page
around it, which calls this as the person who is signed in, so a page can't save under somebody else's name.
"""

from __future__ import annotations

import json
from typing import Any

from conclave_db import Database
from conclave_service import EdgeOrCoreCaller, new_id
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field, field_validator

from .artifacts_api import _scan_inline_dlp
from .calculator_library import require_active_human
from .content_guard import check_text_dlp_global
from .helpers import act_as
from .notify_events import principal_name
from .pages_api import (
    NOT_FOUND,
    _lock_share,
    _page,
    _require_enabled,
    can_decide_page_share,
    resolve_access,
    store_enabled,
)

MAX_VALUE_BYTES = 50_000
# What everybody shares, and as much again for what each person keeps to themselves.
MAX_PAGE_BYTES = 5_000_000
MAX_ITEMS = 2_000
# Its session is on legal hold. That is for Compliance to know, so it isn't said. One that is only closed changes nothing here.
FROZEN = "this page is kept as it is, so nothing can be saved on it"


class SaveIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    key: str = Field(min_length=1, max_length=200)
    mine: bool = False
    # Left out or null removes the item.
    value: Any = None

    @field_validator("key")
    @classmethod
    def _key(cls, v: str) -> str:
        if "\x00" in v or not v.strip():
            raise ValueError("give the item a name")
        return v


def _require_store(conn, page: dict[str, Any], principal_id: str) -> None:
    if not store_enabled(conn, page, principal_id):
        raise HTTPException(403, "saving on pages is turned off")


def _list(conn, page_id: str, viewer: str, since: int | None) -> dict[str, Any]:
    args = (page_id, viewer)
    rev = conn.execute(
        "select coalesce(max(rev), 0)::bigint as rev from shared_page_item where page_id = %s and private_to in ('', %s)", args
    ).fetchone()["rev"]
    if since == rev:
        return {"rev": rev, "items": None}
    rows = conn.execute(
        """select i.key, i.value, i.private_to <> '' as mine, i.saved_by as by, p.display_name as by_name, i.updated_at as at
           from shared_page_item i join principal p on p.principal_id = i.saved_by
           where i.page_id = %s and i.private_to in ('', %s) and i.value is not null order by i.created_at, i.item_id""",
        args,
    ).fetchall()
    return {"rev": rev, "items": rows}


def build_page_items_router(db: Database) -> APIRouter:
    router = APIRouter()

    @router.get("/v1/pages/{page_id}/items")
    def items(
        page_id: str, viewer: str, since: int | None = None, share_id: str | None = None, _=EdgeOrCoreCaller
    ) -> dict[str, Any]:
        """Everything saved on the page that this person can see. With `since`, no items when nothing has changed."""
        with db.tx() as conn:
            _require_enabled(conn, viewer)
            page = _page(conn, page_id)
            if share_id:  # what somebody checks before the page is shared goes out with it
                share = _lock_share(conn, share_id)
                if share["page_id"] != page_id or not can_decide_page_share(conn, share, viewer)[0]:
                    raise HTTPException(404, NOT_FOUND)
            else:
                resolve_access(conn, page, viewer)
            _require_store(conn, page, viewer)
            return {**_list(conn, page_id, viewer, since), "me": {"id": viewer, "name": principal_name(conn, viewer)}}

    @router.post("/v1/pages/{page_id}/items")
    def save(page_id: str, body: SaveIn, _=EdgeOrCoreCaller) -> dict[str, Any]:
        """Add, change or remove one item. When two people change the same one, the last change stays."""
        with db.tx() as conn:
            require_active_human(conn, body.actor)
            _require_enabled(conn, body.actor)
            # The room, then the page: neither can be put on hold, taken down or shared while this is being saved.
            space = dict(conn.execute(
                "select s.* from space s join shared_page p using (space_id) where p.page_id = %s for share of s", (page_id,)
            ).fetchone() or {})  # fmt: skip
            conn.execute("select 1 from shared_page where page_id = %s for share", (page_id,))
            page = _page(conn, page_id)
            resolve_access(conn, page, body.actor)
            _require_store(conn, page, body.actor)
            if page["archived_at"]:
                raise HTTPException(409, "this page is taken down")
            if space["held_at"]:
                raise HTTPException(409, FROZEN)
            text = None if body.value is None else json.dumps(body.value, ensure_ascii=False)
            if text is not None:
                if len(text.encode()) > MAX_VALUE_BYTES:
                    raise HTTPException(413, f"one item can hold up to {MAX_VALUE_BYTES // 1000} KB")
                texts = [body.key, text]
                if hit := _scan_inline_dlp(conn, *texts):
                    raise HTTPException(400, f"not saved: blocked by data loss prevention policy ({hit})")
                # In its own session a page may say what the session may. Once shared, only what may be said anywhere.
                out = conn.execute(
                    "select 1 from shared_page_share where page_id = %s and status in ('pending', 'approved') limit 1", (page_id,)
                ).fetchone()
                check_text_dlp_global(conn, texts=texts, actor=body.actor, allowed_space=None if out else space)
            # One after the other for each page, so that `rev` never goes back and the limits hold.
            conn.execute("select pg_advisory_xact_lock(hashtextextended('page_items:' || %s, 0))", (page_id,))
            owner = body.actor if body.mine else ""
            if text is not None:
                # What was removed long ago. Only next to what is saved now, as that is what tells open pages of a change. It
                # isn't this person who removed it, so it comes before `act_as`.
                conn.execute(
                    """delete from shared_page_item where page_id = %s and private_to = %s and value is null
                         and updated_at < now() - interval '1 day'""",
                    (page_id, owner),
                )
            act_as(conn, body.actor)
            if text is None:
                conn.execute(
                    """update shared_page_item set value = null, saved_by = %s, rev = nextval('shared_page_item_rev'), updated_at = now()
                       where page_id = %s and private_to = %s and key = %s and value is not null""",
                    (body.actor, page_id, owner, body.key),
                )
                return {"ok": True}
            used = conn.execute(
                """select count(*)::int as n, coalesce(sum(octet_length(value::text)), 0)::bigint as size from shared_page_item
                   where page_id = %s and private_to = %s and key <> %s and value is not null""",
                (page_id, owner, body.key),
            ).fetchone()
            if used["n"] >= MAX_ITEMS or used["size"] + len(text.encode()) > MAX_PAGE_BYTES:
                raise HTTPException(409, "this page is full; remove something first")
            conn.execute(
                """insert into shared_page_item (item_id, page_id, private_to, key, value, saved_by) values (%s, %s, %s, %s, %s::jsonb, %s)
                   on conflict (page_id, private_to, key) do update set value = excluded.value, saved_by = excluded.saved_by,
                     rev = nextval('shared_page_item_rev'), updated_at = now(),
                     created_at = case when shared_page_item.value is null then now() else shared_page_item.created_at end""",
                (new_id("pgi"), page_id, owner, body.key, text, body.actor),
            )
            return {"ok": True}

    return router
