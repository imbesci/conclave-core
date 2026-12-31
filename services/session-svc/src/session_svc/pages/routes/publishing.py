from __future__ import annotations

import hashlib
import json
import secrets
from typing import Any

from conclave_db import Database
from conclave_service import EdgeOrCoreCaller
from fastapi import APIRouter, HTTPException

from session_svc.access.viewer_access.messages import visible_artifact
from session_svc.access.viewer_access.rooms import own_rooms_scope, require_active_principal, room_scope
from session_svc.calculators.library.access import require_active_human
from session_svc.documents.artifacts.content_validation import _validate_clean_strings
from session_svc.pages.access import _page, _require_enabled, _version, resolve_access, viewer_targets
from session_svc.pages.schemas import NOT_FOUND, TICKET_SECONDS, OpenIn, PagePatchIn, PublishIn
from session_svc.pages.sharing import _end_share, _share_out, _target_names, can_decide_page_share
from session_svc.pages.versions import (
    _labels_for,
    _lock_share,
    _page_out,
    _save_version,
    _saves,
    store_enabled,
)
from session_svc.spaces.membership.acting_for import act_as


def _publish(space_id: str, body: PublishIn, db: Database) -> dict[str, Any]:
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


def _list_pages(viewer: str, db: Database) -> list[dict[str, Any]]:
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


def _share_targets(viewer: str, db: Database) -> dict[str, Any]:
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


def _get_page(page_id: str, viewer: str, share_id: str | None, db: Database) -> dict[str, Any]:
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


def _open_page(page_id: str, body: OpenIn, db: Database) -> dict[str, Any]:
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


def _page_content(ticket: str, db: Database) -> dict[str, Any]:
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


def _change_page(page_id: str, body: PagePatchIn, db: Database) -> dict[str, Any]:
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


def add_publishing_routes(router: APIRouter, db: Database) -> None:
    @router.post("/v1/spaces/{space_id}/pages", status_code=201)
    def publish(space_id: str, body: PublishIn, _=EdgeOrCoreCaller) -> dict[str, Any]:
        """Publish a page, or a new version of one, from HTML or from an HTML file in the session."""
        return _publish(space_id, body, db)

    @router.get("/v1/pages")
    def list_pages(viewer: str, _=EdgeOrCoreCaller) -> list[dict[str, Any]]:
        """The pages this person can open: their own, their sessions', and those shared with them."""
        return _list_pages(viewer, db)

    @router.get("/v1/pages/share-targets")
    def share_targets(viewer: str, _=EdgeOrCoreCaller) -> dict[str, Any]:
        """Teams a person can name. Only their own: a group's name can give a deal away."""
        return _share_targets(viewer, db)

    @router.get("/v1/pages/{page_id}")
    def get_page(
        page_id: str, viewer: str, share_id: str | None = None, _=EdgeOrCoreCaller
    ) -> dict[str, Any]:
        return _get_page(page_id, viewer, share_id, db)

    @router.post("/v1/pages/{page_id}/open")
    def open_page(page_id: str, body: OpenIn, _=EdgeOrCoreCaller) -> dict[str, Any]:
        """A ticket for one version's HTML, good for two minutes."""
        return _open_page(page_id, body, db)

    @router.get("/v1/page-content/{ticket}")
    def page_content(ticket: str, _=EdgeOrCoreCaller) -> dict[str, Any]:
        return _page_content(ticket, db)

    @router.patch("/v1/pages/{page_id}")
    def change_page(page_id: str, body: PagePatchIn, _=EdgeOrCoreCaller) -> dict[str, Any]:
        return _change_page(page_id, body, db)
