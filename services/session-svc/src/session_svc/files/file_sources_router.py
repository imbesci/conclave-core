"""Places people bring files in from: Microsoft 365 (SharePoint and OneDrive) and network folders.

Core keeps the settings, who may use each source, and every person's own sign-in, encrypted. The edge does the talking.
With Microsoft 365 a person browses as themselves, so Microsoft decides what they see. A network folder has no idea who is
asking, so an admin must name the groups that may browse it. A file brought in is a copy, like any upload: later changes at
the source don't reach it.
"""

from __future__ import annotations

import json
import re
from typing import Literal

from conclave_db import Database
from conclave_policy import groups_of
from conclave_service import EdgeOrCoreCaller, new_id
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from session_svc.access.permissions import require_permission
from session_svc.access.viewer_access.rooms import require_active_principal
from session_svc.config.secrets.encryption import _decrypt_provider_secret, _encrypt_provider_secret
from session_svc.config.secrets.store import drop_secret, load_secret, store_secret

_PENDING_MINUTES = 15
_GUID = re.compile(r"^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$")
_TENANT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{2,79}$")


class SourceIn(BaseModel):
    actor: str
    kind: Literal["microsoft", "folder"]
    name: str = Field(min_length=2, max_length=60)
    tenant_id: str = Field(default="", max_length=80)
    client_id: str = Field(default="", max_length=80)
    client_secret: str | None = Field(default=None, max_length=400)
    path: str = Field(default="", max_length=400)
    allowed_groups: list[str] = Field(default_factory=list, max_length=100)
    enabled: bool = True


class SignInIn(BaseModel):
    viewer: str
    token: str = Field(min_length=2, max_length=60_000)
    account: str = Field(default="", max_length=240)


class PendingIn(BaseModel):
    viewer: str
    state: str = Field(min_length=20, max_length=200)
    verifier: str = Field(min_length=40, max_length=200)


class ClaimIn(BaseModel):
    viewer: str
    state: str = Field(max_length=200)


def _open(tag: str, row: dict | None) -> str | None:
    """What a stored secret says. ``tag`` is what it was sealed with: it only opens for the source and person it is for."""
    if not row:
        return None
    return _decrypt_provider_secret(tag, row["ciphertext"], row["nonce"])


def _usable(conn, source_id: str, viewer: str) -> dict:
    """The source, if this person may use it. Otherwise 404, whatever the reason."""
    require_active_principal(conn, viewer)
    row = conn.execute("select * from file_source where source_id = %s and enabled", (source_id,)).fetchone()
    if not row or (row["allowed_groups"] and not set(row["allowed_groups"]) & set(groups_of(conn, viewer))):
        raise HTTPException(404, "this file source isn't available to you")
    return row


def _log(conn, source_id: str, op: str, **what) -> None:
    conn.execute(
        "insert into audit_event (stream, record_id, op, record) values ('file_source', %s, %s, %s)",
        (source_id, op, json.dumps(what)),
    )


def _checked(conn, body: SourceIn) -> tuple[dict, list[str]]:
    groups = sorted({g.strip() for g in body.allowed_groups if g.strip()})
    known = {
        r["group_id"]
        for r in conn.execute("select group_id from acg_group where group_id = any(%s)", (groups,)).fetchall()
    }
    if set(groups) - known:
        raise HTTPException(400, f"unknown group: {', '.join(sorted(set(groups) - known))}")
    if body.kind == "folder":
        path = body.path.strip()
        if not path.startswith("/") or "\0" in path or ".." in path.split("/"):
            raise HTTPException(400, "give the folder's full path on the server, such as /mnt/deals")
        if not groups:
            raise HTTPException(
                400, "choose which groups may browse this folder. It can't tell people apart by itself"
            )
        return {"path": path.rstrip("/") or "/"}, groups
    if not _TENANT.fullmatch(body.tenant_id.strip()) or not _GUID.fullmatch(body.client_id.strip()):
        raise HTTPException(
            400, "copy the directory (tenant) ID and application (client) ID from the app in Entra ID"
        )
    return {"tenant_id": body.tenant_id.strip(), "client_id": body.client_id.strip()}, groups


def _save(db: Database, source_id: str | None, body: SourceIn) -> dict:
    with db.tx() as conn:
        require_permission(conn, body.actor, "connectors.manage")
        settings, groups = _checked(conn, body)
        prior = None
        if source_id:
            prior = conn.execute(
                "select * from file_source where source_id = %s for update", (source_id,)
            ).fetchone()
            if not prior:
                raise HTTPException(404, "this file source no longer exists")
            if prior["kind"] != body.kind:
                raise HTTPException(400, "a file source can't change its kind")
        sid = source_id or new_id("fs")
        moved = bool(prior) and prior["settings"] != settings
        sealed = None
        if body.kind == "microsoft":
            if body.client_secret and body.client_secret.strip():
                sealed = _encrypt_provider_secret(f"file_source:{sid}", body.client_secret.strip())
            elif moved or not (prior and load_secret(conn, "file_source", file_source_id=sid)):
                raise HTTPException(400, "paste the app's client secret")
            if moved:
                drop_secret(conn, "file_source_user", file_source_id=sid)
        conn.execute(
            """insert into file_source (source_id, kind, name, settings, allowed_groups, enabled, updated_by)
                   values (%s, %s, %s, %s, %s, %s, %s)
                   on conflict (source_id) do update set name = excluded.name, settings = excluded.settings,
                     allowed_groups = excluded.allowed_groups, enabled = excluded.enabled,
                     updated_by = excluded.updated_by, updated_at = now()""",
            (sid, body.kind, body.name.strip(), json.dumps(settings), groups, body.enabled, body.actor),
        )
        if sealed:
            store_secret(
                conn,
                "file_source",
                file_source_id=sid,
                ciphertext=sealed[0],
                nonce=sealed[1],
                updated_by=body.actor,
            )
        _log(
            conn,
            sid,
            "update" if prior else "insert",
            actor=body.actor,
            name=body.name,
            kind=body.kind,
            settings=settings,
            allowed_groups=groups,
            enabled=body.enabled,
            new_secret=bool(body.client_secret),
        )
    return {"source_id": sid}


def _list_all(viewer: str, db: Database) -> list[dict]:
    with db.tx() as conn:
        require_permission(conn, viewer, "connectors.manage")
        rows = conn.execute(
            """select f.source_id, f.kind, f.name, f.settings, f.allowed_groups, f.enabled,
                          exists (select 1 from encrypted_secret a
                                  where a.scope_kind = 'file_source' and a.file_source_id = f.source_id) as has_secret,
                          (select count(*)::int from encrypted_secret s
                           where s.scope_kind = 'file_source_user' and s.file_source_id = f.source_id) as people
                   from file_source f order by f.name"""
        ).fetchall()
        return rows


def _mine(viewer: str, db: Database) -> list[dict]:
    with db.tx() as conn:
        require_active_principal(conn, viewer)
        groups = sorted(groups_of(conn, viewer))
        return conn.execute(
            """select f.source_id, f.kind, f.name, f.kind = 'folder' or s.principal_id is not null as connected,
                          coalesce(s.account, '') as account
                   from file_source f
                   left join encrypted_secret s
                     on s.scope_kind = 'file_source_user' and s.file_source_id = f.source_id and s.principal_id = %s
                   where f.enabled and (f.allowed_groups = '{}' or f.allowed_groups && %s) order by f.name""",
            (viewer, groups),
        ).fetchall()


def _access(source_id: str, viewer: str, db: Database) -> dict:
    with db.tx() as conn:
        row = _usable(conn, source_id, viewer)
        signed = load_secret(conn, "file_source_user", file_source_id=source_id, principal_id=viewer)
        return {
            "source_id": source_id,
            "kind": row["kind"],
            "name": row["name"],
            "settings": row["settings"],
            "allowed_groups": list(row["allowed_groups"] or []),
            "client_secret": _open(
                f"file_source:{source_id}", load_secret(conn, "file_source", file_source_id=source_id)
            ),
            "token": _open(f"file_source:{source_id}:{viewer}", signed),
        }


def _save_sign_in(source_id: str, body: SignInIn, db: Database) -> dict:
    with db.tx() as conn:
        _usable(conn, source_id, body.viewer)
        sealed = _encrypt_provider_secret(f"file_source:{source_id}:{body.viewer}", body.token)
        fresh = store_secret(
            conn,
            "file_source_user",
            file_source_id=source_id,
            principal_id=body.viewer,
            ciphertext=sealed[0],
            nonce=sealed[1],
            account=body.account,
            updated_by=body.viewer,
        )["fresh"]
        if fresh:
            _log(conn, source_id, "sign_in", actor=body.viewer)
    return {"ok": True}


def _start_sign_in(source_id: str, body: PendingIn, db: Database) -> dict:
    with db.tx() as conn:
        _usable(conn, source_id, body.viewer)
        conn.execute("delete from ephemeral_token where kind = 'file_source_pkce' and expires_at < now()")
        conn.execute(
            """insert into ephemeral_token (kind, token_key, principal_id, payload, expires_at)
                   values ('file_source_pkce', %s, %s, %s, now() + make_interval(mins => %s))""",
            (
                body.state,
                body.viewer,
                json.dumps({"source_id": source_id, "verifier": body.verifier}),
                _PENDING_MINUTES,
            ),
        )
    return {"ok": True}


def _claim_pending(body: ClaimIn, db: Database) -> dict:
    with db.tx() as conn:
        require_active_principal(conn, body.viewer)
        row = conn.execute(
            """delete from ephemeral_token where kind = 'file_source_pkce' and token_key = %s and principal_id = %s
                     and expires_at > now() returning payload ->> 'source_id' as source_id, payload ->> 'verifier' as verifier""",
            (body.state, body.viewer),
        ).fetchone()
        if row:
            _usable(conn, row["source_id"], body.viewer)
    if not row:
        raise HTTPException(400, "this sign-in has run out. Start again")
    return row


def build_file_sources_router(db: Database) -> APIRouter:
    router = APIRouter()

    @router.get("/v1/admin/file-sources")
    def list_all(viewer: str, _=EdgeOrCoreCaller) -> list[dict]:
        return _list_all(viewer, db)

    @router.get("/v1/admin/file-sources/groups")
    def groups(viewer: str, _=EdgeOrCoreCaller) -> list[dict]:
        """The groups a source can be offered to."""
        with db.tx() as conn:
            require_permission(conn, viewer, "connectors.manage")
            return conn.execute(
                "select group_id, display_name from acg_group order by display_name, group_id"
            ).fetchall()

    @router.post("/v1/admin/file-sources")
    def add(body: SourceIn, _=EdgeOrCoreCaller) -> dict:
        return _save(db, None, body)

    @router.put("/v1/admin/file-sources/{source_id}")
    def change(source_id: str, body: SourceIn, _=EdgeOrCoreCaller) -> dict:
        return _save(db, source_id, body)

    @router.delete("/v1/admin/file-sources/{source_id}")
    def remove(source_id: str, actor: str, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            require_permission(conn, actor, "connectors.manage")
            conn.execute("delete from file_source where source_id = %s", (source_id,))
            _log(conn, source_id, "delete", actor=actor)
        return {"deleted": True}

    @router.get("/v1/file-sources")
    def mine(viewer: str, _=EdgeOrCoreCaller) -> list[dict]:
        return _mine(viewer, db)

    @router.get("/v1/file-sources/{source_id}/access")
    def access(source_id: str, viewer: str, _=EdgeOrCoreCaller) -> dict:
        """What the edge needs to act for ``viewer``: the settings, the app's secret and this person's own sign-in."""
        return _access(source_id, viewer, db)

    @router.put("/v1/file-sources/{source_id}/sign-in")
    def save_sign_in(source_id: str, body: SignInIn, _=EdgeOrCoreCaller) -> dict:
        return _save_sign_in(source_id, body, db)

    @router.delete("/v1/file-sources/{source_id}/sign-in")
    def drop_sign_in(source_id: str, viewer: str, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            require_active_principal(conn, viewer)
            if drop_secret(conn, "file_source_user", file_source_id=source_id, principal_id=viewer):
                _log(conn, source_id, "sign_out", actor=viewer)
        return {"ok": True}

    @router.post("/v1/file-sources/{source_id}/pending")
    def start_sign_in(source_id: str, body: PendingIn, _=EdgeOrCoreCaller) -> dict:
        return _start_sign_in(source_id, body, db)

    @router.post("/v1/file-sources/claim-pending")
    def claim_pending(body: ClaimIn, _=EdgeOrCoreCaller) -> dict:
        """The sign-in this ``state`` belongs to, once, and only for the person who started it."""
        return _claim_pending(body, db)

    return router
