from __future__ import annotations

from collections.abc import Callable

from conclave_db import Database
from fastapi import APIRouter, HTTPException, Response

from session_svc.identity.scim.identifiers import _scim_lock_key
from session_svc.identity.scim.provisioning import (
    _group_members,
    _prelock_spaces_for,
    _reject_service_principal,
    _resolve_existing_scim_pid,
)
from session_svc.identity.scim.resources import _scim_group_resource
from session_svc.identity.scim.schemas import SCIM_LIST_SCHEMA, ScimCaller
from session_svc.spaces.membership.rescoping import group_add_is_revocation


def add_groups_routes(router: APIRouter, db: Database, rescope_principal: Callable) -> None:
    @router.get("/scim/v2/Groups")
    def list_groups(_=ScimCaller) -> dict:
        with db.tx() as conn:
            groups = conn.execute("select * from acg_group order by group_id").fetchall()
            resources = []
            for g in groups:
                ms = [
                    r["principal_id"]
                    for r in conn.execute(
                        "select principal_id from principal_group where group_id = %s order by principal_id",
                        (g["group_id"],),
                    ).fetchall()
                ]
                resources.append(_scim_group_resource(g, ms))
        return {"schemas": [SCIM_LIST_SCHEMA], "totalResults": len(resources), "Resources": resources}

    @router.post("/scim/v2/Groups", status_code=201)
    def create_group(body: dict, _=ScimCaller) -> dict:
        gid = str(body.get("id") or body.get("displayName") or "").strip()
        if not gid:
            raise HTTPException(400, "group id or displayName is required")
        display_name = str(body.get("displayName") or gid)
        members_in = sorted(
            {
                str(m["value"]).strip()
                for m in (body.get("members") or [])
                if isinstance(m, dict) and m.get("value")
            }
        )
        with db.tx() as conn:
            conn.execute("select pg_advisory_xact_lock(%s)", (_scim_lock_key(f"scim_group:{gid}"),))
            resolved_members = sorted({_resolve_existing_scim_pid(conn, m) or m for m in members_in})
            for pid in resolved_members:
                _reject_service_principal(conn, pid)
            _prelock_spaces_for(conn, resolved_members)
            if resolved_members:
                known = {
                    r["principal_id"]
                    for r in conn.execute(
                        "select principal_id from principal where principal_id = any(%s) order by principal_id for no key update",
                        (resolved_members,),
                    ).fetchall()
                }
                missing = sorted(set(resolved_members) - known)
                if missing:
                    raise HTTPException(400, f"unknown group members: {', '.join(missing)}")
            conn.execute(
                """insert into acg_group (group_id, display_name, allow_release) values (%s, %s, false)
                   on conflict (group_id) do update set display_name = excluded.display_name""",
                (gid, display_name),
            )
            added_pids: list[str] = []
            for pid in resolved_members:
                ins = conn.execute(
                    "insert into principal_group values (%s, %s) on conflict do nothing returning principal_id",
                    (pid, gid),
                ).fetchone()
                if ins:
                    conn.execute(
                        "insert into entitlement_event (principal_id, group_id, op) values (%s, %s, 'add')",
                        (pid, gid),
                    )
                    added_pids.append(pid)
            add_reason = "revocation" if group_add_is_revocation(conn, [gid]) else "entitlement_added"
            for pid in added_pids:
                rescope_principal(conn, pid, add_reason)
            g = conn.execute("select * from acg_group where group_id = %s", (gid,)).fetchone()
            ms = [
                r["principal_id"]
                for r in conn.execute(
                    "select principal_id from principal_group where group_id = %s order by principal_id",
                    (gid,),
                ).fetchall()
            ]
        return _scim_group_resource(g, ms)

    @router.get("/scim/v2/Groups/{group_id}")
    def get_group(group_id: str, _=ScimCaller) -> dict:
        with db.tx() as conn:
            g = conn.execute("select * from acg_group where group_id = %s", (group_id,)).fetchone()
            if not g:
                raise HTTPException(404, "unknown group")
            return _scim_group_resource(g, _group_members(conn, group_id))

    @router.put("/scim/v2/Groups/{group_id}")
    def replace_group(group_id: str, body: dict, _=ScimCaller) -> dict:
        """Replace group attributes; replace members only when the request includes a `members` key."""
        with db.tx() as conn:
            g = conn.execute("select * from acg_group where group_id = %s", (group_id,)).fetchone()
            if not g:
                raise HTTPException(404, "unknown group")
            if name := str(body.get("displayName") or "").strip():
                conn.execute("update acg_group set display_name = %s where group_id = %s", (name, group_id))
                g = conn.execute("select * from acg_group where group_id = %s", (group_id,)).fetchone()
            if "members" not in body or body["members"] is None:
                return _scim_group_resource(g, _group_members(conn, group_id))
        members_in = [m for m in (body.get("members") or []) if isinstance(m, dict) and m.get("value")]
        return patch_group(
            group_id, {"Operations": [{"op": "replace", "path": "members", "value": members_in}]}
        )

    @router.delete("/scim/v2/Groups/{group_id}", status_code=204)
    def delete_group(group_id: str, _=ScimCaller) -> Response:
        """The group is gone at the identity provider: everyone in it loses it, and their spaces are scoped again. The
        group's own row stays, because labels and policies name it; with nobody in it, it opens nothing."""
        with db.tx() as conn:
            conn.execute("select pg_advisory_xact_lock(%s)", (_scim_lock_key(f"scim_group:{group_id}"),))
            if not conn.execute("select 1 from acg_group where group_id = %s", (group_id,)).fetchone():
                raise HTTPException(404, "unknown group")
            pids = _group_members(conn, group_id)
            _prelock_spaces_for(conn, pids)
            conn.execute(
                "select 1 from principal where principal_id = any(%s) order by principal_id for no key update",
                (pids,),
            ).fetchall()
            for pid in sorted({*pids, *_group_members(conn, group_id)}):
                conn.execute(
                    "delete from principal_group where principal_id = %s and group_id = %s", (pid, group_id)
                )
                conn.execute(
                    "insert into entitlement_event (principal_id, group_id, op) values (%s, %s, 'remove')",
                    (pid, group_id),
                )
                rescope_principal(conn, pid, "revocation")
        return Response(status_code=204)

    @router.patch("/scim/v2/Groups/{group_id}")
    def patch_group(group_id: str, body: dict, _=ScimCaller) -> dict:
        """Apply RFC 7644 Group PATCH operations (add/remove/replace members) and re-scope affected spaces immediately."""
        ops = body.get("Operations") or []
        with db.tx() as conn:
            conn.execute("select pg_advisory_xact_lock(%s)", (_scim_lock_key(f"scim_group:{group_id}"),))
            g = conn.execute("select * from acg_group where group_id = %s", (group_id,)).fetchone()
            if not g:
                raise HTTPException(404, "unknown group")
            candidate_pids: set[str] = {
                r["principal_id"]
                for r in conn.execute(
                    "select principal_id from principal_group where group_id = %s", (group_id,)
                ).fetchall()
            }
            for op in ops:
                path = str(op.get("path") or "")
                val = op.get("value")
                if 'value eq "' in path:
                    candidate_pids.add(path.split('value eq "', 1)[1].split('"', 1)[0])
                elif isinstance(val, list):
                    for e in val:
                        if isinstance(e, dict) and e.get("value"):
                            candidate_pids.add(str(e["value"]).strip())
                elif isinstance(val, dict):
                    if val.get("value"):
                        candidate_pids.add(str(val["value"]).strip())
                    if isinstance(val.get("members"), list):
                        for e in val["members"]:
                            if isinstance(e, dict) and e.get("value"):
                                candidate_pids.add(str(e["value"]).strip())
            resolved_candidates: set[str] = set()
            for raw_cand in candidate_pids:
                resolved_candidates.add(_resolve_existing_scim_pid(conn, raw_cand) or raw_cand)
            _prelock_spaces_for(conn, sorted(resolved_candidates))
            if resolved_candidates:
                conn.execute(
                    "select 1 from principal where principal_id = any(%s) order by principal_id for no key update",
                    (sorted(resolved_candidates),),
                ).fetchall()
            for op in ops:
                action = str(op.get("op") or "").lower()
                path = str(op.get("path") or "")
                val = op.get("value")
                if action == "add" and (path.lower() == "members" or not path):
                    entries = val if isinstance(val, list) else ([val] if isinstance(val, dict) else [])
                    for e in entries:
                        raw_pid = str(e.get("value") or "").strip()
                        if not raw_pid:
                            continue
                        pid = _resolve_existing_scim_pid(conn, raw_pid) or raw_pid
                        _reject_service_principal(conn, pid)
                        if not conn.execute(
                            "select 1 from principal where principal_id = %s", (pid,)
                        ).fetchone():
                            continue
                        inserted = conn.execute(
                            "insert into principal_group values (%s, %s) on conflict do nothing returning principal_id",
                            (pid, group_id),
                        ).fetchone()
                        if inserted:
                            conn.execute(
                                "insert into entitlement_event (principal_id, group_id, op) values (%s, %s, 'add')",
                                (pid, group_id),
                            )
                            rescope_principal(
                                conn,
                                pid,
                                "revocation"
                                if group_add_is_revocation(conn, [group_id])
                                else "entitlement_added",
                            )
                elif action == "remove":
                    pids: list[str] = []
                    if 'value eq "' in path:
                        pids.append(path.split('value eq "', 1)[1].split('"', 1)[0])
                    elif isinstance(val, list):
                        pids.extend(str(e["value"]) for e in val if isinstance(e, dict) and e.get("value"))
                    elif isinstance(val, dict) and val.get("value"):
                        pids.append(str(val["value"]))
                    for raw_pid in pids:
                        pid = _resolve_existing_scim_pid(conn, raw_pid) or raw_pid
                        deleted = conn.execute(
                            "delete from principal_group where principal_id = %s and group_id = %s returning principal_id",
                            (pid, group_id),
                        ).fetchone()
                        if deleted:
                            conn.execute(
                                "insert into entitlement_event (principal_id, group_id, op) values (%s, %s, 'remove')",
                                (pid, group_id),
                            )
                            rescope_principal(conn, pid, "revocation")
                elif action == "replace" and (
                    (path.lower() == "members" and isinstance(val, list))
                    or (not path and isinstance(val, dict) and isinstance(val.get("members"), list))
                ):
                    member_entries = val if isinstance(val, list) else val["members"]
                    desired = {
                        _resolve_existing_scim_pid(conn, str(e["value"])) or str(e["value"]).strip()
                        for e in member_entries
                        if isinstance(e, dict) and e.get("value")
                    }
                    current = {
                        r["principal_id"]
                        for r in conn.execute(
                            "select principal_id from principal_group where group_id = %s", (group_id,)
                        ).fetchall()
                    } & resolved_candidates
                    for pid in sorted(current - desired):
                        conn.execute(
                            "delete from principal_group where principal_id = %s and group_id = %s",
                            (pid, group_id),
                        )
                        conn.execute(
                            "insert into entitlement_event (principal_id, group_id, op) values (%s, %s, 'remove')",
                            (pid, group_id),
                        )
                        rescope_principal(conn, pid, "revocation")
                    for pid in sorted(desired - current):
                        _reject_service_principal(conn, pid)
                        if not conn.execute(
                            "select 1 from principal where principal_id = %s", (pid,)
                        ).fetchone():
                            continue
                        conn.execute(
                            "insert into principal_group values (%s, %s) on conflict do nothing",
                            (pid, group_id),
                        )
                        conn.execute(
                            "insert into entitlement_event (principal_id, group_id, op) values (%s, %s, 'add')",
                            (pid, group_id),
                        )
                        rescope_principal(
                            conn,
                            pid,
                            "revocation"
                            if group_add_is_revocation(conn, [group_id])
                            else "entitlement_added",
                        )
            ms = [
                r["principal_id"]
                for r in conn.execute(
                    "select principal_id from principal_group where group_id = %s order by principal_id",
                    (group_id,),
                ).fetchall()
            ]
        return _scim_group_resource(g, ms)
