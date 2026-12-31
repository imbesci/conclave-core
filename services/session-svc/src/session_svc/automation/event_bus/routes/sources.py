from __future__ import annotations

import json

from conclave_db import Database
from conclave_service import EdgeOrCoreCaller, new_id
from fastapi import APIRouter, HTTPException

from session_svc.access.permissions import can_any, permission_scopes
from session_svc.access.viewer_access.rooms import require_active_principal
from session_svc.automation.event_bus.matching import _HEADER_NAME_RE, _SOURCE_ID_RE
from session_svc.automation.event_bus.schemas import (
    EventSourceIn,
    EventSourceSecretIn,
    _require_event_source_admin,
)
from session_svc.config.secrets.encryption import _mask_secret_hint
from session_svc.config.secrets.encryption_by_kind import encrypt_event_source_secret
from session_svc.config.secrets.store import drop_secret, store_secret


def _list_event_sources(viewer: str, db: Database) -> list[dict]:
    with db.tx() as conn:
        require_active_principal(conn, viewer)
        rows = conn.execute(
            """
                select e.*, (s.secret_id is not null) as has_secret, coalesce(s.key_hint, '') as secret_hint
                from event_source e
                left join encrypted_secret s on s.scope_kind = 'event_source' and s.event_source_id = e.source_id
                order by e.display_name, e.source_id
                """
        ).fetchall()
        if can_any(conn, viewer, "automations.manage", "audit.view"):
            return rows
        my_admin_divs = permission_scopes(conn, viewer, "automations.manage")
        out: list[dict] = []
        for r in rows:
            if r["division_id"] and r["division_id"] in my_admin_divs:
                out.append(r)
            elif r["enabled"] and not r["division_id"]:
                out.append(
                    {
                        "source_id": r["source_id"],
                        "display_name": r["display_name"],
                        "kind": r["kind"],
                        "division_id": r["division_id"],
                        "enabled": r["enabled"],
                    }
                )
        return out


def _store_event_source(body: EventSourceIn, db: Database, sig_hdr, ts_hdr, sid, clean_mapping):
    with db.tx() as conn:
        prev = conn.execute("select * from event_source where source_id = %s for update", (sid,)).fetchone()
        eff_div = (
            body.division_id if body.division_id is not None else (prev["division_id"] if prev else None)
        )
        eff_spaces = (
            list(body.allowed_spaces)
            if body.allowed_spaces is not None
            else (list(prev["allowed_spaces"] or []) if prev else [])
        )
        eff_enabled = body.enabled if body.enabled is not None else (bool(prev["enabled"]) if prev else True)
        if prev:
            _require_event_source_admin(conn, body.actor, prev.get("division_id"))
        _require_event_source_admin(conn, body.actor, eff_div)
        if (
            eff_div
            and not conn.execute("select 1 from division where division_id = %s", (eff_div,)).fetchone()
        ):
            raise HTTPException(404, f"unknown division {eff_div!r}")
        for sp_id in eff_spaces:
            sp = conn.execute(
                "select space_id, division_id from space where space_id = %s", (sp_id,)
            ).fetchone()
            if not sp:
                raise HTTPException(404, f"unknown space {sp_id!r}")
            if eff_div and sp.get("division_id") != eff_div:
                raise HTTPException(403, f"space {sp_id!r} does not belong to division {eff_div!r}")
        conn.execute(
            """
                insert into event_source (
                  source_id, display_name, kind, auth_mode, signature_header, timestamp_header,
                  trust_level, mapping, division_id, allowed_spaces, enabled, created_by
                )
                values (%s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s, %s, %s, %s)
                on conflict (source_id) do update
                  set display_name = excluded.display_name,
                      kind = excluded.kind,
                      auth_mode = excluded.auth_mode,
                      signature_header = excluded.signature_header,
                      timestamp_header = excluded.timestamp_header,
                      trust_level = excluded.trust_level,
                      mapping = excluded.mapping,
                      division_id = excluded.division_id,
                      allowed_spaces = excluded.allowed_spaces,
                      enabled = excluded.enabled,
                      updated_at = now()
                """,
            (
                sid,
                body.display_name.strip(),
                body.kind,
                body.auth_mode,
                sig_hdr,
                ts_hdr,
                body.trust_level,
                json.dumps(clean_mapping),
                eff_div,
                eff_spaces,
                eff_enabled,
                body.actor,
            ),
        )
        row = conn.execute(
            """
                select e.*, (s.secret_id is not null) as has_secret, coalesce(s.key_hint, '') as secret_hint
                from event_source e
                left join encrypted_secret s on s.scope_kind = 'event_source' and s.event_source_id = e.source_id
                where e.source_id = %s
                """,
            (sid,),
        ).fetchone()
    return row


def _upsert_event_source(body: EventSourceIn, db: Database) -> dict:
    if body.kind == "webhook" and body.auth_mode == "none":
        raise HTTPException(400, "external webhook event sources require hmac_sha256 or bearer_secret auth")
    if body.kind == "webhook" and body.trust_level == "internal_verified":
        raise HTTPException(400, "external webhook sources must have trust_level='external_untrusted'")
    sig_hdr = body.signature_header.strip() or "X-Conclave-Signature"
    ts_hdr = body.timestamp_header.strip()
    if not _HEADER_NAME_RE.fullmatch(sig_hdr):
        raise HTTPException(400, "invalid signature_header")
    if ts_hdr and not _HEADER_NAME_RE.fullmatch(ts_hdr):
        raise HTTPException(400, "invalid timestamp_header")
    sid = (body.source_id or "").strip().lower()
    if sid:
        if sid in ("internal", "agent") or not _SOURCE_ID_RE.fullmatch(sid):
            raise HTTPException(400, f"invalid source_id {body.source_id!r}")
    else:
        sid = new_id("src")
    clean_mapping = {
        k: str(v).strip()[:200]
        for k, v in (body.mapping or {}).items()
        if k
        in (
            "event_type_path",
            "default_event_type",
            "subject_path",
            "space_id_path",
            "default_space_id",
            "principal_id_path",
            "idempotency_path",
            "occurred_at_path",
        )
        and isinstance(v, str)
        and v.strip()
    }
    row = _store_event_source(body, db, sig_hdr, ts_hdr, sid, clean_mapping)
    return row


def _delete_event_source(source_id: str, actor: str, db: Database) -> dict:
    with db.tx() as conn:
        src = conn.execute(
            "select * from event_source where source_id = %s for update", (source_id,)
        ).fetchone()
        if not src:
            raise HTTPException(404, "unknown event source")
        _require_event_source_admin(conn, actor, src.get("division_id"))
        conn.execute("delete from event_source where source_id = %s", (source_id,))
    return {"deleted": True, "source_id": source_id}


def _put_event_source_secret(source_id: str, body: EventSourceSecretIn, db: Database) -> dict:
    cleaned = body.secret.strip()
    if len(cleaned) < 8 or any(ord(c) < 32 or c in "\r\n" for c in cleaned):
        raise HTTPException(400, "webhook secret must be at least 8 printable characters without line breaks")
    with db.tx() as conn:
        src = conn.execute("select * from event_source where source_id = %s", (source_id,)).fetchone()
        if not src:
            raise HTTPException(404, "unknown event source")
        _require_event_source_admin(conn, body.actor, src.get("division_id"))
        ct, nonce = encrypt_event_source_secret(source_id, cleaned)
        hint = _mask_secret_hint(cleaned)
        row = store_secret(
            conn,
            "event_source",
            event_source_id=source_id,
            ciphertext=ct,
            nonce=nonce,
            key_hint=hint,
            updated_by=body.actor,
        )
        conn.execute(
            """
                insert into audit_event (stream, record_id, op, record)
                values ('event_source_secret', %s, 'upsert', %s)
                """,
            (source_id, json.dumps({"source_id": source_id, "key_hint": hint, "actor": body.actor})),
        )
    return {
        "source_id": source_id,
        "has_secret": True,
        "secret_hint": row["key_hint"],
        "updated_at": row["updated_at"],
    }


def add_sources_routes(router: APIRouter, db: Database) -> None:
    @router.get("/v1/event-sources")
    def list_event_sources(viewer: str, _=EdgeOrCoreCaller) -> list[dict]:
        return _list_event_sources(viewer, db)

    @router.post("/v1/event-sources")
    def upsert_event_source(body: EventSourceIn, _=EdgeOrCoreCaller) -> dict:
        return _upsert_event_source(body, db)

    @router.delete("/v1/event-sources/{source_id}")
    def delete_event_source(source_id: str, actor: str, _=EdgeOrCoreCaller) -> dict:
        return _delete_event_source(source_id, actor, db)

    @router.put("/v1/event-sources/{source_id}/secret")
    def put_event_source_secret(source_id: str, body: EventSourceSecretIn, _=EdgeOrCoreCaller) -> dict:
        return _put_event_source_secret(source_id, body, db)

    @router.delete("/v1/event-sources/{source_id}/secret")
    def delete_event_source_secret(source_id: str, actor: str, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            src = conn.execute("select * from event_source where source_id = %s", (source_id,)).fetchone()
            if not src:
                raise HTTPException(404, "unknown event source")
            _require_event_source_admin(conn, actor, src.get("division_id"))
            drop_secret(conn, "event_source", event_source_id=source_id)
        return {"source_id": source_id, "has_secret": False, "secret_hint": ""}
