from __future__ import annotations

from typing import Any

from conclave_labels import label_set_readable
from conclave_policy import groups_of, viewer_permitted
from fastapi import HTTPException

from session_svc.access.viewer_access.rooms import require_active_principal, room_scope
from session_svc.features.evaluation import is_feature_enabled
from session_svc.governance.compliance.release_rules import never_released_groups
from session_svc.memory.sharing_barriers import member_divisions, share_barriers_compatible
from session_svc.pages.schemas import FEATURE, NOT_FOUND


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
