from __future__ import annotations

from fastapi import HTTPException

from session_svc.access.viewer_access.messages import visible_artifact_scope
from session_svc.access.viewer_access.rooms import room_scope
from session_svc.calculators.scenarios.storage import SCENARIO_KIND


def _require_viewer_space(conn, space_id: str, viewer: str) -> tuple[dict, dict, set[int]]:
    space, min_epoch, mine = room_scope(conn, space_id, viewer)
    return dict(space), {"joined_epoch": min_epoch}, mine


def _require_viewer_scenario(conn, scenario_id: str, viewer: str) -> tuple[dict, dict, dict, set[int]]:
    try:
        art, space, min_epoch, mine = visible_artifact_scope(conn, scenario_id, viewer)
    except HTTPException as exc:
        raise HTTPException(404, "calculator not found") if exc.status_code == 404 else exc from None
    if art["kind"] != SCENARIO_KIND:
        raise HTTPException(404, "calculator not found")
    from session_svc.features.evaluation import is_feature_enabled

    if not is_feature_enabled(conn, "calculators", viewer, space_id=space["space_id"]):
        raise HTTPException(403, "Calculators are disabled by feature flag policy.")
    return dict(space), {"joined_epoch": min_epoch}, dict(art), mine
