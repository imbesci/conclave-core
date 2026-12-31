from __future__ import annotations

from fastapi import HTTPException

from session_svc.features.evaluation import is_feature_enabled


def require_calculators_enabled(conn, principal_id: str, space_id: str | None = None) -> None:
    if not is_feature_enabled(conn, "calculators", principal_id, space_id=space_id):
        raise HTTPException(403, "Calculators are disabled by feature flag policy.")


def require_user_authoring_enabled(conn, principal_id: str, space_id: str | None = None) -> None:
    require_calculators_enabled(conn, principal_id, space_id=space_id)
