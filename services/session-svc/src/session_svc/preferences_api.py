"""Server-backed per-user UI and workspace preferences."""

from __future__ import annotations

import json
import re
from typing import Any, Literal

from conclave_db import Database
from conclave_service import EdgeOrCoreCaller
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from .config_common import latest_platform_config
from .model_pool import require_enabled_model
from .viewer_access import require_active_principal

ThemePreference = Literal["light", "dark", "system"]
DensityPreference = Literal["comfortable", "compact"]
ThinkingPreference = Literal["", "off", "minimal", "low", "medium", "high", "xhigh", "max"]

_EXTRA_KEY_RE = re.compile(r"^[a-zA-Z0-9_.-]{1,64}$")
_MAX_EXTRA_KEYS = 64
_MAX_EXTRA_BYTES = 8192
_MAX_EXTRA_LIST = 50
_MAX_EXTRA_STR = 500

DEFAULT_PREFERENCES: dict[str, Any] = {
    "theme": "light",
    "density": "comfortable",
    "enter_to_send": True,
    "default_model": "",
    "default_thinking": "",
    "extras": {},
    "updated_at": None,
}


class UserPreferencesPatch(BaseModel):
    theme: ThemePreference | None = None
    density: DensityPreference | None = None
    enter_to_send: bool | None = None
    default_model: str | None = Field(default=None, max_length=200)
    default_thinking: ThinkingPreference | None = None
    extras: dict[str, Any] | None = None


def _is_scalar(val: Any) -> bool:
    if isinstance(val, bool | int | float):
        return True
    return isinstance(val, str) and len(val) <= _MAX_EXTRA_STR


def _merge_extras(existing: dict[str, Any], patch: dict[str, Any]) -> dict[str, Any]:
    merged = dict(existing or {})
    for raw_k, val in patch.items():
        if not isinstance(raw_k, str) or not _EXTRA_KEY_RE.fullmatch(raw_k):
            raise HTTPException(400, f"invalid preference key {raw_k!r}")
        if val is None:
            merged.pop(raw_k, None)
            continue
        if _is_scalar(val):
            merged[raw_k] = val
            continue
        if isinstance(val, list) and len(val) <= _MAX_EXTRA_LIST and all(_is_scalar(x) for x in val):
            merged[raw_k] = val
            continue
        raise HTTPException(
            400,
            f"preference {raw_k!r} must be a boolean, number, short string, list of primitives, or null",
        )
    if len(merged) > _MAX_EXTRA_KEYS:
        raise HTTPException(400, f"at most {_MAX_EXTRA_KEYS} extra preference keys are allowed")
    encoded = json.dumps(merged, separators=(",", ":")).encode("utf-8")
    if len(encoded) > _MAX_EXTRA_BYTES:
        raise HTTPException(400, f"extra preferences exceed {_MAX_EXTRA_BYTES} bytes")
    return merged


def _require_human(conn, principal_id: str) -> dict:
    person = require_active_principal(conn, principal_id)
    if person.get("is_service"):
        raise HTTPException(403, "account is inactive")
    return person


def _format_row(principal_id: str, row: dict | None) -> dict[str, Any]:
    if not row:
        return {"principal_id": principal_id, **DEFAULT_PREFERENCES, "extras": {}}
    return {
        "principal_id": row["principal_id"],
        "theme": row["theme"],
        "density": row["density"],
        "enter_to_send": bool(row["enter_to_send"]),
        "default_model": row["default_model"] or "",
        "default_thinking": row["default_thinking"] or "",
        "extras": dict(row["extras"] or {}),
        "updated_at": row["updated_at"],
    }


def build_preferences_router(db: Database) -> APIRouter:
    router = APIRouter()

    @router.get("/v1/principals/{principal_id}/preferences")
    def get_user_preferences(principal_id: str, _=EdgeOrCoreCaller) -> dict[str, Any]:
        with db.tx() as conn:
            _require_human(conn, principal_id)
            row = conn.execute(
                "select * from user_preference where principal_id = %s",
                (principal_id,),
            ).fetchone()
        return _format_row(principal_id, row)

    @router.patch("/v1/principals/{principal_id}/preferences")
    def patch_user_preferences(
        principal_id: str, body: UserPreferencesPatch, _=EdgeOrCoreCaller
    ) -> dict[str, Any]:
        with db.tx() as conn:
            _require_human(conn, principal_id)
            # Ensure a row exists before locking so concurrent first-time PATCHes serialize cleanly (F15).
            conn.execute(
                "insert into user_preference (principal_id) values (%s) on conflict (principal_id) do nothing",
                (principal_id,),
            )
            cur = conn.execute(
                "select * from user_preference where principal_id = %s for update",
                (principal_id,),
            ).fetchone()
            base = _format_row(principal_id, cur)
            theme = body.theme if body.theme is not None else base["theme"]
            density = body.density if body.density is not None else base["density"]
            enter_to_send = (
                body.enter_to_send if body.enter_to_send is not None else base["enter_to_send"]
            )
            default_model = (
                body.default_model.strip()
                if body.default_model is not None
                else base["default_model"]
            )
            # Only a new choice is checked: a model turned off since must not stop anyone saving the rest. With no provider
            # chosen, the agents service's own settings may add a default that core can't see, and it checks every run.
            default_thinking = (
                body.default_thinking
                if body.default_thinking is not None
                else base["default_thinking"]
            )
            if default_model != base["default_model"] or default_thinking != base["default_thinking"]:
                from .features import is_feature_enabled

                if not is_feature_enabled(conn, "model_picker", principal_id):
                    raise HTTPException(403, "Model & reasoning-effort picker is disabled by feature flag policy.")
            if default_model != base["default_model"]:
                pc = latest_platform_config(conn)
                if pc.get("model_provider"):
                    require_enabled_model(pc, default_model)
            extras = (
                _merge_extras(base["extras"], body.extras)
                if body.extras is not None
                else base["extras"]
            )
            row = conn.execute(
                """
                insert into user_preference (
                  principal_id, theme, density, enter_to_send, default_model, default_thinking, extras, updated_at
                )
                values (%s, %s, %s, %s, %s, %s, %s::jsonb, now())
                on conflict (principal_id) do update
                  set theme = excluded.theme,
                      density = excluded.density,
                      enter_to_send = excluded.enter_to_send,
                      default_model = excluded.default_model,
                      default_thinking = excluded.default_thinking,
                      extras = excluded.extras,
                      updated_at = now()
                returning *
                """,
                (
                    principal_id,
                    theme,
                    density,
                    enter_to_send,
                    default_model,
                    default_thinking,
                    json.dumps(extras),
                ),
            ).fetchone()
        return _format_row(principal_id, row)

    return router
