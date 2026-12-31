from __future__ import annotations

from typing import Any

from fastapi import HTTPException

from session_svc.agents.model_pool import merge_pools
from session_svc.config.platform.schemas import _MODEL_SETTINGS, _SAFETY_SETTINGS, PlatformConfigIn

_STALE = "Someone else changed the platform settings. Reload to see them, then save again."


def _stored(name: str, row: dict) -> Any:
    """The setting ``name`` of a version, in the form a save would write it."""
    if name == "model_pools":
        return merge_pools(row["model_pools"], None)
    if name == "system_prompts":
        return {
            k: v for k, v in dict(row.get("system_prompts") or {}).items() if isinstance(v, str) and v.strip()
        }
    return row.get(name)


def _as_saved(name: str, row: dict, new: Any) -> Any:
    """What the setting ``name`` would be after ``new`` is saved on top of ``row``. Two settings are sent in part."""
    if name == "model_pools":
        return merge_pools(row["model_pools"], new)
    if name == "system_prompts":
        kept = _stored(name, row)
        for role, text in new.items():
            if text.strip():
                kept[role] = text
            else:
                kept.pop(role, None)
        return kept
    return new.strip() if name in ("lead_model", "specialist_model") else new


def _settle_stale_form(conn, body: PlatformConfigIn, cur: dict) -> None:
    """The form was filled in from an older version than ``cur``. That alone is no conflict any more: the versions in
    between may be about something this page doesn't show at all (the firm's spending cap, how long closed rooms are
    kept, the private-room policy), or about a setting the form left alone.

    Setting by setting: what the form left as it found it keeps the newer value, so a stale form never undoes somebody
    else's change. What the form changed is saved. Only a setting that both changed, to different values, is a
    conflict (409).
    """
    base = conn.execute("select * from platform_config where version = %s", (body.base_version,)).fetchone()
    if not base:
        raise HTTPException(409, _STALE)
    for name in (*_MODEL_SETTINGS, *_SAFETY_SETTINGS):
        new = getattr(body, name)
        if new is None:
            continue
        was, now = _stored(name, base), _stored(name, cur)
        if now == was:
            continue
        if _as_saved(name, base, new) == was:
            setattr(body, name, None)
        elif _as_saved(name, cur, new) != now:
            raise HTTPException(409, _STALE)
