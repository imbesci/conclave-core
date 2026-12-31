from __future__ import annotations

from session_svc.platform_tools.making.copy_item import _copy, _copy_card, _copy_find
from session_svc.platform_tools.making.create_grid import _grid, _grid_card, _grid_find
from session_svc.platform_tools.making.drafts import _draft, _draft_card
from session_svc.platform_tools.making.inputs import (
    COPY,
    DRAFT,
    GRID,
    POST,
    START,
    CopyIn,
    DraftIn,
    GridIn,
    PostIn,
    StartIn,
)
from session_svc.platform_tools.making.post_to_room import _post, _post_card, _post_find
from session_svc.platform_tools.making.proposals import Maker
from session_svc.platform_tools.making.start_session import _start, _start_card, _start_find

MAKERS: dict[str, Maker] = {
    START: Maker(StartIn, _start_card, _start, _start_find),
    COPY: Maker(CopyIn, _copy_card, _copy, _copy_find),
    GRID: Maker(GridIn, _grid_card, _grid, _grid_find),
    POST: Maker(PostIn, _post_card, _post, _post_find),
    DRAFT: Maker(DraftIn, _draft_card, _draft),
}


_ACTIONS_REGISTERED = False


def ensure_actions_registered() -> None:
    """Idempotently register all 26 extended approval-gated platform action makers into ``MAKERS``."""
    global _ACTIONS_REGISTERED
    if _ACTIONS_REGISTERED:
        return
    _ACTIONS_REGISTERED = True
    from session_svc.platform_tools.actions.makers import register_platform_actions

    register_platform_actions()
