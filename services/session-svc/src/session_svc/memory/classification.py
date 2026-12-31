from __future__ import annotations

from collections.abc import Sequence

from session_svc.governance.content_guard.checking import classify_and_check_room_content


def classify_for_room(
    conn,
    space,
    texts: Sequence[str],
    *,
    actor: str | None,
    existing_label_ids: Sequence[int] = (),
    existing_must_fit_epoch: bool = False,
    epoch: int | None = None,
) -> list[int]:
    """The labels a memory gets in this room, now or at an earlier epoch. An actor must hold them too."""
    return classify_and_check_room_content(
        conn,
        space=space,
        actor=actor,
        texts=list(texts),
        existing_label_ids=list(existing_label_ids),
        epoch=int(space["current_epoch"]) if epoch is None else epoch,
        enforce_actor=actor is not None,
        enforce_epoch=True,
        enforce_epoch_on_existing=existing_must_fit_epoch,
        include_space_admission=True,
    )


def classify_for_division(conn, division_id: str, texts: Sequence[str], *, actor: str | None) -> list[int]:
    return _classify_outside_rooms(
        conn,
        {
            "space_id": f"div_check_{division_id}",
            "kind": "division",
            "division_id": division_id,
            "admission": [],
        },
        texts,
        actor,
    )


def classify_for_person(conn, person: str, texts: Sequence[str]) -> list[int]:
    space = {"space_id": f"personal_{person}", "kind": "personal", "admission": []}
    return _classify_outside_rooms(conn, space, texts, person)


def _classify_outside_rooms(conn, space, texts: Sequence[str], actor: str | None) -> list[int]:
    return classify_and_check_room_content(
        conn,
        space=space,
        actor=actor,
        texts=list(texts),
        existing_label_ids=[],
        epoch=0,
        enforce_actor=actor is not None,
        enforce_epoch=False,
        enforce_epoch_on_existing=False,
        include_space_admission=False,
    )
