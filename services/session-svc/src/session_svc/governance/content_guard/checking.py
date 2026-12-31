from __future__ import annotations

from collections.abc import Iterable

from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted
from fastapi import HTTPException

from session_svc.governance.content_guard.admission import _intern_label, space_admission_labels
from session_svc.governance.content_guard.matching import (
    _load_group_rules,
    _match_group_dlp,
    _match_sensitivity_labels,
)
from session_svc.governance.content_guard.normalizing import NEUTRAL_RESTRICTED_MSG
from session_svc.spaces.epochs import epoch_info


def classify_and_check_room_content(
    conn,
    *,
    space: dict,
    actor: str | None,
    texts: Iterable[str] = (),
    sensitivity_labels: Iterable[str] = (),
    explicit_groups: Iterable[str] = (),
    source_any_of_groups: Iterable[str] = (),
    existing_label_ids: Iterable[int] = (),
    epoch: int | None = None,
    enforce_actor: bool = True,
    enforce_epoch: bool = True,
    enforce_epoch_on_existing: bool = True,
    include_space_admission: bool = True,
) -> list[int]:
    """Classify content into canonical ``label_ids`` and enforce actor & room-epoch flow checks.

    Returns the sorted list of ``label_ids`` to stamp on the persisted item. Raises a neutral 403 if the
    content carries an unmapped sensitivity label or exceeds the actor's or room epoch's permitted labels.
    When ``enforce_epoch_on_existing=False`` (e.g., commenting on or attaching an already-in-room restricted
    artifact), pre-existing labels stay monotonically attached and actor-checked while any newly classified
    labels from human text are strictly checked against the room's epoch.
    """
    clean_texts = [t for t in texts if isinstance(t, str) and t.strip()]
    clean_mip = [s.strip() for s in sensitivity_labels if isinstance(s, str) and s.strip()]
    clean_explicit = sorted({g.strip() for g in explicit_groups if isinstance(g, str) and g.strip()})
    clean_any_of = sorted({g.strip() for g in source_any_of_groups if isinstance(g, str) and g.strip()})

    if clean_explicit or clean_any_of:
        needed = sorted(set(clean_explicit) | set(clean_any_of))
        known = {
            r["group_id"]
            for r in conn.execute(
                "select group_id from acg_group where group_id = any(%s)", (needed,)
            ).fetchall()
        }
        missing = sorted(set(needed) - known)
        if missing:
            raise HTTPException(400, "unknown or invalid classification group")

    rules = _load_group_rules(conn) if (clean_texts or clean_mip) else []
    dlp_groups = _match_group_dlp(rules, clean_texts)
    mip_groups, unmapped_mip = _match_sensitivity_labels(conn, rules, clean_mip)
    if unmapped_mip:
        raise HTTPException(403, NEUTRAL_RESTRICTED_MSG)

    existing_set: set[int] = {int(x) for x in existing_label_ids}
    admission_labels: set[int] = (
        set(space_admission_labels(conn, space)) if include_space_admission else set()
    )
    content_labels: set[int] = set()

    all_of_groups = sorted(dlp_groups | mip_groups | set(clean_explicit))
    if all_of_groups:
        content_labels.add(_intern_label(conn, all_of_groups, []))
    if clean_any_of:
        content_labels.add(_intern_label(conn, [], clean_any_of))

    added_labels = admission_labels | content_labels
    final_labels = sorted(existing_set | added_labels)
    if not final_labels:
        return []

    if enforce_actor and actor:
        mine = viewer_permitted(conn, actor)
        if not label_set_readable(final_labels, mine):
            raise HTTPException(403, NEUTRAL_RESTRICTED_MSG)

    if enforce_epoch:
        if space.get("kind") == "division":
            check_pool = (
                (existing_set - admission_labels) | content_labels
                if enforce_epoch_on_existing
                else (content_labels - existing_set)
            )
        else:
            check_pool = final_labels if enforce_epoch_on_existing else (added_labels - existing_set)
        to_check = sorted(check_pool)
        if to_check:
            ep_num = int(space["current_epoch"]) if epoch is None else int(epoch)
            ep = epoch_info(conn, space["space_id"], ep_num)
            permitted = set(ep["permitted_label_ids"]) if ep else set()
            if not label_set_readable(to_check, permitted):
                raise HTTPException(403, NEUTRAL_RESTRICTED_MSG)

    return final_labels


def match_group_dlp_patterns(conn, texts: Iterable[str]) -> set[str]:
    """Return the set of ``group_id`` values whose DLP regex patterns match ``texts``."""
    clean_texts = [t for t in texts if isinstance(t, str) and t.strip()]
    if not clean_texts:
        return set()
    rules = _load_group_rules(conn)
    return _match_group_dlp(rules, clean_texts)


def classify_text_to_label_ids(conn, texts: Iterable[str]) -> list[int]:
    """Intern and return label IDs for every group whose DLP patterns match ``texts``."""
    matched = match_group_dlp_patterns(conn, texts)
    if not matched:
        return []
    return sorted({_intern_label(conn, [gid], []) for gid in matched})


def check_text_dlp_global(
    conn,
    *,
    actor: str | None,
    texts: Iterable[str],
    allowed_space: dict | None = None,
) -> list[int]:
    """Screen global/library/non-room text writes (skills, workflows, library calculators, room names, P2-H4).

    When ``allowed_space`` is given, delegates to ``classify_and_check_room_content``.
    Otherwise (global/division-library objects visible beyond a single deal), ANY matched deal/group DLP
    pattern is blocked with a neutral 403 unless the actor's clearance allows it and no restricted group matches.
    """
    clean_texts = [t for t in texts if isinstance(t, str) and t.strip()]
    if not clean_texts:
        return []
    if allowed_space is not None:
        return classify_and_check_room_content(
            conn,
            space=allowed_space,
            actor=actor,
            texts=clean_texts,
            enforce_actor=bool(actor),
            enforce_epoch=True,
            include_space_admission=False,
        )
    rules = _load_group_rules(conn)
    matched = _match_group_dlp(rules, clean_texts)
    if matched:
        raise HTTPException(403, NEUTRAL_RESTRICTED_MSG)
    return []
