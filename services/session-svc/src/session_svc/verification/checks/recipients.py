from __future__ import annotations

import json
from collections.abc import Sequence

from conclave_labels import Audience, permitted_label_ids
from conclave_policy import effective_platform_label_mode, groups_of, load_catalog

from session_svc.claims.calculator_identities import CalculatorIdentity, identities_from_calculator
from session_svc.claims.vocabulary import Claim
from session_svc.spaces.epochs import epoch_info
from session_svc.spaces.membership.child_tasks import LEFT_BY_UNFINISHED_CHILD
from session_svc.verification.checks.settings import room_modes


def approval_recipients(conn, approval_id: str) -> list[str]:
    """Recipient principal ids / addresses recorded on an outgoing approval, if any."""
    row = conn.execute("select summary from approval where approval_id = %s", (approval_id,)).fetchone()
    if not row or not isinstance(row["summary"], dict):
        return []
    summary = row["summary"]
    args = summary.get("args") if isinstance(summary.get("args"), dict) else summary
    to = args.get("to")
    if isinstance(to, str) and to.strip():
        return [to.strip()]
    if isinstance(to, list):
        return [str(x).strip() for x in to if str(x).strip()]
    return []


def _recipient_permitted_labels(conn, check: dict) -> frozenset[int] | None:
    """Labels readable by every recipient of an outgoing approval, or None when no recipient filter applies."""
    if check["subject_kind"] != "approval":
        return None
    recipients = approval_recipients(conn, check["subject_id"])
    if not recipients:
        return None
    catalog = load_catalog(conn)
    audience = Audience.participants(
        [groups_of(conn, r) for r in recipients], effective_platform_label_mode(conn)
    )
    return permitted_label_ids(catalog, audience)


def _is_trivial_confirmation(conn, check: dict, text: str, claims: Sequence[Claim]) -> bool:
    """Skip LLM checking on short non-analytical status confirmations (e.g. 'Updated System Architecture to v2')
    that contain zero figures, dates, quotes, or primary source citations — never in required-mode rooms."""
    if check["subject_kind"] != "message" or check.get("required"):
        return False
    if room_modes(conn, check["space_id"])["effective"] == "required":
        return False
    if any(c.figures or c.dates or c.quotes or c.cited for c in claims):
        return False
    if len(text.strip()) <= 280 and check.get("root_task_id"):
        wrote_artifact = conn.execute(
            f"""select 1 from artifact a join task t on t.task_id = a.task_id
                where t.root_task_id = %s and not {LEFT_BY_UNFINISHED_CHILD} limit 1""",
            (check["root_task_id"],),
        ).fetchone()
        if wrote_artifact:
            return True
    return False


def _release_target_permitted_labels(conn, check: dict) -> frozenset[int]:
    """Labels readable by the destination space of a release check (fails closed to empty set if unknown)."""
    row = conn.execute(
        "select target_space_id from release_request where release_id = %s", (check["subject_id"],)
    ).fetchone()
    if not row or not row.get("target_space_id"):
        return frozenset()
    tgt = conn.execute(
        "select space_id, current_epoch from space where space_id = %s", (row["target_space_id"],)
    ).fetchone()
    if not tgt:
        return frozenset()
    tinfo = epoch_info(conn, tgt["space_id"], tgt["current_epoch"])
    if not tinfo:
        return frozenset()
    return frozenset(tinfo["permitted_label_ids"] or [])


def _visible_calculator_identities(
    conn, check: dict, rec_perm: frozenset[int] | None
) -> tuple[CalculatorIdentity, ...]:
    """Compile Stage-1 Strategy A identities strictly from active, scope-visible Library Calculators.

    H6: Outbound checks (`approval`, `release`) ONLY allow `global` calculators whose `label_ids` are readable by
    every recipient / destination room (never `personal`, `space`, `group`, or `division` scopes).
    """
    from session_svc.calculators.library.task_library import visible_library_for_task
    from session_svc.features.evaluation import is_feature_enabled
    from session_svc.files.uploads.room_files import _room_file_min_epoch

    space = conn.execute("select * from space where space_id = %s", (check["space_id"],)).fetchone()
    if not space:
        return ()
    task_row = (
        conn.execute("select * from task where task_id = %s", (check["root_task_id"],)).fetchone()
        if check.get("root_task_id")
        else None
    )
    requester = task_row["requested_by"] if task_row else check.get("requested_by")
    if not requester:
        return ()
    if not is_feature_enabled(conn, "calculators", requester, space_id=space["space_id"]):
        return ()
    eff_epoch = int(task_row["epoch"] if task_row else (check.get("epoch") or space["current_epoch"]))
    info = epoch_info(conn, space["space_id"], eff_epoch)
    if not info:
        return ()
    permitted = set(info["permitted_label_ids"] or [])
    is_outbound = check["subject_kind"] in ("approval", "release")
    if check["subject_kind"] == "release":
        permitted &= set(_release_target_permitted_labels(conn, check))
    elif check["subject_kind"] == "approval":
        if rec_perm is not None:
            permitted &= set(rec_perm)
        else:
            permitted = set()
    elif rec_perm is not None:
        permitted &= set(rec_perm)
    min_ep = _room_file_min_epoch(conn, dict(space))
    task_dict = dict(task_row) if task_row else {"requested_by": requester, "space_id": space["space_id"]}
    calcs = visible_library_for_task(
        conn, task_dict, dict(space), only_discoverable=False, min_ep=min_ep, permitted=permitted
    )
    out: list[CalculatorIdentity] = []
    for c in calcs:
        if is_outbound and c.get("scope") != "global":
            continue
        doc = c.get("document")
        if isinstance(doc, str):
            try:
                doc = json.loads(doc)
            except (ValueError, TypeError):
                continue
        if isinstance(doc, dict):
            calc_labels = tuple(int(x) for x in (c.get("label_ids") or []))
            out.extend(
                identities_from_calculator(
                    doc,
                    calc_id=str(c.get("slug") or c.get("calc_id") or ""),
                    calc_db_id=str(c.get("calc_id") or ""),
                    label_ids=calc_labels,
                )
            )
    return tuple(out)
