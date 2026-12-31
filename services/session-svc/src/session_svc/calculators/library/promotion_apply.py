from __future__ import annotations

import json
from copy import deepcopy
from typing import Any

import psycopg
from conclave_service import new_id

from session_svc.calculators import plain_words as words
from session_svc.calculators.library.differences import required_conflict
from session_svc.calculators.library.text_cleaning import document_digest
from session_svc.calculators.model import normalising


def _check_promotion_target(conn, actor: str, cur):
    conn.execute("select set_config('conclave.actor', %s, true)", (actor,))

    target: dict[str, Any] | None = None
    if cur.get("target_calc_id"):
        target = conn.execute(
            "select * from calculator_def where calc_id = %s for update",
            (cur["target_calc_id"],),
        ).fetchone()
        if not target:
            raise ValueError("target calculator no longer exists")
        if target["status"] == "archived":
            raise ValueError("target calculator has been archived and cannot be updated")
        if (
            target["scope"] != cur["target_scope"]
            or target.get("space_id") != cur.get("target_space_id")
            or target.get("group_id") != cur.get("target_group_id")
            or target.get("division_id") != cur.get("target_division_id")
        ):
            raise ValueError("target_calc_id does not belong to the requested target scope")
    else:
        scope = cur["target_scope"]
        if scope == "global":
            existing_at_slug = conn.execute(
                "select * from calculator_def where scope = 'global' and slug = %s and status <> 'archived' for update",
                (cur["target_slug"],),
            ).fetchone()
        elif scope == "division":
            existing_at_slug = conn.execute(
                "select * from calculator_def where scope = 'division' and division_id = %s and slug = %s and status <> 'archived' for update",
                (cur["target_division_id"], cur["target_slug"]),
            ).fetchone()
        elif scope == "group":
            existing_at_slug = conn.execute(
                "select * from calculator_def where scope = 'group' and group_id = %s and slug = %s and status <> 'archived' for update",
                (cur["target_group_id"], cur["target_slug"]),
            ).fetchone()
        elif scope == "space":
            existing_at_slug = conn.execute(
                "select * from calculator_def where scope = 'space' and space_id = %s and slug = %s and status <> 'archived' for update",
                (cur["target_space_id"], cur["target_slug"]),
            ).fetchone()
        else:
            existing_at_slug = None
        if existing_at_slug is not None:
            if cur["request_kind"] == "publish":
                raise ValueError(
                    f"a calculator with slug '{cur['target_slug']}' already exists in this scope; submit an update request instead"
                )
            target = existing_at_slug

    figures = cur["desired_required_for"]
    if figures is None:
        figures = list((target or {}).get("required_for") or []) if cur["desired_agent_discoverable"] else []
    if conflict := required_conflict(
        conn,
        scope=cur["target_scope"],
        space_id=cur.get("target_space_id"),
        group_id=cur.get("target_group_id"),
        division_id=cur.get("target_division_id"),
        slug=cur["target_slug"],
        figures=figures,
        calc_id=target["calc_id"] if target else None,
    ):
        raise ValueError(conflict)

    space_epoch = 0
    if cur["target_scope"] == "space" and cur.get("target_space_id"):
        sp_row = conn.execute(
            "select current_epoch from space where space_id = %s", (cur["target_space_id"],)
        ).fetchone()
        if not sp_row:
            raise ValueError("target space no longer exists")
        space_epoch = int(sp_row["current_epoch"])
    return target, figures, space_epoch


def _update_figures(conn, actor: str, cur, figures, applied_calc_id) -> None:
    conn.execute(
        """
                update calculator_def
                set agent_discoverable = %s,
                    required_for = %s,
                    when_to_use = case when %s <> '' then %s else when_to_use end,
                    updated_by = %s,
                    updated_at = now()
                where calc_id = %s
                """,
        (
            bool(cur["desired_agent_discoverable"]),
            list(figures),
            cur.get("when_to_use") or "",
            cur.get("when_to_use") or "",
            actor,
            applied_calc_id,
        ),
    )


def _add_version_to_target(
    conn, actor: str, cur, doc, sha, hl, test_cases, target: dict[str, Any] | None, figures, space_epoch
):
    applied_calc_id = target["calc_id"]
    top = conn.execute(
        "select coalesce(max(version), 0) as v from calculator_def_version where calc_id = %s",
        (applied_calc_id,),
    ).fetchone()
    applied_version = int(top["v"] or 0) + 1
    conn.execute(
        """
                insert into calculator_def_version (
                  calc_version_id, calc_id, version, document, document_sha256,
                  test_cases, headline, change_note, approved_request_id, created_by
                )
                values (%s, %s, %s, %s::jsonb, %s, %s::jsonb, %s::jsonb, %s, %s, %s)
                """,
        (
            new_id("clv"),
            applied_calc_id,
            applied_version,
            json.dumps(doc),
            sha,
            json.dumps(test_cases),
            json.dumps(hl),
            cur.get("rationale") or f"Approved promotion {cur['request_id']}",
            cur["request_id"],
            cur["requested_by"],
        ),
    )
    conn.execute(
        """
                update calculator_def
                set title = %s,
                    description = %s,
                    when_to_use = %s,
                    category = %s,
                    tags = %s,
                    agent_discoverable = %s,
                    required_for = %s,
                    active_version = %s,
                    created_epoch = case when scope = 'space' then greatest(created_epoch, %s) else created_epoch end,
                    updated_by = %s,
                    updated_at = now()
                where calc_id = %s
                """,
        (
            cur["title"],
            cur.get("description") or "",
            cur.get("when_to_use") or "",
            cur.get("category") or "Custom",
            list(cur.get("tags") or []),
            bool(cur["desired_agent_discoverable"]),
            list(figures),
            applied_version,
            space_epoch,
            actor,
            applied_calc_id,
        ),
    )
    return applied_calc_id, applied_version


def _record_applied_promotion(conn, actor: str, cur, figures, space_epoch, applied_calc_id) -> None:
    conn.execute(
        """
                insert into calculator_def (
                  calc_id, slug, scope, space_id, group_id, division_id, created_epoch,
                  title, description, when_to_use, category, tags,
                  agent_discoverable, required_for, status, active_version, origin_calc_id,
                  is_builtin, created_by, updated_by
                )
                values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, 'active', 1, %s, false, %s, %s)
                """,
        (
            applied_calc_id,
            cur["target_slug"],
            cur["target_scope"],
            cur.get("target_space_id"),
            cur.get("target_group_id"),
            cur.get("target_division_id"),
            space_epoch,
            cur["title"],
            cur.get("description") or "",
            cur.get("when_to_use") or "",
            cur.get("category") or "Custom",
            list(cur.get("tags") or []),
            bool(cur["desired_agent_discoverable"]),
            list(figures),
            cur["source_calc_id"],
            cur["requested_by"],
            actor,
        ),
    )


def apply_calculator_promotion_in_tx(
    conn,
    req_row: dict[str, Any],
    *,
    actor: str = "system",
) -> dict[str, Any]:
    """Atomically and idempotently publish an approved promotion snapshot into `calculator_def`."""
    cur = conn.execute(
        "select * from calculator_promotion_request where request_id = %s for update",
        (req_row["request_id"],),
    ).fetchone()
    if not cur:
        raise ValueError("unknown promotion request")
    if cur["status"] == "applied":
        return dict(cur)
    if cur["status"] != "approved":
        raise ValueError(f"cannot apply promotion request in status {cur['status']!r}; must be 'approved'")
    stages = list(cur.get("stages") or [])
    if (
        not stages
        or int(cur.get("current_stage") or 0) != len(stages)
        or any(s.get("status") != "approved" for s in stages)
    ):
        raise ValueError("cannot apply promotion request: not all approval stages are approved")

    if cur.get("document_snapshot") is None:
        raise ValueError("promotion snapshot is missing or redacted")
    doc = deepcopy(cur["document_snapshot"])
    model = normalising.load(doc)
    _raw, sha = document_digest(doc)
    if sha != cur["document_sha256"]:
        raise ValueError("promotion snapshot integrity check failed (SHA-256 mismatch)")
    hl = words.headline(model)
    test_cases = list(cur.get("test_cases_snapshot") or [])

    target, figures, space_epoch = _check_promotion_target(conn, actor, cur)

    try:
        if cur["request_kind"] == "enable_discovery":
            if target is None:
                raise ValueError("target calculator for enable_discovery not found")
            applied_calc_id = target["calc_id"]
            applied_version = int(target["active_version"])
            _update_figures(conn, actor, cur, figures, applied_calc_id)
        elif target is not None:
            applied_calc_id, applied_version = _add_version_to_target(
                conn, actor, cur, doc, sha, hl, test_cases, target, figures, space_epoch
            )
        else:
            applied_calc_id = new_id("clc")
            applied_version = 1
            _record_applied_promotion(conn, actor, cur, figures, space_epoch, applied_calc_id)
            conn.execute(
                """
                insert into calculator_def_version (
                  calc_version_id, calc_id, version, document, document_sha256,
                  test_cases, headline, change_note, approved_request_id, created_by
                )
                values (%s, %s, 1, %s::jsonb, %s, %s::jsonb, %s::jsonb, %s, %s, %s)
                """,
                (
                    new_id("clv"),
                    applied_calc_id,
                    json.dumps(doc),
                    sha,
                    json.dumps(test_cases),
                    json.dumps(hl),
                    cur.get("rationale") or f"Approved promotion {cur['request_id']}",
                    cur["request_id"],
                    cur["requested_by"],
                ),
            )
    except psycopg.errors.UniqueViolation as exc:
        raise ValueError(f"slug '{cur['target_slug']}' is already in use in this scope") from exc

    updated = conn.execute(
        """
        update calculator_promotion_request
        set status = 'applied',
            applied_calc_id = %s,
            applied_version = %s,
            applied_at = now(),
            updated_at = now()
        where request_id = %s
        returning *
        """,
        (applied_calc_id, applied_version, cur["request_id"]),
    ).fetchone()
    return dict(updated)
