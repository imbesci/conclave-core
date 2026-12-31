from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

from conclave_service import new_id

from session_svc.features.catalog import GLOBAL_FEATURES_CHANNEL
from session_svc.live.hub.live_hub import hub


def publish_features_changed(conn) -> None:
    """Broadcast a lightweight flag-change signal to every connected browser tab across all replicas."""
    hub.publish_space_event(GLOBAL_FEATURES_CHANNEL, "features", conn=conn)


def _serialize_rule_snapshot(rule: dict[str, Any] | None) -> dict[str, Any] | None:
    if not rule:
        return None
    exp = rule.get("expires_at")
    return {
        "scope_kind": rule["scope_kind"],
        "scope_id": rule["scope_id"],
        "effect": rule["effect"],
        "expires_at": exp.isoformat() if hasattr(exp, "isoformat") else exp,
        "request_id": rule.get("request_id"),
        "created_by": rule.get("created_by") or "system",
    }


def _switch_on_globally(conn, actor: str, fkey, flag):
    prev_global = conn.execute(
        "select * from feature_flag_rule where feature_key = %s and scope_kind = 'global' and scope_id = '*'",
        (fkey,),
    ).fetchone()
    prior_state = {
        "default_enabled": bool(flag["default_enabled"]),
        "global_rule": _serialize_rule_snapshot(prev_global),
    }
    res = conn.execute(
        """
            update feature_flag
            set default_enabled = true,
                version = version + 1,
                updated_by = %s,
                updated_at = now()
            where feature_key = %s
            returning version
            """,
        (actor, fkey),
    ).fetchone()
    new_version = int(res["version"])
    conn.execute(
        "delete from feature_flag_rule where feature_key = %s and scope_kind = 'global' and scope_id = '*' and effect = 'deny'",
        (fkey,),
    )
    return prior_state, new_version


def _apply_enable_or_rule(
    conn,
    req_row: dict[str, Any],
    actor: str,
    fkey,
    action,
    desired,
    expires_at,
    flag,
    prior_state: dict[str, Any],
    new_version,
):
    if action == "enable":
        prior_state, new_version = _switch_on_globally(conn, actor, fkey, flag)
    elif action == "disable":
        prev_global = conn.execute(
            "select * from feature_flag_rule where feature_key = %s and scope_kind = 'global' and scope_id = '*'",
            (fkey,),
        ).fetchone()
        prior_state = {
            "default_enabled": bool(flag["default_enabled"]),
            "global_rule": _serialize_rule_snapshot(prev_global),
        }
        res = conn.execute(
            """
            update feature_flag
            set default_enabled = false,
                version = version + 1,
                updated_by = %s,
                updated_at = now()
            where feature_key = %s
            returning version
            """,
            (actor, fkey),
        ).fetchone()
        new_version = int(res["version"])
        conn.execute(
            "delete from feature_flag_rule where feature_key = %s and scope_kind = 'global' and scope_id = '*' and effect = 'allow'",
            (fkey,),
        )
    elif action == "set_rule":
        scope_kind = str(desired.get("scope_kind") or "global")
        scope_id = str(desired.get("scope_id") or "*")
        effect = str(desired.get("effect") or "allow")
        prev_rule = conn.execute(
            "select * from feature_flag_rule where feature_key = %s and scope_kind = %s and scope_id = %s",
            (fkey, scope_kind, scope_id),
        ).fetchone()
        prior_state = {"rule": _serialize_rule_snapshot(prev_rule)}
        conn.execute(
            """
            insert into feature_flag_rule (rule_id, feature_key, scope_kind, scope_id, effect, expires_at, request_id, created_by)
            values (%s, %s, %s, %s, %s, %s, %s, %s)
            on conflict (feature_key, scope_kind, scope_id) do update
              set effect = excluded.effect,
                  expires_at = excluded.expires_at,
                  request_id = excluded.request_id,
                  created_by = excluded.created_by,
                  updated_at = now()
            """,
            (new_id("ffr"), fkey, scope_kind, scope_id, effect, expires_at, req_row["request_id"], actor),
        )
        res = conn.execute(
            "update feature_flag set version = version + 1, updated_by = %s, updated_at = now() where feature_key = %s returning version",
            (actor, fkey),
        ).fetchone()
        new_version = int(res["version"])
    elif action == "remove_rule":
        scope_kind = str(desired.get("scope_kind") or "")
        scope_id = str(desired.get("scope_id") or "")
        prev_rule = conn.execute(
            "select * from feature_flag_rule where feature_key = %s and scope_kind = %s and scope_id = %s",
            (fkey, scope_kind, scope_id),
        ).fetchone()
        prior_state = {"rule": _serialize_rule_snapshot(prev_rule)}
        conn.execute(
            "delete from feature_flag_rule where feature_key = %s and scope_kind = %s and scope_id = %s",
            (fkey, scope_kind, scope_id),
        )
        res = conn.execute(
            "update feature_flag set version = version + 1, updated_by = %s, updated_at = now() where feature_key = %s returning version",
            (actor, fkey),
        ).fetchone()
        new_version = int(res["version"])
    return prior_state, new_version


def apply_feature_change_in_tx(conn, req_row: dict[str, Any], *, actor: str = "system") -> dict[str, Any]:
    """Atomically apply a feature change request's ``desired_state``, snapshotting ``prior_state`` for safe revert.

    Security invariants:
    - H2/H3: Captures exact pre-change state + resulting ``applied_flag_version`` so auto-revert restores exactly what
      existed beforehand and never clobbers a subsequent manual decision.
    - H4: ``enable`` and ``set_rule`` NEVER clear ``kill_switched``; only an explicit ``lift_kill`` request clears it,
      and a newer emergency kill (``killed_at > request.created_at``) blocks lifting until a fresh request is approved.
    - M8: ``lift_kill`` ONLY clears ``kill_switched``/``kill_reason``/``killed_by``/``killed_at`` without mutating
      ``default_enabled`` or scoped rules.
    """
    fkey = req_row["feature_key"]
    action = req_row["action"]
    desired = dict(req_row.get("desired_state") or {})
    expires_at = req_row.get("expires_at")

    flag = conn.execute("select * from feature_flag where feature_key = %s for update", (fkey,)).fetchone()
    if not flag:
        raise ValueError(f"unknown feature {fkey!r}")

    prior_state: dict[str, Any] = {}
    new_version = int(flag["version"])

    if action == "lift_kill":
        if (
            flag.get("kill_switched")
            and flag.get("killed_at")
            and req_row.get("created_at")
            and flag["killed_at"] > req_row["created_at"]
        ):
            raise ValueError("a newer emergency kill switch was activated after this request was created")
        prior_state = {
            "kill_switched": bool(flag["kill_switched"]),
            "kill_reason": flag.get("kill_reason") or "",
        }
        res = conn.execute(
            """
            update feature_flag
            set kill_switched = false,
                kill_reason = '',
                killed_by = null,
                killed_at = null,
                version = version + 1,
                updated_by = %s,
                updated_at = now()
            where feature_key = %s
            returning version
            """,
            (actor, fkey),
        ).fetchone()
        new_version = int(res["version"])
    else:
        prior_state, new_version = _apply_enable_or_rule(
            conn, req_row, actor, fkey, action, desired, expires_at, flag, prior_state, new_version
        )

    updated = conn.execute(
        """
        update feature_change_request
        set status = 'applied',
            prior_state = %s::jsonb,
            applied_flag_version = %s,
            applied_at = now(),
            updated_at = now()
        where request_id = %s
        returning *
        """,
        (json.dumps(prior_state), new_version, req_row["request_id"]),
    ).fetchone()
    publish_features_changed(conn)
    return updated


def _restore_rule_in_tx(conn, fkey: str, rule_snap: dict[str, Any] | None) -> None:
    if not rule_snap:
        return
    exp_raw = rule_snap.get("expires_at")
    exp_dt = datetime.fromisoformat(exp_raw) if isinstance(exp_raw, str) and exp_raw else None
    if exp_dt is not None and exp_dt <= datetime.now(UTC):
        return
    conn.execute(
        """
        insert into feature_flag_rule (rule_id, feature_key, scope_kind, scope_id, effect, expires_at, request_id, created_by)
        values (%s, %s, %s, %s, %s, %s, %s, %s)
        on conflict (feature_key, scope_kind, scope_id) do update
          set effect = excluded.effect,
              expires_at = excluded.expires_at,
              request_id = excluded.request_id,
              created_by = excluded.created_by,
              updated_at = now()
        """,
        (
            new_id("ffr"),
            fkey,
            rule_snap["scope_kind"],
            rule_snap["scope_id"],
            rule_snap["effect"],
            exp_dt,
            rule_snap.get("request_id"),
            rule_snap.get("created_by") or "system",
        ),
    )


def revert_feature_change_in_tx(conn, req_row: dict[str, Any]) -> dict[str, Any]:
    """Safely revert a time-boxed feature change using its recorded ``prior_state`` snapshot.

    - Skips mutation if the feature's ``version`` advanced since apply (never overwrites newer decisions, H3).
    - Restores exact pre-change ``default_enabled`` / prior rule (never turns an already-disabled feature ON, H2).
    """
    fkey = req_row["feature_key"]
    action = req_row["action"]
    desired = dict(req_row.get("desired_state") or {})
    prior = req_row.get("prior_state")

    flag = conn.execute("select * from feature_flag where feature_key = %s for update", (fkey,)).fetchone()
    if not flag:
        return req_row

    applied_ver = req_row.get("applied_flag_version")
    if applied_ver is not None and int(flag["version"]) != int(applied_ver):
        return conn.execute(
            """
            update feature_change_request
            set reverted_at = now(),
                decision_reason = coalesce(decision_reason, 'Auto-revert skipped: feature was modified after apply'),
                updated_at = now()
            where request_id = %s
            returning *
            """,
            (req_row["request_id"],),
        ).fetchone()

    if action == "set_rule":
        scope_kind = str(desired.get("scope_kind") or "")
        scope_id = str(desired.get("scope_id") or "")
        conn.execute(
            "delete from feature_flag_rule where feature_key = %s and scope_kind = %s and scope_id = %s and request_id = %s",
            (fkey, scope_kind, scope_id, req_row["request_id"]),
        )
        if isinstance(prior, dict) and prior.get("rule"):
            _restore_rule_in_tx(conn, fkey, prior["rule"])
        conn.execute(
            "update feature_flag set version = version + 1, updated_by = 'system', updated_at = now() where feature_key = %s",
            (fkey,),
        )
    elif action == "remove_rule":
        if isinstance(prior, dict) and prior.get("rule"):
            _restore_rule_in_tx(conn, fkey, prior["rule"])
        conn.execute(
            "update feature_flag set version = version + 1, updated_by = 'system', updated_at = now() where feature_key = %s",
            (fkey,),
        )
    elif action in ("enable", "disable"):
        if isinstance(prior, dict) and "default_enabled" in prior:
            restore_enabled = bool(prior["default_enabled"])
            conn.execute(
                "update feature_flag set default_enabled = %s, version = version + 1, updated_by = 'system', updated_at = now() where feature_key = %s",
                (restore_enabled, fkey),
            )
            if prior.get("global_rule"):
                _restore_rule_in_tx(conn, fkey, prior["global_rule"])
    elif action == "lift_kill" and isinstance(prior, dict) and prior.get("kill_switched"):
        conn.execute(
            """
            update feature_flag
            set kill_switched = true, kill_reason = %s, killed_by = 'system', killed_at = now(),
                version = version + 1, updated_by = 'system', updated_at = now()
            where feature_key = %s
            """,
            (str(prior.get("kill_reason") or "Time-boxed kill lift expired"), fkey),
        )

    updated = conn.execute(
        """
        update feature_change_request
        set reverted_at = now(), updated_at = now()
        where request_id = %s
        returning *
        """,
        (req_row["request_id"],),
    ).fetchone()
    publish_features_changed(conn)
    return updated
