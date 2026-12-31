from __future__ import annotations

import json
from typing import Any, Literal

from conclave_labels import label_set_readable
from conclave_policy import flow_allowed
from conclave_service import new_id

from session_svc.access.permissions import can
from session_svc.config.platform_settings import latest_platform_config
from session_svc.notifications.preferences import firm_channels
from session_svc.teams.bridge.webhook_hosts import webhook_allowed


def _record_delivery(
    conn,
    *,
    binding: dict,
    space_id: str,
    epoch: int,
    kind: Literal["agent_answer", "approval_card", "playbook_alert", "approval_update"],
    reference_id: str,
    card_payload: dict[str, Any],
    status: Literal["recorded", "delivered", "blocked", "failed"] = "recorded",
    error: str | None = None,
) -> dict:
    did = new_id("cbd")
    row = conn.execute(
        """
        insert into channel_delivery (delivery_id, binding_id, space_id, epoch, provider, kind, reference_id, card_payload, status, error)
        values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        returning *
        """,
        (
            did,
            binding["binding_id"],
            space_id,
            epoch,
            binding["provider"],
            kind,
            reference_id,
            json.dumps(card_payload),
            status,
            error,
        ),
    ).fetchone()
    sender = "webhook" if binding.get("webhook_url") else binding["provider"]
    if status == "recorded" and (sender == "webhook" or firm_channels(conn)[sender]["usable"]):
        conn.execute(
            """insert into notification_delivery (delivery_id, kind, channel, room_delivery_id)
               values (%s, 'room', %s, %s)""",
            (new_id("ndl"), sender, did),
        )
    return row


def _strings(value: Any) -> list[str]:
    if isinstance(value, dict):
        return [s for v in value.values() for s in _strings(v)]
    if isinstance(value, list):
        return [s for v in value for s in _strings(v)]
    return [value] if isinstance(value, str) else []


def outgoing_problem(conn, binding: dict, card: dict[str, Any], *texts: str) -> str | None:
    """Why this card may not be posted: an address the installation doesn't allow, or content that may not leave."""
    from session_svc.documents.artifacts.content_scan import _scan_inline_dlp

    if binding.get("webhook_url") and not webhook_allowed(binding["webhook_url"]):
        return "this installation does not allow posting to the channel's webhook address"
    shown = _strings(card)
    if _scan_inline_dlp(conn, *texts, *shown, "\n".join(shown)):
        return "the text matches a pattern that may not leave the firm"
    return None


def _mapped_principals_for_binding(conn, binding: dict) -> list[str]:
    """Return every principal mapped on this binding (including confirmed links)."""
    raw_map = binding.get("allowed_external_users") or {}
    principals = set(raw_map.values())
    links = conn.execute(
        "select principal_id from channel_user_link where binding_id = %s",
        (binding["binding_id"],),
    ).fetchall()
    principals |= {r["principal_id"] for r in links}
    return sorted(principals)


def disable_bindings_for_removed_member(conn, space_id: str, principal_id: str) -> int:
    """When a member leaves or is removed from a space, strip their bridge links and disable private bindings they own."""
    sp = conn.execute("select kind from space where space_id = %s", (space_id,)).fetchone()
    if not sp:
        return 0
    bindings = conn.execute(
        "select * from channel_binding where space_id = %s and deleted_at is null for update",
        (space_id,),
    ).fetchall()
    disabled = 0
    for b in bindings:
        bid = b["binding_id"]
        conn.execute(
            "delete from channel_user_link where binding_id = %s and principal_id = %s",
            (bid, principal_id),
        )
        raw_map = dict(b.get("allowed_external_users") or {})
        cleaned_map = {k: v for k, v in raw_map.items() if v != principal_id}
        map_changed = cleaned_map != raw_map
        if sp["kind"] == "private":
            remaining = set(cleaned_map.values()) | {
                r["principal_id"]
                for r in conn.execute(
                    "select principal_id from channel_user_link where binding_id = %s", (bid,)
                ).fetchall()
            }
            if b["created_by"] == principal_id or not remaining:
                conn.execute(
                    "update channel_binding set enabled = false, allowed_external_users = %s, updated_at = now() where binding_id = %s",
                    (json.dumps(cleaned_map), bid),
                )
                disabled += 1
            elif map_changed:
                conn.execute(
                    "update channel_binding set allowed_external_users = %s, updated_at = now() where binding_id = %s",
                    (json.dumps(cleaned_map), bid),
                )
        elif map_changed:
            conn.execute(
                "update channel_binding set allowed_external_users = %s, updated_at = now() where binding_id = %s",
                (json.dumps(cleaned_map), bid),
            )
    return disabled


def _check_bridge_egress(
    conn,
    *,
    binding: dict,
    space: dict,
    label_ids: list[int],
    permitted_label_ids: list[int] | None,
    is_approval: bool = False,
) -> str | None:
    """Return a block reason if outbound bridge delivery violates kill-switch, membership, or flow-check rules."""
    pc = latest_platform_config(conn)
    if pc.get("actions_frozen") or "channel_bridge" in (pc.get("disabled_servers") or []):
        return "channel bridge delivery paused by platform kill-switch"
    from session_svc.features.evaluation import is_feature_enabled, is_firm_feature_enabled

    if not is_firm_feature_enabled(conn, "microsoft_teams"):
        return "Microsoft Teams integration is disabled by feature flag policy"
    room_denied = conn.execute(
        """
        select 1 from feature_flag_rule
        where feature_key = 'microsoft_teams'
          and effect = 'deny'
          and (expires_at is null or expires_at > now())
          and (
            (scope_kind = 'space' and scope_id = %s)
            or (scope_kind = 'division' and %s::text is not null and scope_id = %s)
          )
        limit 1
        """,
        (space["space_id"], space.get("division_id"), space.get("division_id")),
    ).fetchone()
    if room_denied:
        return "Microsoft Teams integration is disabled for this room by feature flag policy"
    mapped = _mapped_principals_for_binding(conn, binding)
    if mapped and any(
        not is_feature_enabled(conn, "microsoft_teams", pid, space_id=space["space_id"]) for pid in mapped
    ):
        return "Microsoft Teams integration is disabled by feature flag policy"
    owner = binding.get("created_by")
    if (
        not mapped
        and owner
        and not is_feature_enabled(conn, "microsoft_teams", owner, space_id=space["space_id"])
    ):
        return "Microsoft Teams integration is disabled by feature flag policy"
    if space["kind"] == "private" and not mapped:
        return "private room bridge requires at least one mapped space member before outbound delivery"
    if space["kind"] == "private" or mapped:
        cur_members = {
            r["principal_id"]
            for r in conn.execute(
                """select sm.principal_id from space_member sm
                   join principal p using (principal_id)
                   where sm.space_id = %s and p.active = true""",
                (space["space_id"],),
            ).fetchall()
        }
        if space["kind"] == "private":
            creator = binding.get("created_by")
            if creator and creator != "system" and creator not in cur_members:
                return "channel bridge creator is no longer an active member of this private room"
            if any(pid not in cur_members for pid in mapped):
                return "one or more mapped channel users are no longer active members of this private room"
        else:
            active_comp = {
                r["principal_id"]
                for r in conn.execute(
                    """select distinct principal_id from principal_permission
                       where principal_id = any(%s) and permission = 'approvals.compliance'""",
                    (mapped,),
                ).fetchall()
            }
            if any(pid not in cur_members and pid not in active_comp for pid in mapped):
                return "one or more mapped channel users are no longer active members of this division space"
    if permitted_label_ids is not None and not label_set_readable(label_ids, permitted_label_ids):
        return "flow check refused external channel delivery for current epoch label set"
    flow_targets = [p for p in mapped if not can(conn, p, "approvals.compliance")] if is_approval else mapped
    if flow_targets and label_ids and not flow_allowed(conn, label_ids, flow_targets):
        return "flow check refused external channel delivery for mapped channel principals"
    return None
