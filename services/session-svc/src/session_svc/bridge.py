"""Microsoft Teams channel bridge with interactive multi-stage Adaptive Cards.

Security invariants:
- Personal workspaces can NEVER be bridged to external channels.
- Binding a division space requires active `platform_admin`, `compliance_admin`, or `division_admin` for that
  division; binding a private space requires active explicit `space_member` (zero private-room god-mode).
- External-to-Conclave user links require active non-service `space_member` principals (non-compliance/platform
  callers cannot map `compliance_admin` or other `division_admin`s), and non-self mappings require explicit
  self-confirmation via `POST /v1/channel-bindings/{id}/confirm-link` before callbacks are accepted (C2).
- A signed callback speaks only for whoever holds the signing secret (``secret_issued_to``: the creator, or whoever
  replaced it last). A platform admin not involved in an approval may run one relay for everybody in a division room.
- Outbound agent answers AND approval cards enforce `actions_frozen`, `disabled_servers`, epoch permitted labels,
  and live `flow_allowed` checks — blocking private-room delivery when zero mapped members exist (H6, M1).
- Outbound approval cards and webhook callback responses NEVER include confidential email draft bodies (C1, H1).
- Inbound webhooks verify UTF-8 HMAC-SHA256 over `raw_body`, enforce a 5-minute window + `replay_guard` replay
  cache (M2), return uniform 401 on invalid/unknown bindings (L2), and re-parse fields strictly from signed
  `raw_body` (L3).
- A channel without a webhook is served by the chat adapter: ``chat_api`` repeats these checks right before it sends.
- Webhook addresses must be on the installation's list, and a private room's cards carry no answer text.
- Webhook posts go through the ``notification_delivery`` queue: checked again right before sending, retried, and
  recorded on `channel_delivery.status`. The HTTP call pins a public IP, follows no redirects, and has a 5s timeout.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import socket
import time
from typing import Any, Literal
from urllib.parse import urlparse

import httpx
from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_policy import flow_allowed
from conclave_service import EdgeOrCoreCaller, ServiceCaller, new_id
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from .approval_engine import FOR_THE_PERSON, step_by
from .compliance import expire_wall_crossings
from .config_api import _require_active, latest_platform_config
from .helpers import first_time
from .live import hub
from .notify_prefs import firm_channels, public_url
from .permissions import can, can_any
from .send_gate import message_egress_block

_INT_OR_HEX_HOST = re.compile(r"^(0x[0-9a-f]+|[0-9]+|0[0-7]+)$", re.IGNORECASE)


def _is_public_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return ip.is_global and not (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


# Where Microsoft Teams takes incoming webhooks.
_WEBHOOK_HOSTS = (
    "*.webhook.office.com,*.webhook.office365.us,*.logic.azure.com,"
    "*.logic.azure.us,*.api.powerplatform.com,*.api.powerplatform.us"
)


def webhook_hosts_pinned() -> bool:
    """Whether the installation explicitly configured CONCLAVE_BRIDGE_WEBHOOK_HOSTS."""
    return os.environ.get("CONCLAVE_BRIDGE_WEBHOOK_HOSTS") is not None


def webhook_allowed(url: str) -> bool:
    """Whether the installation lets rooms post to this address.

    ``CONCLAVE_BRIDGE_WEBHOOK_HOSTS`` lists hosts (``*.example.com`` for any subdomain), each with an optional path
    prefix that pins one tenant, such as ``acme.webhook.office.com/webhookb2/``. Set but empty allows none.
    """
    parsed = urlparse(url)
    host, path = (parsed.hostname or "").lower().rstrip("."), parsed.path or "/"
    if ".." in path or "%" in path or "\\" in path:
        return False
    for entry in os.environ.get("CONCLAVE_BRIDGE_WEBHOOK_HOSTS", _WEBHOOK_HOSTS).split(","):
        want, slash, prefix = entry.strip().partition("/")
        want = want.lower()
        if not want or want == "*" or want == "*.":
            continue
        same = host.endswith(want[1:]) and len(host) > len(want) - 1 if want.startswith("*.") else host == want
        if same and path.startswith(slash + prefix):
            return True
    return False


def _validate_webhook_url(url: str) -> str:
    cleaned = url.strip()
    if not cleaned:
        return ""
    parsed = urlparse(cleaned)
    if parsed.scheme != "https":
        raise HTTPException(400, "webhook_url must use https://")
    if parsed.username or parsed.password:
        raise HTTPException(400, "webhook_url must not contain embedded credentials")
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        raise HTTPException(400, "webhook_url must specify a hostname")
    if host in ("localhost", "169.254.169.254", "metadata.google.internal") or host.endswith(
        (".local", ".internal", ".localhost", ".arpa")
    ):
        raise HTTPException(400, "disallowed webhook host")
    # Reject bare integer/hex/octal host notations (e.g. https://2130706433/, https://0x7f000001/).
    if _INT_OR_HEX_HOST.fullmatch(host) or all(_INT_OR_HEX_HOST.fullmatch(p) for p in host.split(".") if p):
        try:
            ip = ipaddress.ip_address(host)
            if not _is_public_ip(str(ip)):
                raise HTTPException(400, "disallowed non-public webhook IP address")
        except ValueError as exc:
            raise HTTPException(400, "disallowed numeric webhook host") from exc
    else:
        try:
            ip = ipaddress.ip_address(host)
            if not _is_public_ip(str(ip)):
                raise HTTPException(400, "disallowed non-public webhook IP address")
        except ValueError:
            labels = host.split(".")
            if len(labels) < 2 or not labels[-1].isalpha() or len(labels[-1]) < 2:
                raise HTTPException(400, "webhook_url must specify a valid public FQDN")
    if not webhook_allowed(cleaned):
        raise HTTPException(400, "webhook_url is not an address this installation allows rooms to post to")
    return cleaned


def _resolve_pinned_public_ip(hostname: str, port: int) -> str:
    """Resolve hostname and require EVERY returned address to be globally routable (DNS rebinding guard)."""
    infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    addrs = sorted({info[4][0] for info in infos})
    if not addrs:
        raise ValueError("DNS resolution returned no addresses")
    for addr in addrs:
        if not _is_public_ip(addr):
            raise ValueError(f"resolved non-public IP {addr}")
    return addrs[0]


def _may_read_delivered(conn, delivery: dict, viewer: str) -> bool:
    """Whether ``viewer`` may open the message or approval a channel was told about."""
    from .viewer_access import viewer_may_read_approval, visible_message

    if not delivery["card_payload"]:
        return True
    if delivery["kind"] in ("approval_card", "approval_update"):
        approval = conn.execute("select * from approval where approval_id = %s", (delivery["reference_id"],)).fetchone()
        return bool(approval) and viewer_may_read_approval(conn, approval, viewer)
    try:
        visible_message(conn, delivery["reference_id"], viewer)
    except HTTPException:
        return False
    return True


def post_webhook(webhook_url: str, card_payload: dict[str, Any]) -> None:
    """One SSRF-safe POST: public address only and pinned, no redirects, five seconds. Raises when it did not arrive."""
    parsed = urlparse(webhook_url)
    host = (parsed.hostname or "").lower().rstrip(".")
    port = parsed.port or 443
    pinned_ip = _resolve_pinned_public_ip(host, port)
    ip_host = f"[{pinned_ip}]" if ":" in pinned_ip else pinned_ip
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    with httpx.Client(timeout=5.0, follow_redirects=False) as client:
        resp = client.post(
            f"https://{ip_host}:{port}{path}",
            json=card_payload,
            headers={"Host": host, "Content-Type": "application/json", "User-Agent": "Conclave-Bridge/1.0"},
            extensions={"sni_hostname": host},
        )
    if resp.status_code in (404, 410):
        raise WebhookGone(f"the channel's webhook answered {resp.status_code}")
    if not resp.is_success:  # the address is a credential, so it stays out of the message
        raise RuntimeError(f"the channel's webhook answered {resp.status_code}")


class WebhookGone(Exception):
    """The address no longer exists, so trying again is pointless."""


def _step_lines(approval: dict, names: dict[str, str]) -> list[str]:
    """Each approval step in plain words: who it needs, or who decided it."""
    stages = approval.get("stages") or [{"role": "requester", "status": approval.get("status", "pending")}]
    out: list[str] = []
    for i, st in enumerate(stages):
        who, status = step_by(st), st.get("status", "pending")
        if status == "pending":
            text = f"needs {who}" if approval.get("status") == "pending" else "not needed"
        else:
            by = st.get("decided_by")
            text = f"{status} by {names.get(by, by)}" if by else status
        out.append(f"{i + 1}. {text}" if len(stages) > 1 else text[:1].upper() + text[1:])
    return out


def approval_outcome(conn, approval: dict) -> str:
    """One line on where an approval stands, for a chat reply."""
    stages, status = approval.get("stages") or [], approval.get("status")
    last = next((s["decided_by"] for s in reversed(stages) if s.get("decided_by")), None)
    if not stages and status in ("approved", "declined"):
        last = approval.get("approver")
    row = conn.execute("select display_name from principal where principal_id = %s", (last,)).fetchone() if last else None
    by = f" by {row['display_name']}" if row else ""
    if status == "pending":
        i = int(approval.get("current_stage") or 0)
        nxt = step_by(stages[i]) if i < len(stages) else "an approver"
        return (f"Step {i} approved{by}. " if i else "") + f"Waiting for {nxt}."
    return {
        "approved": f"Approved{by}.", "declined": f"Declined{by}.", "expired": "This request ran out of time.",
    }.get(str(status), "This request is no longer needed.")


def approval_names(conn, approval: dict) -> dict[str, str]:
    ids = [approval["approver"], *[s["decided_by"] for s in approval.get("stages") or [] if s.get("decided_by")]]
    rows = conn.execute(
        "select principal_id, display_name from principal where principal_id = any(%s)", (ids,)
    ).fetchall()
    return {r["principal_id"]: r["display_name"] for r in rows}


def reply_binding(conn, provider: str, external_channel_id: str, space_id: str) -> bool:
    """Whether this chat channel is connected to that room right now."""
    return bool(
        conn.execute(
            """select 1 from channel_binding where provider = %s and external_channel_id = %s and space_id = %s
                 and enabled and deleted_at is null""",
            (provider, external_channel_id, space_id),
        ).fetchone()
    )


def _sanitize_approval_for_bridge(approval: dict) -> dict[str, Any]:
    """Return ONLY non-sensitive approval metadata (NEVER summary/body/args — preserves C1/H1 invariant)."""
    return {
        "approval_id": approval.get("approval_id"),
        "status": approval.get("status"),
        "current_stage": approval.get("current_stage", 0),
        "stages": approval.get("stages") or [],
    }


def _teams_card(body: list[dict[str, Any]], actions: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "type": "AdaptiveCard",
        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
        "version": "1.5",
        "body": body,
        **({"actions": actions} if actions else {}),
    }


def build_approval_card(
    binding: dict,
    space: dict,
    approval: dict,
    *,
    names: dict[str, str] | None = None,
    link: str = "",
    buttons: bool = True,
) -> dict[str, Any]:
    """A Teams Adaptive Card for an approval. It never carries the draft itself."""
    names = names or {}
    summary = approval.get("summary") if isinstance(approval.get("summary"), dict) else {}
    title = str(summary.get("action") or "Approval needed")
    status = approval.get("status", "pending")
    asker = str(approval.get("approver") or "")
    facts: list[tuple[str, str]] = [
        ("Room", str(space["name"])),
        ("Asked by", names.get(asker, asker)),
        ("Status", {"pending": "Waiting", "cancelled": "No longer needed"}.get(status, str(status).capitalize())),
    ]
    if space["kind"] == "private":  # whoever reads the channel need not be in the room
        summary = {"integrity": summary.get("integrity")}
    if isinstance(summary.get("to"), list) and summary["to"]:
        facts.append(("To", ", ".join(str(x) for x in summary["to"])[:300]))
    if summary.get("subject"):
        facts.append(("Subject", str(summary["subject"])[:140]))
    if summary.get("path") or summary.get("name"):
        facts.append(("File", str(summary.get("path") or summary.get("name"))[:140]))
    if summary.get("integrity") == "untrusted_data_read":
        facts.append(("Check", "Based on outside content. Read it carefully."))
    facts.append(("Steps" if len(approval.get("stages") or []) > 1 else "Decision", "\n".join(_step_lines(approval, names))))
    note = "The full draft stays in Conclave. Read it there before you approve."

    def press(allow: bool) -> dict[str, Any]:
        return {
            "binding_id": binding["binding_id"], "action": "approval_decide", "approval_id": approval["approval_id"],
            "allow": allow,
        }

    decidable = status == "pending" and buttons
    actions: list[dict[str, Any]] = []
    if decidable:
        actions += [
            {"type": "Action.Submit", "title": "Approve", "style": "positive", "data": press(True)},
            {"type": "Action.Submit", "title": "Decline", "style": "destructive", "data": press(False)},
        ]
    if link:
        actions.append({"type": "Action.OpenUrl", "title": "Open in Conclave", "url": link})
    return _teams_card(
        [
            {"type": "TextBlock", "text": title, "weight": "Bolder", "size": "Medium", "wrap": True},
            {"type": "FactSet", "facts": [{"title": k, "value": v} for k, v in facts]},
            *([{"type": "TextBlock", "text": note, "isSubtle": True, "size": "Small", "wrap": True}] if status == "pending" else []),
        ],
        actions,
    )


def build_agent_answer_card(
    space: dict,
    *,
    message_id: str,
    text: str,
    sources: list[dict],
    diff: dict | None = None,
    omit_text: bool = False,
) -> dict[str, Any]:
    """A Teams Adaptive Card for an answer that passed the flow check.

    A private room's members never agreed to who else reads the channel, so its card says only that there is an answer.
    Division rooms also send a text-free card to webhooks until CONCLAVE_BRIDGE_WEBHOOK_HOSTS pins the firm's hosts.
    """
    hide_text = space["kind"] == "private" or omit_text
    if hide_text:
        text, sources, diff = "Open it in Conclave to read it.", [], None
    full = (text or "").strip()
    preview = full[:1200] + ("…" if len(full) > 1200 else "")
    changes = ", ".join((diff or {}).get("reasons") or [])
    header = f"{space['name']}: something changed" if changes else f"New answer in {space['name']}"
    n = len({(s.get("server"), s.get("object_ref")) for s in sources})
    footer = f"Based on {n} source{'' if n == 1 else 's'}. Open it in Conclave to check them." if n else "No sources were used."
    if space["kind"] == "private":
        footer = "Answers in private rooms stay in Conclave."
    elif omit_text:
        footer = "Set allowed webhook hosts to include answer text in channel posts."
    link = public_url(f"/spaces/{space['space_id']}/messages/{message_id}")
    body: list[dict[str, Any]] = [{"type": "TextBlock", "text": header, "weight": "Bolder", "size": "Medium", "wrap": True}]
    if changes:
        body.append({"type": "TextBlock", "text": f"Changes: {changes}", "color": "Attention", "wrap": True})
    body += [
        {"type": "TextBlock", "text": preview, "wrap": True},
        {"type": "TextBlock", "text": footer, "isSubtle": True, "size": "Small", "wrap": True},
    ]
    return _teams_card(body, [{"type": "Action.OpenUrl", "title": "Open in Conclave", "url": link}] if link else [])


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
    # A channel with a webhook is posted to from here, one without by the chat adapter if this installation runs one.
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
    from .artifacts_api import _scan_inline_dlp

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
    from .features import is_feature_enabled, is_firm_feature_enabled

    if not is_firm_feature_enabled(conn, "microsoft_teams"):
        return "Microsoft Teams integration is disabled by feature flag policy"
    # Enforce explicit room/division deny rules even when no external users are mapped yet (H3).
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
    if mapped and any(not is_feature_enabled(conn, "microsoft_teams", pid, space_id=space["space_id"]) for pid in mapped):
        return "Microsoft Teams integration is disabled by feature flag policy"
    if not mapped and binding.get("created_by"):
        if not is_feature_enabled(conn, "microsoft_teams", binding["created_by"], space_id=space["space_id"]):
            return "Microsoft Teams integration is disabled by feature flag policy"
    # H6 & Pass2-H7: Private rooms MUST have at least one mapped user, AND creator + mapped users must still be
    # active room members; for division rooms, any non-compliance mapped user must also remain an active member!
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
            # Division spaces allow active compliance_admin officers to be mapped without space_member
            # (matching _validate_user_map); every other mapped user MUST remain an active space_member!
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
    # For approval cards (metadata only, zero draft body per C1), compliance_admin principals are authorized to
    # receive approval metadata for governance sign-off; for agent answers, EVERY mapped principal must pass flow_allowed!
    flow_targets = (
        [p for p in mapped if not can(conn, p, "approvals.compliance")] if is_approval else mapped
    )
    if flow_targets and label_ids and not flow_allowed(conn, label_ids, flow_targets):
        return "flow check refused external channel delivery for mapped channel principals"
    return None


def publish_space_answer_to_bridges(
    conn,
    *,
    space: dict,
    epoch: int,
    message_id: str,
    text: str,
    sources: list[dict],
    label_ids: list[int],
    permitted_label_ids: list[int],
    diff: dict | None = None,
) -> list[dict]:
    """Publish a delivered agent answer to every enabled channel binding on `space`, enforcing flow & freeze checks."""
    bindings = conn.execute(
        """select * from channel_binding
           where space_id = %s and provider = 'teams' and enabled = true and deleted_at is null and post_agent_answers = true
           order by binding_id""",
        (space["space_id"],),
    ).fetchall()
    if not bindings:
        return []
    msg_row = conn.execute("select * from message where message_id = %s", (message_id,)).fetchone()
    verify_block = (
        message_egress_block(conn, msg_row, start_if_missing=True)
        if msg_row
        else message_egress_block(
            conn,
            {"message_id": message_id, "space_id": space["space_id"], "kind": "agent", "body": {"text": text}, "task_id": None},
        )
    )
    from .uploads import _room_file_min_epoch

    private_thread_floor = _room_file_min_epoch(conn, space) if space["kind"] == "private" else 0
    out: list[dict] = []
    for b in bindings:
        blocked_reason = _check_bridge_egress(
            conn, binding=b, space=space, label_ids=label_ids, permitted_label_ids=permitted_label_ids
        )
        if not blocked_reason and space["kind"] == "private" and epoch < private_thread_floor:
            blocked_reason = "pre-join thread answer cannot be posted to a room channel"
        if not blocked_reason and verify_block:
            blocked_reason = f"verification required before posting outside: {verify_block[1]}"
        unpinned_webhook = bool(b.get("webhook_url")) and not webhook_hosts_pinned()
        card = build_agent_answer_card(
            space, message_id=message_id, text=text, sources=sources, diff=diff,
            omit_text=unpinned_webhook,
        )
        if not blocked_reason:
            blocked_reason = outgoing_problem(conn, b, card, text if (space["kind"] != "private" and not unpinned_webhook) else "")
        if blocked_reason:
            out.append(
                _record_delivery(
                    conn,
                    binding=b,
                    space_id=space["space_id"],
                    epoch=epoch,
                    kind="agent_answer",
                    reference_id=message_id,
                    card_payload={},
                    status="blocked",
                    error=blocked_reason,
                )
            )
            continue
        kind: Literal["agent_answer", "playbook_alert"] = (
            "playbook_alert" if (diff and diff.get("material")) else "agent_answer"
        )
        rec = _record_delivery(
            conn,
            binding=b,
            space_id=space["space_id"],
            epoch=epoch,
            kind=kind,
            reference_id=message_id,
            card_payload=card,
            status="recorded",
        )
        out.append(rec)
    return out


def publish_approval_to_bridges(
    conn,
    *,
    space: dict,
    epoch: int,
    approval: dict,
    is_update: bool = False,
    task_label_ids: list[int] | None = None,
) -> list[dict]:
    """Emit an interactive Adaptive Card for an approval to every enabled bridge on `space`."""
    from .features import is_firm_feature_enabled

    if approval["tool"] in FOR_THE_PERSON or not is_firm_feature_enabled(conn, "microsoft_teams"):
        return []  # this is between the person and the agent
    bindings = conn.execute(
        """select * from channel_binding
           where space_id = %s and provider = 'teams' and enabled = true and deleted_at is null and post_approvals = true
           order by binding_id""",
        (space["space_id"],),
    ).fetchall()
    if not bindings:
        return []
    if task_label_ids is None and approval.get("task_id"):
        row = conn.execute(
            """select array_agg(distinct r.label_id) as ls
               from read_log r join task t on t.root_task_id = r.root_task_id
               where t.task_id = %s""",
            (approval["task_id"],),
        ).fetchone()
        task_label_ids = sorted(row["ls"] or []) if row else []
    from .chat_api import outside_block
    from .notify_events import load_approval
    from .uploads import _room_file_min_epoch
    from .viewer_access import effective_thread_visibility

    if approval.get("task_id"):
        apr_task = conn.execute(
            "select task_id, root_task_id, thread_root_id from task where task_id = %s",
            (approval["task_id"],),
        ).fetchone()
        epoch, task_label_ids, _rid = effective_thread_visibility(
            conn, space, epoch=int(epoch), label_ids=task_label_ids or [], task=apr_task
        )
    private_thread_floor = _room_file_min_epoch(conn, space) if space["kind"] == "private" else 0

    kind: Literal["approval_card", "approval_update"] = "approval_update" if is_update else "approval_card"
    loaded_apr = load_approval(conn, approval["approval_id"]) or {
        **approval,
        "space_id": space["space_id"],
        "space_kind": space["kind"],
    }
    out: list[dict] = []
    for b in bindings:
        # M1: Enforce the exact same kill-switch and flow-check rules on approval cards too!
        blocked_reason = _check_bridge_egress(
            conn,
            binding=b,
            space=space,
            label_ids=task_label_ids or [],
            permitted_label_ids=None,
            is_approval=True,
        )
        if not blocked_reason and space["kind"] == "private" and epoch < private_thread_floor:
            blocked_reason = "pre-join thread approval cannot be posted to a room channel"
        card = build_approval_card(
            b, space, approval, names=approval_names(conn, approval),
            link=public_url(f"/inbox/{approval['approval_id']}"),
            buttons=not outside_block(conn, b["provider"], loaded_apr, in_channel=True),
        )
        if not blocked_reason:
            blocked_reason = outgoing_problem(conn, b, card)
        if blocked_reason:
            out.append(
                _record_delivery(
                    conn,
                    binding=b,
                    space_id=space["space_id"],
                    epoch=epoch,
                    kind=kind,
                    reference_id=approval["approval_id"],
                    card_payload={},
                    status="blocked",
                    error=blocked_reason,
                )
            )
            continue
        rec = _record_delivery(
            conn,
            binding=b,
            space_id=space["space_id"],
            epoch=epoch,
            kind=kind,
            reference_id=approval["approval_id"],
            card_payload=card,
            status="recorded",
        )
        out.append(rec)
    return out


def _sanitize_binding(
    row: dict,
    *,
    include_secret: bool = False,
    can_manage: bool = True,
    confirmed_links: list[dict] | None = None,
    viewer: str | None = None,
) -> dict:
    out = dict(row)
    if not include_secret:
        out.pop("signing_secret", None)
    user_map = out.get("allowed_external_users") or {}
    out["mapped_user_count"] = len(user_map)
    out["can_manage"] = can_manage
    confirmed_pairs = {
        (x.get("external_user_id"), x.get("principal_id"))
        for x in (confirmed_links or [])
        if x.get("principal_id")
    }
    if confirmed_links is not None:
        out["confirmed_users"] = sorted({x["principal_id"] for x in confirmed_links if x.get("principal_id")})
    if viewer:
        my_ext_ids = sorted(ext for ext, pid in user_map.items() if pid == viewer)
        out["my_confirmed_links"] = [ext for ext in my_ext_ids if (ext, viewer) in confirmed_pairs]
        out["my_pending_links"] = [ext for ext in my_ext_ids if (ext, viewer) not in confirmed_pairs]
    if not can_manage:
        # M4: Never expose incoming webhook URLs (which are bearer credentials!) or other users' maps to non-managers.
        out["webhook_url"] = ""
        out["allowed_external_users"] = {}
        out.pop("confirmed_users", None)
    return out


def _can_manage_space_bridge(conn, space: dict, actor: str) -> bool:
    if space["kind"] == "personal":
        return False
    if space["kind"] == "division":
        div_id = space.get("division_id")
        return can(conn, actor, "channels.manage", div_id)
    # Private room: explicit member ONLY (zero god-mode for platform_admin or compliance_admin!).
    return (
        conn.execute(
            "select 1 from space_member where space_id = %s and principal_id = %s",
            (space["space_id"], actor),
        ).fetchone()
        is not None
    )


def _runs_relay(conn, space: dict, holder: str | None) -> bool:
    """A platform admin may run one relay for everybody in a division room. Nobody may in a private room."""
    return bool(holder) and space["kind"] == "division" and can(conn, holder, "connectors.manage")


def sign_bridge_payload(secret: str, timestamp: str, raw_body: bytes) -> str:
    """Compute `sha256=<hex>` HMAC over `<timestamp>.<raw_body>` (used by Teams bridge webhooks & tests)."""
    mac = hmac.new(secret.encode("utf-8"), f"{timestamp}.".encode() + raw_body, hashlib.sha256).hexdigest()
    return f"sha256={mac}"


class ChannelBindingIn(BaseModel):
    actor: str
    space_id: str
    provider: Literal["teams"]
    external_channel_id: str = Field(min_length=2, max_length=120)
    external_channel_name: str = Field(default="", max_length=120)
    webhook_url: str = Field(default="", max_length=500)
    allowed_external_users: dict[str, str] = Field(default_factory=dict)
    post_agent_answers: bool = True
    post_approvals: bool = True


class ChannelBindingPatchIn(BaseModel):
    actor: str
    enabled: bool | None = None
    external_channel_name: str | None = Field(default=None, max_length=120)
    webhook_url: str | None = Field(default=None, max_length=500)
    allowed_external_users: dict[str, str] | None = None
    post_agent_answers: bool | None = None
    post_approvals: bool | None = None


class ConfirmLinkIn(BaseModel):
    actor: str
    external_user_id: str = Field(min_length=1, max_length=160)


class RotateSecretIn(BaseModel):
    actor: str


class BridgeCallbackIn(BaseModel):
    binding_id: str
    timestamp: str
    signature: str
    raw_body: str
    external_user_id: str = ""
    action: Literal["approval_decide", "message", "ask"] = "message"
    approval_id: str | None = None
    allow: bool | None = None
    text: str | None = None


def build_bridge_router(db: Database, decide_approval_in_tx) -> APIRouter:
    router = APIRouter()

    def _validate_user_map(conn, space: dict, actor: str, user_map: dict[str, str]) -> dict[str, str]:
        """Validate external_user_id -> Conclave principal_id mapping strictly (C2).

        - Every mapped principal must exist, be active, and not be a service account.
        - Every mapped principal must be a current `space_member` of `space` (exception: `compliance_admin`
          may be mapped on a division space by a `platform_admin` or `compliance_admin`).
        - Non-`compliance_admin` / non-`platform_admin` callers CANNOT map `compliance_admin` or other
          `division_admin` principals (prevents a room member or division admin from forging privileged approvers).
        """
        for_the_firm = can(conn, actor, "channels.manage")
        cleaned: dict[str, str] = {}
        for ext_id, pid in user_map.items():
            ext_k = str(ext_id).strip()
            p_val = str(pid).strip()
            if not ext_k or not p_val:
                continue
            row = conn.execute(
                "select principal_id, active, is_service from principal where principal_id = %s", (p_val,)
            ).fetchone()
            if not row:
                raise HTTPException(400, f"unknown mapped principal {p_val!r}")
            if row.get("is_service"):
                raise HTTPException(400, f"cannot map external user to service principal {p_val!r}")
            if not row.get("active", True):
                raise HTTPException(400, f"cannot map external user to inactive principal {p_val!r}")
            target_is_comp = can(conn, p_val, "approvals.compliance")
            target_is_div_admin = bool(space.get("division_id")) and can(
                conn, p_val, "approvals.division", space["division_id"]
            )
            if p_val != actor and not for_the_firm and (target_is_comp or target_is_div_admin):
                raise HTTPException(
                    403, f"not authorized to map privileged principal {p_val!r} onto this channel bridge"
                )
            is_member = (
                conn.execute(
                    "select 1 from space_member where space_id = %s and principal_id = %s",
                    (space["space_id"], p_val),
                ).fetchone()
                is not None
            )
            if not is_member and not (space["kind"] == "division" and target_is_comp and for_the_firm):
                raise HTTPException(
                    403, f"mapped principal {p_val!r} must be a current member of {space['space_id']}"
                )
            cleaned[ext_k] = p_val
        return cleaned

    def _sync_self_confirmed_links(conn, binding_id: str, actor: str, user_map: dict[str, str]) -> None:
        """Auto-confirm only the creator's/actor's OWN external_user_id links; prune removed mappings."""
        for ext_id, pid in user_map.items():
            if pid == actor:
                conn.execute(
                    """insert into channel_user_link (binding_id, external_user_id, principal_id, confirmed_by)
                       values (%s, %s, %s, %s)
                       on conflict (binding_id, external_user_id) do update
                         set principal_id = excluded.principal_id, confirmed_by = excluded.confirmed_by, confirmed_at = now()""",
                    (binding_id, ext_id, pid, actor),
                )
        existing_links = conn.execute(
            "select external_user_id, principal_id from channel_user_link where binding_id = %s", (binding_id,)
        ).fetchall()
        for lnk in existing_links:
            if user_map.get(lnk["external_user_id"]) != lnk["principal_id"]:
                conn.execute(
                    "delete from channel_user_link where binding_id = %s and external_user_id = %s",
                    (binding_id, lnk["external_user_id"]),
                )

    @router.post("/v1/channel-bindings", status_code=201)
    def create_channel_binding(body: ChannelBindingIn, _=EdgeOrCoreCaller) -> dict:
        webhook_url = _validate_webhook_url(body.webhook_url)
        with db.tx() as conn:
            _require_active(conn, body.actor)
            expire_wall_crossings(conn, space_id=body.space_id, principal_id=body.actor)
            space = conn.execute("select * from space where space_id = %s", (body.space_id,)).fetchone()
            if not space:
                raise HTTPException(404, "unknown space")
            if space["kind"] == "personal":
                raise HTTPException(403, "personal workspaces cannot be bridged to external channels")
            if not _can_manage_space_bridge(conn, space, body.actor):
                raise HTTPException(403, "not authorized to bind external channels to this space")
            user_map = _validate_user_map(conn, space, body.actor, body.allowed_external_users)
            existing = conn.execute(
                "select 1 from channel_binding where provider = %s and external_channel_id = %s and deleted_at is null",
                (body.provider, body.external_channel_id.strip()),
            ).fetchone()
            if existing:
                raise HTTPException(409, "this external channel is already bound to a space")
            bid = new_id("cbr")
            secret = secrets.token_hex(32)
            row = conn.execute(
                """
                insert into channel_binding (
                  binding_id, space_id, provider, external_channel_id, external_channel_name,
                  webhook_url, signing_secret, allowed_external_users, post_agent_answers, post_approvals, created_by,
                  secret_issued_to
                )
                values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                returning *
                """,
                (
                    bid,
                    body.space_id,
                    body.provider,
                    body.external_channel_id.strip(),
                    (body.external_channel_name or body.external_channel_id).strip(),
                    webhook_url,
                    secret,
                    json.dumps(user_map),
                    body.post_agent_answers,
                    body.post_approvals,
                    body.actor,
                    body.actor,
                ),
            ).fetchone()
            _sync_self_confirmed_links(conn, bid, body.actor, user_map)
            links = conn.execute(
                "select external_user_id, principal_id from channel_user_link where binding_id = %s", (bid,)
            ).fetchall()
        return _sanitize_binding(row, include_secret=True, can_manage=True, confirmed_links=links, viewer=body.actor)

    @router.post("/v1/channel-bindings/{binding_id}/confirm-link")
    def confirm_channel_user_link(binding_id: str, body: ConfirmLinkIn, _=EdgeOrCoreCaller) -> dict:
        """Self-confirmation endpoint (C2): a principal explicitly confirms their own external Teams user ID."""
        with db.tx() as conn:
            person = _require_active(conn, body.actor)
            if person.get("is_service"):
                raise HTTPException(403, "service principals cannot link external accounts")
            row = conn.execute(
                "select * from channel_binding where binding_id = %s and deleted_at is null", (binding_id,)
            ).fetchone()
            if not row:
                raise HTTPException(404, "unknown channel binding")
            user_map = row.get("allowed_external_users") or {}
            ext_id = body.external_user_id.strip()
            if user_map.get(ext_id) != body.actor:
                raise HTTPException(403, "external user ID is not assigned to your principal on this binding")
            space = conn.execute("select * from space where space_id = %s", (row["space_id"],)).fetchone()
            if not space:
                raise HTTPException(404, "unknown channel binding")
            is_member = (
                conn.execute(
                    "select 1 from space_member where space_id = %s and principal_id = %s",
                    (row["space_id"], body.actor),
                ).fetchone()
                is not None
            )
            if not is_member and not (space["kind"] == "division" and can(conn, body.actor, "approvals.compliance")):
                raise HTTPException(403, "you must be a member of this space to confirm a channel link")
            conn.execute(
                """insert into channel_user_link (binding_id, external_user_id, principal_id, confirmed_by)
                   values (%s, %s, %s, %s)
                   on conflict (binding_id, external_user_id) do update
                     set principal_id = excluded.principal_id, confirmed_by = excluded.confirmed_by, confirmed_at = now()""",
                (binding_id, ext_id, body.actor, body.actor),
            )
        return {"confirmed": True, "binding_id": binding_id, "external_user_id": ext_id, "principal_id": body.actor}

    @router.post("/v1/channel-bindings/{binding_id}/rotate-secret")
    def rotate_channel_binding_secret(binding_id: str, body: RotateSecretIn, _=EdgeOrCoreCaller) -> dict:
        """Rotate a binding's HMAC signing secret (H7); new secret is returned once and never written to audit_event."""
        with db.tx() as conn:
            _require_active(conn, body.actor)
            row = conn.execute(
                "select * from channel_binding where binding_id = %s and deleted_at is null for update",
                (binding_id,),
            ).fetchone()
            if not row:
                raise HTTPException(404, "unknown channel binding")
            space = conn.execute("select * from space where space_id = %s", (row["space_id"],)).fetchone()
            if not space or not _can_manage_space_bridge(conn, space, body.actor):
                raise HTTPException(403, "not authorized to rotate this channel binding secret")
            from .features import is_feature_enabled

            if not is_feature_enabled(conn, "microsoft_teams", body.actor, space_id=row["space_id"]):
                raise HTTPException(403, "Microsoft Teams integration is disabled by feature flag policy.")
            if space["kind"] == "private" and body.actor != (row["secret_issued_to"] or row["created_by"]):
                raise HTTPException(403, "in a private room only the person who holds this secret can replace it")
            new_secret = secrets.token_hex(32)
            conn.execute(
                """update channel_binding set signing_secret = %s, secret_issued_to = %s, updated_at = now()
                   where binding_id = %s""",
                (new_secret, body.actor, binding_id),
            )
        return {"binding_id": binding_id, "signing_secret": new_secret}

    @router.get("/v1/admin/division-spaces")
    def list_admin_division_spaces(viewer: str, _=EdgeOrCoreCaller) -> list[dict]:
        """Return division space metadata manageable by `viewer` (never private rooms or personal spaces)."""
        with db.tx() as conn:
            _require_active(conn, viewer)
            rows = conn.execute(
                """
                select s.space_id, s.kind, s.name, s.current_epoch, s.division_id,
                       s.admission, s.barriers, s.label_mode,
                       exists(select 1 from space_member m where m.space_id = s.space_id and m.principal_id = %s) as member
                from space s
                where s.kind = 'division'
                order by s.name
                """,
                (viewer,),
            ).fetchall()
            out: list[dict] = []
            for r in rows:
                div_id = r.get("division_id")
                if can_any(conn, viewer, "channels.manage", "spaces.manage", division_id=div_id):
                    out.append(dict(r))
            return out

    @router.get("/v1/channel-bindings")
    def list_channel_bindings(viewer: str, space_id: str | None = None, _=EdgeOrCoreCaller) -> list[dict]:
        with db.tx() as conn:
            _require_active(conn, viewer)
            expire_wall_crossings(conn, principal_id=viewer)
            rows = conn.execute(
                """
                select b.*, s.name as space_name, s.kind as space_kind, s.division_id as division_id
                from channel_binding b
                join space s on s.space_id = b.space_id
                where b.deleted_at is null and b.provider = 'teams' and (%s::text is null or b.space_id = %s)
                order by b.created_at desc
                """,
                (space_id, space_id),
            ).fetchall()
            out: list[dict] = []
            for r in rows:
                sp = {"space_id": r["space_id"], "kind": r["space_kind"], "division_id": r["division_id"]}
                is_member = (
                    conn.execute(
                        "select 1 from space_member where space_id = %s and principal_id = %s",
                        (r["space_id"], viewer),
                    ).fetchone()
                    is not None
                )
                can_mgr = _can_manage_space_bridge(conn, sp, viewer)
                if is_member or can_mgr:
                    links = conn.execute(
                        "select external_user_id, principal_id from channel_user_link where binding_id = %s",
                        (r["binding_id"],),
                    ).fetchall()
                    out.append(
                        _sanitize_binding(
                            r, include_secret=False, can_manage=can_mgr, confirmed_links=links, viewer=viewer
                        )
                    )
            return out

    @router.patch("/v1/channel-bindings/{binding_id}")
    def patch_channel_binding(binding_id: str, body: ChannelBindingPatchIn, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            _require_active(conn, body.actor)
            row = conn.execute(
                "select * from channel_binding where binding_id = %s and deleted_at is null for update",
                (binding_id,),
            ).fetchone()
            if not row:
                raise HTTPException(404, "unknown channel binding")
            space = conn.execute("select * from space where space_id = %s", (row["space_id"],)).fetchone()
            if not space or not _can_manage_space_bridge(conn, space, body.actor):
                raise HTTPException(403, "not authorized to manage this channel binding")
            user_map = (
                _validate_user_map(conn, space, body.actor, body.allowed_external_users)
                if body.allowed_external_users is not None
                else row["allowed_external_users"]
            )
            next_name = (
                body.external_channel_name.strip() or row["external_channel_id"]
                if body.external_channel_name is not None
                else None
            )
            next_webhook = _validate_webhook_url(body.webhook_url) if body.webhook_url is not None else None
            updated = conn.execute(
                """
                update channel_binding
                set enabled = coalesce(%s, enabled),
                    external_channel_name = coalesce(%s, external_channel_name),
                    webhook_url = coalesce(%s, webhook_url),
                    allowed_external_users = %s,
                    post_agent_answers = coalesce(%s, post_agent_answers),
                    post_approvals = coalesce(%s, post_approvals),
                    updated_at = now()
                where binding_id = %s
                returning *
                """,
                (
                    body.enabled,
                    next_name,
                    next_webhook,
                    json.dumps(user_map),
                    body.post_agent_answers,
                    body.post_approvals,
                    binding_id,
                ),
            ).fetchone()
            if body.allowed_external_users is not None:
                _sync_self_confirmed_links(conn, binding_id, body.actor, user_map)
            links = conn.execute(
                "select external_user_id, principal_id from channel_user_link where binding_id = %s", (binding_id,)
            ).fetchall()
        return _sanitize_binding(updated, include_secret=False, can_manage=True, confirmed_links=links, viewer=body.actor)

    @router.delete("/v1/channel-bindings/{binding_id}")
    def delete_channel_binding(binding_id: str, actor: str, _=EdgeOrCoreCaller) -> dict:
        """Soft-delete a binding (M6) so WORM `channel_delivery` history is preserved immutably."""
        with db.tx() as conn:
            _require_active(conn, actor)
            row = conn.execute(
                "select * from channel_binding where binding_id = %s and deleted_at is null for update",
                (binding_id,),
            ).fetchone()
            if not row:
                raise HTTPException(404, "unknown channel binding")
            space = conn.execute("select * from space where space_id = %s", (row["space_id"],)).fetchone()
            if not space or not _can_manage_space_bridge(conn, space, actor):
                raise HTTPException(403, "not authorized to delete this channel binding")
            conn.execute(
                "update channel_binding set enabled = false, deleted_at = now(), updated_at = now() where binding_id = %s",
                (binding_id,),
            )
        return {"deleted": True, "binding_id": binding_id}

    @router.get("/v1/channel-bindings/{binding_id}/deliveries")
    def list_bridge_deliveries(
        binding_id: str, viewer: str, limit: int = 25, _=EdgeOrCoreCaller
    ) -> list[dict]:
        with db.tx() as conn:
            _require_active(conn, viewer)
            expire_wall_crossings(conn, principal_id=viewer)
            b = conn.execute(
                "select * from channel_binding where binding_id = %s and deleted_at is null", (binding_id,)
            ).fetchone()
            if not b:
                raise HTTPException(404, "unknown channel binding")
            space = conn.execute("select * from space where space_id = %s", (b["space_id"],)).fetchone()
            if not space:
                raise HTTPException(404, "unknown channel binding")
            mem = conn.execute(
                "select joined_epoch from space_member where space_id = %s and principal_id = %s",
                (b["space_id"], viewer),
            ).fetchone()
            # M5: Strict zero private-room god-mode — in private rooms, ONLY explicit members may view deliveries.
            if space["kind"] == "private":
                if not mem:
                    raise HTTPException(404, "unknown channel binding")
                min_epoch = mem["joined_epoch"]
            else:
                can_view = mem is not None or _can_manage_space_bridge(conn, space, viewer)
                if not can_view:
                    raise HTTPException(404, "unknown channel binding")
                min_epoch = 0
            rows = conn.execute(
                """
                select * from channel_delivery
                where binding_id = %s and epoch >= %s
                order by created_at desc
                limit %s
                """,
                (binding_id, min_epoch, max(1, min(limit, 100))),
            ).fetchall()
            # That something was sent is for whoever runs the channel; what it said only for those who may read it here.
            return [r if _may_read_delivered(conn, r, viewer) else {**r, "card_payload": {}} for r in rows]

    @router.post("/v1/bridges/{provider}/callback")
    def handle_bridge_callback(
        provider: Literal["teams"], body: BridgeCallbackIn, _=EdgeOrCoreCaller
    ) -> dict:
        """Verify HMAC signature + replay nonce + self-confirmed mapping and execute through conclave-core."""
        try:
            ts_int = int(body.timestamp)
        except ValueError as exc:
            raise HTTPException(401, "invalid bridge signature") from exc
        if abs(int(time.time()) - ts_int) > 300:
            raise HTTPException(401, "bridge webhook timestamp expired")

        with db.tx() as conn:
            # L2: Uniform 401 before signature passes so unauthenticated callers cannot probe binding IDs!
            binding = conn.execute(
                "select * from channel_binding where binding_id = %s and provider = %s and deleted_at is null",
                (body.binding_id, provider),
            ).fetchone()
            if not binding or not binding.get("enabled"):
                raise HTTPException(401, "invalid bridge webhook signature")

            expected_sig = sign_bridge_payload(
                binding["signing_secret"], body.timestamp, body.raw_body.encode("utf-8")
            )
            # L1: Compare raw UTF-8 bytes so non-ASCII signature input never raises TypeError / 500!
            if not hmac.compare_digest(expected_sig.encode("ascii"), body.signature.strip().encode("utf-8")):
                raise HTTPException(401, "invalid bridge webhook signature")

            # M2: Replay protection within the 300s timestamp window!
            sig_hash = hashlib.sha256(f"{body.timestamp}.{body.signature.strip()}.{body.raw_body}".encode()).hexdigest()
            # Kept twice as long as a timestamp is accepted for.
            if not first_time(conn, f"bridge:{binding['binding_id']}", sig_hash, keep_seconds=600):
                raise HTTPException(401, "replayed bridge webhook callback")

            from .features import is_firm_feature_enabled

            if not is_firm_feature_enabled(conn, "microsoft_teams"):
                raise HTTPException(403, "Microsoft Teams integration is disabled by feature flag policy.")

            # L3: Parse all action fields strictly from the HMAC-verified `raw_body`, never unsigned outer fields!
            try:
                signed = json.loads(body.raw_body)
            except ValueError as exc:
                raise HTTPException(400, "invalid signed JSON payload") from exc
            if not isinstance(signed, dict) or signed.get("binding_id") != binding["binding_id"]:
                raise HTTPException(401, "signed payload binding_id mismatch")

            ext_user_id = str(signed.get("external_user_id") or "").strip()
            action = str(signed.get("action") or "message")
            if action not in ("approval_decide", "message", "ask"):
                raise HTTPException(400, "unsupported bridge action")

            user_map = binding.get("allowed_external_users") or {}
            principal_id = user_map.get(ext_user_id)
            if not principal_id:
                raise HTTPException(403, "external user is not mapped to an authorized Conclave principal")

            # C2: Require explicit self-confirmation of external_user_id -> principal_id in channel_user_link!
            confirmed = conn.execute(
                """select 1 from channel_user_link
                   where binding_id = %s and external_user_id = %s and principal_id = %s""",
                (binding["binding_id"], ext_user_id, principal_id),
            ).fetchone()
            if not confirmed:
                raise HTTPException(
                    403,
                    "external user link has not been self-confirmed by the mapped Conclave principal",
                )

            person = _require_active(conn, principal_id)
            if person.get("is_service"):
                raise HTTPException(403, "service principals cannot act via channel bridges")

            space_id = binding["space_id"]
            from .features import is_feature_enabled

            if not is_feature_enabled(conn, "microsoft_teams", principal_id, space_id=space_id):
                raise HTTPException(403, "Microsoft Teams integration is disabled by feature flag policy.")
            expire_wall_crossings(conn, space_id=space_id, principal_id=principal_id)
            space = conn.execute("select * from space where space_id = %s", (space_id,)).fetchone()
            if not space:
                raise HTTPException(404, "unknown space")

            if action == "approval_decide":
                from .chat_api import outside_block, outside_block_reason
                from .notify_events import load_approval

                approval_id = str(signed.get("approval_id") or "").strip()
                allow = signed.get("allow")
                if not approval_id or not isinstance(allow, bool):
                    raise HTTPException(400, "approval_id and boolean allow are required")
                apr_row = load_approval(conn, approval_id)
                if not apr_row or apr_row["space_id"] != space_id:
                    raise HTTPException(404, "unknown approval for this bridged space")

                # Shared outside-app decision gate (same check as chat_api): channel enabled,
                # decisions allowed, not frozen, verification passed, private-room stage rule,
                # and every governing policy opted in (fail closed).
                blocked = outside_block_reason(conn, provider, apr_row, in_channel=True)
                if blocked is not None:
                    raise HTTPException(blocked[0], blocked[1])

                # The signature proves only that the holder of the secret sent this, so it speaks for the holder alone,
                # unless a platform admin with no part in this approval runs the relay for everybody.
                stages = apr_row.get("stages") or [{"role": "requester", "status": "pending"}]
                cur_idx = int(apr_row.get("current_stage") or 0)
                holder = binding["secret_issued_to"]
                if not holder:
                    raise HTTPException(403, "replace this channel's secret once before using callbacks from it")
                involved = holder == apr_row["approver"] or any(st.get("decided_by") == holder for st in stages)
                if principal_id != holder and (involved or not _runs_relay(conn, space, holder)):
                    raise HTTPException(
                        403,
                        "bridge secret held by an involved or non-platform principal cannot submit another user's approval stage",
                    )

                prev_status = apr_row["status"]
                prev_stage = cur_idx
                decided = decide_approval_in_tx(conn, approval_id, principal_id, allow)
                # M3: Publish approval_update at `task["epoch"]` to ALL enabled bindings, ONLY if state changed!
                if decided["status"] != prev_status or int(decided.get("current_stage") or 0) != prev_stage:
                    publish_approval_to_bridges(
                        conn,
                        space=space,
                        epoch=apr_row["epoch"],
                        approval=decided,
                        is_update=True,
                    )
                decided_loaded = {**apr_row, **decided}
                updated_card = build_approval_card(
                    binding, space, decided, names=approval_names(conn, decided),
                    link=public_url(f"/inbox/{approval_id}"),
                    buttons=not outside_block(conn, provider, decided_loaded, in_channel=True),
                )
                res = {
                    "ok": True,
                    "action": "approval_decide",
                    "principal_id": principal_id,
                    "space_id": space_id,
                    # H1: Sanitized approval metadata ONLY (NEVER returns summary.body or args!).
                    "approval": _sanitize_approval_for_bridge(decided),
                    "wake_agents": decided["status"] != "pending",
                    "card": updated_card,
                }
            else:
                # For `message` or `ask`, require explicit active membership in the bridged space!
                mem = conn.execute(
                    "select 1 from space_member where space_id = %s and principal_id = %s",
                    (space_id, principal_id),
                ).fetchone()
                if not mem:
                    raise HTTPException(403, "mapped Conclave principal is not a member of this space")
                holder = binding["secret_issued_to"]
                if not holder:
                    raise HTTPException(403, "replace this channel's secret once before using callbacks from it")
                if principal_id != holder and not _runs_relay(conn, space, holder):
                    raise HTTPException(403, "this bridge can only speak for the person who holds its secret")
                text = str(signed.get("text") or signed.get("prompt") or "").strip()
                if not text or len(text) > 4000:
                    raise HTTPException(400, "text must be 1..4000 characters")
                # P2-H3: Screen inbound Slack/Teams bridge messages & prompts against room DLP & admission rules!
                from .content_guard import classify_and_check_room_content

                bridge_labels = classify_and_check_room_content(
                    conn,
                    space=space,
                    actor=principal_id,
                    texts=[text],
                    epoch=int(space["current_epoch"]),
                    enforce_actor=True,
                    enforce_epoch=True,
                    include_space_admission=True,
                )
                if action == "message":
                    msg_id = new_id("msg")
                    conn.execute(
                        """insert into message (message_id, space_id, epoch, author, kind, body, label_ids)
                           values (%s, %s, %s, %s, 'chat', %s, %s)""",
                        (
                            msg_id,
                            space_id,
                            space["current_epoch"],
                            principal_id,
                            json.dumps(
                                {"text": text, "via_bridge": provider, "channel": binding["external_channel_name"]}
                            ),
                            bridge_labels,
                        ),
                    )
                    hub.publish_space_event(
                        space_id,
                        "message",
                        epoch=int(space["current_epoch"]),
                        vis_labels=bridge_labels or None,
                        conn=conn,
                    )
                    res = {
                        "ok": True,
                        "action": "message",
                        "principal_id": principal_id,
                        "space_id": space_id,
                        "message_id": msg_id,
                        "epoch": space["current_epoch"],
                    }
                else:
                    res = {
                        "ok": True,
                        "action": "ask",
                        "principal_id": principal_id,
                        "space_id": space_id,
                        "prompt": text,
                        "epoch": space["current_epoch"],
                    }

        return res

    @router.get("/v1/spaces/{space_id}/channel-bindings/{binding_id}")
    def verify_space_channel_binding(
        space_id: str,
        binding_id: str,
        provider: str = "teams",
        label_ids: str = "",
        _=ServiceCaller,
    ) -> dict:
        """Internal service-authenticated lookup confirming a channel binding exists, is enabled, belongs to ``space_id``,
        and satisfies all live bridge egress rules (feature switch, mapped users, creator membership, flow_allowed — H8/M-8)."""
        parsed_lids: list[int] = []
        if label_ids.strip():
            try:
                parsed_lids = sorted({int(x.strip()) for x in label_ids.split(",") if x.strip()})
            except ValueError as exc:
                raise HTTPException(400, "invalid label_ids") from exc
        with db.tx() as conn:
            row = conn.execute(
                """select * from channel_binding
                   where binding_id = %s and space_id = %s and provider = %s and enabled = true and deleted_at is null""",
                (binding_id, space_id, provider),
            ).fetchone()
            if not row:
                raise HTTPException(404, "unknown or disabled channel binding for this room")
            space = conn.execute("select * from space where space_id = %s", (space_id,)).fetchone()
            if not space:
                raise HTTPException(404, "unknown space")
            from .epochs import epoch_info
            from .features import is_firm_feature_enabled

            if not is_firm_feature_enabled(conn, "microsoft_teams"):
                raise HTTPException(403, "Teams channel bridges are disabled by feature flag policy")
            ep = epoch_info(conn, space_id, int(space["current_epoch"]))
            permitted = list(ep["permitted_label_ids"]) if ep else []
            egress_err = _check_bridge_egress(
                conn,
                binding=dict(row),
                space=dict(space),
                label_ids=parsed_lids,
                permitted_label_ids=permitted,
                is_approval=False,
            )
            if egress_err:
                raise HTTPException(403, egress_err)
            return {
                "binding_id": row["binding_id"],
                "space_id": row["space_id"],
                "provider": row["provider"],
                "external_channel_id": row["external_channel_id"],
                "display_name": row["display_name"],
                "enabled": row["enabled"],
            }

    return router
