from __future__ import annotations

import hashlib
import hmac
import json
import time
from typing import Literal

from conclave_db import Database
from conclave_service import EdgeOrCoreCaller, ServiceCaller, new_id
from fastapi import APIRouter, HTTPException

from session_svc.config.roles import _require_active
from session_svc.governance.compliance.wall_crossings import expire_wall_crossings
from session_svc.live.hub.live_hub import hub
from session_svc.notifications.preferences import public_url
from session_svc.spaces.membership.task_context import first_time
from session_svc.teams.bridge.cards import _sanitize_approval_for_bridge, approval_names, build_approval_card
from session_svc.teams.bridge.deliveries import _check_bridge_egress
from session_svc.teams.bridge.publishing import publish_approval_to_bridges
from session_svc.teams.bridge.schemas import BridgeCallbackIn, _runs_relay, sign_bridge_payload


def add_callbacks_routes(router: APIRouter, db: Database, decide_approval_in_tx) -> None:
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
            binding = conn.execute(
                "select * from channel_binding where binding_id = %s and provider = %s and deleted_at is null",
                (body.binding_id, provider),
            ).fetchone()
            if not binding or not binding.get("enabled"):
                raise HTTPException(401, "invalid bridge webhook signature")

            expected_sig = sign_bridge_payload(
                binding["signing_secret"], body.timestamp, body.raw_body.encode("utf-8")
            )
            if not hmac.compare_digest(expected_sig.encode("ascii"), body.signature.strip().encode("utf-8")):
                raise HTTPException(401, "invalid bridge webhook signature")

            sig_hash = hashlib.sha256(
                f"{body.timestamp}.{body.signature.strip()}.{body.raw_body}".encode()
            ).hexdigest()
            if not first_time(conn, f"bridge:{binding['binding_id']}", sig_hash, keep_seconds=600):
                raise HTTPException(401, "replayed bridge webhook callback")

            from session_svc.features.evaluation import is_firm_feature_enabled

            if not is_firm_feature_enabled(conn, "microsoft_teams"):
                raise HTTPException(403, "Microsoft Teams integration is disabled by feature flag policy.")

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
            from session_svc.features.evaluation import is_feature_enabled

            if not is_feature_enabled(conn, "microsoft_teams", principal_id, space_id=space_id):
                raise HTTPException(403, "Microsoft Teams integration is disabled by feature flag policy.")
            expire_wall_crossings(conn, space_id=space_id, principal_id=principal_id)
            space = conn.execute("select * from space where space_id = %s", (space_id,)).fetchone()
            if not space:
                raise HTTPException(404, "unknown space")

            if action == "approval_decide":
                from session_svc.notifications.event_notices.settling import load_approval
                from session_svc.teams.chat.visibility import outside_block, outside_block_reason

                approval_id = str(signed.get("approval_id") or "").strip()
                allow = signed.get("allow")
                if not approval_id or not isinstance(allow, bool):
                    raise HTTPException(400, "approval_id and boolean allow are required")
                apr_row = load_approval(conn, approval_id)
                if not apr_row or apr_row["space_id"] != space_id:
                    raise HTTPException(404, "unknown approval for this bridged space")

                blocked = outside_block_reason(conn, provider, apr_row, in_channel=True)
                if blocked is not None:
                    raise HTTPException(blocked[0], blocked[1])

                stages = apr_row.get("stages") or [{"role": "requester", "status": "pending"}]
                cur_idx = int(apr_row.get("current_stage") or 0)
                holder = binding["secret_issued_to"]
                if not holder:
                    raise HTTPException(
                        403, "replace this channel's secret once before using callbacks from it"
                    )
                involved = holder == apr_row["approver"] or any(
                    st.get("decided_by") == holder for st in stages
                )
                if principal_id != holder and (involved or not _runs_relay(conn, space, holder)):
                    raise HTTPException(
                        403,
                        "bridge secret held by an involved or non-platform principal cannot submit another user's approval stage",
                    )

                prev_status = apr_row["status"]
                prev_stage = cur_idx
                decided = decide_approval_in_tx(conn, approval_id, principal_id, allow)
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
                    binding,
                    space,
                    decided,
                    names=approval_names(conn, decided),
                    link=public_url(f"/inbox/{approval_id}"),
                    buttons=not outside_block(conn, provider, decided_loaded, in_channel=True),
                )
                res = {
                    "ok": True,
                    "action": "approval_decide",
                    "principal_id": principal_id,
                    "space_id": space_id,
                    "approval": _sanitize_approval_for_bridge(decided),
                    "wake_agents": decided["status"] != "pending",
                    "card": updated_card,
                }
            else:
                mem = conn.execute(
                    "select 1 from space_member where space_id = %s and principal_id = %s",
                    (space_id, principal_id),
                ).fetchone()
                if not mem:
                    raise HTTPException(403, "mapped Conclave principal is not a member of this space")
                holder = binding["secret_issued_to"]
                if not holder:
                    raise HTTPException(
                        403, "replace this channel's secret once before using callbacks from it"
                    )
                if principal_id != holder and not _runs_relay(conn, space, holder):
                    raise HTTPException(403, "this bridge can only speak for the person who holds its secret")
                text = str(signed.get("text") or signed.get("prompt") or "").strip()
                if not text or len(text) > 4000:
                    raise HTTPException(400, "text must be 1..4000 characters")
                from session_svc.governance.content_guard.checking import classify_and_check_room_content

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
                                {
                                    "text": text,
                                    "via_bridge": provider,
                                    "channel": binding["external_channel_name"],
                                }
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
            from session_svc.features.evaluation import is_firm_feature_enabled
            from session_svc.spaces.epochs import epoch_info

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
