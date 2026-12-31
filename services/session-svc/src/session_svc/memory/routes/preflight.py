from __future__ import annotations

from typing import Any

from conclave_db import Database
from conclave_service import EdgeOrCoreCaller
from fastapi import APIRouter, HTTPException

from session_svc.access.viewer_access.rooms import room_scope
from session_svc.config.tool_policy import check_tool_policy_allowed
from session_svc.features.evaluation import is_feature_enabled
from session_svc.memory.eligibility import eligible_memories_for_context
from session_svc.memory.embeddings.queries import embed_query_outside_tx
from session_svc.memory.lanes import classify_memory_lanes
from session_svc.memory.quote_verification import space_baseline_labels
from session_svc.memory.schemas import PreflightEligibleIn
from session_svc.memory.sharing_barriers import _is_bridged_space
from session_svc.spaces.epochs import epoch_info


def add_preflight_routes(router: APIRouter, db: Database) -> None:
    @router.post("/v1/spaces/{space_id}/memories/eligible")
    def preflight_eligible_memories(
        space_id: str,
        body: PreflightEligibleIn,
        _=EdgeOrCoreCaller,
    ) -> dict[str, Any]:
        """Dry-run Pre-Flight Inspector ('What could this task source?') via POST body (M8).

        - Draft prompt travels in POST JSON body (never logged in URLs/query strings).
        - Uses the EXACT same eligibility query AND ``classify_memory_lanes`` helper as runtime recall,
          respecting tool policy, kill switch, caps, and zero-taint baseline rules.
        - Writes ZERO read_log rows, and reports exclusions ONLY for memories owned/created by ``viewer``.
        """
        viewer = body.viewer
        prompt = body.prompt or ""
        with db.tx() as conn:
            space, _min_ep, _mine = room_scope(
                conn, space_id, viewer, not_member_status=403, not_member_detail="not a member"
            )
            allow_egress = space["kind"] == "personal" and not (space.get("admission") or [])
        q_vec, q_model_id = (
            embed_query_outside_tx(db, prompt.strip(), allow_external_egress=allow_egress)
            if prompt.strip()
            else (None, None)
        )
        with db.tx() as conn:
            space, _min_ep, _mine = room_scope(
                conn, space_id, viewer, not_member_status=403, not_member_detail="not a member"
            )
            ep = epoch_info(conn, space_id, int(space["current_epoch"]))
            if not ep:
                raise HTTPException(404, "unknown epoch")
            permitted = set(ep["permitted_label_ids"])
            has_bridge = _is_bridged_space(conn, space_id)
            auto_on = is_feature_enabled(conn, "memory", viewer, space_id=space_id)

            fake_task = {
                "task_id": "",
                "root_task_id": "",
                "space_id": space_id,
                "epoch": int(space["current_epoch"]),
                "requested_by": viewer,
                "purpose": "chat",
            }
            policy_blocked = (
                check_tool_policy_allowed(conn, fake_task, space, "memory.read", check_scope=False)
                is not None
            )
            if policy_blocked:
                return {
                    "space_id": space_id,
                    "space_kind": space["kind"],
                    "teams_bridged": has_bridge,
                    "bridged": has_bridge,
                    "autonomous_memory_enabled": False,
                    "always_active": [],
                    "available_to_recall": [],
                    "exclusions": [],
                    "total_eligible": 0,
                }

            eligible, exclusions = eligible_memories_for_context(
                conn,
                space=space,
                acting_user=viewer,
                epoch_num=int(space["current_epoch"]),
                permitted_label_ids=permitted,
                thread_root_id=body.thread_root_id,
                include_exclusions_for_viewer=viewer,
            )

            lanes = classify_memory_lanes(
                conn,
                eligible,
                baseline_labels=space_baseline_labels(conn, space),
                prompt=prompt,
                autonomous_enabled=auto_on,
                query_embedding=q_vec,
                embedding_model_id=q_model_id,
            )

            def _fmt_preflight(m: dict[str, Any], *, predicted_push: bool = False) -> dict[str, Any]:
                sc = m.get("effective_scope") or m["scope"]
                return {
                    "memory_id": m["memory_id"],
                    "scope": sc,
                    "kind": m["kind"],
                    "authority": m["authority"],
                    "subject_key": m.get("subject_key") or "",
                    "title": m["title"] or m["body"][:80],
                    "body": m["body"],
                    "pinned": bool(m.get("pinned", False)),
                    "untrusted": bool(m.get("untrusted", False)),
                    "has_labels": bool(m.get("label_ids")),
                    "shared_room_opt_in": bool(m.get("shared_room_opt_in", False)),
                    "needs_reacceptance": bool(m.get("needs_reacceptance", False)),
                    "created_by": m["created_by"],
                    "created_by_name": m.get("created_by_name") or m["created_by"],
                    "division_name": m.get("division_name"),
                    "hit_count": int(m.get("hit_count") or 0),
                    "updated_at": m.get("updated_at") or m.get("created_at"),
                    "predicted_push": predicted_push,
                }

            always_raw = [*lanes["standing_raw"], *lanes["directives_raw"], *lanes["pinned_raw"]]
            predicted_push_ids = {r["memory_id"] for r in lanes["recalled_raw"]}
            always_active = [_fmt_preflight(m, predicted_push=True) for m in always_raw]
            available_to_recall = [
                _fmt_preflight(m, predicted_push=(m["memory_id"] in predicted_push_ids))
                for m in lanes["remaining_discoverable"]
            ]

            return {
                "space_id": space_id,
                "space_kind": space["kind"],
                "teams_bridged": has_bridge,
                "bridged": has_bridge,
                "autonomous_memory_enabled": auto_on,
                "always_active": always_active,
                "available_to_recall": available_to_recall,
                "exclusions": exclusions,
                "total_eligible": len(eligible) if auto_on else len(always_active),
            }
