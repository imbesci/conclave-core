from __future__ import annotations

import hashlib
import json

from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted
from conclave_service import EdgeOrCoreCaller, new_id
from fastapi import APIRouter, HTTPException

from session_svc.access.permissions import can, require_permission
from session_svc.governance.compliance.release_rules import never_released_groups
from session_svc.governance.compliance.schemas import ReleaseDecision, ReleaseIn
from session_svc.live.hub.live_hub import hub
from session_svc.spaces.epochs import members


def add_releases_routes(router: APIRouter, db: Database) -> None:
    @router.post("/v1/releases")
    def request_release(body: ReleaseIn, _=EdgeOrCoreCaller) -> dict:
        """Request compliance-approved release of a redacted/aggregated draft into a wider space.

        Restricted to agent messages (never approvals/events/already-released items) and refuses immediately
        if any source label references a non-declassifiable (allow_release=false) group.
        """
        with db.tx() as conn:
            from session_svc.access.viewer_access.messages import visible_message
            from session_svc.access.viewer_access.rooms import room_scope
            from session_svc.access.viewer_access.threads import effective_thread_visibility
            from session_svc.features.evaluation import is_feature_enabled

            src, src_space, _mine = visible_message(conn, body.source_message_id, body.requested_by)
            if not is_feature_enabled(
                conn, "redacted_releases", body.requested_by, space_id=src["space_id"]
            ) or not is_feature_enabled(
                conn, "redacted_releases", body.requested_by, space_id=body.target_space_id
            ):
                raise HTTPException(
                    403, "Controlled declassification releases are disabled by feature flag policy."
                )
            if src["kind"] != "agent" or src["body"].get("released"):
                raise HTTPException(404, "unknown message")
            room_scope(conn, body.target_space_id, body.requested_by)
            _eff_epoch, src_labels, _rid = effective_thread_visibility(
                conn,
                src_space,
                epoch=int(src["epoch"]),
                label_ids=src["label_ids"] or [],
                source_message=src,
            )
            if never_released_groups(conn, src_labels):
                raise HTTPException(
                    403,
                    {
                        "error": "non_declassifiable",
                        "reason": "Content carrying restricted barrier or deal-wall labels cannot be released.",
                    },
                )
            rid = new_id("rel")
            row = conn.execute(
                """
                insert into release_request (
                  release_id, source_message_id, source_space_id, target_space_id, requested_by,
                  original_label_ids, redacted_text, justification
                )
                values (%s, %s, %s, %s, %s, %s, %s, %s)
                returning *
                """,
                (
                    rid,
                    body.source_message_id,
                    src["space_id"],
                    body.target_space_id,
                    body.requested_by,
                    src_labels,
                    body.redacted_text,
                    body.justification,
                ),
            ).fetchone()
            from session_svc.verification.send_gate.provenance import release_requested

            release_requested(conn, row)
        return row

    @router.get("/v1/releases")
    def list_releases(viewer: str, status: str | None = None, _=EdgeOrCoreCaller) -> list[dict]:
        with db.tx() as conn:
            from session_svc.access.viewer_access.rooms import require_active_principal
            from session_svc.features.evaluation import is_feature_enabled, is_firm_feature_enabled

            require_active_principal(conn, viewer)
            is_officer = can(conn, viewer, "approvals.compliance")
            if is_officer:
                if not is_firm_feature_enabled(conn, "redacted_releases"):
                    raise HTTPException(
                        403, "Controlled declassification releases are disabled by feature flag policy."
                    )
                rows = conn.execute(
                    """
                    select rr.*, concat_ws(E'\n\n', m.body->>'text', nullif(m.body->>'figure_notes', '')) as original_text, m.body->'sources' as original_sources,
                           ss.name as source_space_name, ts.name as target_space_name, p.display_name as requester_name
                    from release_request rr
                    join message m on m.message_id = rr.source_message_id
                    join space ss on ss.space_id = rr.source_space_id
                    join space ts on ts.space_id = rr.target_space_id
                    join principal p on p.principal_id = rr.requested_by
                    where (%s::text is null or rr.status = %s)
                    order by rr.created_at desc limit 100
                    """,
                    (status, status),
                ).fetchall()
                viewer_on = is_feature_enabled(conn, "redacted_releases", viewer)
                rows = [
                    r
                    for r in rows
                    if viewer_on
                    or is_feature_enabled(conn, "redacted_releases", viewer, space_id=r["source_space_id"])
                    or is_feature_enabled(
                        conn, "redacted_releases", r["requested_by"], space_id=r["source_space_id"]
                    )
                ]
                for r in rows:
                    if r["original_label_ids"]:
                        r["label_details"] = conn.execute(
                            "select label_id, all_of, any_of, none_of from label where label_id = any(%s) order by label_id",
                            (r["original_label_ids"],),
                        ).fetchall()
                    else:
                        r["label_details"] = []
            else:
                if not is_firm_feature_enabled(conn, "redacted_releases"):
                    raise HTTPException(
                        403, "Controlled declassification releases are disabled by feature flag policy."
                    )
                rows = conn.execute(
                    """
                    select rr.release_id, rr.source_message_id, rr.source_space_id, rr.target_space_id,
                           rr.requested_by, rr.redacted_text, rr.justification, rr.status, rr.approver,
                           rr.decided_at, rr.released_message_id, rr.created_at,
                           ss.name as source_space_name, ts.name as target_space_name
                    from release_request rr
                    join space ss on ss.space_id = rr.source_space_id
                    join space ts on ts.space_id = rr.target_space_id
                    where rr.requested_by = %s and (%s::text is null or rr.status = %s)
                    order by rr.created_at desc limit 100
                    """,
                    (viewer, status, status),
                ).fetchall()
                viewer_on = is_feature_enabled(conn, "redacted_releases", viewer)
                rows = [
                    r
                    for r in rows
                    if viewer_on
                    or is_feature_enabled(conn, "redacted_releases", viewer, space_id=r["source_space_id"])
                ]
        return rows

    @router.post("/v1/releases/{release_id}/decide")
    def decide_release(release_id: str, body: ReleaseDecision, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            from session_svc.features.evaluation import is_feature_enabled

            approver = require_permission(conn, body.approver, "approvals.compliance")
            rr = conn.execute(
                "select * from release_request where release_id = %s for update", (release_id,)
            ).fetchone()
            if not rr:
                raise HTTPException(404, "unknown release request")
            if body.allow and not (
                is_feature_enabled(conn, "redacted_releases", body.approver, space_id=rr["source_space_id"])
                or is_feature_enabled(
                    conn, "redacted_releases", rr["requested_by"], space_id=rr["source_space_id"]
                )
            ):
                raise HTTPException(
                    403, "Controlled declassification releases are disabled by feature flag policy."
                )
            if body.approver == rr["requested_by"]:
                raise HTTPException(
                    403, "separation of duties: compliance approver cannot approve own release"
                )
            if rr["status"] != "pending":
                return rr
            if not body.allow:
                return conn.execute(
                    """update release_request set status = 'declined', approver = %s, decided_at = now()
                       where release_id = %s returning *""",
                    (body.approver, release_id),
                ).fetchone()
            if never_released_groups(conn, rr["original_label_ids"]):
                raise HTTPException(
                    403,
                    {
                        "error": "non_declassifiable",
                        "reason": "Content carrying restricted barrier or deal-wall labels cannot be released.",
                    },
                )
            if rr["requested_by"] not in members(conn, rr["target_space_id"]):
                raise HTTPException(409, "requester is no longer a member of the target space")
            if not label_set_readable(rr["original_label_ids"], viewer_permitted(conn, rr["requested_by"])):
                raise HTTPException(409, "requester can no longer read the original source content")
            from session_svc.verification.send_gate.provenance import require_passed_release

            require_passed_release(conn, rr)
            target = conn.execute(
                "select * from space where space_id = %s for update", (rr["target_space_id"],)
            ).fetchone()
            requester = conn.execute(
                "select display_name from principal where principal_id = %s", (rr["requested_by"],)
            ).fetchone()
            msg_id = new_id("msg")
            digest = "sha256:" + hashlib.sha256(rr["redacted_text"].encode()).hexdigest()
            msg_body = {
                "text": rr["redacted_text"],
                "released": True,
                "no_reshare": True,
                "release_id": release_id,
                "approved_by": body.approver,
                "approved_by_name": approver["display_name"],
                "shared_by": rr["requested_by"],
                "shared_by_name": requester["display_name"] if requester else rr["requested_by"],
                "shared_from": "a compliance-approved release",
                "source_message_id": rr["source_message_id"],
                "redacted_sha256": digest,
            }
            conn.execute(
                """insert into message (message_id, space_id, epoch, author, kind, body, label_ids)
                   values (%s, %s, %s, 'agent:release', 'agent', %s, '{}')""",
                (msg_id, target["space_id"], target["current_epoch"], json.dumps(msg_body)),
            )
            hub.publish_space_event(
                target["space_id"], "message", epoch=int(target["current_epoch"]), conn=conn
            )
            updated = conn.execute(
                """update release_request
                   set status = 'approved', approver = %s, decided_at = now(), released_message_id = %s
                   where release_id = %s returning *""",
                (body.approver, msg_id, release_id),
            ).fetchone()
        return updated
