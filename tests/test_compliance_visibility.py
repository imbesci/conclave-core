"""Single Compliance visibility rule (Findings 2 & 3): zero personal/private god-mode while preserving division oversight."""

from __future__ import annotations

import json
import uuid


def _tag() -> str:
    return uuid.uuid4().hex[:6]


def _tx():
    from session_svc.app import db

    return db.tx()


def _seed_group(s, gid: str, *, allow_release: bool = True) -> None:
    s.post(
        "/v1/groups",
        json={"group_id": gid, "display_name": gid, "allow_release": allow_release},
    ).raise_for_status()


def _seed_user(
    s,
    pid: str,
    name: str,
    *,
    groups: list[str] | None = None,
    barrier: str = "public",
    is_compliance: bool = False,
) -> None:
    s.post(
        "/v1/principals",
        json={
            "principal_id": pid,
            "display_name": name,
            "groups": groups or [],
            "barrier": barrier,
            "is_compliance": is_compliance,
        },
    ).raise_for_status()


def _ensure_role(s, role: str) -> str:
    s.post(
        "/v1/agent-definitions",
        json={
            "role": role,
            "version": 1,
            "tools": ["room_files.*", "store1.*", "docs.*", "actions.email_send"],
            "description": f"compliance visibility test role {role}",
        },
    ).raise_for_status()
    return role


def test_compliance_cannot_read_personal_approval_draft_without_compliance_stage(apps):
    s = apps["session"]
    t = _tag()
    role = _ensure_role(s, f"cv_ps_{t}")
    alice, comp = f"cv_a_{t}", f"cv_comp_{t}"
    _seed_user(s, alice, "CV Alice")
    _seed_user(s, comp, "CV Compliance", is_compliance=True)

    ps_alice = s.post(
        "/v1/spaces", json={"kind": "personal", "name": f"CV Personal {t}", "created_by": alice}
    ).json()["space_id"]
    t_ps = s.post(
        "/v1/tasks", json={"space_id": ps_alice, "requested_by": alice, "agent_role": role}
    ).json()["task_id"]
    apr_ps = s.post(
        "/v1/approvals",
        json={
            "task_id": t_ps,
            "tool": "actions.email_send",
            "args_digest": f"sha256:ps_{t}",
            "summary": {
                "action": "Send email",
                "to": [alice],
                "subject": f"Personal Draft {t}",
                "body": f"CONFIDENTIAL_PERSONAL_DRAFT_BODY_{t}",
            },
        },
    ).json()

    r_comp = s.get(f"/v1/approvals/{apr_ps['approval_id']}", params={"viewer": comp})
    assert r_comp.status_code in (403, 404), (
        f"Compliance read personal approval draft without a compliance stage: {r_comp.status_code} {r_comp.text}"
    )

    # Positive check: when an approval DOES have a compliance stage, Compliance CAN inspect it and its lineage
    apr_with_comp = f"apr_cstage_{t}"
    with _tx() as conn:
        conn.execute(
            """insert into approval
                 (approval_id, task_id, approver, tool, args_digest, summary, status, stages, current_stage)
               values (%s, %s, %s, 'actions.email_send', %s, %s, 'pending', %s, 1)""",
            (
                apr_with_comp,
                t_ps,
                alice,
                f"sha256:ps_c_{t}",
                json.dumps({"action": "Send email", "to": [alice], "body": f"COMPLIANCE_REVIEW_BODY_{t}"}),
                json.dumps(
                    [
                        {"stage": 1, "role": "requester", "status": "approved", "decided_by": alice},
                        {"stage": 2, "role": "compliance", "status": "pending"},
                    ]
                ),
            ),
        )
    r_ok = s.get(f"/v1/approvals/{apr_with_comp}", params={"viewer": comp})
    assert r_ok.status_code == 200
    assert r_ok.json()["summary"]["body"] == f"COMPLIANCE_REVIEW_BODY_{t}"
    r_lin = s.get("/v1/lineage", params={"viewer": comp, "approval_id": apr_with_comp})
    assert r_lin.status_code == 200
    assert r_lin.json()["compliance_view"] is True


def test_compliance_and_removed_member_cannot_read_private_approval_draft(apps):
    s = apps["session"]
    t = _tag()
    role = _ensure_role(s, f"cv_priv_{t}")
    alice, bob, comp = f"cv_a_{t}", f"cv_b_{t}", f"cv_comp_{t}"
    _seed_user(s, alice, "CV Alice")
    _seed_user(s, bob, "CV Bob")
    _seed_user(s, comp, "CV Compliance", is_compliance=True)

    priv = s.post(
        "/v1/spaces",
        json={"kind": "private", "name": f"Private Deal {t}", "created_by": alice, "members": [bob]},
    ).json()["space_id"]
    t_priv = s.post(
        "/v1/tasks", json={"space_id": priv, "requested_by": bob, "agent_role": role}
    ).json()["task_id"]
    apr_priv = s.post(
        "/v1/approvals",
        json={
            "task_id": t_priv,
            "tool": "actions.email_send",
            "args_digest": f"sha256:priv_{t}",
            "summary": {
                "action": "Send email",
                "to": [alice],
                "subject": f"Private Draft {t}",
                "body": f"CONFIDENTIAL_PRIVATE_DRAFT_BODY_{t}",
            },
        },
    ).json()

    # Non-member Compliance cannot read private draft without a compliance stage
    r_comp = s.get(f"/v1/approvals/{apr_priv['approval_id']}", params={"viewer": comp})
    assert r_comp.status_code in (403, 404)

    # Even if Compliance joins the private room as a member, task-details strips Bob's draft body
    s.post(f"/v1/spaces/{priv}/members", json={"principal_id": comp, "added_by": alice}).raise_for_status()
    t_priv2 = s.post(
        "/v1/tasks", json={"space_id": priv, "requested_by": bob, "agent_role": role}
    ).json()["task_id"]
    apr_priv2 = s.post(
        "/v1/approvals",
        json={
            "task_id": t_priv2,
            "tool": "actions.email_send",
            "args_digest": f"sha256:priv2_{t}",
            "summary": {"action": "Send email", "to": [alice], "body": f"MEMBER_COMP_NO_BODY_{t}"},
        },
    ).json()
    td_comp = s.get(f"/v1/tasks/{t_priv2}/details", params={"viewer": comp}).json()
    assert f"MEMBER_COMP_NO_BODY_{t}" not in json.dumps(td_comp)
    assert s.get(f"/v1/approvals/{apr_priv2['approval_id']}", params={"viewer": comp}).status_code in (403, 404)

    # Removed member Bob loses access to both get_approval and non-pending list_approvals
    s.delete(f"/v1/spaces/{priv}/members/{bob}").raise_for_status()
    r_bob = s.get(f"/v1/approvals/{apr_priv['approval_id']}", params={"viewer": bob})
    assert r_bob.status_code in (403, 404)
    for st_filter in ("pending", "approved", "cancelled"):
        listed = s.get("/v1/approvals", params={"principal_id": bob, "status": st_filter}).json()
        assert all(a["approval_id"] != apr_priv["approval_id"] for a in listed)


def test_compliance_cannot_read_private_room_lineage_without_release_or_compliance_stage(apps):
    s, p = apps["session"], apps["policy"]
    t = _tag()
    role = _ensure_role(s, f"cv_lin_{t}")
    g_div = f"cv_div_{t}"
    _seed_group(s, g_div)
    alice, bob, comp = f"cv_a_{t}", f"cv_b_{t}", f"cv_comp_{t}"
    _seed_user(s, alice, "CV Alice", groups=[g_div])
    _seed_user(s, bob, "CV Bob", groups=[g_div])
    _seed_user(s, comp, "CV Compliance", is_compliance=True)

    priv = s.post(
        "/v1/spaces",
        json={"kind": "private", "name": f"Secret M&A Deal {t}", "created_by": alice, "members": [bob]},
    ).json()["space_id"]
    task_id = s.post(
        "/v1/tasks", json={"space_id": priv, "requested_by": alice, "agent_role": role}
    ).json()["task_id"]
    lbl = p.post("/v1/labels:intern", json={"all_of": [], "any_of": []}).json()["label_id"]
    s.post(
        f"/v1/tasks/{task_id}/reads",
        json={"server": "store1", "items": [{"label_id": lbl, "object_ref": f"secret-deal-{t}"}]},
    ).raise_for_status()
    apr_id = s.post(
        "/v1/approvals",
        json={
            "task_id": task_id,
            "tool": "actions.email_send",
            "args_digest": f"sha256:lin_{t}",
            "summary": {"action": "Send email", "to": [bob], "subject": f"Offer {t}", "body": "Offer"},
        },
    ).json()["approval_id"]
    art_id = s.post(
        "/v1/artifacts",
        json={
            "space_id": priv,
            "epoch": 1,
            "task_id": task_id,
            "label_ids": [],
            "uri": f"file:///tmp/secret-{t}.pdf",
            "kind": "pdf",
            "name": f"TargetValuation_{t}.pdf",
        },
    ).json()["artifact_id"]
    msg_id = s.post(
        f"/v1/tasks/{task_id}/deliver", json={"body": {"text": f"Private memo {t}"}}
    ).json()["message_id"]

    # Non-member Compliance gets 404 on ALL private-room lineage entrypoints
    for qparam, qval in (
        ("message_id", msg_id),
        ("artifact_id", art_id),
        ("task_id", task_id),
        ("approval_id", apr_id),
    ):
        r = s.get("/v1/lineage", params={"viewer": comp, qparam: qval})
        assert r.status_code == 404, f"Compliance read private lineage via {qparam}: {r.status_code} {r.text}"

    # Positive check: Compliance CAN still inspect division-room lineage and approvals without being a member
    div = s.post(
        "/v1/spaces",
        json={
            "kind": "division",
            "name": f"CV Div {t}",
            "created_by": alice,
            "admission": [[g_div]],
            "members": [alice],
        },
    ).json()["space_id"]
    div_task = s.post(
        "/v1/tasks", json={"space_id": div, "requested_by": alice, "agent_role": role}
    ).json()["task_id"]
    div_apr = s.post(
        "/v1/approvals",
        json={
            "task_id": div_task,
            "tool": "actions.email_send",
            "args_digest": f"sha256:divlin_{t}",
            "summary": {"action": "Send email", "to": [alice], "body": f"DIV_BODY_{t}"},
        },
    ).json()["approval_id"]
    div_msg = s.post(
        f"/v1/tasks/{div_task}/deliver", json={"body": {"text": f"Division memo {t}"}}
    ).json()["message_id"]

    r_div_lin = s.get("/v1/lineage", params={"viewer": comp, "message_id": div_msg})
    assert r_div_lin.status_code == 200
    assert r_div_lin.json()["compliance_view"] is True
    r_div_apr = s.get(f"/v1/approvals/{div_apr}", params={"viewer": comp})
    assert r_div_apr.status_code == 200
    assert r_div_apr.json()["summary"]["body"] == f"DIV_BODY_{t}"
