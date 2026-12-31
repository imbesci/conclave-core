"""End-to-end integration tests for multiplayer data-access controls across core services.

Covers all 7 controls:
1. Human upload labeling (explicit label_groups, group DLP patterns, Purview/MIP sensitivity labels + fail-closed
   unmapped labels, network-folder any_of groups, async background text reclassification, and pre-join re-upload
   label-preservation bypass closure).
2. Deal/classification screening on human chat messages, document comments, manual memories, diagrams, and calculators
   (auto-stamping when room epoch permits; neutral 403 blocking when room epoch forbids).
3. Custom MCP connector hardening:
   - bearer_secret / none connectors with label_groups (epoch-gated scope, broker mint, secret fetch, and read_log).
   - user_oauth shared-room tightening (blocked in division spaces; private rooms require ALL active members to
     hold valid unexpired tokens, return per-member tokens for intersection, respect strict mode, and stamp user ACL).
4. Deal-bound (admission-gated) private rooms (create, invite check, add_member, automatic admission labels on
   chat/uploads/memories, and automatic eviction + epoch revocation when a member loses an admission group).
5. Governed same-room "promote to current epoch" for artifacts, messages, threads, review grids (preserving
   append-only grid_answer immutability!), and memories — with neutral 403 blocking and WORM audit trail.
6. Multi-deal barriers (principal_barrier many-to-many) + explicit deny (`none_of`) labels across DB, policy,
   Cedar, SCIM, Entra sync, and room checks.
7. Batch entitlement & barrier ACL push (`POST /v1/entitlements/batch` + `add_barrier`/`remove_barrier`).
"""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from conftest import ok


@pytest.fixture()
def mp(cf):
    """Fresh isolated principals, groups, and deal barriers for multiplayer controls tests."""
    s, p, b = cf.s, cf.p, cf.b
    tag = uuid.uuid4().hex[:6]

    g_team = f"mp_team_{tag}"
    g_titan = f"mp_titan_{tag}"
    g_apex = f"mp_apex_{tag}"
    g_excl = f"mp_excl_{tag}"
    g_folder_a = f"mp_fld_a_{tag}"
    g_folder_b = f"mp_fld_b_{tag}"

    ok(s.post("/v1/groups", json={"group_id": g_team, "display_name": "Deal Team", "allow_release": True}))
    titan_code = f"TITAN_{tag}"
    apex_code = f"APEX_{tag}"
    ok(
        s.post(
            "/v1/groups",
            json={
                "group_id": g_titan,
                "display_name": "Project Titan",
                "allow_release": False,
                "dlp_patterns": [rf"\bPROJECT\s+{titan_code}\b", rf"\b{titan_code}\b"],
                "sensitivity_labels": [f"Confidential - {titan_code}", f"guid-titan-{tag}"],
            },
        )
    )
    ok(
        s.post(
            "/v1/groups",
            json={
                "group_id": g_apex,
                "display_name": "Project Apex",
                "allow_release": False,
                "dlp_patterns": [rf"\bPROJECT\s+{apex_code}\b"],
                "sensitivity_labels": [f"Confidential - {apex_code}"],
            },
        )
    )
    ok(
        s.post(
            "/v1/groups", json={"group_id": g_excl, "display_name": "Conflicted Desk", "allow_release": False}
        )
    )
    ok(
        s.post(
            "/v1/groups", json={"group_id": g_folder_a, "display_name": "Folder A", "allow_release": False}
        )
    )
    ok(
        s.post(
            "/v1/groups", json={"group_id": g_folder_b, "display_name": "Folder B", "allow_release": False}
        )
    )

    alice = f"mp_alice_{tag}"
    bob = f"mp_bob_{tag}"
    carol = f"mp_carol_{tag}"
    dave = f"mp_dave_{tag}"
    admin = f"mp_admin_{tag}"

    ok(
        s.post(
            "/v1/principals",
            json={"principal_id": alice, "display_name": "Alice", "groups": [g_team, g_titan, g_folder_a]},
        )
    )
    ok(
        s.post(
            "/v1/principals",
            json={"principal_id": bob, "display_name": "Bob", "groups": [g_team, g_titan, g_folder_b]},
        )
    )
    ok(s.post("/v1/principals", json={"principal_id": carol, "display_name": "Carol", "groups": [g_team]}))
    ok(
        s.post(
            "/v1/principals",
            json={"principal_id": dave, "display_name": "Dave", "groups": [g_team, g_titan, g_excl]},
        )
    )
    ok(
        s.post(
            "/v1/principals",
            json={"principal_id": admin, "display_name": "Admin", "groups": [g_team, g_titan]},
        )
    )
    cf.role(admin, "super_admin")

    yield {
        "cf": cf,
        "s": s,
        "p": p,
        "b": b,
        "tag": tag,
        "titan_code": titan_code,
        "apex_code": apex_code,
        "g_team": g_team,
        "g_titan": g_titan,
        "g_apex": g_apex,
        "g_excl": g_excl,
        "g_folder_a": g_folder_a,
        "g_folder_b": g_folder_b,
        "alice": alice,
        "bob": bob,
        "carol": carol,
        "dave": dave,
        "admin": admin,
    }
    s.post(
        "/v1/groups",
        json={
            "group_id": g_titan,
            "display_name": "Project Titan",
            "allow_release": False,
            "dlp_patterns": [],
            "sensitivity_labels": [],
        },
    )
    s.post(
        "/v1/groups",
        json={
            "group_id": g_apex,
            "display_name": "Project Apex",
            "allow_release": False,
            "dlp_patterns": [],
            "sensitivity_labels": [],
        },
    )


def _upload(
    s, space_id: str, who: str, *, name: str = "doc.pdf", text: str = "Clean text", sha: str = "", **extra
):
    return s.post(
        f"/v1/spaces/{space_id}/uploads",
        json={
            "uploaded_by": who,
            "uri": f"file:///tmp/{uuid.uuid4().hex}/{name}",
            "name": name,
            "kind": "pdf",
            "size_bytes": 120,
            "meta": {"raw_sha256": sha} if sha else {},
            "chunks": [] if extra.get("text_pending") else [{"page": 1, "heading": "Page 1", "text": text}],
            **extra,
        },
    )


def test_none_of_labels_and_multi_deal_barriers_end_to_end(mp):
    cf, s, p = mp["cf"], mp["s"], mp["p"]
    alice, bob, dave, admin = mp["alice"], mp["bob"], mp["dave"], mp["admin"]
    g_team, g_excl = mp["g_team"], mp["g_excl"]

    lid_excl = ok(
        p.post("/v1/labels:intern", json={"all_of": [g_team], "any_of": [], "none_of": [g_excl]}), 200
    )["label_id"]
    assert (
        ok(p.post("/v1/flow-check", json={"label_ids": [lid_excl], "readers": [alice, bob]}), 200)["allowed"]
        is True
    )
    assert (
        ok(p.post("/v1/flow-check", json={"label_ids": [lid_excl], "readers": [alice, dave]}), 200)["allowed"]
        is False
    )

    div_sp = cf.space(alice, name="Team Div", kind="division", admission=[[g_team]])
    div_ep = ok(s.get(f"/v1/spaces/{div_sp}/epochs/1"), 200)
    assert lid_excl not in div_ep["permitted_label_ids"]

    b_x, b_y = f"deal_x_{mp['tag']}", f"deal_y_{mp['tag']}"
    ok(s.post("/v1/barriers/conflicts", json={"actor": admin, "barrier_a": b_x, "barrier_b": b_y}), 200)
    ok(
        s.post(
            "/v1/principals",
            json={
                "principal_id": alice,
                "display_name": "Alice",
                "barriers": ["public", b_x],
                "groups": [g_team, mp["g_titan"]],
            },
        )
    )
    ok(
        s.post(
            "/v1/principals",
            json={
                "principal_id": bob,
                "display_name": "Bob",
                "barriers": ["public", b_y],
                "groups": [g_team, mp["g_titan"]],
            },
        )
    )
    assert set(ok(s.get(f"/v1/principals/{alice}"), 200)["barriers"]) == {"public", b_x}

    room = cf.space(alice, name="Multi-barrier Room", kind="private")
    chk = ok(
        s.post("/v1/spaces/check-invite", json={"inviter": alice, "candidate": bob, "space_id": room}), 200
    )
    assert chk["allowed"] is False
    assert (
        s.post(f"/v1/spaces/{room}/members", json={"principal_id": bob, "added_by": alice}).status_code == 403
    )

    scim_patch = ok(
        s.patch(
            f"/scim/v2/Users/{bob}",
            json={"Operations": [{"op": "remove", "path": "barriers", "value": [b_y]}]},
        ),
        200,
    )
    assert scim_patch["urn:conclave:params:scim:schemas:extension:1.0:User"]["barriers"] == ["public"]
    ok(s.post(f"/v1/spaces/{room}/members", json={"principal_id": bob, "added_by": alice}), 200)

    batch_res = ok(
        s.post(
            "/v1/entitlements/batch",
            json={"events": [{"principal_id": bob, "barrier": b_y, "op": "add_barrier"}]},
        ),
        200,
    )
    assert batch_res["applied"] == 1
    sp_after = ok(s.get(f"/v1/spaces/{room}", params={"viewer": alice}), 200)
    assert bob not in sp_after["members"]


def test_deal_bound_private_room_admission_and_revocation_eviction(mp):
    s = mp["s"]
    alice, bob, carol = mp["alice"], mp["bob"], mp["carol"]
    g_titan = mp["g_titan"]

    r_bad_create = s.post(
        "/v1/spaces",
        json={"kind": "private", "name": "Titan Room", "created_by": carol, "admission": [[g_titan]]},
    )
    assert r_bad_create.status_code == 403

    room = ok(
        s.post(
            "/v1/spaces",
            json={
                "kind": "private",
                "name": "Titan Deal Room",
                "created_by": alice,
                "members": [bob],
                "admission": [[g_titan]],
            },
        ),
        200,
    )["space_id"]
    chk = ok(
        s.post("/v1/spaces/check-invite", json={"inviter": alice, "candidate": carol, "space_id": room}), 200
    )
    assert chk["allowed"] is False
    assert (
        s.post(f"/v1/spaces/{room}/members", json={"principal_id": carol, "added_by": alice}).status_code
        == 403
    )

    up = ok(_upload(s, room, alice, name="memo.pdf", text="Clean deal memo"), 201)
    assert len(up["label_ids"]) == 1
    msg = ok(
        s.post(
            f"/v1/spaces/{room}/messages",
            json={"author": alice, "kind": "chat", "body": {"text": "Ready to bid"}},
        ),
        200,
    )
    assert msg["label_ids"] == up["label_ids"]

    ok(
        s.post(
            "/v1/entitlements/batch",
            json={"events": [{"principal_id": bob, "group_id": g_titan, "op": "remove"}]},
        ),
        200,
    )
    sp_after = ok(s.get(f"/v1/spaces/{room}", params={"viewer": alice}), 200)
    assert bob not in sp_after["members"]
    assert s.get(f"/v1/spaces/{room}/messages", params={"viewer": bob}).status_code == 403


def test_content_classification_uploads_chat_comments_memories_diagrams_and_reupload_closure(mp):
    cf, s = mp["cf"], mp["s"]
    alice, bob, carol = mp["alice"], mp["bob"], mp["carol"]
    g_titan, g_folder_a, g_folder_b = mp["g_titan"], mp["g_folder_a"], mp["g_folder_b"]

    room_ab = cf.space(alice, name="Titan AB", kind="private", members=[bob])
    room_ac = cf.space(alice, name="General AC", kind="private", members=[carol])

    tc = mp["titan_code"]
    ok_chat = ok(
        s.post(
            f"/v1/spaces/{room_ab}/messages",
            json={"author": alice, "kind": "chat", "body": {"text": f"Update on Project {tc} bid"}},
        ),
        200,
    )
    assert len(ok_chat["label_ids"]) == 1
    titan_lid = ok_chat["label_ids"][0]

    blk_chat = s.post(
        f"/v1/spaces/{room_ac}/messages",
        json={"author": alice, "kind": "chat", "body": {"text": f"Update on Project {tc} bid"}},
    )
    assert blk_chat.status_code == 403
    assert "titan" not in blk_chat.text.lower() and "carol" not in blk_chat.text.lower()

    mip_ok = ok(
        _upload(
            s,
            room_ab,
            alice,
            name="cim.pdf",
            text="Clean text",
            sensitivity_labels=[f"guid-titan-{mp['tag']}|Confidential - {tc}"],
        ),
        201,
    )
    assert titan_lid in mip_ok["label_ids"]
    assert (
        _upload(
            s, room_ac, alice, name="cim2.pdf", text="Clean text", sensitivity_labels=[f"Confidential - {tc}"]
        ).status_code
        == 403
    )
    assert (
        _upload(
            s,
            room_ab,
            alice,
            name="unmapped.pdf",
            text="Clean text",
            sensitivity_labels=["Top Secret Unmapped"],
        ).status_code
        == 403
    )

    fld_ok = ok(
        _upload(
            s,
            room_ab,
            alice,
            name="share.pdf",
            text="Folder doc",
            source_any_of_groups=[g_folder_a, g_folder_b],
        ),
        201,
    )
    assert len(fld_ok["label_ids"]) == 1
    assert (
        _upload(
            s,
            room_ac,
            alice,
            name="share2.pdf",
            text="Folder doc",
            source_any_of_groups=[g_folder_a, g_folder_b],
        ).status_code
        == 403
    )

    pending = ok(_upload(s, room_ac, alice, name="large_scan.pdf", text_pending=True), 201)
    aid_pending = pending["artifact_id"]
    claimed = ok(s.post("/v1/file-text/claim", json={}), 200)["file"]
    while claimed and claimed["artifact_id"] != aid_pending:
        ok(s.post(f"/v1/file-text/{claimed['artifact_id']}/finish", json={"claim": claimed["claim"]}), 200)
        claimed = ok(s.post("/v1/file-text/claim", json={}), 200)["file"]
    assert claimed and claimed["artifact_id"] == aid_pending
    ok(
        s.post(
            f"/v1/file-text/{aid_pending}/sections",
            json={
                "claim": claimed["claim"],
                "from_ord": 0,
                "sections": [{"page": 1, "text": f"Confidential Project {tc} valuation"}],
            },
        ),
        200,
    )
    ok(s.post(f"/v1/file-text/{aid_pending}/finish", json={"claim": claimed["claim"]}), 200)
    assert s.get(f"/v1/spaces/{room_ac}/uploads/{aid_pending}", params={"viewer": alice}).status_code == 200
    assert s.get(f"/v1/spaces/{room_ac}/uploads/{aid_pending}", params={"viewer": carol}).status_code == 404
    carol_msgs = ok(s.get(f"/v1/spaces/{room_ac}/messages", params={"viewer": carol}), 200)
    assert all(m["message_id"] != pending["message_id"] for m in carol_msgs)

    sha_secret = f"sha256:{uuid.uuid4().hex}"
    ok(
        _upload(
            s,
            room_ab,
            alice,
            name="model.pdf",
            text="Clean numbers only",
            sha=sha_secret,
            label_groups=[g_titan],
        ),
        201,
    )
    ok(s.post(f"/v1/spaces/{room_ab}/members", json={"principal_id": carol, "added_by": alice}), 200)
    reup = _upload(
        s, room_ab, alice, name="model-copy.pdf", text="Clean numbers only", sha=sha_secret, text_pending=True
    )
    assert reup.status_code == 403

    clean_art = ok(_upload(s, room_ac, alice, name="clean.pdf", text="General industry note"), 201)[
        "artifact_id"
    ]
    assert (
        s.post(
            f"/v1/spaces/{room_ac}/artifacts/{clean_art}/comments",
            json={"author": alice, "body": f"Compare this with Project {tc}"},
        ).status_code
        == 403
    )
    assert (
        s.post(
            f"/v1/spaces/{room_ac}/memories",
            json={"created_by": alice, "title": "Deal memo", "body": f"Project {tc} target price is $500M"},
        ).status_code
        == 403
    )
    assert (
        s.post(
            f"/v1/spaces/{room_ac}/diagrams",
            json={"created_by": alice, "title": f"Project {tc} Org Chart"},
        ).status_code
        == 403
    )


def test_governed_same_room_promote_for_artifact_thread_memory_grid_and_blocks(mp):
    cf, s = mp["cf"], mp["s"]
    alice, bob, carol = mp["alice"], mp["bob"], mp["carol"]

    room = cf.space(alice, name="Promote Room", kind="private", members=[bob])
    clean_art = ok(_upload(s, room, alice, name="public_terms.pdf", text="Leverage covenant is 4.5x"), 201)[
        "artifact_id"
    ]
    titan_art = ok(
        _upload(
            s, room, alice, name="titan_terms.pdf", text=f"Project {mp['titan_code']} confidential terms"
        ),
        201,
    )["artifact_id"]
    root_msg = ok(
        s.post(
            f"/v1/spaces/{room}/messages",
            json={"author": alice, "kind": "chat", "body": {"text": "Kickoff thread"}},
        ),
        200,
    )["message_id"]
    reply_msg = ok(
        s.post(
            f"/v1/spaces/{room}/messages",
            json={
                "author": bob,
                "kind": "chat",
                "thread_root_id": root_msg,
                "body": {"text": "Agreed on 4.5x"},
            },
        ),
        200,
    )["message_id"]
    clean_mem = ok(
        s.post(
            f"/v1/spaces/{room}/memories",
            json={"created_by": alice, "title": "Covenant", "body": "Leverage cap 4.5x"},
        ),
        200,
    )["memory_id"]
    grid = ok(
        s.post(
            f"/v1/spaces/{room}/grids",
            json={
                "created_by": alice,
                "title": "Pre-join Grid",
                "artifact_ids": [clean_art],
                "questions": [{"title": "Leverage", "question": "What is the leverage covenant?"}],
            },
        ),
        201,
    )
    grid_id = grid["grid_id"]
    grid_meta = ok(s.get(f"/v1/grids/{grid_id}", params={"viewer": alice}), 200)
    grid_rows = ok(s.get(f"/v1/grids/{grid_id}/rows", params={"viewer": alice}), 200)["rows"]
    row_id = grid_rows[0]["row_id"]
    col_id = grid_meta["columns"][0]["column_id"]
    ok(
        s.post(
            f"/v1/grids/{grid_id}/cells/{row_id}/{col_id}",
            json={"actor": alice, "action": "correct", "value": "4.5x max", "reason": "Verified"},
        ),
        200,
    )

    ok(s.post(f"/v1/spaces/{room}/members", json={"principal_id": carol, "added_by": alice}), 200)
    assert s.get(f"/v1/spaces/{room}/uploads/{clean_art}", params={"viewer": carol}).status_code == 404
    assert s.get(f"/v1/spaces/{room}/messages/{root_msg}", params={"viewer": carol}).status_code == 404
    assert s.get(f"/v1/grids/{grid_id}", params={"viewer": carol}).status_code == 404
    assert ok(s.get(f"/v1/spaces/{room}/memories", params={"viewer": carol}), 200) == []

    blk = s.post(
        f"/v1/spaces/{room}/promote", json={"actor": alice, "kind": "artifact", "item_id": titan_art}
    )
    assert blk.status_code == 403
    assert blk.json()["detail"]["error"] == "promote_blocked"
    assert "titan" not in blk.text.lower() and "carol" not in blk.text.lower()
    assert s.get(f"/v1/spaces/{room}/uploads/{titan_art}", params={"viewer": carol}).status_code == 404

    p_art = ok(
        s.post(f"/v1/spaces/{room}/promote", json={"actor": alice, "kind": "artifact", "item_id": clean_art}),
        200,
    )
    assert p_art["promoted"] is True and p_art["epoch"] == 2
    assert s.get(f"/v1/spaces/{room}/uploads/{clean_art}", params={"viewer": carol}).status_code == 200
    assert (
        ok(
            s.post(
                f"/v1/spaces/{room}/promote", json={"actor": alice, "kind": "artifact", "item_id": clean_art}
            ),
            200,
        )["already_current"]
        is True
    )

    assert (
        s.post(
            f"/v1/spaces/{room}/promote", json={"actor": alice, "kind": "message", "item_id": reply_msg}
        ).status_code
        == 409
    )
    p_thr = ok(
        s.post(f"/v1/spaces/{room}/promote", json={"actor": alice, "kind": "thread", "item_id": root_msg}),
        200,
    )
    assert p_thr["promoted"] is True and p_thr["promoted_count"] >= 2
    assert s.get(f"/v1/spaces/{room}/messages/{root_msg}", params={"viewer": carol}).status_code == 200
    assert s.get(f"/v1/spaces/{room}/messages/{reply_msg}", params={"viewer": carol}).status_code == 200

    p_mem = ok(
        s.post(f"/v1/spaces/{room}/promote", json={"actor": alice, "kind": "memory", "item_id": clean_mem}),
        200,
    )
    assert p_mem["promoted"] is True
    assert any(
        m["memory_id"] == clean_mem
        for m in ok(s.get(f"/v1/spaces/{room}/memories", params={"viewer": carol}), 200)
    )

    p_grid = ok(
        s.post(f"/v1/spaces/{room}/promote", json={"actor": alice, "kind": "grid", "item_id": grid_id}), 200
    )
    assert p_grid["promoted"] is True
    ok(s.get(f"/v1/grids/{grid_id}", params={"viewer": carol}), 200)
    carol_rows = ok(s.get(f"/v1/grids/{grid_id}/rows", params={"viewer": carol}), 200)["rows"]
    assert carol_rows[0]["cells"][col_id]["text"] == "4.5x max"

    audits = cf.sql(
        "select record_id from audit_event where stream = 'room_promote' and record_id = any(%s)",
        [clean_art, root_msg, clean_mem, grid_id],
    )
    assert {r["record_id"] for r in audits} == {clean_art, root_msg, clean_mem, grid_id}


def test_custom_mcp_connector_label_groups_and_shared_room_user_oauth_controls(mp):
    cf, s, b = mp["cf"], mp["s"], mp["b"]
    alice, bob, carol, admin = mp["alice"], mp["bob"], mp["carol"], mp["admin"]
    g_titan, g_team = mp["g_titan"], mp["g_team"]

    ok(
        s.post(
            "/v1/agent-definitions",
            json={
                "role": "lead",
                "version": 0,
                "tools": [
                    "store1.*",
                    "docs.*",
                    "crm.*",
                    "actions.*",
                    "sandbox.*",
                    "artifacts.*",
                    "memory.*",
                    "history.*",
                    "room_files.*",
                    "skills.*",
                ],
                "description": "lead",
            },
        )
    )
    room_ab = cf.space(alice, name="MCP AB", kind="private", members=[bob])
    room_ac = cf.space(alice, name="MCP AC", kind="private", members=[carol])
    div_sp = cf.space(alice, name="MCP Div", kind="division", admission=[[g_team]])

    srv_titan = f"erp_{mp['tag']}"
    ok(
        s.post(
            "/v1/connectors",
            json={
                "actor": admin,
                "server_id": srv_titan,
                "display_name": "Titan ERP",
                "url": "https://titan-erp.example/mcp",
                "auth_type": "bearer_secret",
                "label_groups": [g_titan],
                "enabled": True,
            },
        ),
        200,
    )
    ok(
        s.put(
            f"/v1/connectors/{srv_titan}/secret",
            json={"actor": admin, "token": "titan-erp-bearer-secret-9999"},
        ),
        200,
    )
    try:
        t_ab = cf.task(room_ab, alice)
        t_ac = cf.task(room_ac, alice)
        assert f"{srv_titan}.*" in t_ab["scope"]
        assert f"{srv_titan}.*" not in t_ac["scope"]
        assert (
            b.post(
                "/v1/task-tokens", json={"task_id": t_ab["task_id"], "tool": f"{srv_titan}.list"}
            ).status_code
            == 200
        )
        assert (
            ok(
                s.get(f"/v1/internal/connector-secrets/{srv_titan}", params={"task_id": t_ab["task_id"]}), 200
            )["configured"]
            is True
        )
        sec_ac = ok(
            s.get(f"/v1/internal/connector-secrets/{srv_titan}", params={"task_id": t_ac["task_id"]}), 200
        )
        assert sec_ac["configured"] is False and sec_ac["blocked_reason"] == "connector_label_not_permitted"
        ok(
            s.post(
                f"/v1/tasks/{t_ab['task_id']}/reads",
                json={"server": srv_titan, "items": [{"object_ref": "inv-1"}]},
            ),
            200,
        )
        t_ab_labels = ok(s.get(f"/v1/tasks/{t_ab['task_id']}/label-set"), 200)["label_ids"]
        assert (
            ok(mp["p"].post("/v1/flow-check", json={"label_ids": t_ab_labels, "readers": [carol]}), 200)[
                "allowed"
            ]
            is False
        )
        assert (
            ok(mp["p"].post("/v1/flow-check", json={"label_ids": t_ab_labels, "readers": [alice, bob]}), 200)[
                "allowed"
            ]
            is True
        )
        ok(s.post(f"/v1/tasks/{t_ab['task_id']}/status", json={"status": "cancelled"}), 200)
        ok(s.post(f"/v1/tasks/{t_ac['task_id']}/status", json={"status": "cancelled"}), 200)
    finally:
        s.delete(f"/v1/connectors/{srv_titan}", params={"actor": admin})

    srv_oauth = f"oauth_{mp['tag']}"
    assert (
        s.post(
            "/v1/connectors",
            json={
                "actor": admin,
                "server_id": srv_oauth,
                "display_name": "Shared OAuth",
                "url": "https://oauth-mcp.example/mcp",
                "auth_type": "user_oauth",
                "allow_shared_room_reads": True,
                "enabled": True,
            },
        ).status_code
        == 400
    )
    ok(
        s.post(
            "/v1/connectors",
            json={
                "actor": admin,
                "server_id": srv_oauth,
                "display_name": "Shared OAuth",
                "url": "https://oauth-mcp.example/mcp",
                "auth_type": "user_oauth",
                "access_mode": "read_only",
                "allow_shared_room_reads": True,
                "read_only_tools": ["list", "search"],
                "enabled": True,
            },
        ),
        200,
    )
    try:
        ok(
            s.put(
                f"/v1/connectors/{srv_oauth}/user-secret",
                json={"actor": alice, "token": "alice-oauth-tok-1234567890"},
            ),
            200,
        )

        t_div = cf.task(div_sp, alice)
        res_div = ok(
            s.get(
                f"/v1/internal/connector-user-secrets/{srv_oauth}",
                params={"task_id": t_div["task_id"], "principal_id": alice},
            ),
            200,
        )
        assert (
            res_div["configured"] is False
            and res_div["blocked_reason"] == "shared_room_oauth_requires_private_room"
        )
        assert (
            b.post(
                "/v1/task-tokens", json={"task_id": t_div["task_id"], "tool": f"{srv_oauth}.list"}
            ).status_code
            == 403
        )
        ok(s.post(f"/v1/tasks/{t_div['task_id']}/status", json={"status": "cancelled"}), 200)

        t_priv = cf.task(room_ab, alice)
        res_one = ok(
            s.get(
                f"/v1/internal/connector-user-secrets/{srv_oauth}",
                params={"task_id": t_priv["task_id"], "principal_id": alice},
            ),
            200,
        )
        assert res_one["configured"] is False and res_one["blocked_reason"] == "all_members_must_connect"
        assert (
            b.post(
                "/v1/task-tokens", json={"task_id": t_priv["task_id"], "tool": f"{srv_oauth}.list"}
            ).status_code
            == 403
        )

        ok(
            s.put(
                f"/v1/connectors/{srv_oauth}/user-secret",
                json={"actor": bob, "token": "bob-oauth-tok-0987654321"},
            ),
            200,
        )
        res_both = ok(
            s.get(
                f"/v1/internal/connector-user-secrets/{srv_oauth}",
                params={"task_id": t_priv["task_id"], "principal_id": alice},
            ),
            200,
        )
        assert res_both["configured"] is True
        assert res_both["tokens_by_member"] == {
            alice: "alice-oauth-tok-1234567890",
            bob: "bob-oauth-tok-0987654321",
        }
        assert (
            b.post(
                "/v1/task-tokens", json={"task_id": t_priv["task_id"], "tool": f"{srv_oauth}.list"}
            ).status_code
            == 200
        )

        ok(
            s.post(
                f"/v1/tasks/{t_priv['task_id']}/reads",
                json={"server": srv_oauth, "items": [{"object_ref": "mail-1"}]},
            ),
            200,
        )
        oauth_lids = ok(s.get(f"/v1/tasks/{t_priv['task_id']}/label-set"), 200)["label_ids"]
        assert (
            ok(mp["p"].post("/v1/flow-check", json={"label_ids": oauth_lids, "readers": [alice, bob]}), 200)[
                "allowed"
            ]
            is True
        )
        assert (
            ok(mp["p"].post("/v1/flow-check", json={"label_ids": oauth_lids, "readers": [carol]}), 200)[
                "allowed"
            ]
            is False
        )

        expired_at = (datetime.now(UTC) - timedelta(minutes=2)).isoformat()
        ok(
            s.put(
                f"/v1/connectors/{srv_oauth}/user-secret",
                json={"actor": bob, "token": "bob-expired-tok-0987654321", "expires_at": expired_at},
            ),
            200,
        )
        res_exp = ok(
            s.get(
                f"/v1/internal/connector-user-secrets/{srv_oauth}",
                params={"task_id": t_priv["task_id"], "principal_id": alice},
            ),
            200,
        )
        assert res_exp["configured"] is False and res_exp["blocked_reason"] == "all_members_must_connect"
        ok(s.post(f"/v1/tasks/{t_priv['task_id']}/status", json={"status": "cancelled"}), 200)
    finally:
        s.delete(f"/v1/connectors/{srv_oauth}", params={"actor": admin})


def test_audit_regressions_barriers_sync_none_of_and_probing(mp):
    """Covers P1-C1, P1-C2, P1-H5, P1-H7, P1-H8, P1-H9, P1-H10, P1-M (self-conflict & batch no-ops)."""
    cf, s, p = mp["cf"], mp["s"], mp["p"]
    alice, bob, carol, admin = mp["alice"], mp["bob"], mp["carol"], mp["admin"]
    g_team, g_titan, g_excl = mp["g_team"], mp["g_titan"], mp["g_excl"]
    tag = mp["tag"]

    p_wall = f"mp_wall_{tag}"
    ok(
        s.post(
            "/v1/principals",
            json={
                "principal_id": p_wall,
                "display_name": "Wall User",
                "barrier": "private",
                "groups": [g_team],
            },
        )
    )
    ok(
        s.post(
            "/v1/entitlements/batch",
            json={"events": [{"principal_id": p_wall, "barrier": f"deal_a_{tag}", "op": "add_barrier"}]},
        ),
        200,
    )
    assert set(ok(s.get(f"/v1/principals/{p_wall}"), 200)["barriers"]) == {"private", f"deal_a_{tag}"}
    p_pub = f"mp_pub_{tag}"
    ok(
        s.post(
            "/v1/principals",
            json={
                "principal_id": p_pub,
                "display_name": "Public User",
                "barrier": "public",
                "groups": [g_team],
            },
        )
    )
    pub_room = cf.space(p_pub, name="Public Wall Check", kind="private")
    assert (
        s.post(f"/v1/spaces/{pub_room}/members", json={"principal_id": p_wall, "added_by": p_pub}).status_code
        == 403
    )
    ok(
        s.post(
            "/v1/entitlements/batch",
            json={"events": [{"principal_id": p_wall, "barrier": "private", "op": "remove_barrier"}]},
        ),
        200,
    )
    assert set(ok(s.get(f"/v1/principals/{p_wall}"), 200)["barriers"]) == {f"deal_a_{tag}"}

    p_sync = f"mp_sync_{tag}"
    ok(
        s.post(
            "/v1/principals",
            json={
                "principal_id": p_sync,
                "display_name": "Sync User",
                "barrier": "private",
                "groups": [g_team],
            },
        )
    )
    ok(
        s.post(
            "/v1/entitlements/batch",
            json={"events": [{"principal_id": p_sync, "barrier": f"zdeal_{tag}", "op": "add_barrier"}]},
        ),
        200,
    )
    assert set(ok(s.get(f"/v1/principals/{p_sync}"), 200)["barriers"]) == {"private", f"zdeal_{tag}"}
    ok(
        s.post(
            "/v1/auth/entra-sync",
            json={
                "principal_id": p_sync,
                "display_name": "Sync User",
                "external_oid": f"oid_{tag}",
                "acg_groups": [g_team],
                "barrier": "private",
                "sync_barrier": True,
                "token_iat": 1000,
            },
        ),
        200,
    )
    assert set(ok(s.get(f"/v1/principals/{p_sync}"), 200)["barriers"]) == {"private", f"zdeal_{tag}"}
    ok(
        s.patch(
            f"/scim/v2/Users/{p_sync}",
            json={"Operations": [{"op": "add", "path": "barriers", "value": [f"scim_x_{tag}"]}]},
        ),
        200,
    )
    assert set(ok(s.get(f"/v1/principals/{p_sync}"), 200)["barriers"]) == {
        "private",
        f"zdeal_{tag}",
        f"scim_x_{tag}",
    }
    ok(
        s.patch(
            f"/scim/v2/Users/{p_sync}",
            json={"Operations": [{"op": "remove", "path": "barriers", "value": [f"scim_x_{tag}"]}]},
        ),
        200,
    )
    assert set(ok(s.get(f"/v1/principals/{p_sync}"), 200)["barriers"]) == {"private", f"zdeal_{tag}"}

    assert s.post(
        "/v1/principals",
        json={
            "principal_id": f"mp_selfc_{tag}",
            "display_name": "Self Conflict",
            "barriers": ["public", "private"],
        },
    ).status_code in (400, 409)

    ok(
        s.post(
            "/v1/agent-definitions",
            json={
                "role": "lead",
                "version": 0,
                "tools": [
                    "store1.*",
                    "docs.*",
                    "crm.*",
                    "actions.*",
                    "sandbox.*",
                    "artifacts.*",
                    "memory.*",
                    "history.*",
                    "room_files.*",
                    "skills.*",
                ],
                "description": "lead",
            },
        )
    )
    noop_room = cf.space(alice, name="Noop Room", kind="private", members=[bob])
    t_noop = cf.task(noop_room, alice)
    ep_before = ok(s.get(f"/v1/spaces/{noop_room}", params={"viewer": alice}), 200)["current_epoch"]
    ok(
        s.post(
            "/v1/entitlements/batch",
            json={
                "events": [
                    {"principal_id": alice, "group_id": g_team, "op": "add"},
                    {"principal_id": alice, "group_id": g_excl, "op": "remove"},
                ]
            },
        ),
        200,
    )
    assert ok(s.get(f"/v1/spaces/{noop_room}", params={"viewer": alice}), 200)["current_epoch"] == ep_before
    assert ok(s.get(f"/v1/tasks/{t_noop['task_id']}"), 200)["status"] == "running"
    ok(s.post(f"/v1/tasks/{t_noop['task_id']}/status", json={"status": "cancelled"}), 200)

    lid_excl = ok(
        p.post("/v1/labels:intern", json={"all_of": [g_team], "any_of": [], "none_of": [g_excl]}), 200
    )["label_id"]
    assert lid_excl > 0
    excl_room = cf.space(alice, name="Excl Revoke Room", kind="private", members=[bob])
    t_excl = cf.task(excl_room, alice)
    ok(s.post("/v1/entitlements/events", json={"principal_id": bob, "group_id": g_excl, "op": "add"}), 200)
    assert ok(s.get(f"/v1/tasks/{t_excl['task_id']}"), 200)["status"] == "cancelled"
    ok(s.post("/v1/entitlements/events", json={"principal_id": bob, "group_id": g_excl, "op": "remove"}), 200)

    r_unheld = s.post(
        "/v1/spaces",
        json={
            "kind": "private",
            "name": "Probe Room",
            "created_by": carol,
            "admission": [[g_team], [g_titan]],
        },
    )
    assert r_unheld.status_code == 403
    r_unk = s.post(
        "/v1/spaces",
        json={
            "kind": "private",
            "name": "Unk Room",
            "created_by": alice,
            "admission": [["nonexistent_secret_grp_xyz"]],
        },
    )
    assert r_unk.status_code == 403 and "nonexistent_secret_grp_xyz" not in r_unk.text
    assert r_unk.json() == r_unheld.json()
    assert (
        s.post(
            "/v1/spaces",
            json={
                "kind": "private",
                "name": "Strict Multi Private",
                "created_by": alice,
                "admission": [[g_team], [g_titan]],
                "label_mode": "strict",
            },
        ).status_code
        == 400
    )
    strict_div = ok(
        s.post(
            "/v1/spaces",
            json={
                "kind": "division",
                "name": "Strict Multi Div",
                "created_by": alice,
                "admission": [[g_team], [g_titan]],
                "label_mode": "strict",
            },
        ),
        200,
    )["space_id"]
    ok(_upload(s, strict_div, alice, name="clean_div.pdf", text="Clean division upload"), 201)

    div_id = f"div_mb_{tag}"
    ok(
        s.post(
            "/v1/divisions",
            json={"actor": admin, "division_id": div_id, "display_name": "MultiB Div", "group_ids": [g_team]},
        ),
        200,
    )
    ok(
        s.post(
            "/v1/principals",
            json={
                "principal_id": admin,
                "display_name": "Admin",
                "barriers": ["public", f"deal_q_{tag}"],
                "groups": [g_team],
            },
        ),
        200,
    )
    div_sp = ok(
        s.post(
            f"/v1/divisions/{div_id}/spaces",
            json={"actor": admin, "name": "MultiB Desk", "admission": [[g_team]]},
        ),
        200,
    )
    div_row = cf.sql("select barriers from space where space_id = %s", div_sp["space_id"])[0]
    assert set(div_row["barriers"]) == {"public", f"deal_q_{tag}"}


def test_audit_regressions_prompt_taint_share_answer_steer_and_secondary_writes(mp):
    """Covers P1-C3, P2-H1, P2-H2, P2-H3, P2-H4, P2-H11, P2-M1, P2-M2."""
    cf, s = mp["cf"], mp["s"]
    alice, bob, carol, admin = mp["alice"], mp["bob"], mp["carol"], mp["admin"]
    g_titan, tc = mp["g_titan"], mp["titan_code"]

    ok(
        s.post(
            "/v1/agent-definitions",
            json={
                "role": "lead",
                "version": 0,
                "tools": [
                    "store1.*",
                    "docs.*",
                    "crm.*",
                    "actions.*",
                    "sandbox.*",
                    "artifacts.*",
                    "memory.*",
                    "history.*",
                    "room_files.*",
                    "skills.*",
                ],
                "description": "lead",
            },
        )
    )
    room_ab = cf.space(alice, name="Prompt AB", kind="private", members=[bob])
    room_ac = cf.space(alice, name="Prompt AC", kind="private", members=[carol])

    assert (
        s.post(
            "/v1/tasks",
            json={
                "space_id": room_ac,
                "requested_by": alice,
                "agent_role": "lead",
                "prompt": f"Analyze Project {tc}",
            },
        ).status_code
        == 403
    )

    t_ab = ok(
        s.post(
            "/v1/tasks",
            json={
                "space_id": room_ab,
                "requested_by": alice,
                "agent_role": "lead",
                "prompt": f"Analyze Project {tc}",
            },
        ),
        200,
    )
    delivered = ok(
        s.post(
            f"/v1/tasks/{t_ab['task_id']}/deliver", json={"body": {"text": "Clean summary with no keywords"}}
        ),
        200,
    )
    assert len(delivered["label_ids"]) >= 1
    assert (
        s.post(
            f"/v1/messages/{delivered['message_id']}/share",
            json={"shared_by": alice, "target_space_id": room_ac},
        ).status_code
        == 403
    )

    t_ac = cf.task(room_ac, alice)
    assert (
        s.post(
            f"/v1/tasks/{t_ac['task_id']}/steer:screen",
            json={"author": alice, "text": f"Focus on Project {tc}"},
        ).status_code
        == 403
    )
    t_ab2 = cf.task(room_ab, alice)
    st_ok = ok(
        s.post(
            f"/v1/tasks/{t_ab2['task_id']}/steer:screen",
            json={"author": alice, "text": f"Focus on Project {tc}"},
        ),
        200,
    )
    assert len(st_ok["label_ids"]) >= 1
    assert len(ok(s.get(f"/v1/tasks/{t_ab2['task_id']}/label-set"), 200)["label_ids"]) >= 1
    ok(s.post(f"/v1/tasks/{t_ac['task_id']}/status", json={"status": "cancelled"}), 200)
    ok(s.post(f"/v1/tasks/{t_ab2['task_id']}/status", json={"status": "cancelled"}), 200)

    evasion_zw = f"Pr\u200boject {tc}"
    evasion_cyr = f"Pr\u043eject {tc}"
    for tricky in (evasion_zw, evasion_cyr):
        assert (
            s.post(
                f"/v1/spaces/{room_ac}/messages",
                json={"author": alice, "kind": "chat", "body": {"text": tricky}},
            ).status_code
            == 403
        )

    for bad_re in (r"(a+)\1", r"(?=foo)foo"):
        assert (
            s.post(
                "/v1/groups",
                json={"group_id": f"redos_{mp['tag']}", "display_name": "ReDoS", "dlp_patterns": [bad_re]},
            ).status_code
            == 400
        )

    ok(
        s.post(
            "/v1/groups", json={"group_id": g_titan, "display_name": "Titan Reseeded", "allow_release": False}
        ),
        200,
    )
    grp_row = next(g for g in ok(s.get("/v1/groups"), 200) if g["group_id"] == g_titan)
    assert len(grp_row["dlp_patterns"]) >= 1 and len(grp_row["sensitivity_labels"]) >= 1

    assert (
        s.post(
            "/v1/spaces",
            json={"kind": "private", "name": f"Project {tc} Room", "created_by": alice, "members": [carol]},
        ).status_code
        == 403
    )
    assert (
        s.post(
            f"/v1/spaces/{room_ac}/grids",
            json={
                "created_by": alice,
                "title": f"Project {tc} Grid",
                "questions": [{"title": "Q1", "question": "What?", "answer_type": "text"}],
                "artifact_ids": [],
            },
        ).status_code
        == 403
    )
    assert (
        s.post(
            "/v1/question-sets",
            json={
                "actor": alice,
                "space_id": room_ac,
                "name": f"Project {tc} Set",
                "questions": [{"title": "Q1", "question": "What?", "answer_type": "text"}],
            },
        ).status_code
        == 403
    )
    assert (
        s.post(
            f"/v1/spaces/{room_ac}/monitor-drafts",
            json={"requested_by": alice, "request": f"Watch Project {tc} pricing"},
        ).status_code
        == 403
    )
    assert (
        s.post(
            "/v1/skills",
            json={
                "actor": admin,
                "slug": f"global-leak-{mp['tag']}",
                "scope": "global",
                "name": f"Project {tc} Global Skill",
                "instructions": "Summarize deal terms.",
            },
        ).status_code
        == 403
    )


def test_audit_regressions_promote_hardening_citations_diagrams_and_deferred_quarantine(mp):
    """Covers P1-C4, P1-H1, P1-H2, P1-H4, P2-H5, P2-H6, P1-M (body screening)."""
    cf, s = mp["cf"], mp["s"]
    alice, bob, carol = mp["alice"], mp["bob"], mp["carol"]
    tc = mp["titan_code"]

    ok(
        s.post(
            "/v1/agent-definitions",
            json={
                "role": "lead",
                "version": 0,
                "tools": [
                    "store1.*",
                    "docs.*",
                    "crm.*",
                    "actions.*",
                    "sandbox.*",
                    "artifacts.*",
                    "memory.*",
                    "history.*",
                    "room_files.*",
                    "skills.*",
                ],
                "description": "lead",
            },
        )
    )
    room = cf.space(alice, name="Promote Harden", kind="private", members=[bob])

    diag = ok(
        s.post(
            f"/v1/spaces/{room}/diagrams",
            json={
                "created_by": alice,
                "title": "Clean Org Chart",
                "scene": {
                    "type": "excalidraw",
                    "version": 2,
                    "elements": [
                        {
                            "id": "n1",
                            "type": "rectangle",
                            "x": 0,
                            "y": 0,
                            "width": 100,
                            "height": 50,
                            "text": "Clean",
                        }
                    ],
                },
            },
        ),
        201,
    )
    ok(
        s.post(
            f"/v1/diagrams/{diag['artifact_id']}/live-op",
            json={
                "principal_id": alice,
                "client_id": "cli_1",
                "op": "elements",
                "base_version": 1,
                "elements": [
                    {
                        "id": "n1",
                        "type": "text",
                        "x": 0,
                        "y": 0,
                        "width": 100,
                        "height": 50,
                        "text": f"Secret Project {tc} bid",
                    }
                ],
            },
        ),
        200,
    )

    pending_pre = ok(_upload(s, room, alice, name="still_waiting.pdf", text_pending=True), 201)

    many_chunks = [{"page": i + 1, "text": f"Clean page {i + 1}"} for i in range(219)]
    many_chunks.append({"page": 220, "text": f"Hidden Project {tc} valuation in chunk 220"})
    big_doc = ok(_upload(s, room, alice, name="big_220.pdf", text="Clean page 1"), 201)
    cf.sql(
        "insert into space_file_chunk (chunk_id, artifact_id, space_id, epoch, ord, page, heading, text) values (%s, %s, %s, 1, 220, 220, '', %s)",
        f"chk_220_{mp['tag']}",
        big_doc["artifact_id"],
        room,
        f"Hidden Project {tc} valuation in chunk 220",
    )

    src_file = ok(_upload(s, room, alice, name="salary_source.pdf", text="Executive salary is 50M USD."), 201)
    t_cite = cf.task(room, alice)
    ok(
        s.post(
            f"/v1/tasks/{t_cite['task_id']}/reads",
            json={
                "server": "room_files",
                "items": [
                    {
                        "object_ref": src_file["artifact_id"],
                        "evidence": {"kind": "passage", "quote": "Executive salary is 50M USD."},
                    }
                ],
            },
        ),
        200,
    )
    ans_cite = ok(
        s.post(f"/v1/tasks/{t_cite['task_id']}/deliver", json={"body": {"text": "Summary complete."}}), 200
    )

    ok(s.post(f"/v1/spaces/{room}/members", json={"principal_id": carol, "added_by": alice}), 200)

    assert (
        s.post(
            f"/v1/spaces/{room}/promote",
            json={"actor": alice, "kind": "artifact", "item_id": diag["artifact_id"]},
        ).status_code
        == 403
    )
    assert (
        s.post(
            f"/v1/spaces/{room}/promote",
            json={"actor": alice, "kind": "artifact", "item_id": pending_pre["artifact_id"]},
        ).status_code
        == 409
    )
    assert (
        s.post(
            f"/v1/spaces/{room}/promote",
            json={"actor": alice, "kind": "artifact", "item_id": big_doc["artifact_id"]},
        ).status_code
        == 403
    )
    ok(
        s.post(
            f"/v1/spaces/{room}/promote",
            json={"actor": alice, "kind": "message", "item_id": ans_cite["message_id"]},
        ),
        200,
    )
    r_cite = s.get(
        "/v1/citations",
        params={
            "task_id": t_cite["task_id"],
            "server": "room_files",
            "object_ref": src_file["artifact_id"],
            "viewer": carol,
        },
    )
    assert r_cite.status_code == 404 or "Executive salary is 50M USD" not in r_cite.text

    q_up = ok(_upload(s, room, alice, name="deferred_secret.pdf", text_pending=True), 201)
    q_aid = q_up["artifact_id"]
    assert s.get(f"/v1/spaces/{room}/uploads/{q_aid}", params={"viewer": carol}).status_code == 404
    assert s.get(f"/v1/artifacts/{q_aid}", params={"viewer": carol}).status_code == 404
    assert all(
        a["artifact_id"] != q_aid
        for a in ok(s.get(f"/v1/spaces/{room}/artifacts", params={"viewer": carol}), 200)
    )
    t_sbx = cf.task(room, alice)
    assert s.get(f"/v1/artifacts/{q_aid}", params={"task_id": t_sbx["task_id"]}).status_code == 404
    ok(s.post(f"/v1/tasks/{t_sbx['task_id']}/status", json={"status": "cancelled"}), 200)
    assert s.get(f"/v1/spaces/{room}/uploads/{q_aid}", params={"viewer": alice}).status_code == 200


def test_audit_regressions_versions_mip_reupload_hash_and_connectors(mp):
    """Covers P2-C1, P2-C2, P2-C4, P2-M6, P2-M8, P2-M9, P2-M11, P2-M12, P2-M13."""
    cf, s, p, b = mp["cf"], mp["s"], mp["p"], mp["b"]
    alice, bob, carol, admin = mp["alice"], mp["bob"], mp["carol"], mp["admin"]
    g_titan, tc = mp["g_titan"], mp["titan_code"]

    ok(
        s.post(
            "/v1/agent-definitions",
            json={
                "role": "lead",
                "version": 0,
                "tools": [
                    "store1.*",
                    "docs.*",
                    "crm.*",
                    "actions.*",
                    "sandbox.*",
                    "artifacts.*",
                    "memory.*",
                    "history.*",
                    "room_files.*",
                    "skills.*",
                ],
                "description": "lead",
            },
        )
    )
    room_ab = cf.space(alice, name="Ver AB", kind="private", members=[bob])
    room_ac = cf.space(alice, name="Ver AC", kind="private", members=[carol])

    base_up = ok(_upload(s, room_ac, alice, name="memo.docx", text="Clean draft v1"), 201)
    assert (
        s.post(
            f"/v1/spaces/{room_ac}/artifacts/{base_up['artifact_id']}/versions",
            json={
                "uploaded_by": alice,
                "uri": f"file:///tmp/v2_{mp['tag']}.docx",
                "name": "memo.docx",
                "kind": "docx",
                "size_bytes": 100,
                "meta": {"raw_sha256": f"sha_v2_{mp['tag']}"},
                "chunks": [{"page": 1, "text": f"Updated v2 mentioning Project {tc} terms"}],
            },
        ).status_code
        == 403
    )

    body_txt = (
        f"Confidential financial projections for target company Alpha Corp {mp['tag']} "
        "with EBITDA 125M USD and leverage covenant 4.25x for Q4 closing."
    )
    ok(
        _upload(
            s,
            room_ab,
            alice,
            name="orig.pdf",
            text=body_txt,
            label_groups=[g_titan],
            sha=f"orig_sha_{mp['tag']}",
        ),
        201,
    )
    assert (
        _upload(
            s, room_ac, alice, name="reprinted.pdf", text=body_txt, sha=f"diff_sha_{mp['tag']}"
        ).status_code
        == 403
    )

    ok(
        s.post(
            "/v1/config/platform",
            json={
                "actor": admin,
                "reason": "allow General MIP",
                "unrestricted_sensitivity_labels": ["General"],
            },
        ),
        200,
    )
    try:
        ok(
            _upload(
                s,
                room_ac,
                alice,
                name="general.pdf",
                text="Normal memo",
                sensitivity_labels=["guid-gen|General"],
            ),
            201,
        )
        assert (
            _upload(
                s,
                room_ab,
                alice,
                name="encrypted.pdf",
                text="Blank",
                sensitivity_labels=["__conclave_unreadable_sensitivity_label__"],
            ).status_code
            == 403
        )
    finally:
        ok(
            s.post(
                "/v1/config/platform",
                json={"actor": admin, "reason": "clear General MIP", "unrestricted_sensitivity_labels": []},
            ),
            200,
        )

    srv_c = f"cls_{mp['tag']}"
    assert (
        s.post(
            "/v1/connectors",
            json={
                "actor": admin,
                "server_id": srv_c,
                "display_name": "Unclassified",
                "url": "https://cls.example/mcp",
                "auth_type": "bearer_secret",
            },
        ).status_code
        == 400
    )
    ok(
        s.post(
            "/v1/connectors",
            json={
                "actor": admin,
                "server_id": srv_c,
                "display_name": "Classified",
                "url": "https://cls.example/mcp",
                "auth_type": "bearer_secret",
                "label_groups": [g_titan],
                "enabled": True,
            },
        ),
        200,
    )
    resaved = ok(
        s.post(
            "/v1/connectors",
            json={
                "actor": admin,
                "server_id": srv_c,
                "display_name": "Classified v2",
                "url": "https://cls.example/mcp",
                "auth_type": "bearer_secret",
                "enabled": True,
            },
        ),
        200,
    )
    assert resaved["label_groups"] == [g_titan]
    assert s.get(f"/v1/internal/connector-secrets/{srv_c}").status_code == 422
    t_del = cf.task(room_ab, alice)
    ok(s.delete(f"/v1/connectors/{srv_c}", params={"actor": admin}), 200)
    assert (
        s.post(
            f"/v1/tasks/{t_del['task_id']}/reads", json={"server": srv_c, "items": [{"object_ref": "x"}]}
        ).status_code
        == 403
    )
    ok(s.post(f"/v1/tasks/{t_del['task_id']}/status", json={"status": "cancelled"}), 200)

    srv_ro = f"ro_{mp['tag']}"
    ok(
        s.post(
            "/v1/connectors",
            json={
                "actor": admin,
                "server_id": srv_ro,
                "display_name": "RO OAuth",
                "url": "https://ro.example/mcp",
                "auth_type": "user_oauth",
                "access_mode": "read_only",
                "allow_shared_room_reads": True,
                "read_only_tools": ["search"],
                "enabled": True,
            },
        ),
        200,
    )
    try:
        ok(
            s.put(
                f"/v1/connectors/{srv_ro}/user-secret",
                json={"actor": alice, "token": "alice-ro-tok-1234567890"},
            ),
            200,
        )
        ok(
            s.put(
                f"/v1/connectors/{srv_ro}/user-secret", json={"actor": bob, "token": "bob-ro-tok-1234567890"}
            ),
            200,
        )
        t_ro = cf.task(room_ab, alice)
        assert (
            b.post(
                "/v1/task-tokens", json={"task_id": t_ro["task_id"], "tool": f"{srv_ro}.search"}
            ).status_code
            == 200
        )
        assert (
            b.post(
                "/v1/task-tokens", json={"task_id": t_ro["task_id"], "tool": f"{srv_ro}.delete_mail"}
            ).status_code
            == 403
        )
        ok(s.post(f"/v1/tasks/{t_ro['task_id']}/status", json={"status": "cancelled"}), 200)
    finally:
        s.delete(f"/v1/connectors/{srv_ro}", params={"actor": admin})

    assert (
        p.post(
            "/v1/labels:intern", json={"all_of": [g_titan], "any_of": [], "none_of": ["bogus_excl_group"]}
        ).status_code
        == 400
    )


def test_round2_audit_blockers_barriers_settle_citations_and_fork(mp):
    """Covers Round 2 Part 1 & Part 2 blockers B1-B5, M1, M3-M5, L2, L3, N1, N2, N4."""
    cf, s = mp["cf"], mp["s"]
    alice, bob, carol, admin = mp["alice"], mp["bob"], mp["carol"], mp["admin"]
    g_team, g_titan, tc, tag = mp["g_team"], mp["g_titan"], mp["titan_code"], mp["tag"]

    b1_user = f"b1u_{tag}"
    b1_deal = f"b1_deal_{tag}"
    ok(
        s.post(
            "/v1/principals", json={"principal_id": b1_user, "display_name": "B1 User", "groups": [g_team]}
        ),
        200,
    )
    ok(
        s.post(
            "/v1/auth/entra-sync",
            json={
                "principal_id": b1_user,
                "display_name": "B1 User",
                "external_oid": f"oid_b1_{tag}",
                "acg_groups": [g_team],
                "barrier": b1_deal,
                "sync_barrier": True,
                "token_iat": 1000,
            },
        ),
        200,
    )
    ok(
        s.post(
            "/v1/entitlements/events", json={"principal_id": b1_user, "barrier": b1_deal, "op": "add_barrier"}
        ),
        200,
    )
    ok(
        s.post(
            "/v1/auth/entra-sync",
            json={
                "principal_id": b1_user,
                "display_name": "B1 User",
                "external_oid": f"oid_b1_{tag}",
                "acg_groups": [g_team],
                "barrier": "public",
                "sync_barrier": True,
                "token_iat": 1001,
            },
        ),
        200,
    )
    b1_rows = {
        r["barrier"] for r in cf.sql("select barrier from principal_barrier where principal_id = %s", b1_user)
    }
    assert b1_deal in b1_rows and "public" in b1_rows

    scim_u = f"scim_r2_{tag}"
    scim_deal = f"scim_deal_{tag}"
    ok(
        s.post("/scim/v2/Users", json={"userName": scim_u, "displayName": "SCIM R2", "barrier": scim_deal}),
        201,
    )
    ok(
        s.post(
            "/v1/entitlements/events",
            json={"principal_id": scim_u, "barrier": scim_deal, "op": "add_barrier"},
        ),
        200,
    )
    ok(
        s.patch(
            f"/scim/v2/Users/{scim_u}",
            json={"Operations": [{"op": "remove", "path": "barriers", "value": [scim_deal]}]},
        ),
        200,
    )
    assert scim_deal in {
        r["barrier"] for r in cf.sql("select barrier from principal_barrier where principal_id = %s", scim_u)
    }
    ok(
        s.put(
            f"/scim/v2/Users/{scim_u}", json={"userName": scim_u, "displayName": "SCIM R2", "barriers": []}
        ),
        200,
    )
    assert scim_deal in {
        r["barrier"] for r in cf.sql("select barrier from principal_barrier where principal_id = %s", scim_u)
    }

    b2_u = f"b2u_{tag}"
    ok(
        s.post(
            "/v1/principals",
            json={"principal_id": b2_u, "display_name": "B2 User", "barrier": "public", "groups": [g_team]},
        ),
        200,
    )
    ok(
        s.post(
            "/v1/auth/entra-sync",
            json={
                "principal_id": b2_u,
                "display_name": "B2 User",
                "external_oid": f"oid_b2_{tag}",
                "acg_groups": [g_team],
                "barrier": "private",
                "sync_barrier": True,
                "token_iat": 1000,
            },
        ),
        200,
    )
    assert {
        r["barrier"] for r in cf.sql("select barrier from principal_barrier where principal_id = %s", b2_u)
    } == {"private"}

    m4_u = f"m4u_{tag}"
    c_a, c_b = f"conf_a_{tag}", f"conf_b_{tag}"
    ok(
        s.post("/v1/principals", json={"principal_id": m4_u, "display_name": "M4 User", "groups": [g_team]}),
        200,
    )
    ok(
        s.post(
            "/v1/auth/entra-sync",
            json={
                "principal_id": m4_u,
                "display_name": "M4 User",
                "external_oid": f"oid_m4_{tag}",
                "acg_groups": [g_team],
                "barrier": c_a,
                "sync_barrier": True,
                "token_iat": 1000,
            },
        ),
        200,
    )
    ok(
        s.post("/v1/entitlements/events", json={"principal_id": m4_u, "barrier": c_b, "op": "add_barrier"}),
        200,
    )
    conf_res = ok(
        s.post("/v1/barriers/conflicts", json={"actor": admin, "barrier_a": c_a, "barrier_b": c_b}),
        200,
    )
    assert m4_u in conf_res["conflicting_principals"]
    ok(
        s.post(
            "/v1/auth/entra-sync",
            json={
                "principal_id": m4_u,
                "display_name": "M4 User",
                "external_oid": f"oid_m4_{tag}",
                "acg_groups": [g_team],
                "barrier": c_a,
                "sync_barrier": True,
                "token_iat": 1001,
            },
        ),
        200,
    )

    from session_svc.spaces.epochs import settle_entitlements

    with pytest.raises(TypeError), cf.tx() as conn:
        settle_entitlements(conn, alice)

    ok(
        s.post(
            "/v1/agent-definitions",
            json={
                "role": "lead",
                "version": 0,
                "tools": [
                    "store1.*",
                    "docs.*",
                    "crm.*",
                    "actions.*",
                    "sandbox.*",
                    "artifacts.*",
                    "memory.*",
                    "history.*",
                    "room_files.*",
                    "skills.*",
                ],
                "description": "lead",
            },
        )
    )
    cit_room = cf.space(alice, name="Cit B4 Room", kind="private", members=[bob])
    pre_msg = ok(
        s.post(
            f"/v1/spaces/{cit_room}/messages",
            json={"author": alice, "kind": "chat", "body": {"text": "PRE-JOIN-CHAT-SECRET"}},
        ),
        200,
    )
    pre_mem = ok(
        s.post(f"/v1/spaces/{cit_room}/memories", json={"created_by": alice, "body": "PRE-JOIN-MEM-SECRET"}),
        200,
    )
    pre_grid = ok(
        s.post(
            f"/v1/spaces/{cit_room}/grids",
            json={
                "created_by": alice,
                "title": "Pre-join Grid",
                "questions": [{"title": "Q", "question": "Salary?", "answer_type": "text"}],
                "artifact_ids": [],
            },
        ),
        201,
    )
    t_cit = cf.task(cit_room, alice)
    cf.sql(
        """insert into read_log (task_id, root_task_id, label_id, server, object_ref, evidence)
           values (%s, %s, %s, 'memory', %s, %s::jsonb),
                  (%s, %s, %s, 'conclave', %s, %s::jsonb),
                  (%s, %s, %s, 'grids', %s, %s::jsonb)""",
        t_cit["task_id"],
        t_cit["task_id"],
        mp["p"].post("/v1/labels:intern", json={"all_of": [], "any_of": []}).json()["label_id"],
        pre_mem["memory_id"],
        json.dumps({"kind": "memory", "text": "PRE-JOIN-MEM-SECRET"}),
        t_cit["task_id"],
        t_cit["task_id"],
        mp["p"].post("/v1/labels:intern", json={"all_of": [], "any_of": []}).json()["label_id"],
        pre_msg["message_id"],
        json.dumps({"kind": "passage", "text": "PRE-JOIN-CHAT-SECRET", "from_space": cit_room}),
        t_cit["task_id"],
        t_cit["task_id"],
        mp["p"].post("/v1/labels:intern", json={"all_of": [], "any_of": []}).json()["label_id"],
        f"{pre_grid['grid_id']}#abcd1234",
        json.dumps({"kind": "passage", "text": "PRE-JOIN-GRID-SECRET"}),
    )
    ans_cit = ok(
        s.post(f"/v1/tasks/{t_cit['task_id']}/deliver", json={"body": {"text": "Clean summary"}}), 200
    )
    ok(s.post(f"/v1/spaces/{cit_room}/members", json={"principal_id": carol, "added_by": alice}), 200)
    ok(
        s.post(
            f"/v1/spaces/{cit_room}/promote",
            json={"actor": alice, "kind": "message", "item_id": ans_cit["message_id"]},
        ),
        200,
    )
    for srv_name, ref_val in (
        ("memory", pre_mem["memory_id"]),
        ("conclave", pre_msg["message_id"]),
        ("grids", f"{pre_grid['grid_id']}#abcd1234"),
    ):
        assert (
            s.get(
                "/v1/citations",
                params={
                    "server": srv_name,
                    "object_ref": ref_val,
                    "viewer": carol,
                    "message_id": ans_cit["message_id"],
                },
            ).status_code
            == 404
        )

    fork_room = cf.space(alice, name="Fork Quarantine", kind="private", members=[carol])
    pend_up = ok(
        _upload(s, fork_room, alice, name="pending.pdf", text="Pending scan", text_pending=True), 201
    )
    assert s.get(f"/v1/artifacts/{pend_up['artifact_id']}", params={"viewer": carol}).status_code == 404
    carol_msg = ok(
        s.post(
            f"/v1/spaces/{fork_room}/messages",
            json={"author": carol, "kind": "chat", "body": {"text": "Fork here"}},
        ),
        200,
    )
    forked = ok(
        s.post(
            f"/v1/spaces/{fork_room}/fork",
            json={"actor": carol, "up_to_message_id": carol_msg["message_id"], "name": "Carol Fork"},
        ),
        201,
    )
    forked_arts = cf.sql(
        "select artifact_id, name, classification_state from artifact where space_id = %s", forked["space_id"]
    )
    assert not any(a["name"] == "pending.pdf" for a in forked_arts)

    div_st = f"div_st_{tag}"
    ok(
        s.post(
            "/v1/divisions",
            json={
                "actor": admin,
                "division_id": div_st,
                "display_name": "Strict Div",
                "group_ids": [g_team],
                "label_mode": "strict",
            },
        ),
        200,
    )
    assert (
        s.post(
            "/v1/spaces",
            json={
                "kind": "private",
                "name": "Inh Strict",
                "created_by": alice,
                "division_id": div_st,
                "admission": [[g_team], [g_titan]],
            },
        ).status_code
        == 400
    )
    div_flex = f"div_fl_{tag}"
    ok(
        s.post(
            "/v1/divisions",
            json={
                "actor": admin,
                "division_id": div_flex,
                "display_name": "Flex Div",
                "group_ids": [g_team],
                "label_mode": "per_person",
            },
        ),
        200,
    )
    ok(
        s.post(
            "/v1/spaces",
            json={
                "kind": "private",
                "name": "Multi Flex",
                "created_by": alice,
                "division_id": div_flex,
                "admission": [[g_team], [g_titan]],
            },
        ),
        200,
    )
    assert (
        s.post(
            "/v1/divisions",
            json={
                "actor": admin,
                "division_id": div_flex,
                "display_name": "Flex Div",
                "group_ids": [g_team],
                "label_mode": "strict",
            },
        ).status_code
        == 409
    )

    ver_room = cf.space(alice, name="Subagent Verify Room", kind="private", members=[bob])
    ok(
        s.put(
            f"/v1/spaces/{ver_room}/verification-setting", json={"principal_id": alice, "mode": "required"}
        ),
        200,
    )
    t_root = cf.task(ver_room, alice)
    t_child = ok(
        s.post(
            "/v1/tasks",
            json={
                "space_id": ver_room,
                "requested_by": alice,
                "agent_role": "lead",
                "parent_task_id": t_root["task_id"],
            },
        ),
        200,
    )
    sub_art = ok(
        s.post(
            f"/v1/tasks/{t_child['task_id']}/artifacts",
            json={
                "name": "sub_note.md",
                "title": "Subagent Note",
                "render_mode": "markdown",
                "content": "# Clean subagent summary",
            },
        ),
        201,
    )
    sub_bin = ok(
        s.post(
            "/v1/artifacts",
            json={
                "space_id": ver_room,
                "task_id": t_child["task_id"],
                "epoch": 1,
                "label_ids": [],
                "uri": f"file:///tmp/sub_{tag}.xlsx",
                "kind": "xlsx",
                "name": "sub_model.xlsx",
                "size_bytes": 128,
            },
        ),
        200,
    )
    ok(
        s.post(f"/v1/tasks/{t_root['task_id']}/deliver", json={"body": {"text": "Unverified root answer"}}),
        200,
    )
    ok(s.post(f"/v1/spaces/{ver_room}/members", json={"principal_id": carol, "added_by": alice}), 200)
    assert (
        s.post(
            f"/v1/spaces/{ver_room}/promote",
            json={"actor": alice, "kind": "artifact", "item_id": sub_art["artifact_id"]},
        ).status_code
        == 409
    )
    assert (
        s.post(
            f"/v1/spaces/{ver_room}/promote",
            json={"actor": alice, "kind": "artifact", "item_id": sub_bin["artifact_id"]},
        ).status_code
        == 409
    )
    ok(s.put(f"/v1/spaces/{ver_room}/verification-setting", json={"principal_id": alice, "mode": "off"}), 200)
    ok(
        s.post(
            f"/v1/spaces/{ver_room}/promote",
            json={"actor": alice, "kind": "artifact", "item_id": sub_art["artifact_id"]},
        ),
        200,
    )
    assert (
        s.post(
            f"/v1/spaces/{ver_room}/promote",
            json={"actor": alice, "kind": "artifact", "item_id": sub_bin["artifact_id"]},
        ).status_code
        == 409
    )

    room_ac = cf.space(alice, name="N2 AC", kind="private", members=[carol])
    clean_doc = ok(
        s.post(
            f"/v1/spaces/{room_ac}/uploads",
            json={
                "uploaded_by": alice,
                "uri": f"file:///tmp/rev_{tag}.docx",
                "name": "rev.docx",
                "kind": "docx",
                "size_bytes": 100,
                "meta": {"raw_sha256": f"rev_sha_{tag}"},
                "chunks": [{"page": 1, "text": "Clean text"}],
            },
        ),
        201,
    )
    clean_cmt = ok(
        s.post(
            f"/v1/spaces/{room_ac}/artifacts/{clean_doc['artifact_id']}/comments",
            json={"author": alice, "body": "Please tighten section 1"},
        ),
        201,
    )
    assert (
        s.post(
            f"/v1/spaces/{room_ac}/artifacts/{clean_doc['artifact_id']}/reviews",
            json={
                "actor": alice,
                "comment_ids": [clean_cmt["comment_id"]],
                "instruction": f"Check Project {tc} terms",
                "blocks": [{"ref": "p1", "text": "Clean text"}],
            },
        ).status_code
        == 403
    )
    wf_ac = ok(
        s.post(
            "/v1/workflows",
            json={
                "actor": alice,
                "name": "AC Workflow",
                "scope": "space",
                "space_id": room_ac,
                "instructions": "Summarize room",
            },
        ),
        200,
    )
    assert (
        s.post(
            f"/v1/workflows/{wf_ac['workflow_id']}/run",
            json={"actor": alice, "input": f"Focus on Project {tc}"},
        ).status_code
        == 403
    )

    ok(
        s.post(
            "/v1/groups",
            json={"actor": admin, "group_id": f"n4_grp_{tag}", "display_name": "N4 Group"},
        ),
        200,
    )
    assert (
        s.post(
            "/v1/groups",
            json={"actor": carol, "group_id": f"n4_grp_{tag}", "display_name": "Carol Hijack"},
        ).status_code
        == 403
    )


def test_round2_audit_dlp_regex_uploads_broker_jwt_and_reupload(mp):
    """Covers Round 2 Part 2 findings N6, N7, N8, N9, N10, N11, N12 and Part 1 L3."""
    cf, s = mp["cf"], mp["s"]
    alice, bob, carol, admin = mp["alice"], mp["bob"], mp["carol"], mp["admin"]
    g_team, g_titan, tc, tag = mp["g_team"], mp["g_titan"], mp["titan_code"], mp["tag"]

    room_ab = cf.space(alice, name="R2 DLP AB", kind="private", members=[bob])
    room_ac = cf.space(alice, name="R2 DLP AC", kind="private", members=[carol])

    import time

    g_re = f"re_test_{tag}"
    try:
        ok(
            s.post(
                "/v1/groups",
                json={
                    "actor": admin,
                    "group_id": g_re,
                    "display_name": "Regex Test",
                    "dlp_patterns": [
                        r"(?:PROJECT\s+)?TITAN",
                        r"(?:\d{4}[- ]?){3}\d{4}",
                        r"Project\s*[-–:]?\s*Titan",
                        r"Project.*Zzzz.*merger",
                        r"a*a*a*a*a*b",
                        r"(?:aa|a)*b",
                        r"(?:a+)?(?:a+)?(?:a+)?(?:a+)?(?:a+)?b",
                        r"(?:foo|fo[o]){40}x",
                    ],
                },
            ),
            200,
        )
        t0 = time.monotonic()
        big_msg = ("Project " + "q" * 200 + " Zzzz " + "a" * 200 + " ") * 40
        assert (
            s.post(
                f"/v1/spaces/{room_ac}/messages",
                json={"author": alice, "kind": "chat", "body": {"text": big_msg}},
            ).status_code
            == 200
        )
        assert time.monotonic() - t0 < 2.0
        for bad_pat in (r"(a+)\1", r"(?=foo)foo", r"[unclosed"):
            assert (
                s.post(
                    "/v1/groups",
                    json={
                        "actor": admin,
                        "group_id": g_re,
                        "display_name": "Regex Bad",
                        "dlp_patterns": [bad_pat],
                    },
                ).status_code
                == 400
            )
    finally:
        ok(
            s.post(
                "/v1/groups",
                json={"actor": admin, "group_id": g_re, "display_name": "Regex Test", "dlp_patterns": []},
            ),
            200,
        )

    g_intl = f"intl_{tag}"
    ok(
        s.post(
            "/v1/groups",
            json={
                "actor": admin,
                "group_id": g_intl,
                "display_name": "Intl Deal",
                "dlp_patterns": [r"Проект\s+Титан", r"Σίγμα", r"Deal–Seven"],
            },
        ),
        200,
    )
    ok(s.post("/v1/entitlements/events", json={"principal_id": alice, "group_id": g_intl, "op": "add"}), 200)
    try:
        for exact_txt in ("Проект Титан", "Σίγμα", "Deal–Seven"):
            assert (
                s.post(
                    f"/v1/spaces/{room_ac}/messages",
                    json={"author": alice, "kind": "chat", "body": {"text": exact_txt}},
                ).status_code
                == 403
            )
        for evade_txt in (
            f"Pr\ufe0foject {tc}",
            f"Pr\u034foject {tc}",
            f"Pr\u3164oject {tc}",
            f"Pr\U000e0100oject {tc}",
            f"Pr\u180boject {tc}",
            f"P\u0301roject {tc}",
        ):
            assert (
                s.post(
                    f"/v1/spaces/{room_ac}/messages",
                    json={"author": alice, "kind": "chat", "body": {"text": evade_txt}},
                ).status_code
                == 403
            )
    finally:
        ok(
            s.post(
                "/v1/groups",
                json={"actor": admin, "group_id": g_intl, "display_name": "Intl Deal", "dlp_patterns": []},
            ),
            200,
        )

    assert (
        s.post(
            f"/v1/spaces/{room_ac}/messages",
            json={"author": alice, "kind": "chat", "body": {"text": "Clean", f"Project {tc}": "v"}},
        ).status_code
        == 403
    )
    deep: dict = {"leaf": f"Project {tc}"}
    for _ in range(18):
        deep = {"nest": deep}
    assert (
        s.post(
            f"/v1/spaces/{room_ac}/messages",
            json={"author": alice, "kind": "chat", "body": {"text": "hi", "d": deep}},
        ).status_code
        == 400
    )

    img_only = ok(
        s.post(
            f"/v1/spaces/{room_ac}/uploads",
            json={
                "uploaded_by": alice,
                "uri": f"file:///tmp/scan_{tag}.docx",
                "name": "scan_only.docx",
                "kind": "docx",
                "size_bytes": 500,
                "meta": {"raw_sha256": f"scan_sha_{tag}", "no_text": True},
                "chunks": [],
            },
        ),
        201,
    )
    assert s.get(f"/v1/artifacts/{img_only['artifact_id']}", params={"viewer": carol}).status_code == 404
    ready_up = ok(_upload(s, room_ac, alice, name="alice_ready.pdf", text="Clean file"), 201)
    assert (
        s.post(
            f"/v1/spaces/{room_ac}/uploads/{ready_up['artifact_id']}/read-again",
            json={"viewer": carol},
        ).status_code
        == 403
    )

    strict_div = ok(
        s.post(
            "/v1/spaces",
            json={
                "kind": "division",
                "name": "Strict BG Div",
                "created_by": alice,
                "members": [bob],
                "admission": [[g_team], [g_titan]],
                "label_mode": "strict",
            },
        ),
        200,
    )["space_id"]
    bg_up = ok(_upload(s, strict_div, alice, name="bg_div.pdf", text="", text_pending=True), 201)
    claim = None
    for _ in range(20):
        claimed = ok(s.post("/v1/file-text/claim", json={}), 200)["file"]
        if not claimed:
            break
        if claimed["artifact_id"] == bg_up["artifact_id"]:
            claim = claimed["claim"]
            break
        ok(
            s.post(
                f"/v1/file-text/{claimed['artifact_id']}/fail",
                json={"claim": claimed["claim"], "error": "skip", "retry": True},
            ),
            200,
        )
    assert claim is not None
    ok(
        s.post(
            f"/v1/file-text/{bg_up['artifact_id']}/sections",
            json={
                "claim": claim,
                "from_ord": 0,
                "pages_read": 1,
                "sections": [{"page": 1, "heading": "H", "text": "Clean division text"}],
            },
        ),
        200,
    )
    ok(
        s.post(
            f"/v1/file-text/{bg_up['artifact_id']}/finish", json={"claim": claim, "page_count": 1, "meta": {}}
        ),
        200,
    )
    assert (
        cf.sql("select classification_state from artifact where artifact_id = %s", bg_up["artifact_id"])[0][
            "classification_state"
        ]
        == "ready"
    )
    assert s.get(f"/v1/artifacts/{bg_up['artifact_id']}", params={"viewer": bob}).status_code == 200

    assert (
        s.post(
            "/v1/connectors",
            json={
                "actor": admin,
                "server_id": f"bjwt_{tag}",
                "display_name": "Unclassified Broker JWT",
                "url": "https://bjwt.example/mcp",
                "auth_type": "broker_jwt",
            },
        ).status_code
        == 400
    )

    n12_sha = f"n12_sha_{tag}"
    ok(
        _upload(
            s,
            room_ab,
            bob,
            name="bob_titan.pdf",
            text="Neutral text no keywords",
            label_groups=[g_titan],
            sha=n12_sha,
        ),
        201,
    )
    ok(
        s.post("/v1/entitlements/events", json={"principal_id": bob, "group_id": g_titan, "op": "remove"}),
        200,
    )
    try:
        room_bc = cf.space(bob, name="N12 BC", kind="private", members=[carol])
        assert (
            _upload(
                s, room_bc, bob, name="reup.pdf", text="Neutral text no keywords", sha=n12_sha
            ).status_code
            == 403
        )
    finally:
        ok(
            s.post("/v1/entitlements/events", json={"principal_id": bob, "group_id": g_titan, "op": "add"}),
            200,
        )


def test_round3_audit_part1_barriers_citations_verification_promote_and_rooms(mp):
    """Covers Round 3 Part 1 findings H1, H2, H3, M-a, M-c, L-a, L-b, L-c, L-d."""
    cf, s = mp["cf"], mp["s"]
    alice, bob, carol, admin = mp["alice"], mp["bob"], mp["carol"], mp["admin"]
    g_team, g_titan, tc, tag = mp["g_team"], mp["g_titan"], mp["titan_code"], mp["tag"]

    p_move = f"r3_move_{tag}"
    p_conflict = f"r3_conf_{tag}"
    p_rev = f"r3_rev_{tag}"
    deal_man = f"deal_man_{tag}"
    ok(
        s.post(
            "/v1/principals",
            json={
                "principal_id": p_move,
                "display_name": "Mover",
                "email": f"{p_move}@t.local",
                "groups": [g_team],
                "barriers": ["public", deal_man],
            },
        ),
        200,
    )
    ok(
        s.post(
            "/v1/principals",
            json={
                "principal_id": p_conflict,
                "display_name": "Conflicter",
                "email": f"{p_conflict}@t.local",
                "groups": [g_team],
            },
        ),
        200,
    )
    ok(
        s.post(
            "/v1/principals",
            json={
                "principal_id": p_rev,
                "display_name": "Revokee",
                "email": f"{p_rev}@t.local",
                "groups": [g_team, g_titan],
            },
        ),
        200,
    )
    ok(
        s.post(
            "/v1/entitlements/reconcile",
            json={
                "principals": [
                    {
                        "principal_id": p_move,
                        "display_name": "Mover",
                        "groups": [g_team],
                        "barriers": ["public"],
                    }
                ]
            },
        ),
        200,
    )
    ok(
        s.post(
            "/v1/auth/entra-sync",
            json={
                "principal_id": p_move,
                "display_name": "Mover",
                "external_oid": f"oid_{p_move}",
                "acg_groups": [g_team],
                "barrier": "public",
                "sync_barrier": True,
                "token_iat": 100,
            },
        ),
        200,
    )
    ok(
        s.post(
            "/v1/auth/entra-sync",
            json={
                "principal_id": p_move,
                "display_name": "Mover",
                "external_oid": f"oid_{p_move}",
                "acg_groups": [g_team],
                "barrier": "private",
                "sync_barrier": True,
                "token_iat": 200,
            },
        ),
        200,
    )
    move_bars = {
        r["barrier"] for r in cf.sql("select barrier from principal_barrier where principal_id = %s", p_move)
    }
    assert "private" in move_bars and deal_man in move_bars and "public" not in move_bars
    ok(
        s.post(
            "/v1/entitlements/reconcile",
            json={
                "principals": [
                    {
                        "principal_id": p_move,
                        "display_name": "Mover",
                        "groups": [g_team],
                        "barriers": ["public"],
                    }
                ]
            },
        ),
        200,
    )
    move_bars2 = {
        r["barrier"] for r in cf.sql("select barrier from principal_barrier where principal_id = %s", p_move)
    }
    assert "public" in move_bars2 and deal_man in move_bars2 and "private" not in move_bars2
    ok(
        s.post(
            "/v1/entitlements/events",
            json={"principal_id": p_conflict, "op": "add_barrier", "barrier": "private"},
        ),
        200,
    )
    rec = ok(
        s.post(
            "/v1/entitlements/reconcile",
            json={
                "principals": [
                    {
                        "principal_id": p_conflict,
                        "display_name": "Conflicter",
                        "groups": [g_team],
                        "barriers": ["public"],
                    },
                    {"principal_id": p_rev, "display_name": "Revokee", "groups": [g_team]},
                ]
            },
        ),
        200,
    )
    assert any(e["principal_id"] == p_conflict and e["status"] == 409 for e in rec["errors"])
    rev_groups = {
        r["group_id"] for r in cf.sql("select group_id from principal_group where principal_id = %s", p_rev)
    }
    assert g_titan not in rev_groups

    pub_lid = ok(mp["p"].post("/v1/labels:intern", json={"all_of": [], "any_of": []}), 200)["label_id"]
    room_cit = cf.space(alice, name="R3 Cit Verify", kind="private", members=[])
    grd_cit = ok(
        s.post(
            f"/v1/spaces/{room_cit}/grids",
            json={
                "created_by": alice,
                "title": "R3 Grid Citations",
                "questions": [{"title": "Q1", "question": "Val?", "answer_type": "text"}],
                "artifact_ids": [],
            },
        ),
        201,
    )
    t_cit = cf.task(room_cit, alice)
    cf.sql(
        """insert into read_log (task_id, root_task_id, label_id, server, object_ref, evidence)
           values (%s, %s, %s, 'sandbox', %s, %s::jsonb)""",
        t_cit["task_id"],
        t_cit["task_id"],
        pub_lid,
        f"cell_r3_{tag}",
        json.dumps({"code": "print(secret)", "stdout": "SECRET_SALARY=999k"}),
    )
    cf.sql(
        """insert into read_log (task_id, root_task_id, label_id, server, object_ref, evidence)
           values (%s, %s, %s, 'grids', %s, %s::jsonb)""",
        t_cit["task_id"],
        t_cit["task_id"],
        pub_lid,
        grd_cit["grid_id"],
        json.dumps({"title": "Removed Row Grid", "text": "REMOVED_ROW_SECRET_VAL"}),
    )
    ans = ok(
        s.post(
            f"/v1/tasks/{t_cit['task_id']}/deliver",
            json={"body": {"text": "Summary answer with figure 42."}},
        ),
        200,
    )
    chk_id = f"chk_r3_{tag}"
    from session_svc.verification.checks.settings import text_digest

    cf.sql(
        """insert into content_check (check_id, subject_kind, subject_id, space_id, epoch, root_task_id,
                                      label_ids, content_sha256, requested_by, status, claims_total, claims_passed, current, finished_at)
           values (%s, 'message', %s, %s, 1, %s, '{}', %s, %s, 'done', 1, 1, true, now())""",
        chk_id,
        ans["message_id"],
        room_cit,
        t_cit["task_id"],
        text_digest("Summary answer with figure 42."),
        alice,
    )
    cf.sql(
        """insert into content_claim (check_id, n, start_at, end_at, kind, text, context, verdict, method, evidence, calculations, note)
           values (%s, 1, 0, 30, 'fact', 'Summary answer with figure 42.', 'Summary', 'supported', 'agent',
                   %s::jsonb, %s::jsonb, 'Quoted from secret_salary.pdf')""",
        chk_id,
        json.dumps([{"quote": "SECRET_SALARY=999k", "artifact_id": "art_unpromoted", "page": 1}]),
        json.dumps([{"expr": "40 + 2 = 42"}]),
    )
    ok(s.post(f"/v1/spaces/{room_cit}/members", json={"principal_id": carol, "added_by": alice}), 200)
    ok(
        s.post(
            f"/v1/spaces/{room_cit}/promote",
            json={"actor": alice, "kind": "message", "item_id": ans["message_id"]},
        ),
        200,
    )
    ok(
        s.post(
            f"/v1/spaces/{room_cit}/promote",
            json={"actor": alice, "kind": "grid", "item_id": grd_cit["grid_id"]},
        ),
        200,
    )

    assert (
        s.get(
            "/v1/citations",
            params={
                "viewer": alice,
                "message_id": ans["message_id"],
                "server": "sandbox",
                "object_ref": f"cell_r3_{tag}",
            },
        ).status_code
        == 200
    )
    assert (
        s.get(
            "/v1/citations",
            params={
                "viewer": carol,
                "message_id": ans["message_id"],
                "server": "sandbox",
                "object_ref": f"cell_r3_{tag}",
            },
        ).status_code
        == 404
    )
    assert (
        s.get(
            "/v1/citations",
            params={
                "viewer": alice,
                "message_id": ans["message_id"],
                "server": "grids",
                "object_ref": grd_cit["grid_id"],
            },
        ).status_code
        == 200
    )
    assert (
        s.get(
            "/v1/citations",
            params={
                "viewer": carol,
                "message_id": ans["message_id"],
                "server": "grids",
                "object_ref": grd_cit["grid_id"],
            },
        ).status_code
        == 404
    )

    v_alice = ok(s.get(f"/v1/messages/{ans['message_id']}/verification", params={"viewer": alice}), 200)
    v_carol = ok(s.get(f"/v1/messages/{ans['message_id']}/verification", params={"viewer": carol}), 200)
    assert len(v_alice["claims"][0]["evidence"]) == 1 and "SECRET_SALARY" in json.dumps(v_alice["claims"])
    assert v_carol["claims"][0]["evidence"] == []
    assert v_carol["claims"][0]["calculations"] == []
    assert v_carol["claims"][0]["note"] == ""
    assert "SECRET_SALARY" not in json.dumps(v_carol)
    assert "art_unpromoted" not in json.dumps(v_carol)

    room_vf = cf.space(alice, name="R3 VFloor", kind="private", members=[])
    t_vf = cf.task(room_vf, alice)
    art_vf = ok(
        s.post(
            f"/v1/tasks/{t_vf['task_id']}/artifacts",
            json={
                "render_mode": "markdown",
                "title": "Unverified Memo",
                "name": "unverified.md",
                "content": "Agent memo without delivered verified answer.",
            },
        ),
        201,
    )
    ok(s.put(f"/v1/spaces/{room_vf}/verification-setting", json={"principal_id": alice, "mode": "off"}), 200)
    ok(s.post(f"/v1/spaces/{room_vf}/members", json={"principal_id": carol, "added_by": alice}), 200)
    orig_floor = cf.sql("select verification_floor from platform_config order by version desc limit 1")[0][
        "verification_floor"
    ]
    try:
        cf.sql("update platform_config set verification_floor = 'required'")
        assert (
            s.post(
                f"/v1/spaces/{room_vf}/promote",
                json={"actor": alice, "kind": "artifact", "item_id": art_vf["artifact_id"]},
            ).status_code
            == 409
        )
    finally:
        cf.sql("update platform_config set verification_floor = %s", orig_floor)

    div_id = f"r3_div_{tag}"
    ok(
        s.post(
            "/v1/divisions",
            json={
                "actor": admin,
                "division_id": div_id,
                "display_name": "R3 Div",
                "label_mode": "per_person",
            },
        ),
        200,
    )
    multi_rm = ok(
        s.post(
            "/v1/spaces",
            json={
                "kind": "private",
                "name": "Multi Alt Closed",
                "created_by": alice,
                "members": [bob],
                "division_id": div_id,
                "admission": [[g_team], [g_titan]],
            },
        ),
        200,
    )["space_id"]
    ok(s.post(f"/v1/spaces/{multi_rm}/close", json={"actor": alice, "reason": "done"}), 200)
    ok(s.patch(f"/v1/divisions/{div_id}", json={"actor": admin, "label_mode": "strict"}), 200)
    assert s.post(f"/v1/spaces/{multi_rm}/reopen", json={"actor": alice}).status_code == 409
    div_after = ok(
        s.post(
            "/v1/divisions", json={"actor": admin, "division_id": div_id, "display_name": "R3 Div Renamed"}
        ),
        200,
    )
    assert div_after["label_mode"] == "strict"
    p_divmgr = f"r3_divmgr_{tag}"
    ok(
        s.post(
            "/v1/principals",
            json={
                "principal_id": p_divmgr,
                "display_name": "DivMgr",
                "email": f"{p_divmgr}@t.local",
                "groups": [g_team],
            },
        ),
        200,
    )
    cf.role(p_divmgr, "platform_admin")
    assert (
        s.post(
            "/v1/divisions",
            json={
                "actor": p_divmgr,
                "division_id": div_id,
                "display_name": "Try Relax",
                "label_mode": "per_person",
            },
        ).status_code
        == 403
    )

    room_ac = cf.space(alice, name="R3 FlagNote AC", kind="private", members=[carol])
    assert (
        s.post(
            f"/v1/spaces/{room_ac}/grids",
            json={
                "created_by": alice,
                "title": "Clean Grid",
                "questions": [
                    {
                        "title": "Q1",
                        "question": "Check?",
                        "answer_type": "text",
                        "flag_rule": {"when": "contains", "value": "yes", "note": f"Project {tc} secret"},
                    }
                ],
                "artifact_ids": [],
            },
        ).status_code
        == 403
    )
    assert (
        s.post(
            "/v1/question-sets",
            json={
                "actor": alice,
                "space_id": room_ac,
                "name": "Clean QSet",
                "questions": [
                    {
                        "title": "Q1",
                        "question": "Check?",
                        "answer_type": "text",
                        "flag_rule": {"when": "contains", "value": "yes", "note": f"Project {tc} secret"},
                    }
                ],
            },
        ).status_code
        == 403
    )


def test_round3_audit_part2_propagation_hash_dlp_agent_and_sheets(mp):
    """Covers Round 3 Part 2 findings R3-1, R3-3, R3-5, R3-6, R3-8, R3-9, R3-10."""
    cf, s = mp["cf"], mp["s"]
    alice, bob, carol, admin = mp["alice"], mp["bob"], mp["carol"], mp["admin"]
    g_team, g_titan, tc, tag = mp["g_team"], mp["g_titan"], mp["titan_code"], mp["tag"]

    def _claim_specific(artifact_id: str) -> str:
        for _ in range(30):
            claimed = ok(s.post("/v1/file-text/claim", json={}), 200)["file"]
            assert claimed is not None, f"artifact {artifact_id} never claimed"
            if claimed["artifact_id"] == artifact_id:
                return claimed["claim"]
            ok(
                s.post(
                    f"/v1/file-text/{claimed['artifact_id']}/fail",
                    json={"claim": claimed["claim"], "error": "skip", "retry": True},
                ),
                200,
            )
        raise AssertionError(f"could not claim {artifact_id}")

    dave = f"r3_dave_{tag}"
    ok(
        s.post(
            "/v1/principals",
            json={
                "principal_id": dave,
                "display_name": "Dave",
                "email": f"{dave}@t.local",
                "groups": [g_team],
            },
        ),
        200,
    )
    room_dc = cf.space(dave, name="R3 Public DC", kind="private", members=[carol])
    public_text = f"Quarterly public market commentary {tag} with sufficient length beyond sixty four characters for stable hashing."
    dave_up = ok(_upload(s, room_dc, dave, name="press_release.pdf", text=public_text), 201)
    assert s.get(f"/v1/artifacts/{dave_up['artifact_id']}", params={"viewer": carol}).status_code == 200
    room_titan = ok(
        s.post(
            "/v1/spaces",
            json={
                "kind": "private",
                "name": "R3 Titan Gated",
                "created_by": alice,
                "members": [bob],
                "admission": [[g_titan]],
            },
        ),
        200,
    )["space_id"]
    ok(_upload(s, room_titan, alice, name="press_copy_titan.pdf", text=public_text), 201)
    room_alice_solo = cf.space(alice, name="R3 Alice Solo", kind="private", members=[])
    bg_a = ok(_upload(s, room_alice_solo, alice, name="press_bg.pdf", text="", text_pending=True), 201)
    cl_a = _claim_specific(bg_a["artifact_id"])
    ok(
        s.post(
            f"/v1/file-text/{bg_a['artifact_id']}/sections",
            json={
                "claim": cl_a,
                "from_ord": 0,
                "pages_read": 1,
                "sections": [{"page": 1, "heading": "Page 1", "text": public_text}],
            },
        ),
        200,
    )
    ok(
        s.post(
            f"/v1/file-text/{bg_a['artifact_id']}/finish", json={"claim": cl_a, "page_count": 1, "meta": {}}
        ),
        200,
    )
    dave_labels = cf.sql("select label_ids from artifact where artifact_id = %s", dave_up["artifact_id"])[0][
        "label_ids"
    ]
    assert dave_labels == []
    assert s.get(f"/v1/artifacts/{dave_up['artifact_id']}", params={"viewer": carol}).status_code == 200

    room_ab = cf.space(alice, name="R3 Hash AB", kind="private", members=[bob])
    room_ac = cf.space(alice, name="R3 Hash AC", kind="private", members=[carol])
    sec1 = {
        "page": 1,
        "heading": f"Section Alpha {tag}",
        "text": "First section neutral financial commentary without any codenames present.",
    }
    sec2 = {
        "page": 2,
        "heading": f"Section Beta {tag}",
        "text": "Second section neutral operating commentary without any codenames present.",
    }
    up_inline = ok(
        s.post(
            f"/v1/spaces/{room_ab}/uploads",
            json={
                "uploaded_by": alice,
                "uri": f"file:///tmp/r3_two_sec_in_{tag}.pdf",
                "name": "two_sec_in.pdf",
                "kind": "pdf",
                "size_bytes": 2048,
                "label_groups": [g_titan],
                "meta": {"raw_sha256": f"r3_two_in_{tag}"},
                "chunks": [sec1, sec2],
            },
        ),
        201,
    )
    up_bg = ok(_upload(s, room_ac, alice, name="two_sec_bg.pdf", text="", text_pending=True), 201)
    cl_bg = _claim_specific(up_bg["artifact_id"])
    ok(
        s.post(
            f"/v1/file-text/{up_bg['artifact_id']}/sections",
            json={"claim": cl_bg, "from_ord": 0, "pages_read": 2, "sections": [sec1, sec2]},
        ),
        200,
    )
    ok(
        s.post(
            f"/v1/file-text/{up_bg['artifact_id']}/finish", json={"claim": cl_bg, "page_count": 2, "meta": {}}
        ),
        200,
    )
    h_in = cf.sql("select text_sha256 from artifact where artifact_id = %s", up_inline["artifact_id"])[0][
        "text_sha256"
    ]
    bg_row = cf.sql(
        "select text_sha256, classification_state, label_ids from artifact where artifact_id = %s",
        up_bg["artifact_id"],
    )[0]
    assert h_in and bg_row["text_sha256"] == h_in
    assert bg_row["classification_state"] == "failed" and len(bg_row["label_ids"]) >= 1
    assert s.get(f"/v1/artifacts/{up_bg['artifact_id']}", params={"viewer": carol}).status_code == 404

    g_r35 = f"r35_ev_{tag}"
    ok(
        s.post(
            "/v1/groups",
            json={
                "actor": admin,
                "group_id": g_r35,
                "display_name": "R35 Evade",
                "dlp_patterns": [r"Титан", r"йод", r"Deal–Seven", r"Code\s*[:–-]?\s*Nine"],
            },
        ),
        200,
    )
    ok(s.post("/v1/entitlements/events", json={"principal_id": alice, "group_id": g_r35, "op": "add"}), 200)
    try:
        for ev in (
            f"Project\x0b{tc}",
            f"Project\x0c{tc}",
            f"Project\x85{tc}",
            f"Project\u3164{tc}",
            f"Project\u2800{tc}",
            "Титaн",
            "и\u200d\u0306од",
            "Deal-Seven",
            "Code - Nine",
        ):
            assert (
                s.post(
                    f"/v1/spaces/{room_ac}/messages",
                    json={"author": alice, "kind": "chat", "body": {"text": ev}},
                ).status_code
                == 403
            ), f"expected 403 for evasion payload {ev!r}"
    finally:
        ok(
            s.post(
                "/v1/groups",
                json={"actor": admin, "group_id": g_r35, "display_name": "R35 Evade", "dlp_patterns": []},
            ),
            200,
        )

    g_fresh = f"r36_fresh_{tag}"
    fresh_kw = f"FRESHR36KW{tag.upper()}"
    ok(
        s.post(
            "/v1/groups",
            json={
                "actor": admin,
                "group_id": g_fresh,
                "display_name": "Fresh R36",
                "dlp_patterns": [fresh_kw],
            },
        ),
        200,
    )
    ok(s.post("/v1/entitlements/events", json={"principal_id": alice, "group_id": g_fresh, "op": "add"}), 200)
    ok(s.post("/v1/entitlements/events", json={"principal_id": bob, "group_id": g_fresh, "op": "add"}), 200)
    try:
        role_r36 = f"r36_agent_{tag}"
        ok(
            s.post(
                "/v1/agent-definitions",
                json={
                    "role": role_r36,
                    "version": 1,
                    "description": "R36 Agent",
                    "tools": ["artifacts.*", "diagrams.*", "scenarios.*"],
                },
            ),
            200,
        )
        room_fresh = cf.space(alice, name="R36 Fresh Room", kind="private", members=[bob])
        t_fresh = cf.task(room_fresh, alice, role=role_r36)
        ok(
            s.post(
                f"/v1/tasks/{t_fresh['task_id']}/diagrams",
                json={
                    "title": f"Diag {fresh_kw}",
                    "nodes": [{"id": "n1", "label": f"Box {fresh_kw}"}],
                },
            ),
            201,
        )
        g_fresh2 = f"r36_fresh2_{tag}"
        fresh_kw2 = f"FRESHR36SCEN{tag.upper()}"
        ok(
            s.post(
                "/v1/groups",
                json={
                    "actor": admin,
                    "group_id": g_fresh2,
                    "display_name": "Fresh R36 2",
                    "dlp_patterns": [fresh_kw2],
                },
            ),
            200,
        )
        ok(
            s.post(
                "/v1/entitlements/events", json={"principal_id": alice, "group_id": g_fresh2, "op": "add"}
            ),
            200,
        )
        ok(
            s.post("/v1/entitlements/events", json={"principal_id": bob, "group_id": g_fresh2, "op": "add"}),
            200,
        )
        t_fresh2 = cf.task(room_fresh, alice, role=role_r36)
        ok(
            s.post(
                f"/v1/tasks/{t_fresh2['task_id']}/scenarios",
                json={
                    "title": f"Scen {fresh_kw2}",
                    "document": {
                        "title": f"Model {fresh_kw2}",
                        "description": f"Calc for {fresh_kw2}",
                        "inputs": [
                            {
                                "name": "x_val",
                                "label": "X",
                                "type": "currency",
                                "unit": "$m",
                                "default": 10,
                                "min": 1,
                                "max": 100,
                            }
                        ],
                        "formulas": [
                            {
                                "name": "y_val",
                                "label": "Y",
                                "formula": "x_val * 2",
                                "format": "currency",
                                "unit": "$m",
                            }
                        ],
                        "outputs": [
                            {
                                "name": "y_val",
                                "label": "Y",
                                "format": "currency",
                                "unit": "$m",
                                "headline": True,
                            }
                        ],
                    },
                },
            ),
            201,
        )
        g_fresh3 = f"r36_fresh3_{tag}"
        fresh_kw3 = f"FRESHR36ART{tag.upper()}"
        ok(
            s.post(
                "/v1/groups",
                json={
                    "actor": admin,
                    "group_id": g_fresh3,
                    "display_name": "Fresh R36 3",
                    "dlp_patterns": [fresh_kw3],
                },
            ),
            200,
        )
        ok(
            s.post(
                "/v1/entitlements/events", json={"principal_id": alice, "group_id": g_fresh3, "op": "add"}
            ),
            200,
        )
        ok(
            s.post("/v1/entitlements/events", json={"principal_id": bob, "group_id": g_fresh3, "op": "add"}),
            200,
        )
        t_fresh3 = cf.task(room_fresh, alice, role=role_r36)
        ok(
            s.post(
                f"/v1/tasks/{t_fresh3['task_id']}/artifacts",
                json={
                    "render_mode": "markdown",
                    "title": f"Doc {fresh_kw3}",
                    "name": "doc_fresh.md",
                    "content": f"Body referencing {fresh_kw3}",
                },
            ),
            201,
        )
    finally:
        for gid in (g_fresh, f"r36_fresh2_{tag}", f"r36_fresh3_{tag}"):
            s.post(
                "/v1/groups", json={"actor": admin, "group_id": gid, "display_name": gid, "dlp_patterns": []}
            )

    r38_up = ok(_upload(s, room_ac, alice, name="r38_ready.pdf", text="Clean text already ready"), 201)
    ok(
        s.post(f"/v1/spaces/{room_ac}/uploads/{r38_up['artifact_id']}/read-again", json={"viewer": alice}),
        200,
    )
    _claim_specific(r38_up["artifact_id"])
    cf.sql(
        "update file_text set attempts = 3, claimed_at = now() - interval '10 minutes' where artifact_id = %s",
        r38_up["artifact_id"],
    )
    ok(s.post("/v1/file-text/claim", json={}), 200)
    assert (
        cf.sql("select classification_state from artifact where artifact_id = %s", r38_up["artifact_id"])[0][
            "classification_state"
        ]
        == "ready"
    )
    assert s.get(f"/v1/artifacts/{r38_up['artifact_id']}", params={"viewer": carol}).status_code == 200

    div_r39 = f"r39_div_{tag}"
    ok(
        s.post(
            "/v1/divisions",
            json={
                "actor": admin,
                "division_id": div_r39,
                "display_name": "R39 Div",
                "group_ids": [g_team, g_titan],
            },
        ),
        200,
    )
    ok(
        s.post(
            f"/v1/divisions/{div_r39}/spaces",
            json={
                "actor": admin,
                "name": f"Project {tc} Division",
                "admission": [[g_titan]],
            },
        ),
        200,
    )
    assert (
        s.post(
            f"/v1/divisions/{div_r39}/spaces",
            json={
                "actor": admin,
                "name": f"Project {tc} Public Div",
                "admission": [[g_team]],
            },
        ).status_code
        == 403
    )

    assert (
        s.post(
            f"/v1/spaces/{room_ac}/uploads",
            json={
                "uploaded_by": alice,
                "uri": f"file:///tmp/empty_sheet_{tag}.xlsx",
                "name": "clean_book.xlsx",
                "kind": "xlsx",
                "size_bytes": 512,
                "meta": {"raw_sha256": f"sheet_sha_{tag}", "sheets": ["Summary", f"Project {tc}"]},
                "chunks": [],
            },
        ).status_code
        == 403
    )
    bg_sh = ok(_upload(s, room_ac, alice, name="clean_bg.xlsx", text="", text_pending=True), 201)
    cl_sh = _claim_specific(bg_sh["artifact_id"])
    ok(
        s.post(
            f"/v1/file-text/{bg_sh['artifact_id']}/sections",
            json={
                "claim": cl_sh,
                "from_ord": 0,
                "pages_read": 1,
                "sections": [{"page": 1, "heading": "Summary", "text": "1, 2, 3"}],
            },
        ),
        200,
    )
    ok(
        s.post(
            f"/v1/file-text/{bg_sh['artifact_id']}/finish",
            json={"claim": cl_sh, "page_count": 1, "meta": {"sheets": ["Summary", f"Project {tc}"]}},
        ),
        200,
    )
    assert (
        cf.sql("select classification_state from artifact where artifact_id = %s", bg_sh["artifact_id"])[0][
            "classification_state"
        ]
        == "failed"
    )
    assert s.get(f"/v1/artifacts/{bg_sh['artifact_id']}", params={"viewer": carol}).status_code == 404


def test_round4_audit_barriers_reports_reconcile_re2_and_propagation(mp):
    """Covers Round 4 Part 1 (N1–N6) and Part 2 (N1–N5, N8, N11)."""
    cf, s = mp["cf"], mp["s"]
    alice, bob, carol, admin = mp["alice"], mp["bob"], mp["carol"], mp["admin"]
    g_team, g_titan, tc, tag = mp["g_team"], mp["g_titan"], mp["titan_code"], mp["tag"]

    def _claim_specific(artifact_id: str) -> str:
        for _ in range(40):
            claimed = ok(s.post("/v1/file-text/claim", json={}), 200)["file"]
            assert claimed is not None, f"artifact {artifact_id} never claimed"
            if claimed["artifact_id"] == artifact_id:
                return claimed["claim"]
            ok(
                s.post(
                    f"/v1/file-text/{claimed['artifact_id']}/fail",
                    json={"claim": claimed["claim"], "error": "skip", "retry": True},
                ),
                200,
            )
        raise AssertionError(f"could not claim {artifact_id}")

    dx, dy = f"r4_dx_{tag}", f"r4_dy_{tag}"
    ok(s.post("/v1/barriers/conflicts", json={"actor": admin, "barrier_a": dx, "barrier_b": dy}), 200)
    pat = f"r4_pat_{tag}"
    ok(s.post("/v1/principals", json={"principal_id": pat, "display_name": "Pat", "groups": [g_team]}), 200)
    ok(
        s.post(
            "/v1/entitlements/reconcile",
            json={
                "principals": [
                    {"principal_id": pat, "display_name": "Pat", "groups": [g_team], "barriers": [dx]}
                ]
            },
        ),
        200,
    )
    assert (
        s.post(
            "/v1/auth/entra-sync",
            json={
                "principal_id": pat,
                "display_name": "Pat",
                "external_oid": f"oid_{pat}",
                "acg_groups": [g_team],
                "barrier": dy,
                "sync_barrier": True,
                "token_iat": 100,
            },
        ).status_code
        == 409
    )
    assert set(ok(s.get(f"/v1/principals/{pat}"), 200)["barriers"]) == {dx}
    pat2 = f"r4_pat2_{tag}"
    ok(
        s.post(
            "/v1/auth/entra-sync",
            json={
                "principal_id": pat2,
                "display_name": "Pat2",
                "external_oid": f"oid_{pat2}",
                "acg_groups": [g_team],
                "barrier": dx,
                "sync_barrier": True,
                "token_iat": 100,
            },
        ),
        200,
    )
    rec_dx = ok(
        s.post(
            "/v1/entitlements/reconcile",
            json={
                "principals": [
                    {"principal_id": pat2, "display_name": "Pat2", "groups": [g_team], "barriers": [dy]}
                ]
            },
        ),
        200,
    )
    assert any(e["principal_id"] == pat2 and e["status"] == 409 for e in rec_dx["errors"])
    assert set(ok(s.get(f"/v1/principals/{pat2}"), 200)["barriers"]) == {dx}

    leaver = f"r4_leaver_{tag}"
    bad_grp_u = f"r4_badg_{tag}"
    good_rev_u = f"r4_rev_{tag}"
    ok(
        s.post(
            "/v1/principals",
            json={"principal_id": leaver, "display_name": "Leaver", "groups": [g_team, g_titan]},
        ),
        200,
    )
    ok(
        s.post(
            "/v1/entitlements/events",
            json={"principal_id": leaver, "op": "add_barrier", "barrier": "private"},
        ),
        200,
    )
    ok(
        s.post(
            "/v1/principals", json={"principal_id": bad_grp_u, "display_name": "BadG", "groups": [g_team]}
        ),
        200,
    )
    ok(
        s.post(
            "/v1/principals",
            json={"principal_id": good_rev_u, "display_name": "GoodRev", "groups": [g_team, g_titan]},
        ),
        200,
    )
    rec_mix = ok(
        s.post(
            "/v1/entitlements/reconcile",
            json={
                "principals": [
                    {
                        "principal_id": leaver,
                        "display_name": "Leaver",
                        "active": False,
                        "groups": [],
                        "barriers": ["public"],
                    },
                    {
                        "principal_id": bad_grp_u,
                        "display_name": "BadG",
                        "groups": [g_team, f"no_such_grp_{tag}"],
                    },
                    {"principal_id": good_rev_u, "display_name": "GoodRev", "groups": [g_team]},
                ]
            },
        ),
        200,
    )
    assert cf.sql("select active from principal where principal_id = %s", leaver)[0]["active"] is False
    assert cf.sql("select group_id from principal_group where principal_id = %s", leaver) == []
    assert any(e["principal_id"] == leaver and e["status"] == 409 for e in rec_mix["errors"])
    assert any(e["principal_id"] == bad_grp_u and e["status"] == 400 for e in rec_mix["errors"])
    assert {
        r["group_id"]
        for r in cf.sql("select group_id from principal_group where principal_id = %s", good_rev_u)
    } == {g_team}

    desk_u = f"r4_desk_{tag}"
    ok(
        s.post(
            "/v1/auth/entra-sync",
            json={
                "principal_id": desk_u,
                "display_name": "DeskU",
                "external_oid": f"oid_{desk_u}",
                "acg_groups": [g_team],
                "barrier": "public",
                "sync_barrier": True,
                "token_iat": 100,
            },
        ),
        200,
    )
    ok(
        s.patch(
            f"/scim/v2/Users/{desk_u}",
            json={"Operations": [{"op": "add", "path": "barriers", "value": ["private"]}]},
        ),
        200,
    )
    assert set(ok(s.get(f"/v1/principals/{desk_u}"), 200)["barriers"]) == {"private"}
    ok(
        s.patch(
            f"/scim/v2/Users/{desk_u}",
            json={
                "Operations": [
                    {"op": "remove", "path": "barriers", "value": ["private"]},
                    {"op": "add", "path": "barriers", "value": ["public"]},
                ]
            },
        ),
        200,
    )
    assert set(ok(s.get(f"/v1/principals/{desk_u}"), 200)["barriers"]) == {"public"}

    room_rep = cf.space(alice, name="R4 Rep Verify", kind="private", members=[bob])
    t_rep = cf.task(room_rep, alice)
    ans_rep = ok(
        s.post(f"/v1/tasks/{t_rep['task_id']}/deliver", json={"body": {"text": "Answer figure is 99."}}), 200
    )
    from session_svc.verification.checks.settings import text_digest

    chk_rep = f"chk_r4_{tag}"
    cf.sql(
        """insert into content_check (check_id, subject_kind, subject_id, space_id, epoch, root_task_id,
                                      label_ids, content_sha256, requested_by, status, claims_total, claims_passed, current, finished_at)
           values (%s, 'message', %s, %s, 1, %s, '{}', %s, %s, 'done', 1, 1, true, now())""",
        chk_rep,
        ans_rep["message_id"],
        room_rep,
        t_rep["task_id"],
        text_digest("Answer figure is 99."),
        alice,
    )
    cf.sql(
        """insert into content_claim (check_id, n, start_at, end_at, kind, text, context, verdict, method, evidence, calculations, note)
           values (%s, 1, 0, 19, 'fact', 'Answer figure is 99.', 'Answer', 'supported', 'agent',
                   %s::jsonb, '[]'::jsonb, 'From pre-join secret doc')""",
        chk_rep,
        json.dumps([{"server": "room_files", "object_ref": "art_hidden_r4", "quote": "SECRET_SALARY=999k"}]),
    )
    ok(
        s.post(
            "/v1/citation-reports",
            json={
                "principal_id": alice,
                "message_id": ans_rep["message_id"],
                "claim_n": 1,
                "reason": "Check number",
            },
        ),
        201,
    )
    ok(
        s.post(
            "/v1/desk-approvals",
            json={
                "principal_id": bob,
                "subject_kind": "message",
                "subject_id": ans_rep["message_id"],
                "note": "PREJOIN_SECRET_NOTE",
            },
        ),
        201,
    )
    ok(s.post(f"/v1/spaces/{room_rep}/members", json={"principal_id": carol, "added_by": alice}), 200)
    ok(
        s.post(
            f"/v1/spaces/{room_rep}/promote",
            json={"actor": alice, "kind": "message", "item_id": ans_rep["message_id"]},
        ),
        200,
    )

    v_a = ok(s.get(f"/v1/messages/{ans_rep['message_id']}/verification", params={"viewer": alice}), 200)
    assert len(v_a["reports"]) == 1 and v_a["reports"][0]["quote"] == "SECRET_SALARY=999k"
    v_c = ok(s.get(f"/v1/messages/{ans_rep['message_id']}/verification", params={"viewer": carol}), 200)
    assert v_c["reports"] == []
    assert v_c["approvals"] == []
    assert "SECRET_SALARY" not in json.dumps(v_c)
    assert "PREJOIN_SECRET_NOTE" not in json.dumps(v_c)
    r_c = ok(
        s.post(
            "/v1/citation-reports",
            json={
                "principal_id": carol,
                "message_id": ans_rep["message_id"],
                "claim_n": 1,
                "reason": "Probing claim",
            },
        ),
        201,
    )
    assert len(r_c["reports"]) == 1
    assert (
        r_c["reports"][0]["quote"] == ""
        and r_c["reports"][0]["object_ref"] == ""
        and r_c["reports"][0]["server"] == ""
    )
    assert "SECRET_SALARY" not in json.dumps(r_c) and "art_hidden_r4" not in json.dumps(r_c)

    room_ac = cf.space(alice, name="R4 RE2 AC", kind="private", members=[carol])
    g_uni = f"r4_uni_{tag}"
    try:
        ok(
            s.post(
                "/v1/groups",
                json={
                    "actor": admin,
                    "group_id": g_uni,
                    "display_name": "Unicode RE2",
                    "dlp_patterns": [
                        r"\bТитан\b",
                        r"\bØrsted\b",
                        r"Project\s+Hyperion",
                        r"\bGroß\b",
                        r"\bŁódź\b",
                        r"\bプロジェクト\b",
                        r"Проект\s+\w{3,}",
                        r"[А-Я]{2}\s?\d{6}",
                        "タイタン（仮称）",
                    ],
                },
            ),
            200,
        )
        ok(
            s.post("/v1/entitlements/events", json={"principal_id": alice, "group_id": g_uni, "op": "add"}),
            200,
        )
        for blocked_txt in (
            "Проект Титан закрыт",
            "deal Ørsted now",
            "Project\u2028Hyperion",
            "deal Groß now",
            "deal Łódź now",
            "案件 プロジェクト 開始",
            "Проект Альфа",
            "Счет АБ 123456",
            "タイタン（仮称）",
        ):
            assert (
                s.post(
                    f"/v1/spaces/{room_ac}/messages",
                    json={"author": alice, "kind": "chat", "body": {"text": blocked_txt}},
                ).status_code
                == 403
            ), f"expected 403 for {blocked_txt!r}"
        for allowed_txt in ("Invoice AB 123456 paid", "Супертитан"):
            assert (
                s.post(
                    f"/v1/spaces/{room_ac}/messages",
                    json={"author": alice, "kind": "chat", "body": {"text": allowed_txt}},
                ).status_code
                == 200
            ), f"expected 200 for {allowed_txt!r}"
        for unsupported in (r"foo\b\s+bar", r"foo\B", r"a{,5}b", r"foo(?:a|\bbar)"):
            assert (
                s.post(
                    "/v1/groups",
                    json={
                        "actor": admin,
                        "group_id": g_uni,
                        "display_name": "Bad",
                        "dlp_patterns": [unsupported],
                    },
                ).status_code
                == 400
            ), f"expected 400 for unsupported pattern {unsupported!r}"
    finally:
        ok(
            s.post(
                "/v1/groups",
                json={"actor": admin, "group_id": g_uni, "display_name": "Unicode RE2", "dlp_patterns": []},
            ),
            200,
        )

    late_kw = f"LATER4N2KW{tag.upper()}"
    late_text = f"Confidential memorandum discussing {late_kw} valuation metrics with more than sixty four characters."
    old_copy = ok(
        _upload(s, room_ac, alice, name="old_before_rule.pdf", text=late_text, sha=f"r4n2_old_{tag}"), 201
    )
    assert s.get(f"/v1/artifacts/{old_copy['artifact_id']}", params={"viewer": carol}).status_code == 200
    g_late = f"r4_late_{tag}"
    try:
        ok(
            s.post(
                "/v1/groups",
                json={"actor": admin, "group_id": g_late, "display_name": "Late", "dlp_patterns": [late_kw]},
            ),
            200,
        )
        ok(
            s.post("/v1/entitlements/events", json={"principal_id": alice, "group_id": g_late, "op": "add"}),
            200,
        )
        room_solo = cf.space(alice, name="R4 N2 Solo", kind="private", members=[])
        bg_new = ok(
            _upload(
                s, room_solo, alice, name="new_bg.pdf", text="", text_pending=True, sha=f"r4n2_new_{tag}"
            ),
            201,
        )
        cl_n2 = _claim_specific(bg_new["artifact_id"])
        ok(
            s.post(
                f"/v1/file-text/{bg_new['artifact_id']}/sections",
                json={
                    "claim": cl_n2,
                    "from_ord": 0,
                    "pages_read": 1,
                    "sections": [{"page": 1, "heading": "Page 1", "text": late_text}],
                },
            ),
            200,
        )
        ok(
            s.post(
                f"/v1/file-text/{bg_new['artifact_id']}/finish",
                json={"claim": cl_n2, "page_count": 1, "meta": {}},
            ),
            200,
        )
        assert (
            len(
                cf.sql("select label_ids from artifact where artifact_id = %s", old_copy["artifact_id"])[0][
                    "label_ids"
                ]
            )
            >= 1
        )
        assert s.get(f"/v1/artifacts/{old_copy['artifact_id']}", params={"viewer": carol}).status_code == 404
    finally:
        ok(
            s.post(
                "/v1/groups",
                json={"actor": admin, "group_id": g_late, "display_name": "Late", "dlp_patterns": []},
            ),
            200,
        )

    n3_text = f"Neutral financial table {tag} with more than sixty four characters for inherited task cancellation test."
    n3_copy = ok(_upload(s, room_ac, alice, name="n3_pub.pdf", text=n3_text, sha=f"r4n3_a_{tag}"), 201)
    pub_lid = ok(mp["p"].post("/v1/labels:intern", json={"all_of": [], "any_of": []}), 200)["label_id"]
    t_run = cf.task(room_ac, alice)
    t_done = cf.task(room_ac, alice)
    for t_obj in (t_run, t_done):
        cf.sql(
            """insert into read_log (task_id, root_task_id, label_id, server, object_ref, evidence)
               values (%s, %s, %s, 'room_files', %s, %s::jsonb)""",
            t_obj["task_id"],
            t_obj["task_id"],
            pub_lid,
            n3_copy["artifact_id"],
            json.dumps({"artifact_id": n3_copy["artifact_id"]}),
        )
    ans_n3 = ok(
        s.post(f"/v1/tasks/{t_done['task_id']}/deliver", json={"body": {"text": "Delivered from n3_pub"}}),
        200,
    )
    room_ab = cf.space(alice, name="R4 N3 AB", kind="private", members=[bob])
    ok(
        _upload(
            s, room_ab, alice, name="n3_titan.pdf", text=n3_text, label_groups=[g_titan], sha=f"r4n3_b_{tag}"
        ),
        201,
    )
    ok(
        s.post(f"/v1/spaces/{room_ac}/uploads/{n3_copy['artifact_id']}/read-again", json={"viewer": alice}),
        200,
    )
    cl_n3 = _claim_specific(n3_copy["artifact_id"])
    ok(
        s.post(
            f"/v1/file-text/{n3_copy['artifact_id']}/sections",
            json={
                "claim": cl_n3,
                "from_ord": 0,
                "pages_read": 1,
                "sections": [{"page": 1, "heading": "Page 1", "text": n3_text}],
            },
        ),
        200,
    )
    ok(
        s.post(
            f"/v1/file-text/{n3_copy['artifact_id']}/finish",
            json={"claim": cl_n3, "page_count": 1, "meta": {}},
        ),
        200,
    )
    assert cf.sql("select status from task where task_id = %s", t_run["task_id"])[0]["status"] == "cancelled"
    ans_n3_lids = cf.sql("select label_ids from message where message_id = %s", ans_n3["message_id"])[0][
        "label_ids"
    ]
    assert len(ans_n3_lids) >= 2
    assert (
        cf.sql(
            "select count(*)::int as c from audit_event where stream = 'content_guard' and record_id = %s",
            n3_copy["artifact_id"],
        )[0]["c"]
        >= 1
    )

    dave_n4 = f"r4_dave_{tag}"
    ok(
        s.post(
            "/v1/principals", json={"principal_id": dave_n4, "display_name": "DaveN4", "groups": [g_team]}
        ),
        200,
    )
    room_dn4 = cf.space(dave_n4, name="R4 N4 Dave", kind="private", members=[carol])
    n4_text = f"Clean public spreadsheet summary {tag} with more than sixty four characters for metadata isolation test."
    dave_n4_art = ok(
        _upload(s, room_dn4, dave_n4, name="dave_clean.xlsx", text=n4_text, sha=f"r4n4_dave_{tag}"), 201
    )
    room_mal = cf.space(carol, name="R4 N4 Carol Solo", kind="private", members=[])
    mal_bg = ok(
        _upload(s, room_mal, carol, name="mal_sheet.xlsx", text="", text_pending=True, sha=f"r4n4_mal_{tag}"),
        201,
    )
    cl_n4 = _claim_specific(mal_bg["artifact_id"])
    ok(
        s.post(
            f"/v1/file-text/{mal_bg['artifact_id']}/sections",
            json={
                "claim": cl_n4,
                "from_ord": 0,
                "pages_read": 1,
                "sections": [{"page": 1, "heading": "Page 1", "text": n4_text}],
            },
        ),
        200,
    )
    ok(
        s.post(
            f"/v1/file-text/{mal_bg['artifact_id']}/finish",
            json={"claim": cl_n4, "page_count": 1, "meta": {"sheets": ["Summary", f"Project {tc}"]}},
        ),
        200,
    )
    assert (
        cf.sql("select label_ids from artifact where artifact_id = %s", dave_n4_art["artifact_id"])[0][
            "label_ids"
        ]
        == []
    )
    assert s.get(f"/v1/artifacts/{dave_n4_art['artifact_id']}", params={"viewer": carol}).status_code == 200

    div_n8 = f"r4_div_n8_{tag}"
    ok(
        s.post(
            "/v1/divisions",
            json={
                "actor": admin,
                "division_id": div_n8,
                "display_name": "R4 N8 Div",
                "group_ids": [g_team, g_titan],
            },
        ),
        200,
    )
    sp_n8 = ok(
        s.post(
            f"/v1/divisions/{div_n8}/spaces",
            json={"actor": admin, "name": f"Project {tc} Room", "admission": [[g_titan]]},
        ),
        200,
    )["space_id"]
    assert (
        s.patch(
            f"/v1/spaces/{sp_n8}/admission",
            json={"actor": admin, "admission": [[g_team]]},
        ).status_code
        == 403
    )


def test_round5_audit_unchecked_reports_reconcile_grants_prehire_patch_and_re2(mp):
    """Covers Round 5 findings R5-1, R5-2, R5-3, R5-4, R5-5, R5-6 + malformed-barrier leaver & [ｦ-ﾟ] nits."""
    cf, s = mp["cf"], mp["s"]
    alice, carol, admin = mp["alice"], mp["carol"], mp["admin"]
    g_team, g_titan, tag = mp["g_team"], mp["g_titan"], mp["tag"]

    r5_role = f"r5_lead_{tag}"
    ok(
        s.post(
            "/v1/agent-definitions",
            json={"role": r5_role, "version": 1, "description": "R5 Lead", "tools": ["room_files.*"]},
        ),
        200,
    )
    room_u = cf.space(alice, name="R5 Unchecked Rep", kind="private", members=[])
    t_u = cf.task(room_u, alice, role=r5_role)
    ans_u = ok(
        s.post(f"/v1/tasks/{t_u['task_id']}/deliver", json={"body": {"text": "Unchecked answer 123."}}), 200
    )
    ok(
        s.post(
            "/v1/citation-reports",
            json={
                "principal_id": alice,
                "message_id": ans_u["message_id"],
                "evidence": {
                    "server": "room_files",
                    "object_ref": "art_hidden_r5",
                    "quote": "SECRET_SALARY=999k",
                },
                "reason": "PREJOIN_SECRET_REASON",
            },
        ),
        201,
    )
    ok(s.post(f"/v1/spaces/{room_u}/members", json={"principal_id": carol, "added_by": alice}), 200)
    ok(
        s.post(
            f"/v1/spaces/{room_u}/promote",
            json={"actor": alice, "kind": "message", "item_id": ans_u["message_id"]},
        ),
        200,
    )
    v_alice_u = ok(s.get(f"/v1/messages/{ans_u['message_id']}/verification", params={"viewer": alice}), 200)
    assert len(v_alice_u["reports"]) == 1 and v_alice_u["reports"][0]["quote"] == "SECRET_SALARY=999k"
    v_carol_u = ok(s.get(f"/v1/messages/{ans_u['message_id']}/verification", params={"viewer": carol}), 200)
    assert v_carol_u["reports"] == []
    assert "SECRET_SALARY" not in json.dumps(v_carol_u) and "PREJOIN_SECRET_REASON" not in json.dumps(
        v_carol_u
    )
    r_carol_u = ok(
        s.post(
            "/v1/citation-reports",
            json={
                "principal_id": carol,
                "message_id": ans_u["message_id"],
                "evidence": {"server": "room_files", "object_ref": "carol_ref", "quote": "carol_quote"},
                "reason": "Carol report",
            },
        ),
        201,
    )
    assert "SECRET_SALARY" not in json.dumps(r_carol_u) and "art_hidden_r5" not in json.dumps(r_carol_u)
    assert "PREJOIN_SECRET_REASON" not in json.dumps(r_carol_u)
    assert len(r_carol_u["reports"]) == 1 and r_carol_u["reports"][0]["quote"] == ""

    newhire = f"r5_newhire_{tag}"
    rec_nh = ok(
        s.post(
            "/v1/entitlements/reconcile",
            json={
                "principals": [
                    {
                        "principal_id": newhire,
                        "display_name": "NewHire",
                        "groups": [g_titan],
                        "barriers": ["public", "private"],
                    },
                ]
            },
        ),
        200,
    )
    assert any(e["principal_id"] == newhire and e["status"] == 409 for e in rec_nh["errors"])
    assert cf.sql("select 1 from principal where principal_id = %s", newhire) == []

    analyst = f"r5_analyst_{tag}"
    ok(
        s.post(
            "/v1/principals", json={"principal_id": analyst, "display_name": "Analyst", "groups": [g_team]}
        ),
        200,
    )
    ok(
        s.post(
            "/v1/entitlements/events",
            json={"principal_id": analyst, "op": "add_barrier", "barrier": "public"},
        ),
        200,
    )
    rec_an = ok(
        s.post(
            "/v1/entitlements/reconcile",
            json={
                "principals": [
                    {
                        "principal_id": analyst,
                        "display_name": "Analyst",
                        "groups": [g_titan],
                        "barriers": ["private"],
                        "is_compliance": True,
                    }
                ]
            },
        ),
        200,
    )
    assert any(e["principal_id"] == analyst and e["status"] == 409 for e in rec_an["errors"])
    an_groups = {
        r["group_id"] for r in cf.sql("select group_id from principal_group where principal_id = %s", analyst)
    }
    assert g_titan not in an_groups and g_team not in an_groups
    assert ok(s.get(f"/v1/principals/{analyst}"), 200)["is_compliance"] is False

    prehire = f"r5_prehire_{tag}"
    ok(
        s.post(
            "/scim/v2/Users",
            json={
                "userName": f"{prehire}@t.local",
                "displayName": "PreHire",
                "active": False,
                "urn:conclave:params:scim:schemas:extension:1.0:User": {"barriers": ["public"]},
            },
        ),
        201,
    )
    pre_pid = cf.sql("select principal_id from principal where lower(upn) = %s", f"{prehire}@t.local")[0][
        "principal_id"
    ]
    assert set(ok(s.get(f"/v1/principals/{pre_pid}"), 200)["barriers"]) == {"public"}

    patch_leaver = f"r5_pleaver_{tag}"
    ok(
        s.post(
            "/v1/principals",
            json={"principal_id": patch_leaver, "display_name": "PLeaver", "groups": [g_team, g_titan]},
        ),
        200,
    )
    ok(
        s.post(
            "/v1/entitlements/events",
            json={"principal_id": patch_leaver, "op": "add_barrier", "barrier": "private"},
        ),
        200,
    )
    ok(
        s.patch(
            f"/scim/v2/Users/{patch_leaver}",
            json={
                "Operations": [
                    {"op": "replace", "path": "barriers", "value": ["public"]},
                    {"op": "replace", "path": "active", "value": False},
                ]
            },
        ),
        200,
    )
    assert cf.sql("select active from principal where principal_id = %s", patch_leaver)[0]["active"] is False
    assert cf.sql("select group_id from principal_group where principal_id = %s", patch_leaver) == []

    badb_leaver = f"r5_badb_{tag}"
    ok(
        s.post(
            "/v1/principals", json={"principal_id": badb_leaver, "display_name": "BadB", "groups": [g_team]}
        ),
        200,
    )
    rec_badb = ok(
        s.post(
            "/v1/entitlements/reconcile",
            json={
                "principals": [
                    {
                        "principal_id": badb_leaver,
                        "display_name": "BadB",
                        "active": False,
                        "groups": [],
                        "barriers": ["INVALID BARRIER!"],
                    },
                ]
            },
        ),
        200,
    )
    assert cf.sql("select active from principal where principal_id = %s", badb_leaver)[0]["active"] is False
    assert any(e["principal_id"] == badb_leaver and e["status"] == 400 for e in rec_badb["errors"])

    g_r5re = f"r5_re_{tag}"
    for bad_pat in (
        r"(?:\b\d{4}-){3}\d{4}\b",
        r"foo\|\bbar",
        r"(?:a|\b\d{4}-)+",
        r"card (?:\(\d{4}[)]|\b\d{4})",
        "[ｦ-ﾟ]",
    ):
        assert (
            s.post(
                "/v1/groups",
                json={"actor": admin, "group_id": g_r5re, "display_name": "BadR5", "dlp_patterns": [bad_pat]},
            ).status_code
            == 400
        ), f"expected 400 for {bad_pat!r}"

    bad_pre1 = f"r6_badpre1_{tag}"
    assert (
        s.post(
            "/scim/v2/Users",
            json={
                "userName": f"{bad_pre1}@t.local",
                "displayName": "BadPre1",
                "active": False,
                "urn:conclave:params:scim:schemas:extension:1.0:User": {"barriers": ["public", "deal titan"]},
            },
        ).status_code
        == 400
    )
    assert cf.sql("select 1 from principal where lower(upn) = %s", f"{bad_pre1}@t.local") == []

    bad_pre2 = f"r6_badpre2_{tag}"
    assert (
        s.post(
            "/scim/v2/Users",
            json={
                "userName": f"{bad_pre2}@t.local",
                "displayName": "BadPre2",
                "active": False,
                "urn:conclave:params:scim:schemas:extension:1.0:User": {"barriers": ["public", "private"]},
            },
        ).status_code
        == 409
    )
    assert cf.sql("select 1 from principal where lower(upn) = %s", f"{bad_pre2}@t.local") == []

    assert (
        s.put(
            f"/scim/v2/Users/{pre_pid}",
            json={
                "userName": f"{prehire}@t.local",
                "displayName": "PreHire",
                "active": False,
                "urn:conclave:params:scim:schemas:extension:1.0:User": {"barriers": ["public", "deal titan"]},
            },
        ).status_code
        == 400
    )
    assert set(ok(s.get(f"/v1/principals/{pre_pid}"), 200)["barriers"]) == {"public"}

    rec_pre = f"r6_recpre_{tag}"
    rec_r6 = ok(
        s.post(
            "/v1/entitlements/reconcile",
            json={
                "principals": [
                    {
                        "principal_id": rec_pre,
                        "display_name": "RecPre",
                        "active": False,
                        "groups": [],
                        "barriers": ["public", "private"],
                    },
                ]
            },
        ),
        200,
    )
    assert any(e["principal_id"] == rec_pre and e["status"] == 409 for e in rec_r6["errors"])
    assert cf.sql("select 1 from principal where principal_id = %s", rec_pre) == []

    no_act = f"r6_noact_{tag}"
    ok(
        s.post(
            "/v1/principals",
            json={"principal_id": no_act, "display_name": "NoAct", "groups": [g_team], "can_act": False},
        ),
        200,
    )
    ok(
        s.post(
            "/v1/entitlements/events", json={"principal_id": no_act, "op": "add_barrier", "barrier": "public"}
        ),
        200,
    )
    rec_ca = ok(
        s.post(
            "/v1/entitlements/reconcile",
            json={
                "principals": [
                    {
                        "principal_id": no_act,
                        "display_name": "NoAct",
                        "groups": [g_team],
                        "barriers": ["private"],
                        "can_act": True,
                    },
                ]
            },
        ),
        200,
    )
    assert any(e["principal_id"] == no_act and e["status"] == 409 for e in rec_ca["errors"])
    assert cf.sql("select can_act from principal where principal_id = %s", no_act)[0]["can_act"] is False


def test_library_calculators_with_restricted_text_are_labelled_or_refused(mp):
    """Restricted wording in a library calculator: whoever may read it can save it, anyone else gets a 403."""
    s, alice, bob, carol, admin = mp["s"], mp["alice"], mp["bob"], mp["carol"], mp["admin"]
    g_team, g_titan = mp["g_team"], mp["g_titan"]
    secret = f"Project {mp['titan_code']} terms"
    doc = {
        "title": "Net return",
        "description": "Return after fees",
        "inputs": [
            {"name": "gross", "label": "Gross", "type": "percent", "default": 15.0, "min": 0, "max": 50},
            {"name": "fee", "label": "Fee", "type": "percent", "default": 2.0, "min": 0, "max": 5},
        ],
        "formulas": [{"name": "net", "label": "Net", "formula": "gross - fee", "format": "percent"}],
        "outputs": [{"name": "net", "label": "Net", "format": "percent", "headline": True}],
    }
    golden = [
        {"name": "Base", "inputs": {"gross": 15.0}, "expect": {"net": {"value": 13.0, "tolerance": 0.01}}}
    ]

    def create(who, slug, **kw):
        return s.post(
            "/v1/calculators", json={"actor": who, "slug": slug, "document": doc, "test_cases": golden, **kw}
        )

    def labels(calc_id):
        with mp["cf"].tx() as conn:
            return conn.execute(
                "select label_ids from calculator_def where calc_id = %s", (calc_id,)
            ).fetchone()["label_ids"]

    assert create(carol, "secret-new", when_to_use=secret).status_code == 403
    assert labels(ok(create(alice, "secret-new", when_to_use=secret), 201)["calc_id"])

    for who, allowed in ((carol, False), (alice, True)):
        edited, versioned = (ok(create(who, slug), 201)["calc_id"] for slug in ("to-edit", "to-version"))
        patch = s.patch(f"/v1/calculators/{edited}", json={"actor": who, "when_to_use": secret})
        version = s.post(
            f"/v1/calculators/{versioned}/versions",
            json={"actor": who, "document": doc, "change_note": secret},
        )
        assert (patch.status_code, version.status_code) == ((200, 201) if allowed else (403, 403)), (
            patch.text,
            version.text,
        )
        assert bool(labels(edited)) is allowed
        assert bool(labels(versioned)) is allowed

    def promote(who, group, slug, **kw):
        calc = ok(create(who, slug), 201)["calc_id"]
        return s.post(
            f"/v1/calculators/{calc}/promotions",
            json={"actor": who, "target_scope": "group", "target_group_id": group, "target_slug": slug, **kw},
        )

    assert promote(carol, g_team, "share-carol", rationale=secret).status_code == 403
    assert promote(alice, g_team, "share-wide", rationale=secret).status_code == 403
    ok(promote(alice, g_titan, "share-titan", rationale=secret), 201)

    for group, allowed in ((g_titan, True), (g_team, False)):
        slug = f"shared-{allowed}".lower()
        request = ok(promote(alice, group, slug), 201)["request"]["request_id"]
        ok(s.post(f"/v1/calculator-promotions/{request}/decide", json={"principal_id": admin, "allow": True}))
        rows = s.get("/v1/calculators", params={"viewer": bob}).json()["calculators"]
        calc_id = next(c["calc_id"] for c in rows if c["slug"] == slug and c["scope"] == "group")
        r = s.patch(f"/v1/calculators/{calc_id}", json={"actor": admin, "when_to_use": secret})
        assert r.status_code == (200 if allowed else 403), r.text
        assert bool(labels(calc_id)) is allowed
