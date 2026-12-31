from __future__ import annotations

from tests.access.data_controls.helpers import _upload
from tests.conftest import ok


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
