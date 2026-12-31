from __future__ import annotations

from tests.access.data_controls.helpers import _upload
from tests.conftest import ok


def test_label_propagation_hashes_agent_writes_and_sheets(mp):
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
