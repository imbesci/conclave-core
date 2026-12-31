from __future__ import annotations

from tests.access.data_controls.helpers import _upload
from tests.conftest import ok


def test_data_loss_rules_uploads_broker_tokens_and_reuploads(mp):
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
