"""Tests for contextual side-panel Reply history (`thread_root_id`) and Diverge From Here (`POST /v1/spaces/{id}/fork`)."""

from __future__ import annotations

import pytest


@pytest.fixture(scope="module")
def fork_world(apps):
    s = apps["session"]
    for gid in ("acg-fk-credit", "acg-fk-deals", "acg-fk-public"):
        s.post("/v1/groups", json={"group_id": gid, "display_name": gid}).raise_for_status()
    for pid, name, gs in [
        ("fk_ana", "Fork Ana", ["acg-fk-credit", "acg-fk-deals", "acg-fk-public"]),
        ("fk_ben", "Fork Ben", ["acg-fk-public"]),
        ("fk_carol", "Fork Carol", ["acg-fk-credit", "acg-fk-public"]),
    ]:
        s.post(
            "/v1/principals",
            json={"principal_id": pid, "display_name": name, "barrier": "public", "groups": gs},
        ).raise_for_status()
    s.post(
        "/v1/agent-definitions",
        json={"role": "fk_lead", "version": 1, "tools": ["store1.*", "room_files.*"]},
    ).raise_for_status()
    return s


def test_thread_history_includes_prior_session_context_up_to_root_and_stream_tag(fork_world):
    s = fork_world
    sid = s.post(
        "/v1/spaces",
        json={"kind": "personal", "name": "Thread Context Session", "created_by": "fk_ana"},
    ).json()["space_id"]

    # Turn 1 (before root)
    m1 = s.post(
        f"/v1/spaces/{sid}/messages",
        json={"author": "fk_ana", "kind": "chat", "body": {"text": "Turn 1: Northwind Q4 EBITDA was $195M."}},
    ).json()["message_id"]
    # Turn 2 (the root message user clicks Reply on)
    t2 = s.post(
        "/v1/tasks",
        json={"space_id": sid, "requested_by": "fk_ana", "agent_role": "fk_lead"},
    ).json()["task_id"]
    m2 = s.post(
        f"/v1/tasks/{t2}/deliver",
        json={"author": "agent:fk_lead", "body": {"text": "Turn 2: Implied net leverage is 4.10x against the 5.00x cap."}},
    ).json()["message_id"]
    # Turn 3 (posted LATER in the main session — must NOT leak into Reply on Turn 2)
    m3 = s.post(
        f"/v1/spaces/{sid}/messages",
        json={"author": "fk_ana", "kind": "chat", "body": {"text": "Turn 3 LATER: Switch focus to Zephyr Bio instead."}},
    ).json()["message_id"]
    assert m1 and m2 and m3

    # Side-panel reply posted under Turn 2
    r1 = s.post(
        f"/v1/spaces/{sid}/messages",
        json={
            "author": "fk_ana",
            "kind": "chat",
            "thread_root_id": m2,
            "body": {"text": "Side note: assume 2027 capex steps down by $34M."},
        },
    ).json()["message_id"]
    assert r1

    # Start a contextual agent run anchored at Turn 2
    reply_task = s.post(
        "/v1/tasks",
        json={
            "space_id": sid,
            "requested_by": "fk_ana",
            "agent_role": "fk_lead",
            "thread_root_id": m2,
        },
    ).json()["task_id"]

    # Stream frames for a thread task carry thread_root_id so UI routes them into the side panel.
    s.post(
        f"/v1/tasks/{reply_task}/stream",
        json={"kind": "token", "seq": 1, "role": "fk_lead", "delta": "Checking headroom…"},
    ).raise_for_status()
    from session_svc.live import hub

    snaps = hub.active_snapshots(sid)
    snap = next(x for x in snaps if x["task_id"] == reply_task)
    assert snap.get("thread_root_id") == m2

    # Whoever opens the page later sees what the run is doing now, and all of its reasoning so far.
    def frame(**body):
        s.post(f"/v1/tasks/{reply_task}/stream", json=body).raise_for_status()
        return next(x for x in hub.active_snapshots(sid) if x["task_id"] == reply_task)

    frame(kind="thinking", seq=2, delta="First turn.", reset=True)
    assert frame(kind="writing", seq=3, tool="python.run", lines=140)["writing"] == {"tool": "python.run", "lines": 140}
    late = frame(kind="writing", seq=3, tool="python.run", lines=1)
    assert late["phase"] == "writing" and late["writing"]["lines"] == 140
    later = frame(kind="thinking", seq=4, delta="Second turn.", reset=True)
    assert later["thinking"] == "First turn.\n\nSecond turn." and later["writing"] is None and later["phase"] == "thinking"
    # A frame that was lost on the way is made up for by the next one, which carries the whole turn.
    assert frame(kind="thinking", seq=6, delta=" End.", thinking="Second turn. Lost. End.")["thinking"] == (
        "First turn.\n\nSecond turn. Lost. End."
    )

    # History for reply_task includes Turn 1 -> Turn 2 (root) -> Side note, and EXCLUDES Turn 3!
    hist = s.get(f"/v1/tasks/{reply_task}/history").json()
    ids = [t["message_id"] for t in hist["turns"]]
    assert ids == [m1, m2, r1], f"Unexpected thread history order/contents: {hist}"
    assert m3 not in ids


def test_fork_space_copies_context_up_to_cutoff_and_enforces_ifc(fork_world):
    s = fork_world

    # Create a division space gated on acg-fk-credit (Ana & Carol can join; Ben cannot).
    div_sid = s.post(
        "/v1/spaces",
        json={
            "kind": "division",
            "name": "Credit Research Desk",
            "created_by": "fk_ana",
            "admission": [["acg-fk-credit"]],
        },
    ).json()["space_id"]

    # Upload a room file before the cutoff
    up = s.post(
        f"/v1/spaces/{div_sid}/uploads",
        json={
            "uploaded_by": "fk_ana",
            "uri": "s3://conclave/test/nwlg_q4.pdf",
            "name": "nwlg_q4.pdf",
            "kind": "pdf",
            "size_bytes": 1024,
            "page_count": 2,
            "chunks": [
                {"page": 1, "ord": 0, "heading": "Summary", "text": "Northwind Q4 revenue $344M."}
            ],
            "post_message": True,
            "caption": "Uploaded Q4 earnings packet",
        },
    )
    assert up.status_code == 201, up.text
    orig_art_id = up.json()["artifact_id"]

    # Turn 1 task + agent answer (cutoff point)
    t1 = s.post(
        "/v1/tasks",
        json={"space_id": div_sid, "requested_by": "fk_ana", "agent_role": "fk_lead"},
    ).json()["task_id"]
    s.post(
        f"/v1/spaces/{div_sid}/messages",
        json={"author": "fk_ana", "kind": "task", "task_id": t1, "body": {"prompt": "Summarize Q4 revenue"}},
    ).raise_for_status()
    m_cutoff = s.post(
        f"/v1/tasks/{t1}/deliver",
        json={"author": "agent:fk_lead", "body": {"text": "Q4 revenue was $344M with 18.2% cold-chain margin."}},
    ).json()["message_id"]

    # Pin the cutoff answer as room memory
    pin = s.post(
        f"/v1/spaces/{div_sid}/memories",
        json={"created_by": "fk_ana", "source_message_id": m_cutoff, "title": "Q4 Revenue Fact"},
    )
    assert pin.status_code == 200, pin.text

    # Turn 2 AFTER cutoff (must NOT appear in the forked personal session)
    s.post(
        f"/v1/spaces/{div_sid}/messages",
        json={"author": "fk_ana", "kind": "chat", "body": {"text": "POST-CUTOFF: Ignore this later message."}},
    ).raise_for_status()

    # Non-member Ben cannot fork the division space
    denied = s.post(
        f"/v1/spaces/{div_sid}/fork",
        json={"actor": "fk_ben", "up_to_message_id": m_cutoff},
    )
    assert denied.status_code == 404

    # Ana forks at m_cutoff into a new personal session
    forked = s.post(
        f"/v1/spaces/{div_sid}/fork",
        json={"actor": "fk_ana", "up_to_message_id": m_cutoff, "name": "Northwind Branch"},
    )
    assert forked.status_code == 201, forked.text
    fdata = forked.json()
    new_sid = fdata["space_id"]
    assert new_sid.startswith("ps_")
    assert fdata["kind"] == "personal"
    assert fdata["name"] == "Northwind Branch"
    assert fdata["copied_artifacts"] == 1
    assert fdata["copied_memories"] == 1

    # Verify messages in forked personal session stop at cutoff and exclude post-cutoff text
    fmsgs = s.get(f"/v1/spaces/{new_sid}/messages", params={"viewer": "fk_ana"}).json()
    all_text = "\n".join(str(m["body"].get("text") or m["body"].get("prompt") or "") for m in fmsgs)
    assert "Uploaded Q4 earnings packet" in all_text
    assert "Summarize Q4 revenue" in all_text
    assert "Q4 revenue was $344M" in all_text
    assert "POST-CUTOFF" not in all_text

    # Verify uploaded artifact & chunks were copied with fresh IDs and preserved division labels
    farts = s.get(f"/v1/spaces/{new_sid}/artifacts", params={"viewer": "fk_ana"}).json()
    assert len(farts) == 1
    assert farts[0]["artifact_id"] != orig_art_id
    assert farts[0]["name"] == "nwlg_q4.pdf"

    # Verify pinned memory was copied
    fmems = s.get(f"/v1/spaces/{new_sid}/memories", params={"viewer": "fk_ana"}).json()
    assert len(fmems) == 1
    assert fmems[0]["title"] == "Q4 Revenue Fact"

    # IFC ZERO-LAUNDERING CHECK: Copied agent message from Credit Research Desk still carries
    # acg-fk-credit label, so sharing it into a private room with unentitled Ben MUST be blocked (403)!
    copied_agent = next(m for m in fmsgs if m["kind"] == "agent")
    assert copied_agent["label_ids"], "Copied division agent message must preserve division label_ids"
    pub_room = s.post(
        "/v1/spaces",
        json={"kind": "private", "name": "Public Room With Ben", "created_by": "fk_ana", "members": ["fk_ben"]},
    ).json()["space_id"]
    share_try = s.post(
        f"/v1/messages/{copied_agent['message_id']}/share",
        json={"target_space_id": pub_room, "shared_by": "fk_ana"},
    )
    assert share_try.status_code == 403, f"Division label laundering detected! {share_try.text}"

    # Verify no_reshare message cannot be forked directly
    no_reshare_msg = s.post(
        f"/v1/spaces/{new_sid}/messages",
        json={
            "author": "agent:fk_lead",
            "kind": "agent",
            "body": {"text": "Compliance-released summary", "released": True, "no_reshare": True},
        },
    ).json()["message_id"]
    fork_nr = s.post(
        f"/v1/spaces/{new_sid}/fork",
        json={"actor": "fk_ana", "up_to_message_id": no_reshare_msg},
    )
    assert fork_nr.status_code == 403
