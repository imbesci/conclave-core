"""File names in any script, one Compliance rule, what a member sees of an answer's origins, and full inboxes."""

from __future__ import annotations

import json
import uuid

import pytest


@pytest.mark.parametrize(
    ("given", "kept"),
    [
        ("Prüfbericht Müller.pdf", "Prüfbericht Müller.pdf"),
        ("契約書 (最終版).docx", "契約書 (最終版).docx"),
        ("Q3 Report (final) & notes.xlsx", "Q3 Report (final) & notes.xlsx"),
        ("../../etc/passwd", "_.._etc_passwd"),
        ('a<b>"c|d.pdf', "a_b_c_d.pdf"),
        (".env", "env"),
        ("a\x00b\u202eexe.pdf", "a_b_exe.pdf"),
        ("", "file"),
        ("...", "file"),
        ("Acme Inc. review", "Acme Inc. review"),
    ],
)
def test_file_names_keep_their_letters(apps, given, kept):
    from session_svc.files.stored_files import clean_name

    assert clean_name(given) == kept


@pytest.mark.parametrize("letter", ["a", "ü", "契"])
def test_a_long_name_keeps_its_extension(apps, letter):
    from session_svc.files.stored_files import MAX_NAME_BYTES, MAX_NAME_CHARS, clean_name

    name = clean_name(letter * 400 + ".xlsx")
    assert name.endswith(f"{letter}.xlsx")
    assert len(name) <= MAX_NAME_CHARS and len(name.encode()) <= MAX_NAME_BYTES


def _tx():
    from session_svc.app import db

    return db.tx()


def _person(s, name: str, groups: list[str] | None = None) -> str:
    pid = f"{name}_{uuid.uuid4().hex[:6]}"
    s.post(
        "/v1/principals",
        json={"principal_id": pid, "display_name": name, "groups": groups or [], "barrier": "public"},
    ).raise_for_status()
    return pid


def _room(s, owner: str, members: list[str]) -> str:
    body = {"kind": "private", "name": "Deal", "created_by": owner, "members": members}
    r = s.post("/v1/spaces", json=body)
    r.raise_for_status()
    return r.json()["space_id"]


def _secret_label(s, p) -> tuple[str, int]:
    gid = f"g_{uuid.uuid4().hex[:6]}"
    s.post(
        "/v1/groups", json={"group_id": gid, "display_name": gid, "allow_release": True}
    ).raise_for_status()
    return gid, p.post("/v1/labels:intern", json={"all_of": [gid], "any_of": []}).json()["label_id"]


def test_the_compliance_role_opens_compliance_pages(apps):
    s = apps["session"]
    officer, other = _person(s, "Role"), _person(s, "Other")
    with _tx() as conn:
        conn.execute(
            "insert into principal_role (principal_id, role, scope_id) values (%s, 'compliance_admin', '*')",
            (officer,),
        )
    owner = _person(s, "Owner")
    room = _room(s, owner, [owner])
    s.post(
        "/v1/wall-crossings",
        json={
            "principal_id": other,
            "space_id": room,
            "requested_by": owner,
            "purpose": "needed on the deal",
            "duration_hours": 4,
        },
    ).raise_for_status()
    seen = s.get("/v1/wall-crossings", params={"viewer": officer}).json()
    assert any(w["space_id"] == room for w in seen)
    assert s.get("/v1/releases", params={"viewer": officer}).status_code == 200


def test_lineage_leaves_out_files_a_late_joiner_cannot_see(apps):
    s = apps["session"]
    ann, bo = _person(s, "Ann"), _person(s, "Bo")
    room = _room(s, ann, [ann])
    s.post(
        "/v1/agent-definitions", json={"role": "lin", "version": 1, "tools": ["docs.*"], "description": "t"}
    ).raise_for_status()
    task = s.post("/v1/tasks", json={"space_id": room, "requested_by": ann, "agent_role": "lin"}).json()[
        "task_id"
    ]
    s.post(f"/v1/spaces/{room}/members", json={"principal_id": bo, "added_by": ann}).raise_for_status()
    with _tx() as conn:
        for art, epoch in (("old", 1), ("new", 2)):
            conn.execute(
                """insert into artifact (artifact_id, space_id, epoch, task_id, label_ids, uri, kind, name, series_id)
                   values (%s, %s, %s, %s, '{}', 'inline://x', 'markdown', %s, %s)""",
                (f"art_{art}_{task}", room, epoch, task, f"{art}.md", f"art_{art}_{task}"),
            )
        msg = f"msg_{task}"
        conn.execute(
            "insert into message (message_id, space_id, epoch, author, kind, body, task_id) values (%s, %s, 2, 'agent:lin', 'agent', %s, %s)",
            (msg, room, json.dumps({"text": "done"}), task),
        )
    names = lambda who, **q: {
        n["title"] for n in s.get("/v1/lineage", params={"viewer": who, **q}).json()["nodes"]
    }
    assert {"old.md", "new.md"} <= names(ann, message_id=msg)
    late = names(bo, message_id=msg)
    assert "old.md" not in late
    assert not any(t.startswith("lin agent") for t in late), "the run itself was started before they joined"


def test_answers_someone_cannot_read_do_not_crowd_out_the_ones_they_can(apps):
    s, p = apps["session"], apps["policy"]
    gid, secret = _secret_label(s, p)
    ann, bo = _person(s, "Ann", [gid]), _person(s, "Bo")
    room = _room(s, ann, [ann, bo])
    with _tx() as conn:
        for i in range(40):
            for kind, author in (("agent", "agent:lead"), ("chat", ann)):
                conn.execute(
                    """insert into message (message_id, space_id, epoch, author, kind, body, label_ids, created_at)
                       values (%s, %s, (select current_epoch from space where space_id = %s), %s, %s, %s, %s,
                               now() - make_interval(mins => %s))""",
                    (
                        f"m_{kind}_{i}_{room}",
                        room,
                        room,
                        author,
                        kind,
                        json.dumps({"text": f"@{bo} number {i}"}),
                        [] if i == 39 else [secret],
                        i,
                    ),
                )
    box = s.get("/v1/inbox", params={"principal_id": bo}).json()
    assert box["finished"] == []
    assert [m["message_id"] for m in box["mentions"]] == [f"m_chat_39_{room}"]
    assert s.get("/v1/inbox", params={"principal_id": ann}).json()["finished"] == []


def test_an_approval_waiting_for_someone_is_never_hidden_by_other_peoples(apps):
    s = apps["session"]
    officer, ann = _person(s, "Officer"), _person(s, "Ann")
    s.post(
        "/v1/agent-definitions", json={"role": "lin", "version": 1, "tools": ["docs.*"], "description": "t"}
    ).raise_for_status()
    with _tx() as conn:
        conn.execute(
            "insert into principal_role (principal_id, role, scope_id) values (%s, 'compliance_admin', '*')",
            (officer,),
        )
    mine_room, other_room = _room(s, officer, [officer]), _room(s, ann, [ann])
    mine = s.post(
        "/v1/tasks", json={"space_id": mine_room, "requested_by": officer, "agent_role": "lin"}
    ).json()["task_id"]
    other = s.post(
        "/v1/tasks", json={"space_id": other_room, "requested_by": ann, "agent_role": "lin"}
    ).json()["task_id"]
    tag = uuid.uuid4().hex[:6]
    with _tx() as conn:

        def add(aid: str, task: str, approver: str, stages: list, age: int) -> None:
            conn.execute(
                """insert into approval (approval_id, task_id, approver, tool, args_digest, summary, status, stages, created_at, expires_at)
                   values (%s, %s, %s, 'actions.email_send', md5(%s), '{}', 'pending', %s, now() - make_interval(mins => %s), now() + interval '1 day')""",
                (aid, task, approver, aid, json.dumps(stages), age),
            )

        add(f"apr_mine_{tag}", mine, officer, [], 60)
        add(f"apr_comp_{tag}", other, ann, [{"role": "compliance"}], 50)
        for i in range(520):
            add(f"apr_{tag}_{i}", other, ann, [], 1)
    try:
        got = [
            a["approval_id"] for a in s.get("/v1/inbox", params={"principal_id": officer}).json()["approvals"]
        ]
        assert got[0] == f"apr_mine_{tag}"
        assert f"apr_comp_{tag}" in got
        assert not any(a.startswith(f"apr_{tag}_") for a in got)
    finally:
        with _tx() as conn:
            conn.execute("update approval set status = 'cancelled' where task_id = any(%s)", ([mine, other],))


def test_old_notifications_go_even_when_nobody_read_them(apps):
    from session_svc.notifications.delivery.rendering import prune

    s = apps["session"]
    ann = _person(s, "Ann")
    with _tx() as conn:
        cols = "notification_id, principal_id, kind, dedupe_key, title"
        for nid, days in (("old", 91), ("recent", 89)):
            conn.execute(
                f"insert into notification ({cols}, created_at, updated_at) values (%s, %s, 'mention', %s, 't', now() - make_interval(days => %s), now() - make_interval(days => %s))",
                (f"ntf_{nid}_{ann}", ann, nid, days, days),
            )
        prune(conn)
        left = conn.execute(
            "select notification_id from notification where principal_id = %s", (ann,)
        ).fetchall()
    assert [r["notification_id"] for r in left] == [f"ntf_recent_{ann}"]


@pytest.mark.parametrize("purpose", ["chat", "unstarted"])
def test_a_queued_run_needs_a_purpose_of_its_own(apps, purpose):
    from session_svc.tasks.launches.queueing import enqueue_run

    with _tx() as conn, pytest.raises(ValueError, match="purpose"):
        enqueue_run(
            conn,
            space_id="spc",
            requested_by="x",
            role="lead",
            prompt="p",
            purpose=purpose,
            purpose_ref="r",
            result_schema={"type": "object"},
            group_key="g",
        )


def test_a_half_open_tag_is_cheap_and_text_stays(apps):
    with _tx() as conn:
        conn.execute("set local statement_timeout = '3s'")
        assert (
            "5 < 6 words"
            in conn.execute("select conclave_artifact_text('html', '5 < 6 words <b>x</b>') as t").fetchone()[
                "t"
            ]
        )
        conn.execute("select conclave_artifact_text('html', repeat('<', 200000))")
