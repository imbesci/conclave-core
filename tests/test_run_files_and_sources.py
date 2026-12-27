"""Files a run saves twice become versions of one file, and long runs keep all their sources."""

from __future__ import annotations

import pytest


@pytest.fixture(scope="module")
def world(apps):
    s, p = apps["session"], apps["policy"]
    s.post("/v1/groups", json={"group_id": "rf-credit", "display_name": "rf-credit"}).raise_for_status()
    s.post(
        "/v1/principals",
        json={"principal_id": "rf_nina", "display_name": "Nina", "barrier": "public", "groups": ["rf-credit"]},
    ).raise_for_status()
    s.post(
        "/v1/agent-definitions", json={"role": "rf_lead", "version": 1, "tools": ["store1.*", "sandbox.*"]}
    ).raise_for_status()
    label = p.post("/v1/labels:intern", json={"all_of": ["rf-credit"]}).json()["label_id"]
    return s, label


def _task(s, parent=None):
    body = {"space_id": "personal_rf_nina", "requested_by": "rf_nina", "agent_role": "rf_lead"}
    if parent:
        body["parent_task_id"] = parent
    r = s.post("/v1/tasks", json=body)
    r.raise_for_status()
    return r.json()["task_id"]


def _save(s, label, task_id, name="Deck.pptx", **extra):
    body = {
        "space_id": "personal_rf_nina", "epoch": 1, "task_id": task_id, "label_ids": [label],
        "uri": "file:///tmp/deck", "kind": "pptx", "name": name, "revise_same_name": True,
    }
    r = s.post("/v1/artifacts", json={**body, **extra})
    r.raise_for_status()
    return r.json()


def test_saving_a_name_again_in_one_run_adds_a_version(world):
    s, label = world
    lead = _task(s)
    analyst = _task(s, parent=lead)
    first = _save(s, label, analyst)
    # The same specialist saving it again is still the same piece of work; another one's is a file of its own.
    second = _save(s, label, analyst)
    assert (first["version"], second["version"]) == (1, 2)
    assert second["series_id"] == first["series_id"]

    assert _save(s, label, _task(s, parent=lead))["version"] == 1
    assert _save(s, label, analyst, name="Other.pptx")["version"] == 1
    assert _save(s, label, analyst, revise_same_name=False)["version"] == 1
    assert _save(s, label, _task(s))["version"] == 1, "another run's file is a different file"

    other = _save(s, label, analyst, name="Notes.pptx")
    msg = s.post(
        f"/v1/tasks/{lead}/deliver",
        json={"body": {"text": "Done", "artifacts": [first["artifact_id"], second["artifact_id"], other["artifact_id"]]}},
    ).json()["message_id"]
    rows = s.get("/v1/spaces/personal_rf_nina/messages", params={"viewer": "rf_nina"}).json()
    body = next(m["body"] for m in rows if m["message_id"] == msg)
    assert body["artifacts"] == [second["artifact_id"], other["artifact_id"]]


def test_a_long_run_keeps_every_source(world):
    s, label = world
    task = _task(s)
    refs = [("docs", f"doc-{i:03}") for i in range(40)] + [("store1", "exp-northwind")]
    for server, ref in refs:
        s.post(
            f"/v1/tasks/{task}/reads", json={"server": server, "items": [{"label_id": label, "object_ref": ref}]}
        ).raise_for_status()
    got = {(r["server"], r["object_ref"]) for r in s.get(f"/v1/tasks/{task}/sources").json()}
    assert got == set(refs)
