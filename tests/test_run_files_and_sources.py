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


def _by_nina(s, artifact_id):
    """A person saves the next version of the file, as the document editor does."""
    r = s.post(
        f"/v1/spaces/personal_rf_nina/artifacts/{artifact_id}/versions",
        json={"uploaded_by": "rf_nina", "uri": "file:///tmp/nina", "size_bytes": 4, "only_if_latest": True},
    )
    assert r.status_code == 201, r.text
    return r.json()


def test_an_agents_file_never_replaces_a_newer_version(world):
    """CC-2: a file built on an older version became the newest one without what had been saved in between."""
    s, label = world
    v1 = _save(s, label, _task(s))
    v2 = _by_nina(s, v1["artifact_id"])
    run = _task(s)

    def try_on(artifact_id):
        body = {
            "space_id": "personal_rf_nina", "epoch": 1, "task_id": run, "label_ids": [label], "uri": "file:///tmp/new",
            "kind": "pptx", "name": "Deck.pptx", "revise_same_name": True, "parent_artifact_id": artifact_id,
        }
        saved = s.post("/v1/artifacts", json=body)
        asked = s.get(f"/v1/artifacts/{artifact_id}", params={"task_id": run, "to_revise": True})
        return saved, asked

    # The save is refused, and so is asking beforehand; reading the older version is still fine.
    for r in try_on(v1["artifact_id"]):
        assert r.status_code == 409, r.text
        detail = r.json()["detail"]
        assert (detail["code"], detail["artifact_id"], detail["version"]) == ("newer_version", v2["artifact_id"], 2)
        assert detail["message"].startswith("Somebody saved version 2") and v2["artifact_id"] in detail["message"]
        assert "sandbox__office_mutate" in detail["message"] and "artifacts__" not in detail["message"]
    assert s.get(f"/v1/artifacts/{v1['artifact_id']}", params={"task_id": run}).status_code == 200

    # On the newest version it goes through, and a run can go on from what it saved itself.
    assert s.get(f"/v1/artifacts/{v2['artifact_id']}", params={"task_id": run, "to_revise": True}).status_code == 200
    v3 = _save(s, label, run, parent_artifact_id=v2["artifact_id"])
    v4 = _save(s, label, run, parent_artifact_id=v3["artifact_id"])
    assert (v3["version"], v4["version"], v4["series_id"]) == (3, 4, v1["series_id"])
    assert try_on(v3["artifact_id"])[0].json()["detail"]["message"].startswith("This run already saved version 4")

    # Adding to the end of a series on purpose doesn't name a version, so there is nothing to compare.
    assert _save(s, label, _task(s), series_id=v1["series_id"])["version"] == 5


def test_saving_a_name_again_after_somebody_else_changed_the_file_starts_a_new_file(world):
    s, label = world
    run = _task(s)
    v1 = _save(s, label, run, name="Model.pptx")
    v2 = _by_nina(s, v1["artifact_id"])
    again = _save(s, label, run, name="Model.pptx")
    assert again["version"] == 1 and again["series_id"] != v1["series_id"], "Nina's version must stay the newest"
    # From there on the run's own file gets the versions.
    assert _save(s, label, run, name="Model.pptx")["series_id"] == again["series_id"]

    # Once the run has built on Nina's version, the same name goes on from there.
    v3 = _save(s, label, run, name="Model.pptx", parent_artifact_id=v2["artifact_id"])
    v4 = _save(s, label, run, name="Model.pptx")
    assert (v3["version"], v4["version"], v4["series_id"]) == (3, 4, v1["series_id"])
