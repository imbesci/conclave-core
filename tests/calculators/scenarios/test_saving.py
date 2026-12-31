from __future__ import annotations

import threading
from contextlib import contextmanager
from copy import deepcopy
from datetime import datetime

from tests.calculators.scenarios.helpers import _by_name, _get, _read, _revoked, _save, _simple_doc
from tests.conftest import ok


def test_scenario_save_conflict_base_version_overwrite_and_concurrency(cf, world):
    from fastapi.testclient import TestClient
    from session_svc import app as session_app_mod

    s, tag = cf.s, cf.tag
    v1 = s.post(
        f"/v1/spaces/{world['room']}/scenarios",
        json={"created_by": world["ana"], "template_id": "rate-shock", "title": f"Conflict Model {tag}"},
    ).json()
    assert v1["version"] == 1

    v2 = ok(_save(s, v1["scenario_id"], world["ben"], defaults={"rate_shock": 100}, base_version=1), 201)
    assert v2["version"] == 2

    r_conflict = _save(s, v1["scenario_id"], world["ana"], defaults={"rate_shock": 200}, base_version=1)
    assert r_conflict.status_code == 409, r_conflict.text
    detail = r_conflict.json()["detail"]
    assert (detail["code"], detail["version"], detail["saved_by"], detail["message"]) == (
        "newer_version",
        2,
        "Ben",
        "Ben saved version 2 while you were editing.",
    )
    datetime.fromisoformat(detail["saved_at"])
    assert len(_get(s, v2["scenario_id"], world["ana"])["versions"]) == 2

    assert (
        ok(
            _save(
                s,
                v1["scenario_id"],
                world["ana"],
                defaults={"rate_shock": 200},
                base_version=1,
                overwrite_newer=True,
            ),
            201,
        )["version"]
        == 3
    )
    v4 = ok(_save(s, v1["scenario_id"], world["ben"], defaults={"rate_shock": 250}), 201)
    assert v4["version"] == 4

    headers = {"Authorization": "Bearer test-token", "X-Conclave-Service": "tests"}
    start_gate, tx_gate = threading.Barrier(2, timeout=5), threading.Barrier(2, timeout=1.0)
    orig_tx = session_app_mod.db.tx

    @contextmanager
    def _barrier_tx():
        with orig_tx() as conn:
            yield conn
            try:
                tx_gate.wait()
            except threading.BrokenBarrierError:
                pass

    results: list[tuple[int, dict]] = []
    lock = threading.Lock()
    session_app_mod.db.tx = _barrier_tx
    try:

        def _save_t(who: str, shock: int):
            with TestClient(session_app_mod.app, headers=headers) as cli:
                start_gate.wait()
                r = _save(cli, v4["scenario_id"], who, defaults={"rate_shock": shock}, base_version=4)
                with lock:
                    results.append((r.status_code, r.json()))

        threads = [
            threading.Thread(target=_save_t, args=(world["ana"], 300)),
            threading.Thread(target=_save_t, args=(world["ben"], 350)),
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=15)
    finally:
        session_app_mod.db.tx = orig_tx

    assert sorted(code for code, _ in results) == [201, 409], f"Expected one 201 and one 409, got {results}"
    win = next(body for code, body in results if code == 201)
    lose = next(body for code, body in results if code == 409)
    assert (
        win["version"] == 5 and lose["detail"]["code"] == "newer_version" and lose["detail"]["version"] == 5
    )
    assert len(_get(s, win["scenario_id"], world["ana"])["versions"]) == 5

    task_id = cf.task(world["room"], world["ana"])["task_id"]
    _read(s, task_id, f"cred-{tag}", world["lbl_credit"])
    assert (
        ok(
            s.post(
                f"/v1/tasks/{task_id}/scenarios/{win['scenario_id']}/update",
                json={"note": "credit labeled update"},
            ),
            201,
        )["version"]
        == 6
    )
    with _revoked(s, world["ben"], world["g_credit"]):
        assert (
            ok(_save(s, win["scenario_id"], world["ben"], defaults={"rate_shock": 125}, base_version=5), 201)[
                "version"
            ]
            == 7
        )


def test_scenario_attribution_and_sources_are_server_controlled(cf, world):
    s, tag = cf.s, cf.tag
    forged_ana = {"id": world["ana"], "name": "Ana", "at": "1999-01-01T00:00:00+00:00"}

    raw = _simple_doc(f"Human Forgery {tag}")
    raw["inputs"][0]["set_by"] = forged_ana
    raw["inputs"][0]["source"] = {"server": "store1", "object_ref": "forged-ref", "quote": "80m"}
    raw["tables"] = [
        {
            "name": "pricing",
            "label": "Pricing grid",
            "keys": [2, 4],
            "values": [200, 350],
            "type": "bps",
            "source": {"server": "store1", "object_ref": "forged-tbl", "quote": "200 bps"},
        }
    ]
    raw["cases"][0]["by"] = forged_ana
    hc_doc = ok(
        s.post(f"/v1/spaces/{world['room']}/scenarios", json={"created_by": world["ben"], "document": raw}),
        201,
    )["document"]
    assert "source" not in hc_doc["inputs"][0] and "source" not in hc_doc["tables"][0]
    assert (
        hc_doc["inputs"][0]["set_by"]["id"] == world["ben"] and hc_doc["inputs"][0]["set_by"]["name"] == "Ben"
    )
    assert hc_doc["inputs"][0]["set_by"]["at"] != forged_ana["at"]
    datetime.fromisoformat(hc_doc["inputs"][0]["set_by"]["at"])
    assert (
        hc_doc["cases"][0]["by"]["id"] == world["ben"] and hc_doc["cases"][0]["by"]["at"] != forged_ana["at"]
    )
    datetime.fromisoformat(hc_doc["cases"][0]["by"]["at"])

    t1 = cf.task(world["room"], world["ana"])["task_id"]
    _read(
        s,
        t1,
        f"exp-a15-{tag}",
        world["lbl_credit"],
        {
            "kind": "sql_row",
            "title": "Deal",
            "fields": {"ebitda": "80m", "debt": "300m", "grid": "200 bps, 350 bps"},
        },
    )
    agent_doc = _simple_doc(
        f"Agent Attribution {tag}",
        source={"server": "store1", "object_ref": f"exp-a15-{tag}", "quote": "80m"},
    )
    agent_doc["inputs"][1]["source"] = {"server": "store1", "object_ref": f"exp-a15-{tag}", "quote": "300m"}
    agent_doc["inputs"][0]["set_by"] = forged_ana
    agent_doc["cases"][0]["by"] = forged_ana
    agent_doc["tables"] = [
        {
            "name": "pricing",
            "label": "Pricing grid",
            "keys": [2, 4],
            "values": [200, 350],
            "type": "bps",
            "source": {"server": "store1", "object_ref": f"exp-a15-{tag}", "quote": "200 bps, 350 bps"},
        }
    ]
    v1_id = ok(s.post(f"/v1/tasks/{t1}/scenarios", json={"document": agent_doc}), 201)["scenario_id"]
    v1 = _get(s, v1_id, world["ana"])
    assert "set_by" not in v1["document"]["inputs"][0] and "by" not in v1["document"]["cases"][0]
    assert (
        v1["document"]["inputs"][0]["source"]["task_id"] == t1
        and v1["document"]["tables"][0]["source"]["task_id"] == t1
    )

    v2 = _save(
        s,
        v1["scenario_id"],
        world["ana"],
        defaults={"ebitda": 95},
        cases=[*v1["document"]["cases"], {"name": "Ana Case", "values": {"shock": 150}}],
    ).json()
    v2_ebitda = _by_name(v2["document"]["inputs"], "ebitda")
    v2_ana_case = _by_name(v2["document"]["cases"], "Ana Case")
    assert (
        v2_ebitda["set_by"]["id"] == world["ana"]
        and "at" in v2_ebitda["set_by"]
        and "source" not in v2_ebitda
    )
    assert _by_name(v2["document"]["inputs"], "debt")["source"]["object_ref"] == f"exp-a15-{tag}"
    assert v2_ana_case["by"]["id"] == world["ana"] and "at" in v2_ana_case["by"]
    ana_ebitda_at, ana_case_at = v2_ebitda["set_by"]["at"], v2_ana_case["by"]["at"]

    forged = deepcopy(v2["document"])
    forged_2001 = {"id": world["ana"], "name": "Ana", "at": "2001-01-01T00:00:00+00:00"}
    rate_in = _by_name(forged["inputs"], "rate")
    rate_in["set_by"], rate_in["source"] = (
        forged_2001,
        {"server": "store1", "object_ref": "fake-rate", "quote": "7.5%"},
    )
    shock_in = _by_name(forged["inputs"], "shock")
    shock_in["default"], shock_in["set_by"], shock_in["source"] = (
        50,
        forged_2001,
        {"server": "store1", "object_ref": "fake-shock", "quote": "50 bps"},
    )
    _by_name(forged["cases"], "Downside")["by"] = forged_2001
    forged["tables"][0]["values"] = [250, 400]

    v3 = _save(s, v2["scenario_id"], world["ben"], document=forged).json()
    v3_doc = v3["document"]
    v3_shock = _by_name(v3_doc["inputs"], "shock")
    assert _by_name(v3_doc["inputs"], "ebitda")["set_by"] == {
        "id": world["ana"],
        "name": "Ana",
        "at": ana_ebitda_at,
    }
    assert _by_name(v3_doc["inputs"], "debt")["source"]["object_ref"] == f"exp-a15-{tag}"
    assert "set_by" not in _by_name(v3_doc["inputs"], "rate") and "source" not in _by_name(
        v3_doc["inputs"], "rate"
    )
    assert (
        v3_shock["set_by"]["id"] == world["ben"]
        and v3_shock["set_by"]["at"] != forged_2001["at"]
        and "source" not in v3_shock
    )
    assert "by" not in _by_name(v3_doc["cases"], "Downside")
    assert _by_name(v3_doc["cases"], "Ana Case")["by"] == {
        "id": world["ana"],
        "name": "Ana",
        "at": ana_case_at,
    }
    assert "source" not in v3_doc["tables"][0]

    t2 = cf.task(world["room"], world["ana"])["task_id"]
    upd_inputs, upd_cases = deepcopy(v3_doc["inputs"]), deepcopy(v3_doc["cases"])
    _by_name(upd_inputs, "ebitda")["default"] = 120
    _by_name(upd_inputs, "debt")["default"] = 350
    _by_name(upd_cases, "Ana Case")["values"] = {"shock": 300}

    v4_id = ok(
        s.post(
            f"/v1/tasks/{t2}/scenarios/{v3['scenario_id']}/update",
            json={"inputs": upd_inputs, "cases": upd_cases},
        ),
        201,
    )["scenario_id"]
    v4 = _get(s, v4_id, world["ana"])
    v4_doc = v4["document"]
    assert "set_by" not in _by_name(v4_doc["inputs"], "ebitda")
    assert "source" not in _by_name(v4_doc["inputs"], "debt")
    assert _by_name(v4_doc["inputs"], "shock")["set_by"] == v3_shock["set_by"]
    assert "by" not in _by_name(v4_doc["cases"], "Ana Case")

    smuggle_inputs = deepcopy(v4_doc["inputs"])
    d_in = _by_name(smuggle_inputs, "debt")
    d_in["default"] = 375
    d_in["source"] = {"server": "store1", "object_ref": f"exp-a15-{tag}", "quote": "300m", "task_id": t1}
    r_smuggle = s.post(
        f"/v1/tasks/{t2}/scenarios/{v4['scenario_id']}/update", json={"inputs": smuggle_inputs}
    )
    assert r_smuggle.status_code == 422 and "did not read" in str(r_smuggle.json())

    _read(
        s,
        t2,
        f"exp-a15-new-{tag}",
        world["lbl_credit"],
        {"kind": "sql_row", "title": "Deal Updated", "fields": {"debt": "375m"}},
    )
    d_in["source"] = {"server": "store1", "object_ref": f"exp-a15-new-{tag}", "quote": "375m"}
    v5_id = ok(
        s.post(f"/v1/tasks/{t2}/scenarios/{v4['scenario_id']}/update", json={"inputs": smuggle_inputs}), 201
    )["scenario_id"]
    v5_debt = _by_name(_get(s, v5_id, world["ana"])["document"]["inputs"], "debt")
    assert v5_debt["source"]["task_id"] == t2 and v5_debt["source"]["object_ref"] == f"exp-a15-new-{tag}"
