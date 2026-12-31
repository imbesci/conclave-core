"""Calculators that are required for a figure: approval, what agents are told, the record of runs, the check of answers."""

from __future__ import annotations

import time

import pytest
from session_svc.calculators.house import answer_check, delivery, figures, numbers, stated
from session_svc.calculators.model import formats, normalising, values

from tests.conftest import CoreFactory, ok

P = "hc_"


def irr_doc(title: str = "Net IRR (house method)") -> dict:
    return {
        "title": title,
        "inputs": [
            {"name": "gross_irr", "label": "Gross IRR", "type": "percent", "default": 15},
            {"name": "fee_drag", "label": "Fee drag", "type": "percent", "default": 2, "min": 0, "max": 6},
        ],
        "formulas": [
            {"name": "net_irr", "label": "Net IRR", "formula": "gross_irr - fee_drag", "format": "percent"}
        ],
        "outputs": [{"name": "net_irr", "label": "Net IRR", "format": "percent", "headline": True}],
    }


GOLDEN = [
    {"name": "base", "inputs": {"gross_irr": 15}, "expect": {"net_irr": {"value": 13.0, "tolerance": 0.01}}}
]


@pytest.mark.parametrize(
    ("text", "want"),
    [
        ("Net IRR is 14.2%.", ["14.2%"]),
        ("The **net IRR** comes to **14.2%** (`calc_ab12cd`).", ["14.2%"]),
        ("We get a 14.2% net IRR after fees.", ["14.2%"]),
        ("Net-IRR: 14.2 per cent", ["14.2 per cent"]),
        ("## Net IRR\n\n14.2%, after fees.", ["14.2%"]),
        ("Net IRR with fees at 2% is 14.2%.", ["14.2%"]),
        ("In 2026 the net IRR for Fund 4 was 14.2%.", ["14.2%"]),
        (
            "| Metric | Base | Down |\n|---|---|---|\n| Net IRR | 14.2% | 9.1% |\n| MOIC | 1.9x | 1.4x |",
            ["14.2%", "9.1%"],
        ),
        (
            "| Fund | Net IRR (%) | MOIC |\n|---|---|---|\n| IV | 14.2 | 1.9x |\n| V | 11.0 | 1.5x |",
            ["14.2", "11.0"],
        ),
        ("The Net IRR, assuming a 5-year hold, exit at 9.5x and fees of 2%, is 12.4%.", ["12.4%"]),
        ("Net IRR is 14.2% (target 15%).", ["14.2%"]),
        ("Net IRR is 14.2% vs a market median of 11%.", ["14.2%"]),
        ("Net IRR\n\n14.2%", ["14.2%"]),
        ("Net IRR would be 14.2%.", ["14.2%"]),
        ("Our target Net IRR is 15%.", []),
        ("The hurdle is a Net IRR of 8%.", []),
        ("The LPA requires a Net IRR of at least 8% before carry.", []),
        ("A Net IRR above 15% would clear the hurdle.", []),
        ("The minimum Net IRR is 12%, and Net IRR must stay above 12.5%.", []),
        ("The net IRR won't reach 15%; it is 12.4%.", []),
        ("We need at least a 15% net IRR.", []),
        ("The net IRR target is 15%.", []),
        ("It clears the 15% net IRR hurdle.", []),
        ("Net IRR rose by 2.1%.", []),
        ("I couldn't work out the net IRR because only 45% of the cash flows are dated.", []),
        ("Net IRR is lower than the gross IRR of 18%.", []),
        ("Gross IRR is 18%.", []),
        ("Net IRR in 2026 and 2027, over 5 years.", []),
        ("```\nnet IRR 14.2%\n```", []),
        ("| Metric | Target | Change |\n|---|---|---|\n| Net IRR | 15% | 1.2% |", []),
    ],
)
def test_finds_what_an_answer_states(text, want):
    found = stated.stated(
        text, ["Net IRR"], lambda _name, n, table: numbers._fits(n, {"percent"}, table=table)
    )["Net IRR"]
    assert [n.text for n, _table in found] == want


def test_the_next_figures_name_is_not_a_yardstick():
    found = stated.stated(
        "Net IRR is 14.2% and covenant headroom is $41.3m.", ["Net IRR", "Covenant headroom"]
    )
    assert [[n.text for n, _ in found[f]] for f in found] == [["14.2%"], ["$41.3m"]]


@pytest.mark.parametrize(
    "text",
    [
        "Net IRR is 5" + " " * 59_000 + "x",
        "Net IRR 14.2%" + "\t" * 59_000 + "x",
        "[" * 59_000,
        "[a](" * 15_000,
        "a|b\n" + "-" * 59_000 + "x",
        "net IRR " * 7_000,
        "net IRR 5% " * 5_000,
        "1" * 59_000,
        "1,111" * 11_000,
        "|" * 30_000 + "\n" + "|-" * 15_000,
        "`" * 59_000,
        "net IRR, " + "a, " * 19_000,
        "```\n" * 14_000,
        "a-" * 29_000 + "net IRR",
    ],
)
def test_no_text_takes_long_to_read(text):
    began = time.perf_counter()
    stated.stated(text, ["Net IRR", "DSCR"])
    assert time.perf_counter() - began < 2


def test_longer_name_wins():
    found = stated.stated("Gross IRR is 18% and IRR is 14%.", ["IRR", "Gross IRR"])
    assert [n.text for n, _ in found["IRR"]] == ["14%"] and [n.text for n, _ in found["Gross IRR"]] == ["18%"]


def _r(value, fmt, text, unit=""):
    return {"value": value, "format": fmt, "text": text, "unit": unit}


@pytest.mark.parametrize(
    ("said", "result", "want"),
    [
        ("14.2%", _r(0.14237, "percent", "14.2%"), True),
        ("14%", _r(0.14237, "percent", "14.2%"), True),
        ("14.3%", _r(0.14237, "percent", "14.2%"), False),
        ("1,424 bps", _r(0.14237, "percent", "14.2%"), True),
        ("about 14.4%", _r(0.14237, "percent", "14.2%"), True),
        ("1.35x", _r(1.349, "multiple", "1.35x"), True),
        ("$412m", _r(412.04, "currency", "$412.0m", "$m"), True),
        ("$0.41bn", _r(412.04, "currency", "$412.0m", "$m"), True),
        ("$412k", _r(412.04, "currency", "$412.0m", "$m"), False),
        ("$412.0 million", _r(412_040_000, "currency", "$412,040,000", "$"), True),
        ("(3.2%)", _r(-0.032, "percent", "-3.2%"), True),
        ("14.2%", _r(None, "percent", "Can't be calculated"), False),
    ],
)
def test_agrees_at_the_precision_written(said, result, want):
    assert numbers.agrees(next(numbers.numbers(said)), result) is want


def test_names_of_figures():
    assert figures.clean_figures([" Net  IRR ", "net-irr", "Covenant\nheadroom"]) == [
        "Net IRR",
        "Covenant headroom",
    ]
    for bad in (["ab"], ["x" * 61], ["12345"], [f"Figure {c}{c}" for c in "abcdefghijk"]):
        with pytest.raises(Exception, match="figure"):
            figures.clean_figures(bad)


def test_only_a_limit_the_author_set_stops_a_run():
    model = normalising.load(normalising.normalise(irr_doc())[0])
    assert values.suggested_ends(model.inputs["gross_irr"]) == {"min", "max"}
    assert "max" not in values.suggested_ends(model.inputs["fee_drag"])
    out, warnings = model.read_values_freely({"gross_irr": 85, "fee_drag": 1})
    assert out == {"gross_irr": 85, "fee_drag": 1} and len(warnings) == 1 and "Gross IRR: 85%" in warnings[0]
    with pytest.raises(formats.ScenarioProblems):
        model.read_values_freely({"fee_drag": 9})
    with pytest.raises(formats.ScenarioProblems):
        model.read_values({"gross_irr": 85})


def test_whose_limit_it_is_survives_saving():
    def saved(**inp):
        doc = irr_doc()
        doc["inputs"][0].update(inp)
        return normalising.normalise(doc)[0]["inputs"][0]

    first = saved()
    assert first["suggested"] == {"min": first["min"], "max": first["max"]} and values.suggested_ends(
        first
    ) == {
        "min",
        "max",
    }
    assert saved(**first) == first
    assert values.suggested_ends(saved(**{**first, "max": 40})) == {"min"}
    assert values.suggested_ends(saved(min=0, max=first["max"])) == set()
    assert saved(**{**first, "default": 90})["max"] >= 90
    assert values.suggested_ends({k: v for k, v in first.items() if k != "suggested"}) == set()


@pytest.fixture(scope="module")
def env(apps, db_sql):
    f = CoreFactory(apps)
    s = f.s
    f.group(P + "credit", "Credit", raw=True)
    f.label([P + "credit"])
    for who in ("ana", "ben2", "boss"):
        f.principal(P + who, f"HC {who.title()}", groups=[P + "credit"], raw=True)
    ok(
        s.post(
            "/v1/divisions",
            json={
                "actor": "system",
                "division_id": P + "credit",
                "display_name": "HC Credit",
                "group_ids": [P + "credit"],
                "max_concurrent_tasks_per_room": 50,
            },
        )
    )
    f.role(P + "boss", "division_admin", P + "credit")
    ok(
        s.post(
            "/v1/agent-definitions",
            json={
                "role": "hc_lead",
                "version": 1,
                "tools": ["scenarios.list", "scenarios.run"],
                "model": "m",
                "description": "d",
            },
        )
    )
    room = f.space(
        P + "ana",
        [P + "ben2"],
        name="HC Desk",
        kind="division",
        division_id=P + "credit",
        admission=[[P + "credit"]],
    )
    mine = ok(
        s.post(
            "/v1/calculators",
            json={
                "actor": P + "ana",
                "slug": "net-irr",
                "document": irr_doc(),
                "test_cases": GOLDEN,
                "when_to_use": "Fund net returns",
            },
        ),
        201,
    )
    e = {"s": s, "f": f, "sql": db_sql, "room": room, "mine": mine["calc_id"]}
    req = ok(promote(e, desired_agent_discoverable=True, desired_required_for=["Net IRR"]), 201)["request"]
    assert req["desired_required_for"] == ["Net IRR"]
    assert {"field": "required_for", "before": None, "after": ["Net IRR"]} not in req["diff"][
        "metadata_changed"
    ]
    e["shared"] = approve(e, req["request_id"])["applied_calc_id"]
    return e


def promote(e, calc=None, **kw):
    body = {
        "actor": P + "ana",
        "target_scope": "division",
        "target_division_id": P + "credit",
        "target_slug": "net-irr",
        **kw,
    }
    return e["s"].post(f"/v1/calculators/{calc or e['mine']}/promotions", json=body)


def approve(e, request_id):
    return ok(
        e["s"].post(
            f"/v1/calculator-promotions/{request_id}/decide", json={"principal_id": P + "boss", "allow": True}
        )
    )["request"]


def task(e, space=None):
    return e["f"].task(space or e["room"], P + "ana", role="hc_lead")["task_id"]


def run(e, tid, **inputs):
    return ok(e["s"].post(f"/v1/tasks/{tid}/scenarios/run", json={"slug": "net-irr", "inputs": inputs}))


def check(e, tid, text):
    return ok(e["s"].post(f"/v1/tasks/{tid}/calculators/check", json={"text": text}))["missing"]


def deliver(e, tid, text, **kw):
    ok(e["s"].post(f"/v1/tasks/{tid}/deliver", json={"author": "agent:lead", "body": {"text": text, **kw}}))
    return e["sql"]("select body from message where task_id = %s and kind = 'agent'", tid)[0]["body"]


def test_required_needs_approval_to_set_and_none_to_clear(env):
    s = env["s"]
    calc = ok(s.get(f"/v1/calculators/{env['shared']}", params={"viewer": P + "ana"}))
    assert calc["required_for"] == ["Net IRR"]
    assert (
        s.patch(
            f"/v1/calculators/{env['mine']}", json={"actor": P + "ana", "required_for": ["Net IRR"]}
        ).status_code
        == 400
    )
    url = f"/v1/calculators/{env['shared']}"
    assert s.patch(url, json={"actor": P + "boss", "required_for": ["Net IRR", "MOIC"]}).status_code == 409
    assert ok(s.patch(url, json={"actor": P + "boss", "required_for": []}))["required_for"] == []
    assert check(env, task(env), "Net IRR is 14.2%.") == []
    req = ok(
        promote(env, env["shared"], request_kind="enable_discovery", desired_required_for=["Net IRR"]), 201
    )["request"]
    assert {"field": "required_for", "before": [], "after": ["Net IRR"]} in req["diff"]["metadata_changed"]
    inbox = ok(s.get("/v1/inbox", params={"principal_id": P + "boss"}))["calculator_promotions"]
    assert next(r for r in inbox if r["request_id"] == req["request_id"])["desired_required_for"] == [
        "Net IRR"
    ]
    approve(env, req["request_id"])
    assert len(check(env, task(env), "Net IRR is 14.2%.")) == 1


def test_update_keeps_the_figures_unless_it_names_them(env):
    req = ok(promote(env, desired_agent_discoverable=True), 201)["request"]
    assert (req["request_kind"], req["desired_required_for"]) == ("update", ["Net IRR"])
    ok(env["s"].post(f"/v1/calculator-promotions/{req['request_id']}/cancel", json={"actor": P + "ana"}))
    assert promote(env, desired_agent_discoverable=False, desired_required_for=["Net IRR"]).status_code == 422
    assert (
        promote(
            env, target_slug="other-irr", desired_agent_discoverable=True, desired_required_for=["net irr"]
        ).status_code
        == 409
    )


def test_a_personal_copy_does_not_take_its_place(env):
    s, me = env["s"], env["f"].space(P + "ana", name="HC mine", kind="personal")
    ok(s.patch(f"/v1/calculators/{env['mine']}", json={"actor": P + "ana", "agent_discoverable": True}))
    listed = [c for c in ok(s.get(f"/v1/tasks/{task(env, me)}/calculators")) if c.get("slug") == "net-irr"]
    assert [(c["scope"], c["required_for"]) for c in listed] == [("division", ["Net IRR"])]
    ok(s.patch(f"/v1/calculators/{env['mine']}", json={"actor": P + "ana", "agent_discoverable": False}))


def test_search_goes_by_words(env):
    tid = task(env)

    def find(q):
        return ok(env["s"].post(f"/v1/tasks/{tid}/scenarios/list", json={"query": q}))

    for q in ("net irr", "calculate the IRR net of fees", "irrs", "gross IRR input", "fund returns"):
        assert find(q)["calculators"][0]["slug"] == "net-irr", q
    miss = find("weather forecast")
    assert miss["calculators"] == [] and "without a query" in miss["note"]
    shown = find("net irr")["calculators"][0]
    gross, fee = shown["inputs"]
    assert "max" not in gross and fee["max"] == 6 and shown["required_for"] == ["Net IRR"]


def test_run_says_what_was_an_example_and_keeps_each_run(env):
    tid = task(env)
    one = run(env, tid, gross_irr=85)
    assert one["example_inputs"] == ["fee_drag"] and "Fee drag (2%)" in one["example_inputs_notice"]
    assert "outside the usual range" in one["warnings"][0] and one["results"][0]["text"] == "83.0%"
    assert run(env, tid, gross_irr=85)["run_id"] == one["run_id"]
    two = run(env, tid, gross_irr=16, fee_drag=2)
    assert two["run_id"] != one["run_id"] and "example_inputs" not in two
    batch = ok(
        env["s"].post(
            f"/v1/tasks/{tid}/scenarios/run",
            json={
                "slug": "net-irr",
                "batch": [
                    {"label": "Down", "inputs": {"gross_irr": 9}},
                    {"label": "Up", "inputs": {"gross_irr": 21}},
                ],
            },
        )
    )
    assert len({r["run_id"] for r in batch["batch_results"]}) == 2
    assert (
        env["sql"]("select count(*)::int as n from calculation_run where root_task_id = %s", tid)[0]["n"] == 4
    )


def test_answer_without_the_calculator_is_labelled(env):
    tid = task(env)
    missing = check(env, tid, "Net IRR is 14.2%.")
    assert [(m["figure"], m["status"], m["slug"]) for m in missing] == [("Net IRR", "not_run", "net-irr")]
    body = deliver(env, tid, "Net IRR is 14.2%.", calculations=[{"title": "made up"}])
    assert body["house_figures"][0]["stated"] == "14.2%" and "calculations" not in body


def test_answer_with_the_calculator_shows_the_proof(env):
    tid = task(env)
    r = run(env, tid, gross_irr=16.2, fee_drag=2)
    run(env, tid, gross_irr=30, fee_drag=2)
    text = f"Net IRR is 14.2% `{r['run_id']}`."
    assert check(env, tid, text) == []
    body = deliver(env, tid, text)
    assert "house_figures" not in body
    proof = body["calculations"][0]
    assert (proof["run_id"], proof["slug"], proof["version"]) == (r["run_id"], "net-irr", 1)
    assert proof["inputs"][0] == {"name": "gross_irr", "label": "Gross IRR", "text": "16.2%"}
    assert proof["results"] == [{"name": "net_irr", "label": "Net IRR", "text": "14.2%"}]
    assert check(env, task(env), "As before, net IRR is 14.2%.") == []


def test_wrong_and_example_figures(env):
    tid = task(env)
    run(env, tid)
    assert check(env, tid, "Net IRR is 13%.")[0]["status"] == "example"
    run(env, tid, gross_irr=20)
    assert check(env, tid, "Net IRR is 25.5%.")[0]["status"] == "mismatch"
    assert check(env, tid, "Net IRR is 18%.") == []


def test_a_figure_somebody_else_gave_is_not_the_agents(env):
    tid = task(env)
    env["sql"](
        """insert into message (message_id, space_id, epoch, author, kind, body, task_id)
           select 'msg_hc_prompt', space_id, epoch, requested_by, 'task', '{"prompt": "The deck says net IRR is 17.7%% now. Is that high?"}', task_id
           from task where task_id = %s""",
        tid,
    )
    assert check(env, tid, "A net IRR of 17.7% is high.") == []
    assert len(check(env, tid, "Net IRR is 12.2%.")) == 1
    ok(
        env["s"].post(
            f"/v1/tasks/{tid}/reads",
            json={
                "server": "docs",
                "items": [
                    {"object_ref": "doc-1", "evidence": {"text": "Reported net IRR: 12.2% as of June"}}
                ],
            },
        )
    )
    assert check(env, tid, "Net IRR is 12.2%.") == []


def test_paused_or_switched_off_means_no_rule(env):
    s = env["s"]
    env["sql"]("update calculator_def set agent_discoverable = false where calc_id = %s", env["shared"])
    assert check(env, task(env), "Net IRR is 14.9%.") == []
    env["sql"]("update calculator_def set agent_discoverable = true where calc_id = %s", env["shared"])
    env["sql"]("update feature_flag set default_enabled = false where feature_key = 'calculators'")
    try:
        assert check(env, task(env), "Net IRR is 14.9%.") == []
    finally:
        env["sql"]("update feature_flag set default_enabled = true where feature_key = 'calculators'")
    assert s.get(f"/v1/tasks/{task(env)}/calculators").status_code == 200


def test_a_failing_check_never_loses_the_answer(env, monkeypatch):
    monkeypatch.setattr(delivery, "check_answer", lambda *a, **k: 1 / 0)
    assert deliver(env, task(env), "Net IRR is 14.2%.")["text"] == "Net IRR is 14.2%."


def test_a_rooms_own_rule_cannot_replace_a_wider_one(env):
    s = env["s"]
    room = {
        "target_scope": "space",
        "target_division_id": None,
        "target_space_id": env["room"],
        "desired_agent_discoverable": True,
    }
    assert "belongs to" in promote(env, **room, desired_required_for=["Quick check"]).json()["detail"]
    assert (
        "already"
        in promote(env, **room, target_slug="my-irr", desired_required_for=["Net IRR"]).json()["detail"]
    )
    env["sql"]("update calculator_def set required_for = '{}' where calc_id = %s", env["shared"])
    req = ok(promote(env, **room, desired_required_for=["Net IRR", "Quick check"]), 201)["request"]
    env["sql"](
        """update calculator_promotion_request set status = 'approved', current_stage = 1,
           stages = jsonb_set(stages, '{0,status}', '"approved"') where request_id = %s""",
        req["request_id"],
    )
    ok(s.post(f"/v1/internal/calculator-promotions/{req['request_id']}/apply", json={}))
    env["sql"]("update calculator_def set required_for = '{\"Net IRR\"}' where calc_id = %s", env["shared"])
    tid = task(env)
    listed = [c for c in ok(s.get(f"/v1/tasks/{tid}/calculators")) if c.get("slug") == "net-irr"]
    assert [(c["scope"], c["required_for"]) for c in listed] == [("division", ["Net IRR"])]
    assert check(env, tid, "Net IRR is 14.9%.")[0]["calc_id"] == env["shared"]
    env["sql"]("update calculator_def set status = 'archived' where scope = 'space' and slug = 'net-irr'")


def test_a_waiting_request_does_not_undo_stop_requiring(env):
    req = ok(promote(env, desired_agent_discoverable=True), 201)["request"]
    url = f"/v1/calculators/{env['shared']}"
    ok(env["s"].patch(url, json={"actor": P + "boss", "required_for": []}))
    approve(env, req["request_id"])
    assert ok(env["s"].get(url, params={"viewer": P + "ana"}))["required_for"] == []
    env["sql"]("update calculator_def set required_for = '{\"Net IRR\"}' where calc_id = %s", env["shared"])


def test_hundreds_of_cases_do_not_hide_the_run_that_counts(env):
    tid = task(env)
    text = f"Net IRR is 14.2% `{run(env, tid, gross_irr=16.2, fee_drag=2)['run_id']}`."
    for k in range(11):
        batch = [
            {"label": f"c{k}-{i}", "inputs": {"gross_irr": 20 + k + i / 100, "fee_drag": 1}}
            for i in range(50)
        ]
        ok(env["s"].post(f"/v1/tasks/{tid}/scenarios/run", json={"slug": "net-irr", "batch": batch}))
    assert check(env, tid, text) == [] and check(env, tid, "Net IRR is 14.2%.") == []
    assert [c["results"][0]["text"] for c in deliver(env, tid, text)["calculations"]] == ["14.2%"]


def test_the_note_goes_where_only_text_is_shown(env):
    deliver(env, task(env), "Net IRR is 14.3%.")
    turns = ok(env["s"].get(f"/v1/tasks/{task(env)}/history"))["turns"]
    assert any(t["text"].startswith("Net IRR: not worked out with the house calculator.") for t in turns)


def test_an_answer_that_leaves_the_room_leaves_the_calculator_behind():
    out = delivery.without_the_room(
        answer_check.Checked(
            runs=[{"run_id": "r", "title": "T", "slug": "s", "calc_id": "c", "inputs": []}],
            missing=[
                {
                    "figure": "Net IRR",
                    "status": "not_run",
                    "stated": "1%",
                    "title": "T",
                    "slug": "s",
                    "calc_id": "c",
                }
            ],
        )
    )
    assert out.runs == [{"run_id": "r", "title": "T", "inputs": []}] and out.missing == [
        {"figure": "Net IRR", "status": "not_run", "stated": "1%"}
    ]
