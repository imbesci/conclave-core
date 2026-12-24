"""The shared citation checker: what counts as "the source says so"."""

from __future__ import annotations

from decimal import Decimal

import pytest
from conclave_contracts import EvidenceRef
from session_svc.evidence import check_evidence, figure_supported, figures_in, match_quote

CALL = """Revenue for the full year was $1.18 billion, up 9.4%. Net leverage ended the quarter at 4.10x, and we
expect to reach 3.50x by year-end 2027. Cold-chain margins were 18.2 percent. Free cash flow was ($12.5) million.
The spread widened 45 bps. Head-\ncount stayed at 1,204."""
TABLE = "Q4 results ($M) | Revenue | 344 | Adj. EBITDA | 57.4 | Margin (%) | 16.7"


def one(text: str):
    (f,) = figures_in(text)
    return f


@pytest.mark.parametrize(
    ("text", "value", "kind"),
    [
        ("$1.18B", "1180000000", "amount"),
        ("4.10x", "4.10", "multiple"),
        ("18.2 percent", "18.2", "percent"),
        ("45 bps", "0.45", "percent"),
        ("($12.5) million", "-12.5", "amount"),
        ("-3.5%", "-3.5", "percent"),
        ("1,204", "1204", "amount"),
    ],
)
def test_figures_are_read_with_scale_and_sign(text, value, kind):
    f = figures_in(text)[0]
    assert (f.value, f.kind) == (Decimal(value), kind)


@pytest.mark.parametrize("claim", ["$1.18B", "$1.2 billion", "4.1x", "4.10x", "18.2%", "18%", "0.45%", "1,204"])
def test_a_figure_or_its_rounding_is_supported(claim):
    assert figure_supported(one(claim), CALL)


@pytest.mark.parametrize("claim", ["$1.19B", "4.2x", "4.12x", "18.3%", "$1.18M", "4.10%", "9.4x", "1,205"])
def test_a_wrong_number_unit_or_false_precision_is_not(claim):
    assert not figure_supported(one(claim), CALL)


@pytest.mark.parametrize(("claim", "ok"), [("$344M", True), ("$57M", True), ("16.7%", True), ("$345M", False), ("17.7%", False)])
def test_table_numbers_take_their_unit_from_the_header(claim, ok):
    assert figure_supported(one(claim), TABLE) is ok


def test_quotes_survive_typography_but_not_changed_numbers():
    assert match_quote("Net leverage ended the quarter at 4.10x", CALL) == "exact"
    assert match_quote("net  leverage ended\nthe quarter at 4.10x", CALL) == "exact"
    assert match_quote("Headcount stayed at 1,204", CALL) == "exact"
    assert match_quote("Net leverage ended this quarter at 4.10x, and we expect to reach 3.50x", CALL) == "close"
    assert match_quote("Net leverage ended the quarter at 4.90x, and we expect to reach 3.50x", CALL) == "missing"
    assert match_quote("Management is confident about demand", CALL) == "missing"
    assert match_quote("anything", "") == "no_source"


def test_only_what_the_run_itself_read_can_confirm_a_quote(apps):
    from session_svc.app import db

    s = apps["session"]
    s.post("/v1/principals", json={"principal_id": "ev_ada", "display_name": "Ada", "groups": []}).raise_for_status()
    s.post("/v1/agent-definitions", json={"role": "ev_role", "version": 1, "tools": ["docs.read"]}).raise_for_status()
    room = s.post(
        "/v1/spaces", json={"kind": "private", "name": "Ev", "created_by": "ev_ada", "members": ["ev_ada"]}
    ).json()["space_id"]
    a, b = (
        s.post("/v1/tasks", json={"space_id": room, "requested_by": "ev_ada", "agent_role": "ev_role"}).json()["task_id"]
        for _ in range(2)
    )
    lbl = apps["policy"].post("/v1/labels:intern", json={"all_of": [], "any_of": []}).json()["label_id"]
    s.post(
        f"/v1/tasks/{a}/reads",
        json={"server": "room_files", "items": [
            {"label_id": lbl, "object_ref": "art_1#4", "evidence": {"kind": "passage", "artifact_id": "art_1", "page": 4, "text": CALL}},
            {"label_id": lbl, "object_ref": "art_1#9", "evidence": {"kind": "passage", "artifact_id": "art_1", "page": 9, "text": "Other"}},
        ]},
    ).raise_for_status()  # fmt: skip
    ref = EvidenceRef(server="room_files", object_ref="art_1", artifact_id="art_1", page=4, quote="ended the quarter at 4.10x")
    with db.tx() as conn:
        assert check_evidence(conn, a, ref) == "exact"
        assert check_evidence(conn, a, ref.model_copy(update={"page": 9})) == "missing"
        assert check_evidence(conn, b, ref) == "no_source"
        rows = conn.execute("select evidence from read_log where root_task_id = %s", (a,)).fetchall()
        assert len(rows) == 2
