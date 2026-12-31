from __future__ import annotations

import pytest

from tests.calculators.scenarios.helpers import _add_member, _revoked
from tests.conftest import ok


@pytest.mark.parametrize("what", ["scenarios", "diagrams"])
def test_one_list_across_rooms_shows_what_each_rooms_own_list_does(cf, what):
    s = cf.s
    group = cf.group("lists")
    ana, late = cf.principal("lana", groups=[group]), cf.principal("llate", groups=[group])
    label = cf.label([group])
    solo, shared, archived, others = (cf.space(ana, name=n) for n in ("Solo", "Shared", "Old", "Not hers"))
    hers = cf.space(late, name="Late's own")
    id_key = what[:-1] + "_id"

    def make(room, title, who=ana):
        template = s.get(f"/v1/{what}/templates").json()[0]
        body = {
            "template_id": template.get("id") or template["template_id"],
            "title": title,
            "created_by": who,
        }
        return ok(s.post(f"/v1/spaces/{room}/{what}", json=body), 201)[id_key]

    def rooms_own(viewer, **params):
        found = []
        for room in (solo, shared, archived, others, hers):
            r = s.get(f"/v1/spaces/{room}/{what}", params={"viewer": viewer, **params})
            found += r.json() if r.status_code == 200 and room != archived else []
        return sorted(found, key=lambda x: x["created_at"], reverse=True)

    def across(viewer, **params):
        return ok(s.get(f"/v1/{what}", params={"viewer": viewer, **params}))

    early = make(shared, "Before the late one joined")
    labelled = make(solo, "Labelled Plan")
    make(others, "Leverage")
    make(archived, "Archived")
    cf.sql("update space set archived_at = now() where space_id = %s", archived)
    _add_member(s, shared, late, ana)
    seen = make(shared, "After they joined")
    make(hers, "Their own", late)
    cf.sql("update artifact set label_ids = %s where artifact_id = %s", [label], labelled)

    for viewer in (ana, late):
        assert across(viewer) == rooms_own(viewer)
        assert across(viewer, q="PLAN") == rooms_own(viewer, q="PLAN")
    assert len(across(ana)) == 4 and len(across(ana, limit=2)) == 2
    ids = {x[id_key] for x in across(late)}
    assert seen in ids and early not in ids
    assert [x[id_key] for x in across(ana, q="labelled")] == [labelled]
    with _revoked(s, ana, group):
        assert labelled not in {x[id_key] for x in across(ana)} and across(ana) == rooms_own(ana)
    assert s.get(f"/v1/{what}", params={"viewer": "nobody"}).status_code == 404

    if what == "scenarios":
        cf.sql(
            """insert into feature_flag_rule (rule_id, feature_key, scope_kind, scope_id, effect)
               values ('r-lists', 'calculators', 'space', %s, 'deny')""",
            shared,
        )
        try:
            assert s.get(f"/v1/spaces/{shared}/{what}", params={"viewer": ana}).status_code == 403
            assert across(ana) == rooms_own(ana) and seen not in {x[id_key] for x in across(ana)}
        finally:
            cf.sql("delete from feature_flag_rule where rule_id = 'r-lists'")
