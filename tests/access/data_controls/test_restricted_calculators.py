from __future__ import annotations

from tests.conftest import ok


def test_library_calculators_with_restricted_text_are_labelled_or_refused(mp):
    """Restricted wording in a library calculator: whoever may read it can save it, anyone else gets a 403."""
    s, alice, bob, carol, admin = mp["s"], mp["alice"], mp["bob"], mp["carol"], mp["admin"]
    g_team, g_titan = mp["g_team"], mp["g_titan"]
    secret = f"Project {mp['titan_code']} terms"
    doc = {
        "title": "Net return",
        "description": "Return after fees",
        "inputs": [
            {"name": "gross", "label": "Gross", "type": "percent", "default": 15.0, "min": 0, "max": 50},
            {"name": "fee", "label": "Fee", "type": "percent", "default": 2.0, "min": 0, "max": 5},
        ],
        "formulas": [{"name": "net", "label": "Net", "formula": "gross - fee", "format": "percent"}],
        "outputs": [{"name": "net", "label": "Net", "format": "percent", "headline": True}],
    }
    golden = [
        {"name": "Base", "inputs": {"gross": 15.0}, "expect": {"net": {"value": 13.0, "tolerance": 0.01}}}
    ]

    def create(who, slug, **kw):
        return s.post(
            "/v1/calculators", json={"actor": who, "slug": slug, "document": doc, "test_cases": golden, **kw}
        )

    def labels(calc_id):
        with mp["cf"].tx() as conn:
            return conn.execute(
                "select label_ids from calculator_def where calc_id = %s", (calc_id,)
            ).fetchone()["label_ids"]

    assert create(carol, "secret-new", when_to_use=secret).status_code == 403
    assert labels(ok(create(alice, "secret-new", when_to_use=secret), 201)["calc_id"])

    for who, allowed in ((carol, False), (alice, True)):
        edited, versioned = (ok(create(who, slug), 201)["calc_id"] for slug in ("to-edit", "to-version"))
        patch = s.patch(f"/v1/calculators/{edited}", json={"actor": who, "when_to_use": secret})
        version = s.post(
            f"/v1/calculators/{versioned}/versions",
            json={"actor": who, "document": doc, "change_note": secret},
        )
        assert (patch.status_code, version.status_code) == ((200, 201) if allowed else (403, 403)), (
            patch.text,
            version.text,
        )
        assert bool(labels(edited)) is allowed
        assert bool(labels(versioned)) is allowed

    def promote(who, group, slug, **kw):
        calc = ok(create(who, slug), 201)["calc_id"]
        return s.post(
            f"/v1/calculators/{calc}/promotions",
            json={"actor": who, "target_scope": "group", "target_group_id": group, "target_slug": slug, **kw},
        )

    assert promote(carol, g_team, "share-carol", rationale=secret).status_code == 403
    assert promote(alice, g_team, "share-wide", rationale=secret).status_code == 403
    ok(promote(alice, g_titan, "share-titan", rationale=secret), 201)

    for group, allowed in ((g_titan, True), (g_team, False)):
        slug = f"shared-{allowed}".lower()
        request = ok(promote(alice, group, slug), 201)["request"]["request_id"]
        ok(s.post(f"/v1/calculator-promotions/{request}/decide", json={"principal_id": admin, "allow": True}))
        rows = s.get("/v1/calculators", params={"viewer": bob}).json()["calculators"]
        calc_id = next(c["calc_id"] for c in rows if c["slug"] == slug and c["scope"] == "group")
        r = s.patch(f"/v1/calculators/{calc_id}", json={"actor": admin, "when_to_use": secret})
        assert r.status_code == (200 if allowed else 403), r.text
        assert bool(labels(calc_id)) is allowed
