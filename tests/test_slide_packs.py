"""Comprehensive tests for the scoped Corporate Slide Pack Registry (migration 0066):
- Global / division / group / space CRUD, permissions, URI storage containment, slug & single-default uniqueness
- Precedence resolution (space > group > division > global) for tasks and human space queries
- Scope x Room zero-leakage isolation (private-room member intersection, private-room epoch bounds, division labels)
- Sandbox/agent resolver (`GET /v1/tasks/{task_id}/slide-packs` & `/resolve`) + WORM audit events
"""

from __future__ import annotations

import hashlib
import os

import pytest
from conftest import CoreFactory, ok

P = "sp_"


def _sha(seed: str) -> str:
    return hashlib.sha256(seed.encode()).hexdigest()


def _uri(name: str) -> str:
    base = os.environ.get("CONCLAVE_ARTIFACT_BASE", "file:///tmp/conclave-artifacts").rstrip("/")
    return f"{base}/slide-packs/e0/uploads/{name}"


def _sample_catalog(n_icons: int = 2) -> dict:
    icons = [
        {
            "id": f"corp_icon_{i}",
            "label": f"Corporate Icon {i}",
            "alt_text": f"Accessible alt text for corporate icon {i}",
            "category": "Finance",
            "kind": "vector_group",
            "slide_index": 3,
            "shape_id": str(10 + i),
            "aspect_ratio": 1.0,
            "tags": ["finance", f"icon{i}"],
        }
        for i in range(n_icons)
    ]
    return {
        "slide_size": {"width_in": 13.33, "height_in": 7.5},
        "styling_mode": "theme_layouts",
        "layout_count": 6,
        "sample_slide_count": 4,
        "icon_count": len(icons),
        "theme": {
            "heading_font": "Calibri",
            "body_font": "Calibri",
            "colors": {"dk1": "0F172A", "lt1": "FFFFFF", "accent1": "003A70"},
        },
        "layouts": [{"index": 0, "name": "Title Slide", "role": "cover"}],
        "sample_slides": [{"index": 3, "title": "Brand Icons", "is_icon_sheet": True, "icon_count": len(icons)}],
        "icons": icons,
    }


def _create_pack(s, actor: str, slug: str, name: str, scope: str = "global", **kw):
    payload = {
        "actor": P + actor,
        "slug": slug,
        "scope": scope,
        "name": name,
        "description": kw.pop("description", f"{name} description"),
        "when_to_use": kw.pop("when_to_use", f"Use for {name}"),
        "template_uri": kw.pop("template_uri", _uri(f"{slug}.potx")),
        "template_filename": kw.pop("template_filename", f"{slug}.potx"),
        "template_sha256": kw.pop("template_sha256", _sha(slug)),
        "template_size_bytes": kw.pop("template_size_bytes", 12345),
        "catalog": kw.pop("catalog", _sample_catalog()),
        **kw,
    }
    return s.post("/v1/slide-packs", json=payload)


@pytest.fixture(scope="module")
def env(apps, db_sql):
    f = CoreFactory(apps)
    s = f.s
    for g in ("ib", "am", "deals"):
        f.group(P + g, g.upper(), raw=True)
        f.label([P + g])
    for who, groups in (
        ("plat", ["ib", "am", "deals"]),
        ("ibadmin", ["ib", "deals"]),
        ("alice", ["ib", "deals"]),
        ("bob", ["ib"]),
        ("cara", ["am"]),
    ):
        f.principal(P + who, f"SP {who.title()}", groups=[P + g for g in groups], raw=True)
    ok(
        s.post(
            "/v1/divisions",
            json={
                "actor": "system",
                "division_id": P + "ib",
                "display_name": "Investment Banking",
                "group_ids": [P + "ib", P + "deals"],
            },
        )
    )
    ok(
        s.post(
            "/v1/divisions",
            json={
                "actor": "system",
                "division_id": P + "am",
                "display_name": "Asset Management",
                "group_ids": [P + "am"],
            },
        )
    )
    f.role(P + "plat", "platform_admin", "*")
    f.role(P + "ibadmin", "division_admin", P + "ib")
    ok(
        s.post(
            "/v1/agent-definitions",
            json={
                "role": "sp_lead",
                "version": 1,
                "tools": ["sandbox.*"],
                "model": "m",
                "description": "d",
            },
        )
    )
    yield {
        "s": s,
        "f": f,
        "sql": db_sql,
        "alice_personal": f.space(P + "alice", name="Alice Personal", kind="personal"),
        "ib_space": f.space(P + "alice", [P + "bob"], name="IB Desk", kind="division", division_id=P + "ib", admission=[[P + "ib"]]),
        "am_space": f.space(P + "cara", name="AM Desk", kind="division", division_id=P + "am", admission=[[P + "am"]]),
        "priv_ib": f.space(P + "alice", [P + "bob"], name="IB Private Deal"),
        "priv_mixed": f.space(P + "alice", [P + "cara"], name="Cross-Div Private"),
    }


def _new_task(env: dict, space_id: str, requester: str) -> str:
    return env["f"].task(space_id, P + requester, role="sp_lead")["task_id"]


def test_slide_packs_crud_permissions_uri_validation_and_defaults(env):
    s = env["s"]

    # Non-admin cannot create global pack; division admin cannot create global pack
    assert _create_pack(s, "alice", "firm-default", "Firm Master", scope="global").status_code == 403
    assert _create_pack(s, "ibadmin", "firm-default", "Firm Master", scope="global").status_code == 403

    # Rejects storage URIs outside CONCLAVE_ARTIFACT_BASE
    assert _create_pack(s, "plat", "bad-uri", "Bad", scope="global", template_uri="file:///etc/passwd").status_code == 400
    assert _create_pack(s, "plat", "bad-http", "Bad", scope="global", template_uri="https://evil.example/a.pptx").status_code == 400
    assert _create_pack(s, "plat", "none", "Reserved", scope="global").status_code == 400

    # Platform admin creates 2 global corporate packs (1 default, 1 dark keynote variant)
    firm = ok(_create_pack(s, "plat", "firm-master", "Firm Master Deck", scope="global", is_default=True, brand_name="Acme Corp", footer_text="ACME CONFIDENTIAL"))
    assert firm["is_default"] is True
    assert firm["icon_count"] == 2
    assert firm["icon_categories"] == ["Finance"]
    assert firm["label_ids"] == []

    keynote = ok(_create_pack(s, "plat", "firm-keynote", "Firm Dark Keynote", scope="global", is_default=False))
    assert keynote["is_default"] is False

    # Setting keynote as global default atomically clears firm-master's is_default
    keynote2 = ok(s.patch(f"/v1/slide-packs/{keynote['pack_id']}", json={"actor": P + "plat", "is_default": True}))
    assert keynote2["is_default"] is True
    firm_re = ok(s.get(f"/v1/slide-packs/{firm['pack_id']}", params={"viewer": P + "plat"}))
    assert firm_re["is_default"] is False

    # Switch global default back to firm-master
    ok(s.patch(f"/v1/slide-packs/{firm['pack_id']}", json={"actor": P + "plat", "is_default": True}))

    # Division admin creates IB division default pack (and cannot create AM division pack)
    assert _create_pack(s, "ibadmin", "am-pack", "AM Pack", scope="division", division_id=P + "am").status_code == 403
    ib_pack = ok(_create_pack(s, "ibadmin", "ib-pitch", "IB Client Pitch", scope="division", division_id=P + "ib", is_default=True))
    assert ib_pack["is_default"] is True
    assert len(ib_pack["label_ids"]) == 1  # server-derived division admission label

    # Group default pack for 'deals' subgroup
    deals_pack = ok(_create_pack(s, "ibadmin", "deals-pack", "M&A Deals Pack", scope="group", group_id=P + "deals", is_default=True))
    assert len(deals_pack["label_ids"]) == 1

    # Space-scoped default pack in IB Private Deal (created by member alice)
    space_pack = ok(_create_pack(s, "alice", "deal-alpha", "Project Alpha Custom", scope="space", space_id=env["priv_ib"], is_default=True))
    assert space_pack["scope"] == "space"

    # Precedence checks across tasks:
    # 1. AM Desk task -> cannot see IB division or Deals group packs; effective default = firm-master!
    t_am = _new_task(env, env["am_space"], "cara")
    am_packs = ok(s.get(f"/v1/tasks/{t_am}/slide-packs"))
    am_slugs = {p["slug"] for p in am_packs}
    assert {"firm-master", "firm-keynote"} <= am_slugs
    assert "ib-pitch" not in am_slugs
    assert "deals-pack" not in am_slugs
    assert "deal-alpha" not in am_slugs
    am_def = ok(s.get(f"/v1/tasks/{t_am}/slide-packs/resolve"))
    assert am_def["slug"] == "firm-master"
    assert am_def["template_uri"] == _uri("firm-master.potx")
    # Forbidden resolve returns 404 (indistinguishable from missing)
    assert s.get(f"/v1/tasks/{t_am}/slide-packs/resolve", params={"ref": "ib-pitch"}).status_code == 404
    assert s.get(f"/v1/tasks/{t_am}/slide-packs/resolve", params={"ref": "does-not-exist"}).status_code == 404

    # 2. IB Desk task (alice + bob; bob is NOT in 'deals' group!) -> intersection excludes 'deals-pack', default = ib-pitch!
    t_ib = _new_task(env, env["ib_space"], "alice")
    ib_packs = ok(s.get(f"/v1/tasks/{t_ib}/slide-packs"))
    ib_slugs = {p["slug"] for p in ib_packs}
    assert "ib-pitch" in ib_slugs
    assert "deals-pack" not in ib_slugs  # H4 subgroup intersection protection!
    ib_def = ok(s.get(f"/v1/tasks/{t_ib}/slide-packs/resolve"))
    assert ib_def["slug"] == "ib-pitch"

    # 3. Alice's Personal Space (alice IS in 'deals' group) -> group default beats division & global!
    t_alice = _new_task(env, env["alice_personal"], "alice")
    alice_def = ok(s.get(f"/v1/tasks/{t_alice}/slide-packs/resolve"))
    assert alice_def["slug"] == "deals-pack"

    # 4. IB Private Deal (space pack present!) -> space default beats division & global!
    t_priv_ib = _new_task(env, env["priv_ib"], "alice")
    priv_ib_def = ok(s.get(f"/v1/tasks/{t_priv_ib}/slide-packs/resolve"))
    assert priv_ib_def["slug"] == "deal-alpha"

    # 5. Cross-division private room (alice in IB + cara in AM) -> division/group intersection is empty, default = firm-master!
    t_mixed = _new_task(env, env["priv_mixed"], "alice")
    mixed_packs = ok(s.get(f"/v1/tasks/{t_mixed}/slide-packs"))
    mixed_slugs = {p["slug"] for p in mixed_packs}
    assert "ib-pitch" not in mixed_slugs
    assert "deals-pack" not in mixed_slugs
    mixed_def = ok(s.get(f"/v1/tasks/{t_mixed}/slide-packs/resolve"))
    assert mixed_def["slug"] == "firm-master"

    # 6. Template replacement bumps version & WORM audit trail captures actor
    replaced = ok(
        s.patch(
            f"/v1/slide-packs/{firm['pack_id']}",
            json={
                "actor": P + "plat",
                "template_uri": _uri("firm-master-v2.potx"),
                "template_filename": "firm-master-v2.potx",
                "template_sha256": _sha("firm-master-v2"),
                "template_size_bytes": 23456,
            },
        )
    )
    assert replaced["version"] == 2
    audits = env["sql"](
        "select op, record->>'_actor' as actor from audit_event where stream = 'slide_pack' and record_id = %s order by seq",
        firm["pack_id"],
    )
    assert len(audits) >= 2
    assert audits[0]["op"] == "insert" and audits[0]["actor"] == P + "plat"

    # 7. Archive clears default & removes pack from task discovery
    ok(s.delete(f"/v1/slide-packs/{space_pack['pack_id']}", params={"actor": P + "alice"}))
    t_priv_ib2 = _new_task(env, env["priv_ib"], "alice")
    priv_ib_def2 = ok(s.get(f"/v1/tasks/{t_priv_ib2}/slide-packs/resolve"))
    assert priv_ib_def2["slug"] == "ib-pitch"  # falls back cleanly to division default!
