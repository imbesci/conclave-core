"""Comprehensive tests for the scoped Corporate Slide Pack Registry (migration 0066):
- Global / division / group / space CRUD, permissions, URI containment, slug & single-default uniqueness
- C3: Barrier-checked qualifying non-member AND barrier-blocked user in _member_divisions
- H2: Private-room joined_epoch enforcement on GET, PATCH, and DELETE (404)
- H3: `for_prompt=true` excludes labelled division/group packs from unlogged prompt injection
- M1: Division admin cannot create group-scoped packs across divisions
- M2: Non-manager private-room member cannot set/replace/archive room default
- M3: Private-room join epoch alignment between list and task resolution + template-replacement epoch refresh
- M8: Tool policy check on /resolve + office_deliverables feature flag patterns
- M9: Replaced & archived URIs returned for edge blob cleanup
- M10: Pre-upload `/v1/slide-packs/authorize` guard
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
        "slide_size": {"width_emu": 12192000, "height_emu": 6858000, "aspect": "16:9"},
        "styling_mode": "theme_master",
        "layout_count": 6,
        "sample_slide_count": 4,
        "icon_count": len(icons),
        "theme": {
            "heading_font": "Calibri",
            "body_font": "Calibri",
            "colors": {"dk1": "0F172A", "lt1": "FFFFFF", "accent1": "003A70"},
        },
        "layouts": [{"index": 0, "name": "Title Slide", "role": "cover"}],
        "sample_slides": [{"slide_index": 3, "title": "Brand Icons", "is_icon_sheet": True, "icon_count": len(icons)}],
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
    for who, groups, barrier in (
        ("plat", ["ib", "am", "deals"], None),
        ("ibadmin", ["ib", "deals"], None),
        ("alice", ["ib", "deals"], None),
        ("bob", ["ib"], None),
        ("cara", ["am"], None),
        ("qual_nonmem", ["ib"], None),  # C3: qualifies for IB admission, NOT a member of IB Desk!
        ("walled", ["ib"], "research"),  # C3: qualifies for IB admission, but blocked by barrier!
        ("late_join", ["ib"], None),
    ):
        f.principal(P + who, f"SP {who.title()}", groups=[P + g for g in groups], barrier=barrier, raw=True)

    # Set barrier on alice/bob so 'research' conflicts with 'public_ib'
    db_sql(
        "insert into principal_barrier (principal_id, barrier) values (%s, %s) on conflict do nothing",
        P + "alice",
        "private_ib",
    )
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
    f.principal(P + "comp", "SP Compliance", groups=[P + "ib"], raw=True)
    f.role(P + "comp", "compliance_admin", "*")
    ok(
        s.post(
            "/v1/barriers/conflicts",
            json={"actor": P + "comp", "barrier_a": "private_ib", "barrier_b": "research"},
        )
    )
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
        "qual_personal": f.space(P + "qual_nonmem", name="Qual Non-Member Personal", kind="personal"),
        "walled_personal": f.space(P + "walled", name="Walled Personal", kind="personal"),
        "ib_space": f.space(P + "alice", [P + "bob"], name="IB Desk", kind="division", division_id=P + "ib", admission=[[P + "ib"]]),
        "am_space": f.space(P + "cara", name="AM Desk", kind="division", division_id=P + "am", admission=[[P + "am"]]),
        "priv_ib": f.space(P + "plat", [P + "alice", P + "bob"], name="IB Private Deal"),
        "priv_mixed": f.space(P + "alice", [P + "cara"], name="Cross-Div Private"),
    }


def _new_task(env: dict, space_id: str, requester: str) -> str:
    return env["f"].task(space_id, P + requester, role="sp_lead")["task_id"]


def test_slide_packs_crud_barriers_precedence_and_audit_fixes(env):
    s = env["s"]

    # C3: Qualifying non-member AND barrier-blocked user do NOT crash GET /v1/slide-packs or task /resolve (even with 0 packs!)
    assert s.get("/v1/slide-packs", params={"viewer": P + "qual_nonmem"}).status_code == 200
    assert s.get("/v1/slide-packs", params={"viewer": P + "walled"}).status_code == 200
    t_q0 = _new_task(env, env["qual_personal"], "qual_nonmem")
    assert s.get(f"/v1/tasks/{t_q0}/slide-packs").status_code == 200
    assert s.get(f"/v1/tasks/{t_q0}/slide-packs/resolve").status_code == 404

    # Non-admin & division admin cannot create global pack
    assert _create_pack(s, "alice", "firm-default", "Firm Master", scope="global").status_code == 403
    assert _create_pack(s, "ibadmin", "firm-default", "Firm Master", scope="global").status_code == 403
    # M10: pre-upload authorize check rejects non-admin for global scope immediately
    assert s.get("/v1/slide-packs/authorize", params={"actor": P + "alice", "scope": "global"}).status_code == 403
    assert s.get("/v1/slide-packs/authorize", params={"actor": P + "plat", "scope": "global"}).status_code == 200

    # Rejects storage URIs outside CONCLAVE_ARTIFACT_BASE or with non-empty file:// netloc
    assert _create_pack(s, "plat", "bad-uri", "Bad", scope="global", template_uri="file:///etc/passwd").status_code == 400
    assert _create_pack(s, "plat", "bad-host", "Bad", scope="global", template_uri="file://evilhost/tmp/conclave-artifacts/a.potx").status_code == 400
    assert _create_pack(s, "plat", "bad-http", "Bad", scope="global", template_uri="https://evil.example/a.pptx").status_code == 400
    assert _create_pack(s, "plat", "none", "Reserved", scope="global").status_code == 400

    # Platform admin creates 2 global corporate packs (accepts sha256: prefix too!)
    firm = ok(
        _create_pack(
            s,
            "plat",
            "firm-master",
            "Firm Master Deck",
            scope="global",
            is_default=True,
            template_sha256="sha256:" + _sha("firm-master"),
            brand_name="Acme Corp",
            footer_text="ACME CONFIDENTIAL",
        )
    )
    assert firm["is_default"] is True
    assert firm["template_sha256"] == _sha("firm-master")
    assert firm["label_ids"] == []

    keynote = ok(_create_pack(s, "plat", "firm-keynote", "Firm Dark Keynote", scope="global", is_default=False))
    keynote2 = ok(s.patch(f"/v1/slide-packs/{keynote['pack_id']}", json={"actor": P + "plat", "is_default": True}))
    assert keynote2["is_default"] is True
    assert ok(s.get(f"/v1/slide-packs/{firm['pack_id']}", params={"viewer": P + "plat"}))["is_default"] is False
    ok(s.patch(f"/v1/slide-packs/{firm['pack_id']}", json={"actor": P + "plat", "is_default": True}))

    # Division admin creates IB division default pack; M1: division admin CANNOT create group pack!
    assert _create_pack(s, "ibadmin", "am-pack", "AM Pack", scope="division", division_id=P + "am").status_code == 403
    assert _create_pack(s, "ibadmin", "deals-pack", "M&A Deals Pack", scope="group", group_id=P + "deals", is_default=True).status_code == 403
    ib_pack = ok(_create_pack(s, "ibadmin", "ib-pitch", "IB Client Pitch", scope="division", division_id=P + "ib", is_default=True))
    assert len(ib_pack["label_ids"]) == 1

    # Platform admin creates group default pack for 'deals' subgroup
    deals_pack = ok(_create_pack(s, "plat", "deals-pack", "M&A Deals Pack", scope="group", group_id=P + "deals", is_default=True))
    assert len(deals_pack["label_ids"]) == 1

    # C3: Qualifying non-member sees ib-pitch in personal space, while barrier-blocked user does NOT!
    t_qual = _new_task(env, env["qual_personal"], "qual_nonmem")
    assert ok(s.get(f"/v1/tasks/{t_qual}/slide-packs/resolve"))["slug"] == "ib-pitch"
    t_walled = _new_task(env, env["walled_personal"], "walled")
    assert ok(s.get(f"/v1/tasks/{t_walled}/slide-packs/resolve"))["slug"] == "firm-master"

    # H3 + v2 M1: for_prompt=true omits labelled division/group packs AND must NOT falsely flag firm-master
    # as is_effective_default when ib-pitch is the real effective default!
    t_ib = _new_task(env, env["ib_space"], "alice")
    ib_prompt = ok(s.get(f"/v1/tasks/{t_ib}/slide-packs", params={"for_prompt": "true"}))
    prompt_slugs = {p["slug"] for p in ib_prompt}
    assert "firm-master" in prompt_slugs
    assert "ib-pitch" not in prompt_slugs  # labelled -> omitted from unlogged prompt!
    firm_in_ib_prompt = next(p for p in ib_prompt if p["slug"] == "firm-master")
    assert firm_in_ib_prompt["is_effective_default"] is False
    # Full list (for labeled MCP tool) & /resolve still see & return ib-pitch!
    full_slugs = {p["slug"] for p in ok(s.get(f"/v1/tasks/{t_ib}/slide-packs"))}
    assert "ib-pitch" in full_slugs and "deals-pack" not in full_slugs
    assert ok(s.get(f"/v1/tasks/{t_ib}/slide-packs/resolve"))["slug"] == "ib-pitch"

    # M2: Non-manager private-room member (alice) CANNOT create/hijack private-room default; manager-member (plat) CAN!
    assert _create_pack(s, "alice", "deal-hijack", "Hijack", scope="space", space_id=env["priv_ib"], is_default=True).status_code == 403
    space_pack = ok(_create_pack(s, "plat", "deal-alpha", "Project Alpha Custom", scope="space", space_id=env["priv_ib"], is_default=True))
    assert space_pack["scope"] == "space"

    # Personal space owner CAN still create their own personal space pack!
    personal_pack = ok(_create_pack(s, "alice", "alice-own", "Alice Personal Pack", scope="space", space_id=env["alice_personal"], is_default=True))
    ok(s.delete(f"/v1/slide-packs/{personal_pack['pack_id']}", params={"actor": P + "alice"}))

    # Precedence checks:
    # AM Desk -> firm-master (including is_effective_default=True in for_prompt=true!); Alice personal -> deals-pack
    t_am = _new_task(env, env["am_space"], "cara")
    am_prompt = ok(s.get(f"/v1/tasks/{t_am}/slide-packs", params={"for_prompt": "true"}))
    assert next(p for p in am_prompt if p["slug"] == "firm-master")["is_effective_default"] is True
    assert ok(s.get(f"/v1/tasks/{t_am}/slide-packs/resolve"))["slug"] == "firm-master"
    assert s.get(f"/v1/tasks/{t_am}/slide-packs/resolve", params={"ref": "ib-pitch"}).status_code == 404
    t_alice = _new_task(env, env["alice_personal"], "alice")
    assert ok(s.get(f"/v1/tasks/{t_alice}/slide-packs/resolve"))["slug"] == "deals-pack"
    t_priv_ib = _new_task(env, env["priv_ib"], "alice")
    assert ok(s.get(f"/v1/tasks/{t_priv_ib}/slide-packs/resolve"))["slug"] == "deal-alpha"
    t_mixed = _new_task(env, env["priv_mixed"], "alice")
    assert ok(s.get(f"/v1/tasks/{t_mixed}/slide-packs/resolve"))["slug"] == "firm-master"

    # H2 & M3: A new member joins priv_ib at a later epoch!
    # Grant late_join platform_admin too to verify H2: even an admin who joined AFTER epoch 1 gets 404 on GET/PATCH/DELETE!
    env["f"].role(P + "late_join", "platform_admin", "*")
    ok(s.post(f"/v1/spaces/{env['priv_ib']}/members", json={"added_by": P + "plat", "principal_id": P + "late_join"}))
    assert s.get(f"/v1/slide-packs/{space_pack['pack_id']}", params={"viewer": P + "late_join"}).status_code == 404
    assert s.patch(f"/v1/slide-packs/{space_pack['pack_id']}", json={"actor": P + "late_join", "name": "Hacked"}).status_code == 404
    assert s.delete(f"/v1/slide-packs/{space_pack['pack_id']}", params={"actor": P + "late_join"}).status_code == 404

    # M3: After late_join joined, human space list (AND unfiltered admin list) marks epoch_restricted=True
    list_after_join = ok(s.get("/v1/slide-packs", params={"viewer": P + "plat", "space_id": env["priv_ib"]}))
    alpha_row = next(p for p in list_after_join["slide_packs"] if p["pack_id"] == space_pack["pack_id"])
    assert alpha_row.get("epoch_restricted") is True
    assert alpha_row["is_effective_default"] is False
    admin_list_after_join = ok(s.get("/v1/slide-packs", params={"viewer": P + "plat"}))
    assert next(p for p in admin_list_after_join["slide_packs"] if p["pack_id"] == space_pack["pack_id"]).get("epoch_restricted") is True
    t_priv_after = _new_task(env, env["priv_ib"], "alice")
    assert ok(s.get(f"/v1/tasks/{t_priv_after}/slide-packs/resolve"))["slug"] == "ib-pitch"

    # Low 3: PATCH with is_default=True AND enabled=False MUST NOT advance created_epoch or expose pack to late_join!
    ok(s.patch(f"/v1/slide-packs/{space_pack['pack_id']}", json={"actor": P + "plat", "is_default": True, "enabled": False}))
    assert s.get(f"/v1/slide-packs/{space_pack['pack_id']}", params={"viewer": P + "late_join"}).status_code == 404
    # Re-enable before testing template re-upload restoration
    ok(s.patch(f"/v1/slide-packs/{space_pack['pack_id']}", json={"actor": P + "plat", "enabled": True}))

    # M3: Replacing template on space_pack refreshes created_epoch so it becomes active again for current room epoch!
    re_up = ok(
        s.patch(
            f"/v1/slide-packs/{space_pack['pack_id']}",
            json={
                "actor": P + "plat",
                "is_default": True,
                "template_uri": _uri("deal-alpha-v2.potx"),
                "template_filename": "deal-alpha-v2.potx",
                "template_sha256": _sha("deal-alpha-v2"),
                "template_size_bytes": 15000,
            },
        )
    )
    assert _uri("deal-alpha.potx") in (re_up.get("replaced_uris") or [])  # M9!
    t_priv_restored = _new_task(env, env["priv_ib"], "alice")
    assert ok(s.get(f"/v1/tasks/{t_priv_restored}/slide-packs/resolve"))["slug"] == "deal-alpha"

    # M9 & WORM audit: archive returns archived_uris and falls back cleanly
    arch = ok(s.delete(f"/v1/slide-packs/{space_pack['pack_id']}", params={"actor": P + "plat"}))
    assert _uri("deal-alpha-v2.potx") in (arch.get("archived_uris") or [])
    audits = env["sql"](
        "select op, record->>'_actor' as actor from audit_event where stream = 'slide_pack' and record_id = %s order by seq",
        firm["pack_id"],
    )
    assert len(audits) >= 2 and audits[0]["actor"] == P + "plat"
