"""L2 shared Entra group cache, distributed refresh leases, hard 20-min cutoff, and SCIM eviction in conclave-core."""

from __future__ import annotations

import os
import time

import psycopg
import pytest
from psycopg.rows import dict_row


def _sql(q, *args):
    with psycopg.connect(os.environ["CONCLAVE_APP_DB_URL"], autocommit=True, row_factory=dict_row) as conn:
        cur = conn.execute(q, args)
        return cur.fetchall() if cur.description else None


@pytest.fixture(scope="module")
def core(apps):
    s = apps["session"]
    s.post("/v1/groups", json={"group_id": "egc_credit", "display_name": "EGC Credit"}).raise_for_status()
    s.post("/v1/groups", json={"group_id": "egc_entry", "display_name": "EGC Entry"}).raise_for_status()
    yield s
    _sql("delete from entra_group_cache where external_oid like %s", "oid-egc-%")


def test_l2_group_cache_leases_soft_stale_hard_cutoff_and_scim_eviction(core):
    oid = "oid-egc-alice-001"
    now_iat = int(time.time()) - 10

    m1 = core.post(
        "/v1/auth/entra-groups/lookup",
        json={"external_oid": oid, "soft_ttl_seconds": 900, "hard_ttl_seconds": 1200, "lease_seconds": 30},
    )
    assert m1.status_code == 200, m1.text
    assert m1.json()["status"] == "miss"
    assert m1.json()["should_refresh"] is True
    assert m1.json()["lease_active"] is False

    m2 = core.post(
        "/v1/auth/entra-groups/lookup",
        json={"external_oid": oid, "soft_ttl_seconds": 900, "hard_ttl_seconds": 1200, "lease_seconds": 30},
    )
    assert m2.status_code == 200
    assert m2.json()["status"] == "expired"
    assert m2.json()["should_refresh"] is False
    assert m2.json()["lease_active"] is True

    sy = core.post(
        "/v1/auth/entra-sync",
        json={
            "principal_id": "egc_alice",
            "display_name": "Alice Cache",
            "external_oid": oid,
            "upn": "egc_alice@firm.example",
            "acg_groups": ["egc_credit", "egc_entry"],
            "raw_groups": ["guid-egc-credit", "guid-egc-entry"],
            "group_cache_ttl_seconds": 1200,
            "group_source": "graph",
            "token_iat": now_iat,
        },
    )
    assert sy.status_code == 200, sy.text

    f1 = core.post(
        "/v1/auth/entra-groups/lookup",
        json={"external_oid": oid, "soft_ttl_seconds": 900, "hard_ttl_seconds": 1200, "lease_seconds": 30},
    ).json()
    assert f1["status"] == "fresh"
    assert f1["principal_id"] == "egc_alice"
    assert f1["last_entra_iat"] == now_iat
    assert f1["raw_groups"] == ["guid-egc-credit", "guid-egc-entry"]
    assert f1["should_refresh"] is False
    assert f1["ttl_remaining"] > 1100

    _sql(
        """update entra_group_cache
              set fetched_at = now() - interval '16 minutes',
                  expires_at = now() + interval '4 minutes',
                  refresh_claimed_until = to_timestamp(0)
            where external_oid = %s""",
        oid,
    )
    s1 = core.post(
        "/v1/auth/entra-groups/lookup",
        json={"external_oid": oid, "soft_ttl_seconds": 900, "hard_ttl_seconds": 1200, "lease_seconds": 30},
    ).json()
    assert s1["status"] == "stale_ok"
    assert s1["raw_groups"] == ["guid-egc-credit", "guid-egc-entry"]
    assert s1["should_refresh"] is True
    assert s1["lease_active"] is False

    s2 = core.post(
        "/v1/auth/entra-groups/lookup",
        json={"external_oid": oid, "soft_ttl_seconds": 900, "hard_ttl_seconds": 1200, "lease_seconds": 30},
    ).json()
    assert s2["status"] == "stale_ok"
    assert s2["raw_groups"] == ["guid-egc-credit", "guid-egc-entry"]
    assert s2["should_refresh"] is False
    assert s2["lease_active"] is True

    lease_tok = s1["lease_token"]
    assert lease_tok
    core.post(
        "/v1/auth/entra-groups/store",
        json={"external_oid": oid, "release_lease": True, "lease_token": "wrong-token"},
    ).raise_for_status()
    still_leased = core.post(
        "/v1/auth/entra-groups/lookup",
        json={"external_oid": oid, "soft_ttl_seconds": 900, "hard_ttl_seconds": 1200, "lease_seconds": 30},
    ).json()
    assert still_leased["should_refresh"] is False and still_leased["lease_active"] is True

    core.post(
        "/v1/auth/entra-groups/store",
        json={"external_oid": oid, "release_lease": True, "lease_token": lease_tok},
    ).raise_for_status()
    s3 = core.post(
        "/v1/auth/entra-groups/lookup",
        json={"external_oid": oid, "soft_ttl_seconds": 900, "hard_ttl_seconds": 1200, "lease_seconds": 30},
    ).json()
    assert s3["status"] == "stale_ok" and s3["should_refresh"] is True

    assert (
        core.post(
            "/v1/auth/entra-groups/store",
            json={
                "external_oid": oid,
                "raw_groups": ["guid-egc-entry"],
                "ttl_seconds": 60,
                "negative": False,
            },
        ).status_code
        == 400
    )

    jwt_oid = "oid-egc-jwt-only-003"
    core.post(
        "/v1/auth/entra-sync",
        json={
            "principal_id": "egc_jwt_only",
            "display_name": "JWT Only",
            "external_oid": jwt_oid,
            "acg_groups": ["egc_credit"],
            "raw_groups": ["guid-egc-credit"],
            "group_cache_ttl_seconds": 1200,
            "group_source": "jwt",
            "token_iat": now_iat,
        },
    ).raise_for_status()
    assert (
        core.post("/v1/auth/entra-groups/lookup", json={"external_oid": jwt_oid}).json()["status"] == "miss"
    )

    _sql(
        """update principal set entitlements_updated_at = now() + interval '5 minutes' where principal_id = 'egc_alice'"""
    )
    _sql("delete from entra_group_cache where external_oid = %s", oid)
    claim_h4 = core.post("/v1/auth/entra-groups/lookup", json={"external_oid": oid}).json()
    assert claim_h4["status"] == "miss" and claim_h4["should_refresh"] is True
    h4_sync = core.post(
        "/v1/auth/entra-sync",
        json={
            "principal_id": "egc_alice",
            "display_name": "Alice Cache",
            "external_oid": oid,
            "acg_groups": ["egc_credit", "egc_entry"],
            "raw_groups": ["guid-egc-credit", "guid-egc-entry"],
            "group_cache_ttl_seconds": 1200,
            "group_source": "graph",
            "lease_token": claim_h4["lease_token"],
            "token_iat": now_iat,
        },
    )
    assert h4_sync.status_code == 200, h4_sync.text
    after_h4 = core.post("/v1/auth/entra-groups/lookup", json={"external_oid": oid}).json()
    assert after_h4["status"] == "fresh" and after_h4["lease_active"] is False
    _sql(
        "update principal set entitlements_updated_at = now() - interval '1 hour' where principal_id = 'egc_alice'"
    )

    core.post(
        "/v1/auth/entra-groups/store",
        json={"external_oid": oid, "raw_groups": [], "ttl_seconds": 60, "negative": True},
    ).raise_for_status()
    assert core.get("/v1/spaces", params={"principal_id": "egc_alice"}).status_code == 403
    core.post(
        "/v1/auth/entra-sync",
        json={
            "principal_id": "egc_alice",
            "display_name": "Alice Cache",
            "external_oid": oid,
            "acg_groups": ["egc_credit", "egc_entry"],
            "raw_groups": ["guid-egc-credit", "guid-egc-entry"],
            "group_cache_ttl_seconds": 1200,
            "group_source": "graph",
            "token_iat": now_iat + 2,
        },
    ).raise_for_status()
    assert core.get("/v1/spaces", params={"principal_id": "egc_alice"}).status_code == 200

    _sql(
        """update entra_group_cache
              set fetched_at = now() - interval '21 minutes',
                  expires_at = now() - interval '1 minute',
                  refresh_claimed_until = to_timestamp(0)
            where external_oid = %s""",
        oid,
    )
    ex = core.post(
        "/v1/auth/entra-groups/lookup",
        json={"external_oid": oid, "soft_ttl_seconds": 900, "hard_ttl_seconds": 1200, "lease_seconds": 30},
    ).json()
    assert ex["status"] == "expired"
    assert ex["raw_groups"] == []
    assert ex["ttl_remaining"] == 0.0
    assert ex["should_refresh"] is True

    neg_oid = "oid-egc-denied-002"
    core.post(
        "/v1/auth/entra-groups/store",
        json={"external_oid": neg_oid, "raw_groups": ["guid-unrelated"], "ttl_seconds": 60, "negative": True},
    ).raise_for_status()
    neg = core.post("/v1/auth/entra-groups/lookup", json={"external_oid": neg_oid}).json()
    assert neg["status"] == "negative"
    assert neg["principal_id"] is None
    assert _sql("select 1 from principal where external_oid = %s", neg_oid) == []

    core.post(
        "/v1/auth/entra-sync",
        json={
            "principal_id": "egc_alice",
            "display_name": "Alice Cache",
            "external_oid": oid,
            "acg_groups": ["egc_credit", "egc_entry"],
            "raw_groups": ["guid-egc-credit", "guid-egc-entry"],
            "group_cache_ttl_seconds": 1200,
            "group_source": "graph",
            "token_iat": now_iat + 5,
        },
    ).raise_for_status()
    assert core.post("/v1/auth/entra-groups/lookup", json={"external_oid": oid}).json()["status"] == "fresh"

    core.patch(
        "/scim/v2/Groups/egc_credit",
        json={
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{"op": "remove", "path": 'members[value eq "egc_alice"]'}],
        },
    ).raise_for_status()
    assert _sql("select 1 from entra_group_cache where external_oid = %s", oid) == []

    core.patch(
        "/scim/v2/Users/egc_alice",
        json={
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{"op": "replace", "path": "active", "value": False}],
        },
    ).raise_for_status()
    assert core.post("/v1/auth/entra-groups/lookup", json={"external_oid": oid}).status_code == 403
