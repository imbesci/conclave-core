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

    # 1. Cold miss: first replica claims the sync lease, concurrent second replica sees lease_active=True!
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
    assert m2.json()["status"] == "expired"  # placeholder row has expires_at = epoch 0
    assert m2.json()["should_refresh"] is False
    assert m2.json()["lease_active"] is True

    # 2. entra-sync writes groups + L2 cache (20m hard TTL) and clears refresh lease.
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

    # 3. Fresh lookup (< 15m): returns cached raw_groups, principal_id, last_entra_iat, should_refresh=False.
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

    # 4. Soft stale-while-revalidate window (16m old, 4m remaining):
    #    Replica A wins should_refresh=True; Replica B immediately gets stale_ok with should_refresh=False!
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

    # Releasing with a WRONG lease token does NOT clear the active lease (fenced CAS!).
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

    # Releasing with the matching lease token allows another replica to claim it immediately.
    core.post(
        "/v1/auth/entra-groups/store",
        json={"external_oid": oid, "release_lease": True, "lease_token": lease_tok},
    ).raise_for_status()
    s3 = core.post(
        "/v1/auth/entra-groups/lookup",
        json={"external_oid": oid, "soft_ttl_seconds": 900, "hard_ttl_seconds": 1200, "lease_seconds": 30},
    ).json()
    assert s3["status"] == "stale_ok" and s3["should_refresh"] is True

    # Restricted /store rejects positive writes (400).
    assert (
        core.post(
            "/v1/auth/entra-groups/store",
            json={"external_oid": oid, "raw_groups": ["guid-egc-entry"], "ttl_seconds": 60, "negative": False},
        ).status_code
        == 400
    )

    # H-2: entra-sync with group_source='jwt' NEVER populates L2 cache.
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
    assert core.post("/v1/auth/entra-groups/lookup", json={"external_oid": jwt_oid}).json()["status"] == "miss"

    # H-4: Early-return path in entra-sync (stale token_iat < entitlements_updated_at with no widening delta)
    # MUST still write fresh Graph snapshot into L2 and clear the refresh lease!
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
    _sql("update principal set entitlements_updated_at = now() - interval '1 hour' where principal_id = 'egc_alice'")

    # M-6: Storing negative=True for an existing principal flags principal.entry_denied in core (403 on core routes),
    # and a later allowed entra-sync clears entry_denied cleanly.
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

    # 5. Hard cutoff (21m old): returns expired with EMPTY raw_groups (never serves stale groups past 20m!).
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

    # 6. Negative cache for entry-denied caller NEVER creates a principal row.
    neg_oid = "oid-egc-denied-002"
    core.post(
        "/v1/auth/entra-groups/store",
        json={"external_oid": neg_oid, "raw_groups": ["guid-unrelated"], "ttl_seconds": 60, "negative": True},
    ).raise_for_status()
    neg = core.post("/v1/auth/entra-groups/lookup", json={"external_oid": neg_oid}).json()
    assert neg["status"] == "negative"
    assert neg["principal_id"] is None
    assert _sql("select 1 from principal where external_oid = %s", neg_oid) == []

    # 7. Instant SCIM eviction: re-populate L2, then SCIM-remove group -> cache row deleted immediately;
    #    SCIM-deactivate user -> lookup immediately refuses 403!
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
