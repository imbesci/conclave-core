"""Regression tests for core performance optimizations (caching, pooling, batching, fast paths)."""

from __future__ import annotations

import asyncio
import base64
import json
import os
import time
import unicodedata
from pathlib import Path
from typing import Any

import jwt
import pytest
from conclave_contracts import EpochInfo, TaskTokenClaims
from conclave_db import Database
from conclave_db.db import _is_read_only_select
from conclave_db.service_auth import ServiceAuth, ServiceAuthError, ServiceIdentity, _read_token_file
from conclave_mcp_kit.auth import TaskTokenVerifier, _ParsedAccessToken, current_claims
from conclave_mcp_kit.guard import Guard
from conclave_mcp_kit.stores import close_pools, labeled_tx
from conclave_service import _validate_json_tree
from conclave_telemetry.logging import scrub_text
from conftest import CoreFactory, ok
from cryptography.hazmat.primitives.asymmetric import ec
from mcp.server.auth.middleware.auth_context import auth_context_var
from mcp.server.auth.middleware.bearer_auth import AuthenticatedUser
from session_svc.content_guard import (
    _HOMOGLYPH_TABLE,
    _SEPARATOR_EVASION_CHARS,
    _is_invisible_dlp_char,
    normalize_dlp_base,
    normalize_dlp_folded,
)


def _fake_jwt(exp: float | None = None, sub: str = "system:serviceaccount:core:edge") -> str:
    hdr = base64.urlsafe_b64encode(b'{"alg":"RS256"}').rstrip(b"=").decode()
    payload: dict[str, Any] = {"sub": sub}
    if exp is not None:
        payload["exp"] = int(exp)
    body = base64.urlsafe_b64encode(json.dumps(payload).encode()).rstrip(b"=").decode()
    return f"{hdr}.{body}.sig"


def test_service_auth_k8s_token_review_cache_and_exp_cap(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("CONCLAVE_SERVICE_AUTH", "k8s")
    monkeypatch.setenv("CONCLAVE_K8S_TOKEN_CACHE_TTL", "999")
    assert ServiceAuth().k8s_cache_ttl == 60.0
    monkeypatch.setenv("CONCLAVE_K8S_TOKEN_CACHE_TTL", "30")
    auth = ServiceAuth()
    calls: list[str] = []

    def fake_review(token: str) -> ServiceIdentity:
        calls.append(token)
        if token == "bad-token":
            raise ServiceAuthError("token review rejected the caller")
        return ServiceIdentity("conclave-edge-api", "edge")

    monkeypatch.setattr(auth, "_token_review", fake_review)

    tok1 = _fake_jwt(exp=time.time() + 300)
    id1 = auth.verify(f"Bearer {tok1}", None)
    id2 = auth.verify(f"Bearer {tok1}", None)
    assert id1 == id2 == ServiceIdentity("conclave-edge-api", "edge")
    assert len(calls) == 1

    # Different token misses the cache.
    tok2 = _fake_jwt(exp=time.time() + 300, sub="system:serviceaccount:agents:worker")
    auth.verify(f"Bearer {tok2}", None)
    assert len(calls) == 2

    # Clearing cache forces a fresh TokenReview.
    auth.clear_cache()
    auth.verify(f"Bearer {tok1}", None)
    assert len(calls) == 3

    # Rejected tokens are never cached.
    with pytest.raises(ServiceAuthError):
        auth.verify("Bearer bad-token", None)
    with pytest.raises(ServiceAuthError):
        auth.verify("Bearer bad-token", None)
    assert calls.count("bad-token") == 2

    # Already-expiring JWT (remaining <= 1.0s) is not cached.
    expiring_tok = _fake_jwt(exp=time.time() + 0.5)
    auth.verify(f"Bearer {expiring_tok}", None)
    auth.verify(f"Bearer {expiring_tok}", None)
    assert calls.count(expiring_tok) == 2

    # TTL=0 disables caching completely.
    monkeypatch.setenv("CONCLAVE_K8S_TOKEN_CACHE_TTL", "0")
    auth_nocache = ServiceAuth()
    nocache_calls = 0

    def fake_review_nc(token: str) -> ServiceIdentity:
        nonlocal nocache_calls
        nocache_calls += 1
        return ServiceIdentity("conclave-edge-api", "edge")

    monkeypatch.setattr(auth_nocache, "_token_review", fake_review_nc)
    auth_nocache.verify(f"Bearer {tok1}", None)
    auth_nocache.verify(f"Bearer {tok1}", None)
    assert nocache_calls == 2

    # Projected token file cache serves reads and refreshes on mtime/size change once TTL lapses.
    tok_file = tmp_path / "token"
    tok_file.write_text("first-token\n")
    assert _read_token_file(tok_file) == "first-token"
    tok_file.write_text("second-token-longer\n")
    # Force cache entry expiry to test stat reload path immediately.
    from conclave_db import service_auth as sa_mod

    with sa_mod._FILE_CACHE_LOCK:
        old = sa_mod._FILE_CACHE[str(tok_file)]
        sa_mod._FILE_CACHE[str(tok_file)] = (old[0], 0.0, old[2])
    assert _read_token_file(tok_file) == "second-token-longer"
    auth.close()


def test_db_readonly_autocommit_and_cte_classification(apps: dict[str, Any]) -> None:
    assert _is_read_only_select("SELECT 1")
    assert _is_read_only_select("  with active as (select 1 as n) select n from active")
    assert not _is_read_only_select("with ins as (insert into foo values (1) returning id) select * from ins")
    assert not _is_read_only_select("with upd as (update foo set x = 1) select 1")
    assert not _is_read_only_select("with del as (delete from foo) select 1")
    assert not _is_read_only_select("select * from space for update")
    assert not _is_read_only_select("select * from space for share")
    assert not _is_read_only_select("select nextval('my_seq')")
    assert not _is_read_only_select("select set_config('app.x', '1', true)")
    assert not _is_read_only_select("insert into foo values (1)")

    db = Database(os.environ["CONCLAVE_APP_DB_URL"])
    try:
        with db.readonly() as conn:
            assert conn.autocommit is True
            row = conn.execute("with cte as (select 42 as v) select v from cte").fetchone()
            assert row == {"v": 42}
        # Autocommit must be restored to False on pool return, even if an error occurred inside readonly().
        with pytest.raises(RuntimeError), db.readonly() as conn:
            assert conn.autocommit is True
            raise RuntimeError("boom")
        with db.pool.connection() as conn:
            assert conn.autocommit is False
        assert db.one("with cte as (select 7 as v) select v from cte") == {"v": 7}
        assert db.all("with cte as (select 1 as v union all select 2) select v from cte order by v") == [
            {"v": 1},
            {"v": 2},
        ]
    finally:
        db.close()


def test_mcp_kit_labeled_tx_pooling_and_guc_isolation(apps: dict[str, Any], monkeypatch: pytest.MonkeyPatch) -> None:
    # Pin max_size=1 so calls 2 & 3 wait for async _reset_connection and deterministically reuse the same backend PID.
    monkeypatch.setenv("CONCLAVE_STORE_POOL_MAX", "1")
    url = os.environ["CONCLAVE_APP_DB_URL"]

    async def _run() -> None:
        try:
            async with labeled_tx(url, [10, 20], application_name="task_one") as conn:
                await conn.execute("select set_config('statement_timeout', '1234', false)")
                r1 = await (
                    await conn.execute(
                        "select pg_backend_pid() as pid, "
                        "current_setting('transaction_isolation') as iso, "
                        "current_setting('transaction_read_only') as ro, "
                        "current_setting('app.permitted_labels') as labels, "
                        "current_setting('application_name') as app"
                    )
                ).fetchone()
            async with labeled_tx(url, [30], application_name="task_two") as conn:
                r2 = await (
                    await conn.execute(
                        "select pg_backend_pid() as pid, "
                        "current_setting('app.permitted_labels') as labels, "
                        "current_setting('application_name') as app, "
                        "current_setting('statement_timeout') as st"
                    )
                ).fetchone()
            async with labeled_tx(url, []) as conn:
                r3 = await (
                    await conn.execute(
                        "select pg_backend_pid() as pid, "
                        "current_setting('app.permitted_labels') as labels, "
                        "current_setting('application_name') as app"
                    )
                ).fetchone()
            assert r1 is not None and r2 is not None and r3 is not None
            assert r1["pid"] == r2["pid"] == r3["pid"]
            assert r1["iso"] == "repeatable read"
            assert r1["ro"] == "on"
            assert r1["labels"] == "{10,20}" and r1["app"] == "task_one"
            assert r2["labels"] == "{30}" and r2["app"] == "task_two" and r2["st"] != "1234ms"
            assert r3["labels"] == "{}" and r3["app"] != "task_two"
        finally:
            await close_pools()

    asyncio.run(_run())


def test_mcp_kit_guard_parallel_and_fail_closed_precedence() -> None:
    claims = TaskTokenClaims(
        sub="task:t_child",
        iss="https://broker.test",
        aud="https://mcp.test/store1",
        jti="jti_1",
        iat=int(time.time()),
        exp=int(time.time()) + 300,
        task_id="t_child",
        root_task="t_root",
        agent="research",
        space="sp_1",
        epoch=2,
        plabels_hash="h",
        requested_by="p:alice",
        scope="store1.query",
    )

    class ParallelFakeCore:
        def __init__(
            self,
            *,
            epoch_ended: bool = False,
            end_reason: str | None = None,
            task_status: str = "running",
            root_status: str = "running",
            cfg: dict[str, Any] | None = None,
        ) -> None:
            self.epoch_ended = epoch_ended
            self.end_reason = end_reason
            self.task_status = task_status
            self.root_status = root_status
            self.cfg = cfg if cfg is not None else {}
            self.in_flight = 0
            self.max_in_flight = 0
            self.seen_cfg_max_age: list[float] = []

        async def _track(self) -> None:
            self.in_flight += 1
            self.max_in_flight = max(self.max_in_flight, self.in_flight)
            await asyncio.sleep(0.02)
            self.in_flight -= 1

        async def epoch(self, space: str, epoch: int, max_age: float = 15.0) -> EpochInfo:
            assert max_age == 0
            await self._track()
            return EpochInfo(
                space_id=space,
                kind="private",
                epoch=epoch,
                participants=["p:alice"],
                permitted_label_ids=[1, 2],
                plabels_hash="h",
                ended=self.epoch_ended,
                end_reason=self.end_reason,
            )

        async def task(self, task_id: str) -> dict[str, Any]:
            await self._track()
            if task_id == "t_root":
                return {"task_id": "t_root", "status": self.root_status, "space_id": "sp_1", "epoch": 2}
            return {
                "task_id": "t_child",
                "root_task_id": "t_root",
                "status": self.task_status,
                "space_id": "sp_1",
                "epoch": 2,
            }

        async def runtime_config(self, max_age: float = 2.0) -> dict[str, Any]:
            self.seen_cfg_max_age.append(max_age)
            await self._track()
            return self.cfg

    async def _run() -> None:
        tok = _ParsedAccessToken(
            token="raw",
            client_id="agent:research",
            scopes=["store1.query"],
            expires_at=claims.exp,
            resource=claims.aud,
            subject=claims.sub,
            claims=claims.model_dump(),
            parsed_claims=claims,
        )
        reset = auth_context_var.set(AuthenticatedUser(tok))
        try:
            # 1. All 4 checks (epoch, child task, runtime_config, root task) run concurrently.
            core = ParallelFakeCore()
            call = await Guard("store1", core).check("query")  # type: ignore[arg-type]
            assert call.permitted == [1, 2]
            assert core.max_in_flight == 4
            assert core.seen_cfg_max_age == [2.0]

            # 2. Revoked epoch takes precedence over stopped task / disabled tool.
            revoked_core = ParallelFakeCore(
                epoch_ended=True,
                end_reason="revocation",
                task_status="stopped",
                cfg={"disabled_tools": ["store1.query"]},
            )
            with pytest.raises(PermissionError, match="access changed for this space"):
                await Guard("store1", revoked_core).check("query")  # type: ignore[arg-type]

            # 3. Stopped root task blocks subagent call.
            stopped_root = ParallelFakeCore(root_status="stopped")
            with pytest.raises(PermissionError, match="access changed or task stopped"):
                await Guard("store1", stopped_root).check("query")  # type: ignore[arg-type]

            # 4. Disabled tool fails closed.
            disabled_core = ParallelFakeCore(cfg={"disabled_tools": ["store1.query"]})
            with pytest.raises(PermissionError, match="store1.query is disabled"):
                await Guard("store1", disabled_core).check("query")  # type: ignore[arg-type]
        finally:
            auth_context_var.reset(reset)

        # 5. Actions server forces runtime_config(max_age=0.0) and enforces actions_frozen.
        act_claims = claims.model_copy(update={"aud": "https://mcp.test/actions", "scope": "actions.send_email"})
        act_tok = _ParsedAccessToken(
            token="raw",
            client_id="agent:research",
            scopes=["actions.send_email"],
            expires_at=act_claims.exp,
            resource=act_claims.aud,
            subject=act_claims.sub,
            claims=act_claims.model_dump(),
            parsed_claims=act_claims,
        )
        reset2 = auth_context_var.set(AuthenticatedUser(act_tok))
        try:
            frozen_core = ParallelFakeCore(cfg={"actions_frozen": True})
            with pytest.raises(PermissionError, match="outbound actions are frozen"):
                await Guard("actions", frozen_core).check("send_email")  # type: ignore[arg-type]
            assert frozen_core.seen_cfg_max_age == [0.0]
        finally:
            auth_context_var.reset(reset2)

    asyncio.run(_run())


def test_mcp_kit_task_token_verifier_cached_key_and_parsed_claims(monkeypatch: pytest.MonkeyPatch) -> None:
    priv = ec.generate_private_key(ec.SECP256R1())
    pub_jwk = json.loads(jwt.algorithms.ECAlgorithm.to_jwk(priv.public_key()))
    pub_jwk["kid"] = "k1"
    verifier = TaskTokenVerifier(
        audience="https://mcp.test/store1",
        issuer="https://broker.test",
        jwks={"keys": [pub_jwk]},
    )
    now = int(time.time())
    payload = {
        "sub": "task:t_1",
        "iss": "https://broker.test",
        "aud": "https://mcp.test/store1",
        "jti": "jti_abc",
        "iat": now,
        "exp": now + 300,
        "task_id": "t_1",
        "root_task": "t_1",
        "agent": "lead",
        "space": "sp_1",
        "epoch": 1,
        "plabels_hash": "h",
        "requested_by": "p:alice",
        "scope": "store1.query",
    }
    encoded = jwt.encode(payload, priv, algorithm="ES256", headers={"kid": "k1"})

    async def _forbid_to_thread(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("asyncio.to_thread should not be called on cached JWKS key")

    monkeypatch.setattr(asyncio, "to_thread", _forbid_to_thread)

    async def _run() -> None:
        access = await verifier.verify_token(encoded)
        assert isinstance(access, _ParsedAccessToken)
        assert access.parsed_claims is not None
        reset = auth_context_var.set(AuthenticatedUser(access))
        try:
            assert current_claims() is access.parsed_claims
        finally:
            auth_context_var.reset(reset)

    asyncio.run(_run())


def test_content_guard_ascii_fast_path_parity() -> None:
    def ref_base(raw: str, *, sep_as_space: bool) -> str:
        nfkc = unicodedata.normalize("NFKC", raw)
        if sep_as_space:
            cleaned = "".join(
                " " if ch in _SEPARATOR_EVASION_CHARS else ch
                for ch in nfkc
                if ch in _SEPARATOR_EVASION_CHARS or not _is_invisible_dlp_char(ch)
            )
        else:
            cleaned = "".join(ch for ch in nfkc if not _is_invisible_dlp_char(ch))
        return unicodedata.normalize("NFKC", cleaned)

    def ref_folded(raw: str, *, sep_as_space: bool) -> str:
        base = ref_base(raw, sep_as_space=sep_as_space)
        decomposed = unicodedata.normalize("NFD", base)
        stripped = "".join(ch for ch in decomposed if unicodedata.category(ch) not in ("Mn", "Mc", "Me"))
        return unicodedata.normalize("NFC", stripped).translate(_HOMOGLYPH_TABLE)

    all_ascii = "".join(chr(c) for c in range(128))
    samples = [all_ascii, "Project Titan Q3\trevenue\n123-45-6789", "\x00\x07\x0b\x0c\x1f\x7fhello"] + [
        chr(c) for c in range(128)
    ]
    for sample in samples:
        for sep in (False, True):
            assert normalize_dlp_base(sample, sep_as_space=sep) == ref_base(sample, sep_as_space=sep)
            assert normalize_dlp_folded(sample, sep_as_space=sep) == ref_folded(sample, sep_as_space=sep)


def test_telemetry_scrub_text_parity() -> None:
    assert scrub_text("") == ""
    assert scrub_text("ok") == "ok"
    assert scrub_text("clean status message") == "clean status message"
    assert scrub_text("postgresql://user:s3cr3t@db.internal:5432/app") == "postgresql://user:[REDACTED]@db.internal:5432/app"
    assert scrub_text("redis://:pw123@cache:6379/0") == "redis://:[REDACTED]@cache:6379/0"
    assert scrub_text("https://hooks.slack.com/webhooks/T00/B00/XXXX") == (
        "https://hooks.slack.com/webhooks/[REDACTED]"
    )
    assert scrub_text("https://api.example.com/v1/items?secret=abc&x=1") == (
        "https://api.example.com/v1/items?[REDACTED]"
    )
    assert scrub_text("https://hooks.slack.com/webhooks/T00/B00/XXXX?token=abc") == (
        "https://hooks.slack.com/webhooks/[REDACTED]?token=[REDACTED]"
    )
    assert "[REDACTED]" in scrub_text("DETAIL:  Key (email)=(alice@example.com) already exists.")
    assert "alice@example.com" not in scrub_text("DETAIL:  Key (email)=(alice@example.com) already exists.")
    assert "[REDACTED]" in scrub_text("Failing row contains (secret_payload)")
    assert "secret_payload" not in scrub_text("Failing row contains (secret_payload)")
    assert scrub_text("err [input_value=topsecret, input_type=str]") == "err [input_value=[REDACTED], input_type=str]"
    assert scrub_text("sig=abcdef123456") == "sig=[REDACTED]"
    assert scrub_text("xoxb-1234567890") == "[REDACTED]"
    assert scrub_text("Bearer abcdefghijkl1234") == "[REDACTED]"
    assert scrub_text("AKIAIOSFODNN7EXAMPLE") == "[REDACTED]"
    assert scrub_text("sk-or-v1-abcdefghij") == "[REDACTED]"
    assert scrub_text("ghp_12345678901234567890") == "[REDACTED]"


def test_json_safety_validation_parity(apps: dict[str, Any]) -> None:
    assert _validate_json_tree({"a": "hello", "b": ["café", "🚀"]}, check_strings=False) is None
    assert _validate_json_tree({"a": "bad\x00nul"}, check_strings=True) is not None
    assert _validate_json_tree({"a": "\ud800"}, check_strings=True) is not None
    assert _validate_json_tree({"a": float("nan")}, check_strings=False) is not None

    s = apps["session"]
    # Escaped NUL and lone surrogate still rejected by middleware even with clean ASCII fast path.
    r_nul = s.post("/v1/groups", content=b'{"group_id":"g_x","display_name":"a\\u0000b"}', headers={"content-type": "application/json"})
    assert r_nul.status_code == 400
    r_surr = s.post("/v1/groups", content=b'{"group_id":"g_x","display_name":"\\ud800"}', headers={"content-type": "application/json"})
    assert r_surr.status_code == 400
    # Raw UTF-8 surrogate bytes (0xED 0xA0 0x80 decoded via surrogatepass by json.loads) must also return 400.
    r_raw_surr = s.post(
        "/v1/groups",
        content=b'{"group_id":"g_x","display_name":"a\xed\xa0\x80b"}',
        headers={"content-type": "application/json"},
    )
    assert r_raw_surr.status_code == 400
    r_nan = s.post("/v1/groups", content=b'{"group_id":"g_x","display_name":NaN}', headers={"content-type": "application/json"})
    assert r_nan.status_code == 400


def test_sandbox_scopes_batch_check(apps: dict[str, Any]) -> None:
    cf = CoreFactory(apps, prefix="sbxbatch")
    s = cf.s
    g = cf.group("team")
    alice = cf.principal("alice", groups=[g])
    bob = cf.principal("bob", groups=[g])
    role = cf.uid("sbx_lead")
    ok(s.post("/v1/agent-definitions", json={"role": role, "version": 1, "tools": ["sandbox.*"], "description": "t"}))

    personal_sp = f"personal_{alice}"
    private_sp = cf.space(alice, members=[bob], name="Batch Room")

    t_personal = cf.task(personal_sp, alice, role=role)
    t_sub = ok(s.post("/v1/tasks", json={"agent_role": role, "parent_task_id": t_personal["task_id"]}))
    t_private = cf.task(private_sp, alice, role=role)
    # Create a chat thread in private room so thread_root_id exists.
    msg = ok(s.post(f"/v1/spaces/{private_sp}/messages", json={"author": alice, "body": {"text": "root"}}))
    thread_root_id = msg["message_id"]

    # Revoke bob from private_sp so epoch 1 ends with end_reason='revocation'.
    ok(s.delete(f"/v1/spaces/{private_sp}/members/{bob}", params={"actor": alice}))

    res = ok(
        s.post(
            "/v1/sandbox-scopes/check",
            json={
                "scopes": [
                    # 1. Running run scope
                    {
                        "session_kind": "run",
                        "space_id": personal_sp,
                        "epoch": t_personal["epoch"],
                        "owner_task_id": t_personal["task_id"],
                    },
                    # 2. Stopped/missing run scope
                    {
                        "session_kind": "run",
                        "space_id": personal_sp,
                        "epoch": t_personal["epoch"],
                        "owner_task_id": "t_does_not_exist",
                    },
                    # 3. Current personal conversation scope
                    {"session_kind": "conversation", "space_id": personal_sp, "epoch": t_personal["epoch"]},
                    # 4. Revoked private conversation scope (epoch 1)
                    {
                        "session_kind": "conversation",
                        "space_id": private_sp,
                        "epoch": t_private["epoch"],
                        "thread_root_id": thread_root_id,
                    },
                    # 5. Current private conversation scope with existing thread (epoch 2)
                    {
                        "session_kind": "conversation",
                        "space_id": private_sp,
                        "epoch": t_private["epoch"] + 1,
                        "thread_root_id": thread_root_id,
                    },
                    # 6. Current private conversation scope with missing thread
                    {
                        "session_kind": "conversation",
                        "space_id": private_sp,
                        "epoch": t_private["epoch"] + 1,
                        "thread_root_id": "m_missing_thread",
                    },
                    # 7. Subagent scope tied to running personal task
                    {
                        "session_kind": "sub",
                        "space_id": personal_sp,
                        "epoch": t_personal["epoch"],
                        "owner_task_id": t_sub["task_id"],
                    },
                ]
            },
        )
    )["scopes"]

    assert res[0] == {"alive": True, "running": True, "reset_marker": 0}
    assert res[1] == {"alive": False, "running": True, "reset_marker": 0}
    assert res[2] == {"alive": True, "running": True, "reset_marker": 0}
    assert res[3] == {"alive": False, "running": True, "reset_marker": 0}
    assert res[4] == {"alive": True, "running": True, "reset_marker": 0}
    assert res[5] == {"alive": False, "running": True, "reset_marker": 0}
    assert res[6]["alive"] is True and res[6]["running"] is True


def test_core_client_keeps_separate_clients_across_concurrent_event_loops() -> None:
    """M-B: sharing one CoreClient across two live event loops must never close the other loop's in-flight client."""
    import threading

    import httpx
    from conclave_mcp_kit.core_client import CoreClient

    def _handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"ok": True})

    core = CoreClient("crm", transport=httpx.MockTransport(_handler))
    errors: list[Exception] = []
    barrier = threading.Barrier(2)

    def _worker() -> None:
        async def _run() -> None:
            barrier.wait(timeout=5)
            for _ in range(25):
                res = await core._get("http://session.test/v1/health")
                assert res == {"ok": True}
            await core.aclose()

        try:
            asyncio.run(_run())
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)

    t1 = threading.Thread(target=_worker)
    t2 = threading.Thread(target=_worker)
    t1.start()
    t2.start()
    t1.join(timeout=15)
    t2.join(timeout=15)
    assert not errors, f"concurrent two-loop CoreClient errors: {errors}"


def test_external_events_deduplicate_by_idempotency_key(apps: dict[str, Any]) -> None:
    """M-E: POST /v1/events honors idempotency_key on domain_event_idemp_uq without swallowing distinct keys."""
    s = apps["session"]
    r1 = s.post(
        "/v1/events",
        json={
            "events": [
                {
                    "kind": "data.changed",
                    "ref_id": "note_1",
                    "label_ids": [],
                    "idempotency_key": "crm:crm-mcp:1:note_1:digB",
                    "payload": {"store": "crm", "kind": "note", "op": "changed"},
                }
            ]
        },
    )
    assert r1.status_code == 202 and r1.json()["recorded"] == 1

    # Exact replay with same idempotency_key is ignored
    r2 = s.post(
        "/v1/events",
        json={
            "events": [
                {
                    "kind": "data.changed",
                    "ref_id": "note_1",
                    "label_ids": [],
                    "idempotency_key": "crm:crm-mcp:1:note_1:digB",
                    "payload": {"store": "crm", "kind": "note", "op": "changed"},
                }
            ]
        },
    )
    assert r2.status_code == 202 and r2.json()["recorded"] == 0

    # Later cursor_version with same note/digest (e.g. A->B->A edit) is NOT swallowed
    r3 = s.post(
        "/v1/events",
        json={
            "events": [
                {
                    "kind": "data.changed",
                    "ref_id": "note_1",
                    "label_ids": [],
                    "idempotency_key": "crm:crm-mcp:2:note_1:digB",
                    "payload": {"store": "crm", "kind": "note", "op": "changed"},
                }
            ]
        },
    )
    assert r3.status_code == 202 and r3.json()["recorded"] == 1


def test_database_readonly_does_not_mask_error_when_connection_closes() -> None:
    """Pass 3 nit: readonly() skips resetting autocommit if the connection died mid-query."""
    from contextlib import contextmanager

    from conclave_db.db import Database

    class _FakeConn:
        def __init__(self) -> None:
            self.closed = False
            self._autocommit = False

        @property
        def autocommit(self) -> bool:
            return self._autocommit

        @autocommit.setter
        def autocommit(self, val: bool) -> None:
            if self.closed:
                raise RuntimeError("the connection is lost")
            self._autocommit = val

    class _FakePool:
        @contextmanager
        def connection(self):
            yield _FakeConn()

    fake_db = object.__new__(Database)
    fake_db.pool = _FakePool()  # type: ignore[assignment]

    with pytest.raises(ValueError, match="original admin shutdown"), fake_db.readonly() as conn:
        conn.closed = True
        raise ValueError("original admin shutdown")


def test_store_iam_skips_retry_on_connection_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    """Pass 3 L1 + nit: stores pool configures TCP timeouts and skips IAM retry on ConnectionTimeout."""
    import psycopg
    from conclave_mcp_kit import stores

    assert stores._POOL_TCP_KWARGS["connect_timeout"] == 5
    assert stores._POOL_TCP_KWARGS["keepalives_idle"] == 5
    assert stores._POOL_TCP_KWARGS["tcp_user_timeout"] == 10000

    monkeypatch.setenv("CONCLAVE_STORE_IAM", "1")
    url = "postgresql://reader@silent.example:5432/store1"
    stores._evict_iam_token(url)
    calls = 0

    class _FakeRds:
        def generate_db_auth_token(self, *_a: Any) -> str:
            return "tok_1"

    monkeypatch.setattr(stores, "_rds_client", lambda _r: _FakeRds())

    def _timeout_connect(*_a: Any, **_kw: Any) -> Any:
        nonlocal calls
        calls += 1
        timeout_cls = getattr(psycopg.errors, "ConnectionTimeout", psycopg.OperationalError)
        raise timeout_cls("timeout expired")

    monkeypatch.setattr(psycopg, "connect", _timeout_connect)
    with pytest.raises(psycopg.OperationalError):
        stores.connect_sync(url)
    assert calls == 1, "ConnectionTimeout must not trigger a second IAM connection attempt"
    stores._evict_iam_token(url)
