from __future__ import annotations

from tests.conftest import ok


def test_hybrid_text_and_vector_recall_without_taint_escalation(mem_world, db_url):
    """Phase 3: Hybrid OR-FTS + save-time keywords + pg_trgm fuzzy + exact post-filter cosine
    embedding scan; zero silent Turn-0 taint escalation for labelled/untrusted memories."""
    import psycopg

    f, s = mem_world, mem_world.s
    dealx = f.label(["mem-dealx"])
    pspace = "personal_alice_m"

    m_lex = ok(
        s.post(
            "/v1/memories",
            json={
                "actor": "alice_m",
                "scope": "personal",
                "kind": "fact",
                "authority": "data",
                "title": "NVDA supply-chain notes",
                "body": "Track CoWoS wafer packaging bottlenecks for quarterly datacenter forecasts.",
                "keywords": ["NVDA", "Nvidia", "CoWoS", "semiconductors"],
            },
        ),
        201,
    )
    m_sem = ok(
        s.post(
            "/v1/memories",
            json={
                "actor": "alice_m",
                "scope": "personal",
                "kind": "fact",
                "authority": "data",
                "title": "Sovereign duration posture",
                "body": "Prefer belly of the Treasury curve when term premia widen.",
                "keywords": ["rates", "duration"],
            },
        ),
        201,
    )
    m_labelled = ok(
        s.post(
            "/v1/memories",
            json={
                "actor": "alice_m",
                "scope": "personal",
                "kind": "fact",
                "authority": "data",
                "title": "DealX restricted leverage",
                "body": "DealX sponsor agreed to 5.25x opening leverage covenant.",
                "keywords": ["DealX", "leverage"],
            },
        ),
        201,
    )
    with psycopg.connect(db_url, autocommit=True) as conn:
        conn.execute(
            "update memory set label_ids = %s where memory_id = %s", ([dealx], m_labelled["memory_id"])
        )

    vec_sem = [1.0] + [0.0] * 31
    vec_lex = [0.0, 1.0] + [0.0] * 30
    ok(
        s.post(
            "/v1/internal/memories/embeddings",
            json={
                "items": [
                    {
                        "memory_id": m_sem["memory_id"],
                        "model_id": "test-embed-4d",
                        "vector": vec_sem,
                        "content_sha256": m_sem["body_sha256"],
                    },
                    {
                        "memory_id": m_lex["memory_id"],
                        "model_id": "test-embed-4d",
                        "vector": vec_lex,
                        "content_sha256": m_lex["body_sha256"],
                    },
                ]
            },
        )
    )

    from session_svc.memory.eligibility import eligible_memories_for_context
    from session_svc.memory.ranking import rank_memories_hybrid

    with psycopg.connect(db_url, row_factory=psycopg.rows.dict_row) as conn:
        sp = conn.execute("select * from space where space_id = %s", (pspace,)).fetchone()
        elig, _ = eligible_memories_for_context(
            conn,
            space=dict(sp),
            acting_user="alice_m",
            epoch_num=int(sp["current_epoch"]),
            permitted_label_ids={dealx},
        )
        ranked = rank_memories_hybrid(
            conn,
            eligible=elig,
            query="completely unrelated paraphrase",
            query_embedding=vec_sem,
            embedding_model_id="test-embed-4d",
            limit=5,
        )
        assert ranked and ranked[0]["memory_id"] == m_sem["memory_id"], (
            "exact post-filter cosine scan must surface semantic match"
        )

    t_rec = f.task(pspace, "alice_m", role="mem_lead")["task_id"]
    srch = ok(s.post(f"/v1/tasks/{t_rec}/memories/search", json={"query": "Nvda CoWos packging"}))
    assert any(r["memory_id"] == m_lex["memory_id"] for r in srch["memories"])

    t_taint = f.task(pspace, "alice_m", role="mem_lead")["task_id"]
    ctx = ok(
        s.post(
            f"/v1/tasks/{t_taint}/memories/context", json={"prompt": "What is the DealX leverage covenant?"}
        )
    )
    pushed_ids = {
        m["memory_id"]
        for m in ctx["recalled"] + ctx["active_directives"] + ctx["standing_corrections"] + ctx["directory"]
    }
    assert m_labelled["memory_id"] not in pushed_ids, "labelled memory must NEVER be auto-pushed on Turn 0"
    assert ctx["has_restricted_discoverable"] is True
    lset_before = ok(s.get(f"/v1/tasks/{t_taint}/label-set"))
    assert dealx not in lset_before["label_ids"], "Turn-0 context must NOT silently taint run with DealX"

    pulled = ok(s.get(f"/v1/tasks/{t_taint}/memories/{m_labelled['memory_id']}"))
    assert "5.25x opening leverage" in pulled["body"]
    lset_after = ok(s.get(f"/v1/tasks/{t_taint}/label-set"))
    assert dealx in lset_after["label_ids"], "explicit memory__read must propagate label taint"
