from __future__ import annotations

import math
from datetime import UTC, datetime
from typing import Any

from session_svc.memory.embeddings.vectors import to_pgvector
from session_svc.memory.memory_rules import _STOPWORDS, _TOKEN_RE


def _query_tokens(query: str) -> list[str]:
    tokens = [t.lower() for t in _TOKEN_RE.findall(query or "")]
    filtered = [t for t in tokens if t not in _STOPWORDS] or tokens
    unique: list[str] = []
    seen: set[str] = set()
    for t in filtered:
        if t not in seen:
            seen.add(t)
            unique.append(t)
        if len(unique) >= 18:
            break
    return unique


def _build_or_tsquery(query: str) -> str:
    unique = _query_tokens(query)
    return " | ".join(unique) if unique else ""


_SCOPE_PRIOR: dict[str, float] = {
    "session": 1.35,
    "space": 1.20,
    "personal": 1.12,
    "shared": 1.05,
    "division": 1.00,
}


def _text_match_ranks(conn, strict_recall: bool, q, ids):
    fts_ranks: dict[str, int] = {}
    q_toks = _query_tokens(q)
    tsq = " | ".join(q_toks)
    if tsq:
        fts_rows = conn.execute(
            """
            select m.memory_id,
                   greatest(
                     ts_rank_cd(m.tsv, to_tsquery('pg_catalog.english', %s), 32),
                     ts_rank_cd(m.tsv, to_tsquery('pg_catalog.simple', %s), 32)
                   ) as rnk,
                   (
                     select count(*)::int from unnest(%s::text[]) tok
                     where m.tsv @@ plainto_tsquery('pg_catalog.english', tok)
                        or m.tsv @@ plainto_tsquery('pg_catalog.simple', tok)
                   ) as matched_toks
            from memory m
            where m.memory_id = any(%s)
              and (
                m.tsv @@ to_tsquery('pg_catalog.english', %s)
                or m.tsv @@ to_tsquery('pg_catalog.simple', %s)
              )
            order by matched_toks desc, rnk desc, m.updated_at desc
            """,
            (tsq, tsq, q_toks, ids, tsq, tsq),
        ).fetchall()
        f_idx = 0
        for r in fts_rows:
            rnk = float(r["rnk"] or 0.0)
            mtoks = int(r["matched_toks"] or 0)
            if rnk <= 0:
                continue
            if strict_recall and len(q_toks) >= 2 and mtoks < 2 and rnk < 0.16:
                continue
            f_idx += 1
            fts_ranks[r["memory_id"]] = f_idx

    trgm_ranks: dict[str, int] = {}
    q_clip = q[:240]
    trgm_threshold = 0.42 if strict_recall else 0.26
    trgm_rows = conn.execute(
        """
        select m.memory_id,
               greatest(
                 word_similarity(%s, m.title || ' ' || m.body),
                 case when length(m.title) >= 6 then word_similarity(m.title, %s) else 0.0 end,
                 case when length(m.subject_key) >= 4 then word_similarity(m.subject_key, %s) else 0.0 end,
                 similarity(%s, m.subject_key)
               ) as sim
        from memory m
        where m.memory_id = any(%s)
        order by sim desc, m.updated_at desc
        """,
        (q_clip, q_clip, q_clip, q_clip, ids),
    ).fetchall()
    trgm_idx = 0
    for r in trgm_rows:
        if float(r["sim"] or 0.0) >= trgm_threshold:
            trgm_idx += 1
            trgm_ranks[r["memory_id"]] = trgm_idx
    return fts_ranks, trgm_ranks


def rank_memories_hybrid(
    conn,
    eligible: list[dict[str, Any]],
    query: str,
    *,
    query_embedding: list[float] | None = None,
    embedding_model_id: str | None = None,
    limit: int = 10,
    min_score: float = 0.0,
    strict_recall: bool = False,
) -> list[dict[str, Any]]:
    """Rank strictly pre-filtered ``eligible`` memories via Reciprocal Rank Fusion (M6, M7):
    1. OR-scored stemmed + simple FTS over ``title || keywords || body`` (`memory.tsv`) with absolute gating
    2. ``pg_trgm`` bidirectional similarity for codes, tickers, acronyms, short titles in long prompts, and typos
    3. Exact post-filter cosine scan over ``memory_embedding`` using pre-computed query vector (ZERO HTTP in DB tx!)
    4. Scope prior + human-confirmed prior + mild recency decay on fact/reference only
    """
    if not eligible:
        return []
    q = (query or "").strip()
    by_id = {m["memory_id"]: m for m in eligible}
    ids = list(by_id.keys())

    if not q:
        ranked = sorted(
            eligible,
            key=lambda m: (
                -_SCOPE_PRIOR.get(m.get("effective_scope") or m.get("scope") or "division", 1.0),
                0 if m.get("authority") == "directive" else 1,
                -(m.get("updated_at") or m.get("created_at") or datetime.now(UTC)).timestamp(),
            ),
        )
        return [{**m, "score": 1.0} for m in ranked[:limit]]

    fts_ranks, trgm_ranks = _text_match_ranks(conn, strict_recall, q, ids)

    vec_ranks: dict[str, int] = {}
    vec_sims: dict[str, float] = {}
    cos_threshold = 0.42 if strict_recall else 0.30
    if query_embedding and embedding_model_id:
        vec_str = to_pgvector(query_embedding)
        vec_rows = conn.execute(
            """
            select e.memory_id, 1.0 - (e.embedding <=> %s::vector) as cos_sim
            from memory_embedding e
            where e.memory_id = any(%s)
              and e.model_id = %s
              and e.dims = %s
            order by e.embedding <=> %s::vector asc
            """,
            (vec_str, ids, embedding_model_id, len(query_embedding), vec_str),
        ).fetchall()
        v_idx = 0
        for r in vec_rows:
            sim = float(r["cos_sim"] or 0.0)
            if sim >= cos_threshold:
                v_idx += 1
                vec_ranks[r["memory_id"]] = v_idx
                vec_sims[r["memory_id"]] = sim

    now = datetime.now(UTC)
    scored: list[tuple[float, dict[str, Any]]] = []
    for mid, m in by_id.items():
        rrf = 0.0
        if mid in fts_ranks:
            rrf += 1.25 / (60.0 + fts_ranks[mid])
        if mid in trgm_ranks:
            rrf += 0.85 / (60.0 + trgm_ranks[mid])
        if mid in vec_ranks:
            rrf += (1.35 * max(0.4, vec_sims.get(mid, 0.5))) / (60.0 + vec_ranks[mid])
        if rrf <= 0.0:
            continue
        scope_boost = _SCOPE_PRIOR.get(m.get("effective_scope") or m.get("scope") or "division", 1.0)
        origin_boost = 1.12 if m.get("origin") in ("human", "published") else 1.0
        recency_factor = 1.0
        if m.get("kind") in ("fact", "reference") and m.get("authority") != "directive":
            ts = m.get("updated_at") or m.get("created_at") or now
            age_days = max(0.0, (now - ts).total_seconds() / 86400.0)
            recency_factor = 0.85 + 0.15 * math.exp(-age_days / 90.0)
        final_score = rrf * scope_boost * origin_boost * recency_factor
        if final_score >= min_score:
            scored.append((final_score, {**m, "score": round(final_score, 5)}))

    scored.sort(key=lambda x: (-x[0], x[1]["memory_id"]))
    return [item for _, item in scored[:limit]]
