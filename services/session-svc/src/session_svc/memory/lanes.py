from __future__ import annotations

from typing import Any

from session_svc.memory.eligibility import eligible_memories_for_context
from session_svc.memory.memory_rules import (
    MAX_ACTIVE_DIRECTIVES,
    MAX_ACTIVE_DIRECTIVES_PER_SCOPE,
    MAX_DIRECTORY_ITEMS,
    MAX_RECALLED_ITEMS,
    MAX_STANDING_CORRECTIONS,
    MIN_RECALL_RRF_SCORE,
)
from session_svc.memory.quote_verification import space_baseline_labels
from session_svc.memory.ranking import rank_memories_hybrid
from session_svc.memory.reads import record_memory_read
from session_svc.spaces.membership.task_context import _context_label_set


def _serialize_runtime_memory(m: dict[str, Any]) -> dict[str, Any]:
    return {
        "memory_id": m["memory_id"],
        "scope": m.get("effective_scope") or m.get("scope") or "space",
        "kind": m.get("kind") or "reference",
        "authority": m.get("authority") or "data",
        "subject_key": m.get("subject_key") or "",
        "title": m.get("title") or "",
        "body": m.get("body") or "",
        "created_by": m.get("created_by") or "",
        "created_by_name": m.get("created_by_name") or m.get("created_by") or "",
        "created_at": m.get("created_at"),
        "truncated": bool(m.get("truncated", False)),
        "pinned": bool(m.get("pinned", False)),
        **({"score": m["score"]} if "score" in m else {}),
    }


def _mem_recency_key(m: dict[str, Any]) -> float:
    ts = m.get("updated_at") or m.get("created_at")
    return ts.timestamp() if ts is not None else 0.0


def _safe_for_auto_push(baseline_labels: set[int], m: dict[str, Any]) -> bool:
    if m.get("untrusted"):
        return False
    m_lids = set(m.get("label_ids") or [])
    return m_lids <= baseline_labels


def _fill_memory_lanes(
    conn,
    eligible: list[dict[str, Any]],
    baseline_labels: set[int],
    prompt: str,
    query_embedding: list[float] | None,
    embedding_model_id: str | None,
    used_ids: set[str],
) -> dict[str, Any]:
    standing_candidates = [
        m
        for m in eligible
        if (m.get("effective_scope") or m.get("scope")) == "session"
        and m.get("authority") == "directive"
        and _safe_for_auto_push(baseline_labels, m)
    ]
    standing_candidates.sort(key=lambda m: (-_mem_recency_key(m), m["memory_id"]))
    standing_raw = sorted(
        standing_candidates[:MAX_STANDING_CORRECTIONS], key=lambda m: (_mem_recency_key(m), m["memory_id"])
    )
    used_ids.update(m["memory_id"] for m in standing_raw)

    directive_pool = [
        m
        for m in eligible
        if m["memory_id"] not in used_ids
        and m.get("authority") == "directive"
        and (m.get("effective_scope") or m.get("scope")) in ("division", "space", "personal", "shared")
        and _safe_for_auto_push(baseline_labels, m)
    ]
    by_bucket: dict[str, list[dict[str, Any]]] = {"division": [], "space": [], "personal_shared": []}
    for m in directive_pool:
        sc = m.get("effective_scope") or m.get("scope") or ""
        b = "personal_shared" if sc in ("personal", "shared") else sc
        by_bucket[b].append(m)
    picked_directives: list[dict[str, Any]] = []
    for b in ("division", "space", "personal_shared"):
        by_bucket[b].sort(key=lambda m: (-_mem_recency_key(m), m["memory_id"]))
        picked_directives.extend(by_bucket[b][:MAX_ACTIVE_DIRECTIVES_PER_SCOPE])
    directives_raw = sorted(
        picked_directives[:MAX_ACTIVE_DIRECTIVES],
        key=lambda m: (
            {"division": 0, "space": 1, "personal": 2, "shared": 3}.get(
                m.get("effective_scope") or m.get("scope") or "", 9
            ),
            m["memory_id"],
        ),
    )
    used_ids.update(m["memory_id"] for m in directives_raw)

    pinned_raw = sorted(
        [
            m
            for m in eligible
            if m["memory_id"] not in used_ids
            and (m.get("effective_scope") or m.get("scope")) == "space"
            and bool(m.get("pinned"))
        ],
        key=lambda m: (-_mem_recency_key(m), m["memory_id"]),
    )[:10]
    used_ids.update(m["memory_id"] for m in pinned_raw)

    remaining_safe = [
        m for m in eligible if m["memory_id"] not in used_ids and _safe_for_auto_push(baseline_labels, m)
    ]

    directory_raw = sorted(
        remaining_safe,
        key=lambda m: (m.get("effective_scope") or m.get("scope") or "", m["memory_id"]),
    )[:MAX_DIRECTORY_ITEMS]

    recalled_raw = (
        rank_memories_hybrid(
            conn,
            remaining_safe,
            prompt,
            query_embedding=query_embedding,
            embedding_model_id=embedding_model_id,
            limit=MAX_RECALLED_ITEMS,
            min_score=MIN_RECALL_RRF_SCORE,
            strict_recall=True,
        )
        if prompt.strip() and remaining_safe
        else []
    )
    remaining_discoverable = [m for m in eligible if m["memory_id"] not in used_ids]
    return {
        "standing_raw": standing_raw,
        "directives_raw": directives_raw,
        "pinned_raw": pinned_raw,
        "directory_raw": directory_raw,
        "recalled_raw": recalled_raw,
        "remaining_discoverable": remaining_discoverable,
        "has_restricted_discoverable": any(
            not _safe_for_auto_push(baseline_labels, m) for m in remaining_discoverable
        ),
    }


def classify_memory_lanes(
    conn,
    eligible: list[dict[str, Any]],
    *,
    baseline_labels: set[int],
    prompt: str = "",
    autonomous_enabled: bool = True,
    query_embedding: list[float] | None = None,
    embedding_model_id: str | None = None,
) -> dict[str, Any]:
    """Single deterministic 4-lane classifier shared by runtime context AND pre-flight inspector (M5, M6, M8).

    - Newest standing corrections win (top 12 by updated_at desc, then chronological for prompt clarity).
    - Active directives are capped per scope (4 division, 4 space, 4 personal/shared) newest-first so division
      directives can never starve personal directives, then deterministically sorted for cache stability.
    - Eligible Memory Directory is computed strictly from ``remaining_safe`` INDEPENDENT of ``recalled`` so
      Lane 2 prompt cache prefix never churns per turn!
    """
    if not autonomous_enabled:
        pinned_only = sorted(
            [
                m
                for m in eligible
                if (m.get("effective_scope") or m.get("scope")) == "space" and bool(m.get("pinned"))
            ],
            key=lambda m: (-_mem_recency_key(m), m["memory_id"]),
        )[:10]
        return {
            "standing_raw": [],
            "directives_raw": [],
            "pinned_raw": pinned_only,
            "directory_raw": [],
            "recalled_raw": [],
            "remaining_discoverable": [],
            "has_restricted_discoverable": False,
        }

    used_ids: set[str] = set()

    return _fill_memory_lanes(
        conn, eligible, baseline_labels, prompt, query_embedding, embedding_model_id, used_ids
    )


def build_task_memory_context(
    conn,
    *,
    task: dict[str, Any],
    space: dict[str, Any],
    epoch_row: dict[str, Any] | None,
    prompt: str = "",
    autonomous_enabled: bool = True,
    query_embedding: list[float] | None = None,
    embedding_model_id: str | None = None,
) -> dict[str, Any]:
    """Build the 4-lane cache-friendly memory context pack for an active task."""
    permitted = set(epoch_row["permitted_label_ids"]) if epoch_row else set()
    eligible, _ = eligible_memories_for_context(
        conn,
        space=space,
        acting_user=task["requested_by"],
        epoch_num=int(task["epoch"]),
        permitted_label_ids=permitted,
        thread_root_id=task.get("thread_root_id"),
    )
    baseline_labels = set(_context_label_set(conn, task)) | space_baseline_labels(conn, space)
    lanes = classify_memory_lanes(
        conn,
        eligible,
        baseline_labels=baseline_labels,
        prompt=prompt,
        autonomous_enabled=autonomous_enabled,
        query_embedding=query_embedding,
        embedding_model_id=embedding_model_id,
    )
    standing_raw = lanes["standing_raw"]
    directives_raw = lanes["directives_raw"]
    pinned_raw = lanes["pinned_raw"]
    directory_raw = lanes["directory_raw"]
    recalled_raw = lanes["recalled_raw"]

    for m in (*standing_raw, *directives_raw, *pinned_raw, *recalled_raw):
        record_memory_read(conn, task, space, m)

    return {
        "standing_corrections": [_serialize_runtime_memory(m) for m in standing_raw],
        "active_directives": [_serialize_runtime_memory(m) for m in directives_raw],
        "pinned_room_notes": [_serialize_runtime_memory(m) for m in pinned_raw],
        "directory": [
            {
                "memory_id": m["memory_id"],
                "scope": m.get("effective_scope") or m.get("scope") or "space",
                "kind": m.get("kind") or "reference",
                "authority": m.get("authority") or "data",
                "subject_key": m.get("subject_key") or "",
                "title": m.get("title") or (m.get("body") or "")[:90],
            }
            for m in directory_raw
        ],
        "recalled": [_serialize_runtime_memory(m) for m in recalled_raw],
        "eligible_count": len(eligible) if autonomous_enabled else len(pinned_raw),
        "has_restricted_discoverable": bool(lanes["has_restricted_discoverable"]),
        "autonomous_memory_enabled": bool(autonomous_enabled),
    }
