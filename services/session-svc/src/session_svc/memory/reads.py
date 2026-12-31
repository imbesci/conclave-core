from __future__ import annotations

import json
from typing import Any

from conclave_labels import Label
from conclave_policy import intern_label

from session_svc.memory.text_safety import compute_memory_sha256


def record_memory_read(
    conn,
    task: dict[str, Any],
    space: dict[str, Any],
    mem: dict[str, Any],
) -> None:
    """Stamp IFC labels, taint metadata, and unaudited usage hit counter for one surfaced memory.

    C3 / Decision #4 compliance:
    - For ``personal``, ``session``, and ``shared`` memories, NEVER write ``title`` or ``body``/``text`` into
      ``read_log.evidence`` (because ``trg_audit_read_log`` copies ``read_log`` into the immutable WORM audit ledger).
      Store ONLY metadata + ``body_sha256`` + ``owner_id``; UI/citation reads hydrate text live from ``memory``.
    - For ``space`` and ``division`` memories, store full evidence metadata (matching Decision #4).
    """
    lids = list(mem.get("label_ids") or [])
    if not lids:
        lids = [int(intern_label(conn, Label.of([], [])))]
    eff_scope = mem.get("effective_scope") or mem.get("scope") or "space"
    is_private_scope = eff_scope in ("personal", "session", "shared")
    owner_id = (
        task["requested_by"] if eff_scope == "shared" else (mem.get("owner_id") or task["requested_by"])
    )
    private_owner = owner_id if (is_private_scope and space["kind"] != "personal") else None

    if is_private_scope:
        ev: dict[str, Any] = {
            "kind": "memory",
            "memory_id": mem["memory_id"],
            "scope": eff_scope,
            "authority": mem.get("authority") or "data",
            "memory_kind": mem.get("kind") or "reference",
            "body_sha256": mem.get("body_sha256")
            or compute_memory_sha256(mem.get("title") or "", mem.get("body") or ""),
            "owner_id": owner_id,
            "untrusted": bool(mem.get("untrusted", False)),
        }
        if eff_scope == "shared":
            ev["share_owner_id"] = mem.get("share_owner_id") or mem.get("owner_id")
    else:
        ev = {
            "kind": "memory",
            "memory_id": mem["memory_id"],
            "scope": eff_scope,
            "authority": mem.get("authority") or "data",
            "memory_kind": mem.get("kind") or "reference",
            "title": mem.get("title") or "Memory",
            "text": (mem.get("body") or "")[:2000],
            "created_by": mem.get("created_by_name") or mem.get("created_by") or "",
            "created_by_id": mem.get("created_by") or "",
            "untrusted": bool(mem.get("untrusted", False)),
        }
        if eff_scope == "division" and mem.get("division_id"):
            ev["division_id"] = mem.get("division_id")
    if private_owner:
        ev["private_to_owner"] = private_owner
    if mem.get("space_id") and mem["space_id"] != task["space_id"]:
        ev["from_space"] = mem["space_id"]
    for idx, lid in enumerate(lids):
        exists = conn.execute(
            """
            select 1 from read_log
            where task_id = %s and label_id = %s and server = 'memory' and object_ref = %s
            limit 1
            """,
            (task["task_id"], int(lid), mem["memory_id"]),
        ).fetchone()
        if not exists:
            conn.execute(
                """
                insert into read_log (task_id, root_task_id, label_id, server, object_ref, evidence)
                values (%s, %s, %s, 'memory', %s, %s)
                """,
                (
                    task["task_id"],
                    task["root_task_id"],
                    int(lid),
                    mem["memory_id"],
                    json.dumps(ev) if idx == 0 else "{}",
                ),
            )
    conn.execute(
        """
        insert into memory_usage (memory_id, hit_count, last_used_at)
        values (%s, 1, now())
        on conflict (memory_id) do update
          set hit_count = memory_usage.hit_count + 1,
              last_used_at = now()
        """,
        (mem["memory_id"],),
    )
