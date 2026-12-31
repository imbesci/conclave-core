"""Tests for safe cross-session file handoffs (start_session(files=...), copy_to_room(files/artifacts)),
the 5 new producer tools (skills.list, pages.list, notifications.list, conclave.list_groups, conclave.list_channels),
and parameterized tool responses across Conclave core.
"""

from __future__ import annotations

import uuid

from tests.conftest import ok


def _ensure_lead_role(s) -> None:
    """Register lead only if absent in this test DB, with wildcard tools so other tests in the session aren't narrowed."""
    ok(
        s.post(
            "/v1/agent-definitions",
            json={
                "role": "lead",
                "version": 1,
                "description": "lead test definition",
                "tools": [
                    "store1.*",
                    "docs.*",
                    "crm.*",
                    "actions.*",
                    "sandbox.*",
                    "conclave.*",
                    "room_files.*",
                    "artifacts.*",
                    "grids.*",
                    "skills.*",
                    "pages.*",
                    "notifications.*",
                ],
            },
        )
    )


def _setup_role(s, role_name: str) -> None:
    ok(
        s.post(
            "/v1/agent-definitions",
            json={
                "role": role_name,
                "version": 1,
                "description": "handoff & producer tools test role",
                "tools": [
                    "conclave.*",
                    "room_files.*",
                    "artifacts.*",
                    "grids.*",
                    "skills.*",
                    "pages.*",
                    "notifications.*",
                ],
            },
        )
    )


def _upload_file(
    s,
    space_id: str,
    actor: str,
    name: str,
    content: str,
    *,
    kind: str = "xlsx",
    label_groups: list[str] | None = None,
    meta: dict | None = None,
    tmp_path=None,
) -> dict:
    p = tmp_path / f"{uuid.uuid4().hex[:6]}_{name}"
    p.write_text(content, encoding="utf-8")
    return ok(
        s.post(
            f"/v1/spaces/{space_id}/uploads",
            json={
                "uploaded_by": actor,
                "uri": f"file://{p}",
                "name": name,
                "kind": kind,
                "size_bytes": len(p.read_bytes()),
                "meta": meta or {},
                "chunks": [{"ord": 0, "page": 1, "heading": "Sheet1", "text": content}],
                "label_groups": label_groups or [],
            },
        ),
        201,
    )
