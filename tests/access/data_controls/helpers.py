"""End-to-end integration tests for multiplayer data-access controls across core services.

Covers all 7 controls:
1. Human upload labeling (explicit label_groups, group DLP patterns, Purview/MIP sensitivity labels + fail-closed
   unmapped labels, network-folder any_of groups, async background text reclassification, and pre-join re-upload
   label-preservation bypass closure).
2. Deal/classification screening on human chat messages, document comments, manual memories, diagrams, and calculators
   (auto-stamping when room epoch permits; neutral 403 blocking when room epoch forbids).
3. Custom MCP connector hardening:
   - bearer_secret / none connectors with label_groups (epoch-gated scope, broker mint, secret fetch, and read_log).
   - user_oauth shared-room tightening (blocked in division spaces; private rooms require ALL active members to
     hold valid unexpired tokens, return per-member tokens for intersection, respect strict mode, and stamp user ACL).
4. Deal-bound (admission-gated) private rooms (create, invite check, add_member, automatic admission labels on
   chat/uploads/memories, and automatic eviction + epoch revocation when a member loses an admission group).
5. Governed same-room "promote to current epoch" for artifacts, messages, threads, review grids (preserving
   append-only grid_answer immutability!), and memories — with neutral 403 blocking and WORM audit trail.
6. Multi-deal barriers (principal_barrier many-to-many) + explicit deny (`none_of`) labels across DB, policy,
   Cedar, SCIM, Entra sync, and room checks.
7. Batch entitlement & barrier ACL push (`POST /v1/entitlements/batch` + `add_barrier`/`remove_barrier`).
"""

from __future__ import annotations

import uuid


def _upload(
    s, space_id: str, who: str, *, name: str = "doc.pdf", text: str = "Clean text", sha: str = "", **extra
):
    return s.post(
        f"/v1/spaces/{space_id}/uploads",
        json={
            "uploaded_by": who,
            "uri": f"file:///tmp/{uuid.uuid4().hex}/{name}",
            "name": name,
            "kind": "pdf",
            "size_bytes": 120,
            "meta": {"raw_sha256": sha} if sha else {},
            "chunks": [] if extra.get("text_pending") else [{"page": 1, "heading": "Page 1", "text": text}],
            **extra,
        },
    )
