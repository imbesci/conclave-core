from __future__ import annotations

from session_svc.claims.evidence.sources import Source


def _names(s: Source, cited: str) -> bool:
    return (
        cited in (s.object_ref, s.artifact_id)
        or s.object_ref.startswith(f"{cited}#")
        or s.doc.endswith(f":{cited}")
    )
