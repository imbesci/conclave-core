from __future__ import annotations

import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from fastapi import HTTPException


def _allowed_share_roots() -> list[Path]:
    raw = os.environ.get("CONCLAVE_FILE_SHARE_ROOTS", "").strip()
    if not raw:
        return []
    return [Path(p.strip()).resolve() for p in raw.split(os.pathsep) if p.strip()]


def _safe_folder_path(base_path: str, rel: str) -> Path:
    root = Path(base_path).resolve()
    roots = _allowed_share_roots()
    if not roots or not any(root == r or r in root.parents for r in roots):
        raise HTTPException(403, "network folder is outside configured CONCLAVE_FILE_SHARE_ROOTS")
    if "\x00" in rel or ".." in Path(rel).parts:
        raise HTTPException(400, "invalid folder path")
    target = (root / rel.lstrip("/")).resolve()
    if target != root and root not in target.parents:
        raise HTTPException(403, "path escapes network folder root")
    return target


def _browse_local_folder(base_path: str, at: str, query: str) -> dict[str, Any]:
    target = _safe_folder_path(base_path, at)
    if not target.exists() or not target.is_dir():
        raise HTTPException(404, "folder not found")
    root = Path(base_path).resolve()
    q = query.strip().lower()
    items: list[dict[str, Any]] = []
    entries = sorted(target.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower()))
    for p in entries:
        if p.name.startswith("."):
            continue
        if q and q not in p.name.lower():
            continue
        rel = str(p.relative_to(root))
        try:
            st = p.stat()
            size = None if p.is_dir() else st.st_size
            changed = datetime.fromtimestamp(st.st_mtime, tz=UTC).isoformat()
        except OSError:
            size, changed = None, None
        items.append({"at": rel, "name": p.name, "folder": p.is_dir(), "size": size, "changed": changed})
        if len(items) >= 200:
            break
    return {"items": items, "more": None}
