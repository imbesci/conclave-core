from __future__ import annotations

import difflib
import hashlib
from typing import Any

MAX_DIFF_LINES = 1_500


MAX_DIFF_CHARS = 160_000


MAX_DIFF_CHUNKS = 200


MAX_DIFF_HUNKS = 120


CONTEXT_LINES = 2


def _full_chunk_text(chunks: list[dict[str, Any]]) -> str:
    return "\n".join(line.rstrip() for ch in chunks for line in (ch.get("text") or "").splitlines())


def _sha256_text(text: str) -> str:
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


def _chunk_lines(chunks: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], bool]:
    """Expand space_file_chunk rows into line records carrying page & chunk_id for Click-to-Verify jumps."""
    out: list[dict[str, Any]] = []
    total_chars = 0
    truncated = len(chunks) > MAX_DIFF_CHUNKS
    for ch in chunks[:MAX_DIFF_CHUNKS]:
        page = ch.get("page")
        cid = ch.get("chunk_id")
        heading = ch.get("heading") or ""
        for raw_line in (ch.get("text") or "").splitlines():
            line = raw_line.rstrip()
            total_chars += len(line) + 1
            if total_chars > MAX_DIFF_CHARS or len(out) >= MAX_DIFF_LINES:
                return out, True
            out.append({"text": line, "page": page, "chunk_id": cid, "heading": heading})
    return out, truncated


def _text_lines(text: str) -> tuple[list[dict[str, Any]], bool]:
    out: list[dict[str, Any]] = []
    total = 0
    truncated = False
    for raw_line in (text or "").splitlines():
        line = raw_line.rstrip()
        total += len(line) + 1
        if total > MAX_DIFF_CHARS or len(out) >= MAX_DIFF_LINES:
            truncated = True
            break
        out.append({"text": line, "page": None, "chunk_id": None, "heading": ""})
    return out, truncated


def _build_hunks(
    left_lines: list[dict[str, Any]], right_lines: list[dict[str, Any]]
) -> tuple[list[dict[str, Any]], dict[str, int], bool]:
    """Build compact side-by-side / unified diff hunks with accurate full counts across all opcodes."""
    a = [x["text"] for x in left_lines]
    b = [x["text"] for x in right_lines]
    sm = difflib.SequenceMatcher(None, a, b, autojunk=True)
    hunks: list[dict[str, Any]] = []
    added = 0
    removed = 0
    changed = 0
    total_hunks = 0
    hunks_truncated = False

    for group in sm.get_grouped_opcodes(n=CONTEXT_LINES):
        total_hunks += 1
        emit = len(hunks) < MAX_DIFF_HUNKS
        if not emit:
            hunks_truncated = True
        rows: list[dict[str, Any]] = []
        first_l = group[0][1] + 1
        first_r = group[0][3] + 1
        for tag, i1, i2, j1, j2 in group:
            if tag == "equal":
                if emit:
                    for li, ri in zip(range(i1, i2), range(j1, j2), strict=False):
                        lrec, rrec = left_lines[li], right_lines[ri]
                        rows.append(
                            {
                                "kind": "equal",
                                "left_line": li + 1,
                                "right_line": ri + 1,
                                "left_text": lrec["text"],
                                "right_text": rrec["text"],
                                "left_page": lrec["page"],
                                "right_page": rrec["page"],
                                "left_chunk_id": lrec["chunk_id"],
                                "right_chunk_id": rrec["chunk_id"],
                            }
                        )
            elif tag == "replace":
                span = max(i2 - i1, j2 - j1)
                for k in range(span):
                    li = i1 + k if i1 + k < i2 else None
                    ri = j1 + k if j1 + k < j2 else None
                    lrec = left_lines[li] if li is not None else None
                    rrec = right_lines[ri] if ri is not None else None
                    if lrec and rrec:
                        changed += 1
                    elif lrec:
                        removed += 1
                    elif rrec:
                        added += 1
                    if emit:
                        rows.append(
                            {
                                "kind": "replace" if (lrec and rrec) else ("delete" if lrec else "insert"),
                                "left_line": (li + 1) if li is not None else None,
                                "right_line": (ri + 1) if ri is not None else None,
                                "left_text": lrec["text"] if lrec else "",
                                "right_text": rrec["text"] if rrec else "",
                                "left_page": lrec["page"] if lrec else None,
                                "right_page": rrec["page"] if rrec else None,
                                "left_chunk_id": lrec["chunk_id"] if lrec else None,
                                "right_chunk_id": rrec["chunk_id"] if rrec else None,
                            }
                        )
            elif tag == "delete":
                removed += i2 - i1
                if emit:
                    for li in range(i1, i2):
                        lrec = left_lines[li]
                        rows.append(
                            {
                                "kind": "delete",
                                "left_line": li + 1,
                                "right_line": None,
                                "left_text": lrec["text"],
                                "right_text": "",
                                "left_page": lrec["page"],
                                "right_page": None,
                                "left_chunk_id": lrec["chunk_id"],
                                "right_chunk_id": None,
                            }
                        )
            elif tag == "insert":
                added += j2 - j1
                if emit:
                    for ri in range(j1, j2):
                        rrec = right_lines[ri]
                        rows.append(
                            {
                                "kind": "insert",
                                "left_line": None,
                                "right_line": ri + 1,
                                "left_text": "",
                                "right_text": rrec["text"],
                                "left_page": None,
                                "right_page": rrec["page"],
                                "left_chunk_id": None,
                                "right_chunk_id": rrec["chunk_id"],
                            }
                        )
        if emit:
            hunks.append(
                {
                    "left_start": first_l,
                    "right_start": first_r,
                    "left_page": left_lines[group[0][1]]["page"] if group[0][1] < len(left_lines) else None,
                    "right_page": right_lines[group[0][3]]["page"]
                    if group[0][3] < len(right_lines)
                    else None,
                    "rows": rows,
                }
            )

    return (
        hunks,
        {"added": added, "removed": removed, "changed": changed, "total_hunks": total_hunks},
        hunks_truncated,
    )
