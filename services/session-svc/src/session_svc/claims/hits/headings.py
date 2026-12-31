from __future__ import annotations

import re
from bisect import bisect_right

from session_svc.claims.evidence.figures import figures_in
from session_svc.claims.scope.passages import _PURE_UNIT_CAPTION_RE

_HEADING_BOLD_RE = re.compile(
    r"^(?:\*{1,3}([^*\n]{1,120})\*{1,3}|__{1,2}([^_\n]{1,120})__{1,2})(?:[ \t]+(\([^)\n]{1,40}\)))?:?$"
)


_HEADING_NUM_RE = re.compile(r"^(?:\d+(?:\.\d+)*[.)][ \t]+)([^\n|]{1,120})$")


_HEADING_SETEXT_RE = re.compile(r"^(?:=+|-+)$")


_PLAIN_TITLE_LINE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 &/'’().,:#–—-]{0,120}$")


_TABLE_RULE_ROW_RE = re.compile(r"^\|?[ \t]*:?-{2,}:?[ \t]*(?:\|[ \t]*:?-{2,}:?[ \t]*)*\|?$")


def _parse_atx_heading(raw: str) -> tuple[int, str] | None:
    """H1: Strictly O(N) ATX heading parser (no regex backtracking on spaces or `#` runs)."""
    s = raw.lstrip(" \t")
    if not s.startswith("#"):
        return None
    hashes = 0
    while hashes < len(s) and hashes < 7 and s[hashes] == "#":
        hashes += 1
    if hashes > 6 or hashes >= len(s) or s[hashes] not in (" ", "\t"):
        return None
    title = s[hashes:].strip(" \t")
    if title.endswith("#"):
        trimmed = title.rstrip("#")
        if not trimmed or trimmed[-1] in (" ", "\t"):
            title = trimmed.strip(" \t")
    return (hashes, title) if title else None


def _build_heading_index(text: str) -> tuple[list[int], list[tuple[str, ...]], list[int]]:
    """H1 + H2 + Medium 5: Strictly O(N) once-per-passage heading index for O(log H) lookup.

    Recognizes ATX `#`, setext (`===`/`---`), bold/italic/underscore headings (`**Store 1042**`, `*Retail*`,
    `***Retail***`, `__Retail__`), numbered section headers (`1. Fund 1`, `Tranche 2.1`), and standalone plain
    titles — NEVER dropping numbered/decimal/percentage section titles (only rejecting sentence-like lines ending
    with `.`/`!`/`?` or currency amounts).
    """
    ends: list[int] = []
    paths: list[tuple[str, ...]] = []
    starts: list[int] = []
    stack: list[tuple[int, str]] = []
    raw_lines = text.splitlines(keepends=True)
    line_starts: list[int] = []
    pos = 0
    for rl in raw_lines:
        line_starts.append(pos)
        pos += len(rl)
    n = len(raw_lines)
    for i, rl in enumerate(raw_lines):
        raw = rl.rstrip("\r\n")
        ln = raw.strip()
        if not ln or "|" in ln:
            continue
        ln_start = line_starts[i]
        ln_end = ln_start + len(rl)
        atx = _parse_atx_heading(raw)
        if atx is not None:
            lvl, title = atx
            while stack and stack[-1][0] >= lvl:
                stack.pop()
            stack.append((lvl, title))
            ends.append(ln_end)
            paths.append(tuple(t for _, t in stack))
            starts.append(ln_start)
            continue
        if i + 1 < n:
            nxt_ln_s = raw_lines[i + 1].strip()
            if (
                nxt_ln_s
                and len(nxt_ln_s) <= 200
                and _HEADING_SETEXT_RE.match(nxt_ln_s)
                and not _HEADING_SETEXT_RE.match(ln)
            ):
                lvl = 1 if nxt_ln_s.startswith("=") else 2
                while stack and stack[-1][0] >= lvl:
                    stack.pop()
                stack.append((lvl, ln))
                ends.append(line_starts[i + 1] + len(raw_lines[i + 1]))
                paths.append(tuple(t for _, t in stack))
                starts.append(ln_start)
                continue
        if len(ln) > 200 or _HEADING_SETEXT_RE.match(ln):
            continue
        prev_s = raw_lines[i - 1].strip() if i > 0 else ""
        prev_blank = i == 0 or not prev_s
        prev_incomplete = (
            (not prev_blank)
            and not prev_s.endswith((".", "!", "?"))
            and "|" not in prev_s
            and not prev_s.startswith("#")
        )
        has_following_content = any(raw_lines[j].strip() for j in range(i + 1, n))
        m_bold = _HEADING_BOLD_RE.match(ln)
        if m_bold and has_following_content and not prev_incomplete:
            base = (m_bold.group(1) or m_bold.group(2) or "").strip()
            suffix = f" {m_bold.group(3).strip()}" if m_bold.group(3) else ""
            title = f"{base}{suffix}".strip()
            if title and not title.endswith((".", "!", "?")) and not _PURE_UNIT_CAPTION_RE.match(title):
                while stack and stack[-1][0] >= 7:
                    stack.pop()
                stack.append((7, title))
                ends.append(ln_end)
                paths.append(tuple(t for _, t in stack))
                starts.append(ln_start)
                continue
        m_num = _HEADING_NUM_RE.match(ln)
        if m_num and has_following_content and not prev_incomplete and not ln.endswith((".", "!", "?")):
            title = m_num.group(1).strip().rstrip(":")
            if title and any(c.isalpha() for c in title) and not _PURE_UNIT_CAPTION_RE.match(title):
                while stack and stack[-1][0] >= 7:
                    stack.pop()
                stack.append((7, title))
                ends.append(ln_end)
                paths.append(tuple(t for _, t in stack))
                starts.append(ln_start)
                continue
        if (
            prev_blank
            and len(ln) <= 120
            and any(c.isalpha() for c in ln)
            and not ln.endswith((".", "!", "?"))
            and not _PURE_UNIT_CAPTION_RE.match(ln)
            and _PLAIN_TITLE_LINE_RE.match(ln)
            and not any(f.has_currency for f in figures_in(ln))
        ):
            nxt_idx = i + 1
            while nxt_idx < n and not raw_lines[nxt_idx].strip():
                nxt_idx += 1
            if nxt_idx < n:
                nxt_ln = raw_lines[nxt_idx].strip()
                if (
                    "|" in nxt_ln
                    or nxt_idx > i + 1
                    or nxt_ln.endswith(".")
                    or nxt_ln.startswith(("#", "**", "__", "-", "*"))
                ):
                    while stack and stack[-1][0] >= 8:
                        stack.pop()
                    stack.append((8, ln.rstrip(":")))
                    ends.append(ln_end)
                    paths.append(tuple(t for _, t in stack))
                    starts.append(ln_start)
    return ends, paths, starts


def _heading_path_at(text: str, pos: int) -> tuple[str, ...]:
    ends, paths, _ = _build_heading_index(text)
    idx = bisect_right(ends, pos) - 1
    return paths[idx] if idx >= 0 else ()
