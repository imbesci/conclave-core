from __future__ import annotations

import re


def split_table_cells(line: str, *, markdown: bool = False) -> list[str] | None:
    """Split one table row into cells, handling both tab-delimited sheets and pipe-delimited Markdown / sheet rows.

    Returns ``None`` when ``line`` is not a multi-column table row. Preserves empty leading cells in spreadsheet rows
    such as ``" | 1,204 | "`` or ``"\\t1,204\\t"`` while stripping outer ``|`` wrappers on Markdown tables.
    """
    if "\t" in line:
        return [c.strip() for c in line.split("\t")]
    if "|" not in line:
        return None
    if not markdown and " | " in line and not line.startswith("|") and not line.endswith("|"):
        return [c.strip() for c in line.split(" | ")]
    raw_parts = line.split("|") if "\\|" not in line else re.split(r"(?<!\\)\|", line)
    parts = [c.strip() for c in raw_parts]
    stripped = line.strip()
    if stripped.startswith("|") and parts:
        parts = parts[1:]
    if stripped.endswith("|") and parts:
        parts = parts[:-1]
    return parts if len(parts) >= 2 else None


def _cell_spans(line: str, at: int, *, markdown: bool = False) -> list[tuple[int, int, str]]:
    """Character ``(start, end, text)`` for every cell in one table row, pointing directly into the source string."""
    if "\t" in line:
        out, pos = [], 0
        for part in line.split("\t"):
            lead = len(part) - len(part.lstrip())
            tail = len(part.rstrip())
            out.append((at + pos + min(lead, tail), at + pos + tail, part.strip()))
            pos += len(part) + 1
        return out
    if "|" not in line:
        return []
    if not markdown and " | " in line and not line.startswith("|") and not line.endswith("|"):
        out, pos = [], 0
        for part in line.split(" | "):
            lead = len(part) - len(part.lstrip())
            tail = len(part.rstrip())
            out.append((at + pos + min(lead, tail), at + pos + tail, part.strip()))
            pos += len(part) + 3
        return out
    out, start = [], 0
    if "\\|" not in line:
        for part in line.split("|"):
            lead, tail = len(part) - len(part.lstrip()), len(part.rstrip())
            out.append((at + start + min(lead, tail), at + start + tail, part.strip()))
            start += len(part) + 1
    else:
        bounds = [m.start() for m in re.finditer(r"(?<!\\)\|", line)] + [len(line)]
        for b in bounds:
            raw = line[start:b]
            lead, tail = len(raw) - len(raw.lstrip()), len(raw.rstrip())
            out.append((at + start + min(lead, tail), at + start + tail, raw.strip()))
            start = b + 1
    stripped = line.strip()
    if stripped.startswith("|") and out:
        out = out[1:]
    if stripped.endswith("|") and out:
        out = out[:-1]
    return out


def _looks_like_header_row(cells: list[str]) -> bool:
    """True when a sheet's first multi-column row looks like column headers (text/years, not data values)."""
    non_empty = [c for c in cells if c]
    if len(non_empty) < 2:
        return False
    numeric_data = 0
    for c in non_empty:
        if re.fullmatch(r"(?:(?:FY|Q[1-4]|H[12])[\s'’-]*)?(?:19|20)\d\d(?:\s*\([^)]*\))?", c, re.IGNORECASE):
            continue
        if re.fullmatch(r"[\s($€£¥+\-−]*\d[\d,.]*(?:\s*(?:%|bps|x|[kmb]n?))?\)?", c, re.IGNORECASE):
            numeric_data += 1
    return numeric_data == 0
