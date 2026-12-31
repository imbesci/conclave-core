from __future__ import annotations

from collections.abc import Sequence


def _sql_matching_paren(toks: Sequence[tuple[str, str]], open_idx: int) -> int:
    depth = 0
    for j in range(open_idx, len(toks)):
        if toks[j] == ("PUNCT", "("):
            depth += 1
        elif toks[j] == ("PUNCT", ")"):
            depth -= 1
            if depth == 0:
                return j
    return -1
