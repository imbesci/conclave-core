from __future__ import annotations

from typing import Any

from session_svc.diagrams.model.limits import _B62, _SAFE_INDEX_RE


def fractional_index(seq: int) -> str:
    """Return a strictly ordered, Excalidraw-valid `fractional-indexing` key for ``seq >= 0`` (fixes M7).

    In `fractional-indexing`, keys starting with ``'b'`` have 2 base-62 integer digits (0..3843) and sort
    strictly lexicographically (`b00` < `b01` < ... < `bzz`), covering up to 3,844 elements cleanly.
    """
    n = max(0, int(seq))
    if n < 62:
        return "a" + _B62[n]
    n2 = n - 62
    if n2 < 62 * 62:
        hi, lo = divmod(n2, 62)
        return "b" + _B62[hi] + _B62[lo]
    n3 = n2 - 62 * 62
    d0, rem = divmod(n3, 62 * 62)
    d1, d2 = divmod(rem, 62)
    return "c" + _B62[d0 % 62] + _B62[d1] + _B62[d2]


def assign_missing_indices(elements: list[dict[str, Any]]) -> None:
    """Ensure every element has a valid, strictly increasing Excalidraw fractional index while preserving z-order (M7, N5)."""

    def _sort_key(pair: tuple[int, dict[str, Any]]) -> tuple[int, str, int]:
        pos, el = pair
        idx = el.get("index")
        if isinstance(idx, str) and _SAFE_INDEX_RE.fullmatch(idx):
            return (0, idx, pos)
        return (1, "", pos)

    ordered = [el for _, el in sorted(enumerate(elements), key=_sort_key)]
    elements[:] = ordered

    prev: str | None = None
    all_good = True
    for el in elements:
        idx = el.get("index")
        if (
            not isinstance(idx, str)
            or not _SAFE_INDEX_RE.fullmatch(idx)
            or (prev is not None and idx <= prev)
        ):
            all_good = False
            break
        prev = idx
    if all_good:
        return
    for i, el in enumerate(elements):
        el["index"] = fractional_index(i)
