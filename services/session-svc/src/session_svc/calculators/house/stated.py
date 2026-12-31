from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass

from session_svc.calculators.house.figures import MAX_SENTENCE
from session_svc.calculators.house.numbers import Number, numbers
from session_svc.calculators.house.patterns import (
    _ASIDE,
    _BOUND,
    _CHANGE,
    _CLAUSE,
    _HYPOTHETICAL,
    _LEAD_IN,
    _SAYS,
    _YARDSTICK_NEAR,
    _YARDSTICK_NEXT,
    _figure_re,
    _plain,
)


@dataclass
class Piece:
    """A sentence, or one row or column of a table: a name and the numbers that may belong to it."""

    text: str
    cells: list[str] | None = None


def _is_rule(line: str) -> bool:
    """The line of dashes under a table's header."""
    return "|" in line and "-" in line and not line.strip(" |:-")


def _tables_and_lines(text: str, patterns: Iterable[re.Pattern[str]]) -> Iterator[Piece | list[list[str]]]:
    lines = text.split("\n")
    i, carry = 0, ""
    while i < len(lines):
        line = lines[i].strip()
        if "|" in line and i + 1 < len(lines) and _is_rule(lines[i + 1]):
            table = []
            while i < len(lines) and "|" in lines[i]:
                table.append([c.strip() for c in lines[i].strip().strip("|").split("|")])
                i += 1
            carry = ""
            yield [table[0], *table[2:]]
            continue
        i += 1
        if not line:
            continue
        heading = line.startswith("#")
        line = re.sub(r"^(?:#+|[-+•]|\d+[.)])\s+", "", line)
        if carry:
            line, carry = f"{carry} {line}", ""
        alone = len(line) <= 80 and any(p.fullmatch(line) for p in patterns)
        if (heading or alone or line.endswith(":")) and not any(True for _ in numbers(line)):
            carry = line.rstrip(":") + ":"
            continue
        for sentence in re.split(r"(?<=[.!?;])\s+", line):
            yield Piece(sentence[:MAX_SENTENCE])


def _stated_in_table(table: list[list[str]], pattern: re.Pattern[str]) -> Iterator[Number]:
    header, rows = table[0], table[1:]
    for row in rows:
        named = bool(row and pattern.search(row[0]))
        if row and _YARDSTICK_NEAR.search(pattern.sub(" ", row[0])):
            continue
        for i, cell in enumerate(row[1:], 1):
            top = header[i] if i < len(header) else ""
            if not (named or pattern.search(top)) or _YARDSTICK_NEAR.search(pattern.sub(" ", top)):
                continue
            first = next(numbers(cell), None)
            if first:
                yield first


def _stated_in_sentence(
    text: str, pattern: re.Pattern[str], others: list[tuple[int, int]], fits: Callable[[Number], bool]
) -> Iterator[Number]:
    found = list(numbers(text))
    bare = list(text)
    for a, b in others:
        bare[a:b] = " " * (b - a)
    rest = "".join(bare)
    for m in pattern.finditer(text):
        if any(a <= m.start() and m.end() <= b and (b - a) > (m.end() - m.start()) for a, b in others):
            continue
        ahead = re.split(r"[,:;()]", rest[max(0, m.start() - 45) : m.start()])[-1]
        if _YARDSTICK_NEAR.search(ahead):
            continue
        before = next((n for n in reversed(found) if n.end <= m.start()), None)
        if (
            before
            and before.unit
            and fits(before)
            and m.start() - before.end <= 40
            and _LEAD_IN.fullmatch(text[before.end : m.start()])
        ):
            if not _YARDSTICK_NEXT.match(rest[m.end() : m.end() + 60]) and not _BOUND.search(
                text[max(0, before.start - 16) : before.start]
            ):
                yield before
            continue
        aside = _ASIDE.match(text[m.end() : m.end() + 200])
        since, passed = m.end() + (aside.end() if aside else 0), False
        for n in found:
            if n.start < since:
                continue
            if (
                n.start - m.end() > 240
                or n.start - since > 140
                or any(a >= m.end() and b <= n.start for a, b in others)
            ):
                break
            lead = rest[since : n.start]
            since = n.end
            says = _SAYS.search(lead)
            if (
                not fits(n)
                or (passed and not says)
                or _CHANGE.search(lead)
                or _BOUND.search(lead)
                or _HYPOTHETICAL.search(lead)
                or _YARDSTICK_NEAR.search(lead)
                or _YARDSTICK_NEXT.match(rest[n.end : n.end + 60])
                or (_CLAUSE.search(lead) and not says)
            ):
                passed = True
                continue
            yield n
            break


def stated(
    text: str, names: list[str], fits: Callable[[str, Number, bool], bool] = lambda name, n, table: True
) -> dict[str, list[tuple[Number, bool]]]:
    """For each figure, the numbers the answer gives for it, and whether each stands in a table."""
    patterns = {n: _figure_re(n) for n in names}
    out: dict[str, list[tuple[Number, bool]]] = {n: [] for n in names}
    for piece in _tables_and_lines(_plain(text), patterns.values()):
        for name, pattern in patterns.items():
            if isinstance(piece, list):
                out[name] += [(n, True) for n in _stated_in_table(piece, pattern) if fits(name, n, True)]
            elif pattern.search(piece.text):
                others = [m.span() for o, p in patterns.items() if o != name for m in p.finditer(piece.text)]
                out[name] += [
                    (n, False)
                    for n in _stated_in_sentence(
                        piece.text, pattern, others, lambda n, name=name: fits(name, n, False)
                    )
                ]
    return out
