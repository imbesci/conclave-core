"""House calculators: the figures a calculator is required for, the record of each run, and the check of an answer.

An approved shared calculator can name the figures it is the house method for (`calculator_def.required_for`). An agent is
told to use it for them, and an answer that states one is checked against the runs before it is posted.

The check reads prose, so it is built to stay quiet when unsure: a figure counts as stated only when a number of the right
kind sits next to its name. It never holds an answer back.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from itertools import islice
from typing import Any

from conclave_labels import label_set_readable
from conclave_service import new_id
from fastapi import HTTPException

from . import calculator_library as lib
from . import scenario_lang as lang
from . import scenario_model as sm
from .config_api import check_tool_policy_allowed
from .epochs import epoch_info
from .features import is_feature_enabled
from .uploads import _room_file_min_epoch

log = logging.getLogger(__name__)

MAX_FIGURES = 10
MAX_SHOWN_RUNS = 12
MAX_CITED_RUNS = 40
MAX_CHECKED_TEXT = 60_000
MAX_SENTENCE = 1_500
_FIGURE_DROP = re.compile(r"[^\w %/&().,'+-]+")


# ------------------------------------------------------------------------------------------ the names of the figures


def clean_figures(raw: Iterable[Any] | None) -> list[str]:
    """Names of figures as they may be put in front of an agent. 422 when one can't be used."""
    out: list[str] = []
    for item in raw or []:
        name = " ".join(_FIGURE_DROP.sub(" ", str(item)).split())
        if not name:
            continue
        if not 3 <= len(name) <= 60 or len(name.split()) > 8 or not re.search(r"[^\W\d_]{2}", name):
            raise HTTPException(422, f"'{name[:60]}' can't be used as a figure's name: write it as people do, such as 'Net IRR' (3 to 60 characters)")
        if key(name) not in {key(o) for o in out}:
            out.append(name)
    if len(out) > MAX_FIGURES:
        raise HTTPException(422, f"a calculator can be required for at most {MAX_FIGURES} figures")
    return out


key = lib.figure_key


def in_rank(rows: list[dict[str, Any]]) -> list[tuple[str, dict[str, Any]]]:
    """``(figure, calculator)`` for each required figure. The widest scope wins.

    A room's approval may come from one other member, so it must not replace what the firm or a division requires.
    """
    seen: set[str] = set()
    out = []
    for r in sorted(rows, key=lambda r: -lib.VALID_SCOPES.index(r["scope"])):
        if r["scope"] == "personal":
            continue
        for name in r.get("required_for") or []:
            if key(name) and key(name) not in seen:
                seen.add(key(name))
                out.append((name, r))
    return out


def rules_for_task(conn, task: dict, space: dict, *, min_ep: int, permitted: set[int]) -> list[tuple[str, dict[str, Any]]]:
    """The required figures that apply to this run, where its agent may use calculators at all."""
    if not is_feature_enabled(conn, "calculators.agents", task["requested_by"], space_id=space["space_id"]):
        return []
    if check_tool_policy_allowed(conn, task, space, "scenarios.run") is not None:
        return []
    any_rule = conn.execute(
        "select 1 from calculator_def where cardinality(required_for) > 0 and agent_discoverable and status = 'active' limit 1"
    ).fetchone()
    if not any_rule:
        return []
    return in_rank(lib.visible_library_for_task(conn, task, space, min_ep=min_ep, permitted=permitted))


# ------------------------------------------------------------------------------------------------- the record of a run


def record_run(
    conn,
    task: dict,
    model: sm.Model,
    run: lang.Run,
    *,
    given: dict[str, Any],
    source: str,
    ref_id: str,
    calc_id: str | None,
    slug: str | None,
    version: int,
    title: str,
    sha: str,
    label_ids: Iterable[int],
    case_label: str = "",
    warnings: list[str] | None = None,
) -> str:
    """Keep what a calculator was run with and what came out. The same run again gets the same id."""
    used = {**model.starting(), **given}
    inputs = [
        {"name": n, "label": inp["label"], "text": sm.format_input(inp, used[n])[:300], **({"example": True} if n not in given else {})}
        for n, inp in model.inputs.items()
    ]
    results = [
        {"name": r.name, "label": r.label, "value": r.value, "text": r.text, "format": model.outputs[r.name]["format"],
         "unit": model.outputs[r.name].get("unit", "")}
        for r in model.results(run)
    ]  # fmt: skip
    labels = sorted(set(label_ids))
    row = conn.execute(
        """
        insert into calculation_run (run_id, task_id, root_task_id, space_id, epoch, source, ref_id, calc_id, slug, version,
                                     title, sha256, case_label, inputs, results, warnings, label_ids, input_key)
        values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s::jsonb, %s::jsonb, %s, %s)
        on conflict (root_task_id, ref_id, input_key) do update set root_task_id = excluded.root_task_id
        returning run_id
        """,
        (
            new_id("calc"), task["task_id"], task["root_task_id"], task["space_id"], task["epoch"], source, ref_id, calc_id,
            slug, version, title, sha, case_label, json.dumps(inputs), json.dumps(results), json.dumps(warnings or []), labels,
            hashlib.sha256(json.dumps([used, sorted(given), labels], sort_keys=True, default=str).encode()).hexdigest(),
        ),
    ).fetchone()  # fmt: skip
    return row["run_id"]


def example_notice(model: sm.Model, given: dict[str, Any]) -> str | None:
    """Says which inputs nobody gave, so that an example never passes for the deal's own number."""
    left = [f"{inp['label']} ({sm.format_input(inp, model.starting()[n])[:60]})" for n, inp in model.inputs.items() if n not in given]
    if not left:
        return None
    shown = ", ".join(left[:12]) + (f" and {len(left) - 12} more" if len(left) > 12 else "")
    return (
        f"You gave no value for {shown}. The calculator used its own starting value for each, which is an example and not a "
        "figure from this deal. Run it again with the real values, or say in your answer which ones are examples."
    )


# ------------------------------------------------------------------------------------------------- reading an answer


@dataclass(frozen=True)
class Number:
    value: float
    step: float  # the size of its last digit
    unit: str  # pct, bps, x, money or ""
    scale: float | None  # 1e6 for "m"; None when none was written
    text: str
    start: int
    end: int
    rough: bool = False
    whole: bool = False


_SCALES = {
    "k": 1e3, "thousand": 1e3, "m": 1e6, "mm": 1e6, "mn": 1e6, "million": 1e6, "bn": 1e9, "b": 1e9, "billion": 1e9,
    "tn": 1e12, "trillion": 1e12,
}  # fmt: skip
_NUMBER = re.compile(
    r"""(?<![\w.,/\#\-–])(?P<neg>\(|[-−–](?=[\d$€£¥]))?\s?
        (?P<cur>US\$|[$€£¥]|(?:USD|EUR|GBP)\s?)?(?P<neg2>[-−])?
        (?P<num>\d{1,3}(?:,\d{3})+(?:\.\d+)?|\d+(?:\.\d+)?)
        (?:\s?(?P<suf>%|percentage\ points?|per\ ?cent|percent|pp|pts?|bps|bp|basis\ points?|x|times|turns
           |thousand|million|billion|trillion|k|mm|mn|m|bn|b|tn)(?![\w]))?(?![\w]|[.,]\d)""",
    re.IGNORECASE | re.VERBOSE,
)
_MONTH = r"(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*"
_NOT_A_FIGURE_AFTER = re.compile(rf"\s?-?\s?(?:years?|yrs?|months?|quarters?|weeks?|days?|hours?|{_MONTH}|(?:st|nd|rd|th))\b", re.IGNORECASE)
_NOT_A_FIGURE_BEFORE = re.compile(rf"(?:\b{_MONTH}|\bfund|\bpage|\bv|\bversion|\bnote|\bsection|\btable|\byear|\bstep|\bcase)\.?\s*$", re.IGNORECASE)
_ROUGH = re.compile(r"(?:\babout|\baround|\bapprox(?:\.|imately)?|\broughly|\bnearly|\balmost|~|≈|\bc\.)\s*$", re.IGNORECASE)


def numbers(text: str) -> Iterator[Number]:
    for m in _NUMBER.finditer(text):
        raw, suffix = m["num"], (m["suf"] or "").lower()
        whole = "." not in raw
        plain = not (m["cur"] or suffix or "," in raw)
        if plain and whole and 1900 <= int(raw) <= 2199:
            continue  # a year
        if (plain or suffix == "m") and _NOT_A_FIGURE_AFTER.match(text[m.end() : m.end() + 14]):
            continue
        if plain and whole and _NOT_A_FIGURE_BEFORE.search(text[max(0, m.start() - 16) : m.start()]):
            continue
        unit = (
            "bps" if suffix.startswith(("bp", "basis"))
            else "pct" if suffix == "%" or suffix.startswith(("p",))
            else "x" if suffix in ("x", "times", "turns")
            else "money" if m["cur"] or suffix
            else ""
        )  # fmt: skip
        negative = bool(m["neg2"] or (m["neg"] and (m["neg"] != "(" or text[m.end() : m.end() + 1] == ")")))
        yield Number(
            value=float(raw.replace(",", "")) * (-1 if negative else 1),
            step=10.0 ** -len(raw.partition(".")[2]),
            unit=unit,
            scale=_SCALES.get(suffix),
            text=m[0].strip().removeprefix("(").strip(),
            start=m.start("cur") if m["cur"] else m.start("num"),
            end=m.end(),
            rough=bool(_ROUGH.search(text[max(0, m.start() - 16) : m.start()])),
            whole=whole and plain,
        )


def _near(stated: float, actual: float, step: float, rough: bool) -> bool:
    # The sign is left out: "a loss of 3.2%" and "-3.2%" say the same.
    a, b = abs(stated), abs(actual)
    slack = step * 0.5000001 + 1e-9 * max(1.0, b)
    return abs(a - b) <= (max(slack, 0.015 * b) if rough else slack)


def agrees(n: Number, result: dict[str, Any]) -> bool:
    """Whether a number as written is this result, at the precision it is written with."""
    value, fmt = result.get("value"), result.get("format")
    if value is None or isinstance(value, bool) or not isinstance(value, int | float) or fmt in ("yes_no", "date"):
        return False
    shown = sm.shown_number(float(value), str(fmt))
    # Rounding what the calculator already rounded can land one digit off, so the result as shown counts too.
    digits = re.search(r"\d(?:[\d,]*)(?:\.(\d+))?", str(result.get("text") or ""))
    actuals = [shown] + ([lang.round_half_away(shown, len(digits[1] or ""))] if digits else [])

    def hit(factor: float, scale: float = 1.0) -> bool:
        return any(_near(n.value * scale, a * factor, n.step * scale, n.rough) for a in actuals)

    if fmt == "percent":
        return n.unit in ("pct", "") and hit(1.0) or n.unit == "bps" and hit(100.0)
    if fmt == "bps":
        return n.unit in ("bps", "") and hit(1.0) or n.unit == "pct" and hit(0.01)
    if fmt == "multiple":
        return n.unit in ("x", "") and hit(1.0) or n.unit == "pct" and hit(100.0)
    unit = str(result.get("unit") or "")
    word = re.search(r"(?:^|[^a-z])(k|thousand|mm|mn|m|million|bn|b|billion|tn|trillion)$", unit.strip().lower())
    own = _SCALES[word[1]] if word else None
    if n.unit == "pct":
        return "%" in unit and hit(1.0)
    if n.scale is None:
        return hit(1.0) or (own is not None and hit(own))
    return any(hit(f, n.scale) for f in ([own] if own else [1.0, 1e3, 1e6, 1e9]))


def _kinds(calc_outputs: Iterable[dict[str, Any]]) -> set[str]:
    return {str(o.get("format")) for o in calc_outputs} - {"yes_no", "date"}


def _fits(n: Number, kinds: set[str], *, table: bool) -> bool:
    """Whether a number can be this kind of figure at all: '45%' is not a covenant headroom in dollars."""
    if n.unit == "pct":
        return bool(kinds & {"percent", "bps", "number"})
    if n.unit == "bps":
        return bool(kinds & {"percent", "bps"})
    if n.unit == "x":
        return bool(kinds & {"multiple", "number"})
    if n.unit == "money":
        return bool(kinds & {"currency", "number"})
    return table or not n.whole or bool(kinds & {"number"})


_FENCE = re.compile(r"^(```|~~~).*?(?:^\1\s*$|\Z)", re.MULTILINE | re.DOTALL)
_CODE = re.compile(r"`([^`\n]*)`")
_LINK = re.compile(r"!?\[([^\[\]\n]{0,300})\]\([^()\n]{0,2000}\)")
_ID = re.compile(r"\[[a-z]{1,20}[-_][\w:.#-]{1,120}\]", re.IGNORECASE)
_CLAUSE = re.compile(r"\b(?:because|since|if|unless|until|while|whereas|although|requires?|needs?|depends?|using|based|assum\w+|than|versus|vs|compared|against|after|before|with|excluding|including|cannot|can't|couldn't|not)\b", re.IGNORECASE)
_SAYS = re.compile(r"(?:\b(?:is|was|are|were|be|equals?|reach(?:es|ed)?|(?:comes?|came|works?) (?:out )?(?:to|at)|stands? at|to|yields?|gives?|returns?)|=|:|→)\s*(?:\w+ly|now|only|just|about|around|~|≈|an?)?\s*$", re.IGNORECASE)
_CHANGE = re.compile(r"\b(?:by|up|down|rose|rises?|fell|falls?|drops?|dropped|gains?|gained|adds?|added|loses?|lost|increased?|decreased?|improve[ds]?|declined?|change of|increase of|decrease of|drop of)\s*(?:\w+ly|about|around|~)?\s*$", re.IGNORECASE)
# A clause that must not lend its number to the name before it, whatever its verb says.
_HYPOTHETICAL = re.compile(r"\b(?:must|should|needs? to|has to|have to|won't|will not|wouldn't|doesn't|does not|didn't|did not|isn't|is not|never|fails? to|failed to)\b", re.IGNORECASE)
_BOUND = re.compile(r"\b(?:above|below|under|over|at least|at most|exceed(?:s|ed|ing)?|more than|less than|no more than|up to|beyond|minimum of|maximum of)\s(?:an?\s)?$", re.IGNORECASE)
_YARDSTICK = r"(?:targets?|targeted|hurdles?|thresholds?|minimum|min|maximum|max|limits?|floor|cap|require[sd]?|requirement|benchmark|goal|covenants?|test level|peers?|market|industry|change|variance|difference|delta)"
_YARDSTICK_NEAR = re.compile(rf"\b{_YARDSTICK}\b", re.IGNORECASE)
# "14.2% target", but not "14.2% (target 15%)" or "14.2% vs a market median of 11%": there it belongs to the next number.
_YARDSTICK_NEXT = re.compile(rf"\s?(?:(?!(?:vs|versus|and|against|but|or|while|is|was|for|in|on|at|with)\b)[\w-]+\s)?{_YARDSTICK}\b(?!\s(?:of|is|was)?\s?[$€£]?\d)", re.IGNORECASE)
_LEAD_IN = re.compile(r"\s?\(?(?:(?:the|an?|our|projected|expected|estimated|overall|total|deal|fund|base|case|annual|in|of)\s){0,3}", re.IGNORECASE)
# "Net IRR, assuming an exit at 9.5x and fees of 2%, is 12.4%": what stands between the commas is an aside.
_ASIDE = re.compile(r"\s?,[^;]{1,160}?,\s(?=(?:is|was|are|were|comes?|came|works?|stands?|equals?|reach(?:es|ed))\b)", re.IGNORECASE)


def _figure_re(name: str) -> re.Pattern[str]:
    words = [re.escape(w) for w in key(name).split()]
    return re.compile(r"(?<![^\W_])" + r"[\W_]{1,3}".join(words) + r"s?(?![^\W_])", re.IGNORECASE)


def _plain(text: str) -> str:
    """An answer without its code, links, ids and marks: what is left is what it says."""
    # One space for any run of them: nothing below may depend on how much padding an answer has.
    text = re.sub(r"[^\S\n]+", " ", text[:MAX_CHECKED_TEXT])
    text = _FENCE.sub("\n", text)
    text = _CODE.sub(lambda m: " " if re.fullmatch(r"(?=.*\d)[a-z]+[-_][\w:.#@/-]+", m[1].strip(), re.IGNORECASE) else m[1], text)
    text = _ID.sub(" ", _LINK.sub(r"\1", text))
    return re.sub(r"\*+|(?<!\w)_+|_+(?!\w)|^\s*>\s?", "", text, flags=re.MULTILINE)


@dataclass
class Piece:
    """A sentence, or one row or column of a table: a name and the numbers that may belong to it."""

    text: str
    cells: list[str] | None = None  # for a table: the cells that hold the numbers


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
        # "## Net IRR", "Net IRR:" and "Net IRR" alone on its line name what the next line says.
        alone = len(line) <= 80 and any(p.fullmatch(line) for p in patterns)
        if (heading or alone or line.endswith(":")) and not any(True for _ in numbers(line)):
            carry = line.rstrip(":") + ":"
            continue
        for sentence in re.split(r"(?<=[.!?;])\s+", line):
            # A "sentence" past this is no prose, and searching it for each name would take too long.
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
    # Without the other figures' names, or the "covenant" of "covenant headroom" would read as a yardstick.
    rest = "".join(bare)
    for m in pattern.finditer(text):
        if any(a <= m.start() and m.end() <= b and (b - a) > (m.end() - m.start()) for a, b in others):
            continue  # part of a longer name: the "IRR" of "gross IRR", when that is a figure of its own
        # "our target net IRR is 15%", "the LPA requires a net IRR of 8%": the name itself stands for a yardstick.
        ahead = re.split(r"[,:;()]", rest[max(0, m.start() - 45) : m.start()])[-1]
        if _YARDSTICK_NEAR.search(ahead):
            continue
        before = next((n for n in reversed(found) if n.end <= m.start()), None)
        if before and before.unit and fits(before) and m.start() - before.end <= 40 and _LEAD_IN.fullmatch(text[before.end : m.start()]):
            if not _YARDSTICK_NEXT.match(rest[m.end() : m.end() + 60]) and not _BOUND.search(text[max(0, before.start - 16) : before.start]):
                yield before
            continue
        aside = _ASIDE.match(text[m.end() : m.end() + 200])
        since, passed = m.end() + (aside.end() if aside else 0), False
        for n in found:
            if n.start < since:
                continue
            if n.start - m.end() > 240 or n.start - since > 140 or any(a >= m.end() and b <= n.start for a, b in others):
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
                out[name] += [(n, False) for n in _stated_in_sentence(piece.text, pattern, others, lambda n, name=name: fits(name, n, False))]
    return out


# ---------------------------------------------------------------------------------------- the check before it is posted


@dataclass
class Checked:
    runs: list[dict[str, Any]] = field(default_factory=list)  # the calculations the answer rests on, to show under it
    more_runs: int = 0
    missing: list[dict[str, Any]] = field(default_factory=list)  # required figures the house calculator doesn't back

    def note(self) -> str:
        """The same in words, for where an answer is only text."""
        return "\n".join(LABELS[m["status"]].format(figure=m["figure"]) for m in self.missing)


LABELS = {
    "not_run": "{figure}: not worked out with the house calculator.",
    "example": "{figure}: worked out with the house calculator's example values.",
    "mismatch": "{figure}: doesn't match the house calculator's result.",
}


def _backs(name: str, run: dict[str, Any]) -> list[dict[str, Any]]:
    """The results of a run that are this figure: the one of that name, or any when none is called that."""
    results = run["results"]
    same = [r for r in results if key(name) in (key(r["label"]), key(r["name"]))]
    return same or results


def _quoted(conn, root_task_id: str, name: str, found: list[Number]) -> set[int]:
    """Which of these numbers the person's prompt or a source that was read gives for the same figure."""
    pattern = _figure_re(name)
    texts = [
        r["t"] or ""
        for r in conn.execute(
            """
            (select left(body->>'prompt', 20000) as t from message where task_id = %s and kind = 'task' order by created_at limit 1)
            union all
            (select left(evidence::text, 8000) from read_log
             where root_task_id = %s and server not in ('scenarios', 'sandbox', 'memory', 'history', 'skills', 'artifacts', 'prompt')
               and evidence <> '{}'::jsonb and evidence::text ilike %s order by id limit 300)
            """,
            (root_task_id, root_task_id, f"%{max(re.findall(r'[^\W_]+', key(name)), key=len)}%"),
        ).fetchall()
    ]
    out: set[int] = set()
    for text in texts:
        for m in islice(pattern.finditer(text), 20):
            near = list(numbers(text[max(0, m.start() - 60) : m.end() + 140]))
            for i, n in enumerate(found):
                for q in near:
                    same = _near(n.value, q.value, max(n.step, q.step) if n.rough else n.step, n.rough) and (n.unit == q.unit or "" in (n.unit, q.unit))
                    if same or (n.unit == "pct" and not q.unit and _near(n.value, q.value * 100, n.step, n.rough)):
                        out.add(i)
    return out


def _given(run: dict[str, Any]) -> bool:
    """Whether anybody gave it a value. A run on nothing but its examples says nothing about this deal."""
    return not run["inputs"] or any(not i.get("example") for i in run["inputs"])


def check_answer(
    conn, task: dict, space: dict, text: str, rules: list[tuple[str, dict[str, Any]]], *, min_ep: int, permitted: set[int]
) -> Checked:
    """What an answer's figures rest on: the calculations to show, and the required figures no house calculator backs."""
    out = Checked()
    if not text.strip():
        return out
    root = task["root_task_id"]
    names = [name for name, _ in rules]
    kinds: dict[str, set[str]] = {}
    for name, calc in rules:
        doc = calc["document"] if isinstance(calc["document"], dict) else json.loads(calc["document"])
        kinds[name] = _kinds([o for o in doc["outputs"] if key(name) in (key(o["label"]), key(o["name"]))] or doc["outputs"])
    found = stated(text, names, lambda name, n, table: _fits(n, kinds[name], table=table)) if names else {}
    named = re.findall(r"\bcalc_[0-9a-f]{20}\b", text)[:MAX_CITED_RUNS]
    # The ones the answer names and the newest: a table of sensitivities can hold hundreds.
    mine = conn.execute(
        """select * from calculation_run where root_task_id = %s
           order by (run_id = any(%s)) desc, created_at desc, run_id limit 3000""",
        (root, named),
    ).fetchall()
    needed: set[str] = set()
    for name, calc in rules:
        given = [n for n, _table in found.get(name, [])]
        if not given:
            continue
        # A copy of it in the room counts while it is the same calculator, to the letter.
        runs = [r for r in mine if r["calc_id"] == calc["calc_id"] or r["sha256"] == calc["document_sha256"]]
        real = [r for r in runs if _given(r)]
        backing = [r for r in real if any(agrees(n, res) for res in _backs(name, r) for n in given)]
        # Where it doesn't match, the last run shows what the calculator did give.
        needed |= {r["run_id"] for r in backing or real[:1]}
        if backing:
            continue
        earlier = [
            r
            for r in conn.execute(
                """select inputs, results, label_ids from calculation_run
                   where space_id = %s and calc_id = %s and version = %s and epoch between %s and %s and root_task_id <> %s
                   order by created_at desc limit 200""",
                (space["space_id"], calc["calc_id"], calc["active_version"], min_ep, task["epoch"], root),
            ).fetchall()
            if label_set_readable(r["label_ids"], permitted) and _given(r)
        ]
        rest = [n for n in given if not any(agrees(n, res) for r in earlier for res in _backs(name, r))]
        if rest:
            quoted = _quoted(conn, root, name, rest)
            rest = [n for i, n in enumerate(rest) if i not in quoted]
        if rest:
            out.missing.append(
                {
                    "figure": name,
                    "status": "mismatch" if real else "example" if runs else "not_run",
                    "stated": rest[0].text,
                    "title": calc["title"],
                    "slug": calc["slug"],
                    "calc_id": calc["calc_id"],
                }
            )
    # Any other run is shown when the answer gives a number of its own that can hardly be there by chance.
    said = [n for n in islice(numbers(_plain(text)), 400) if len(re.sub(r"\D", "", n.text).strip("0")) >= 3]
    shown = [
        r for r in mine[:500]
        if r["run_id"] in needed or r["run_id"] in named or any(agrees(n, res) for res in r["results"] for n in said)
    ]  # fmt: skip
    # A run the answer names comes first, then the required ones.
    shown.sort(key=lambda r: (r["run_id"] not in named, r["run_id"] not in needed))
    most = max(MAX_SHOWN_RUNS, sum(r["run_id"] in named for r in shown))
    out.runs = [_shown(r) for r in shown[:most]]
    out.more_runs = max(0, len(shown) - most)
    return out


def _shown(r: dict[str, Any]) -> dict[str, Any]:
    return {
        "run_id": r["run_id"],
        "source": r["source"],
        "title": r["title"],
        "version": r["version"],
        **({"calc_id": r["calc_id"], "slug": r["slug"]} if r["calc_id"] else {"scenario_id": r["ref_id"]}),
        **({"case": r["case_label"]} if r["case_label"] else {}),
        "inputs": r["inputs"][:60],
        "results": [{"name": x["name"], "label": x["label"], "text": x["text"]} for x in r["results"][:40]],
        **({"warnings": r["warnings"]} if r["warnings"] else {}),
    }


def check_for_delivery(db, task_id: str, text: str) -> Checked:
    """The check of an answer that is about to be posted. Never raises: a check that fails must not lose the answer.

    It has a transaction of its own, before delivery locks the room: reading a long answer must not keep others waiting.
    The run has ended by then, so nothing it rests on can change in between.
    """
    try:
        with db.tx() as conn:
            task = conn.execute("select * from task where task_id = %s", (task_id,)).fetchone()
            if not task or task["status"] != "running" or task["parent_task_id"] is not None:
                return Checked()
            space = conn.execute("select * from space where space_id = %s", (task["space_id"],)).fetchone()
            info = epoch_info(conn, task["space_id"], task["epoch"])
            permitted = set(info["permitted_label_ids"]) if info else set()
            min_ep = _room_file_min_epoch(conn, space)
            rules = rules_for_task(conn, task, space, min_ep=min_ep, permitted=permitted)
            return check_answer(conn, task, space, text, rules, min_ep=min_ep, permitted=permitted)
    except Exception:
        log.exception("house calculator check failed for task %s", task_id)
        return Checked()


def without_the_room(checked: Checked) -> Checked:
    """For an answer that goes to somebody who may have left the room: which calculator it was stays behind."""
    return Checked(
        runs=[{k: v for k, v in r.items() if k not in ("calc_id", "slug", "scenario_id")} for r in checked.runs],
        more_runs=checked.more_runs,
        missing=[{k: m[k] for k in ("figure", "status", "stated")} for m in checked.missing],
    )


def text_with_notes(body: dict[str, Any]) -> str:
    """An answer's text and what its readers must know about its figures, for where only text is shown."""
    text, note = str(body.get("text") or ""), str(body.get("figure_notes") or "")
    return f"{note}\n\n{text}" if note else text  # first, because long texts are cut at the end
