from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from dataclasses import replace

from session_svc.claims.evidence.dates import dates_in
from session_svc.claims.evidence.figures import Figure, figures_in
from session_svc.claims.evidence.headers import HeaderContext, header_context
from session_svc.claims.evidence.number_patterns import is_unscaled
from session_svc.claims.excerpts import _words
from session_svc.claims.model import MAX_CLAIM_CHARS, MAX_CLAIMS
from session_svc.claims.subjects.names import names_in
from session_svc.claims.vocabulary import (
    _ABBREV_RE,
    _AFTER_REF_RE,
    _BULLET_RE,
    _ID_RE,
    _QUOTED_RE,
    _REFERENCE_WORD_RE,
    _TABLE_RULE_RE,
    _URL_RE,
    Claim,
)


def split_claims(text: str, known_ids: Iterable[str] = (), *, include_fenced: bool = False) -> list[Claim]:
    """The claims in ``text`` with the character range of each. ``known_ids`` are the sources the run read: a sentence
    naming one is a claim even without a figure.

    When ``include_fenced`` is True (always used for outbound emails and releases), every fenced block is checked so
    fences cannot hide claims. Even when False, unclosed fences never drop trailing text and closed fences with prose
    tags, tables, dates, quotes, or unit/currency figures are still checked.
    """
    ids = sorted({i for i in known_ids if len(i) >= 4}, key=len, reverse=True)
    out: list[Claim] = []
    for start, end, kind, context, cell_hdr in _blocks(text, include_fenced=include_fenced):
        claim = _claim(text, start, end, kind, context, ids, cell_hdr=cell_hdr)
        if claim is None:
            continue
        if len(out) >= MAX_CLAIMS:
            out.append(
                Claim(
                    len(out) + 1, start, len(text), "The rest of this answer was too long to check.", "rest"
                )
            )
            break
        claim.n = len(out) + 1
        out.append(claim)
    _carry_names(text, out)
    return out


def _carry_names(text: str, claims: Sequence[Claim]) -> None:
    """ "Northwind had a strong year. Revenue was $344M." is a claim about Northwind."""
    about: frozenset[str] = frozenset()
    maybe: frozenset[str] = frozenset()
    at = 0
    for c in claims:
        for part in [*re.split(r"(?<=[.!?])\s+|\n", text[at : c.start]), f"{c.context}\n{c.text}"]:
            shown = _plain(part) if part else ""
            if sure := names_in(shown, sure=True):
                about, maybe = frozenset(sure), frozenset()
            elif unsure := names_in(shown):
                maybe = frozenset(unsure)
        c.about, c.maybe_about = about, maybe
        at = max(at, c.end)


_PROSE_FENCE_TAGS = frozenset({"chart", "csv", "tsv", "table", "markdown", "md", "text", "txt", "plain"})


def _fence_has_claims(tag: str, body: str) -> bool:
    if tag.casefold() in _PROSE_FENCE_TAGS:
        return True
    if any(f.has_unit or f.has_currency for f in figures_in(body)):
        return True
    if dates_in(body) or _QUOTED_RE.search(body):
        return True
    return any(_TABLE_RULE_RE.match(ln) for ln in body.split("\n"))


def _cell_header(
    col_hdr: HeaderContext, lbl_hdr: HeaderContext, banner_hdr: HeaderContext, own_words: str, head_words: str
) -> HeaderContext:
    order = (
        (col_hdr, lbl_hdr, banner_hdr)
        if col_hdr.kinds and not col_hdr.scales
        else (lbl_hdr, col_hdr, banner_hdr)
    )
    eff_hdr = next((h for h in order if h.scales or h.kinds), HeaderContext())
    if (eff_hdr is not lbl_hdr and is_unscaled(own_words)) or (
        eff_hdr is banner_hdr and is_unscaled(head_words)
    ):
        eff_hdr = replace(eff_hdr, scales=eff_hdr.scales & {-2})
    if own_cur := lbl_hdr.currencies or col_hdr.currencies:
        eff_hdr = replace(eff_hdr, currencies=own_cur)
    return eff_hdr


def _table_cells(
    text: str, head_line: tuple[int, str], rows: list[tuple[int, str]], banner_hdr: HeaderContext
) -> Iterable[tuple[int, int, str, str, HeaderContext | None]]:
    at, line = head_line
    heads = [text[a:b] for a, b in _cells(line, at)]
    head_hdrs = [header_context(_plain(h)) for h in heads]
    for row_at, row_line in rows:
        cells = _cells(row_line, row_at)
        row = text[cells[0][0] : cells[0][1]] if cells else ""
        row_hdr = header_context(_plain(row))
        for c, (a, b) in enumerate(cells):
            head = heads[c] if c < len(heads) else ""
            if b <= a:
                continue
            if c == 0 and len(cells) > 1:
                label = next((text[oa:ob] for oa, ob in cells[1:] if ob > oa), "")
                ctx = " · ".join(x for x in (_plain(label), _plain(head)) if x)
                lbl_hdr, own_words = header_context(_plain(label)), _plain(label)
            else:
                ctx = " · ".join(x for x in (_plain(row), _plain(head)) if x)
                lbl_hdr, own_words = row_hdr, _plain(row)
            col_hdr = head_hdrs[c] if c < len(head_hdrs) else HeaderContext()
            eff_hdr = _cell_header(col_hdr, lbl_hdr, banner_hdr, own_words, _plain(head))
            yield a, b, "cell", ctx, eff_hdr


def _blocks(
    text: str, *, include_fenced: bool = False
) -> Iterable[tuple[int, int, str, str, HeaderContext | None]]:
    """Sentences, bullets, headings and table cells, in order."""
    lines: list[tuple[int, str]] = []
    pos = 0
    for line in text.split("\n"):
        lines.append((pos, line))
        pos += len(line) + 1
    i, para = 0, None
    closing_delims: set[int] = set()
    banner_hdr = HeaderContext()

    def flush():
        nonlocal para
        if para:
            yield from ((a, b, para[2], "", None) for a, b in _sentences(text, para[0], para[1]))
        para = None

    while i < len(lines):
        at, line = lines[i]
        stripped = line.strip()
        if i in closing_delims:
            yield from flush()
            i += 1
            continue
        fence = re.match(r"\s*(```+|~~~+)\s*([A-Za-z0-9_-]*).*$", line)
        if fence:
            yield from flush()
            marker = fence[1]
            ch, n_mark = marker[0], len(marker)
            close_re = re.compile(rf"^\s*{re.escape(ch)}{{{n_mark},}}\s*$")
            j = i + 1
            while j < len(lines) and not close_re.match(lines[j][1]):
                j += 1
            if j >= len(lines):
                i += 1
                continue
            inner = "\n".join(ln for _, ln in lines[i + 1 : j])
            if include_fenced or _fence_has_claims(fence[2] or "", inner):
                closing_delims.add(j)
                i += 1
                continue
            i = j + 1
            continue
        if (
            "|" in line
            and i + 1 < len(lines)
            and "-" in lines[i + 1][1]
            and _TABLE_RULE_RE.match(lines[i + 1][1])
        ):
            yield from flush()
            table_end = i + 2
            while table_end < len(lines) and "|" in lines[table_end][1] and lines[table_end][1].strip():
                table_end += 1
            yield from _table_cells(text, lines[i], lines[i + 2 : table_end], banner_hdr)
            i = table_end
            banner_hdr = HeaderContext()
            continue
        if not stripped or re.fullmatch(r"[-*_=\s]{3,}", stripped):
            yield from flush()
            i += 1
            continue
        ln_hdr = header_context(stripped)
        if ln_hdr:
            banner_hdr = ln_hdr
        elif not stripped.startswith("#"):
            banner_hdr = HeaderContext()
        lead = len(line) - len(line.lstrip())
        heading = re.match(r"\s*#{1,6}\s+", line)
        bullet = _BULLET_RE.match(line)
        if heading:
            yield from flush()
            yield at + heading.end(), at + len(line.rstrip()), "heading", "", None
        elif bullet:
            yield from flush()
            para = [at + bullet.end(), at + len(line.rstrip()), "bullet"]
        elif para:
            para[1] = at + len(line.rstrip())
        else:
            quote = re.match(r"\s*(?:>\s*)+", line)
            para = [at + (quote.end() if quote else lead), at + len(line.rstrip()), "sentence"]
        i += 1
    yield from flush()


def _cells(line: str, at: int) -> list[tuple[int, int]]:
    out, start = [], 0
    bounds = [m.start() for m in re.finditer(r"(?<!\\)\|", line)] + [len(line)]
    for b in bounds:
        raw = line[start:b]
        lead, tail = len(raw) - len(raw.lstrip()), len(raw.rstrip())
        out.append((at + start + min(lead, tail), at + start + tail))
        start = b + 1
    if line.lstrip().startswith("|"):
        out = out[1:]
    if line.rstrip().endswith("|"):
        out = out[:-1]
    return out


def _sentences(text: str, start: int, end: int) -> Iterable[tuple[int, int]]:
    at = start
    for m in re.finditer(r"[.!?][\"”’')\]*_]*\s+(?=[^a-z\s])", text[start:end]):
        stop = start + m.start() + 1
        if text[stop - 1] == "." and _ABBREV_RE.search(text[max(at, stop - 12) : stop]):
            continue
        cut = start + m.end()
        yield at, at + len(text[at:cut].rstrip())
        at = cut
    if at < end:
        yield at, end


def _plain(text: str) -> str:
    """Markdown marks removed, for showing and for comparing (preserving arithmetic `*` operators, L1 & L-3 & Low 4)."""
    t = re.sub(r"!?\[([^\]]*)\]\([^)]*\)", r"\1", text)
    t = re.sub(r"(?m)^([ \t]*)\*[ \t]+", r"\1", t)
    t = re.sub(r"\*\*([^*\n]+?)\*\*", r"\1", t)
    t = re.sub(r"""(?<![^\s(\[{"'‘“—–])\*(?!\s)([^*\n]+?)(?<!\s)\*(?=$|[\s.,;:!?)}\]"'’”—–-])""", r"\1", t)
    t = re.sub(r"`|~(?=~)|(?<=~)~|~(?![$€£¥]?\d)|(?<!\w)_+|_+(?!\w)", "", t)
    return re.sub(r"\s+", " ", t).strip()


def _claim(
    text: str,
    start: int,
    end: int,
    kind: str,
    context: str,
    ids: Sequence[str],
    *,
    cell_hdr: HeaderContext | None = None,
) -> Claim | None:
    raw = text[start:end]
    blank = lambda m: " " * len(m[0])
    seen = _URL_RE.sub(blank, raw)
    cited: list[str] = []
    for i in ids:
        if dates_in(i) and not re.search(r"[-_#:/]", i):
            pat = rf"(?:(?<=`)|(?<=\[)|(?<=\()){re.escape(i)}(?:#\d+)?(?=[`\]\)])"
        else:
            pat = rf"(?<![\w-]){re.escape(i)}(?:#\d+)?(?![\w-])"
        if re.search(pat, seen):
            cited.append(i)
            seen = re.sub(pat, blank, seen)
    dates = dates_in(seen)
    if dates:
        parts: list[str] = []
        cur = 0
        for d in dates:
            if d.start >= cur:
                parts.append(seen[cur : d.start])
                parts.append(" " * (d.end - d.start))
                cur = d.end
        parts.append(seen[cur:])
        seen = "".join(parts)
    seen = _ID_RE.sub(lambda m: " " * len(m[0]) if re.search(r"\d", m[0]) else m[0], seen)
    figures = [f for f in figures_in(seen) if _is_claim_figure(seen, f)]
    quotes = [q for q in ((m[1] or m[2]).strip() for m in _QUOTED_RE.finditer(raw)) if len(q.split()) >= 3]
    if kind == "cell":
        hdr = cell_hdr if cell_hdr is not None else header_context(context)
        figures = [_with_header_unit(f, hdr) for f in figures]
    if kind == "heading" and not any(f.has_unit or f.has_currency for f in figures):
        return None
    if not (figures or dates or quotes):
        if not cited or len(_words(_plain(raw))) < 3:
            return None
        kind = "statement"
    shown = _plain(raw)[:MAX_CLAIM_CHARS]
    return Claim(0, start, end, shown, kind, context[:300], figures, dates, quotes, cited)


def _is_claim_figure(text: str, f: Figure) -> bool:
    if (
        f.raw[-1:] in ("p", "c")
        and f.raw[-2:-1].isdigit()
        and re.search(r"\b[A-Z]\w*\s*$", text[max(0, f.start - 60) : f.start])
    ):
        return False
    if f.has_unit or f.has_currency:
        return True
    if _AFTER_REF_RE.match(text, f.end, min(len(text), f.end + 2)):
        return False
    if _REFERENCE_WORD_RE.search(text[max(0, f.start - 60) : f.start]):
        return False
    return not (f.step == 1 and abs(f.value) < 10)


def _with_header_unit(f: Figure, hdr: HeaderContext) -> Figure:
    """A bare number in a table cell takes the unit declared by its column/table header (never word suffixes)."""
    if f.has_unit or not hdr:
        return f
    if len(hdr.scales) == 1:
        scale = next(iter(hdr.scales))
        cur = f.currency or (next(iter(hdr.currencies)) if len(hdr.currencies) == 1 else "")
        return replace(
            f,
            value=f.value.scaleb(scale),
            step=f.step.scaleb(scale),
            kind="amount",
            has_unit=True,
            has_currency=f.has_currency or bool(cur),
            currency=cur,
        )
    if f.has_currency:
        return f
    if "bps" in hdr.kinds:
        return replace(f, value=f.value / 100, step=f.step / 100, kind="percent", has_unit=True)
    if "percent" in hdr.kinds:
        return replace(f, kind="percent", has_unit=True)
    if "multiple" in hdr.kinds:
        return replace(f, kind="multiple", has_unit=True)
    if len(hdr.currencies) == 1:
        return replace(f, has_currency=True, currency=next(iter(hdr.currencies)))
    return f
