"""Whether a figure in a source is about the same thing as the claim: the same company, the same metric, and the same
standing (reported, forecast, replaced). Finding the number is not enough: in a peer comparison every company has a
leverage figure. Anything not certain here is left for the checker agent."""

from __future__ import annotations

import re
from collections.abc import Collection, Iterable

_NAME_RE = re.compile(r"(?<![\w$€£¥.])[A-Z][\w&’'-]*")
_POSSESSIVE_RE = re.compile(r"[’']s?$")
_STARTS_RE = re.compile(r"(?:^|[.!?:|·\n•]|\s[-*])[\s\"“'(*]*$")
# Capitals that say nothing about which company or person is meant.
_NOT_NAMES = frozenset(
    """
    a an and are as at be by for from has have he her his i if in into is it its no not of on or our she so some that the
    their there these they this those to under was we were what when where which while who will with
    january february march april may june july august september october november december jan feb mar apr jun jul aug sep
    sept oct nov dec monday tuesday wednesday thursday friday saturday sunday
    ebitda ebitdar ebit eps roe roa roic roce sofr libor euribor sonia usd eur gbp jpy chf cad aud cny inr sek nok dkk us uk eu
    fy ytd ltm ntm ttm yoy qoq mom cagr capex opex fcf ffo affo noi aum nav irr moic dscr ltv arr mrr gaap ifrs gdp cpi npl
    oid tlb tla rcf abl bps pp kpi p&l sg&a r&d cogs dso dpo dio wacc dcf ev
    acquisition actual adj adjusted administrative affiliate after aggregate agreement amendment amortization amount
    analyst analysts annex annual appendix applicable approximately article assets asset audit autumn availability
    available average balance bank base basket before between board bond bonds borrower borrowing borrowings business
    capital cash category certificate change chapter chart clause closing collateral coverage cold-chain committee
    commitment commitments company compared compliance condensed consolidated core cost costs coupon covenant covenants
    credit current customer customers date debt default definition deposit deposits depreciation disposition
    distribution dividend dividends during earnings effective employees enterprise equity equivalents event except
    excess excluding exhibit expenditures expense expenses exposure facility fee fees figure filing final financial
    first fiscal fixed floating floor flow footnote free full-year further goods gross group growth guarantor guidance
    headcount headroom highlights historical income including incurrence indebtedness indenture interest inventory
    issuance issuer item items key lease lender lenders leverage liabilities lien limit line liquidity loan loans loss
    losses lower maintenance mandatory management margin market maturity maximum memorandum metric metrics minimum net
    net-debt non-cash non-current non-gaap non-performing note notes notwithstanding number occupancy operating
    operations optional original outstanding overview page paragraph parent part payable payables payment peer peers per
    period permitted pre-tax prepayment presentation price pricing prior profit projected property prospectus provided
    pursuant quarter quarterly range rate ratio receivable receivables recital recovery redemption repayment report
    reported requirement results restricted revenue revenues revolver revolving sales schedule scheduled second section
    secured segment senior service sheet source sponsor spread springing statement statements stock subject sublimit
    subordinated subsidiaries subsidiary summary table target tax taxes term test the third through total tranche
    trustee unless unrestricted unsecured until upon upper utilization valuation value voluntary volume weighted within
    working year yield
    """.split()  # noqa: SIM905
)
# Words that carry a sentence without saying what the figure measures.
_LIGHT = frozenset(
    """
    totaled totalled totaling stood reached remained reported reports ended ends came amounted equals equal carry carries bear
    bears pays currently latest recent recorded posted achieved delivered generated ratio level levels figure amount
    company companys full-year annum according shows showed covers covered around across below above under over versus against
    follows following based basis approximately consolidated reported
    however overall meanwhile additionally moreover furthermore also therefore thus hence today notably importantly finally
    specifically similarly likewise separately together again still yet first next last then instead despite although though
    because given please note key main summary result results performance management company group per see using within
    """.split()  # noqa: SIM905
)
# A different one of these makes it a different metric: net debt is not total debt.
_MODIFIERS = frozenset(
    """
    net gross adjusted total senior secured unsecured subordinated operating current non-current average median organic
    minimum maximum pro-forma pro diluted basic cumulative undrawn drawn committed available unrestricted restricted
    recovery first second third incremental same-store
    """.split()  # noqa: SIM905
)
# A metric's noun; one of these next to the figure and not in the claim means the figure measures something else.
_METRICS = frozenset(
    """
    revenue sales ebitda ebit debt cash income profit margin leverage coverage interest expense cost capex assets equity
    liquidity headroom fee fees spread coupon yield dividend rent lease inventory receivables payables tax taxes
    amortization depreciation valuation headcount backlog churn occupancy utilization
    """.split()  # noqa: SIM905
)
_STANDING = (
    # Not yet happened, or somebody's view of it.
    frozenset(
        """forecast forecasts forecasted forecasting expect expects expected expecting expectation expectations estimate
        estimates estimated projected projection projections projects consensus guidance guided target targets targeting targeted
        budget budgeted planned plans anticipate anticipates anticipated outlook could would might potential hypothetical assumes
        assumed assuming scenario downside upside will should shall may likely seen set plan case stress if unless
        proposed intended intends hopes""".split()  # noqa: SIM905
    ),
    # Was so once.
    frozenset(
        """previously formerly originally restated superseded initially amended revised prior previous earlier ago last
        then prior-year year-ago""".split()  # noqa: SIM905
    ),
)
_UP_MOVES = frozenset(
    "rose rise rises rising up increase increased increases grew grow grows growing growth gain gained higher improved widened expanded".split()  # noqa: SIM905
)
_DOWN_MOVES = frozenset(
    "fell fall falls falling down decrease decreased decreases decline declined declines lower dropped drop shrank narrowed contracted reduced reduction cut".split()  # noqa: SIM905
)
_MOVES = _UP_MOVES | _DOWN_MOVES | frozenset({"changed", "change"})
_WORD_RE = re.compile(r"[a-z][a-z&-]*")


def _tokens(text: str) -> list[str]:
    plain = text.casefold().replace("_", " ").replace("’", "'")
    return [w.strip("-&") for w in _WORD_RE.findall(re.sub(r"'s\b|'", "", plain))]


def _stem(w: str) -> str:
    if w.endswith("ated") and len(w) >= 5:
        return w[:-1]
    for tail in ("ings", "ing", "al", "ies", "ied", "ed", "es", "s", "y", "e"):
        if w.endswith(tail) and len(w) - len(tail) >= 4:
            return w[: -len(tail)]
    return w


def _stems(words: Iterable[str]) -> set[str]:
    return {_stem(w) for w in words}


def names_in(text: str, *, sure: bool = False) -> set[str]:
    """Company and people names in ``text``. ``sure`` leaves out a capital that may only start a sentence or a cell."""
    out: set[str] = set()
    for m in _NAME_RE.finditer(text):
        raw = m[0]
        owns = bool(_POSSESSIVE_RE.search(raw))
        w = _POSSESSIVE_RE.sub("", raw).strip("-'’&")
        low = w.casefold()
        if len(w) < 2 or any(c.isdigit() for c in w) or low in _NOT_NAMES or low in _MODIFIERS or low in _METRICS:
            continue
        if low in _LIGHT or low in _MOVES or any(low in s for s in _STANDING):
            continue
        if low.endswith("s") and low[:-1] in _NOT_NAMES:
            continue
        if sure and not owns and _STARTS_RE.search(text[max(0, m.start() - 12) : m.start()]):
            continue
        out.add(low)
    return out


def owners_in(text: str) -> set[str]:
    """Whoever the text says something belongs to, also when the name is a common word: "Total's revenue"."""
    owners = {m[1].casefold() for m in re.finditer(r"(?<!\w)([A-Z][\w&-]*)[’']s\b", text)}
    return owners - {"it", "that", "there", "company", "group", "management", "borrower", "issuer", "today", "year", "here"}


def _standing(words: Collection[str]) -> tuple[bool, ...]:
    return tuple(not group.isdisjoint(words) for group in _STANDING)


def _unsaid(source_words: Iterable[str], my_stems: set[str], known: Collection[str]) -> bool:
    """Whether the source says something about its figure that the claim leaves out. Any word that isn't plain grammar
    counts: "debt service", "deferred revenue", "its parent", "the sector", "lower than", "in a stress case"."""
    return any(
        (len(w) > 2 or w in _SHORT_BUT_TELLING) and w not in _PLAIN and w not in known and _stem(w) not in my_stems
        for w in source_words
    )


def told_after(after: str, *, more_figures: bool) -> str:
    """The words that follow a figure and are still about it: up to the end of its clause."""
    if after.startswith((")", "]")):
        return ""
    end = len(after)
    if cut := re.search(r"[,;:!?|\n]|\.(?!\d)|\s[-–—]\s", after):
        end = min(end, cut.start())
    if more_figures and (
        opens := re.search(r"[(\[]|\b(?:and|with|while|whereas|but|against|versus|vs\.?)\b", after, re.IGNORECASE)
    ):
        end = min(end, opens.start())  # "$344M (up 12%", "$344M and cash is $12M": the rest is about the next figure
    return after[:end]


def same_metric(
    mine: str, theirs: str, *, more: str, earlier: str, before: str, after: str, own: str = "", told: str = "",
    ignore: Collection[str] = (), known: Collection[str] = (),
) -> bool:  # fmt: skip
    """``mine`` and ``theirs`` are the clauses the two figures stand in. ``more`` is the part of the source's sentence
    that isn't about another figure, ``earlier`` the sentence before it; ``before`` and ``after`` are the words on
    either side of the source's figure, ``own`` those before it since the last figure and
    ``told`` those after it that are still about it, and ``known`` words that say
    nothing new, such as the rest of the company's name."""
    my_words, their_words = _tokens(re.sub(r"\[[^\]]*\]", " ", mine)), _tokens(theirs)
    my_stems, their_stems = _stems(my_words), _stems(their_words)
    # "Revenue was $344M" names the measure first; "$344M of revenue" after. What follows a named measure is an aside.
    lead = theirs[: theirs.rfind(before[-12:]) + 12] if len(before) >= 12 and before[-12:] in theirs else theirs
    said_first = any(len(w) > 2 and w not in _GLUE and w not in _LIGHT for w in _tokens(lead))
    measures = _METRICS & set(_tokens(lead) if said_first else their_words)
    if any(_stem(w) not in my_stems for w in measures):
        return False
    more_words = _tokens(more)
    if not measures and not (_METRICS & set(more_words)):
        more_words += _tokens(earlier)  # "Leverage is 4.1x. Management targets 3.5x."
    reach = their_stems | {_stem(w) for w in more_words if not measures or w not in _METRICS}
    in_range = bool(re.search(r"[-–—]\s*$", before) or re.match(r"\s*[-–—]", after) or re.search(r"\d\s*[-–—]\s*\$?\d", theirs))
    for w in my_words:
        if len(w) <= 2 or w in _LIGHT or w in _MOVES or w in _GLUE or w in _MONTHS or w in ignore or any(w in s for s in _STANDING):
            continue
        if in_range and w in ("upper", "lower"):
            continue
        if w not in ("total", "operating") and _stem(w) not in reach:
            return False
    extra = set(their_words) & _MODIFIERS - {"total"} - set(my_words)
    if "leverage" in my_words:
        extra.discard("net")
    if extra or ("total" in their_words and "net" in my_words):
        return False
    mine_is, theirs_is, sentence_is = _standing(my_words), _standing(their_words), _standing(_tokens(f"{more} {before}"))
    if any((t and not m) or (m and not t and not s) for m, t, s in zip(mine_is, theirs_is, sentence_is, strict=True)):
        return False
    known = {*known, *(w for group, said in zip(_STANDING, mine_is, strict=True) if said for w in group)}
    if "leverage" in my_words:
        known.add("net")
    if not {"synergies", "savings"}.isdisjoint(my_words):
        known.add("run-rate")  # how these are always given; run-rate revenue isn't revenue
    if not _UP_MOVES.isdisjoint(my_words):
        known |= _UP_MOVES
    if not _DOWN_MOVES.isdisjoint(my_words):
        known |= _DOWN_MOVES
    # "Margin expanded to 18.2%" gives the level reached, unlike "up $344M" which gives a change.
    if (reached := re.search(r"\b([a-z]+)\s+to\s*$", own, re.IGNORECASE)) and reached[1].casefold() in _MOVES:
        known.add(reached[1].casefold())
    told_clean = told
    if "annum" in my_words or "annual" in my_words:
        told_clean = re.sub(r"\b(?:payable|paid)\s+(?:quarterly|monthly|semi-?annually|annually)\b", " ", told_clean, flags=re.IGNORECASE)
    if _unsaid([*_tokens(own), *_tokens(told_clean)], my_stems, known):
        return False
    # Another figure's words may open the sentence; what counts there is whom or which case all of it is about.
    whose = {m[1].casefold() for m in re.finditer(r"([\w-]+)[’']s?\b", more)} | (_ELSEWHERE & set(_tokens(more)))
    if _unsaid(whose - _METRICS, my_stems, known):
        return False
    if re.search(r"\d\S*\s*[(\[][^()\[\]]*$", before):
        return False  # "Revenue was $310M (2024: $344M)": a second figure in brackets is there to compare
    # "From 5.0x to 4.0x" and "fell by 1,200" say what it was or how far it moved, not what it is.
    if re.search(r"\bfrom\s*$", before, re.IGNORECASE) and re.match(r"\s*to\b", after, re.IGNORECASE):
        return "from" in my_words
    last = _tokens(before)[-1:]
    if last and (last[0] == "by" or last[0] in _MOVES):
        return last[0] in my_words or not _MOVES.isdisjoint(my_words)
    return True


_MONTHS = frozenset(
    """january february march april may june july august september october november december jan feb mar apr jun jul aug sep
    sept oct nov dec""".split()  # noqa: SIM905
)

_GLUE = frozenset(
    """
    the and for from has have had its was were are been being that this these those with into onto upon than then when while
    which who whose where will would shall should can could may might must did does not but per via out off also only just
    now both all any each some such more less most about after before between during since until through again once here
    there year years quarter half month months end ending week million billion thousand usd eur gbp percent pct bps times turns
    how what our their they them his her him you your
    """.split()  # noqa: SIM905
)

# Somebody or something other than the company itself.
_ELSEWHERE = frozenset(
    """parent sponsor sector industry peer peers competitor competitors rival rivals subsidiary subsidiaries affiliate affiliates
    guarantor guarantors segment division unit market median average pro-forma combined if unless case
    stress assuming would could should will""".split()  # noqa: SIM905
)
# Two letters, and they change what is said.
_SHORT_BUT_TELLING = frozenset({"if", "up", "no", "vs", "ex"})
# Words of a source that add nothing to its figure. Everything else has to be in the claim too.
_PLAIN = (
    (_LIGHT - frozenset("""above below under over versus against first next last then again still instead despite although
        though performance bear bears around across following separately""".split()))  # noqa: SIM905
    | (_GLUE - frozenset("""would shall should can could may might must will not than then before after until since through
        once per via out off only more less most between during upon while when where again""".split()))  # noqa: SIM905
    | frozenset(
        """january february march april may june july august september october november december jan feb mar apr jun jul
        aug sep sept oct nov dec fiscal period date close closing closed actual total usd ebitda-based inc corp corporation ltd llc plc
        holdings limited co during metric item value unit units borrower issuer committee board completed taking bringing
        leaving maintains maintained providing provides holds held year-end quarter-end period-end month-end say says said source
        per cent pence cents company's released ranges strong compliance identified
        """.split()  # noqa: SIM905
    )
)  # fmt: skip


def same_name(mine: str, theirs: str, *, about: Collection[str], source: str, title: str, at: int, after: str, in_table: bool) -> bool:
    """Whether the source's figure at ``at`` is about the company the claim names, or the one the answer was already
    talking about (``about``) when the claim names nobody."""
    named = names_in(mine)
    their_tokens = set(_tokens(theirs))
    named = {n for n in named if n in names_in(mine, sure=True) or n not in their_tokens}
    here = names_in(theirs)
    if (named or about) and names_in(after, sure=True) - (named or set(about)) - beside(f"{theirs} {after}", named or set(about)):
        return False  # "Cash was $50M, at Harbor"
    if named:
        if named <= here | their_tokens:
            # Both named in one clause: whose figure it is needs reading, unless the other words belong to the name.
            return not (names_in(theirs, sure=True) - named - beside(theirs, named))
        if here - named:
            return False
        return _context_names(named, source, title, at, in_table)
    sure = names_in(theirs, sure=True)
    if not sure:
        return not about or _context_names(set(about), source, title, at, in_table, strict=False)
    if about:
        return not sure.isdisjoint(about)
    return not _rival(sure, theirs, source)


def beside(text: str, names: set[str]) -> set[str]:
    """Capitalised words in one run with a name: "Logistics" in "Northwind Logistics"."""
    out: set[str] = set()
    for run in re.finditer(r"[A-Z][\w&’'-]*(?:\s+(?:of\s+)?[A-Z][\w&’'-]*)*", text):
        words = {_POSSESSIVE_RE.sub("", w).casefold() for w in run[0].split()}
        if words & names:
            out |= words
    return out


def _context_names(named: set[str], source: str, title: str, at: int, in_table: bool, *, strict: bool = True) -> bool:
    """A figure whose own clause names nobody is about whoever was named last before it, or whom the title names."""
    head = source[:at]
    if in_table:  # the other rows are other things; what counts is the text above the table
        head = "\n".join(ln for ln in head.split("\n") if "|" not in ln)
    for sentence in reversed(re.split(r"(?<=[.!?])\s+|\n", head[-4000:])):
        sure = names_in(sentence, sure=True)
        low = set(_tokens(sentence))
        if named <= low:
            return not (sure - named - beside(sentence, named))
        if sure:
            return False
    in_title = names_in(title.replace("_", " ").replace("-", " "))
    if named <= in_title | set(_tokens(title.replace("-", " "))):
        return True
    return not strict and not in_title


def _rival(sure: set[str], theirs: str, source: str) -> bool:
    """The claim names nobody and the source gives the same metric for someone else too."""
    metrics = _METRICS & set(_tokens(theirs))
    if not metrics:
        return False
    for part in re.split(r"(?<=[.!?;])\s+|\n", source):
        if not metrics.isdisjoint(_tokens(part)):
            other = names_in(part, sure=True)
            if other and other.isdisjoint(sure):
                return True
    return False


def words_of(text: str) -> set[str]:
    return set(_tokens(text.replace("_", " ").replace("-", " ")))
