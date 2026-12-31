from __future__ import annotations

import re

from session_svc.claims.evidence.currencies import _CURRENCY_WORDS
from session_svc.claims.evidence.scales import _CURRENCY, _CURRENCY_CODES, _CURRENCY_SIGNS, _UNIT

_GAP1 = r"[ \t]*(?:\n[ \t]*)?"


_NUMBER_RE = re.compile(
    rf"""(?<![\w.])
    (?:(?P<neg>\(|[-−–](?=(?:{_CURRENCY})?[ \t]?\.?\d)){_GAP1})?
    (?:(?P<cur>{_CURRENCY}){_GAP1})?
    (?P<neg2>[-−](?=\.?\d))?
    (?P<num>\d{{1,3}}(?:,\d{{3}})+(?:\.\d+)?|\d+(?:\.\d+)?|\.\d+)
    (?:{_GAP1}(?P<unit>{_UNIT}))?
    (?:(?P<close>\))(?:{_GAP1}(?P<unit2>{_UNIT}))?)?
    (?:(?:[ \t]+|[ \t]*\n[ \t]*)(?=[A-Za-z]{{3}}\b)(?P<cur2>{_CURRENCY_CODES})
        |[ ]?(?P<cur3>[${_CURRENCY_SIGNS}]|(?-i:kr|zł)\b)(?![A-Za-z]|[ \t]*[(-]?\.?\d))?
    """,
    re.IGNORECASE | re.VERBOSE,
)


_RATIO_RE = re.compile(
    rf"""(?<![\w.:$€£¥])(?P<num>\d{{1,3}}\.\d+|\d{{1,3}}(?=\s?(?:to|:)\s?1\.0))
    \s?(?:to|:)\s?1(?:\.0{{1,3}})?(?![\w:]|\.\d|\s*(?:{_UNIT}|a\.?m\b|p\.?m\b))""",
    re.IGNORECASE | re.VERBOSE,
)


_FROM_RE = re.compile(r"\b(?:from|between)\s*$", re.IGNORECASE)


_RANGE_GAP_RE = re.compile(r"\s*(?:-|–|—|−|to|and)\s*", re.IGNORECASE)


_SCALE_TOKEN = r"thousands?|'?000s?|millions?|billions?|trillions?|mm|mn|bn|tn|[kmbt]"


_HEADER_PAREN_SCALE_RE = re.compile(
    rf"\(\s*(?:(?:amounts?|figures?|values?|dollars?)\s+)?(?P<in1>in\s+)?"
    rf"(?:(?P<cur>{_CURRENCY})\s*)?(?P<in2>in\s+)?(?:(?P<cur2>{_CURRENCY})\s*)?"
    rf"(?<![A-Za-z0-9])(?P<scale>{_SCALE_TOKEN})(?![A-Za-z0-9])\s*\)",
    re.IGNORECASE,
)


_HEADER_IN_SCALE_RE = re.compile(
    rf"(?:(?P<cur>{_CURRENCY})\s+)?\bin\s+(?:(?P<cur2>{_CURRENCY})\s*)?"
    rf"(?<![A-Za-z0-9])(?P<scale>thousands?|'?000s?|millions?|billions?|trillions?|mm|mn|bn|tn|[kmbt])(?![A-Za-z0-9])",
    re.IGNORECASE,
)


_HEADER_CUR_SCALE_RE = re.compile(
    rf"(?<![A-Za-z0-9])(?P<cur>{_CURRENCY})\s*(?P<scale>'?000s?|millions?|billions?|trillions?|mm|mn|bn|tn|[KMBT])(?![A-Za-z0-9])",
)


_HEADER_PAREN_UNIT_RE = re.compile(
    r"\(\s*(?P<unit>%|percent|pct|bps|basis\s+points?|x|times|turns?)\s*\)",
    re.IGNORECASE,
)


_CURRENCY_NAMED = rf"(?:{_CURRENCY}|{'|'.join(_CURRENCY_WORDS.values())})"


_HEADER_PAREN_CUR_RE = re.compile(
    rf"\(\s*(?:(?:all|amounts?|figures?|values?|stated|expressed|reported|in)\s+){{0,4}}(?P<cur>{_CURRENCY_NAMED})\s*\)",
    re.IGNORECASE,
)


_HEADER_MINOR_RE = re.compile(
    r"(?:\(\s*(?:in\s+)?|,\s*|\bin\s+)(?P<unit>pence|cents|¢|GBX|(?-i:GBp))(?![A-Za-z])|(?<=\w )\((?P<short>p|c)\)\s*$",
    re.IGNORECASE,
)


_LABEL_END_CUR_RE = re.compile(rf"(?:,\s*|\bin\s+)(?P<cur>{_CURRENCY_NAMED})\s*$", re.IGNORECASE)


_CURRENCY_RE = re.compile(_CURRENCY)


_HEADER_BREAK_RE = re.compile(r"[();:|\t\n]|\.\s+(?=[A-Z])")


_LOSS_DELIM_RE = re.compile(r"(?:^|[|\t:=,;—–/\n])\s*$")


_LOSS_VERB_RE = re.compile(
    r"\b(?:is|are|was|were|be|of|at|to|by|for|equals?|equal\s+to|total(?:s|ed|ing)?|report(?:s|ed)?|record(?:s|ed)?"
    r"|post(?:s|ed)?|incur(?:s|red)?|generat(?:es?|ed)|suffer(?:s|ed)|fell|dropped|declined|decreased|narrowed|widened)\s*$",
    re.IGNORECASE,
)


_LOSS_NOUN_RE = re.compile(
    r"\b(?:loss(?:es)?|deficit|shortfall|burn|outflow(?:s)?|decline|decrease|reduction|variance|write-?(?:down|off)"
    r"|impairment|charge|negative|minus)\s*$",
    re.IGNORECASE,
)


_LOSS_CLAUSE_RE = re.compile(
    r"\b(?:net\s+loss|operating\s+loss|gross\s+loss|pre-?tax\s+loss|cash\s+used|negative)\b",
    re.IGNORECASE,
)


_TABLE_RULE_LINE_RE = re.compile(
    r"^[ \t]*(?:\|[ \t]*)?:?-{2,}:?[ \t]*(?:\|[ \t]*:?-{2,}:?[ \t]*)*(?:\|[ \t]*)?$"
)


_UNSCALED_RE = re.compile(
    r"(?<!\w)(?:[ed]ps|arpu|headcount|d[sip]o|dscr|ltv|moic|irr|cagr|ro[aei]|roic|roce|per[\s-](?:\w+[\s-])?(?:share|unit|employee|customer|user|store"
    r"|day|barrel|tonne?|sq\w*|adr|ads)|number\s+of|no\.\s+of|\#\s+of|%|percent(?:age)?)(?!\w)"
    r"|(?<!gross )(?<!contribution )\bmargins?\s*$|\b(?:ratio|leverage|coverage|multiple|rate|yield|churn|occupancy|utili[sz]ation"
    r"|ftes?)s?\s*$|^(?:total\s+|average\s+|full-time\s+)?employees\s*$|^(?:basic|diluted)\s*$",
    re.IGNORECASE,
)


def is_unscaled(label: str) -> bool:
    """Whether a row or column holds something no table-wide scale applies to: EPS, headcount, a margin, a ratio."""
    return bool(_UNSCALED_RE.search(re.sub(r"\s*\([^()]*\)\s*$", "", label.strip()) or label))


def _is_table_rule_line(ln: str) -> bool:
    return "--" in ln and bool(_TABLE_RULE_LINE_RE.match(ln))
