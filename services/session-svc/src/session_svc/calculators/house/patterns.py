from __future__ import annotations

import re

from session_svc.calculators.house.figures import MAX_CHECKED_TEXT, key

_FENCE = re.compile(r"^(```|~~~).*?(?:^\1\s*$|\Z)", re.MULTILINE | re.DOTALL)


_CODE = re.compile(r"`([^`\n]*)`")


_LINK = re.compile(r"!?\[([^\[\]\n]{0,300})\]\([^()\n]{0,2000}\)")


_ID = re.compile(r"\[[a-z]{1,20}[-_][\w:.#-]{1,120}\]", re.IGNORECASE)


_CLAUSE = re.compile(
    r"\b(?:because|since|if|unless|until|while|whereas|although|requires?|needs?|depends?|using|based|assum\w+|than|versus|vs|compared|against|after|before|with|excluding|including|cannot|can't|couldn't|not)\b",
    re.IGNORECASE,
)


_SAYS = re.compile(
    r"(?:\b(?:is|was|are|were|be|equals?|reach(?:es|ed)?|(?:comes?|came|works?) (?:out )?(?:to|at)|stands? at|to|yields?|gives?|returns?)|=|:|→)\s*(?:\w+ly|now|only|just|about|around|~|≈|an?)?\s*$",
    re.IGNORECASE,
)


_CHANGE = re.compile(
    r"\b(?:by|up|down|rose|rises?|fell|falls?|drops?|dropped|gains?|gained|adds?|added|loses?|lost|increased?|decreased?|improve[ds]?|declined?|change of|increase of|decrease of|drop of)\s*(?:\w+ly|about|around|~)?\s*$",
    re.IGNORECASE,
)


_HYPOTHETICAL = re.compile(
    r"\b(?:must|should|needs? to|has to|have to|won't|will not|wouldn't|doesn't|does not|didn't|did not|isn't|is not|never|fails? to|failed to)\b",
    re.IGNORECASE,
)


_BOUND = re.compile(
    r"\b(?:above|below|under|over|at least|at most|exceed(?:s|ed|ing)?|more than|less than|no more than|up to|beyond|minimum of|maximum of)\s(?:an?\s)?$",
    re.IGNORECASE,
)


_YARDSTICK = r"(?:targets?|targeted|hurdles?|thresholds?|minimum|min|maximum|max|limits?|floor|cap|require[sd]?|requirement|benchmark|goal|covenants?|test level|peers?|market|industry|change|variance|difference|delta)"


_YARDSTICK_NEAR = re.compile(rf"\b{_YARDSTICK}\b", re.IGNORECASE)


_YARDSTICK_NEXT = re.compile(
    rf"\s?(?:(?!(?:vs|versus|and|against|but|or|while|is|was|for|in|on|at|with)\b)[\w-]+\s)?{_YARDSTICK}\b(?!\s(?:of|is|was)?\s?[$€£]?\d)",
    re.IGNORECASE,
)


_LEAD_IN = re.compile(
    r"\s?\(?(?:(?:the|an?|our|projected|expected|estimated|overall|total|deal|fund|base|case|annual|in|of)\s){0,3}",
    re.IGNORECASE,
)


_ASIDE = re.compile(
    r"\s?,[^;]{1,160}?,\s(?=(?:is|was|are|were|comes?|came|works?|stands?|equals?|reach(?:es|ed))\b)",
    re.IGNORECASE,
)


def _figure_re(name: str) -> re.Pattern[str]:
    words = [re.escape(w) for w in key(name).split()]
    return re.compile(r"(?<![^\W_])" + r"[\W_]{1,3}".join(words) + r"s?(?![^\W_])", re.IGNORECASE)


def _plain(text: str) -> str:
    """An answer without its code, links, ids and marks: what is left is what it says."""
    text = re.sub(r"[^\S\n]+", " ", text[:MAX_CHECKED_TEXT])
    text = _FENCE.sub("\n", text)
    text = _CODE.sub(
        lambda m: (
            " " if re.fullmatch(r"(?=.*\d)[a-z]+[-_][\w:.#@/-]+", m[1].strip(), re.IGNORECASE) else m[1]
        ),
        text,
    )
    text = _ID.sub(" ", _LINK.sub(r"\1", text))
    return re.sub(r"\*+|(?<!\w)_+|_+(?!\w)|^\s*>\s?", "", text, flags=re.MULTILINE)
