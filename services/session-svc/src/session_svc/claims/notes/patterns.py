from __future__ import annotations

import re

from session_svc.claims.scope.passages import _PROSE_SCOPE_IGNORE

_FOOTNOTE_PAREN_INNER = (
    r"(?:\d{1,2}|\*+|†|‡|§|#|[ivxIVX]{2,4}|(?!(?:k|m|mm|mn|b|bn|x|us|eu|uk|fx|fy|cy)\b)[A-Za-z]{1,2})"
)


_FOOTNOTE_NOTE_INNER = rf"(?:(?:[Ss][Ee][Ee]\s+)?[Nn][Oo][Tt][Ee]\s+\d{{1,2}}|{_FOOTNOTE_PAREN_INNER})"


_FOOTNOTE_MARKER_RE = re.compile(
    rf"(?:\*+|†|‡|§|¶|#+|\+"
    rf"|[⁰¹²³⁴⁵⁶⁷⁸⁹]+⁾?|[ᵃᵇᶜᵈᵉᶠᵍʰⁱʲᵏˡᵐⁿᵒᵖʳˢᵗᵘᵛʷˣʸᶻ]+⁾?|⁽[⁰¹²³⁴⁵⁶⁷⁸⁹ᵃ-ᶻ]+⁾|[①-⑳❶-❿㉑-㉟]"
    rf"|\^[A-Za-z0-9*†‡§#]+"
    rf"|\s+(?:[Pp][Ff]|[Pp]\.[Ff]\.?|LE|E|F)(?![A-Za-z])"
    rf"|\s*\(\s*{_FOOTNOTE_NOTE_INNER}\s*\)|\s*\[\s*{_FOOTNOTE_NOTE_INNER}\s*\])$"
)


_PROSE_VALUE_MARKER_RE = re.compile(
    rf"^(?:\*+|†|‡|§|¶|#+|\+"
    rf"|[⁰¹²³⁴⁵⁶⁷⁸⁹]+⁾?|[ᵃᵇᶜᵈᵉᶠᵍʰⁱʲᵏˡᵐⁿᵒᵖʳˢᵗᵘᵛʷˣʸᶻ]+⁾?|⁽[⁰¹²³⁴⁵⁶⁷⁸⁹ᵃ-ᶻ]+⁾|[①-⑳❶-❿㉑-㉟]"
    rf"|\^[A-Za-z0-9*†‡§#]+"
    rf"|[ \t]+(?:[Pp][Ff]|[Pp]\.[Ff]\.?|LE|E|F)(?![A-Za-z])"
    rf"|[ \t]*\(\s*{_FOOTNOTE_NOTE_INNER}\s*\)|[ \t]*\[\s*{_FOOTNOTE_NOTE_INNER}\s*\])"
)


_PRE_VALUE_APPROX_RE = re.compile(
    r"(?:(?:~|≈|≅|±|>|<|≥|≤)|\b(?:c\.|ca\.?|circa|about|approx\.?|approximately|roughly|close\s+to|some|over|under|above|below|at\s+least|more\s+than|less\s+than))\s*[$€£¥]?\s*$",
    re.IGNORECASE,
)


_COL_EST_PF_SUFFIX_RE = re.compile(
    r"(?:\b(?:fy|cy)?(?:19|20)?\d{2}[EFBP]\b|\b(?:PF|P\.F\.?|EST\.?|LE|F|FLASH|DRAFT|PROVISIONAL|PRELIM(?:INARY)?|FCST|REFORECAST|AOP|PRO[\s-]?FORMA|BUDGET|FORECAST)\b)",
    re.IGNORECASE,
)


_NOTES_HEADING_RE = re.compile(
    r"\b(?:notes?|footnotes?|basis|caveats?|comments?|disclosures?|assumptions?|explanations?|remarks?|appendix)\b",
    re.IGNORECASE,
)


_SHORT_LABEL_VERB_RE = re.compile(
    r"\b(?:is|are|was|were|be|been|being|relates?|includes?|excludes?|reflects?|represents?|applies?|"
    r"covers?|consists?|comprises?|contains?|has|have|had|does|do|did|holds?|held|pertains?|refers?|"
    r"adjusts?|restates?|excludes?|equals?|totaled|totalled|reached|stood|remained)\b",
    re.IGNORECASE,
)


_CLEAN_METRIC_FIG = r"[$€£¥+\-−]?\d[\d,.]*(?:\s*(?:%|bps|x|[kmbt]n?|million|billion|thousand))?"


_CLEAN_METRIC_PER = r"(?:FY|CY|Q[1-4]|H[12])?\s*(?:19|20)\d{2}"


_CLEAN_METRIC_CLAUSE_RE = re.compile(
    r"^(?:In\s+" + _CLEAN_METRIC_PER + r",?\s+)?"
    r"(?:(?:FY|CY|Q[1-4]|H[12])\s*(?:19|20)\d{2}\s+)?"
    r"(?P<subj>[A-Za-z][A-Za-z &/'’-]{1,35})\s+"
    r"(?:was|were|is|are|totaled|totalled|reached|stood\s+at)\s+"
    + _CLEAN_METRIC_FIG
    + r"(?:\s+(?:in|for)\s+"
    + _CLEAN_METRIC_PER
    + r")?$",
    re.IGNORECASE,
)


_CLEAN_METRIC_CONT_RE = re.compile(
    r"^" + _CLEAN_METRIC_FIG + r"\s+(?:in|for)\s+" + _CLEAN_METRIC_PER + r"$",
    re.IGNORECASE,
)


_CLEAN_METRIC_SPLIT_RE = re.compile(r"\s*(?:,\s*and\s+|,\s+|\s+and\s+)", re.IGNORECASE)


_BARE_PERIOD_SUBJ_RE = re.compile(
    r"^(?:(?:FY|CY|Q[1-4]|H[12])\s*(?:19|20)?\d{2}|(?:19|20)\d{2})$", re.IGNORECASE
)


_BENIGN_NOTE_NOISE_WORDS = frozenset(
    {
        *_PROSE_SCOPE_IGNORE,
        "report",
        "document",
        "statement",
        "statements",
        "filing",
        "accounts",
        "financial",
        "financials",
        "table",
        "schedule",
        "summary",
        "results",
        "figures",
        "amounts",
        "values",
        "numbers",
        "all",
        "year",
        "years",
        "ended",
        "ending",
        "as",
        "of",
        "at",
        "december",
        "dec",
        "31",
        "2020",
        "2021",
        "2022",
        "2023",
        "2024",
        "2025",
        "2026",
        "2027",
        "2028",
        "2029",
        "2030",
    }
)


_QUALIFIER_CAVEAT_RE = re.compile(
    r"\b(?:pro[\s-]?forma|restated|restricted|unrestricted|unaudited|preliminary|estimated|escrow|"
    r"pledged|encumbered|excluding|excludes?|except|only|wholesale|retail|budget|forecast|projected|"
    r"adjusted|constant[\s-]?currency|constant|discontinued|continuing|standalone|unconsolidated|"
    r"as\s+acquired|as\s+reported|as\s+adjusted|carve[\s-]?out|illustrative|management|normalized|normalised|"
    r"underlying|non[\s-]?gaap|like[\s-]?for[\s-]?like|organic|pre[\s-]?ifrs|post[\s-]?ifrs|"
    r"former|latter|second|first|most\s+recent)\b",
    re.IGNORECASE,
)


_TABLE_NOTE_ROW_HINT_RE = re.compile(
    r"(?:"
    + _QUALIFIER_CAVEAT_RE.pattern
    + r"|\b(?:notes?|footnotes?|basis|caveats?|comments?|disclosures?|remarks?|memo|"
    r"includes?|trapped|client|prior|subsequent|acquisition|divestiture|merger|disposal)\b)",
    re.IGNORECASE,
)
