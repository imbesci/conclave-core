from __future__ import annotations

import re

from session_svc.claims.inline_math.vocabulary import _INLINE_GRAMMAR_WORDS

_INLINE_YOY_RE = re.compile(
    r"\b(?:yoy|y/y|y-o-y|year[\s-]+on[\s-]+year|year[\s-]+over[\s-]+year)\b", re.IGNORECASE
)


_INLINE_QOQ_RE = re.compile(
    r"\b(?:qoq|q/q|q-o-q|quarter[\s-]+on[\s-]+quarter|quarter[\s-]+over[\s-]+quarter)\b", re.IGNORECASE
)


_INLINE_MOM_RE = re.compile(
    r"\b(?:mom|m/m|m-o-m|month[\s-]+on[\s-]+month|month[\s-]+over[\s-]+month)\b", re.IGNORECASE
)


_INLINE_PP_RE = re.compile(
    r"(?:\b|(?<=\d))(?:pp|bps|percentage\s+points?|basis\s+points?|pts)\b", re.IGNORECASE
)


_INLINE_LEFTOVER_PERIOD_RE = re.compile(r"\b(?:years?|quarters?|months?)\b", re.IGNORECASE)


_INLINE_SUBANNUAL_WORD_RE = re.compile(
    r"(?:(?<![$€£¥.,\d])\b(?:[1-9]|1[01])(?:m|mons?|months?)\b|"
    r"\b(?:fy|cy|y|q|m|p)[.\-]t[.\-]d(?:\.(?!\w)|\b)|"
    r"\b(?:quarters?(?:\s+(?:ended|ending))?|quarterly|qtrs?|(?:qtr|quarter|fq|q)[\s\-]?(?:[1-4]|iii|ii|iv)(?:\d{2,4})?[aefbp]*|[1-4]q(?:\d{2,4})?[aefbp]*|[qm]e"
    r"|half[\s-]?year(?:ly)?|mid[\s-]?year|semi[\s-]?annual(?:ly)?|bi[\s-]?annual(?:ly)?|(?:1st|2nd|first|second)[\s-]+half|(?:half|fh|h)[\s\-]?[12](?:\d{2,4})?[aefbp]*|[12]h(?:\d{2,4})?[aefbp]*"
    r"|[12]hy(?:[12]|\d{2,4})?[aefbp]*|hy[\s\-]?[12](?:\d{2,4})?[aefbp]*|hy\s*['’/-]?\s*(?:fy|cy)?(?:19|20)?\d{2}|(?:(?:fy|cy)\s*(?:19|20)?\d{2}|(?:19|20)\d{2})\s*[-/]?\s*hy"
    r"|trimesters?(?:\s+\d+)?|tertials?(?:\s*[1-3])?|semesters?(?:\s*[12])?|s[12]\s*(?:fy|cy)?(?:19|20)\d{2}"
    r"|halbjahr(?:es?)?|quartal(?:e|s)?|trimestres?|semestres?|kvartal(?:er)?|monat(?:e|en)?|wochen|semaines|semanas"
    r"|three[\s-]+quarters?|half[\s-]+a[\s-]+year"
    r"|(?:[1-9]|1[01])mtd|(?:fy|cy|y|q|m|p)td[a-z0-9]*|(?:fy|cy|fiscal[\s-]?year|calendar[\s-]?year|year|quarter|month|period)[\s-]+to[\s-]+date"
    r"|mrq|lqa|[lt](?:[1-9]|1[01])m(?:\d{2,4})?[aefbp]*"
    r"|monthly|weekly|daily|interims?|10[\s-]?qt?|10[\s-]?kt|stub(?:\s+period)?|part(?:ial)?[\s-]?(?:year|period)"
    r"|transition\s+period|successor\s+period|predecessor\s+period|short\s+(?:fiscal\s+)?(?:year|period)"
    r"|since\s+(?:acquisition|inception|closing|merger|formation|incorporation)|(?:post|pre)[\s-]acquisition\s+period"
    r"|annualized|annualised|run[\s-]?rate"
    r"|periods?\s+\d{1,2}\s*(?:to|through|thru|[-–—])\s*\d{1,2}"
    r"|(?:first|last|initial|opening)\s+(?:one|two|three|four|five|six|seven|eight|nine|ten|eleven|[1-9]|1[01])\s+(?:periods?|quarters?|months?|weeks?|halves?)"
    r"|(?:one|two|three|four|five|six|seven|eight|nine|ten|eleven|0?[1-9]|1[01])\s+periods?"
    r"|(?:cw|kw|wks?|w)[\s\-]?0?(?:[1-9]|[1-4]\d|5[01])"
    r"|so\s+far|to\s+date|not\s+(?:a\s+)?full[\s-]?year|less\s+than\s+(?:a\s+)?(?:full\s+)?year|incomplete\s+year"
    r"|(?:period|per\.?|pd\.?)\s*(?::\s*|(?:(?:no\.?|nr\.?|number|#)\s*)?)(?:0?(?:[1-9]|1[0-2])|one|two|three|four|five|six|seven|eight|nine|ten|eleven|twelve|i{1,3}|iv|vi{0,3}|ix|xi{0,2})"
    r"|t[1-3]\s*(?:fy|cy)?(?:19|20)?\d{2}|[1-3]t(?:19|20)?\d{2}"
    r"|s[12]\s*(?:fy|cy)?(?:19|20)?\d{2}|[12]s(?:19|20)?\d{2}|ytg|r(?:[1-9]|1[01])m"
    r"|(?:ap|fp|p)[\s\-]?0?(?:[1-9]|1[0-2]))\b)",
    re.IGNORECASE,
)


_ROMAN_QTR_RE = re.compile(r"\bQ(?:I{1,3}|IV)\b")


_FRACTIONAL_YEAR_RE = re.compile(
    r"[¼½¾⅓⅔⅛⅜⅝⅞]\s*(?:year|yr|fy|cy)?|\b[1-9]\s*/\s*(?:2|3|4|6|12)\s*(?:year|yr)\b",
    re.IGNORECASE,
)


_FOREIGN_MONTH_RE = re.compile(
    r"\b(?:janvier|f[eé]vrier|mars(?!,?\s+(?:inc\.?|incorporated|corp(?:oration)?\.?|co\.?|llc|ltd\.?|group|holdings?|partners?|company)\b)"
    r"|avril|mai|juin|juillet|ao[uû]t|septembre|octobre|novembre|d[eé]cembre"
    r"|januar|februar|m[aä]rz|juni|juli|oktober|dezember"
    r"|enero|febrero|marzo|abril|mayo(?!,?\s+(?:inc\.?|incorporated|corp(?:oration)?\.?|co\.?|llc|ltd\.?|clinic|group|holdings?|partners?|company)\b)"
    r"|junio|julio|agosto|septiembre|octubre|noviembre|diciembre"
    r"|gennaio|febbraio|aprile|maggio|giugno|luglio|settembre|ottobre|dicembre)\b"
    r"|\b(?:[1-9]|1[01])\s*(?:mois|meses|monate|mesi)\b"
    r"|(?:19|20)\d{2}\s*年\s*(?:0?[1-9]|1[0-2])\s*月"
    r"|\bno\.?\s*of\s*periods?\s*[|:\t]\s*(?:[1-9]|1[01])\b"
    r"|\bperiods?(?:\s+length)?\s*[|:\t]\s*(?:(?:12|full\s*year)\s*[|:\t]\s*)?(?:[1-9]|1[01])\b",
    re.IGNORECASE,
)


_CORP_3M_RE = re.compile(r"\b3M\s+(?:Company|Corp(?:oration)?\.?|Co\.?|Inc\.?)\b")


_CORP_MONTH_FIRM_RE = re.compile(
    r"\b(?:March|May|June|August)\s+(?:Capital|Partners|Advisors|Ventures|Management|Holdings|Group|Bank|Financial|Asset|Investments)\b"
)


_GLUED_MONTH_DATE_RE = re.compile(
    r"(?<![A-Za-z])(?:"
    r"\d{1,4}(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|jun(?:e)?|jul(?:y)?|aug(?:ust)?|sept?(?:ember)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)(?:\d{2,4})?"
    r"|(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|jun(?:e)?|jul(?:y)?|aug(?:ust)?|sept?(?:ember)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)\d{2,4}"
    r")(?![A-Za-z])",
    re.IGNORECASE,
)


_SPLIT_12M_RE = re.compile(
    r"(?<![A-Za-z\d.$€£¥+])(?:"
    r"([1-9]|1[01])\s*(?:[AEFB]|act(?:uals?)?)?\s*[+/]\s*([1-9]|1[01])\s*(?:[AEFB]|fcst|forecast|est|budget)?"
    r"|([1-9]|1[01])[AEFB]([1-9]|1[01])[AEFB]"
    r")(?!(?:\.\d|[\d%x+A-Za-z]))",
    re.IGNORECASE,
)


_SPACED_SUBANNUAL_M_HEADER_RE = re.compile(r"(?<![$€£¥.,\d])\b(?:[1-9]|1[01])\s+m\b", re.IGNORECASE)


_SPACED_SUBANNUAL_M_PROSE_RE = re.compile(
    r"(?<![$€£¥.,\d])\b(?:[1-9]|1[01])\s+m(?:\s*['’/-]\s*(?:fy|cy)?(?:19|20)?\d{2}\b|\b(?=\s+(?:(?:fy|cy)?(?:19|20)\d{2}\b|results?|ended|ending|to\b|through\b|actual|ytd|basis)))",
    re.IGNORECASE,
)


_NUMERIC_SUBANNUAL_DATE_RE = re.compile(
    r"(?<![A-Za-z\d.$€£¥/])(?:19|20)\d{2}([-/._ ])(?:0?[1-9]|1[0-2])\1(?:0?[1-9]|[12]\d|3[01])(?!(?:[._]\d|[\d/\-%x]))"
    r"|(?<![A-Za-z\d.$€£¥/])(?:19|20)\d{2}[-/._ ](?:0?[1-9]|1[0-2])(?!(?:[._]\d|[\d\-/%x]))"
    r"|(?<![A-Za-z\d.$€£¥/])(?:0?[1-9]|1[0-2])[-/._](?:19|20)\d{2}(?!(?:[._]\d|[\d\-/%x]))"
    r"|(?<![A-Za-z\d.$€£¥/])(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:(?:0[1-9]|[12]\d|3[01]))?(?!(?:[._]\d|[\d,%x]))"
    r"|(?<![A-Za-z\d.$€£¥/])(?:0[1-9]|[12]\d|3[01])(?:0[1-9]|1[0-2])(?:19|20)\d{2}(?!(?:[._]\d|[\d,%x]))"
    r"|(?<![A-Za-z\d.$€£¥/])(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])(?:19|20)\d{2}(?!(?:[._]\d|[\d,%x]))"
    r"|(?<![A-Za-z\d.$€£¥/])(?:0?[1-9]|1[0-2])\s*[-–—]\s*(?:0?[1-9]|1[01])\s*/\s*(?:19|20)?\d{2}(?!(?:[._]\d|[\d/%x]))"
    r"|(?<![A-Za-z\d.$€£¥/])(?:0?[1-9]|1[0-2])/(?:19|20)\d{2}(?!(?:[._]\d|[\d/%x]))"
    r"|(?<![A-Za-z\d.$€£¥/])(?:0?[1-9]|1[0-2])/(?:[0-3]\d|9\d)(?!(?:[._]\d|[\d/%x]))"
    r"|(?<![A-Za-z\d.$€£¥/])(?:0?[1-9]|1[0-2])([-/.])(?:0?[1-9]|[12]\d|3[01])\2(?:19|20)?\d{2}(?!(?:[._]\d|[\d/\-%x]))"
    r"|(?<![A-Za-z\d.$€£¥/])(?:0?[1-9]|[12]\d|3[01])([-/.])(?:0?[1-9]|1[0-2])\3(?:19|20)?\d{2}(?!(?:[._]\d|[\d/\-%x]))"
    r"|(?<![A-Za-z\d.$€£¥/])(?:0?[1-9]|[12]\d|3[01])_(?:0?[1-9]|1[0-2])_(?:[0-3]\d|9\d)(?!(?:[._]\d|[\d/\-%x]))"
    r"|(?<![A-Za-z\d.$€£¥/])(?:[0-3]\d|9\d)_(?:0?[1-9]|1[0-2])_(?:0?[1-9]|[12]\d|3[01])(?!(?:[._]\d|[\d/\-%x]))"
    r"|\b(?:through|thru|to|until|ended|ending|as\s+of|as\s+at|at|on|by)\s+(?:(?:0?[1-9]|1[0-2])[/.\-](?:0?[1-9]|[12]\d|3[01])|(?:0?[1-9]|[12]\d|3[01])[/.\-](?:0?[1-9]|1[0-2]))(?!(?:[._]\d|[\d/%x]))"
    r"|(?<![\d.$€£¥/])(?:(?:0?[1-9]|1[0-2])[/.\-](?:2[89]|3[01])|(?:2[89]|3[01])[/.\-](?:0?[1-9]|1[0-2]))(?!(?:[._]\d|[\d/%x]))",
    re.IGNORECASE,
)


_FULL_YEAR_END_DATE_RE = re.compile(
    r"(?<![A-Za-z\d.$€£¥/])(?:"
    r"(?:19|20)\d{2}([-/._])12\1(?:31)"
    r"|31([-/.])12\2(?:19|20)\d{2}"
    r"|12([-/.])31\3(?:19|20)\d{2}"
    r"|(?:dec(?:ember|\.)?\s+31|31\s+dec(?:ember|\.)?),?\s*(?:19|20)\d{2}"
    r")(?!(?:[._]\d|[\d/\-%x]))",
    re.IGNORECASE,
)


_NON_DATE_ID_PREFIX_RE = re.compile(
    r"\b(store|warehouse|entity|unit|account|order|ticket|case|plant|branch|site|fund|deal|batch|lot|facility|code|id|item|sku|ref|no\.?"
    r"|rows?|sections?|pages?|lines?)"
    r"\s+(\d{1,8}(?:\s*[-–—]\s*\d{1,8})?)(?![A-Za-z0-9_/.:\-–—])",
    re.IGNORECASE,
)


_SPAN_RANGE_PREFIXES = frozenset({"row", "rows", "page", "pages", "line", "lines"})


_ID_SPAN_REAL_DATE_RE = re.compile(
    r"^(?:"
    r"(?:19|20)\d{2}[-/._](?:0?[1-9]|1[0-2])(?:[-/._](?:0?[1-9]|[12]\d|3[01]))?"
    r"|(?:0?[1-9]|1[0-2])[-/._](?:19|20)\d{2}"
    r"|(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])?"
    r"|(?:0?[1-9]|[12]\d|3[01])[-/.](?:0?[1-9]|1[0-2])[-/.](?:19|20)\d{2}"
    r"|(?:0?[1-9]|1[0-2])[-/.](?:0?[1-9]|[12]\d|3[01])[-/.](?:19|20)\d{2}"
    r")$"
)


def _strip_non_date_ids(txt: str) -> str:
    """H-2 (v18) + M-2 (v19): Strip ONLY pure-numeric record/row IDs (`Store 200115`, `Section 2409`, `rows 1-2`)
    when the ENTIRE token is numeric and NOT a date/period — NEVER touches `Period no. 9`, `Fund 9 M 2024`,
    `Rows 2024-09`, `Key figures 9M 2024`, `Table 1H24`, `Sheet 9M24`, `Fund 30.09.24`, or `Fund 09/2024`!"""

    def _repl(m: re.Match[str]) -> str:
        prefix = m.group(1).casefold().rstrip(".")
        num_span = m.group(2)
        if _ID_SPAN_REAL_DATE_RE.fullmatch(num_span):
            return m.group(0)
        if prefix == "no":
            before = txt[max(0, m.start() - 25) : m.start()]
            if re.search(
                r"\b(?:period|month|week|quarter|half|semester|trimester|tertial)\s*$", before, re.IGNORECASE
            ):
                return m.group(0)
        after = txt[m.end() : m.end() + 20]
        if re.match(
            r"\s+(?:[MQHW]\b|months?|mos?\.?|mths?\.?|mnths?\.?|quarters?|qtrs?\.?|weeks?|wks?\.?|periods?)",
            after,
            re.IGNORECASE,
        ):
            return m.group(0)
        if "-" in num_span or "–" in num_span or "—" in num_span:
            if prefix not in _SPAN_RANGE_PREFIXES:
                return m.group(0)
            return " "
        if re.fullmatch(r"(?:19|20)\d{2}", num_span) and re.match(r"\s+(?:0?[1-9]|1[0-2])\b", after):
            return m.group(0)
        return " "

    return _NON_DATE_ID_PREFIX_RE.sub(_repl, txt)


_PROJECT_MONTH_RE = re.compile(
    r"\bproject\s+(?:january|february|march|april|may|june|july|august|september|october|november|december)\b(?!\s+(?:\d{1,2}\b|(?:19|20)\d{2}\b))",
    re.IGNORECASE,
)


_HEADER_SHORT_DATE_RE = re.compile(
    r"(?<![A-Za-z\d.$€£¥/])(?:"
    r"(?:0[1-9]|[12]\d|3[01])[/.\-_](?:0[1-9]|1[0-2])"
    r"|(?:0[1-9]|1[0-2])[/.\-_](?:0[1-9]|[12]\d|3[01])"
    r"|(?:1[89]|2\d|3[0-5]|9\d)[_\-](?:0[1-9]|1[0-2])"
    r"|(?:0[1-9]|1[0-2])[_\-](?:1[89]|2\d|3[0-5]|9\d)"
    r"|(?:1[89]|2\d|3[0-5])(?:0[1-9]|1[0-2])"
    r"|(?:0[1-9]|1[0-2])(?:1[89]|2\d|3[0-5])"
    r")(?!(?:[._]\d|[\d/\-%xA-Za-z]))"
)


_YYMMDD_HEADER_RE = re.compile(
    r"(?<![A-Za-z\d.$€£¥/,])(?:[0-3]\d)(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])(?!(?:[._]\d|[\d,%x]))"
)


_DATE_HINT_RE = re.compile(r"(?:19|20)\d\d|[/\-]|[Qq][1-4]|[Hh][12]")


_FULL_YEAR_POS_RE = re.compile(
    r"\b(?:full[\s-]?year|fiscal[\s-]?year|calendar[\s-]?year|years?\s+(?:ended|ending|through|to)"
    r"|annual\s+(?:report|results?|filing|accounts|statement|period|summary|totals?|figures?)"
    r"|ltm|ttm|fye|trailing[\s-]+(?:twelve|12)"
    r"|(?:twelve|12)\s*(?:\(\s*12\s*\)\s*)?(?:months?|mos?\.?|mths?\.?|mnths?\.?)"
    r"|(?:fifty[\s-]?(?:two|three)|5[23])\s*(?:\(\s*5[23]\s*\)\s*)?(?:weeks?|wks?\.?)"
    r"|(?:365|366)\s*(?:\(\s*(?:365|366)\s*\)\s*)?days?"
    r"|fy\s*(?:19|20)?\d{2}|cy\s*(?:19|20)?\d{2})\b",
    re.IGNORECASE,
)


_FULL_YEAR_HAS_END_RE = re.compile(r"(?:ended|ending|through|to|ltm|ttm|fye)$", re.IGNORECASE)


_ANNUAL_END_TAIL_WITH_VERB_RE = re.compile(
    r"^(?:\s*\([^)]{0,30}\))?\s*(?:on\s+)?(?:the\s+)?(?:\d{1,2}(?:st|nd|rd|th)?\s+(?:of\s+)?)?$",
    re.IGNORECASE,
)


_ANNUAL_END_TAIL_NEED_VERB_RE = re.compile(
    r"^(?:\s*\([^)]{0,30}\))?\s*(?:period\s+)?(?:ended|ending|to|through|thru)(?:\s+on)?\s*(?:the\s+)?(?:\d{1,2}(?:st|nd|rd|th)?\s+(?:of\s+)?)?$",
    re.IGNORECASE,
)


_DURATION_UNIT_RE = re.compile(
    r"\b(months?|mos?\.?|mths?\.?|mnths?\.?|weeks?|wks?\.?|days?)\b", re.IGNORECASE
)


_ANNUAL_MONTHS_PREFIX_RE = re.compile(r"\b(?:twelve|12)\s*(?:\(\s*12\s*\)\s*)?$", re.IGNORECASE)


_ANNUAL_WEEKS_PREFIX_RE = re.compile(
    r"\b(?:fifty[\s-]?(?:two|three)|5[23])\s*(?:\(\s*5[23]\s*\)\s*)?$", re.IGNORECASE
)


_ANNUAL_DAYS_PREFIX_RE = re.compile(r"\b(?:365|366)\s*(?:\(\s*(?:365|366)\s*\)\s*)?$", re.IGNORECASE)


_PERIOD_ENDING_RE = re.compile(r"\bperiods?\s+(?:ended|ending|through|to)\b", re.IGNORECASE)


_MONTH_NAME_RE = re.compile(
    r"\b(?:january|february|march|april|june|july|august|september|october|november|december"
    r"|jan|feb|mar|apr|jun|jul|aug|sept?|oct|nov|dec)\b",
    re.IGNORECASE,
)


_CAP_MAY_HEADER_RE = re.compile(r"\bMay\b")


_CAP_MAY_PROSE_RE = re.compile(
    r"\bMay\b(?:\s+\d|\s*[-/–—]|\s+(?:to|through|results?|update|report|accounts|ended|ending|management))"
    r"|\b(?:to|through|thru|ended|ending|in|until)\s+May\b",
)


_PUB_DATE_SPAN_RE = re.compile(
    r"\b(?:published|filed|dated|issued|released|printed|approved|signed)\s+(?:on\s+|in\s+)?"
    r"(?:(?:january|february|march|april|may|june|july|august|september|october|november|december"
    r"|jan|feb|mar|apr|jun|jul|aug|sept?|oct|nov|dec)\.?\s+(?:\d{1,2}(?:,?\s*(?:19|20)\d{2})?|(?:19|20)\d{2})"
    r"|\d{1,2}\s+(?:january|february|march|april|may|june|july|august|september|october|november|december"
    r"|jan|feb|mar|apr|jun|jul|aug|sept?|oct|nov|dec)\.?(?:,?\s*(?:19|20)\d{2})?"
    r"|(?:19|20)\d{2}-\d{2}-\d{2})\b",
    re.IGNORECASE,
)


_BENIGN_TERMS_DAYS_RE = re.compile(
    r"\b(?:(?:payment|credit|billing|settlement|notice|grace|warranty|delivery|invoice)\s+terms?\b[^.;:\n]{0,40}?\b\d{1,3}\s*days?"
    r"|net\s+\d{1,3}\s*days?)\b",
    re.IGNORECASE,
)


_STANDALONE_QTR_FACT_RE = re.compile(
    r"^(?:In\s+)?Q[1-4]\s+(?:19|20)\d{2}\s+[A-Za-z][A-Za-z\s]{1,40}\s+"
    r"(?:was|were|is|are|totaled|totalled|reached|stood\s+at)\s+"
    r"[$€£¥]?\d[\d,.]*(?:\s*(?:%|bps|x|[kmbt]n?|million|billion))?\.?$",
    re.IGNORECASE,
)


_ASOF_YEAR_END_RE = re.compile(
    r"\b(?:as\s+of|as\s+at)\s+(?:(?:dec(?:ember|\.)?\s+31|31\s+dec(?:ember|\.)?)(?:,?\s*(?:19|20)\d{2})?"
    r"|(?:19|20)\d{2}(?:[-/._]?12[-/._]?31)"
    r"|12([-/.])31\1(?:19|20)?\d{2}|31([-/.])12\2(?:19|20)?\d{2})\b",
    re.IGNORECASE,
)


_MIXED_ALNUM_TOK_RE = re.compile(
    r"(?<![$€£¥\w])(?<!\d[.,])(?=[A-Za-z0-9]*[A-Za-z])(?=[A-Za-z0-9]*\d)[A-Za-z0-9]+\b"
)


_SAFE_ANNUAL_ALNUM_RE = re.compile(
    r"^(?:(?:fy|cy)(?:19|20)?\d{2}[aefbp]?|(?:19|20)\d{2}[aefbp]?|12m(?:(?:fy|cy)?(?:19|20)?\d{2}[aefbp]?)?"
    r"|5[23]w(?:(?:fy|cy)?(?:19|20)?\d{2})?|36[56]d|10k|20f|40f|8k|s[13]|co2|h2o|cet1|b2b|b2c|v\d+)$",
    re.IGNORECASE,
)


_SUBANNUAL_ALNUM_CODE_RE = re.compile(
    r"^(?:"
    r"(?:[1-9]|1[01])(?:m|mo|mos|mon|mons|mth|mths|mnth|mnths|month|months|mtd)(?:(?:fy|cy)?(?:19|20)?\d{2})?(?:pf|[aefbp])?"
    r"|[ltr](?:[1-9]|1[01])m(?:(?:fy|cy)?(?:19|20)?\d{2})?(?:pf|[aefbp])?"
    r"|(?:[1-9]|[1-4]\d|5[01])(?:w|wk|wks|week|weeks)(?:(?:fy|cy)?(?:19|20)?\d{2})?(?:pf|[aefbp])?"
    r"|(?:cw|kw|wks?|w)0?(?:[1-9]|[1-4]\d|5[01])(?:(?:fy|cy)?(?:19|20)?\d{2})?(?:pf|[aefbp])?"
    r"|(?:[1-9]\d?|[12]\d{2}|3[0-5]\d|36[0-4])(?:d|day|days)(?:(?:fy|cy)?(?:19|20)?\d{2})?(?:pf|[aefbp])?"
    r"|(?:f?q[1-4]|[1-4]q|qtr[1-4]|quarter[1-4]|f?h[12]|[12]h|[12]?hy[12]?|[1-3]t|t[1-3]|[12]s(?:(?:fy|cy)?(?:19|20)?\d{2})|s[12](?:(?:fy|cy)?(?:19|20)?\d{2})|(?:fy|cy)?ytd[a-z0-9]*|ytg[a-z0-9]*|qtd[a-z0-9]*|mtd[a-z0-9]*|ptd[a-z0-9]*)(?:(?:fy|cy)?(?:19|20)?\d{2})?(?:pf|[aefbp])?"
    r"|(?:(?:fy|cy)?(?:19|20)?\d{2})(?:f?q[1-4]|qtr[1-4]|f?h[12]|hy[12]?|t[1-3]|w0?(?:[1-9]|[1-4]\d|5[01])|m0?[1-9]|m1[01]|p0?[1-9]|p1[0-2]|ap0?[1-9]|ap1[0-2]|ytd|qtd|mtd|fytd|cytd)(?:pf|[aefbp])?"
    r"|(?:ap|fp|pd|per|p)0?(?:[1-9]|1[0-2])(?:(?:fy|cy)?(?:19|20)?\d{2})?(?:pf|[aefbp])?"
    r"|(?:m0?[1-9]|m1[01])(?:(?:fy|cy)?(?:19|20)?\d{2})?(?:pf|[aefbp])?"
    r"|(?:jan|feb|mar|apr|may|jun|jul|aug|sept?|oct|nov|dec)(?:(?:19|20)?\d{2})(?:pf|[aefbp])?"
    r")$",
    re.IGNORECASE,
)


_DATE_RANGE_BEFORE_RE = re.compile(r"\b(?:through|thru|to|until)\s*$|[-–—]\s*$", re.IGNORECASE)


_INLINE_ANNUAL_CUE_RE = re.compile(
    r"\b(?:annual|annually|yearly|ltm|fy|full[\s-]?year|trailing[\s-]+twelve)\b", re.IGNORECASE
)


_INLINE_SERIES_NOUN_RE = re.compile(
    r"\b(?:loan|series|tranche|class|tier|grade|note|bond|share|stock)\s+([a-z0-9]{1,3})\b", re.IGNORECASE
)


_NON_SERIES_FOLLOWERS = _INLINE_GRAMMAR_WORDS | frozenset(
    {
        "not",
        "due",
        "per",
        "to",
        "at",
        "be",
        "all",
        "new",
        "old",
        "net",
        "has",
        "had",
        "was",
        "is",
        "are",
        "for",
    }
)


_CALC_NUMERIC_TYPES = frozenset({"number", "percent", "bps", "multiple", "currency"})


_CALC_UNIT_PAREN_RE = re.compile(
    r"\s*\(\s*(?:[$€£¥%x]+|[$€£¥]?\s*(?:k|m|mm|mn|b|bn|000s?|millions?|billions?|thousands?)"
    r"|usd|eur|gbp|bps|pts?|pct|ratio|years?|yrs?|months?|mos?|days?|units?|count)\s*\)\s*$",
    re.IGNORECASE,
)
