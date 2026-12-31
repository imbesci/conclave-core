from __future__ import annotations

import html
import re

from session_svc.config.platform_settings import latest_platform_config

_CREDENTIAL_RES = [
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"(?:AKIA|ASIA)[0-9A-Z]{16}"),
    re.compile(r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"xox[baprs]-[0-9A-Za-z-]{10,}"),
]


_JWT_CAND_RE = re.compile(
    r"(?<![A-Za-z0-9_-])([A-Za-z0-9_-]++)(?=\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})"
)


def _has_jwt(text: str) -> bool:
    return any(0 <= m[1].find("eyJ") <= len(m[1]) - 13 for m in _JWT_CAND_RE.finditer(text))


def _strip_tags_simple(text: str) -> str:
    """Strict O(N) linear equivalent of re.sub(r'<[^>]*>', '', text) — zero quadratic backtracking on '<'*200_000."""
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        lt = text.find("<", pos)
        if lt == -1:
            out.append(text[pos:])
            break
        gt = text.find(">", lt + 1)
        if gt == -1:
            out.append(text[pos:])
            break
        if lt > pos:
            out.append(text[pos:lt])
        pos = gt + 1
    return "".join(out)


def _strip_tags_stateful(text: str) -> str:
    """Linear-time HTML/XML tag & comment stripper (L16: handles quoted '>' inside attributes and '<!-- > -->',
    and only enters tag mode on valid tag/comment openers so prose like `EBITDA < 5 isn't met` never stalls)."""
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        lt = text.find("<", pos)
        if lt == -1:
            out.append(text[pos:])
            break
        if lt > pos:
            out.append(text[pos:lt])
        if text.startswith("<!--", lt):
            end_c = text.find("-->", lt + 4)
            if end_c == -1:
                break
            pos = end_c + 3
            continue
        if lt + 1 >= n or not (text[lt + 1].isalpha() or text[lt + 1] in ("/", "?", "!")):
            out.append("<")
            pos = lt + 1
            continue
        i = lt + 1
        quote: str | None = None
        while i < n:
            ch = text[i]
            if quote:
                if ch == quote:
                    quote = None
            elif ch in ('"', "'"):
                quote = ch
            elif ch == ">":
                i += 1
                break
            i += 1
        pos = i
    return "".join(out)


def _scan_text_variants(text: str, extra_regex: str) -> str | None:
    """Scan raw text, HTML-entity-decoded text, classic tag-stripped text, and quote/comment-aware tag-stripped text (H5/L16)."""
    variants = [text]
    if "&" in text:
        variants.append(html.unescape(text))
    if "<" in text:
        simple = _strip_tags_simple(text)
        variants.append(simple)
        if "&" in simple:
            variants.append(html.unescape(simple))
        stripped = _strip_tags_stateful(text)
        if stripped != simple:
            variants.append(stripped)
            if "&" in stripped:
                variants.append(html.unescape(stripped))
    for v in variants:
        for rx in _CREDENTIAL_RES:
            if rx.search(v):
                return "artifact refused: output contains a credential or private key pattern"
        if "eyJ" in v and _has_jwt(v):
            return "artifact refused: output contains a credential or private key pattern"
        if extra_regex:
            try:
                from session_svc.config.safe_regex import compile_safe_regex

                if compile_safe_regex(extra_regex, case_sensitive=False, dot_nl=True).search(v):
                    return "artifact refused: output matched platform export_deny_regex policy"
            except Exception:
                return "artifact refused: malformed platform export_deny_regex"
    return None


def _scan_inline_dlp(conn, *texts: str) -> str | None:
    """Fail-closed credential + live export_deny_regex check across raw, canonical, and metadata strings."""
    pc = latest_platform_config(conn)
    extra = str(pc.get("export_deny_regex") or "").strip()
    for t in texts:
        if not t:
            continue
        blocked = _scan_text_variants(t, extra)
        if blocked:
            return blocked
    return None
