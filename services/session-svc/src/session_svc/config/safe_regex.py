from __future__ import annotations

import functools
import re
from typing import Any

import re2
from fastapi import HTTPException

_RE2_UNICODE_SPACE = r"\t\n\x0b\x0c\r \x1c-\x1f\x{0085}\p{Z}"


_RE2_UNICODE_WORD = r"\p{L}\p{M}\p{N}_"


_RE2_EMPTY_BOUND_RE = re.compile(r"^\{,\d+\}")


def _group_repeats(pattern: str, open_pos: int) -> bool:
    """True if the group opening at ``open_pos`` is followed by a repeating quantifier (*, +, {) (R5-4)."""
    depth, j, in_cls, cls_first, n = 0, open_pos, False, False, len(pattern)
    while j < n:
        c = pattern[j]
        if c == "\\":
            j += 2
            cls_first = False
            continue
        if in_cls:
            if c == "]" and not cls_first:
                in_cls = False
            elif c == "^" and cls_first:
                pass
            else:
                cls_first = False
        elif c == "[":
            in_cls = True
            cls_first = True
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return j + 1 < n and pattern[j + 1] in "*+{"
        j += 1
    return False


def _enclosing_open_paren(pattern: str, pos: int) -> int:
    """Return index of the innermost unclosed ``(`` enclosing ``pos`` (respecting ``[...]`` and escapes, R6-2), or -1."""
    stack: list[int] = []
    in_cls = False
    cls_first = False
    j = 0
    while j < pos:
        c = pattern[j]
        if c == "\\":
            j += 2
            cls_first = False
            continue
        if in_cls:
            if c == "]" and not cls_first:
                in_cls = False
            elif c == "^" and cls_first:
                pass
            else:
                cls_first = False
        elif c == "[":
            in_cls = True
            cls_first = True
        elif c == "(":
            stack.append(j)
        elif c == ")" and stack:
            stack.pop()
        j += 1
    return stack[-1] if stack else -1


def _is_branch_start_edge(pattern: str, pos: int) -> bool:
    """True when ``pos`` is preceded only by start-of-pattern, top/enclosing ``|``, ``^``, non-repeating group openers, or inline flags."""
    i = pos
    while i > 0:
        if pattern[i - 1] == "^":
            i -= 1
            continue
        if i >= 3 and pattern[i - 3 : i] == "(?:":
            if _group_repeats(pattern, i - 3):
                return False
            i -= 3
            continue
        if pattern[i - 1] == "(":
            if _group_repeats(pattern, i - 1):
                return False
            i -= 1
            continue
        m = re.search(r"\(\?[imsU-]+\)$", pattern[:i])
        if m:
            i = m.start()
            continue
        if pattern[i - 1] == "|":
            if (i - 1 - len(pattern[: i - 1].rstrip("\\"))) % 2 == 1:
                return False
            open_idx = _enclosing_open_paren(pattern, i - 1)
            if open_idx < 0:
                return True
            i = open_idx + 3 if pattern[open_idx : open_idx + 3] == "(?:" else open_idx + 1
            continue
        return False
    return True


def _is_branch_end_edge(pattern: str, end_pos: int) -> bool:
    """True when ``end_pos`` is followed only by end-of-pattern, top/enclosing ``|``, ``$``, or unquantified ``)``."""
    i = end_pos
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "$":
            i += 1
            continue
        if ch == ")":
            if i + 1 < n and pattern[i + 1] in ("*", "+", "?", "{"):
                return False
            i += 1
            continue
        if ch == "|":
            depth = 0
            j = i + 1
            in_cls = False
            while j < n:
                if pattern[j] == "\\":
                    j += 2
                    continue
                if in_cls:
                    if pattern[j] == "]":
                        in_cls = False
                    j += 1
                    continue
                if pattern[j] == "[":
                    in_cls = True
                elif pattern[j] == "(":
                    depth += 1
                elif pattern[j] == ")":
                    if depth == 0:
                        break
                    depth -= 1
                j += 1
            if j >= n:
                return True
            i = j
            continue
        return False
    return True


def _translate_regex_for_re2(pattern: str) -> str:
    """Translate Python-style Unicode regex shorthands (\\s, \\w, \\d, edge \\b) into full Unicode RE2 syntax (R4-N1).

    Rejects mid-pattern \\b, \\B, {,n} shorthands, and unsupported \\S/\\W inside character classes with re2.error
    so patterns never silently fail open under RE2's ASCII-only shorthand semantics.
    """
    out: list[str] = []
    in_class = False
    class_first = False
    i = 0
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "\\":
            if i + 1 >= n:
                out.append(ch)
                i += 1
                continue
            nxt = pattern[i + 1]
            if in_class:
                class_first = False
                if nxt == "s":
                    out.append(_RE2_UNICODE_SPACE)
                elif nxt == "w":
                    out.append(_RE2_UNICODE_WORD)
                elif nxt == "d":
                    out.append(r"\p{Nd}")
                elif nxt == "D":
                    out.append(r"\P{Nd}")
                elif nxt in ("S", "W"):
                    raise re2.error(f"\\{nxt} inside a character class is not supported with Unicode RE2")
                else:
                    out.append(ch + nxt)
                i += 2
                continue
            if nxt == "s":
                out.append(f"[{_RE2_UNICODE_SPACE}]")
            elif nxt == "S":
                out.append(f"[^{_RE2_UNICODE_SPACE}]")
            elif nxt == "w":
                out.append(f"[{_RE2_UNICODE_WORD}]")
            elif nxt == "W":
                out.append(f"[^{_RE2_UNICODE_WORD}]")
            elif nxt == "d":
                out.append(r"\p{Nd}")
            elif nxt == "D":
                out.append(r"\P{Nd}")
            elif nxt == "B":
                raise re2.error("\\B is not supported with Unicode RE2")
            elif nxt == "b":
                at_start = _is_branch_start_edge(pattern, i)
                at_end = _is_branch_end_edge(pattern, i + 2)
                if at_start and at_end:
                    raise re2.error("standalone \\b is not supported")
                if at_start:
                    out.append(f"(?:^|[^{_RE2_UNICODE_WORD}])")
                elif at_end:
                    out.append(f"(?:$|[^{_RE2_UNICODE_WORD}])")
                else:
                    raise re2.error(
                        "mid-pattern \\b is not supported; use \\b only at pattern or alternation edges"
                    )
            else:
                out.append(ch + nxt)
            i += 2
            continue
        if in_class:
            if ch == "]" and not class_first:
                in_class = False
            elif ch == "^" and class_first:
                pass
            else:
                class_first = False
            out.append(ch)
            i += 1
            continue
        if ch == "[":
            in_class = True
            class_first = True
            out.append(ch)
            i += 1
            continue
        if ch == "{" and _RE2_EMPTY_BOUND_RE.match(pattern[i:]):
            raise re2.error("quantifier shorthand {,n} is not supported; write {0,n} instead")
        out.append(ch)
        i += 1
    return "".join(out)


@functools.lru_cache(maxsize=1024)
def compile_safe_regex(pattern: str, *, case_sensitive: bool = False, dot_nl: bool = False):
    """Compile an admin/user-supplied regex using linear-time Google RE2 with full Unicode shorthands (R3-4, R4-N1)."""
    translated = _translate_regex_for_re2(pattern)
    opts = re2.Options()
    opts.case_sensitive = case_sensitive
    opts.dot_nl = dot_nl
    opts.log_errors = False
    opts.max_mem = 8 * 1024 * 1024
    return re2.compile(translated, opts)


def _validate_regex(pattern: str, field_name: str, *, max_len: int = 500) -> None:
    if len(pattern) > max_len:
        raise HTTPException(400, f"{field_name} exceeds maximum length ({max_len})")
    try:
        compile_safe_regex(pattern, case_sensitive=False)
    except re2.error as exc:
        raise HTTPException(400, f"invalid or unsupported regex in {field_name}: {exc}") from exc


def _validate_arg_rules(arg_rules: dict[str, Any]) -> None:
    allowed_keys = {"min_recipients", "min_bytes", "external_domain", "subject_regex"}
    unknown = set(arg_rules.keys()) - allowed_keys
    if unknown:
        raise HTTPException(400, f"unsupported arg_rules keys: {sorted(unknown)}")
    for int_key in ("min_recipients", "min_bytes"):
        if int_key in arg_rules:
            v = arg_rules[int_key]
            if isinstance(v, bool) or not isinstance(v, int) or v < 0:
                raise HTTPException(400, f"arg_rules.{int_key} must be a non-negative integer")
    if "external_domain" in arg_rules:
        v = arg_rules["external_domain"]
        if not isinstance(v, (bool, str)):
            raise HTTPException(400, "arg_rules.external_domain must be a boolean or domain string")
    if "subject_regex" in arg_rules:
        v = arg_rules["subject_regex"]
        if not isinstance(v, str) or not v.strip():
            raise HTTPException(400, "arg_rules.subject_regex must be a non-empty string")
        _validate_regex(v, "arg_rules.subject_regex", max_len=200)
