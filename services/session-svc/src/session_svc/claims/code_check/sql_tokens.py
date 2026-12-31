from __future__ import annotations

import re


def _tokenize_sql(raw_sql: str) -> list[tuple[str, str]] | None:
    """H-1 (real quote-aware SQL lexer): strips `--` / `/*...*/` comments ONLY outside string/identifier quotes,
    keeping `'...'` as opaque `STR` tokens so comments or fake CTE names can NEVER hide inside string literals."""
    toks: list[tuple[str, str]] = []
    i = 0
    n = len(raw_sql)
    while i < n:
        ch = raw_sql[i]
        if ch.isspace():
            i += 1
            continue
        if ch == "-" and i + 1 < n and raw_sql[i + 1] == "-":
            nl = raw_sql.find("\n", i + 2)
            i = n if nl < 0 else nl + 1
            continue
        if ch == "/" and i + 1 < n and raw_sql[i + 1] == "*":
            end_c = raw_sql.find("*/", i + 2)
            if end_c < 0 or "/*" in raw_sql[i + 2 : end_c]:
                return None
            i = end_c + 2
            continue
        if ch == "'":
            if i > 0 and (raw_sql[i - 1].isalpha() or raw_sql[i - 1] in "_&"):
                return None
            j = i + 1
            buf: list[str] = []
            closed = False
            while j < n:
                if raw_sql[j] == "'":
                    if j + 1 < n and raw_sql[j + 1] == "'":
                        buf.append("'")
                        j += 2
                        continue
                    closed = True
                    j += 1
                    break
                buf.append(raw_sql[j])
                j += 1
            if not closed:
                return None
            toks.append(("STR", "".join(buf)))
            i = j
            continue
        if ch in ('"', "`"):
            qch = ch
            j = i + 1
            buf = []
            closed = False
            while j < n:
                if raw_sql[j] == qch:
                    if j + 1 < n and raw_sql[j + 1] == qch:
                        buf.append(qch)
                        j += 2
                        continue
                    closed = True
                    j += 1
                    break
                buf.append(raw_sql[j])
                j += 1
            if not closed:
                return None
            toks.append(("QIDENT", "".join(buf)))
            i = j
            continue
        if (
            ch == "$"
            and i + 1 < n
            and (
                raw_sql[i + 1] == "$"
                or (
                    raw_sql[i + 1].isalpha() and re.match(r"^\$[A-Za-z_][A-Za-z0-9_]*\$", raw_sql[i : i + 36])
                )
            )
        ):
            return None
        if ch.isdigit() or (ch == "." and i + 1 < n and raw_sql[i + 1].isdigit()):
            m = re.match(r"(?:\d[\d_]*(?:\.[\d_]*)?|\.\d[\d_]*)(?:[eE][+-]?[\d_]+)?", raw_sql[i:])
            if not m:
                return None
            num_tok = m.group(0)
            end_i = i + len(num_tok)
            if end_i < n and (raw_sql[end_i].isalpha() or raw_sql[end_i] == "_"):
                return None
            toks.append(("NUM", num_tok.replace("_", "")))
            i = end_i
            continue
        if ch.isalpha() or ch == "_":
            m = re.match(r"[A-Za-z_][A-Za-z0-9_]*", raw_sql[i:])
            if not m:
                return None
            toks.append(("IDENT", m.group(0)))
            i += len(m.group(0))
            continue
        if ch in "(),;.?:+-*/%=<>![]|$@":
            toks.append(("PUNCT", ch))
            i += 1
            continue
        return None
    return toks
