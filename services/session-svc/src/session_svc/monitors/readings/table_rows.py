from __future__ import annotations

import re
from typing import Any

from session_svc.claims.evidence.tables import normalize


def _rows(conn, root_task_id: str, server: str, ref: str) -> list[dict]:
    """What the run read under this id, whether it gave a passage, a document, a file or a record."""
    return conn.execute(
        """select distinct on (object_ref) object_ref, evidence from read_log
           where root_task_id = %s and server = %s and evidence <> '{}'::jsonb
             and (object_ref = %s or evidence->>'doc_id' = %s or evidence->>'artifact_id' = %s
                  or evidence->>'record_id' = %s)
           order by object_ref, id limit 200""",
        (root_task_id, server, ref, ref, ref, ref),
    ).fetchall()


_LEGAL_SUFFIX = re.compile(
    r"(?:,?\s+(?:inc|incorporated|llc|llp|ltd|limited|plc|corp|corporation|co|sa|ag|nv|gmbh|se))+\.?$",
    re.IGNORECASE,
)


def _same_entity(a: str, b: str) -> bool:
    """Exact normalized name match for group totals, allowing only trailing corporate-form suffixes."""
    na, nb = normalize(a), normalize(b)
    if not na or not nb:
        return False
    if na == nb:
        return True
    sa = _LEGAL_SUFFIX.sub("", na).strip(" ,.")
    sb = _LEGAL_SUFFIX.sub("", nb).strip(" ,.")
    return bool(sa) and sa == sb


def _match_aggregate(r: dict, wanted: str, field: str) -> tuple[str, Any, str] | str:
    """Resolve ``(group_value, raw_value, resolved_field)`` from one ``sql_aggregate`` row, or an error string."""
    ev = r["evidence"]
    groups = [g for g in (ev.get("rows") or []) if isinstance(g, dict)]
    if not groups:
        return "The total for this name isn't in the result."
    legacy = not ev.get("columns") and all("group" in g and ("total" in g or "count" in g) for g in groups)
    if legacy:
        matches = [
            (g, str(g.get("group") or "")) for g in groups if _same_entity(str(g.get("group") or ""), wanted)
        ]
        if not matches:
            return "The total for this name isn't in the result."
        if len(matches) > 1:
            return "More than one total matches this name."
        row, group_val = matches[0]
        if field and field not in ("total", "count") and f":{field}:" not in r["object_ref"]:
            return "That field isn't in the total."
        key = "count" if field == "count" else "total"
        val = row.get(key)
        if val is None:
            return "The total is empty."
        return group_val, val, field or key

    matches: list[tuple[dict, str]] = []
    for g in groups:
        hits = [v for v in g.values() if isinstance(v, str) and _same_entity(v, wanted)]
        if hits:
            matches.append((g, hits[0]))
    if not matches:
        return "The total for this name isn't in the result."
    if len(matches) > 1:
        return "More than one total matches this name."
    row, group_val = matches[0]
    cols = ev.get("columns") if isinstance(ev.get("columns"), list) else []
    if field:
        if field in row:
            key = field
        else:
            nf = normalize(field)
            cand = [
                c["key"]
                for c in cols
                if isinstance(c, dict)
                and isinstance(c.get("key"), str)
                and c["key"] in row
                and (normalize(c["key"]) == nf or normalize(str(c.get("label") or "")) == nf)
            ]
            if not cand:
                return "That field isn't in the total."
            if len(cand) > 1:
                return "More than one field matches that name."
            key = cand[0]
    else:
        measures = [
            k
            for k, v in row.items()
            if k != "row_count" and isinstance(v, (int, float)) and not isinstance(v, bool)
        ]
        if not measures:
            return "The total is empty."
        if len(measures) > 1:
            return "The result has more than one figure; name the field."
        key = measures[0]
    val = row.get(key)
    if val is None or isinstance(val, (dict, list, bool)) or (isinstance(val, str) and len(val) > 120):
        return "The total is empty."
    return group_val, val, key


def column_unit(ev: dict[str, Any], key: str) -> str:
    """What the warehouse says a total's column is, or "" when it doesn't say.

    "fraction" is a share or a % change: 0.95 is 95%. "ratio" is one total over another, which may be a share, a price,
    a multiple or a number of years. "percent" is a ratio times 100. store1 marks its columns; results it gave before
    it did are told by the SQL they came with.
    """
    col = next((c for c in ev.get("columns") or [] if isinstance(c, dict) and c.get("key") == key), {})
    if col.get("unit"):
        return str(col["unit"])
    if str(col.get("label") or "").endswith(" % change"):
        return "fraction"
    sql, name = str(ev.get("sql") or ""), re.escape(key)
    if re.search(rf' over \([^()]*\), 0\)\) as "{name}"', sql):
        return "fraction"
    ratio = r'\("\w+"::numeric / nullif\("\w+"::numeric, 0\)\) as "{}"'
    base = re.sub(r"_(?:prior|change)$", "", key)
    earlier = base != key and f'p."{base}"' in sql and re.search(ratio.format(re.escape(base)), sql)
    return "ratio" if earlier or re.search(ratio.format(name), sql) else ""


def _totals(conn, root_task_id: str, entry: dict[str, Any]) -> list[dict]:
    """The one total this run asked for that has the named group. The warehouse gives totals no id the run can see."""
    name, group = str(entry.get("field") or "").strip(), str(entry["group"])
    rows = conn.execute(
        """select distinct on (object_ref) object_ref, evidence from read_log
           where root_task_id = %s and server = 'store1' and evidence->>'kind' = 'sql_aggregate'
           order by object_ref, id desc limit 50""",
        (root_task_id,),
    ).fetchall()
    fits = [r for r in rows if not isinstance(_match_aggregate(r, group, name), str)]
    return fits if len(fits) == 1 else []
