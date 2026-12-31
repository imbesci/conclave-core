from __future__ import annotations

from typing import Any

from session_svc.calculators.library.test_cases import figure_key


def required_conflict(
    conn,
    *,
    scope: str,
    space_id: str | None,
    group_id: str | None,
    division_id: str | None,
    slug: str,
    figures: list[str],
    calc_id: str | None,
) -> str | None:
    """Why a calculator can't have this slug or these figures here: one that applies here as well already does.

    Looks at its own scope and the wider ones it sits in. A wider rule wins in any case, so this is about telling people.
    """
    if scope == "space":
        row = conn.execute("select division_id from space where space_id = %s", (space_id,)).fetchone()
        inside = (row or {}).get("division_id")
    else:
        inside = None
    taken = conn.execute(
        """
        select title, slug, scope, required_for from calculator_def
        where status = 'active' and agent_discoverable and cardinality(required_for) > 0 and calc_id is distinct from %s
          and (scope = 'global'
               or (scope = 'division' and division_id = %s)
               or (scope = %s and space_id is not distinct from %s and group_id is not distinct from %s
                   and division_id is not distinct from %s))
        """,
        (calc_id, inside, scope, space_id, group_id, division_id),
    ).fetchall()
    for r in taken:
        for name in figures:
            if figure_key(name) in {figure_key(n) for n in r["required_for"]}:
                return f"'{r['title']}' is already the required calculator for {name} here"
        if r["slug"] == slug and r["scope"] != scope:
            return f"the slug '{slug}' belongs to '{r['title']}', which is required for {', '.join(r['required_for'])}; choose another"
    return None


def plain(inp: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in inp.items() if k != "suggested"}


def _compare_documents(
    old_doc: dict[str, Any] | None, new_doc: dict[str, Any], meta_changed: list[dict[str, Any]]
) -> dict[str, Any]:
    if not old_doc:
        return {
            "is_new": True,
            "inputs_added": [i["name"] for i in new_doc.get("inputs") or []],
            "inputs_removed": [],
            "inputs_changed": [],
            "inputs_changed_detail": [],
            "formulas_added": [
                {"name": f["name"], "formula": f["formula"]} for f in new_doc.get("formulas") or []
            ],
            "formulas_removed": [],
            "formulas_changed": [],
            "outputs_added": [o["name"] for o in new_doc.get("outputs") or []],
            "outputs_removed": [],
            "outputs_changed": [],
            "tables_added": [t["name"] for t in new_doc.get("tables") or []],
            "tables_removed": [],
            "tables_changed": [t["name"] for t in new_doc.get("tables") or []],
            "tables_changed_detail": [],
            "cases_changed": [
                c["name"] for c in new_doc.get("cases") or [] if isinstance(c, dict) and c.get("name")
            ],
            "periods_changed": bool(new_doc.get("periods")),
            "periods_before": None,
            "periods_after": new_doc.get("periods"),
            "metadata_changed": meta_changed,
        }

    old_in = {i["name"]: i for i in old_doc.get("inputs") or []}
    new_in = {i["name"]: i for i in new_doc.get("inputs") or []}
    old_f = {f["name"]: f for f in old_doc.get("formulas") or []}
    new_f = {f["name"]: f for f in new_doc.get("formulas") or []}
    old_o = {o["name"]: o for o in old_doc.get("outputs") or []}
    new_o = {o["name"]: o for o in new_doc.get("outputs") or []}
    old_t = {t["name"]: t for t in old_doc.get("tables") or []}
    new_t = {t["name"]: t for t in new_doc.get("tables") or []}
    old_c = {c["name"]: c for c in old_doc.get("cases") or [] if isinstance(c, dict) and c.get("name")}
    new_c = {c["name"]: c for c in new_doc.get("cases") or [] if isinstance(c, dict) and c.get("name")}

    inputs_changed_detail = [
        {"name": n, "before": plain(old_in[n]), "after": plain(new_in[n])}
        for n in new_in
        if n in old_in and plain(new_in[n]) != plain(old_in[n])
    ]
    outputs_changed_detail = [
        {"name": n, "before": old_o[n], "after": new_o[n]}
        for n in new_o
        if n in old_o and new_o[n] != old_o[n]
    ]
    tables_changed_detail = [
        {"name": n, "before": old_t.get(n), "after": new_t.get(n)}
        for n in sorted(set(new_t) | set(old_t))
        if old_t.get(n) != new_t.get(n)
    ]
    cases_changed = sorted(
        {n for n in new_c if n not in old_c or new_c[n] != old_c[n]} | {n for n in old_c if n not in new_c}
    )

    return {
        "is_new": False,
        "inputs_added": [n for n in new_in if n not in old_in],
        "inputs_removed": [n for n in old_in if n not in new_in],
        "inputs_changed": [d["name"] for d in inputs_changed_detail],
        "inputs_changed_detail": inputs_changed_detail,
        "formulas_added": [{"name": n, "formula": new_f[n]["formula"]} for n in new_f if n not in old_f],
        "formulas_removed": [{"name": n, "formula": old_f[n]["formula"]} for n in old_f if n not in new_f],
        "formulas_changed": [
            {"name": n, "before": old_f[n]["formula"], "after": new_f[n]["formula"]}
            for n in new_f
            if n in old_f and new_f[n]["formula"] != old_f[n]["formula"]
        ],
        "outputs_added": [n for n in new_o if n not in old_o],
        "outputs_removed": [n for n in old_o if n not in new_o],
        "outputs_changed": outputs_changed_detail,
        "tables_added": [n for n in new_t if n not in old_t],
        "tables_removed": [n for n in old_t if n not in new_t],
        "tables_changed": [d["name"] for d in tables_changed_detail],
        "tables_changed_detail": tables_changed_detail,
        "cases_changed": cases_changed,
        "periods_changed": (old_doc.get("periods") != new_doc.get("periods")),
        "periods_before": old_doc.get("periods"),
        "periods_after": new_doc.get("periods"),
        "metadata_changed": meta_changed,
    }


def summarize_calculator_diff(
    old_doc: dict[str, Any] | None,
    new_doc: dict[str, Any],
    *,
    old_meta: dict[str, Any] | None = None,
    new_meta: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Structured semantic diff between two normalized calculator documents & metadata (for promotion review)."""
    meta_changed: list[dict[str, Any]] = []
    if old_meta is not None and new_meta is not None:
        for field in (
            "title",
            "description",
            "when_to_use",
            "category",
            "tags",
            "agent_discoverable",
            "required_for",
        ):
            if old_meta.get(field) != new_meta.get(field):
                meta_changed.append(
                    {"field": field, "before": old_meta.get(field), "after": new_meta.get(field)}
                )

    return _compare_documents(old_doc, new_doc, meta_changed)
