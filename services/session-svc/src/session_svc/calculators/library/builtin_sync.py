from __future__ import annotations

import json

from session_svc.calculators import plain_words as words
from session_svc.calculators.library.text_cleaning import clean_tags, document_digest, strip_room_provenance
from session_svc.calculators.model import normalising
from session_svc.calculators.templates import catalog as starter_templates


def ensure_builtin_library_calculators(conn) -> None:
    """Idempotently seed the 4 built-in starter calculators as global library definitions (agent_discoverable=false)."""
    existing = {
        r["calc_id"]
        for r in conn.execute("select calc_id from calculator_def where is_builtin = true").fetchall()
    }
    missing = [
        tpl
        for tpl in starter_templates.list_templates()
        if f"clc_builtin_{tpl['template_id']}" not in existing
    ]
    if not missing:
        return
    prev_actor_row = conn.execute("select current_setting('conclave.actor', true) as a").fetchone()
    prev_actor = (prev_actor_row or {}).get("a") or ""
    try:
        for tpl in missing:
            cid = f"clc_builtin_{tpl['template_id']}"
            doc = strip_room_provenance(tpl["document"])
            norm_doc, _warnings = normalising.normalise(doc)
            model = normalising.load(norm_doc)
            _raw, sha = document_digest(norm_doc)
            hl = words.headline(model)
            slug = tpl["template_id"]
            clash = conn.execute(
                "select 1 from calculator_def where scope = 'global' and slug = %s and status <> 'archived'",
                (slug,),
            ).fetchone()
            if clash:
                continue
            conn.execute("select set_config('conclave.actor', 'system', true)")
            conn.execute(
                """
                insert into calculator_def (
                  calc_id, slug, scope, title, description, when_to_use, category, tags,
                  agent_discoverable, status, active_version, is_builtin, created_by, updated_by
                )
                values (%s, %s, 'global', %s, %s, %s, %s, %s, false, 'active', 1, true, 'system', 'system')
                on conflict (calc_id) do nothing
                """,
                (
                    cid,
                    slug,
                    norm_doc["title"],
                    norm_doc.get("description", ""),
                    tpl["summary"],
                    tpl["category"],
                    clean_tags([tpl["category"], slug]),
                ),
            )
            conn.execute(
                """
                insert into calculator_def_version (
                  calc_version_id, calc_id, version, document, document_sha256,
                  test_cases, headline, change_note, created_by
                )
                values (%s, %s, 1, %s::jsonb, %s, '[]'::jsonb, %s::jsonb, 'Built-in starter model', 'system')
                on conflict (calc_id, version) do nothing
                """,
                (f"clv_builtin_{slug}_v1", cid, json.dumps(norm_doc), sha, json.dumps(hl)),
            )
    finally:
        conn.execute("select set_config('conclave.actor', %s, true)", (prev_actor,))
