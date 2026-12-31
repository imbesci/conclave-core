from __future__ import annotations

import ast
from collections.abc import Sequence
from dataclasses import replace
from decimal import Decimal
from typing import Any

from conclave_contracts import EvidenceRef

from session_svc.claims.claim_subject import _locate_claim_parts
from session_svc.claims.clauses import _clause
from session_svc.claims.evidence.dates import DateMention, dates_in, matching_dates
from session_svc.claims.evidence.figures import Figure, figures_in, matching_figures
from session_svc.claims.evidence.headers import TableRowContext
from session_svc.claims.evidence.quotes import match_quote
from session_svc.claims.evidence.table_cells import split_table_cells
from session_svc.claims.excerpts import dedupe
from session_svc.claims.rounding import _analyze_pct_dimensions, _equals, _show
from session_svc.claims.vocabulary import Claim, Finding


def _quote_figures_and_cols(quote: str, row_ctx: TableRowContext | None) -> list[tuple[Figure, str]]:
    """Figures in ``quote`` paired with their table column header (if any), preserving table scale and currency."""
    if row_ctx and row_ctx.columns:
        cells = split_table_cells(quote)
        if cells and len(cells) >= 2:
            out: list[tuple[Figure, str]] = []
            for idx, cell in enumerate(cells):
                col = row_ctx.columns[idx] if idx < len(row_ctx.columns) else ""
                hdr = row_ctx.cell_header(idx)
                for fig in figures_in(cell, context=hdr):
                    out.append((fig, col))
            if out:
                return out
    hdr = row_ctx.header if row_ctx else None
    return [(fig, "") for fig in figures_in(quote, context=hdr)]


def _covers(
    claim: Claim,
    quote_ctxs: Sequence[tuple[str, TableRowContext | None]],
    extra_col_dates: Sequence[DateMention] = (),
) -> tuple[list[Figure], int]:
    """Which figures of the claim no quote has, and how many of its dates and quoted words are missing.

    Table scale, currency and column headers travel with quoted table rows so re-checking a checker's row quote
    doesn't overrule a correct answer due to a lost table banner or column header.
    """
    parsed = [(q, ctx, _quote_figures_and_cols(q, ctx)) for q, ctx in quote_ctxs]
    missing: list[Figure] = []
    matched_col_dates: list[DateMention] = list(extra_col_dates)
    fig_spans = _locate_claim_parts(claim.text, claim.figures)
    valid_spans = [sp for sp in fig_spans if sp[0] >= 0]
    for f, (at, end) in zip(claim.figures, fig_spans, strict=True):
        if at >= 0:
            local_clause, _, _ = _clause(claim.text, at, end, valid_spans)
            local_dates = dates_in(local_clause)
        else:
            local_dates = claim.dates
        hit_ok = False
        for _, _, fig_cols in parsed:
            for cand_fig, col in fig_cols:
                if not matching_figures(f, [cand_fig]):
                    continue
                col_ds = dates_in(col) if col else []
                if local_dates and col_ds and not any(matching_dates(ld, col_ds) for ld in local_dates):
                    continue
                hit_ok = True
                matched_col_dates.extend(col_ds)
                break
            if hit_ok:
                break
        if not hit_ok:
            missing.append(f)

    quote_dates = [d for q, _, _ in parsed for d in dates_in(q)]
    if not claim.figures:
        for _, ctx, _ in parsed:
            if ctx and ctx.columns:
                matched_col_dates.extend(d for col in ctx.columns for d in dates_in(col))
    all_dates = quote_dates + matched_col_dates
    others = sum(not matching_dates(d, all_dates) for d in claim.dates)
    others += sum(
        not any(match_quote(q, s) in ("exact", "close") for s, _, _ in parsed) for q in claim.quotes
    )
    return missing, others


def _scale_inputs(inputs, scaled_vals: dict[str, Decimal], scaled_inputs: dict[str, Figure]) -> None:
    for k, v in inputs.items():
        if v.kind == "percent":
            sv = v.value / Decimal(100)
            scaled_vals[k] = sv
            scaled_inputs[k] = replace(v, value=sv, kind="amount", has_unit=False, step=v.step / Decimal(100))
        elif v.kind == "bps":
            sv = v.value / Decimal(10_000)
            scaled_vals[k] = sv
            scaled_inputs[k] = replace(
                v, value=sv, kind="amount", has_unit=False, step=v.step / Decimal(10_000)
            )
        else:
            scaled_vals[k] = v.value
            scaled_inputs[k] = v


def recheck(claim: Claim, proposed: dict[str, Any], locate) -> Finding:
    """Turn an agent's answer about one claim into a verdict, trusting only what can be confirmed.

    ``locate(server, object_ref, page, quote)`` returns an ``EvidenceRef`` if a source that was really read contains
    the quote, else ``None``.
    """
    from session_svc.claims.arithmetic import BadFormula, evaluate

    said = proposed.get("verdict")
    reason = " ".join(str(proposed.get("reason") or "").split())[:300]
    ctx_fn = getattr(locate, "context_for", None)
    refs: list[EvidenceRef] = []
    ref_ctxs: list[tuple[str, TableRowContext | None]] = []
    for s in (proposed.get("sources") or [])[:8]:
        ref = locate(s.get("server"), s.get("object_ref"), s.get("page"), s.get("quote"))
        if ref:
            refs.append(ref)
            ref_ctxs.append((ref.quote, ctx_fn(ref) if ctx_fn else None))
    if said == "not_supported":
        return Finding("unsupported", "agent", dedupe(refs), note=reason or "The sources don't say this.")
    if said not in ("supported", "calculated", "partly_supported"):
        return Finding("unchecked", "agent", dedupe(refs), note=reason or "The checker couldn't tell.")

    missing, others = _covers(claim, ref_ctxs)
    worked: list[dict[str, Any]] = []
    calc_col_dates: list[DateMention] = []
    problem = ""
    for calc in (proposed.get("calculations") or [])[:12]:
        inputs, shown, used, used_ctxs = {}, [], [], []
        this_col_dates: list[DateMention] = []
        for i in (calc.get("inputs") or [])[:20]:
            ref = locate(i.get("server"), i.get("object_ref"), i.get("page"), i.get("quote"))
            value = figures_in(str(i.get("value") or ""))
            row_ctx = ctx_fn(ref) if (ref and ctx_fn) else None
            fig_cols = _quote_figures_and_cols(ref.quote, row_ctx) if ref else []
            matched_pair = (
                next(((cf, col) for cf, col in fig_cols if matching_figures(value[0], [cf])), None)
                if (ref and len(value) == 1)
                else None
            )
            if not ref or len(value) != 1 or matched_pair is None:
                problem = "An input to this calculation isn't in its source."
                break
            if matched_pair[1]:
                this_col_dates.extend(dates_in(matched_pair[1]))
            name = str(i.get("name") or "")
            inputs[name] = value[0]
            shown.append(
                {"name": name, "value": str(i["value"])[:60], "evidence": ref.model_dump(exclude_none=True)}
            )
            used.append(ref)
            used_ctxs.append(row_ctx)
        else:
            expr = str(calc.get("expression") or calc.get("formula") or "")
            raw_vals: dict[str, Decimal] = {k: v.value for k, v in inputs.items()}
            scaled_vals: dict[str, Decimal] = {}
            scaled_inputs: dict[str, Figure] = {}
            _scale_inputs(inputs, scaled_vals, scaled_inputs)
            try:
                etree = ast.parse(expr.strip(), mode="eval").body
                pct_exp, dim_valid, has_pct, has_explicit_scale = _analyze_pct_dimensions(etree, inputs)
                has_mul_div = any(
                    isinstance(n, ast.BinOp) and isinstance(n.op, (ast.Mult, ast.Div, ast.Pow))
                    for n in ast.walk(etree)
                )
            except SyntaxError:
                pct_exp, dim_valid, has_pct, has_explicit_scale, has_mul_div = 0, True, False, False, False

            raw_result: Decimal | None = None
            scaled_result: Decimal | None = None
            bad_exc: BadFormula | None = None
            hits: list[Figure] = []
            matched_result: Decimal | None = None
            saw_dim_mismatch = False
            for f in missing:
                target_exp = 2 if f.kind == "percent" else (4 if f.kind == "bps" else 0)
                if not has_pct:
                    use_scaled = False
                    pct_scaled_flag = False
                elif dim_valid and (pct_exp == 0 or pct_exp == target_exp):
                    use_scaled = False
                    pct_scaled_flag = pct_exp == 0 and has_mul_div
                elif not has_explicit_scale:
                    use_scaled = True
                    pct_scaled_flag = True
                else:
                    saw_dim_mismatch = True
                    continue
                if use_scaled:
                    if scaled_result is None:
                        try:
                            scaled_result = evaluate(expr, scaled_vals)
                        except BadFormula as exc:
                            bad_exc = exc
                            break
                    res_val = scaled_result
                    ev_in = scaled_inputs
                else:
                    if raw_result is None:
                        try:
                            raw_result = evaluate(expr, raw_vals)
                        except BadFormula as exc:
                            bad_exc = exc
                            break
                    res_val = raw_result
                    ev_in = inputs
                if _equals(
                    f,
                    res_val,
                    ev_in,
                    expr,
                    [r.quote for r in used],
                    used_ctxs,
                    percent_inputs_scaled=pct_scaled_flag,
                ):
                    hits.append(f)
                    if matched_result is None:
                        matched_result = res_val
            if bad_exc is not None:
                problem = f"The calculation couldn't be confirmed: {bad_exc}."
                continue
            if not hits:
                if saw_dim_mismatch and raw_result is None and scaled_result is None:
                    problem = "The calculation's percentage scaling doesn't match its inputs."
                else:
                    shown_res = scaled_result if scaled_result is not None else raw_result
                    problem = (
                        f"The inputs give {_show(shown_res)}, not the figure in the answer."
                        if shown_res is not None
                        else "The calculation couldn't be confirmed."
                    )
                continue
            result = (
                matched_result
                if matched_result is not None
                else (scaled_result if scaled_result is not None else raw_result)
            )
            assert result is not None
            missing = [f for f in missing if f not in hits]
            refs.extend(used)
            ref_ctxs.extend((r.quote, c) for r, c in zip(used, used_ctxs, strict=True))
            calc_col_dates.extend(this_col_dates)
            worked.append(
                {"figure": hits[0].raw, "expression": expr[:300], "inputs": shown, "result": _show(result)}
            )
    if worked and others:
        _, others = _covers(claim, ref_ctxs, extra_col_dates=calc_col_dates)
    if claim.kind == "statement" and not claim.parts:
        if not refs:
            return Finding("unsupported", "agent", note="No passage behind this was found in the sources.")
        return Finding(
            "partial" if said == "partly_supported" else "supported", "agent", dedupe(refs), note=reason
        )
    if not missing and not others and said != "partly_supported":
        return Finding("calculated" if worked else "supported", "agent", dedupe(refs), worked, reason)
    if refs and (len(missing) + others < claim.parts or said == "partly_supported"):
        lacking = ", ".join(f.raw for f in missing[:3])
        note = (
            problem
            or (f"Not found in a source: {lacking}." if lacking else reason)
            or "Only part of this was found."
        )
        return Finding("partial", "agent", dedupe(refs), worked, note)
    return Finding(
        "unsupported",
        "agent",
        dedupe(refs),
        note=problem or "No passage behind this was found in the sources.",
    )
