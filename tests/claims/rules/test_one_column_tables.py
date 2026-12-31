from __future__ import annotations

from session_svc.claims.splitting import split_claims


def test_a_one_column_table_takes_the_unit_in_its_heading():
    claims = split_claims("| Revenue ($m) |\n|---|\n| 15.2 |\n| 700 |")
    figures = [figure for claim in claims for figure in claim.figures]
    assert [(f.value, f.currency) for f in figures] == [(15_200_000, "USD"), (700_000_000, "USD")]
