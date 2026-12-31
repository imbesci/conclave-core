from __future__ import annotations

from decimal import Decimal

from session_svc.claims.splitting import split_claims


def test_an_answer_splits_into_sentences_bullets_and_cells_with_their_places():
    answer = """## Northwind

Leverage rose to **4.1x** vs. 3.9x. It targets 3.5x by 2027, see Section 4.2 and the 10-K.

1. Headroom is 18%.
2. There are 3 risks.

| Item | Q4 2026 ($M) | Margin (%) |
|---|---:|---|
| Revenue | 344 | 16.7 |

```
x = 500
```
Management is confident [doc-review]. 😀 Cash was "well above the level the board asked for".
"""
    claims = split_claims(answer, ["doc-review"])
    assert [(c.kind, answer[c.start : c.end]) for c in claims] == [
        ("sentence", "Leverage rose to **4.1x** vs. 3.9x."),
        ("sentence", "It targets 3.5x by 2027, see Section 4.2 and the 10-K."),
        ("bullet", "Headroom is 18%."),
        ("cell", "344"),
        ("cell", "16.7"),
        ("statement", "Management is confident [doc-review]."),
        ("sentence", '😀 Cash was "well above the level the board asked for".'),
    ]
    assert [f.raw for f in claims[1].figures] == ["3.5x"] and claims[1].dates[0].year == 2027
    assert claims[3].context == "Revenue · Q4 2026 ($M)" and claims[3].figures[0].value == Decimal(
        344_000_000
    )
    assert claims[4].figures[0].kind == "percent"
    assert split_claims("Happy to help. Which company do you mean?") == []


def test_table_first_column_claims_are_not_skipped():
    texts = [
        c.text
        for c in split_claims(
            "| Metric Value | Description |\n|---|---|\n| $999M | FY2026 EBITDA |\n| 2035 | Revolver maturity |\n"
        )
    ]
    assert any("$999M" in t for t in texts) and any("2035" in t for t in texts)


def test_fenced_and_unclosed_blocks_cannot_hide_claims():
    fenced = "Summary table:\n```\nNorthwind leverage is 9.9x and EBITDA is $999M.\n```\n"
    assert len(split_claims(fenced)) == 1 and len(split_claims(fenced, include_fenced=True)) == 1
    assert len(split_claims("Summary:\n~~~\nNorthwind leverage is 9.9x.\nEBITDA is $999M.")) == 2
    plain_code = "```\nx = 500\n```\n"
    assert split_claims(plain_code) == [] and len(split_claims(plain_code, include_fenced=True)) == 1
