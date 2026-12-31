from __future__ import annotations

from decimal import Decimal

_SANDBOX_SCALES = frozenset(
    Decimal(str(n))
    for n in (
        1,
        2,
        3,
        4,
        5,
        6,
        7,
        10,
        12,
        24,
        52,
        100,
        252,
        360,
        365,
        1_000,
        10_000,
        1_000_000,
        1_000_000_000,
        "0.01",
        "0.001",
        "0.0001",
        "0.000001",
        "0.000000001",
    )
)


_SANDBOX_RATE_SCALES = frozenset(Decimal(str(n)) for n in (1, 2, 3, 4, 12, 100, 360, 365, 10_000))
