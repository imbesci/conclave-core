from __future__ import annotations

import builtins
from typing import Literal

_Taint = Literal["none", "data", "ratio", "factor", "factor_pow", "rate", "expr", "zero"]


_USABLE_TAINT = frozenset({"data", "ratio", "rate"})


_PY_BUILTINS = frozenset(dir(builtins))
