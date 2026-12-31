"""The libraries a page can use. The edge has their code and puts it into the page (`page_libs` there), as nothing in a page
can load from the network. A page names one with its version, so the ones published before an upgrade keep what they had."""

from __future__ import annotations

import re

from fastapi import HTTPException

LIBRARIES = (
    "three@0.188.0", "pdfjs@6.5.438", "d3@7.9.2", "chart@4.6.4", "echarts@6.1.0", "react@19.3.1", "tailwind@4.3.5", "mermaid@13.0.0",
    "katex@0.19.6", "markdown@18.4.5", "papaparse@5.7.2", "xlsx@0.20.3", "dayjs@1.11.23", "sortable@1.15.7", "lucide@1.97.0",
)  # fmt: skip

_SCRIPT = re.compile(r"<script\b[^>]*?[\s\"']src\s*=\s*[\"']?([^\"'\s>]+)", re.IGNORECASE)


def check_scripts(html: str, *, libraries: bool) -> None:
    """Tell an agent now, rather than its reader later, that a script in the page won't load."""
    wrong = [
        src
        for src in _SCRIPT.findall(html)
        if not src.lower().startswith("data:")
        and not (libraries and src.removeprefix("conclave:") in LIBRARIES and src.startswith("conclave:"))
    ]
    if not wrong:
        return
    has = f" The libraries are {', '.join(f'conclave:{name}' for name in LIBRARIES)}." if libraries else ""
    raise HTTPException(
        422,
        f"Nothing in a page can load from elsewhere, so this script won't: {wrong[0][:200]}. Write it inline.{has}",
    )
