from __future__ import annotations


def _from_name(name: str) -> str:
    return name.replace("_", " ").strip().capitalize()
