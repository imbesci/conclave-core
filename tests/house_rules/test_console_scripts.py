from __future__ import annotations

import importlib
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_console_script_entrypoints_resolve():
    entrypoints: list[tuple[str, str]] = []
    for pyproject in sorted(ROOT.glob("*/*/pyproject.toml")):
        data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
        for name, target in data.get("project", {}).get("scripts", {}).items():
            entrypoints.append((name, target))
    assert entrypoints
    for name, target in entrypoints:
        module_name, _, attr = target.partition(":")
        module = importlib.import_module(module_name)
        assert callable(getattr(module, attr)), f"{name} -> {target}"
