from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class Graph:
    """The things an answer came from and led to, and how they are related."""

    nodes: list[dict[str, Any]] = field(default_factory=list)
    edges: list[dict[str, str]] = field(default_factory=list)
    labels: dict[int, dict[str, Any]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self._node_ids: set[str] = set()
        self._linked_once: set[tuple[str, str, str]] = set()

    def add_node(self, node_id: str, kind: str, title: str, **details: Any) -> str:
        if node_id not in self._node_ids:
            self._node_ids.add(node_id)
            self.nodes.append({"id": node_id, "kind": kind, "title": title, **details})
        return node_id

    def link(self, source: str, target: str, relation: str) -> None:
        self.edges.append({"from": source, "to": target, "relation": relation})

    def link_once(self, source: str, target: str, relation: str) -> None:
        if (source, target, relation) not in self._linked_once:
            self._linked_once.add((source, target, relation))
            self.link(source, target, relation)

    def load_labels(self, conn, label_ids: list[int]) -> None:
        if not label_ids:
            return
        rows = conn.execute(
            "select label_id, all_of, any_of, none_of from label where label_id = any(%s)",
            (label_ids,),
        ).fetchall()
        for row in rows:
            self.labels[row["label_id"]] = {key: row[key] for key in ("all_of", "any_of", "none_of")}
