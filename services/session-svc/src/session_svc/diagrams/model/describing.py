from __future__ import annotations

import json
from typing import Any


def summarize_semantic(doc: dict[str, Any]) -> dict[str, Any]:
    """Produce a compact, LLM-friendly semantic summary of an Excalidraw diagram."""
    elements = [e for e in (doc.get("elements") or []) if isinstance(e, dict) and not e.get("isDeleted")]
    text_by_container: dict[str, str] = {}
    for e in elements:
        if e.get("type") == "text" and e.get("containerId"):
            cid = str(e["containerId"])
            existing = text_by_container.get(cid, "")
            txt = str(e.get("text") or "").strip()
            text_by_container[cid] = f"{existing}\n{txt}".strip() if existing else txt

    frames: list[dict[str, Any]] = []
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    other_count = 0

    for e in elements:
        etype = e.get("type")
        if etype == "text" and e.get("containerId"):
            continue
        if etype == "frame":
            frames.append(
                {
                    "id": e["id"],
                    "name": e.get("name") or e["id"],
                    "x": round(float(e.get("x", 0.0)), 1),
                    "y": round(float(e.get("y", 0.0)), 1),
                    "width": round(float(e.get("width", 0.0)), 1),
                    "height": round(float(e.get("height", 0.0)), 1),
                }
            )
        elif etype in ("rectangle", "ellipse", "diamond", "text"):
            label = (
                str(e.get("text") or "").strip() if etype == "text" else text_by_container.get(e["id"], "")
            )
            entry: dict[str, Any] = {
                "id": e["id"],
                "type": etype,
                "label": label,
                "x": round(float(e.get("x", 0.0)), 1),
                "y": round(float(e.get("y", 0.0)), 1),
                "width": round(float(e.get("width", 0.0)), 1),
                "height": round(float(e.get("height", 0.0)), 1),
            }
            if e.get("backgroundColor") and e.get("backgroundColor") != "transparent":
                entry["backgroundColor"] = e["backgroundColor"]
            if e.get("strokeColor"):
                entry["strokeColor"] = e["strokeColor"]
            if e.get("frameId"):
                entry["frameId"] = e["frameId"]
            nodes.append(entry)
        elif etype == "arrow":
            sb = e.get("startBinding") or {}
            eb = e.get("endBinding") or {}
            edge: dict[str, Any] = {
                "id": e["id"],
                "from": sb.get("elementId") if isinstance(sb, dict) else None,
                "to": eb.get("elementId") if isinstance(eb, dict) else None,
            }
            lbl = text_by_container.get(e["id"], "")
            if lbl:
                edge["label"] = lbl
            edges.append(edge)
        else:
            other_count += 1

    return {
        "frames": frames,
        "nodes": nodes,
        "edges": edges,
        "node_count": len(nodes),
        "edge_count": len(edges),
        "frame_count": len(frames),
        "other_elements_count": other_count,
        "element_count": len(elements),
    }


def build_preview(doc: dict[str, Any], *, max_items: int = 80) -> list[dict[str, Any]]:
    """Build a compact schematic preview stored in `meta.preview` so feed cards render thumbnails without `inline_content` (fixes L5)."""
    out: list[dict[str, Any]] = []
    for el in doc.get("elements") or []:
        if not isinstance(el, dict) or el.get("isDeleted") or el.get("type") == "freedraw":
            continue
        item: dict[str, Any] = {
            "id": el["id"],
            "type": el["type"],
            "x": round(float(el.get("x", 0.0)), 1),
            "y": round(float(el.get("y", 0.0)), 1),
            "width": round(float(el.get("width", 0.0)), 1),
            "height": round(float(el.get("height", 0.0)), 1),
            "strokeColor": el.get("strokeColor", "#334155"),
            "backgroundColor": el.get("backgroundColor", "transparent"),
        }
        if el["type"] == "text":
            item["text"] = str(el.get("text") or "")[:120]
            item["fontSize"] = round(float(el.get("fontSize", 14.0)), 1)
            if el.get("containerId"):
                item["containerId"] = el["containerId"]
            if el.get("textAlign"):
                item["textAlign"] = el["textAlign"]
        elif el["type"] == "frame":
            item["name"] = str(el.get("name") or "")[:80]
        elif el["type"] in ("arrow", "line"):
            pts = el.get("points") or [[0.0, 0.0], [100.0, 0.0]]
            item["points"] = [[round(float(p[0]), 1), round(float(p[1]), 1)] for p in pts[:8]]
            if el["type"] == "arrow":
                item["endArrowhead"] = el.get("endArrowhead")
        out.append(item)
        if len(out) >= max_items:
            break
    return out


def describe_plain_text(doc: dict[str, Any]) -> str:
    """Human-readable plain text summary stored in `space_file_chunk` for full-text search and diffs."""
    sem = summarize_semantic(doc)
    lines: list[str] = []
    title = str(doc.get("title") or "Untitled diagram").strip()
    desc = str(doc.get("description") or "").strip()
    lines.append(title)
    if desc:
        lines.append(desc)

    label_by_id: dict[str, str] = {}
    if sem["frames"]:
        lines.append("")
        lines.append("Frames")
        for f in sem["frames"]:
            lines.append(f"- {f['name']} ({f['id']})")
    if sem["nodes"]:
        lines.append("")
        lines.append("Elements")
        for n in sem["nodes"]:
            lbl = n["label"] or n["id"]
            label_by_id[n["id"]] = lbl.replace("\n", " ")
            frame_note = f" [in {n['frameId']}]" if n.get("frameId") else ""
            lines.append(f"- {n['type']} ({n['id']}): {lbl.replace(chr(10), ' ')}{frame_note}")
    if sem["edges"]:
        lines.append("")
        lines.append("Connections")
        for e in sem["edges"]:
            src = label_by_id.get(str(e.get("from") or ""), str(e.get("from") or "?"))
            dst = label_by_id.get(str(e.get("to") or ""), str(e.get("to") or "?"))
            lbl = f" [{e['label']}]" if e.get("label") else ""
            lines.append(f"- {src} -> {dst}{lbl}")
    return "\n".join(lines).strip()


def dlp_scan_corpus(
    *,
    raw_input: Any = None,
    canonical_doc: dict[str, Any] | None = None,
    elements: list[dict[str, Any]] | None = None,
    extra: tuple[str, ...] = (),
) -> list[str]:
    """Build a comprehensive DLP scan corpus covering raw input, tombstones, canonical JSON, and split text (fixes H1)."""
    out: list[str] = [s for s in extra if s]
    el_texts: list[str] = []

    def _collect_strings(obj: Any, *, include_text_concat: bool = False) -> None:
        stack = [obj]
        while stack:
            cur = stack.pop()
            if isinstance(cur, str):
                if cur.strip():
                    out.append(cur)
            elif isinstance(cur, dict):
                if include_text_concat:
                    for k in ("text", "originalText", "name"):
                        v = cur.get(k)
                        if isinstance(v, str) and v:
                            el_texts.append(v)
                stack.extend(cur.values())
            elif isinstance(cur, list):
                stack.extend(cur)

    if raw_input is not None:
        _collect_strings(raw_input)
    if canonical_doc is not None:
        _collect_strings(canonical_doc, include_text_concat=True)
        out.append(json.dumps(canonical_doc, ensure_ascii=False, separators=(",", ":")))
    if elements is not None:
        _collect_strings(elements, include_text_concat=True)
        out.append(json.dumps(elements, ensure_ascii=False, separators=(",", ":")))
    if len(el_texts) > 1:
        out.append(" ".join(el_texts))
        out.append("".join(el_texts))
        short_frags: list[str] = []
        seen_frag: set[str] = set()
        for t in el_texts:
            s = t.strip()
            if s and len(s) <= 64 and s not in seen_frag:
                seen_frag.add(s)
                short_frags.append(s)
                if len(short_frags) >= 40:
                    break
        if len(short_frags) > 1:
            pairs: list[str] = []
            for i, a in enumerate(short_frags):
                for j, b in enumerate(short_frags):
                    if i != j:
                        pairs.append(a + b)
            out.append("\n".join(pairs))
    return out
