from __future__ import annotations

import json
from typing import Any

from fastapi import HTTPException


def _canonical_args_by_tool(tool: str, args: dict[str, Any]) -> dict[str, Any]:
    if tool == "artifacts.revise":
        import hashlib as _hl

        out_ar: dict[str, Any] = {"artifact_id": str(args.get("artifact_id") or "")}
        for opt_k in ("title", "summary"):
            val = args.get(opt_k)
            if val is not None and val != "":
                out_ar[opt_k] = val
        if "content" in args and args["content"] is not None:
            raw_p = str(args["content"]).encode("utf-8")
            out_ar["content_sha256"] = "sha256:" + _hl.sha256(raw_p).hexdigest()
            out_ar["size_bytes"] = len(raw_p)
        elif "edits" in args and args["edits"] is not None:
            norm_edits = [
                {"find": str(e.get("find", "")), "replace": str(e.get("replace", ""))}
                for e in (args["edits"] if isinstance(args["edits"], list) else [])
                if isinstance(e, dict)
            ]
            raw_p = json.dumps(norm_edits, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
                "utf-8"
            )
            out_ar["content_sha256"] = "sha256:" + _hl.sha256(raw_p).hexdigest()
            out_ar["size_bytes"] = len(raw_p)
        else:
            if args.get("content_sha256"):
                out_ar["content_sha256"] = str(args["content_sha256"])
            if args.get("size_bytes") is not None:
                out_ar["size_bytes"] = int(args["size_bytes"])
        return out_ar
    if tool == "diagrams.list":
        q_val = args.get("q") if args.get("q") is not None else args.get("query")
        return {"q": str(q_val).strip()} if (isinstance(q_val, str) and q_val.strip()) else {}
    if tool in ("workflow_state.get", "workflow_state.set", "workflow_state.delete"):
        out_ws = {k: v for k, v in args.items() if k != "state_key"}
        if "key" not in out_ws and "state_key" in args:
            out_ws["key"] = args["state_key"]
        return out_ws
    if tool == "events.emit":
        return {
            "event_type": str(args.get("event_type") or ""),
            "subject_ref": str(args.get("subject_ref") or ""),
            "payload": args.get("payload") if isinstance(args.get("payload"), dict) else {},
            "idempotency_key": str(args.get("idempotency_key") or ""),
        }
    if tool == "monitors.create":
        out_mc = {k: v for k, v in args.items() if k != "call_id"}
        if out_mc.get("schedule") is None and out_mc.get("on_changes") is None:
            out_mc["schedule"] = {"every": "weekday"}
            out_mc["on_changes"] = ["files", "documents", "data"]
        return out_mc
    _default_qints = {
        "digest.feedback": ("limit", 1, 50, 30),
        "artifacts.list": ("limit", 1, 100, 50),
        "monitors.list_all": ("limit", 1, 100, 50),
        "workflows.runs": ("limit", 1, 50, 20),
        "memory.list": ("limit", 1, 100, 50),
        "admin.runs_list": ("limit", 1, 100, 50),
        "admin.model_quality": ("days", 1, 90, 30),
    }
    if tool in _default_qints:
        qk, lo, hi, df = _default_qints[tool]
        out_qi = dict(args)
        raw_v = out_qi.get(qk)
        if raw_v is None or raw_v == "":
            out_qi[qk] = df
        else:
            try:
                out_qi[qk] = max(lo, min(hi, int(raw_v)))
            except (TypeError, ValueError):
                pass
        return out_qi
    from session_svc.platform_tools.making.makers import MAKERS
    from session_svc.platform_tools.making.proposing import canonical

    if tool in MAKERS:
        try:
            return canonical(tool, args)
        except HTTPException:
            pass
    return dict(args)


def _canonical_platform_args(tool: str, args: dict[str, Any]) -> dict[str, Any]:
    if tool == "artifacts.create":
        import hashlib as _hl

        out_ac: dict[str, Any] = {
            "render_mode": args.get("render_mode"),
            "title": str(args.get("title") or ""),
        }
        for opt_k in ("name", "series_id", "parent_artifact_id", "summary"):
            val = args.get(opt_k)
            if val is not None and val != "":
                out_ac[opt_k] = val
        if "content" in args and args["content"] is not None:
            raw_c = str(args["content"]).encode("utf-8")
            out_ac["content_sha256"] = "sha256:" + _hl.sha256(raw_c).hexdigest()
            out_ac["size_bytes"] = len(raw_c)
        else:
            if args.get("content_sha256"):
                out_ac["content_sha256"] = str(args["content_sha256"])
            if args.get("size_bytes") is not None:
                out_ac["size_bytes"] = int(args["size_bytes"])
        return out_ac
    return _canonical_args_by_tool(tool, args)


def canonical_tool_args(tool: str, args: dict[str, Any]) -> dict[str, Any]:
    """Normalize tool args so client-side beforeTool gate and server-side MCP gate produce identical digests."""
    if tool == "actions.email_send":
        raw_to = args.get("to")
        to = sorted({str(r) for r in raw_to}) if isinstance(raw_to, list) else []
        raw_att = args.get("attachments")
        att = sorted({str(a).strip() for a in raw_att if str(a).strip()}) if isinstance(raw_att, list) else []
        return {
            "to": to,
            "subject": str(args.get("subject", "")),
            "body": str(args.get("body", "")),
            **({"attachments": att} if att else {}),
        }
    if tool == "actions.teams_send":
        out_t: dict[str, Any] = {
            "target": str(args.get("target", "")).strip(),
            "message": str(args.get("message", "")),
        }
        if args.get("binding_id"):
            out_t["binding_id"] = str(args["binding_id"]).strip()
        return out_t
    if tool == "crm.create_note":
        raw_groups = args.get("groups")
        groups = (
            sorted({str(g).strip() for g in raw_groups if isinstance(g, str) and g.strip()})
            if isinstance(raw_groups, list)
            else []
        )
        raw_acl = args.get("acl")
        acl = (
            sorted({str(u).strip() for u in raw_acl if isinstance(u, str) and u.strip()})
            if isinstance(raw_acl, list)
            else []
        )
        date_val = str(args.get("date") or "").strip()
        return {
            "client": str(args.get("client") or "").strip(),
            "title": str(args.get("title") or "").strip(),
            "body": str(args.get("body") or "").strip(),
            **({"groups": groups} if groups else {}),
            **({"acl": acl} if acl else {}),
            **({"date": date_val} if date_val else {}),
        }
    if tool == "docs.publish":
        raw_groups = args.get("label_groups")
        groups = (
            sorted({str(g).strip() for g in raw_groups if isinstance(g, str) and g.strip()})
            if isinstance(raw_groups, list)
            else []
        )
        aud = str(args.get("audience") or "").strip().lower()
        return {
            "title": str(args.get("title") or "").strip()[:240],
            "body": str(args.get("body") or "").strip(),
            "source": str(args.get("source") or "conclave").strip()[:120] or "conclave",
            **({"label_groups": groups} if groups else {}),
            **({"audience": aud} if aud else {}),
        }
    return _canonical_platform_args(tool, args)
