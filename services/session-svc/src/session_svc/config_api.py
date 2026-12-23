"""Declarative configuration control plane:
- Scoped Admin RBAC (`platform_admin`, `division_admin`, `compliance_admin`) — zero god-mode.
- Versioned Platform Config & Emergency Kill-Switches (`actions_frozen`, `disabled_servers`, `disabled_tools`).
- Dynamic MCP Connector Registry (enabled, rollout scope, replay-safe tool declarations).
- Declarative Multi-Stage Approval Policy Engine + Policy Simulator + Runtime Tool Approval Gate.
- Division Management, Self-Serve Division Spaces & Admission Policy Dry-Run/Edit.
- Declarative Desk Playbooks & Scheduled Briefs.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
from pathlib import Path
from typing import Any, Literal
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from conclave_contracts import server_of_tool, tool_matches
from conclave_db import Database
from conclave_labels import Audience, permitted_label_ids
from conclave_policy import (
    authorize_join,
    authorize_tool,
    effective_label_mode,
    flow_allowed,
    groups_of,
    load_catalog,
    meets_admission,
)
from conclave_service import EdgeOrCoreCaller, ServiceCaller, ServiceIdentity, new_id, require_caller_roles
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from .compliance import expire_wall_crossings, has_active_wall_crossing
from .epochs import start_new_epoch

_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,48}$")
_DIVISION_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_]{1,48}$")
_SPACE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,60}$")
_TOOL_PATTERN_RE = re.compile(r"^[a-z0-9_-]+\.(\*|[a-z0-9_-]+)$")
_CRON_BOUNDS = ((0, 59), (0, 23), (1, 31), (1, 12), (0, 7))
_VALID_AGENT_ROLES = {"lead", "analyst", "researcher", "reviewer"}
_VALID_BARRIERS = {"public", "private"}
_NEVER_REPLAY_SAFE = {
    "sandbox.exec",
    "sandbox.python",
    "sandbox.write_file",
    "sandbox.export",
    "sandbox.snapshot",
    "sandbox.office_create",
    "sandbox.office_mutate",
    "sandbox.render_deliverable",
    "sandbox.release",
    "sandbox.load_data",
    "sandbox.acquire",
    "artifacts.create",
    "artifacts.revise",
}


def _is_internal_system_caller(identity: ServiceIdentity, actor: str) -> bool:
    """Allow actor='system' ONLY from internal core/seed callers — NEVER via edge-api."""
    if actor != "system":
        return False
    if identity.name in ("edge", "conclave-edge-api"):
        return False
    if identity.namespace is not None:
        return f"{identity.namespace}:{identity.name}" == "core:conclave-core"
    return True


def _validate_regex(pattern: str, field_name: str, *, max_len: int = 500) -> None:
    if len(pattern) > max_len:
        raise HTTPException(400, f"{field_name} exceeds maximum length ({max_len})")
    try:
        re.compile(pattern)
    except re.error as exc:
        raise HTTPException(400, f"invalid regex in {field_name}: {exc}") from exc


def _validate_arg_rules(arg_rules: dict[str, Any]) -> None:
    allowed_keys = {"min_recipients", "min_bytes", "external_domain", "subject_regex"}
    unknown = set(arg_rules.keys()) - allowed_keys
    if unknown:
        raise HTTPException(400, f"unsupported arg_rules keys: {sorted(unknown)}")
    for int_key in ("min_recipients", "min_bytes"):
        if int_key in arg_rules:
            v = arg_rules[int_key]
            if isinstance(v, bool) or not isinstance(v, int) or v < 0:
                raise HTTPException(400, f"arg_rules.{int_key} must be a non-negative integer")
    if "external_domain" in arg_rules:
        v = arg_rules["external_domain"]
        if not isinstance(v, (bool, str)):
            raise HTTPException(400, "arg_rules.external_domain must be a boolean or domain string")
    if "subject_regex" in arg_rules:
        v = arg_rules["subject_regex"]
        if not isinstance(v, str) or not v.strip():
            raise HTTPException(400, "arg_rules.subject_regex must be a non-empty string")
        _validate_regex(v, "arg_rules.subject_regex", max_len=200)


def _validate_cron_field(field: str, lo: int, hi: int) -> bool:
    if not field:
        return False
    for part in field.split(","):
        if not part:
            return False
        step_split = part.split("/")
        if len(step_split) > 2:
            return False
        base = step_split[0]
        if len(step_split) == 2:
            if not step_split[1].isdigit():
                return False
            step = int(step_split[1])
            if step < 1 or step > (hi - lo + 1):
                return False
        if base == "*":
            continue
        if "-" in base:
            bounds = base.split("-")
            if len(bounds) != 2 or not (bounds[0].isdigit() and bounds[1].isdigit()):
                return False
            a, b = int(bounds[0]), int(bounds[1])
            if a < lo or b > hi or a > b:
                return False
        else:
            if not base.isdigit():
                return False
            v = int(base)
            if v < lo or v > hi:
                return False
    return True


def _validate_cron(expr: str | None) -> None:
    if expr is None:
        return
    parts = expr.strip().split()
    if len(parts) != 5:
        raise HTTPException(400, "schedule_cron must be a valid 5-field cron expression")
    for field, (lo, hi) in zip(parts, _CRON_BOUNDS, strict=True):
        if not _validate_cron_field(field, lo, hi):
            raise HTTPException(400, "schedule_cron must be a valid 5-field cron expression")
    if parts[0] == "*" and parts[1] == "*":
        raise HTTPException(400, "schedule_cron cannot run every minute; specify a minute or step (e.g. */5)")


def _validate_timezone(tz: str) -> str:
    cleaned = tz.strip() or "America/New_York"
    try:
        ZoneInfo(cleaned)
    except ZoneInfoNotFoundError as exc:
        raise HTTPException(400, f"unknown timezone {cleaned!r}") from exc
    return cleaned


def can_view_playbook(conn, pb: dict, viewer: str) -> bool:
    person = conn.execute("select * from principal where principal_id = %s", (viewer,)).fetchone()
    if not person or not person.get("active", True):
        return False
    if has_role(conn, viewer, "platform_admin") or has_role(conn, viewer, "compliance_admin"):
        return True
    if pb["division_id"] and has_role(conn, viewer, "division_admin", pb["division_id"]):
        return True
    if pb["space_id"]:
        sp = conn.execute("select * from space where space_id = %s", (pb["space_id"],)).fetchone()
        if not sp:
            return False
        if conn.execute(
            "select 1 from space_member where space_id = %s and principal_id = %s", (pb["space_id"], viewer)
        ).fetchone():
            return True
        if sp["kind"] == "division":
            qualifies = meets_admission(groups_of(conn, viewer), sp["admission"])
            barriers = [
                r["barrier"]
                for r in conn.execute(
                    "select p.barrier from space_member m join principal p using (principal_id) where m.space_id = %s",
                    (sp["space_id"],),
                ).fetchall()
                if r["barrier"]
            ]
            crossed = has_active_wall_crossing(conn, viewer, sp["space_id"])
            if qualifies and authorize_join(person, sp, barriers, qualifies, has_wall_crossing=crossed).allowed:
                return True
        return False
    if pb["division_id"]:
        div = conn.execute(
            "select group_ids from division where division_id = %s", (pb["division_id"],)
        ).fetchone()
        if not div:
            return False
        return bool(set(div["group_ids"] or []) & groups_of(conn, viewer))
    return True  # firmwide playbook (no division or space restriction)


def _effective_policy_tools(tool: str, args: dict[str, Any]) -> list[str]:
    """Expand capability-equivalent sandbox tools so policies on `sandbox.export` or `sandbox.load_data`
    cannot be bypassed via Office creation/mutation/inspection tools (H2)."""
    tools = [tool]
    if tool in ("sandbox.office_create", "sandbox.office_mutate", "sandbox.render_deliverable") and args.get(
        "export_artifact", True
    ):
        tools.append("sandbox.export")
    if tool in ("sandbox.office_inspect", "sandbox.office_export_html", "sandbox.office_mutate") and args.get(
        "artifact_id"
    ):
        tools.append("sandbox.load_data")
    return tools


def check_tool_policy_allowed(
    conn,
    task: dict,
    space: dict | None,
    tool: str,
    *,
    check_scope: bool = True,
    args: dict[str, Any] | None = None,
) -> str | None:
    """Enforce live platform/division/connector kill-switches, requester active status, epoch, scope, and Cedar.

    Returns a denial reason string if blocked, or None if the tool call is permitted by static/live policy.
    """
    server = server_of_tool(tool)
    pc = latest_platform_config(conn)
    if pc.get("actions_frozen") and server == "actions":
        return "outbound actions are frozen by platform policy"
    if server in (pc.get("disabled_servers") or []):
        return f"server {server} is disabled by platform policy"
    eff_tools = _effective_policy_tools(tool, args or {})
    if any(
        tool_matches(p, t_name)
        for p in (pc.get("disabled_tools") or [])
        for t_name in eff_tools
    ):
        return f"{tool} is disabled by platform policy"

    requester = conn.execute(
        "select * from principal where principal_id = %s", (task["requested_by"],)
    ).fetchone()
    ep_row = conn.execute(
        "select end_reason from epoch where space_id = %s and epoch = %s",
        (task["space_id"], task["epoch"]),
    ).fetchone()
    if not requester or not requester.get("active", True):
        return "requester account is inactive"
    if ep_row and ep_row.get("end_reason") == "revocation":
        return "epoch ended by an entitlement change"
    if check_scope and not any(tool_matches(p, tool) for p in (task.get("scope") or [])):
        return f"{tool} is outside this agent's scope"
    if not authorize_tool(requester, tool):
        return f"{task['requested_by']} may not use {tool}"

    div_id = space.get("division_id") if space else None
    cc = conn.execute("select * from connector_config where server_id = %s", (server,)).fetchone()
    if cc:
        if not cc["enabled"]:
            return f"connector {server} is disabled"
        if cc["rollout_scope"] == "divisions" and div_id not in (cc["allowed_divisions"] or []):
            return f"connector {server} is not enabled for this division"
        if cc["rollout_scope"] == "spaces" and task["space_id"] not in (cc["allowed_spaces"] or []):
            return f"connector {server} is not enabled for this space"
    if check_scope and div_id:
        div = conn.execute("select enabled_tools from division where division_id = %s", (div_id,)).fetchone()
        if div and div["enabled_tools"] and not all(
            any(tool_matches(p, t_name) for p in div["enabled_tools"]) for t_name in eff_tools
        ):
            return f"{tool} is disabled for division {div_id}"
    return None


def _pattern_covered(candidate: str, allowed_patterns: list[str]) -> bool:
    if not allowed_patterns:
        return True
    for p in allowed_patterns:
        if p == candidate or (p.endswith(".*") and candidate.startswith(p[:-1])):
            return True
    return False


def canonical_tool_args(tool: str, args: dict[str, Any]) -> dict[str, Any]:
    """Normalize tool args so client-side beforeTool gate and server-side MCP gate produce identical digests."""
    if tool == "actions.email_send":
        raw_to = args.get("to")
        to = sorted({str(r) for r in raw_to}) if isinstance(raw_to, list) else []
        return {
            "to": to,
            "subject": str(args.get("subject", "")),
            "body": str(args.get("body", "")),
        }
    return dict(args)


# ---------------------------------------------------------------- role helpers


def principal_roles(conn, principal_id: str) -> list[dict]:
    rows = conn.execute(
        "select role, scope_id from principal_role where principal_id = %s order by role, scope_id",
        (principal_id,),
    ).fetchall()
    return [{"role": r["role"], "scope_id": r["scope_id"]} for r in rows]


def _require_active(conn, principal_id: str) -> dict:
    p = conn.execute("select * from principal where principal_id = %s", (principal_id,)).fetchone()
    if not p:
        raise HTTPException(404, f"unknown principal {principal_id}")
    if not p.get("active", True):
        raise HTTPException(403, "account is inactive")
    return p


def has_role(conn, principal_id: str, role: str, scope_id: str = "*") -> bool:
    p = conn.execute(
        "select active, is_compliance from principal where principal_id = %s", (principal_id,)
    ).fetchone()
    if not p or not p.get("active", True):
        return False
    if role == "compliance_admin" and p.get("is_compliance"):
        return True
    row = conn.execute(
        "select 1 from principal_role where principal_id = %s and role = %s and (scope_id = %s or scope_id = '*') limit 1",
        (principal_id, role, scope_id),
    ).fetchone()
    return row is not None


def _require_platform_admin(conn, principal_id: str) -> dict:
    p = _require_active(conn, principal_id)
    if not has_role(conn, principal_id, "platform_admin"):
        raise HTTPException(403, "platform_admin role required")
    return p


def _require_platform_or_compliance(conn, principal_id: str) -> dict:
    p = _require_active(conn, principal_id)
    if not (
        has_role(conn, principal_id, "platform_admin") or has_role(conn, principal_id, "compliance_admin")
    ):
        raise HTTPException(403, "platform_admin or compliance_admin role required")
    return p


def _require_division_admin(conn, principal_id: str, division_id: str) -> dict:
    p = _require_active(conn, principal_id)
    if not has_role(conn, principal_id, "division_admin", division_id):
        raise HTTPException(403, f"division_admin role for {division_id!r} required")
    return p


def latest_platform_config(conn) -> dict:
    row = conn.execute("select * from platform_config order by version desc limit 1").fetchone()
    if not row:
        return {
            "version": 0,
            "model_provider": "",
            "lead_model": "us.anthropic.claude-sonnet-4-5-20250929-v1:0",
            "specialist_model": "",
            "default_label_mode": "per_person",
            "max_task_runtime_seconds": 1800,
            "max_concurrent_tasks_per_room": 20,
            "actions_frozen": False,
            "disabled_servers": [],
            "disabled_tools": [],
            "export_deny_regex": "",
        }
    return row


_EPHEMERAL_DEV_SECRET_KEY: bytes | None = None
_AGENTS_WORKER_OR_CORE = require_caller_roles("agents:conclave-agents-worker", "core:conclave-core")
_SUPPORTED_SECRET_PROVIDERS = frozenset({"openrouter"})
_OPENROUTER_MODEL_ID_RE = re.compile(r"^[A-Za-z0-9._-]+/[A-Za-z0-9._:/+-]{1,180}$")


def _decode_aes256_key(raw_bytes: bytes, *, strict: bool) -> bytes:
    """Decode a 32-byte AES-256 key from raw bytes, base64, or hex.

    In k8s (strict=True) mode, rejects empty, corrupt, or <32-byte weak keys fail-closed (503) rather than
    hashing an empty/short string into a predictable key.
    """
    if len(raw_bytes) == 32:
        return raw_bytes
    stripped = raw_bytes.strip()
    if len(stripped) == 32:
        return stripped
    if not stripped:
        raise HTTPException(503, "configured secret encryption key is empty")
    try:
        text = stripped.decode("ascii")
    except UnicodeDecodeError as exc:
        if strict:
            raise HTTPException(
                503, "configured secret encryption key must be 32 raw bytes, base64-encoded 32 bytes, or 64 hex chars"
            ) from exc
        if len(stripped) >= 32:
            return hashlib.sha256(stripped).digest()
        raise HTTPException(503, "configured secret encryption key is too short") from exc
    # Try base64 first (e.g. `openssl rand -base64 32` -> 32 bytes)
    try:
        decoded = base64.b64decode(text, validate=True)
        if len(decoded) == 32:
            return decoded
        if len(decoded) > 32:
            return hashlib.sha256(decoded).digest()
    except ValueError:
        pass
    # Try hex (e.g. `openssl rand -hex 32` -> 64 hex chars -> 32 bytes)
    if len(text) >= 64 and len(text) % 2 == 0:
        try:
            hx = bytes.fromhex(text)
            if len(hx) == 32:
                return hx
            if len(hx) > 32:
                return hashlib.sha256(hx).digest()
        except ValueError:
            pass
    if len(stripped) >= 32:
        return hashlib.sha256(stripped).digest()
    raise HTTPException(
        503, "configured secret encryption key must provide at least 32 bytes of key material"
    )


def _secret_encryption_key() -> bytes:
    """Resolve 32-byte AES-256-GCM key for encrypted provider_secret rows (fails closed in k8s mode if unset/weak)."""
    global _EPHEMERAL_DEV_SECRET_KEY
    is_k8s = os.environ.get("CONCLAVE_SERVICE_AUTH", "static") == "k8s"
    env_key = os.environ.get("CONCLAVE_SECRET_ENC_KEY")
    if env_key is not None and env_key != "":
        # Use os.fsencode so non-UTF-8 raw-byte secrets round-trip via surrogateescape without UnicodeEncodeError (LOW-4).
        return _decode_aes256_key(os.fsencode(env_key), strict=is_k8s)
    for file_env in ("CONCLAVE_SECRET_ENC_KEY_FILE", "CONCLAVE_TEMPORAL_CODEC_KEY_FILE"):
        p_str = os.environ.get(file_env, "").strip()
        if not p_str:
            continue
        p = Path(p_str)
        if p.is_file():
            return _decode_aes256_key(p.read_bytes(), strict=is_k8s)
    if is_k8s:
        raise HTTPException(
            503, "CONCLAVE_SECRET_ENC_KEY or CONCLAVE_SECRET_ENC_KEY_FILE must be configured in k8s mode"
        )
    if _EPHEMERAL_DEV_SECRET_KEY is None:
        _EPHEMERAL_DEV_SECRET_KEY = os.urandom(32)
    return _EPHEMERAL_DEV_SECRET_KEY


def _encrypt_provider_secret(provider: str, secret: str) -> tuple[bytes, bytes]:
    nonce = os.urandom(12)
    ct = AESGCM(_secret_encryption_key()).encrypt(nonce, secret.encode("utf-8"), provider.encode("utf-8"))
    return ct, nonce


def _decrypt_provider_secret(provider: str, ciphertext: bytes, nonce: bytes) -> str:
    return AESGCM(_secret_encryption_key()).decrypt(
        bytes(nonce), bytes(ciphertext), provider.encode("utf-8")
    ).decode("utf-8")


def _mask_secret_hint(secret: str) -> str:
    s = secret.strip()
    if len(s) >= 14:
        return f"{s[:6]}…{s[-4:]}"
    if len(s) >= 6:
        return f"…{s[-4:]}"
    return "••••"


# ---------------------------------------------------------------- declarative approval policy evaluation


def _groups_touched_by_labels(conn, label_ids: list[int]) -> set[str]:
    if not label_ids:
        return set()
    rows = conn.execute(
        "select distinct gid from label cross join lateral unnest(all_of || any_of) as gid where label_id = any(%s)",
        (label_ids,),
    ).fetchall()
    return {r["gid"] for r in rows}


def _arg_rules_match(arg_rules: dict[str, Any], args: dict[str, Any]) -> bool:
    if not arg_rules:
        return True
    if "min_recipients" in arg_rules:
        to = args.get("to")
        count = len(to) if isinstance(to, list) else 0
        try:
            min_rec = int(arg_rules["min_recipients"])
        except (TypeError, ValueError):
            return True
        if count < min_rec:
            return False
    if "min_bytes" in arg_rules:
        try:
            raw_size = args.get("bytes")
            if raw_size is None:
                raw_size = args.get("size_bytes")
            size = int(raw_size) if raw_size is not None else len(str(args.get("body", "")).encode())
            min_b = int(arg_rules["min_bytes"])
        except (TypeError, ValueError):
            return True
        if size < min_b:
            return False
    if arg_rules.get("external_domain"):
        ext = arg_rules["external_domain"]
        to = args.get("to") or []
        if isinstance(ext, str):
            target = ext.lower().lstrip("@")
            if not any(isinstance(r, str) and r.lower().endswith("@" + target) for r in to):
                return False
        elif not any(isinstance(r, str) and "@" in r for r in to):
            return False
    if arg_rules.get("subject_regex"):
        subj = str(args.get("subject", ""))
        try:
            if not re.search(str(arg_rules["subject_regex"]), subj, re.IGNORECASE):
                return False
        except re.error:
            return True  # fail-closed on malformed stored regex
    return True


def evaluate_approval_policies(
    conn,
    *,
    space: dict,
    tool: str,
    label_ids: list[int],
    untrusted_data_read: bool,
    args: dict[str, Any],
) -> dict[str, Any]:
    """Evaluate all enabled approval_policy rules against a tool call (or simulation).

    Matching rules are combined monotonically (strictest union of stages): a division policy can add extra
    approval stages on top of a platform or compliance rule, never remove one.
    """
    policies = conn.execute(
        """
        select * from approval_policy
        where enabled = true
        order by case owner_tier when 'compliance' then 0 when 'platform' then 1 else 2 end, policy_id
        """
    ).fetchall()
    touched_groups = _groups_touched_by_labels(conn, label_ids)
    effective_tools = _effective_policy_tools(tool, args)
    matched: list[dict[str, Any]] = []
    combined_stages: list[dict[str, Any]] = []
    seen_stage_keys: set[tuple[str, str]] = set()

    for pol in policies:
        if not any(tool_matches(pol["tool_pattern"], t_name) for t_name in effective_tools):
            continue
        if pol["space_kind"] and pol["space_kind"] != space["kind"]:
            continue
        if pol["space_id"] and pol["space_id"] != space["space_id"]:
            continue
        if pol["division_id"] and pol["division_id"] != space.get("division_id"):
            continue
        if pol["require_when_untrusted_only"] and not untrusted_data_read:
            continue
        if pol["label_groups"] and not (set(pol["label_groups"]) & touched_groups):
            continue
        if not _arg_rules_match(pol["arg_rules"] or {}, args):
            continue

        matched.append({"policy_id": pol["policy_id"], "name": pol["name"], "owner_tier": pol["owner_tier"]})
        for st in pol["stages"] or []:
            role = str(st.get("role") or "requester")
            div = str(st.get("division_id") or pol["division_id"] or space.get("division_id") or "*")
            key = (role, div if role == "division_admin" else "*")
            if key not in seen_stage_keys:
                seen_stage_keys.add(key)
                combined_stages.append(
                    {"role": role, **({"division_id": div} if role == "division_admin" else {})}
                )

    return {
        "required": len(combined_stages) > 0,
        "matched_policies": matched,
        "stages": combined_stages,
        "touched_groups": sorted(touched_groups),
    }


def _args_digest(args: dict[str, Any]) -> str:
    return (
        "sha256:"
        + hashlib.sha256(
            json.dumps(args, sort_keys=True, default=str, separators=(",", ":")).encode()
        ).hexdigest()
    )


def ensure_approval_satisfies_stages(
    conn,
    row: dict,
    *,
    required_stages: list[dict[str, Any]],
    policy_id: str | None,
    summary_doc: dict[str, Any],
) -> dict:
    """Upgrade an existing pending or approved approval row if newly matched policies require additional stages.

    Prevents a stale 1-stage approval from being reused after reading restricted labels or activating a stricter
    multi-stage Compliance/Platform/Division policy (H4).
    """
    if row["status"] in ("declined", "cancelled") or not required_stages:
        return row
    cur_stages: list[dict[str, Any]] = list(row.get("stages") or [])
    if not cur_stages:
        cur_stages = [
            {
                "stage": 1,
                "role": "requester",
                "status": "approved" if row["status"] == "approved" else "pending",
                "decided_by": row["approver"] if row["status"] == "approved" else None,
                "decided_at": row["decided_at"].isoformat() if row.get("decided_at") else None,
            }
        ]

    existing_keys = {
        (
            str(s.get("role") or "requester"),
            str(s.get("division_id") or "*") if s.get("role") == "division_admin" else "*",
        )
        for s in cur_stages
    }
    added = False
    for st in required_stages:
        role = str(st.get("role") or "requester")
        div = str(st.get("division_id") or "*") if role == "division_admin" else "*"
        key = (role, div)
        if key not in existing_keys:
            existing_keys.add(key)
            cur_stages.append(
                {
                    "stage": len(cur_stages) + 1,
                    "role": role,
                    **({"division_id": div} if role == "division_admin" else {}),
                    "status": "pending",
                    "decided_by": None,
                    "decided_at": None,
                }
            )
            added = True

    if not added:
        return row

    first_pending = next(
        (i for i, s in enumerate(cur_stages) if s.get("status") != "approved"),
        len(cur_stages),
    )
    new_status = "pending" if first_pending < len(cur_stages) else "approved"
    merged_summary = {**dict(row.get("summary") or {}), **summary_doc, "stages": cur_stages}
    return conn.execute(
        """
        update approval
        set status = %s,
            stages = %s,
            current_stage = %s,
            decided_at = case when %s = 'pending' then null else decided_at end,
            policy_id = coalesce(%s, policy_id),
            summary = %s
        where approval_id = %s
        returning *
        """,
        (
            new_status,
            json.dumps(cur_stages),
            first_pending,
            new_status,
            policy_id,
            json.dumps(merged_summary, default=str),
            row["approval_id"],
        ),
    ).fetchone()


def can_decide_approval_stage(conn, approval: dict, principal_id: str) -> tuple[bool, str | None]:
    """Check whether ``principal_id`` may decide the current stage of ``approval`` (enforcing separation of duties)."""
    p = conn.execute(
        "select active, is_compliance from principal where principal_id = %s", (principal_id,)
    ).fetchone()
    if not p or not p.get("active", True):
        return False, "account is inactive"
    stages = approval.get("stages") or []
    idx = int(approval.get("current_stage") or 0)
    if not stages:
        # Legacy single-stage approval: requester only.
        if approval["approver"] != principal_id:
            return False, "only the person who asked can approve this"
        return True, None
    if idx >= len(stages):
        return False, "approval already finalized"
    stage = stages[idx]
    prior_deciders = {s.get("decided_by") for s in stages[:idx] if s.get("decided_by")}
    role = stage.get("role", "requester")
    if role == "requester":
        if approval["approver"] != principal_id:
            return False, "stage requires the task requester's approval"
        return True, None
    # Separation of duties for non-requester stages: cannot be a prior stage decider or the requester.
    if principal_id in prior_deciders or principal_id == approval["approver"]:
        return (
            False,
            "separation of duties: second-stage approver must differ from requester and prior approvers",
        )
    if role == "compliance":
        if not has_role(conn, principal_id, "compliance_admin"):
            return False, "stage requires Compliance officer authority"
        return True, None
    if role == "division_admin":
        div = str(stage.get("division_id") or "*")
        if not has_role(conn, principal_id, "division_admin", div):
            return False, f"stage requires division_admin authority for {div}"
        return True, None
    return False, f"unknown approval stage role {role!r}"


# ---------------------------------------------------------------- request schemas


class RoleGrantIn(BaseModel):
    principal_id: str
    role: Literal["platform_admin", "division_admin", "compliance_admin"]
    scope_id: str = "*"
    granted_by: str = "system"


class RoleRevokeIn(BaseModel):
    principal_id: str
    role: Literal["platform_admin", "division_admin", "compliance_admin"]
    scope_id: str = "*"
    revoked_by: str = "system"


class DivisionIn(BaseModel):
    division_id: str
    display_name: str
    group_ids: list[str] = Field(default_factory=list)
    enabled_tools: list[str] = Field(default_factory=list)
    label_mode: Literal["per_person", "strict"] = "per_person"
    token_budget_per_task: int = Field(default=200000, ge=1000, le=5000000)
    max_concurrent_tasks_per_room: int = Field(default=4, ge=1, le=50)
    allow_cross_division_rooms: bool = True
    actor: str = "system"


class DivisionPatchIn(BaseModel):
    actor: str
    display_name: str | None = None
    group_ids: list[str] | None = None
    enabled_tools: list[str] | None = None
    label_mode: Literal["per_person", "strict"] | None = None
    token_budget_per_task: int | None = Field(default=None, ge=1000, le=5000000)
    max_concurrent_tasks_per_room: int | None = Field(default=None, ge=1, le=50)
    allow_cross_division_rooms: bool | None = None


class PlatformConfigIn(BaseModel):
    actor: str
    reason: str = Field(min_length=3, max_length=500)
    model_provider: Literal["", "scripted", "bedrock", "openrouter"] | None = None
    lead_model: str | None = None
    specialist_model: str | None = None
    default_label_mode: Literal["per_person", "strict"] | None = None
    max_task_runtime_seconds: int | None = Field(default=None, ge=30, le=14400)
    max_concurrent_tasks_per_room: int | None = Field(default=None, ge=1, le=50)
    actions_frozen: bool | None = None
    disabled_servers: list[str] | None = None
    disabled_tools: list[str] | None = None
    export_deny_regex: str | None = None


class ProviderSecretIn(BaseModel):
    actor: str
    api_key: str = Field(min_length=8, max_length=512)
    reason: str = Field(default="Updated provider API key", min_length=3, max_length=500)


class ProviderSecretDeleteIn(BaseModel):
    actor: str
    reason: str = Field(default="Cleared provider API key", min_length=3, max_length=500)


class ConnectorIn(BaseModel):
    actor: str
    server_id: str
    display_name: str
    url: str = ""
    enabled: bool = True
    rollout_scope: Literal["global", "divisions", "spaces"] = "global"
    allowed_divisions: list[str] = Field(default_factory=list)
    allowed_spaces: list[str] = Field(default_factory=list)
    replay_safe_tools: list[str] = Field(default_factory=list)
    timeout_seconds: int = Field(default=30, ge=1, le=900)


class ApprovalStageSpec(BaseModel):
    role: Literal["requester", "division_admin", "compliance"]
    division_id: str | None = None


class ApprovalPolicyIn(BaseModel):
    actor: str
    policy_id: str | None = None
    name: str = Field(min_length=2, max_length=120)
    description: str = ""
    owner_tier: Literal["platform", "compliance", "division"] = "division"
    division_id: str | None = None
    space_kind: Literal["personal", "private", "division"] | None = None
    space_id: str | None = None
    tool_pattern: str = Field(min_length=3, max_length=120)
    require_when_untrusted_only: bool = False
    label_groups: list[str] = Field(default_factory=list)
    arg_rules: dict[str, Any] = Field(default_factory=dict)
    stages: list[ApprovalStageSpec] = Field(min_length=1, max_length=4)
    enabled: bool = True


class ApprovalPolicyToggleIn(BaseModel):
    actor: str
    enabled: bool


class SimulateApprovalIn(BaseModel):
    actor: str = Field(min_length=1)
    space_id: str
    tool: str
    label_ids: list[int] = Field(default_factory=list)
    untrusted_data_read: bool = True
    args: dict[str, Any] = Field(default_factory=dict)


class ToolGateCheckIn(BaseModel):
    task_id: str
    tool: str
    args: dict[str, Any] = Field(default_factory=dict)
    call_id: str | None = None


class DivisionSpaceIn(BaseModel):
    actor: str
    name: str = Field(min_length=1, max_length=120)
    admission: list[list[str]] = Field(min_length=1)
    barriers: list[str] | None = None
    label_mode: Literal["per_person", "strict"] | None = None
    space_id: str | None = None


class AdmissionEditIn(BaseModel):
    actor: str
    admission: list[list[str]] = Field(min_length=1)
    label_mode: Literal["per_person", "strict"] | None = None


class PlaybookIn(BaseModel):
    actor: str
    division_id: str | None = None
    space_id: str | None = None
    slug: str = Field(min_length=2, max_length=48)
    name: str = Field(min_length=2, max_length=120)
    description: str = ""
    prompt_template: str = Field(min_length=3, max_length=8000)
    role: str = "lead"
    steps: list[dict[str, Any]] = Field(default_factory=list)
    allowed_tools: list[str] = Field(default_factory=list)
    schedule_cron: str | None = None
    schedule_timezone: str = "America/New_York"
    schedule_enabled: bool = False
    diff_threshold_pct: float = Field(default=5.0, ge=0.0, le=100.0)


class PlaybookScheduleToggleIn(BaseModel):
    actor: str
    schedule_enabled: bool


# ---------------------------------------------------------------- router


def build_config_router(db: Database) -> APIRouter:
    router = APIRouter()

    # ------------------------------------------------------------ admin roles

    @router.post("/v1/roles")
    def grant_role(body: RoleGrantIn, caller: ServiceIdentity = EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            if not _is_internal_system_caller(caller, body.granted_by):
                _require_platform_or_compliance(conn, body.granted_by)
                if body.principal_id == body.granted_by:
                    raise HTTPException(403, "cannot grant admin roles to yourself")
                if body.role == "compliance_admin" and not has_role(
                    conn, body.granted_by, "compliance_admin"
                ):
                    raise HTTPException(403, "only compliance_admin may grant compliance_admin")
                if body.role == "platform_admin" and not has_role(
                    conn, body.granted_by, "platform_admin"
                ):
                    raise HTTPException(403, "only platform_admin may grant platform_admin")
            if body.role in ("platform_admin", "compliance_admin") and body.scope_id != "*":
                raise HTTPException(400, f"{body.role} scope_id must be '*'")
            if body.role == "division_admin":
                if body.scope_id == "*":
                    raise HTTPException(400, "division_admin requires an explicit division_id scope")
                if not conn.execute(
                    "select 1 from division where division_id = %s", (body.scope_id,)
                ).fetchone():
                    raise HTTPException(404, f"unknown division {body.scope_id!r}")
            # Global lock order (M3): lock spaces in ascending space_id order FIRST, then principal FOR NO KEY UPDATE!
            conn.execute(
                """select s.space_id from space s join space_member m using (space_id)
                   where m.principal_id = %s order by s.space_id for update of s""",
                (body.principal_id,),
            ).fetchall()
            target_p = conn.execute(
                "select principal_id, is_service, active from principal where principal_id = %s for no key update",
                (body.principal_id,),
            ).fetchone()
            if not target_p:
                raise HTTPException(404, "unknown principal")
            if target_p.get("is_service"):
                raise HTTPException(400, "service principals cannot hold admin roles")
            if not target_p.get("active", True):
                raise HTTPException(403, "cannot grant admin roles to an inactive principal")
            conn.execute(
                """insert into principal_role (principal_id, role, scope_id, granted_by) values (%s, %s, %s, %s)
                   on conflict (principal_id, role, scope_id) do nothing""",
                (body.principal_id, body.role, body.scope_id, body.granted_by),
            )
            if body.role == "compliance_admin":
                conn.execute(
                    "update principal set is_compliance = true where principal_id = %s", (body.principal_id,)
                )
        return {"ok": True}

    @router.delete("/v1/roles")
    def revoke_role(body: RoleRevokeIn, caller: ServiceIdentity = EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            if not _is_internal_system_caller(caller, body.revoked_by):
                _require_platform_or_compliance(conn, body.revoked_by)
                if body.role == "compliance_admin" and not has_role(
                    conn, body.revoked_by, "compliance_admin"
                ):
                    raise HTTPException(403, "only compliance_admin may revoke compliance_admin")
                if body.role == "platform_admin" and not has_role(
                    conn, body.revoked_by, "platform_admin"
                ):
                    raise HTTPException(403, "only platform_admin may revoke platform_admin")
            # Global lock order (M3): lock spaces in ascending space_id order FIRST, then principal FOR NO KEY UPDATE!
            conn.execute(
                """select s.space_id from space s join space_member m using (space_id)
                   where m.principal_id = %s order by s.space_id for update of s""",
                (body.principal_id,),
            ).fetchall()
            conn.execute(
                "select 1 from principal where principal_id = %s for no key update",
                (body.principal_id,),
            ).fetchone()
            conn.execute(
                "delete from principal_role where principal_id = %s and role = %s and scope_id = %s",
                (body.principal_id, body.role, body.scope_id),
            )
            # MEDIUM-4: Stamp entitlements_updated_at so replaying an older Entra JWT cannot re-grant the revoked role!
            conn.execute(
                "update principal set entitlements_updated_at = now() where principal_id = %s",
                (body.principal_id,),
            )
            if body.role == "compliance_admin":
                still = conn.execute(
                    "select 1 from principal_role where principal_id = %s and role = 'compliance_admin' limit 1",
                    (body.principal_id,),
                ).fetchone()
                if not still:
                    conn.execute(
                        "update principal set is_compliance = false where principal_id = %s",
                        (body.principal_id,),
                    )
        return {"ok": True}

    @router.get("/v1/roles/{principal_id}")
    def get_roles(principal_id: str, _=ServiceCaller) -> list[dict]:
        with db.tx() as conn:
            return principal_roles(conn, principal_id)

    # ------------------------------------------------------------ divisions

    @router.post("/v1/divisions")
    def upsert_division(body: DivisionIn, caller: ServiceIdentity = EdgeOrCoreCaller) -> dict:
        if body.division_id == "global" or not _DIVISION_ID_RE.fullmatch(body.division_id):
            raise HTTPException(
                400, "division_id must be lowercase letters, digits, or '_' and cannot be 'global'"
            )
        with db.tx() as conn:
            if not _is_internal_system_caller(caller, body.actor):
                _require_platform_or_compliance(conn, body.actor)
            row = conn.execute(
                """
                insert into division (
                  division_id, display_name, group_ids, enabled_tools, label_mode,
                  token_budget_per_task, max_concurrent_tasks_per_room, allow_cross_division_rooms
                )
                values (%s, %s, %s, %s, %s, %s, %s, %s)
                on conflict (division_id) do update
                  set display_name = excluded.display_name,
                      group_ids = excluded.group_ids,
                      enabled_tools = excluded.enabled_tools,
                      label_mode = excluded.label_mode,
                      token_budget_per_task = excluded.token_budget_per_task,
                      max_concurrent_tasks_per_room = excluded.max_concurrent_tasks_per_room,
                      allow_cross_division_rooms = excluded.allow_cross_division_rooms,
                      updated_at = now()
                returning *
                """,
                (
                    body.division_id,
                    body.display_name,
                    body.group_ids,
                    body.enabled_tools,
                    body.label_mode,
                    body.token_budget_per_task,
                    body.max_concurrent_tasks_per_room,
                    body.allow_cross_division_rooms,
                ),
            ).fetchone()
        return row

    @router.get("/v1/divisions")
    def list_divisions(viewer: str | None = None, _=ServiceCaller) -> list[dict]:
        with db.tx() as conn:
            all_divs = conn.execute("select * from division order by display_name").fetchall()
            if not viewer:
                return all_divs
            p = conn.execute("select active from principal where principal_id = %s", (viewer,)).fetchone()
            if not p or not p.get("active", True):
                return []
            if has_role(conn, viewer, "platform_admin") or has_role(conn, viewer, "compliance_admin"):
                return all_divs
            allowed = {
                r["scope_id"]
                for r in conn.execute(
                    "select scope_id from principal_role where principal_id = %s and role = 'division_admin'",
                    (viewer,),
                ).fetchall()
            }
            return [d for d in all_divs if d["division_id"] in allowed or "*" in allowed]

    @router.patch("/v1/divisions/{division_id}")
    def patch_division(division_id: str, body: DivisionPatchIn, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            _require_active(conn, body.actor)
            is_plat = has_role(conn, body.actor, "platform_admin")
            is_comp = has_role(conn, body.actor, "compliance_admin")
            is_div = has_role(conn, body.actor, "division_admin", division_id)
            if not (is_plat or is_comp or is_div):
                raise HTTPException(403, f"admin authority for division {division_id!r} required")
            # Only platform/compliance admins may change which IdP groups a division owns.
            if body.group_ids is not None and not (is_plat or is_comp):
                raise HTTPException(
                    403, "only platform or compliance admins may change a division's group list"
                )
            cur = conn.execute(
                "select * from division where division_id = %s for update", (division_id,)
            ).fetchone()
            if not cur:
                raise HTTPException(404, "unknown division")
            pc = latest_platform_config(conn)
            # Monotonic security ceilings for division_admin: can narrow, never widen above platform/current ceiling.
            if not (is_plat or is_comp):
                if body.enabled_tools is not None:
                    cur_tools = list(cur["enabled_tools"] or [])
                    if cur_tools and not body.enabled_tools:
                        raise HTTPException(
                            403, "division_admin cannot clear an existing division tool ceiling"
                        )
                    if cur_tools and any(not _pattern_covered(t, cur_tools) for t in body.enabled_tools):
                        raise HTTPException(
                            403, "only platform or compliance admins may widen a division's enabled_tools"
                        )
                if (
                    body.token_budget_per_task is not None
                    and body.token_budget_per_task > cur["token_budget_per_task"]
                ):
                    raise HTTPException(
                        403, "only platform or compliance admins may raise token_budget_per_task"
                    )
                if bool(body.allow_cross_division_rooms) and not cur["allow_cross_division_rooms"]:
                    raise HTTPException(
                        403, "only platform or compliance admins may enable allow_cross_division_rooms"
                    )
            if body.label_mode == "per_person" and cur["label_mode"] == "strict":
                if not is_comp:
                    raise HTTPException(403, "only compliance_admin may relax label_mode from strict")
                if pc["default_label_mode"] == "strict":
                    raise HTTPException(
                        403, "cannot relax division label_mode while platform default_label_mode is strict"
                    )
            max_conc = (
                body.max_concurrent_tasks_per_room
                if body.max_concurrent_tasks_per_room is not None
                else cur["max_concurrent_tasks_per_room"]
            )
            # Ceiling enforcement: division concurrency cannot exceed platform ceiling.
            if max_conc > pc["max_concurrent_tasks_per_room"]:
                raise HTTPException(
                    400,
                    f"exceeds platform ceiling of {pc['max_concurrent_tasks_per_room']} concurrent tasks per room",
                )
            new_mode = body.label_mode or cur["label_mode"]
            mode_changed = new_mode != cur["label_mode"]
            row = conn.execute(
                """
                update division
                set display_name = %s, group_ids = %s, enabled_tools = %s, label_mode = %s,
                    token_budget_per_task = %s, max_concurrent_tasks_per_room = %s,
                    allow_cross_division_rooms = %s, updated_at = now()
                where division_id = %s returning *
                """,
                (
                    body.display_name or cur["display_name"],
                    body.group_ids if body.group_ids is not None else cur["group_ids"],
                    body.enabled_tools if body.enabled_tools is not None else cur["enabled_tools"],
                    new_mode,
                    body.token_budget_per_task
                    if body.token_budget_per_task is not None
                    else cur["token_budget_per_task"],
                    max_conc,
                    body.allow_cross_division_rooms
                    if body.allow_cross_division_rooms is not None
                    else cur["allow_cross_division_rooms"],
                    division_id,
                ),
            ).fetchone()
            # If label_mode changed, rotate all division spaces affected by it.
            if mode_changed:
                reason = "revocation" if new_mode == "strict" else "policy_changed"
                spaces = conn.execute(
                    "select * from space where division_id = %s order by space_id for update",
                    (division_id,),
                ).fetchall()
                for sp in spaces:
                    if new_mode == "strict" or sp.get("label_mode") is None:
                        start_new_epoch(conn, sp, reason)
        return row

    # ------------------------------------------------------------ platform config & runtime snapshot

    @router.get("/v1/config/platform")
    def get_platform_config(_=ServiceCaller) -> dict:
        with db.tx() as conn:
            return latest_platform_config(conn)

    @router.get("/v1/config/platform/history")
    def platform_config_history(limit: int = 20, _=EdgeOrCoreCaller) -> list[dict]:
        return db.all("select * from platform_config order by version desc limit %s", max(1, min(limit, 100)))

    @router.post("/v1/config/platform")
    def update_platform_config(body: PlatformConfigIn, _=EdgeOrCoreCaller) -> dict:
        if body.export_deny_regex:
            _validate_regex(body.export_deny_regex, "export_deny_regex", max_len=500)
        with db.tx() as conn:
            _require_active(conn, body.actor)
            # Emergency kill-switches (`actions_frozen`, `disabled_servers`, `disabled_tools`, `export_deny_regex`)
            # may be tripped by platform_admin OR compliance_admin; model/runtime settings require platform_admin.
            is_plat = has_role(conn, body.actor, "platform_admin")
            is_comp = has_role(conn, body.actor, "compliance_admin")
            if not (is_plat or is_comp):
                raise HTTPException(403, "platform_admin or compliance_admin required")
            cur = latest_platform_config(conn)
            if not is_plat and any(
                x is not None
                for x in (
                    body.model_provider,
                    body.lead_model,
                    body.specialist_model,
                    body.max_task_runtime_seconds,
                    body.max_concurrent_tasks_per_room,
                )
            ):
                raise HTTPException(403, "platform_admin role required for model and runtime limits")
            if (
                body.default_label_mode == "per_person"
                and cur["default_label_mode"] == "strict"
                and not is_comp
            ):
                raise HTTPException(403, "only compliance_admin may relax platform default_label_mode")
            new_mode = (
                body.default_label_mode if body.default_label_mode is not None else cur["default_label_mode"]
            )
            eff_provider = (
                body.model_provider if body.model_provider is not None else cur.get("model_provider", "")
            )
            eff_lead = (body.lead_model if body.lead_model is not None else cur["lead_model"]).strip()
            eff_spec = (body.specialist_model if body.specialist_model is not None else cur["specialist_model"]).strip()
            # H5: Prevent silently carrying a Bedrock model ID (no '/') when switching to OpenRouter,
            # and reject malformed OpenRouter model IDs explicitly at save time.
            if eff_provider == "openrouter":
                if body.lead_model is None and eff_lead and not _OPENROUTER_MODEL_ID_RE.fullmatch(eff_lead):
                    eff_lead = ""
                if body.specialist_model is None and eff_spec and not _OPENROUTER_MODEL_ID_RE.fullmatch(eff_spec):
                    eff_spec = ""
                if eff_lead and not _OPENROUTER_MODEL_ID_RE.fullmatch(eff_lead):
                    raise HTTPException(
                        400,
                        f"invalid OpenRouter lead_model {eff_lead!r}: use 'provider/model' format (e.g. 'anthropic/claude-sonnet-4.5')",
                    )
                if eff_spec and not _OPENROUTER_MODEL_ID_RE.fullmatch(eff_spec):
                    raise HTTPException(
                        400,
                        f"invalid OpenRouter specialist_model {eff_spec!r}: use 'provider/model' format",
                    )
            row = conn.execute(
                """
                insert into platform_config (
                  model_provider, lead_model, specialist_model, default_label_mode, max_task_runtime_seconds,
                  max_concurrent_tasks_per_room, actions_frozen, disabled_servers, disabled_tools,
                  export_deny_regex, changed_by, reason
                )
                values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                returning *
                """,
                (
                    eff_provider,
                    eff_lead,
                    eff_spec,
                    new_mode,
                    body.max_task_runtime_seconds
                    if body.max_task_runtime_seconds is not None
                    else cur["max_task_runtime_seconds"],
                    body.max_concurrent_tasks_per_room
                    if body.max_concurrent_tasks_per_room is not None
                    else cur["max_concurrent_tasks_per_room"],
                    body.actions_frozen if body.actions_frozen is not None else cur["actions_frozen"],
                    body.disabled_servers if body.disabled_servers is not None else cur["disabled_servers"],
                    body.disabled_tools if body.disabled_tools is not None else cur["disabled_tools"],
                    body.export_deny_regex
                    if body.export_deny_regex is not None
                    else cur["export_deny_regex"],
                    body.actor,
                    body.reason,
                ),
            ).fetchone()
            # Tightening platform default_label_mode to strict immediately rotates all open epochs.
            if new_mode == "strict" and cur["default_label_mode"] != "strict":
                for sp in conn.execute("select * from space order by space_id for update").fetchall():
                    start_new_epoch(conn, sp, "revocation")
        return row

    @router.get("/v1/config/provider-secrets")
    def list_provider_secrets(actor: str, _=EdgeOrCoreCaller) -> dict:
        """Return masked status of configured LLM provider secrets (NEVER returns plaintext keys)."""
        with db.tx() as conn:
            _require_platform_admin(conn, actor)
            rows = {r["provider"]: r for r in conn.execute("select provider, key_hint, updated_by, updated_at from provider_secret").fetchall()}
        out: dict[str, Any] = {}
        for prov in sorted(_SUPPORTED_SECRET_PROVIDERS):
            row = rows.get(prov)
            env_key = os.environ.get("OPENROUTER_API_KEY", "").strip() if prov == "openrouter" else ""
            if row:
                out[prov] = {
                    "configured": True,
                    "source": "stored",
                    "hint": row["key_hint"],
                    "updated_by": row["updated_by"],
                    "updated_at": row["updated_at"],
                }
            elif env_key:
                out[prov] = {
                    "configured": True,
                    "source": "env",
                    "hint": _mask_secret_hint(env_key),
                    "updated_by": "environment",
                    "updated_at": None,
                }
            else:
                out[prov] = {"configured": False, "source": "none", "hint": "", "updated_by": None, "updated_at": None}
        return out

    @router.put("/v1/config/provider-secrets/{provider}")
    def put_provider_secret(provider: str, body: ProviderSecretIn, _=EdgeOrCoreCaller) -> dict:
        """Store an AES-256-GCM encrypted provider API key (write-only; never written to WORM audit blobs)."""
        if provider not in _SUPPORTED_SECRET_PROVIDERS:
            raise HTTPException(400, f"unsupported provider {provider!r}")
        cleaned = body.api_key.strip()
        if len(cleaned) < 8 or any(c.isspace() or ord(c) < 32 for c in cleaned):
            raise HTTPException(400, "API key must be at least 8 printable non-whitespace characters")
        ct, nonce = _encrypt_provider_secret(provider, cleaned)
        hint = _mask_secret_hint(cleaned)
        with db.tx() as conn:
            _require_platform_admin(conn, body.actor)
            row = conn.execute(
                """
                insert into provider_secret (provider, ciphertext, nonce, key_hint, updated_by, updated_at)
                values (%s, %s, %s, %s, %s, now())
                on conflict (provider) do update
                  set ciphertext = excluded.ciphertext, nonce = excluded.nonce,
                      key_hint = excluded.key_hint, updated_by = excluded.updated_by, updated_at = now()
                returning provider, key_hint, updated_by, updated_at
                """,
                (provider, ct, nonce, hint, body.actor),
            ).fetchone()
            conn.execute(
                """
                insert into audit_event (stream, record_id, op, record)
                values ('provider_secret', %s, 'upsert', %s)
                """,
                (
                    provider,
                    json.dumps({"provider": provider, "key_hint": hint, "actor": body.actor, "reason": body.reason}),
                ),
            )
        return {
            "provider": row["provider"],
            "configured": True,
            "source": "stored",
            "hint": row["key_hint"],
            "updated_by": row["updated_by"],
            "updated_at": row["updated_at"],
        }

    @router.delete("/v1/config/provider-secrets/{provider}")
    def delete_provider_secret(provider: str, actor: str, _=EdgeOrCoreCaller) -> dict:
        if provider not in _SUPPORTED_SECRET_PROVIDERS:
            raise HTTPException(400, f"unsupported provider {provider!r}")
        with db.tx() as conn:
            _require_platform_admin(conn, actor)
            conn.execute("delete from provider_secret where provider = %s", (provider,))
            conn.execute(
                """
                insert into audit_event (stream, record_id, op, record)
                values ('provider_secret', %s, 'delete', %s)
                """,
                (provider, json.dumps({"provider": provider, "actor": actor})),
            )
        return {"provider": provider, "configured": False, "source": "none", "hint": ""}

    @router.get("/v1/internal/provider-secrets/{provider}")
    def get_internal_provider_secret(provider: str, caller: ServiceIdentity = _AGENTS_WORKER_OR_CORE) -> dict:
        """Strictly internal secret fetch for conclave-agents-worker ONLY (never exposed to edge/data/sandbox)."""
        if caller.name in ("edge", "conclave-edge-api", "data", "sandbox", "conclave-sandbox-mcp"):
            raise HTTPException(403, f"service {caller.name!r} is not authorized to read provider secrets")
        if provider not in _SUPPORTED_SECRET_PROVIDERS:
            raise HTTPException(400, f"unsupported provider {provider!r}")
        with db.tx() as conn:
            row = conn.execute(
                "select ciphertext, nonce from provider_secret where provider = %s", (provider,)
            ).fetchone()
        if not row:
            return {"configured": False, "api_key": ""}
        try:
            key = _decrypt_provider_secret(provider, row["ciphertext"], row["nonce"])
        except Exception as exc:
            raise HTTPException(500, "stored provider secret could not be decrypted") from exc
        return {"configured": True, "api_key": key}

    @router.get("/v1/config/runtime")
    def runtime_config(_=ServiceCaller) -> dict:
        """Read-only runtime config snapshot consumed by conclave-agents, conclave-data, and conclave-sandbox (no secrets)."""
        with db.tx() as conn:
            pc = latest_platform_config(conn)
            connectors = conn.execute("select * from connector_config order by server_id").fetchall()
            replay_safe = sorted(
                {
                    t
                    for c in connectors
                    for t in (c["replay_safe_tools"] or [])
                    if not t.startswith("actions.") and t not in _NEVER_REPLAY_SAFE
                }
            )
            has_openrouter = (
                conn.execute("select 1 from provider_secret where provider = 'openrouter'").fetchone()
                is not None
            )
        return {
            "version": pc["version"],
            "model_provider": pc.get("model_provider", ""),
            "lead_model": pc["lead_model"],
            "specialist_model": pc["specialist_model"],
            "openrouter_secret_stored": has_openrouter,
            "max_task_runtime_seconds": pc["max_task_runtime_seconds"],
            "actions_frozen": pc["actions_frozen"],
            "disabled_servers": pc["disabled_servers"],
            "disabled_tools": pc["disabled_tools"],
            "export_deny_regex": pc["export_deny_regex"],
            "connectors": connectors,
            "replay_safe_tools": replay_safe,
        }

    # ------------------------------------------------------------ connector registry

    @router.get("/v1/connectors")
    def list_connectors(_=ServiceCaller) -> list[dict]:
        return db.all("select * from connector_config order by server_id")

    @router.post("/v1/connectors")
    def upsert_connector(body: ConnectorIn, caller: ServiceIdentity = EdgeOrCoreCaller) -> dict:
        # Never allow external action or mutating sandbox tools to be marked replay-safe.
        for t in body.replay_safe_tools:
            if t.startswith("actions.") or t in _NEVER_REPLAY_SAFE or body.server_id == "actions":
                raise HTTPException(400, f"tool {t!r} cannot be marked replay_safe")
        with db.tx() as conn:
            if not _is_internal_system_caller(caller, body.actor):
                _require_platform_admin(conn, body.actor)
            row = conn.execute(
                """
                insert into connector_config (
                  server_id, display_name, url, enabled, rollout_scope, allowed_divisions,
                  allowed_spaces, replay_safe_tools, timeout_seconds, updated_by
                )
                values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                on conflict (server_id) do update
                  set display_name = excluded.display_name, url = excluded.url, enabled = excluded.enabled,
                      rollout_scope = excluded.rollout_scope, allowed_divisions = excluded.allowed_divisions,
                      allowed_spaces = excluded.allowed_spaces, replay_safe_tools = excluded.replay_safe_tools,
                      timeout_seconds = excluded.timeout_seconds, updated_by = excluded.updated_by, updated_at = now()
                returning *
                """,
                (
                    body.server_id,
                    body.display_name,
                    body.url,
                    body.enabled,
                    body.rollout_scope,
                    body.allowed_divisions,
                    body.allowed_spaces,
                    body.replay_safe_tools,
                    body.timeout_seconds,
                    body.actor,
                ),
            ).fetchone()
        return row

    # ------------------------------------------------------------ declarative approval policies & simulator

    @router.get("/v1/approval-policies")
    def list_approval_policies(viewer: str | None = None, _=ServiceCaller) -> list[dict]:
        with db.tx() as conn:
            rows = conn.execute("select * from approval_policy order by owner_tier, name").fetchall()
            if not viewer:
                return rows
            p = conn.execute("select active from principal where principal_id = %s", (viewer,)).fetchone()
            if not p or not p.get("active", True):
                return []
            is_comp = has_role(conn, viewer, "compliance_admin")
            is_plat = has_role(conn, viewer, "platform_admin")
            if is_comp:
                return rows
            if is_plat:
                return [
                    {**r, "label_groups": []} if r["owner_tier"] == "compliance" else r
                    for r in rows
                ]
            my_divs = {
                r["scope_id"]
                for r in conn.execute(
                    "select scope_id from principal_role where principal_id = %s and role = 'division_admin'",
                    (viewer,),
                ).fetchall()
            }
            if not my_divs:
                return []
            my_div_spaces = {
                r["space_id"]
                for r in conn.execute(
                    "select space_id from space where division_id = any(%s)", (sorted(my_divs),)
                ).fetchall()
            }
            visible = []
            for r in rows:
                if r["owner_tier"] == "division":
                    if r["division_id"] in my_divs:
                        visible.append(r)
                else:
                    if r["division_id"] and r["division_id"] not in my_divs:
                        continue
                    if r["space_id"] and r["space_id"] not in my_div_spaces:
                        continue
                    visible.append({**r, "label_groups": []} if r["owner_tier"] == "compliance" else r)
            return visible

    @router.post("/v1/approval-policies")
    def upsert_approval_policy(body: ApprovalPolicyIn, caller: ServiceIdentity = EdgeOrCoreCaller) -> dict:
        if not _TOOL_PATTERN_RE.fullmatch(body.tool_pattern):
            raise HTTPException(400, "tool_pattern must be '<server>.<tool>' or '<server>.*'")
        _validate_arg_rules(body.arg_rules)
        with db.tx() as conn:
            internal = _is_internal_system_caller(caller, body.actor)
            if not internal:
                _require_active(conn, body.actor)
                if body.owner_tier == "compliance":
                    if not has_role(conn, body.actor, "compliance_admin"):
                        raise HTTPException(403, "compliance_admin role required")
                elif body.owner_tier == "platform":
                    _require_platform_admin(conn, body.actor)
                else:
                    if not body.division_id:
                        raise HTTPException(400, "division-tier approval policy requires division_id")
                    _require_division_admin(conn, body.actor, body.division_id)

            # Scope integrity checks: validate division_id, space_id, and stage division_ids.
            if body.division_id and not conn.execute(
                "select 1 from division where division_id = %s", (body.division_id,)
            ).fetchone():
                raise HTTPException(404, f"unknown division {body.division_id!r}")
            if body.space_id:
                sp = conn.execute(
                    "select space_id, kind, division_id from space where space_id = %s", (body.space_id,)
                ).fetchone()
                if not sp:
                    raise HTTPException(404, "unknown space")
                if body.owner_tier == "division" and (
                    sp["kind"] != "division" or sp.get("division_id") != body.division_id
                ):
                    raise HTTPException(404, "unknown space")
                if body.owner_tier == "platform" and sp["kind"] != "division":
                    raise HTTPException(404, "unknown space")
            for st in body.stages:
                if st.role == "division_admin":
                    if st.division_id is None and not body.division_id and body.space_kind != "division":
                        raise HTTPException(
                            400,
                            "division_admin approval stage requires division_id or space_kind='division'",
                        )
                    if body.owner_tier == "division" and st.division_id not in (None, body.division_id):
                        raise HTTPException(
                            403, "division policy stage cannot assign another division's admin"
                        )
                    if (
                        st.division_id
                        and st.division_id != "*"
                        and not conn.execute(
                            "select 1 from division where division_id = %s", (st.division_id,)
                        ).fetchone()
                    ):
                        raise HTTPException(404, f"unknown stage division {st.division_id!r}")

            pid = body.policy_id or new_id("apol")
            # Prevent cross-tier / cross-division overwrites when policy_id already exists!
            existing = conn.execute(
                "select * from approval_policy where policy_id = %s for update", (pid,)
            ).fetchone()
            if existing and not internal:
                if existing["owner_tier"] != body.owner_tier or existing["division_id"] != body.division_id:
                    raise HTTPException(403, "cannot overwrite an approval policy owned by another tier or division")
                if existing["owner_tier"] == "compliance" and not has_role(conn, body.actor, "compliance_admin"):
                    raise HTTPException(403, "compliance_admin role required")
                if existing["owner_tier"] == "platform" and not has_role(conn, body.actor, "platform_admin"):
                    raise HTTPException(403, "platform_admin role required")
                if existing["owner_tier"] == "division" and not has_role(
                    conn, body.actor, "division_admin", existing["division_id"] or "*"
                ):
                    raise HTTPException(403, "division_admin role for policy's division required")

            stages_json = json.dumps([s.model_dump(exclude_none=True) for s in body.stages])
            row = conn.execute(
                """
                insert into approval_policy (
                  policy_id, name, description, owner_tier, division_id, space_kind, space_id,
                  tool_pattern, require_when_untrusted_only, label_groups, arg_rules, stages, enabled, created_by
                )
                values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                on conflict (policy_id) do update
                  set name = excluded.name, description = excluded.description, space_kind = excluded.space_kind,
                      space_id = excluded.space_id, tool_pattern = excluded.tool_pattern,
                      require_when_untrusted_only = excluded.require_when_untrusted_only,
                      label_groups = excluded.label_groups, arg_rules = excluded.arg_rules,
                      stages = excluded.stages, enabled = excluded.enabled,
                      version = approval_policy.version + 1, updated_at = now()
                returning *
                """,
                (
                    pid,
                    body.name,
                    body.description,
                    body.owner_tier,
                    body.division_id,
                    body.space_kind,
                    body.space_id,
                    body.tool_pattern,
                    body.require_when_untrusted_only,
                    body.label_groups,
                    json.dumps(body.arg_rules),
                    stages_json,
                    body.enabled,
                    body.actor,
                ),
            ).fetchone()
        return row

    @router.patch("/v1/approval-policies/{policy_id}")
    def toggle_approval_policy(policy_id: str, body: ApprovalPolicyToggleIn, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            _require_active(conn, body.actor)
            pol = conn.execute(
                "select * from approval_policy where policy_id = %s for update", (policy_id,)
            ).fetchone()
            if not pol:
                raise HTTPException(404, "unknown approval policy")
            if pol["owner_tier"] == "compliance":
                if not has_role(conn, body.actor, "compliance_admin"):
                    raise HTTPException(403, "only compliance_admin may toggle a compliance policy")
            elif pol["owner_tier"] == "platform":
                _require_platform_admin(conn, body.actor)
            else:
                if not (
                    has_role(conn, body.actor, "division_admin", pol["division_id"] or "*")
                    or has_role(conn, body.actor, "compliance_admin")
                ):
                    raise HTTPException(403, "division_admin or compliance_admin required")
            return conn.execute(
                "update approval_policy set enabled = %s, version = version + 1, updated_at = now() where policy_id = %s returning *",
                (body.enabled, policy_id),
            ).fetchone()

    @router.post("/v1/policies/simulate-approval")
    def simulate_approval(body: SimulateApprovalIn, _=EdgeOrCoreCaller) -> dict:
        """Dry-run simulator: test which declarative approval policies & stages fire for a given call."""
        with db.tx() as conn:
            _require_active(conn, body.actor)
            is_comp = has_role(conn, body.actor, "compliance_admin")
            is_plat = has_role(conn, body.actor, "platform_admin")
            space = conn.execute("select * from space where space_id = %s", (body.space_id,)).fetchone()
            if not space:
                raise HTTPException(404, "unknown space")
            label_ids = list(body.label_ids)
            hide_groups = False
            if not is_comp:
                hide_groups = True
                if is_plat:
                    if space["kind"] != "division":
                        raise HTTPException(404, "unknown space")
                else:
                    div_id = space.get("division_id")
                    if not div_id or not has_role(conn, body.actor, "division_admin", div_id):
                        raise HTTPException(404, "unknown space")
                # Restrict simulated label_ids to this space's current epoch so non-compliance cannot probe arbitrary labels.
                ep = conn.execute(
                    "select permitted_label_ids from epoch where space_id = %s and epoch = %s",
                    (space["space_id"], space["current_epoch"]),
                ).fetchone()
                allowed_lids = set(ep["permitted_label_ids"]) if ep else set()
                label_ids = [lid for lid in label_ids if lid in allowed_lids]
            res = evaluate_approval_policies(
                conn,
                space=space,
                tool=body.tool,
                label_ids=label_ids,
                untrusted_data_read=body.untrusted_data_read,
                args=canonical_tool_args(body.tool, body.args),
            )
            if hide_groups:
                res.pop("touched_groups", None)
            return res

    @router.post("/v1/tasks/check-tool-approval")
    def check_tool_approval(body: ToolGateCheckIn, _=ServiceCaller) -> dict:
        """Runtime gate called before executing an MCP tool.

        Enforces live kill-switches, recipient flow checks (for actions.*), declarative approval policies,
        and per-call / content-bound digests so approvals cannot be replayed across different arguments or calls.
        """
        try:
            server = server_of_tool(body.tool)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        outbox: list[tuple[str, str, dict]] = []
        res_out: dict | None = None
        with db.tx() as conn:
            task = conn.execute("select * from task where task_id = %s", (body.task_id,)).fetchone()
            if not task:
                raise HTTPException(404, "unknown task")
            if task["status"] != "running":
                raise HTTPException(409, f"task is {task['status']}")
            space = conn.execute("select * from space where space_id = %s", (task["space_id"],)).fetchone()
            canon = canonical_tool_args(body.tool, body.args)
            blocked_reason = check_tool_policy_allowed(conn, task, space, body.tool, args=canon)
            if blocked_reason:
                return {"status": "blocked", "reason": blocked_reason}
            requester = conn.execute(
                "select * from principal where principal_id = %s", (task["requested_by"],)
            ).fetchone()

            reads = conn.execute(
                "select distinct label_id from read_log where root_task_id = %s order by label_id",
                (task["root_task_id"],),
            ).fetchall()
            label_ids = [r["label_id"] for r in reads]
            untrusted_row = conn.execute(
                """select exists (
                     select 1 from read_log
                     where root_task_id = %s
                       and (server not in ('memory', 'history') or coalesce((evidence->>'untrusted')::boolean, false) = true)
                   ) as u""",
                (task["root_task_id"],),
            ).fetchone()
            untrusted = bool(untrusted_row and untrusted_row["u"])

            # For outbound actions with recipients, run recipient existence + flow check BEFORE creating any approval!
            if server == "actions" and isinstance(canon.get("to"), list):
                recipients = canon["to"]
                if not recipients:
                    return {"status": "declined", "reason": "no recipients"}
                known = {
                    r["principal_id"]
                    for r in conn.execute(
                        "select principal_id from principal where principal_id = any(%s)", (recipients,)
                    ).fetchall()
                }
                unknown = sorted(set(recipients) - known)
                if unknown:
                    return {"status": "declined", "reason": f"unknown recipients: {', '.join(unknown)}"}
                if not flow_allowed(conn, label_ids, recipients):
                    return {
                        "status": "declined",
                        "reason": "This work includes information that can't go to all of these recipients.",
                    }

            ev = evaluate_approval_policies(
                conn,
                space=space,
                tool=body.tool,
                label_ids=label_ids,
                untrusted_data_read=untrusted,
                args=canon,
            )
            if not ev["required"]:
                return {"status": "ok", "matched_policies": []}
            if requester.get("is_service"):
                return {
                    "status": "blocked",
                    "reason": "scheduled service runs cannot request interactive approvals",
                }

            # Bind actions.* to canonical args (shared with actions-mcp outbox); bind other tools to call_id when given
            # so a second invocation of the same tool in the same task cannot replay an earlier approval.
            if server == "actions" or not body.call_id:
                digest = _args_digest(canon)
            else:
                digest = _args_digest({"call_id": body.call_id, "args": canon})
            root = conn.execute(
                "select requested_by from task where task_id = %s", (task["root_task_id"],)
            ).fetchone()
            approver = root["requested_by"]
            stages_init = [
                {
                    "stage": i + 1,
                    "role": st["role"],
                    **({"division_id": st["division_id"]} if st.get("division_id") else {}),
                    "status": "pending",
                    "decided_by": None,
                    "decided_at": None,
                }
                for i, st in enumerate(ev["stages"])
            ]
            # Compact card summary (never put full draft body on the room message — C1).
            compact_summary: dict[str, Any] = {
                "action": f"Run {body.tool}",
                "tool": body.tool,
                "matched_policies": [p["name"] for p in ev["matched_policies"]],
                "stages": stages_init,
                "integrity": "untrusted_data_read" if untrusted else "user_only",
            }
            if isinstance(canon.get("to"), list):
                compact_summary["to"] = canon["to"]
            if canon.get("subject"):
                compact_summary["subject"] = str(canon["subject"])[:200]
            if canon.get("path"):
                compact_summary["path"] = str(canon["path"])[:200]
            if canon.get("source"):
                compact_summary["source"] = str(canon["source"])[:200]
            if canon.get("output_path"):
                compact_summary["output_path"] = str(canon["output_path"])[:200]
            if canon.get("artifact_id"):
                compact_summary["artifact_id"] = str(canon["artifact_id"])[:120]
            if "export_artifact" in canon:
                compact_summary["export_artifact"] = bool(canon["export_artifact"])
            if canon.get("bytes") is not None:
                compact_summary["bytes"] = canon["bytes"]
            if canon.get("content_sha256"):
                compact_summary["content_sha256"] = str(canon["content_sha256"])[:80]
            if canon.get("body"):
                compact_summary["preview"] = str(canon["body"])[:280]
            full_summary = {**compact_summary, "args": canon}
            if canon.get("body"):
                full_summary["body"] = str(canon["body"])

            policy_id = ev["matched_policies"][0]["policy_id"]
            row = conn.execute(
                """
                insert into approval (approval_id, task_id, approver, tool, args_digest, summary, policy_id, stages, current_stage)
                values (%s, %s, %s, %s, %s, %s, %s, %s, 0)
                on conflict (task_id, tool, args_digest) do update set summary = approval.summary
                returning *
                """,
                (
                    new_id("apr"),
                    body.task_id,
                    approver,
                    body.tool,
                    digest,
                    json.dumps(full_summary, default=str),
                    policy_id,
                    json.dumps(stages_init),
                ),
            ).fetchone()
            row = ensure_approval_satisfies_stages(
                conn,
                row,
                required_stages=ev["stages"],
                policy_id=policy_id,
                summary_doc=full_summary,
            )
            if row["status"] == "pending":
                existing_msg = conn.execute(
                    "select message_id from message where task_id = %s and kind = 'approval' and body->>'approval_id' = %s",
                    (body.task_id, row["approval_id"]),
                ).fetchone()
                card_body = json.dumps(
                    {
                        "approval_id": row["approval_id"],
                        "approver": approver,
                        **compact_summary,
                        "stages": row["stages"],
                    }
                )
                if not existing_msg:
                    conn.execute(
                        """insert into message (message_id, space_id, epoch, author, kind, body, label_ids, task_id)
                           values (%s, %s, %s, 'system', 'approval', %s, %s, %s)""",
                        (
                            new_id("msg"),
                            task["space_id"],
                            task["epoch"],
                            card_body,
                            label_ids,
                            body.task_id,
                        ),
                    )
                else:
                    conn.execute(
                        "update message set body = %s where message_id = %s",
                        (card_body, existing_msg["message_id"]),
                    )
                from .bridge import dispatch_pending_bridge_deliveries, publish_approval_to_bridges

                publish_approval_to_bridges(
                    conn,
                    space=space,
                    epoch=task["epoch"],
                    approval=row,
                    task_label_ids=label_ids,
                    outbox=outbox,
                )
                res_out = {
                    "status": "approval_required",
                    "approval_id": row["approval_id"],
                    "approver": approver,
                    "stages": row["stages"],
                    "matched_policies": ev["matched_policies"],
                }
            else:
                res_out = {
                    "status": "approved" if row["status"] == "approved" else "declined",
                    "approval_id": row["approval_id"],
                    "stages": row["stages"],
                    "matched_policies": ev["matched_policies"],
                }
        if outbox:
            from .bridge import dispatch_pending_bridge_deliveries

            dispatch_pending_bridge_deliveries(db, outbox)
        assert res_out is not None
        return res_out

    # ------------------------------------------------------------ self-serve division spaces & admission preview/edit

    def _validate_division_admission(conn, division_id: str, admission: list[list[str]]) -> None:
        div = conn.execute("select group_ids from division where division_id = %s", (division_id,)).fetchone()
        if not div:
            raise HTTPException(404, "unknown division")
        allowed = set(div["group_ids"] or [])
        for alt in admission:
            if not alt:
                raise HTTPException(400, "admission alternatives cannot be empty")
            disallowed = set(alt) - allowed
            if disallowed:
                raise HTTPException(
                    403,
                    f"groups {sorted(disallowed)} are outside division {division_id!r}'s allowed group scope",
                )

    @router.post("/v1/divisions/{division_id}/spaces")
    def create_division_space(division_id: str, body: DivisionSpaceIn, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            actor = _require_active(conn, body.actor)
            is_comp = has_role(conn, body.actor, "compliance_admin")
            is_div = has_role(conn, body.actor, "division_admin", division_id)
            if not (is_div or is_comp):
                raise HTTPException(403, f"division_admin for {division_id!r} or compliance_admin required")
            _validate_division_admission(conn, division_id, body.admission)
            # Prevent personal-space ID squatting and cross-space existence oracles:
            # caller-supplied space_id must belong to this division's namespace.
            if body.space_id is not None:
                valid_prefixes = (
                    f"{division_id}-",
                    f"{division_id}_",
                    f"div-{division_id}-",
                    f"div_{division_id}_",
                )
                if (
                    body.space_id.startswith(("personal_", "sp_"))
                    or not _SPACE_ID_RE.fullmatch(body.space_id)
                    or not body.space_id.startswith(valid_prefixes)
                ):
                    raise HTTPException(
                        400,
                        f"invalid division space_id: must start with '{division_id}-' or 'div-{division_id}-'",
                    )
                if conn.execute("select 1 from space where space_id = %s", (body.space_id,)).fetchone():
                    raise HTTPException(409, "space_id already exists")
            sid = body.space_id or new_id("div")
            # Derive barriers safely: only compliance_admin may configure custom barriers.
            default_barriers = [actor["barrier"]] if actor.get("barrier") else ["public"]
            if body.barriers is None:
                barriers = default_barriers
            else:
                if any(b not in _VALID_BARRIERS for b in body.barriers):
                    raise HTTPException(400, "invalid barrier value")
                if not is_comp and sorted(set(body.barriers)) != sorted(set(default_barriers)):
                    raise HTTPException(403, "only compliance_admin may customize space barriers")
                barriers = sorted(set(body.barriers))
            # Prevent division_admin from creating a space that relaxes division/platform strict mode.
            div_row = conn.execute(
                "select label_mode from division where division_id = %s", (division_id,)
            ).fetchone()
            pc = latest_platform_config(conn)
            if body.label_mode == "per_person" and (
                (div_row and div_row["label_mode"] == "strict") or pc["default_label_mode"] == "strict"
            ):
                raise HTTPException(403, "cannot set per_person label_mode under a strict division or platform")
            conn.execute(
                """insert into space (space_id, kind, name, created_by, admission, barriers, division_id, label_mode)
                   values (%s, 'division', %s, %s, %s, %s, %s, %s)""",
                (
                    sid,
                    body.name,
                    body.actor,
                    json.dumps(body.admission),
                    barriers,
                    division_id,
                    body.label_mode,
                ),
            )
            space = conn.execute("select * from space where space_id = %s for update", (sid,)).fetchone()
            qualifies = meets_admission(groups_of(conn, body.actor), body.admission)
            if qualifies and authorize_join(actor, space, [], qualifies, has_wall_crossing=False).allowed:
                conn.execute("insert into space_member values (%s, %s, 1)", (sid, body.actor))
            info = start_new_epoch(conn, space, None)
        return {"space_id": sid, "epoch": info["epoch"], "division_id": division_id}

    @router.post("/v1/spaces/{space_id}/admission/preview")
    def preview_admission_change(space_id: str, body: AdmissionEditIn, _=EdgeOrCoreCaller) -> dict:
        """Safe count-only impact preview before changing a division space's admission policy or label_mode."""
        with db.tx() as conn:
            _require_active(conn, body.actor)
            expire_wall_crossings(conn, space_id=space_id)
            space = conn.execute("select * from space where space_id = %s", (space_id,)).fetchone()
            if not space or space["kind"] != "division":
                raise HTTPException(404, "unknown division space")
            if not body.admission or any(not alt for alt in body.admission):
                raise HTTPException(400, "admission alternatives cannot be empty")
            div_id = space.get("division_id")
            if div_id:
                if not (
                    has_role(conn, body.actor, "division_admin", div_id)
                    or has_role(conn, body.actor, "compliance_admin")
                ):
                    raise HTTPException(403, "division_admin or compliance_admin required")
                _validate_division_admission(conn, div_id, body.admission)
            elif not has_role(conn, body.actor, "compliance_admin"):
                raise HTTPException(403, "compliance_admin required")

            current_members = [
                r["principal_id"]
                for r in conn.execute(
                    "select principal_id from space_member where space_id = %s", (space_id,)
                ).fetchall()
            ]
            removed = [
                pid for pid in current_members if not meets_admission(groups_of(conn, pid), body.admission)
            ]
            catalog = load_catalog(conn)
            cur_ep = conn.execute(
                "select permitted_label_ids from epoch where space_id = %s and epoch = %s",
                (space_id, space["current_epoch"]),
            ).fetchone()
            old_permitted = set(cur_ep["permitted_label_ids"]) if cur_ep else set()
            candidate_space = {**space, "label_mode": body.label_mode or space.get("label_mode")}
            new_mode = effective_label_mode(conn, candidate_space)
            new_permitted = set(permitted_label_ids(catalog, Audience.declared(body.admission, new_mode)))
            scope_narrowed = not (old_permitted <= new_permitted)
            if removed or scope_narrowed:
                tasks_to_cancel = conn.execute(
                    """select count(*)::int as n from task
                       where space_id = %s and status = 'running'
                         and (epoch = %s or requested_by = any(%s))""",
                    (space_id, space["current_epoch"], removed),
                ).fetchone()["n"]
            else:
                tasks_to_cancel = 0
        return {
            "current_members": len(current_members),
            "would_remove_count": len(removed),
            "running_tasks_to_cancel": tasks_to_cancel,
            "permitted_labels_before": len(cur_ep["permitted_label_ids"]) if cur_ep else 0,
            "permitted_labels_after": len(new_permitted),
            "effective_label_mode": new_mode.value,
        }

    @router.patch("/v1/spaces/{space_id}/admission")
    def update_space_admission(space_id: str, body: AdmissionEditIn, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            _require_active(conn, body.actor)
            expire_wall_crossings(conn, space_id=space_id)
            space = conn.execute("select * from space where space_id = %s for update", (space_id,)).fetchone()
            if not space or space["kind"] != "division":
                raise HTTPException(404, "unknown division space")
            if not body.admission or any(not alt for alt in body.admission):
                raise HTTPException(400, "admission alternatives cannot be empty")
            is_comp = has_role(conn, body.actor, "compliance_admin")
            div_id = space.get("division_id")
            if div_id:
                if not (has_role(conn, body.actor, "division_admin", div_id) or is_comp):
                    raise HTTPException(403, "division_admin or compliance_admin required")
                _validate_division_admission(conn, div_id, body.admission)
            elif not is_comp:
                raise HTTPException(403, "compliance_admin required")

            old_mode = effective_label_mode(conn, space)
            if body.label_mode == "per_person" and old_mode.value == "strict":
                if not is_comp:
                    raise HTTPException(403, "only compliance_admin may relax label_mode from strict")
                div_row = (
                    conn.execute("select label_mode from division where division_id = %s", (div_id,)).fetchone()
                    if div_id
                    else None
                )
                pc = latest_platform_config(conn)
                if (div_row and div_row["label_mode"] == "strict") or pc["default_label_mode"] == "strict":
                    raise HTTPException(
                        403, "cannot relax space label_mode while division or platform label_mode is strict"
                    )

            old_ep = conn.execute(
                "select permitted_label_ids from epoch where space_id = %s and epoch = %s",
                (space_id, space["current_epoch"]),
            ).fetchone()
            old_permitted = set(old_ep["permitted_label_ids"]) if old_ep else set()

            conn.execute(
                "update space set admission = %s, label_mode = coalesce(%s, label_mode) where space_id = %s",
                (json.dumps(body.admission), body.label_mode, space_id),
            )
            space["admission"] = body.admission
            if body.label_mode is not None:
                space["label_mode"] = body.label_mode
            new_mode = effective_label_mode(conn, space)
            new_permitted = set(
                permitted_label_ids(load_catalog(conn), Audience.declared(body.admission, new_mode))
            )
            scope_narrowed = not (old_permitted <= new_permitted)

            current_members = [
                r["principal_id"]
                for r in conn.execute(
                    "select principal_id from space_member where space_id = %s", (space_id,)
                ).fetchall()
            ]
            removed = [
                pid for pid in current_members if not meets_admission(groups_of(conn, pid), body.admission)
            ]
            if removed:
                from .bridge import disable_bindings_for_removed_member

                conn.execute(
                    "delete from space_member where space_id = %s and principal_id = any(%s)",
                    (space_id, removed),
                )
                for rem_pid in removed:
                    disable_bindings_for_removed_member(conn, space_id, rem_pid)
                cancelled = conn.execute(
                    "update task set status = 'cancelled', ended_at = now() where space_id = %s and requested_by = any(%s) and status = 'running' returning task_id",
                    (space_id, removed),
                ).fetchall()
                if cancelled:
                    conn.execute(
                        "update approval set status = 'cancelled', decided_at = now() where task_id = any(%s) and status = 'pending'",
                        ([r["task_id"] for r in cancelled],),
                    )
            info = start_new_epoch(conn, space, "revocation" if (removed or scope_narrowed) else "policy_changed")
            conn.execute(
                "insert into message (message_id, space_id, epoch, author, kind, body) values (%s, %s, %s, 'system', 'event', %s)",
                (
                    new_id("msg"),
                    space_id,
                    info["epoch"],
                    json.dumps(
                        {"text": "Space admission policy updated · agents restarted for the new policy"}
                    ),
                ),
            )
        return {"space_id": space_id, "epoch": info["epoch"], "removed_count": len(removed)}

    # ------------------------------------------------------------ playbooks & scheduled briefs

    @router.get("/v1/playbooks")
    def list_playbooks(
        division_id: str | None = None,
        space_id: str | None = None,
        viewer: str | None = None,
        _=ServiceCaller,
    ) -> list[dict]:
        with db.tx() as conn:
            rows = conn.execute(
                """
                select distinct on (coalesce(division_id, ''), slug) *
                from playbook
                where (%s::text is null or division_id = %s)
                  and (%s::text is null or space_id = %s or space_id is null)
                order by coalesce(division_id, ''), slug, version desc
                """,
                (division_id, division_id, space_id, space_id),
            ).fetchall()
            if not viewer:
                return rows
            return [pb for pb in rows if can_view_playbook(conn, pb, viewer)]

    @router.post("/v1/playbooks")
    def create_playbook(body: PlaybookIn, caller: ServiceIdentity = EdgeOrCoreCaller) -> dict:
        if not _SLUG_RE.fullmatch(body.slug):
            raise HTTPException(400, "slug must be lowercase letters, digits, '-' or '_'")
        if body.role not in _VALID_AGENT_ROLES:
            raise HTTPException(400, f"unknown agent role {body.role!r}")
        _validate_cron(body.schedule_cron)
        tz = _validate_timezone(body.schedule_timezone)
        has_cron = bool(body.schedule_cron and body.schedule_cron.strip())
        if body.schedule_enabled and not has_cron:
            raise HTTPException(400, "schedule_cron is required when schedule_enabled is true")
        if has_cron and not body.space_id:
            raise HTTPException(400, "space_id is required when schedule_cron is configured")
        with db.tx() as conn:
            internal = _is_internal_system_caller(caller, body.actor)
            if not internal:
                _require_active(conn, body.actor)
                if body.division_id:
                    if not (
                        has_role(conn, body.actor, "division_admin", body.division_id)
                        or has_role(conn, body.actor, "platform_admin")
                    ):
                        raise HTTPException(403, f"division_admin for {body.division_id!r} required")
                else:
                    _require_platform_admin(conn, body.actor)
            if body.space_id:
                sp = conn.execute(
                    "select space_id, kind, division_id from space where space_id = %s", (body.space_id,)
                ).fetchone()
                if not sp:
                    raise HTTPException(404, "unknown space")
                if sp["kind"] != "division":
                    raise HTTPException(403, "playbooks may only target division spaces")
                if body.division_id and sp.get("division_id") != body.division_id:
                    raise HTTPException(403, "playbook space_id must belong to its division")
                if not body.division_id and sp.get("division_id") is not None:
                    raise HTTPException(403, "firmwide playbooks cannot target a division-owned space")
            # Serialize concurrent version increments for the same (division_id, slug).
            lock_key = int.from_bytes(
                hashlib.sha256(f"pbk:{body.division_id or ''}:{body.slug}".encode()).digest()[:8],
                "big",
                signed=True,
            )
            conn.execute("select pg_advisory_xact_lock(%s)", (lock_key,))
            prev = conn.execute(
                "select max(version) as v from playbook where coalesce(division_id, '') = %s and slug = %s",
                (body.division_id or "", body.slug),
            ).fetchone()
            nxt_ver = int(prev["v"] or 0) + 1
            pid = new_id("pbk")
            row = conn.execute(
                """
                insert into playbook (
                  playbook_id, division_id, space_id, slug, name, description, version,
                  prompt_template, role, steps, allowed_tools, schedule_cron, schedule_timezone,
                  schedule_enabled, diff_threshold_pct, created_by
                )
                values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                returning *
                """,
                (
                    pid,
                    body.division_id,
                    body.space_id,
                    body.slug,
                    body.name,
                    body.description,
                    nxt_ver,
                    body.prompt_template,
                    body.role,
                    json.dumps(body.steps),
                    body.allowed_tools,
                    body.schedule_cron,
                    tz,
                    body.schedule_enabled,
                    body.diff_threshold_pct,
                    body.actor,
                ),
            ).fetchone()
        return row

    @router.patch("/v1/playbooks/{playbook_id}/schedule")
    def toggle_playbook_schedule(
        playbook_id: str, body: PlaybookScheduleToggleIn, _=EdgeOrCoreCaller
    ) -> dict:
        with db.tx() as conn:
            _require_active(conn, body.actor)
            pb = conn.execute(
                "select * from playbook where playbook_id = %s for update", (playbook_id,)
            ).fetchone()
            if not pb:
                raise HTTPException(404, "unknown playbook")
            latest = conn.execute(
                """select playbook_id from playbook
                   where coalesce(division_id, '') = %s and slug = %s
                   order by version desc limit 1""",
                (pb["division_id"] or "", pb["slug"]),
            ).fetchone()
            if latest and latest["playbook_id"] != playbook_id:
                raise HTTPException(409, "cannot modify schedule of a superseded playbook version")
            if body.schedule_enabled and not (pb.get("schedule_cron") or "").strip():
                raise HTTPException(400, "playbook has no schedule_cron configured")
            if body.schedule_enabled and not pb.get("space_id"):
                raise HTTPException(400, "playbook has no target space_id")
            if pb["division_id"]:
                if not (
                    has_role(conn, body.actor, "division_admin", pb["division_id"])
                    or has_role(conn, body.actor, "platform_admin")
                ):
                    raise HTTPException(403, "division_admin or platform_admin required")
            else:
                _require_platform_admin(conn, body.actor)
            return conn.execute(
                "update playbook set schedule_enabled = %s, updated_at = now() where playbook_id = %s returning *",
                (body.schedule_enabled, playbook_id),
            ).fetchone()

    @router.get("/v1/playbooks/{playbook_id}")
    def get_playbook(playbook_id: str, viewer: str | None = None, _=ServiceCaller) -> dict:
        with db.tx() as conn:
            row = conn.execute("select * from playbook where playbook_id = %s", (playbook_id,)).fetchone()
            if not row:
                raise HTTPException(404, "unknown playbook")
            if viewer and not can_view_playbook(conn, row, viewer):
                raise HTTPException(404, "unknown playbook")
            return row

    return router
