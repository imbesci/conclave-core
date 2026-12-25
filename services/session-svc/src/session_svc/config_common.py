"""Shared validation, RBAC role helpers, platform config lookup, and static/live tool policy checks."""

from __future__ import annotations

import ipaddress
import json
import os
import re
import socket
from typing import Any
from urllib.parse import urlparse
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from conclave_contracts import server_of_tool, tool_matches
from conclave_policy import authorize_join, authorize_tool, barrier_conflicts, groups_of, meets_admission
from conclave_service import ServiceIdentity
from fastapi import HTTPException

from .compliance import expire_wall_crossings, has_active_wall_crossing

_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,48}$")
_SERVER_ID_RE = re.compile(r"^[a-z][a-z0-9_-]{1,23}$")
_BUILTIN_MCP_SERVERS = frozenset({"store1", "docs", "crm", "actions", "sandbox"})
_RESERVED_CONNECTOR_IDS = frozenset(
    {
        "room_files",
        "grids",
        "scenarios",
        "diagrams",
        "monitors",
        "artifacts",
        "skills",
        "memory",
        "history",
        "delegate",
        "tool_search",
        "codemode",
        "workflow_state",
        "digest",
        "events",
    }
)
_BLOCKED_METADATA_HOSTS = frozenset({"metadata.google.internal", "metadata.goog", "169.254.169.254", "fd00:ec2::254"})
_OBFUSCATED_IPV4_PART_RE = re.compile(r"^(?:0x[0-9a-f]+|0[0-7]+|[0-9]+)$", re.IGNORECASE)


def is_valid_server_id(sid: str) -> bool:
    """Validate connector server_id (<= 24 chars, no `__` separator, not a reserved internal namespace)."""
    return bool(_SERVER_ID_RE.fullmatch(sid)) and "__" not in sid and sid not in _RESERVED_CONNECTOR_IDS


def is_cluster_internal_host(host: str) -> bool:
    h = host.strip().lower().rstrip(".")
    return h.endswith((".svc", ".svc.cluster.local"))


def _check_connector_ip(ip_text: str, *, allow_loopback: bool) -> None:
    ip = ipaddress.ip_address(ip_text)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if (
        ip.is_link_local
        or ip.is_unspecified
        or ip.is_multicast
        or ip.is_reserved
        or (not allow_loopback and ip.is_loopback)
    ):
        raise HTTPException(400, f"connector address {ip_text!r} is not allowed")


def _reject_obfuscated_ip(host: str, *, allow_loopback: bool) -> None:
    """Block decimal/hex/octal obfuscated IPv4 literals (e.g. 2852039166, 0xA9FEA9FE) that bypass ip_address()."""
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    try:
        _check_connector_ip(host, allow_loopback=allow_loopback)
        return
    except ValueError:
        pass
    parts = host.split(".")
    if 1 <= len(parts) <= 4 and all(_OBFUSCATED_IPV4_PART_RE.fullmatch(p) for p in parts):
        # Any non-canonical numeric/hex/octal IPv4 literal is rejected outright (F6).
        try:
            canonical = socket.inet_ntoa(socket.inet_aton(host))
        except OSError:
            raise HTTPException(400, f"connector host {host!r} is not a valid hostname or canonical IP") from None
        if canonical != host:
            raise HTTPException(400, f"connector host {host!r} must use canonical IP notation")
        _check_connector_ip(canonical, allow_loopback=allow_loopback)


def connector_url_origin(raw: str) -> tuple[str, str, int]:
    """Return canonical (scheme, hostname, port) origin for a connector URL."""
    parsed = urlparse((raw or "").strip())
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    port = parsed.port or (443 if scheme == "https" else 80)
    return (scheme, host, port)


def validate_connector_url(raw: str, *, resolve_dns: bool = False) -> str:
    """Validate an MCP connector URL and block cloud metadata / link-local / obfuscated-IP SSRF targets."""
    url = (raw or "").strip()
    if not url:
        return ""
    if len(url) > 1000:
        raise HTTPException(400, "connector URL is too long (max 1000 chars)")
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise HTTPException(400, "connector URL must use http:// or https://")
    if parsed.username or parsed.password:
        raise HTTPException(400, "connector URL must not contain embedded credentials; store a write-only secret instead")
    if parsed.fragment:
        raise HTTPException(400, "connector URL must not contain a fragment")
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise HTTPException(400, "connector URL must include a hostname")
    if host in _BLOCKED_METADATA_HOSTS:
        raise HTTPException(400, f"connector host {host!r} is not allowed")

    is_k8s = os.environ.get("CONCLAVE_SERVICE_AUTH", "static") == "k8s"
    allow_http = os.environ.get("CONCLAVE_CONNECTOR_ALLOW_HTTP", "").strip().lower() in ("1", "true", "yes")
    is_cluster_dns = is_cluster_internal_host(host)
    allow_loopback = not is_k8s
    _reject_obfuscated_ip(host, allow_loopback=allow_loopback)
    if is_k8s and parsed.scheme != "https" and not (allow_http or is_cluster_dns):
        raise HTTPException(400, "connector URL must use https:// in production (or internal .svc cluster DNS)")
    if resolve_dns:
        resolve_connector_ips(url)
    return url


def resolve_connector_ips(url: str) -> tuple[str, int, list[str]]:
    """Resolve a validated connector URL once and return (host, port, safe_ips) for pinned-IP connections."""
    parsed = urlparse(url)
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    is_k8s = os.environ.get("CONCLAVE_SERVICE_AUTH", "static") == "k8s"
    allow_loopback = not is_k8s
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise HTTPException(400, f"could not resolve connector host {host!r}") from exc
    ips: list[str] = []
    for info in infos:
        ip_text = str(info[4][0])
        _check_connector_ip(ip_text, allow_loopback=allow_loopback)
        if ip_text not in ips:
            ips.append(ip_text)
    if not ips:
        raise HTTPException(400, f"could not resolve connector host {host!r}")
    return host, port, ips


def connector_permits_space(cc: dict[str, Any], space_id: str | None, division_id: str | None) -> bool:
    if not cc.get("enabled"):
        return False
    scope = cc.get("rollout_scope") or "global"
    if scope == "global":
        return True
    if scope == "divisions":
        return bool(division_id and division_id in (cc.get("allowed_divisions") or []))
    if scope == "spaces":
        return bool(space_id and space_id in (cc.get("allowed_spaces") or []))
    return False
_DIVISION_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_]{1,48}$")
_SPACE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,60}$")
_TOOL_PATTERN_RE = re.compile(r"^[a-z0-9_-]+\.(\*|[a-z0-9_-]+)$")
_CRON_BOUNDS = ((0, 59), (0, 23), (1, 31), (1, 12), (0, 7))
_VALID_AGENT_ROLES = {"lead", "analyst", "researcher", "reviewer"}
_PROMPT_ROLES = {"lead", "researcher", "reviewer", "analyst", "extractor", "checker", "watcher",
                 "mode_sandbox", "mode_research", "mode_audit"}  # fmt: skip
_MAX_SYSTEM_PROMPT_CHARS = 32_000
_VALID_BARRIERS = {"public", "private"}
_BARRIER_RE = re.compile(r"^[a-z0-9][a-z0-9:_-]{0,63}$")


def is_valid_barrier(value: str | None) -> bool:
    if value is None:
        return True
    cleaned = value.strip().lower()
    return bool(cleaned) and cleaned != "none" and bool(_BARRIER_RE.fullmatch(cleaned))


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
    "sandbox.reset",
    "sandbox.load_data",
    "sandbox.acquire",
    "artifacts.create",
    "artifacts.revise",
    "scenarios.create",
    "scenarios.update",
    "diagrams.create",
    "diagrams.update",
}
_OPENROUTER_MODEL_ID_RE = re.compile(r"^[A-Za-z0-9._-]+/[A-Za-z0-9._:/+-]{1,180}$")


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
        expire_wall_crossings(conn, space_id=pb["space_id"], principal_id=viewer)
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
            if qualifies and authorize_join(
                person, sp, barriers, qualifies, has_wall_crossing=crossed, conflict_pairs=barrier_conflicts(conn)
            ).allowed:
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
    cannot be bypassed via Office creation/mutation/inspection or snapshot tools (H2)."""
    tools = [tool]
    if tool == "sandbox.snapshot" or (
        tool in ("sandbox.office_create", "sandbox.office_mutate", "sandbox.render_deliverable")
        and args.get("export_artifact", True)
    ):
        tools.append("sandbox.export")
    if tool in ("sandbox.office_inspect", "sandbox.office_export_html", "sandbox.office_mutate") and args.get(
        "artifact_id"
    ):
        tools.append("sandbox.load_data")
    return tools


def workflow_for_task(conn, task: dict) -> dict | None:
    """Return the workflow_agent row governing ``task`` when ``task.purpose == 'workflow'``."""
    if not task or task.get("purpose") != "workflow":
        return None
    run_id = task.get("purpose_ref")
    if not run_id and task.get("root_task_id") and task["root_task_id"] != task.get("task_id"):
        root = conn.execute("select purpose, purpose_ref from task where task_id = %s", (task["root_task_id"],)).fetchone()
        if root and root.get("purpose") == "workflow":
            run_id = root.get("purpose_ref")
    if not run_id:
        return None
    return conn.execute(
        """
        select w.*, r.run_id as workflow_run_id, r.untrusted_trigger, r.chain_depth
        from workflow_run r
        join workflow_agent w using (workflow_id)
        where r.run_id = %s
        """,
        (run_id,),
    ).fetchone()


_WORKFLOW_INTERNAL_SERVERS = frozenset({"workflow_state", "digest", "events"})


def is_connector_write_tool(cc: dict[str, Any] | None, server: str, tool: str) -> bool:
    """True when ``tool`` is a write/mutating call on ``server`` (respecting explicit replay_safe read lists)."""
    if server == "actions":
        return True
    if not cc or cc.get("access_mode") != "read_write":
        return False
    leaf = tool.split(".", 1)[-1]
    safe = set(cc.get("replay_safe_tools") or [])
    return not (tool in safe or leaf in safe)


def check_tool_policy_allowed(
    conn,
    task: dict,
    space: dict | None,
    tool: str,
    *,
    check_scope: bool = True,
    args: dict[str, Any] | None = None,
    for_approval_gate: bool = False,
) -> str | None:
    """Enforce live platform/division/connector kill-switches, requester active status, epoch, scope, and Cedar.

    Returns a denial reason string if blocked, or None if the tool call is permitted by static/live policy.
    When ``for_approval_gate=True``, service-principal workflow agents with ``write_policy != 'read_only'`` are
    allowed past the static ``can_act`` check so the approval gate can enforce Tier 1 (clean internal) vs Tier 2
    (human-authorized approval card) — ``broker-svc`` independently enforces the exact same rule before minting.
    """
    server = server_of_tool(tool)
    pc = latest_platform_config(conn)
    cc = conn.execute("select * from connector_config where server_id = %s", (server,)).fetchone()
    is_write_connector = is_connector_write_tool(cc, server, tool)
    if pc.get("actions_frozen") and is_write_connector:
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

    wf = workflow_for_task(conn, task)
    if wf and wf.get("write_policy") == "read_only" and is_write_connector:
        return "this workflow agent is configured as read-only"

    if not authorize_tool(requester, tool, writes=is_write_connector):
        allow_service_workflow_gate = (
            for_approval_gate
            and bool(requester.get("is_service"))
            and is_write_connector
            and wf is not None
            and wf.get("write_policy") in ("propose_writes", "auto_internal")
        )
        if not allow_service_workflow_gate:
            return f"{task['requested_by']} may not use {tool}"

    div_id = space.get("division_id") if space else None
    if cc:
        if not cc["enabled"]:
            return f"connector {server} is disabled"
        if cc["rollout_scope"] == "divisions" and div_id not in (cc["allowed_divisions"] or []):
            return f"connector {server} is not enabled for this division"
        if cc["rollout_scope"] == "spaces" and task["space_id"] not in (cc["allowed_spaces"] or []):
            return f"connector {server} is not enabled for this space"
    if check_scope and div_id and server not in _WORKFLOW_INTERNAL_SERVERS:
        div = conn.execute("select enabled_tools from division where division_id = %s", (div_id,)).fetchone()
        if div and div["enabled_tools"] and not all(
            any(tool_matches(p, t_name) for p in div["enabled_tools"]) for t_name in eff_tools
        ):
            return f"{tool} is disabled for division {div_id}"
    # Enforce platform export DLP deny regex on outbound arguments sent to external custom connectors (F3).
    if server not in _BUILTIN_MCP_SERVERS and args and (pc.get("export_deny_regex") or "").strip():
        try:
            serialized = json.dumps(args, sort_keys=True, default=str)
            if re.search(pc["export_deny_regex"], serialized):
                return "arguments matched platform export DLP deny policy"
        except re.error:
            pass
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
            # Part of what is approved and checked, so never drop them from the digest.
            **({"attachments": args["attachments"]} if args.get("attachments") else {}),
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
    from .viewer_access import require_active_principal

    return require_active_principal(conn, principal_id)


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
            "verification_floor": "off",
            "system_prompts": {},
        }
    return row
