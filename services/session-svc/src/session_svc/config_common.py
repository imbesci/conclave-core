"""Shared validation, RBAC role helpers, platform config lookup, and static/live tool policy checks."""

from __future__ import annotations

import functools
import ipaddress
import json
import os
import re
import socket
from typing import Any
from urllib.parse import urlparse

import re2
from conclave_contracts import CHILD_DENIED_TOOLS, server_of_tool, tool_matches
from conclave_policy import (
    authorize_join,
    authorize_tool,
    barrier_conflicts,
    check_platform_connector_policy,
    groups_of,
    meets_admission,
)
from conclave_service import ServiceIdentity
from fastapi import HTTPException

from .compliance import expire_wall_crossings, has_active_wall_crossing
from .model_pool import DEFAULT_MODEL_POOLS
from .permissions import can_any

_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,48}$")
_SERVER_ID_RE = re.compile(r"^[a-z][a-z0-9_-]{1,23}$")
_BUILTIN_MCP_SERVERS = frozenset({"store1", "docs", "crm", "actions", "sandbox"})
_RESERVED_CONNECTOR_IDS = frozenset(
    {
        "conclave",
        "room_files",
        "grids",
        "question_sets",
        "scenarios",
        "calculators",
        "diagrams",
        "pages",
        "widgets",
        "monitors",
        "artifacts",
        "history",
        "skills",
        "workflows",
        "playbooks",
        "memory",
        "diffs",
        "comments",
        "reviews",
        "verification",
        "signoff",
        "file_sources",
        "notifications",
        "admin",
        "compliance",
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
_VALID_AGENT_ROLES = {"lead", "subagent", "analyst", "researcher", "reviewer"}
_PROMPT_ROLES = {"lead", "subagent", "researcher", "reviewer", "analyst", "extractor", "checker", "watcher",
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
    "sandbox.seed_from_parent",
    "sandbox.copy_from_subagent",
    "sandbox.acquire",
    "artifacts.create",
    "artifacts.revise",
    "scenarios.create",
    "scenarios.update",
    "diagrams.create",
    "diagrams.update",
    "crm.create_note",
    "docs.publish",
    "conclave.create_room",
    "conclave.invite_member",
    "conclave.fork_room",
    "conclave.update_room",
    "conclave.promote_item",
    "grids.add_columns",
    "grids.add_files",
    "grids.rerun",
    "grids.stop",
    "question_sets.save",
    "monitors.update",
    "monitors.resume",
    "monitors.check_now",
    "monitors.follow",
    "monitors.delete",
    "calculators.save_personal",
    "calculators.propose_promotion",
    "workflows.update_draft",
    "workflows.instantiate",
    "workflows.run",
    "skills.update_draft",
    "memory.pin",
    "memory.unpin",
    "comments.add",
    "comments.resolve",
    "reviews.apply_comments",
    "file_sources.import",
    "digest.mark",
    "notifications.manage",
    "admin.propose_feature_request",
    "compliance.propose_request",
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


_RE2_UNICODE_SPACE = r"\t\n\x0b\x0c\r \x1c-\x1f\x{0085}\p{Z}"
_RE2_UNICODE_WORD = r"\p{L}\p{M}\p{N}_"
_RE2_EMPTY_BOUND_RE = re.compile(r"^\{,\d+\}")


def _group_repeats(pattern: str, open_pos: int) -> bool:
    """True if the group opening at ``open_pos`` is followed by a repeating quantifier (*, +, {) (R5-4)."""
    depth, j, in_cls, cls_first, n = 0, open_pos, False, False, len(pattern)
    while j < n:
        c = pattern[j]
        if c == "\\":
            j += 2
            cls_first = False
            continue
        if in_cls:
            if c == "]" and not cls_first:
                in_cls = False
            elif c == "^" and cls_first:
                pass
            else:
                cls_first = False
        elif c == "[":
            in_cls = True
            cls_first = True
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return j + 1 < n and pattern[j + 1] in "*+{"
        j += 1
    return False


def _enclosing_open_paren(pattern: str, pos: int) -> int:
    """Return index of the innermost unclosed ``(`` enclosing ``pos`` (respecting ``[...]`` and escapes, R6-2), or -1."""
    stack: list[int] = []
    in_cls = False
    cls_first = False
    j = 0
    while j < pos:
        c = pattern[j]
        if c == "\\":
            j += 2
            cls_first = False
            continue
        if in_cls:
            if c == "]" and not cls_first:
                in_cls = False
            elif c == "^" and cls_first:
                pass
            else:
                cls_first = False
        elif c == "[":
            in_cls = True
            cls_first = True
        elif c == "(":
            stack.append(j)
        elif c == ")" and stack:
            stack.pop()
        j += 1
    return stack[-1] if stack else -1


def _is_branch_start_edge(pattern: str, pos: int) -> bool:
    """True when ``pos`` is preceded only by start-of-pattern, top/enclosing ``|``, ``^``, non-repeating group openers, or inline flags."""
    i = pos
    while i > 0:
        if pattern[i - 1] == "^":
            i -= 1
            continue
        if i >= 3 and pattern[i - 3 : i] == "(?:":
            if _group_repeats(pattern, i - 3):
                return False
            i -= 3
            continue
        if pattern[i - 1] == "(":
            if _group_repeats(pattern, i - 1):
                return False
            i -= 1
            continue
        m = re.search(r"\(\?[imsU-]+\)$", pattern[:i])
        if m:
            i = m.start()
            continue
        if pattern[i - 1] == "|":
            # Reject escaped literal `\|` (R5-4).
            if (i - 1 - len(pattern[: i - 1].rstrip("\\"))) % 2 == 1:
                return False
            # Jump out to the enclosing '(' of this alternation using forward character-class-aware scan (R6-2).
            open_idx = _enclosing_open_paren(pattern, i - 1)
            if open_idx < 0:
                return True  # top-level alternation
            # Continue verifying from this enclosing '(' / '(?:' so repeating-group check runs on it too (R5-4).
            i = open_idx + 3 if pattern[open_idx : open_idx + 3] == "(?:" else open_idx + 1
            continue
        return False
    return True


def _is_branch_end_edge(pattern: str, end_pos: int) -> bool:
    """True when ``end_pos`` is followed only by end-of-pattern, top/enclosing ``|``, ``$``, or unquantified ``)``."""
    i = end_pos
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "$":
            i += 1
            continue
        if ch == ")":
            if i + 1 < n and pattern[i + 1] in ("*", "+", "?", "{"):
                return False
            i += 1
            continue
        if ch == "|":
            # Jump out to the enclosing ')' of this alternation (or end of pattern if top-level).
            depth = 0
            j = i + 1
            in_cls = False
            while j < n:
                if pattern[j] == "\\":
                    j += 2
                    continue
                if in_cls:
                    if pattern[j] == "]":
                        in_cls = False
                    j += 1
                    continue
                if pattern[j] == "[":
                    in_cls = True
                elif pattern[j] == "(":
                    depth += 1
                elif pattern[j] == ")":
                    if depth == 0:
                        break
                    depth -= 1
                j += 1
            if j >= n:
                return True  # top-level alternation
            i = j  # continue verifying this closing ')' (and no quantifier after it)
            continue
        return False
    return True


def _translate_regex_for_re2(pattern: str) -> str:
    """Translate Python-style Unicode regex shorthands (\\s, \\w, \\d, edge \\b) into full Unicode RE2 syntax (R4-N1).

    Rejects mid-pattern \\b, \\B, {,n} shorthands, and unsupported \\S/\\W inside character classes with re2.error
    so patterns never silently fail open under RE2's ASCII-only shorthand semantics.
    """
    out: list[str] = []
    in_class = False
    class_first = False
    i = 0
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "\\":
            if i + 1 >= n:
                out.append(ch)
                i += 1
                continue
            nxt = pattern[i + 1]
            if in_class:
                class_first = False
                if nxt == "s":
                    out.append(_RE2_UNICODE_SPACE)
                elif nxt == "w":
                    out.append(_RE2_UNICODE_WORD)
                elif nxt == "d":
                    out.append(r"\p{Nd}")
                elif nxt == "D":
                    out.append(r"\P{Nd}")
                elif nxt in ("S", "W"):
                    raise re2.error(f"\\{nxt} inside a character class is not supported with Unicode RE2")
                else:
                    out.append(ch + nxt)
                i += 2
                continue
            # Outside character class
            if nxt == "s":
                out.append(f"[{_RE2_UNICODE_SPACE}]")
            elif nxt == "S":
                out.append(f"[^{_RE2_UNICODE_SPACE}]")
            elif nxt == "w":
                out.append(f"[{_RE2_UNICODE_WORD}]")
            elif nxt == "W":
                out.append(f"[^{_RE2_UNICODE_WORD}]")
            elif nxt == "d":
                out.append(r"\p{Nd}")
            elif nxt == "D":
                out.append(r"\P{Nd}")
            elif nxt == "B":
                raise re2.error("\\B is not supported with Unicode RE2")
            elif nxt == "b":
                at_start = _is_branch_start_edge(pattern, i)
                at_end = _is_branch_end_edge(pattern, i + 2)
                if at_start and at_end:
                    raise re2.error("standalone \\b is not supported")
                if at_start:
                    out.append(f"(?:^|[^{_RE2_UNICODE_WORD}])")
                elif at_end:
                    out.append(f"(?:$|[^{_RE2_UNICODE_WORD}])")
                else:
                    raise re2.error("mid-pattern \\b is not supported; use \\b only at pattern or alternation edges")
            else:
                out.append(ch + nxt)
            i += 2
            continue
        if in_class:
            if ch == "]" and not class_first:
                in_class = False
            elif ch == "^" and class_first:
                pass  # `[^]` still treats the next `]` as literal
            else:
                class_first = False
            out.append(ch)
            i += 1
            continue
        if ch == "[":
            in_class = True
            class_first = True
            out.append(ch)
            i += 1
            continue
        if ch == "{" and _RE2_EMPTY_BOUND_RE.match(pattern[i:]):
            raise re2.error("quantifier shorthand {,n} is not supported; write {0,n} instead")
        out.append(ch)
        i += 1
    return "".join(out)


@functools.lru_cache(maxsize=1024)
def compile_safe_regex(pattern: str, *, case_sensitive: bool = False, dot_nl: bool = False):
    """Compile an admin/user-supplied regex using linear-time Google RE2 with full Unicode shorthands (R3-4, R4-N1)."""
    translated = _translate_regex_for_re2(pattern)
    opts = re2.Options()
    opts.case_sensitive = case_sensitive
    opts.dot_nl = dot_nl
    opts.log_errors = False
    opts.max_mem = 8 * 1024 * 1024
    return re2.compile(translated, opts)


def _validate_regex(pattern: str, field_name: str, *, max_len: int = 500) -> None:
    if len(pattern) > max_len:
        raise HTTPException(400, f"{field_name} exceeds maximum length ({max_len})")
    try:
        compile_safe_regex(pattern, case_sensitive=False)
    except re2.error as exc:
        raise HTTPException(400, f"invalid or unsupported regex in {field_name}: {exc}") from exc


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


from .cron import validate_cron as _validate_cron  # noqa: F401 - re-exported
from .cron import validate_timezone as _validate_timezone  # noqa: F401 - re-exported


def can_view_playbook(conn, pb: dict, viewer: str) -> bool:
    person = conn.execute("select * from principal where principal_id = %s", (viewer,)).fetchone()
    if not person or not person.get("active", True):
        return False
    if can_any(conn, viewer, "automations.manage", "audit.view", division_id=pb["division_id"]):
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
            from conclave_policy import barriers_of, space_member_barriers

            qualifies = meets_admission(groups_of(conn, viewer), sp["admission"])
            barriers = space_member_barriers(conn, sp["space_id"])
            crossed = has_active_wall_crossing(conn, viewer, sp["space_id"])
            person_b = {**dict(person), "barriers": barriers_of(conn, viewer)}
            if qualifies and authorize_join(
                person_b, sp, barriers, qualifies, has_wall_crossing=crossed, conflict_pairs=barrier_conflicts(conn)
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
    if tool in (
        "sandbox.office_inspect",
        "sandbox.office_preview_slides",
        "sandbox.office_export_html",
        "sandbox.office_mutate",
    ) and args.get("artifact_id"):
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


def is_connector_write_tool(cc: dict[str, Any] | None, server: str, tool: str) -> bool:
    """True when ``tool`` is a write/mutating call on ``server`` (respecting explicit replay_safe read lists)."""
    if server == "actions" or tool in ("crm.create_note", "docs.publish"):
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
    enforce_promoted_approval: bool = True,
) -> str | None:
    """Enforce live platform/division/connector kill-switches, requester active status, epoch, scope, and Cedar.

    Returns a denial reason string if blocked, or None if the tool call is permitted by static/live policy.
    When ``for_approval_gate=True``, service-principal workflow agents with ``write_policy != 'read_only'`` are
    allowed past the static ``can_act`` check so the approval gate can enforce Tier 1 (clean internal) vs Tier 2
    (human-authorized approval card) — ``broker-svc`` independently enforces the exact same rule before minting.
    """
    if task.get("parent_task_id") is not None:
        if tool in CHILD_DENIED_TOOLS:
            return f"{tool} is not available to a delegated task"
        root = conn.execute("select status from task where task_id = %s", (task["root_task_id"],)).fetchone()
        if not root or root["status"] != "running":
            return f"the run this task belongs to is {root['status'] if root else 'gone'}"
    server = server_of_tool(tool)
    pc = latest_platform_config(conn)
    cc = conn.execute("select * from connector_config where server_id = %s", (server,)).fetchone()
    is_write_connector = is_connector_write_tool(cc, server, tool)
    eff_tools = _effective_policy_tools(tool, args or {})
    platform_denial = check_platform_connector_policy(
        conn,
        space_id=task["space_id"],
        division_id=space.get("division_id") if space else None,
        server=server,
        tool=tool,
        eff_tools=eff_tools,
        is_write_connector=is_write_connector,
        pc=pc,
        check_connector_and_division=False,
    )
    if platform_denial:
        return platform_denial
    from .features import disabled_tools_for_task, is_feature_enabled

    feature_blocked = disabled_tools_for_task(conn, task, space)
    if any(tool_matches(p, t_name) for p in feature_blocked for t_name in eff_tools):
        return f"{tool} is disabled by feature flag policy"
    if (
        server not in _BUILTIN_MCP_SERVERS
        and server not in _RESERVED_CONNECTOR_IDS
        and not is_feature_enabled(conn, "custom_connectors", task["requested_by"], space_id=task["space_id"])
    ):
        return f"custom connector {server} is disabled by feature flag policy"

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
    cd_denial = check_platform_connector_policy(
        conn,
        space_id=task["space_id"],
        division_id=div_id,
        server=server,
        tool=tool,
        eff_tools=eff_tools,
        is_write_connector=is_write_connector,
        cc=cc,
        check_platform=False,
        check_division=check_scope,
    )
    if cd_denial:
        return cd_denial
    # Enforce platform export DLP deny regex on outbound arguments sent to external custom connectors (F3, R3-4 RE2).
    if server not in _BUILTIN_MCP_SERVERS and args and (pc.get("export_deny_regex") or "").strip():
        try:
            serialized = json.dumps(args, sort_keys=True, default=str, ensure_ascii=False)
            if compile_safe_regex(pc["export_deny_regex"], case_sensitive=False, dot_nl=True).search(serialized):
                return "arguments matched platform export DLP deny policy"
        except Exception:  # noqa: BLE001 - fail closed on a malformed stored regex
            return "arguments blocked: malformed platform export DLP deny policy"
    # H-6: Enforce server-side promoted tool approval across ALL core task tool routes (artifacts, room_files,
    # monitors, diagrams, grids, scenarios, skills, memory, platform tools) — never solely by harness convention.
    if enforce_promoted_approval and not for_approval_gate:
        from .platform_making import MAKERS, ensure_actions_registered
        from .tool_approvals import promoted_tool_approval_denial

        ensure_actions_registered()
        if tool not in MAKERS and server not in ("actions", "sandbox", "store1", "docs", "crm"):
            promo_denial = promoted_tool_approval_denial(conn, task, tool)
            if promo_denial:
                return promo_denial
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
        raw_att = args.get("attachments")
        att = sorted({str(a).strip() for a in raw_att if str(a).strip()}) if isinstance(raw_att, list) else []
        return {
            "to": to,
            "subject": str(args.get("subject", "")),
            "body": str(args.get("body", "")),
            # Part of what is approved and checked, so never drop them from the digest.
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
        groups = sorted({str(g).strip() for g in raw_groups if isinstance(g, str) and g.strip()}) if isinstance(raw_groups, list) else []
        raw_acl = args.get("acl")
        acl = sorted({str(u).strip() for u in raw_acl if isinstance(u, str) and u.strip()}) if isinstance(raw_acl, list) else []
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
        groups = sorted({str(g).strip() for g in raw_groups if isinstance(g, str) and g.strip()}) if isinstance(raw_groups, list) else []
        aud = str(args.get("audience") or "").strip().lower()
        return {
            "title": str(args.get("title") or "").strip()[:240],
            "body": str(args.get("body") or "").strip(),
            "source": str(args.get("source") or "conclave").strip()[:120] or "conclave",
            **({"label_groups": groups} if groups else {}),
            **({"audience": aud} if aud else {}),
        }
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
            raw_p = json.dumps(norm_edits, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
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
    from .platform_making import MAKERS, canonical

    if tool in MAKERS:
        try:
            return canonical(tool, args)
        except HTTPException:
            pass  # incomplete, as when a rule is tried out; the gate refuses these with the reason
    return dict(args)


# ---------------------------------------------------------------- role helpers


# `principal.is_compliance` was a copy of this: a compliance officer is whoever holds the compliance_admin role. The
# HTTP API still says `is_compliance`. Use it in a query that reads `principal` under its own name.
IS_COMPLIANCE_SQL = (
    "exists (select 1 from principal_role cr"
    " where cr.principal_id = principal.principal_id and cr.role = 'compliance_admin')"
)


def principal_roles(conn, principal_id: str) -> list[dict]:
    """The built-in roles a person holds. The firm's own roles are in the same table; what those give is in
    ``principal_permission`` and ``role_holder``."""
    rows = conn.execute(
        """select pr.role, pr.scope_id from principal_role pr join access_role r on r.role_id = pr.role
           where pr.principal_id = %s and r.built_in order by pr.role, pr.scope_id""",
        (principal_id,),
    ).fetchall()
    return [{"role": r["role"], "scope_id": r["scope_id"]} for r in rows]


def _require_active(conn, principal_id: str) -> dict:
    from .viewer_access import require_active_principal

    return require_active_principal(conn, principal_id)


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
            "unrestricted_sensitivity_labels": [],
            "verification_floor": "off",
            "system_prompts": {},
            "model_pools": DEFAULT_MODEL_POOLS,
            "max_subagent_turns": 40,
            "max_concurrent_subagents": 3,
            "lead_thinking_level": "medium",
            "subagent_thinking_level": "medium",
            "room_keep_days": None,
            "feature_private_room_policy": "acting_user",
            "firm_monthly_spend_cap_usd": None,
        }
    return row


# Firm-wide settings that are kept in `platform_config` but are no part of the platform settings page. Each has its own
# page and its own permission: closed rooms (rooms.hold), features (features.govern) and spend (spend.manage).
FOLDED_SETTINGS = ("room_keep_days", "feature_private_room_policy", "firm_monthly_spend_cap_usd")


def platform_settings_view(row: dict) -> dict:
    """A version of the platform settings as the platform settings page and other services get it."""
    return {k: v for k, v in row.items() if k not in FOLDED_SETTINGS}


def lock_platform_config(conn) -> None:
    """One change at a time: each version starts from the one before, so two at once would undo each other."""
    conn.execute("select pg_advisory_xact_lock(hashtext('conclave.platform_config'))")


def append_platform_config(conn, changes: dict, *, changed_by: str, reason: str) -> dict:
    """Write the next version of the platform settings: the latest one with ``changes``, which must be JSON values.

    Everything not named is carried over, whatever columns the table has by then, so no caller can reset a setting it
    does not know about. Call ``lock_platform_config`` first, before reading what the change is based on.
    """
    latest = "select * from platform_config order by version desc limit 1"
    row = conn.execute(latest).fetchone()
    if not row:
        conn.execute("insert into platform_config (changed_by, reason) values ('system', 'initial defaults')")
        row = conn.execute(latest).fetchone()
    cols = [c for c in row if c not in ("version", "created_at")]  # those two are the new version's own
    unknown = set(changes) - set(cols)
    if unknown:
        raise ValueError(f"not a platform setting: {', '.join(sorted(unknown))}")
    names = ", ".join(cols)
    return conn.execute(
        f"""insert into platform_config ({names})
            select {names} from jsonb_populate_record(
              null::platform_config,
              (select to_jsonb(c) from platform_config c order by version desc limit 1) || %s::jsonb)
            returning *""",
        (json.dumps({**changes, "changed_by": changed_by, "reason": reason}),),
    ).fetchone()
