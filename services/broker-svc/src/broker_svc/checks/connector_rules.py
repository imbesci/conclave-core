from __future__ import annotations

from typing import Any

from conclave_labels import Label, Mode, label_set_readable
from conclave_policy import check_platform_connector_policy, effective_label_mode, intern_label

from broker_svc.checks.feature_access import feature_denial
from broker_svc.denials import Denied
from broker_svc.task_context import TaskContext
from broker_svc.tool_call import ToolCall

_BUILTIN_SERVERS = frozenset({"store1", "docs", "crm", "actions", "sandbox"})


def check_connector(conn, call: ToolCall, context: TaskContext) -> None:
    """Refuse calls that the platform's connector policy, a feature flag or the connector's own rules exclude."""
    tools = [call.tool, "sandbox.export"] if call.tool == "sandbox.snapshot" else [call.tool]
    _check_platform_policy(conn, call, context, tools)
    _refuse_if(feature_denial(conn, context.task, context.space, call.server, tools))
    if call.server not in _BUILTIN_SERVERS:
        _check_configuration(call)
    if call.connector and call.connector.get("label_groups"):
        _check_data_label(conn, context.task, call.connector["label_groups"])
    if call.connector and call.connector.get("auth_type") == "user_oauth":
        _check_personal_sign_in(conn, call, call.connector, context.space)


def _refuse_if(reason: str | None) -> None:
    if reason:
        raise Denied(reason)


def _check_platform_policy(conn, call: ToolCall, context: TaskContext, tools: list[str]) -> None:
    config = conn.execute("select * from platform_config order by version desc limit 1").fetchone()
    _refuse_if(
        check_platform_connector_policy(
            conn,
            space_id=context.task["space_id"],
            division_id=context.space.get("division_id"),
            server=call.server,
            tool=call.tool,
            eff_tools=tools,
            is_write_connector=call.writes,
            pc=config,
            cc=call.connector,
        )
    )


def _check_configuration(call: ToolCall) -> None:
    connector = call.connector
    if not connector:
        raise Denied("connector configuration is missing")
    if (
        connector.get("auth_type") != "user_oauth"
        and not connector.get("label_groups")
        and not connector.get("is_public_data")
    ):
        raise Denied("connector data classification is required")
    if connector.get("access_mode") == "read_only":
        allowed = _read_only_tools(connector)
        if allowed and call.leaf not in allowed and call.leaf != "list":
            raise Denied(f"{call.tool} is not on this read-only connector's allowlist")


def _read_only_tools(connector: dict[str, Any]) -> set[str]:
    return {tool.split(".", 1)[-1] for tool in (connector.get("read_only_tools") or []) if tool}


def _check_data_label(conn, task: dict[str, Any], label_groups: list[str]) -> None:
    label_id = intern_label(conn, Label.of(all_of=sorted(label_groups)))
    epoch = conn.execute(
        "select permitted_label_ids from epoch where space_id = %s and epoch = %s",
        (task["space_id"], task["epoch"]),
    ).fetchone()
    if not epoch or not label_set_readable([label_id], set(epoch["permitted_label_ids"] or [])):
        raise Denied("connector data label exceeds epoch scope")


def _check_personal_sign_in(conn, call: ToolCall, connector: dict[str, Any], space: dict[str, Any]) -> None:
    """Connectors that use a person's own sign-in: shared rooms may only read what all their members could."""
    if space["kind"] == "division":
        raise Denied("per-user OAuth connectors cannot be used in division spaces")
    if space["kind"] != "private":
        return
    if not connector.get("allow_shared_room_reads"):
        raise Denied("per-user OAuth connector is restricted to personal spaces")
    members = [
        row["principal_id"]
        for row in conn.execute(
            """select m.principal_id from space_member m join principal p using (principal_id)
               where m.space_id = %s and p.active and not p.is_service""",
            (space["space_id"],),
        ).fetchall()
    ]
    if len(members) > 1:
        _check_shared_reading(conn, call, connector, space)
    connected = conn.execute(
        """select count(distinct principal_id)::int as n from encrypted_secret
           where scope_kind = 'connector_user' and connector_id = %s
             and principal_id = any(%s)
             and (expires_at is null or expires_at > now())""",
        (call.server, members),
    ).fetchone()["n"]
    if connected < len(members):
        raise Denied("all private-room members must connect this OAuth connector before shared reads")


def _check_shared_reading(conn, call: ToolCall, connector: dict[str, Any], space: dict[str, Any]) -> None:
    allowed = _read_only_tools(connector)
    if connector.get("access_mode") != "read_only" or not allowed:
        raise Denied(
            "shared-room per-user OAuth requires access_mode='read_only' and an explicit read_only_tools allowlist"
        )
    if call.leaf not in allowed and call.leaf != "list":
        raise Denied(f"{call.tool} is not on the approved read-only allowlist for shared rooms")
    if effective_label_mode(conn, space) == Mode.STRICT:
        raise Denied("strict-mode shared rooms cannot use per-user OAuth connectors")
