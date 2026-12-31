from __future__ import annotations

from typing import Any

from conclave_labels import Label, label_set_readable
from conclave_policy import intern_label

from session_svc.config.connector_ids import _BUILTIN_MCP_SERVERS
from session_svc.config.connector_urls import connector_permits_space
from session_svc.spaces.epochs import epoch_info


def connector_servers_for_room(conn, space: dict[str, Any], config: dict[str, Any]) -> list[str]:
    """Custom connectors that an agent may use in this room."""
    unavailable = _BUILTIN_MCP_SERVERS | set(config.get("disabled_servers") or [])
    division_id = space.get("division_id")
    ceiling = _division_tools(conn, division_id)
    connectors = conn.execute("select * from connector_config where enabled = true and url <> ''").fetchall()
    return [
        connector["server_id"]
        for connector in connectors
        if connector["server_id"] not in unavailable
        and connector_permits_space(connector, space["space_id"], division_id)
        and _within_ceiling(connector["server_id"], ceiling)
        and _is_classified(connector)
        and _data_label_fits(conn, connector, space)
        and _sign_in_fits(conn, connector, space)
    ]


def _division_tools(conn, division_id: str | None) -> list[str]:
    if not division_id:
        return []
    division = conn.execute(
        "select enabled_tools from division where division_id = %s", (division_id,)
    ).fetchone()
    return list((division and division["enabled_tools"]) or [])


def _within_ceiling(server: str, ceiling: list[str]) -> bool:
    return not ceiling or any(tool == "*" or tool.startswith(f"{server}.") for tool in ceiling)


def _is_classified(connector: dict[str, Any]) -> bool:
    return bool(
        connector.get("auth_type") == "user_oauth"
        or connector.get("label_groups")
        or connector.get("is_public_data")
    )


def _data_label_fits(conn, connector: dict[str, Any], space: dict[str, Any]) -> bool:
    if not connector.get("label_groups"):
        return True
    label_id = intern_label(conn, Label.of(all_of=sorted(connector["label_groups"])))
    epoch = epoch_info(conn, space["space_id"], space["current_epoch"])
    return bool(epoch) and label_set_readable([label_id], set(epoch["permitted_label_ids"]))


def _sign_in_fits(conn, connector: dict[str, Any], space: dict[str, Any]) -> bool:
    """A connector that uses a person's own sign-in only fits shared rooms when it is limited to safe reads."""
    if connector.get("auth_type") != "user_oauth" or space["kind"] not in ("division", "private"):
        return True
    if space["kind"] == "division":
        return False
    people = conn.execute(
        """select count(*)::int as n from space_member m join principal p using (principal_id)
           where m.space_id = %s and p.active and not p.is_service""",
        (space["space_id"],),
    ).fetchone()["n"]
    return people <= 1 or bool(
        connector.get("allow_shared_room_reads")
        and connector.get("access_mode") == "read_only"
        and connector.get("read_only_tools")
    )
