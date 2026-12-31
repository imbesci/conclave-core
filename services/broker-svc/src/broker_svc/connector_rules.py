from __future__ import annotations

from conclave_contracts import TaskTokenRequest
from conclave_labels import Label, Mode, label_set_readable
from conclave_policy import check_platform_connector_policy, effective_label_mode, intern_label

from broker_svc.feature_access import _broker_feature_denial


def _check_connector_rules(
    req: TaskTokenRequest, server, denial: str | None, conn, task, space_row, cc, leaf, is_write_connector
) -> str | None:
    eff_tools = [req.tool, "sandbox.export"] if req.tool == "sandbox.snapshot" else [req.tool]
    if not denial:
        pc = conn.execute("select * from platform_config order by version desc limit 1").fetchone()
        denial = check_platform_connector_policy(
            conn,
            space_id=task["space_id"],
            division_id=space_row.get("division_id") if space_row else None,
            server=server,
            tool=req.tool,
            eff_tools=eff_tools,
            is_write_connector=is_write_connector,
            pc=pc,
            cc=cc,
        )
    if not denial:
        denial = _broker_feature_denial(conn, task, space_row, server, eff_tools)
    _BUILTIN_SERVERS = frozenset({"store1", "docs", "crm", "actions", "sandbox"})
    if not denial and server not in _BUILTIN_SERVERS:
        if not cc:
            denial = "connector configuration is missing"
        elif (
            cc.get("auth_type") != "user_oauth"
            and not cc.get("label_groups")
            and not cc.get("is_public_data")
        ):
            denial = "connector data classification is required"
        elif cc.get("access_mode") == "read_only":
            ro_tools = {t.split(".", 1)[-1] for t in (cc.get("read_only_tools") or []) if t}
            if ro_tools and leaf not in ro_tools and leaf != "list":
                denial = f"{req.tool} is not on this read-only connector's allowlist"
    if not denial and cc and cc.get("label_groups"):
        conn_lid = intern_label(conn, Label.of(all_of=sorted(cc["label_groups"])))
        ep_latest = conn.execute(
            "select permitted_label_ids from epoch where space_id = %s and epoch = %s",
            (task["space_id"], task["epoch"]),
        ).fetchone()
        if not ep_latest or not label_set_readable([conn_lid], set(ep_latest["permitted_label_ids"] or [])):
            denial = "connector data label exceeds epoch scope"
    if not denial and cc and cc.get("auth_type") == "user_oauth" and space_row:
        if space_row["kind"] == "division":
            denial = "per-user OAuth connectors cannot be used in division spaces"
        elif space_row["kind"] == "private":
            if not cc.get("allow_shared_room_reads"):
                denial = "per-user OAuth connector is restricted to personal spaces"
            else:
                active_m = [
                    r["principal_id"]
                    for r in conn.execute(
                        """select m.principal_id from space_member m join principal p using (principal_id)
                               where m.space_id = %s and p.active and not p.is_service""",
                        (task["space_id"],),
                    ).fetchall()
                ]
                if len(active_m) > 1:
                    ro_tools = {t.split(".", 1)[-1] for t in (cc.get("read_only_tools") or []) if t}
                    if cc.get("access_mode") != "read_only" or not ro_tools:
                        denial = "shared-room per-user OAuth requires access_mode='read_only' and an explicit read_only_tools allowlist"
                    elif leaf not in ro_tools and leaf != "list":
                        denial = f"{req.tool} is not on the approved read-only allowlist for shared rooms"
                    elif effective_label_mode(conn, space_row) == Mode.STRICT:
                        denial = "strict-mode shared rooms cannot use per-user OAuth connectors"
                if not denial:
                    connected_n = conn.execute(
                        """select count(distinct principal_id)::int as n from encrypted_secret
                               where scope_kind = 'connector_user' and connector_id = %s
                                 and principal_id = any(%s)
                                 and (expires_at is null or expires_at > now())""",
                        (server, active_m),
                    ).fetchone()["n"]
                    if connected_n < len(active_m):
                        denial = (
                            "all private-room members must connect this OAuth connector before shared reads"
                        )
    return denial
