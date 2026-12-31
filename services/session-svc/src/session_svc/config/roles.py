from __future__ import annotations

from conclave_service import ServiceIdentity


def _is_internal_system_caller(identity: ServiceIdentity, actor: str) -> bool:
    """Allow actor='system' ONLY from internal core/seed callers — NEVER via edge-api."""
    if actor != "system":
        return False
    if identity.name in ("edge", "conclave-edge-api"):
        return False
    if identity.namespace is not None:
        return f"{identity.namespace}:{identity.name}" == "core:conclave-core"
    return True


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
    from session_svc.access.viewer_access.rooms import require_active_principal

    return require_active_principal(conn, principal_id)
