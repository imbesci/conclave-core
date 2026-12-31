from __future__ import annotations

from datetime import datetime

from conclave_service import new_id

_SECRET_SCOPES: dict[str, tuple[str, ...]] = {
    "provider": ("provider",),
    "connector": ("connector_id",),
    "connector_user": ("connector_id", "principal_id"),
    "event_source": ("event_source_id",),
    "file_source": ("file_source_id",),
    "file_source_user": ("file_source_id", "principal_id"),
}


def _secret_scope(scope_kind: str, owner: dict[str, str]) -> tuple[tuple[str, ...], list[str]]:
    cols = _SECRET_SCOPES[scope_kind]
    if set(owner) != set(cols):
        raise ValueError(f"a {scope_kind} secret is named by {', '.join(cols)}")
    return cols, [owner[c] for c in cols]


def _secret_where(scope_kind: str, owner: dict[str, str]) -> tuple[str, list[str]]:
    cols, values = _secret_scope(scope_kind, owner)
    return " and ".join(["scope_kind = %s", *(f"{c} = %s" for c in cols)]), [scope_kind, *values]


def load_secret(conn, scope_kind: str, **owner: str) -> dict | None:
    """The one stored secret of this owner, still sealed."""
    where, args = _secret_where(scope_kind, owner)
    return conn.execute(f"select * from encrypted_secret where {where}", args).fetchone()


def store_secret(
    conn,
    scope_kind: str,
    *,
    ciphertext: bytes,
    nonce: bytes,
    key_hint: str = "",
    account: str | None = None,
    expires_at: datetime | None = None,
    updated_by: str = "",
    **owner: str,
) -> dict:
    """Keep this owner's secret, in place of the one it had. ``account=None`` or ``""`` keeps the account there was.

    The returned row says ``fresh`` when the owner had none before.
    """
    cols, values = _secret_scope(scope_kind, owner)
    return conn.execute(
        f"""
        insert into encrypted_secret
          (secret_id, scope_kind, {", ".join(cols)}, ciphertext, nonce, key_hint, account, expires_at, updated_by)
        values (%s, %s, {", ".join("%s" for _ in cols)}, %s, %s, %s, %s, %s, %s)
        on conflict ({", ".join(cols)}) where scope_kind = '{scope_kind}' do update
          set ciphertext = excluded.ciphertext, nonce = excluded.nonce, key_hint = excluded.key_hint,
              account = case when excluded.account = '' then encrypted_secret.account else excluded.account end,
              expires_at = excluded.expires_at, updated_by = excluded.updated_by, updated_at = now()
        returning *, (xmax = 0) as fresh
        """,
        (
            new_id("sec"),
            scope_kind,
            *values,
            ciphertext,
            nonce,
            key_hint,
            account or "",
            expires_at,
            updated_by,
        ),
    ).fetchone()


def drop_secret(conn, scope_kind: str, **owner: str) -> list[dict]:
    """Delete the stored secret of this owner. Naming only some of the columns deletes for every owner that matches:
    ``drop_secret(conn, "connector_user", connector_id=...)`` signs everybody out of that connector."""
    cols = _SECRET_SCOPES[scope_kind]
    if not owner or set(owner) - set(cols):
        raise ValueError(f"a {scope_kind} secret is named by {', '.join(cols)}")
    where = " and ".join(["scope_kind = %s", *(f"{c} = %s" for c in owner)])
    return conn.execute(
        f"delete from encrypted_secret where {where} returning principal_id", [scope_kind, *owner.values()]
    ).fetchall()
