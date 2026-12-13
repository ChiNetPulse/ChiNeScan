"""Remove fixed owner defaults after request-scoped ownership is enforced."""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy import inspect, text

revision = "0018_owner_defaults_removed"
down_revision = "0017_owner_user_id"
branch_labels = None
depends_on = None


_BOOTSTRAP_FIRST_SUPERUSER = """
CREATE OR REPLACE FUNCTION public.chinescan_bootstrap_first_superuser(
  p_email text,
  p_user_id text,
  p_organization_id text,
  p_token_hash text,
  p_expires_at double precision
) RETURNS TABLE(user_id text, created boolean)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  stamp text := clock_timestamp()::text;
BEGIN
  IF lower(trim(p_email)) <> 'cipherchi@proton.me' THEN
    RAISE EXCEPTION 'first administrator email is fixed';
  END IF;
  IF p_token_hash IS NULL OR length(p_token_hash) <> 64
     OR p_expires_at <= extract(epoch FROM clock_timestamp()) THEN
    RAISE EXCEPTION 'first administrator bootstrap material is invalid';
  END IF;
  IF EXISTS (SELECT 1 FROM public.users WHERE platform_role = 'superuser') THEN
    RAISE EXCEPTION 'first administrator already exists';
  END IF;
  IF EXISTS (SELECT 1 FROM public.users WHERE email_normalized = 'cipherchi@proton.me') THEN
    RAISE EXCEPTION 'first administrator email is already registered';
  END IF;

  INSERT INTO public.users (
    id, email_normalized, display_name, status, platform_role,
    auth_epoch, created_at, updated_at
  ) VALUES (
    p_user_id, 'cipherchi@proton.me', 'cipherchi@proton.me', 'active', 'superuser',
    md5(random()::text || clock_timestamp()::text), stamp, stamp
  );
  INSERT INTO public.organizations (
    id, name, slug, status, owner_user_id, created_at, updated_at
  ) VALUES (
    p_organization_id, 'ChineScan Administration',
    'chinescan-administration', 'active', p_user_id, stamp, stamp
  );
  INSERT INTO public.organization_memberships (
    id, organization_id, user_id, role, status, created_at, updated_at, owner_user_id
  ) VALUES (
    md5(random()::text || clock_timestamp()::text), p_organization_id, p_user_id,
    'owner', 'active', stamp, stamp, p_user_id
  );
  INSERT INTO public.user_credentials (
    user_id, password_hash, totp_enabled, totp_last_counter,
    totp_verify_failed_at, bootstrap_token_hash, bootstrap_expires_at,
    created_at, updated_at
  ) VALUES (
    p_user_id, NULL, 0, -1, '[]'::json, p_token_hash, p_expires_at, stamp, stamp
  );
  INSERT INTO public.organization_audit_events (
    id, organization_id, actor_user_id, action, resource_type, resource_id, created_at,
    owner_user_id
  ) VALUES (
    md5(random()::text || clock_timestamp()::text), p_organization_id, p_user_id,
    'platform.superuser_bootstrap_started', 'user', p_user_id, stamp, p_user_id
  );
  RETURN QUERY SELECT p_user_id, true;
END
$$
"""

_COMPLETE_FIRST_SUPERUSER_SETUP = """
CREATE OR REPLACE FUNCTION public.chinescan_complete_first_superuser_setup(
  p_token_hash text,
  p_password_hash text,
  p_auth_epoch text
) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  selected_user_id text;
  selected_org_id text;
  stamp text := clock_timestamp()::text;
BEGIN
  IF p_token_hash IS NULL OR length(p_token_hash) <> 64
     OR p_password_hash IS NULL OR length(p_password_hash) = 0
     OR p_auth_epoch IS NULL OR length(p_auth_epoch) = 0 THEN
    RAISE EXCEPTION 'first administrator setup material is invalid';
  END IF;
  SELECT credential.user_id, membership.organization_id
    INTO selected_user_id, selected_org_id
    FROM public.user_credentials credential
    JOIN public.users account ON account.id = credential.user_id
    JOIN public.organization_memberships membership
      ON membership.user_id = account.id AND membership.role = 'owner'
   WHERE account.email_normalized = 'cipherchi@proton.me'
     AND account.platform_role = 'superuser'
     AND account.status = 'active'
     AND credential.password_hash IS NULL
     AND credential.bootstrap_token_hash = p_token_hash
     AND credential.bootstrap_used_at IS NULL
     AND credential.bootstrap_expires_at > extract(epoch FROM clock_timestamp())
   FOR UPDATE;
  IF selected_user_id IS NULL THEN
    RAISE EXCEPTION 'first administrator setup token is invalid or expired';
  END IF;
  UPDATE public.user_credentials
     SET password_hash = p_password_hash,
         password_updated_at = stamp,
         bootstrap_used_at = extract(epoch FROM clock_timestamp()),
         updated_at = stamp
   WHERE user_id = selected_user_id;
  UPDATE public.users
     SET auth_epoch = p_auth_epoch, updated_at = stamp
   WHERE id = selected_user_id;
  INSERT INTO public.organization_audit_events (
    id, organization_id, actor_user_id, action, resource_type, resource_id, created_at,
    owner_user_id
  ) VALUES (
    md5(random()::text || clock_timestamp()::text), selected_org_id, selected_user_id,
    'platform.superuser_password_initialized', 'user', selected_user_id, stamp,
    selected_user_id
  );
  RETURN selected_user_id;
END
$$
"""


def _target_tables(connection: sa.Connection) -> list[str]:
    present = set(inspect(connection).get_table_names())
    return sorted(
        name
        for name in present
        if name != "organizations"
        and "owner_user_id" in {column["name"] for column in inspect(connection).get_columns(name)}
    )


def _administration_owner(connection: sa.Connection) -> str:
    owner = connection.execute(
        text(
            "SELECT organization.owner_user_id FROM organizations organization "
            "JOIN users ON users.id = organization.owner_user_id "
            "WHERE lower(organization.name) = lower(:name) "
            "AND users.platform_role = 'superuser' AND users.status = 'active'"
        ),
        {"name": "ChiNeScan Administration"},
    ).scalar_one_or_none()
    if not isinstance(owner, str) or not owner:
        raise RuntimeError("The active administration superuser could not be resolved.")
    return owner


def _assert_owner_only_rows(connection: sa.Connection, owner_id: str, table_name: str) -> None:
    count = int(
        connection.execute(
            text(
                f'SELECT count(*) FROM "{table_name}" '
                "WHERE owner_user_id IS NULL OR owner_user_id != :owner_id"
            ),
            {"owner_id": owner_id},
        ).scalar_one()
    )
    if count:
        raise RuntimeError(
            "Cannot restore the fixed owner default: "
            f"{table_name} contains {count} rows outside the administration owner."
        )


def _drop_sqlite_triggers(connection: sa.Connection) -> list[str]:
    statements = [
        str(row[0])
        for row in connection.execute(
            text("SELECT sql FROM sqlite_master WHERE type='trigger' AND sql IS NOT NULL")
        )
    ]
    for row in connection.execute(text("SELECT name FROM sqlite_master WHERE type='trigger'")):
        name = str(row[0]).replace('"', '""')
        connection.exec_driver_sql(f'DROP TRIGGER "{name}"')
    return statements


def _restore_sqlite_triggers(connection: sa.Connection, statements: list[str]) -> None:
    for statement in statements:
        connection.exec_driver_sql(statement)


def upgrade() -> None:
    connection = op.get_bind()
    if connection.dialect.name == "sqlite":
        connection.exec_driver_sql("BEGIN IMMEDIATE")
    _administration_owner(connection)
    if connection.dialect.name == "postgresql":
        connection.exec_driver_sql(_BOOTSTRAP_FIRST_SUPERUSER)
        connection.exec_driver_sql(_COMPLETE_FIRST_SUPERUSER_SETUP)
    triggers = _drop_sqlite_triggers(connection) if connection.dialect.name == "sqlite" else []
    for name in _target_tables(connection):
        column = next(
            item
            for item in inspect(connection).get_columns(name)
            if item["name"] == "owner_user_id"
        )
        if column["nullable"]:
            raise RuntimeError(f"{name}.owner_user_id must remain NOT NULL.")
        if connection.dialect.name == "sqlite":
            with op.batch_alter_table(name, recreate="always") as batch:
                batch.alter_column(
                    "owner_user_id",
                    existing_type=sa.String(36),
                    existing_nullable=False,
                    existing_server_default=column["default"],
                    server_default=None,
                )
        else:
            op.alter_column(
                name,
                "owner_user_id",
                existing_type=sa.String(36),
                existing_nullable=False,
                existing_server_default=column["default"],
                server_default=None,
            )
    if connection.dialect.name == "sqlite":
        _restore_sqlite_triggers(connection, triggers)


def downgrade() -> None:
    connection = op.get_bind()
    if connection.dialect.name == "sqlite":
        connection.exec_driver_sql("BEGIN IMMEDIATE")
    owner_id = _administration_owner(connection)
    tables = _target_tables(connection)
    # Check every table before DDL so a blocked downgrade changes neither rows nor schema.
    triggers = _drop_sqlite_triggers(connection) if connection.dialect.name == "sqlite" else []
    for name in tables:
        _assert_owner_only_rows(connection, owner_id, name)
    for name in tables:
        column = next(
            item
            for item in inspect(connection).get_columns(name)
            if item["name"] == "owner_user_id"
        )
        if connection.dialect.name == "sqlite":
            with op.batch_alter_table(name, recreate="always") as batch:
                batch.alter_column(
                    "owner_user_id",
                    existing_type=sa.String(36),
                    existing_nullable=False,
                    existing_server_default=column["default"],
                    server_default=sa.text(repr(owner_id)),
                )
        else:
            op.alter_column(
                name,
                "owner_user_id",
                existing_type=sa.String(36),
                existing_nullable=False,
                existing_server_default=column["default"],
                server_default=sa.text(repr(owner_id)),
            )
    if connection.dialect.name == "sqlite":
        _restore_sqlite_triggers(connection, triggers)
