"""Remove fixed owner defaults after request-scoped ownership is enforced."""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy import inspect, text

revision = "0018_owner_defaults_removed"
down_revision = "0017_owner_user_id"
branch_labels = None
depends_on = None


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
