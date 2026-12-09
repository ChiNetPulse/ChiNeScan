"""Assign legacy rows to the sole administration owner without changing provenance."""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy import inspect, text

from chinescan.core.storage.owner_migration import owner_migration_report
from chinescan.core.storage.sqlite import metadata

revision = "0017_owner_user_id"
down_revision = "0016_phase6_governance"
branch_labels = None
depends_on = None


def _target_tables(connection: sa.Connection) -> list[str]:
    present = set(inspect(connection).get_table_names())
    tables = [
        name
        for name, table in metadata.tables.items()
        if name in present and "organization_id" in table.c and name != "organizations"
    ]
    for name in ("records", "organization_bootstrap_reports", "worker_leases"):
        if name in present and name not in tables:
            tables.append(name)
    return sorted(tables)


def _owner_id(connection: sa.Connection) -> str:
    report = owner_migration_report(connection)
    if not report["ready"]:
        details = "; ".join(report["blockers"])
        raise RuntimeError(f"Owner migration preflight failed: {details}")
    return str(report["owner_user_id"])


def _check_assigned(connection: sa.Connection, table_name: str, owner_id: str) -> None:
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
            f"Owner migration found {count} unassigned or differently owned rows in {table_name}."
        )


def upgrade() -> None:
    connection = op.get_bind()
    if connection.dialect.name == "sqlite":
        # pysqlite's legacy transaction mode may leave DDL outside the logical
        # Alembic transaction until a write occurs. Begin a real write
        # transaction before any schema change so failures roll back fully.
        connection.exec_driver_sql("BEGIN IMMEDIATE")
    owner_id = _owner_id(connection)
    dialect = connection.dialect.name
    for name in _target_tables(connection):
        columns = {column["name"] for column in inspect(connection).get_columns(name)}
        if "owner_user_id" not in columns:
            column_args = [sa.String(36)]
            if dialect == "postgresql":
                column_args.append(sa.ForeignKey("users.id", ondelete="RESTRICT"))
            op.add_column(
                name,
                sa.Column(
                    "owner_user_id",
                    *column_args,
                    nullable=False,
                    server_default=owner_id,
                ),
            )
        else:
            connection.execute(
                text(f'UPDATE "{name}" SET owner_user_id = :owner_id'),
                {"owner_id": owner_id},
            )
            column_info = next(
                column
                for column in inspect(connection).get_columns(name)
                if column["name"] == "owner_user_id"
            )
            if column_info["nullable"]:
                if dialect == "sqlite":
                    with op.batch_alter_table(name, recreate="always") as batch:
                        batch.alter_column(
                            "owner_user_id",
                            existing_type=sa.String(36),
                            nullable=False,
                        )
                else:
                    op.alter_column(
                        name,
                        "owner_user_id",
                        existing_type=sa.String(36),
                        nullable=False,
                    )
        _check_assigned(connection, name, owner_id)


def downgrade() -> None:
    connection = op.get_bind()
    for name in reversed(_target_tables(connection)):
        columns = {column["name"] for column in inspect(connection).get_columns(name)}
        if "owner_user_id" in columns:
            op.drop_column(name, "owner_user_id")
