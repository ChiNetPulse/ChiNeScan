"""Read-only preflight for the single-user ownership migration."""

from __future__ import annotations

from typing import Any

from sqlalchemy import inspect, text
from sqlalchemy.engine import Connection

from chinescan.core.storage.sqlite import metadata

ADMIN_ORGANIZATION_NAME = "ChiNeScan Administration"


def _table_names(connection: Connection) -> set[str]:
    return set(inspect(connection).get_table_names())


def owner_migration_report(connection: Connection) -> dict[str, Any]:
    """Report row and orphan counts without changing the database."""

    present = _table_names(connection)
    required = {"organizations", "users", "records", "record_ownership"}
    missing = sorted(required - present)
    if missing:
        return {
            "ready": False,
            "owner_user_id": None,
            "blockers": [f"required tables are missing: {', '.join(missing)}"],
            "counts": {},
            "tables": [],
        }

    organization_count = int(
        connection.execute(text("SELECT count(*) FROM organizations")).scalar_one()
    )
    organization_rows = connection.execute(
        text("SELECT id, name, owner_user_id FROM organizations ORDER BY id")
    ).all()
    admin_rows = connection.execute(
        text("SELECT id, owner_user_id FROM organizations WHERE lower(name) = :name ORDER BY id"),
        {"name": ADMIN_ORGANIZATION_NAME.casefold()},
    ).all()
    user_rows = connection.execute(
        text("SELECT id, platform_role, status FROM users ORDER BY id")
    ).all()
    owner_value = admin_rows[0].owner_user_id if len(admin_rows) == 1 else None
    owner_id = str(owner_value) if owner_value else None
    owner_rows = [row for row in user_rows if str(row.id) == owner_id]
    blockers: list[str] = []
    if organization_count != 1:
        blockers.append(f"expected exactly one organization; found {organization_count}")
    if len(admin_rows) != 1:
        blockers.append(
            f"expected exactly one {ADMIN_ORGANIZATION_NAME!r} organization; "
            f"found {len(admin_rows)}"
        )
    if len(user_rows) != 1:
        blockers.append(f"expected exactly one user account; found {len(user_rows)}")
    if len(owner_rows) != 1:
        blockers.append(
            "the administration organization owner does not resolve to exactly one user"
        )
    elif owner_rows[0].platform_role != "superuser":
        blockers.append("the administration organization owner is not the superuser")
    elif owner_rows[0].status != "active":
        blockers.append("the administration organization owner is not active")

    table_reports: list[dict[str, Any]] = []
    for name in sorted(present):
        if name in {"alembic_version", "users", "organizations"}:
            continue
        if name not in metadata.tables:
            continue
        table = metadata.tables[name]
        if "organization_id" in table.c:
            count = int(connection.execute(text(f'SELECT count(*) FROM "{name}"')).scalar_one())
            orphan_count = int(
                connection.execute(
                    text(
                        f'SELECT count(*) FROM "{name}" AS data_row '
                        "WHERE data_row.organization_id IS NULL OR NOT EXISTS "
                        "(SELECT 1 FROM organizations AS org "
                        "WHERE org.id = data_row.organization_id)"
                    )
                ).scalar_one()
            )
            source = "organizations.owner_user_id via organization_id"
        elif name == "records":
            count = int(connection.execute(text("SELECT count(*) FROM records")).scalar_one())
            orphan_count = int(
                connection.execute(
                    text(
                        "SELECT count(*) FROM records AS data_row WHERE NOT EXISTS ("
                        "SELECT 1 FROM record_ownership AS ownership "
                        "JOIN organizations AS org ON org.id = ownership.organization_id "
                        "WHERE ownership.record_type = data_row.record_type "
                        "AND ownership.record_id = data_row.record_id)"
                    )
                ).scalar_one()
            )
            source = "record_ownership.organization_id → organizations.owner_user_id"
        elif name in {"organization_bootstrap_reports", "worker_leases"}:
            count = int(connection.execute(text(f'SELECT count(*) FROM "{name}"')).scalar_one())
            orphan_count = 0
            source = "sole ChiNeScan Administration owner"
        else:
            continue
        table_reports.append(
            {"table": name, "rows": count, "orphan_rows": orphan_count, "source": source}
        )

    orphan_total = sum(int(row["orphan_rows"]) for row in table_reports)
    if orphan_total:
        blockers.append(f"{orphan_total} rows have no organization owner and cannot be assigned")

    return {
        "ready": not blockers,
        "owner_user_id": owner_id,
        "counts": {
            "organizations": organization_count,
            "administration_organizations": len(admin_rows),
            "users": len(user_rows),
            "other_users": max(0, len(user_rows) - len(owner_rows)),
            "orphan_rows": orphan_total,
        },
        "organization_details": [
            {"id": str(row.id), "name": row.name, "owner_user_id": str(row.owner_user_id)}
            for row in organization_rows
        ],
        "user_details": [
            {"id": str(row.id), "platform_role": row.platform_role, "status": row.status}
            for row in user_rows
        ],
        "blockers": blockers,
        "tables": table_reports,
    }
