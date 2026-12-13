"""Allow partner platform roles and enforce one superuser."""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0019_platform_partner_role"
down_revision = "0018_owner_defaults_removed"
branch_labels = None
depends_on = None


def _change_role_check(expression: str) -> None:
    bind = op.get_bind()
    if bind.dialect.name == "sqlite":
        foreign_keys_enabled = bool(bind.execute(sa.text("PRAGMA foreign_keys")).scalar())
        with op.get_context().autocommit_block():
            if foreign_keys_enabled:
                bind.execute(sa.text("PRAGMA foreign_keys=OFF"))
            try:
                with op.batch_alter_table("users", recreate="always") as batch:
                    batch.drop_constraint("ck_users_platform_role", type_="check")
                    batch.create_check_constraint("ck_users_platform_role", expression)
            finally:
                if foreign_keys_enabled:
                    bind.execute(sa.text("PRAGMA foreign_keys=ON"))
        return
    op.drop_constraint("ck_users_platform_role", "users", type_="check")
    op.create_check_constraint("ck_users_platform_role", "users", expression)


def _require_one_superuser() -> None:
    total, active = (
        op.get_bind()
        .execute(
            sa.text(
                "SELECT COUNT(*), SUM(CASE WHEN status = 'active' THEN 1 ELSE 0 END) "
                "FROM users WHERE platform_role = 'superuser'"
            )
        )
        .one()
    )
    if total != 1 or active != 1:
        raise RuntimeError(
            "Expected exactly one active platform superuser; "
            f"found {total} total and {active or 0} active."
        )


def upgrade() -> None:
    _require_one_superuser()
    _change_role_check("platform_role IN ('user', 'partner', 'superuser')")
    op.create_index(
        "uq_users_single_platform_superuser",
        "users",
        ["platform_role"],
        unique=True,
        sqlite_where=sa.text("platform_role = 'superuser'"),
        postgresql_where=sa.text("platform_role = 'superuser'"),
    )


def downgrade() -> None:
    bind = op.get_bind()
    _require_one_superuser()
    partner_count = bind.execute(
        sa.text("SELECT COUNT(*) FROM users WHERE platform_role = 'partner'")
    ).scalar_one()
    if partner_count:
        raise RuntimeError("Cannot downgrade while partner platform accounts exist.")
    op.drop_index("uq_users_single_platform_superuser", table_name="users")
    _change_role_check("platform_role IN ('user', 'superuser')")
