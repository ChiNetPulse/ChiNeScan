"""Add account plans and per-user monthly module usage."""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0021_user_plans_and_usage"
down_revision = "0020_platform_invitations"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("users", sa.Column("plan", sa.String(20), nullable=False, server_default="free"))
    op.add_column(
        "record_ownership",
        sa.Column("created_under_plan", sa.String(20), nullable=False, server_default="legacy"),
    )
    if op.get_bind().dialect.name == "postgresql":
        op.create_check_constraint(
            "ck_users_plan", "users", "plan IN ('free', 'premium', 'unlimited')"
        )
    else:
        op.execute(
            """
            CREATE TRIGGER users_plan_insert_guard
            BEFORE INSERT ON users WHEN NEW.plan NOT IN ('free', 'premium', 'unlimited')
            BEGIN SELECT RAISE(ABORT, 'invalid account plan'); END
            """
        )
        op.execute(
            """
            CREATE TRIGGER users_plan_update_guard
            BEFORE UPDATE OF plan ON users WHEN NEW.plan NOT IN ('free', 'premium', 'unlimited')
            BEGIN SELECT RAISE(ABORT, 'invalid account plan'); END
            """
        )
    op.execute(
        "UPDATE users SET plan = 'unlimited' WHERE platform_role IN ('superuser', 'partner')"
    )

    op.create_table(
        "usage_events",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("owner_user_id", sa.String(36), nullable=False),
        sa.Column("module", sa.String(40), nullable=False),
        sa.Column("action", sa.String(40), nullable=False, server_default="scan"),
        sa.Column("month_utc", sa.String(7), nullable=False),
        sa.Column("job_id", sa.String(255)),
        sa.Column("units", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("outcome", sa.String(24), nullable=False),
        sa.Column("created_at", sa.String(40), nullable=False),
        sa.Column("finalized_at", sa.String(40)),
        sa.ForeignKeyConstraint(["owner_user_id"], ["users.id"], ondelete="RESTRICT"),
        sa.CheckConstraint("units > 0", name="ck_usage_events_units_positive"),
        sa.CheckConstraint(
            "outcome IN ('reserved', 'completed', 'failed_work', 'failed_no_work')",
            name="ck_usage_events_outcome",
        ),
        sa.UniqueConstraint("owner_user_id", "module", "job_id", name="uq_usage_event_job"),
    )
    op.create_index("ix_usage_events_owner_user_id", "usage_events", ["owner_user_id"])
    op.create_index(
        "ix_usage_events_month_module",
        "usage_events",
        ["owner_user_id", "month_utc", "module"],
    )
    op.create_table(
        "user_rate_limit_events",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("owner_user_id", sa.String(36), nullable=False),
        sa.Column("bucket", sa.String(80), nullable=False),
        sa.Column("created_at", sa.String(40), nullable=False),
        sa.ForeignKeyConstraint(["owner_user_id"], ["users.id"], ondelete="CASCADE"),
    )
    op.create_index(
        "ix_user_rate_limit_owner_bucket_time",
        "user_rate_limit_events",
        ["owner_user_id", "bucket", "created_at"],
    )
    if op.get_bind().dialect.name == "postgresql":
        op.execute(
            "GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.usage_events TO chinescan_backend"
        )
        op.execute("ALTER TABLE public.usage_events ENABLE ROW LEVEL SECURITY")
        op.execute("ALTER TABLE public.usage_events FORCE ROW LEVEL SECURITY")
        op.execute(
            """
            CREATE POLICY usage_events_backend ON public.usage_events
            FOR ALL TO chinescan_backend
            USING (
              owner_user_id = NULLIF(current_setting('chinescan.user_id', true), '')
              OR EXISTS (
                SELECT 1 FROM public.users actor
                WHERE actor.id = NULLIF(current_setting('chinescan.user_id', true), '')
                  AND actor.status = 'active' AND actor.platform_role = 'superuser'
              )
            )
            WITH CHECK (
              owner_user_id = NULLIF(current_setting('chinescan.user_id', true), '')
              OR EXISTS (
                SELECT 1 FROM public.users actor
                WHERE actor.id = NULLIF(current_setting('chinescan.user_id', true), '')
                  AND actor.status = 'active' AND actor.platform_role = 'superuser'
              )
            )
            """
        )
        op.execute(
            "GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE "
            "public.user_rate_limit_events TO chinescan_backend"
        )
        op.execute("ALTER TABLE public.user_rate_limit_events ENABLE ROW LEVEL SECURITY")
        op.execute("ALTER TABLE public.user_rate_limit_events FORCE ROW LEVEL SECURITY")
        op.execute(
            """
            CREATE POLICY user_rate_limit_events_backend ON public.user_rate_limit_events
            FOR ALL TO chinescan_backend
            USING (
              owner_user_id = NULLIF(current_setting('chinescan.user_id', true), '')
              OR EXISTS (
                SELECT 1 FROM public.users actor
                WHERE actor.id = NULLIF(current_setting('chinescan.user_id', true), '')
                  AND actor.status = 'active' AND actor.platform_role = 'superuser'
              )
            )
            WITH CHECK (
              owner_user_id = NULLIF(current_setting('chinescan.user_id', true), '')
              OR EXISTS (
                SELECT 1 FROM public.users actor
                WHERE actor.id = NULLIF(current_setting('chinescan.user_id', true), '')
                  AND actor.status = 'active' AND actor.platform_role = 'superuser'
              )
            )
            """
        )


def downgrade() -> None:
    if op.get_bind().dialect.name == "postgresql":
        op.execute(
            "DROP POLICY IF EXISTS user_rate_limit_events_backend ON public.user_rate_limit_events"
        )
        op.execute("DROP POLICY IF EXISTS usage_events_backend ON public.usage_events")
    op.drop_index("ix_user_rate_limit_owner_bucket_time", table_name="user_rate_limit_events")
    op.drop_table("user_rate_limit_events")
    op.drop_index("ix_usage_events_month_module", table_name="usage_events")
    op.drop_index("ix_usage_events_owner_user_id", table_name="usage_events")
    op.drop_table("usage_events")
    if op.get_bind().dialect.name == "postgresql":
        op.drop_constraint("ck_users_plan", "users", type_="check")
    else:
        op.execute("DROP TRIGGER IF EXISTS users_plan_insert_guard")
        op.execute("DROP TRIGGER IF EXISTS users_plan_update_guard")
    op.drop_column("users", "plan")
    op.drop_column("record_ownership", "created_under_plan")
