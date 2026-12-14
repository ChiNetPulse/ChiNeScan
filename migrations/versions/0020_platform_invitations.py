"""Add invitation-only platform account provisioning."""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0020_platform_invitations"
down_revision = "0019_platform_partner_role"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "platform_invitations",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("email_normalized", sa.String(254), nullable=False),
        sa.Column("platform_role", sa.String(20), nullable=False),
        sa.Column("token_hash", sa.String(64), nullable=False, unique=True),
        sa.Column("invited_by_user_id", sa.String(36), nullable=False),
        sa.Column("owner_user_id", sa.String(36), nullable=False),
        sa.Column("expires_at", sa.String(40), nullable=False),
        sa.Column("used_at", sa.String(40)),
        sa.Column("revoked_at", sa.String(40)),
        sa.Column("accepted_by_user_id", sa.String(36)),
        sa.Column("created_at", sa.String(40), nullable=False),
        sa.CheckConstraint(
            "platform_role IN ('user', 'partner')", name="ck_platform_invitation_role"
        ),
        sa.ForeignKeyConstraint(["invited_by_user_id"], ["users.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["owner_user_id"], ["users.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["accepted_by_user_id"], ["users.id"], ondelete="RESTRICT"),
    )
    op.create_index(
        "ix_platform_invitations_email_normalized", "platform_invitations", ["email_normalized"]
    )
    op.create_index(
        "ix_platform_invitations_invited_by_user_id", "platform_invitations", ["invited_by_user_id"]
    )
    op.create_index(
        "ix_platform_invitations_owner_user_id", "platform_invitations", ["owner_user_id"]
    )
    op.create_index(
        "ix_platform_invitations_inviter_created",
        "platform_invitations",
        ["invited_by_user_id", "created_at"],
    )
    if op.get_bind().dialect.name == "postgresql":
        op.execute("""
            CREATE POLICY platform_personal_workspace_owner_membership_backend
            ON public.organization_memberships
            AS PERMISSIVE FOR INSERT TO chinescan_backend
            WITH CHECK (
              user_id = NULLIF(current_setting('chinescan.user_id', true), '')
              AND role = 'owner' AND status = 'active'
              AND EXISTS (
                SELECT 1 FROM public.organizations workspace
                 WHERE workspace.id = organization_id
                   AND workspace.owner_user_id = user_id
              )
            )
        """)
        op.execute(
            "GRANT SELECT, INSERT, UPDATE, DELETE "
            "ON TABLE public.auth_lockouts TO chinescan_backend"
        )
        op.execute("ALTER TABLE public.auth_lockouts FORCE ROW LEVEL SECURITY")
        op.execute("""
            CREATE POLICY auth_lockouts_application_backend ON public.auth_lockouts
            AS PERMISSIVE FOR ALL TO chinescan_backend
            USING (true) WITH CHECK (true)
        """)
        op.execute(
            "GRANT SELECT, INSERT, UPDATE, DELETE "
            "ON TABLE public.platform_invitations TO chinescan_backend"
        )
        op.execute("ALTER TABLE public.platform_invitations ENABLE ROW LEVEL SECURITY")
        op.execute("ALTER TABLE public.platform_invitations FORCE ROW LEVEL SECURITY")
        op.execute("""
            CREATE POLICY platform_invitations_owner_or_token_backend ON public.platform_invitations
            AS PERMISSIVE FOR ALL TO chinescan_backend
            USING (
              owner_user_id = NULLIF(current_setting('chinescan.user_id', true), '')
              OR token_hash = NULLIF(current_setting('chinescan.invitation_token_hash', true), '')
              OR EXISTS (
                SELECT 1 FROM public.users actor
                 WHERE actor.id = NULLIF(current_setting('chinescan.user_id', true), '')
                   AND actor.platform_role = 'superuser' AND actor.status = 'active'
              )
            )
            WITH CHECK (
              owner_user_id = NULLIF(current_setting('chinescan.user_id', true), '')
              OR token_hash = NULLIF(current_setting('chinescan.invitation_token_hash', true), '')
            )
        """)


def downgrade() -> None:
    if op.get_bind().dialect.name == "postgresql":
        op.execute(
            "DROP POLICY IF EXISTS platform_personal_workspace_owner_membership_backend "
            "ON public.organization_memberships"
        )
        op.execute(
            "DROP POLICY IF EXISTS auth_lockouts_application_backend ON public.auth_lockouts"
        )
        op.execute("ALTER TABLE public.auth_lockouts NO FORCE ROW LEVEL SECURITY")
        op.execute("REVOKE ALL ON TABLE public.auth_lockouts FROM chinescan_backend")
        op.execute(
            "DROP POLICY IF EXISTS platform_invitations_owner_or_token_backend "
            "ON public.platform_invitations"
        )
    op.drop_index("ix_platform_invitations_inviter_created", table_name="platform_invitations")
    op.drop_index("ix_platform_invitations_owner_user_id", table_name="platform_invitations")
    op.drop_index("ix_platform_invitations_invited_by_user_id", table_name="platform_invitations")
    op.drop_index("ix_platform_invitations_email_normalized", table_name="platform_invitations")
    op.drop_table("platform_invitations")
