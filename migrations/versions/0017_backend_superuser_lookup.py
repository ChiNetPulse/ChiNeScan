"""Allow chinescan_backend to look up the platform superuser without RLS context.

The users table is RLS-protected and chinescan_backend has no SELECT policy on
it.  OrganizationService.load_platform_superuser() must be able to find the
superuser user_id at app construction time (before any session context exists).

For PostgreSQL/Supabase this migration:
  1. Creates a SECURITY DEFINER function chinescan_get_platform_superuser()
     that runs as the schema owner and returns (user_id, organization_id) for
     the active platform superuser.  Callable by chinescan_backend.
  2. For SQLite the function does not exist; the existing direct query already
     works because SQLite has no RLS.
"""

from alembic import op

revision = "0017_backend_superuser_lookup"
down_revision = "0016_phase6_governance"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return  # SQLite: existing direct query works fine

    op.execute(
        """
        CREATE OR REPLACE FUNCTION public.chinescan_get_platform_superuser()
        RETURNS TABLE(user_id text, organization_id text)
        LANGUAGE sql
        STABLE
        SECURITY DEFINER
        SET search_path = public, pg_temp
        AS $$
          SELECT
            u.id::text,
            om.organization_id::text
          FROM public.users u
          JOIN public.organization_memberships om
            ON om.user_id = u.id
           AND om.status  = 'active'
           AND om.role     = 'owner'
          JOIN public.organizations o
            ON o.id     = om.organization_id
           AND o.status = 'active'
          WHERE u.platform_role = 'superuser'
            AND u.status        = 'active'
          LIMIT 1;
        $$;
        """
    )
    op.execute(
        "GRANT EXECUTE ON FUNCTION public.chinescan_get_platform_superuser() TO chinescan_backend;"
    )


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return
    op.execute("DROP FUNCTION IF EXISTS public.chinescan_get_platform_superuser();")
