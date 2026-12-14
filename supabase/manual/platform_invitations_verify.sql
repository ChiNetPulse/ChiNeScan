BEGIN READ ONLY;

DO $$
DECLARE revision text; bad_roles bigint; rls_enabled boolean; rls_forced boolean;
        lockout_policy boolean; lockout_forced boolean;
        personal_membership_policy boolean;
BEGIN
  SELECT version_num INTO revision FROM public.alembic_version;
  IF revision <> '0020_platform_invitations' THEN
    RAISE EXCEPTION 'Expected revision 0020_platform_invitations, found %', revision;
  END IF;
  IF to_regclass('public.platform_invitations') IS NULL THEN
    RAISE EXCEPTION 'platform_invitations table is missing';
  END IF;
  SELECT count(*) INTO bad_roles FROM public.platform_invitations
   WHERE platform_role NOT IN ('user', 'partner');
  IF bad_roles <> 0 THEN RAISE EXCEPTION 'Found invalid platform invitation role'; END IF;
  SELECT relrowsecurity, relforcerowsecurity INTO rls_enabled, rls_forced
    FROM pg_class WHERE oid = 'public.platform_invitations'::regclass;
  IF NOT rls_enabled OR NOT rls_forced THEN RAISE EXCEPTION 'Invitation RLS is not enabled and forced'; END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname='public'
      AND tablename='platform_invitations'
      AND policyname='platform_invitations_owner_or_token_backend') THEN
    RAISE EXCEPTION 'Invitation RLS policy is missing';
  END IF;
  SELECT relforcerowsecurity INTO lockout_forced FROM pg_class
   WHERE oid = 'public.auth_lockouts'::regclass;
  SELECT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname='public'
      AND tablename='auth_lockouts'
      AND policyname='auth_lockouts_application_backend') INTO lockout_policy;
  IF NOT lockout_forced OR NOT lockout_policy THEN
    RAISE EXCEPTION 'Application rate-limit RLS policy is missing';
  END IF;
  SELECT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname='public'
      AND tablename='organization_memberships'
      AND policyname='platform_personal_workspace_owner_membership_backend')
    INTO personal_membership_policy;
  IF NOT personal_membership_policy THEN
    RAISE EXCEPTION 'Personal workspace membership bootstrap policy is missing';
  END IF;
END $$;

SELECT version_num AS verified_revision FROM public.alembic_version;
SELECT count(*) AS invitation_rows,
       count(*) FILTER (WHERE used_at IS NULL AND revoked_at IS NULL) AS pending_rows
  FROM public.platform_invitations;

COMMIT;
