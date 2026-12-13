BEGIN;

DO $$
DECLARE
  current_revision text;
  superuser_count bigint;
  active_superuser_count bigint;
BEGIN
  SELECT version_num INTO current_revision FROM public.alembic_version;
  IF current_revision <> '0018_owner_defaults_removed' THEN
    RAISE EXCEPTION 'Expected revision 0018_owner_defaults_removed, found %', current_revision;
  END IF;
  SELECT count(*) INTO superuser_count
    FROM public.users WHERE platform_role = 'superuser';
  SELECT count(*) INTO active_superuser_count
    FROM public.users WHERE platform_role = 'superuser' AND status = 'active';
  IF superuser_count <> 1 OR active_superuser_count <> 1 THEN
    RAISE EXCEPTION 'Expected exactly one active platform superuser, found % total and % active',
      superuser_count, active_superuser_count;
  END IF;
  IF EXISTS (SELECT 1 FROM public.users WHERE platform_role NOT IN ('user', 'superuser')) THEN
    RAISE EXCEPTION 'Unexpected platform roles are present.';
  END IF;
END $$;

ALTER TABLE public.users DROP CONSTRAINT ck_users_platform_role;
ALTER TABLE public.users
  ADD CONSTRAINT ck_users_platform_role
  CHECK (platform_role IN ('user', 'partner', 'superuser'));
CREATE UNIQUE INDEX uq_users_single_platform_superuser
  ON public.users (platform_role)
  WHERE platform_role = 'superuser';

UPDATE public.alembic_version SET version_num = '0019_platform_partner_role';

COMMIT;
