BEGIN READ ONLY;

DO $$
DECLARE
  revision text;
  superuser_count bigint;
  role_check text;
BEGIN
  SELECT version_num INTO revision FROM public.alembic_version;
  IF revision <> '0019_platform_partner_role' THEN
    RAISE EXCEPTION 'Expected revision 0019_platform_partner_role, found %', revision;
  END IF;
  SELECT count(*) INTO superuser_count
    FROM public.users WHERE platform_role = 'superuser';
  IF superuser_count <> 1 THEN
    RAISE EXCEPTION 'Expected exactly one platform superuser, found %', superuser_count;
  END IF;
  SELECT pg_get_constraintdef(oid) INTO role_check
    FROM pg_constraint
   WHERE conrelid = 'public.users'::regclass
     AND conname = 'ck_users_platform_role';
  IF role_check IS NULL
     OR position('partner' IN role_check) = 0
     OR position('superuser' IN role_check) = 0
     OR position('user' IN role_check) = 0 THEN
    RAISE EXCEPTION 'Platform role check does not include user, partner, and superuser.';
  END IF;
  IF NOT EXISTS (
    SELECT 1
      FROM pg_index idx
      JOIN pg_class index_class ON index_class.oid = idx.indexrelid
      JOIN pg_namespace namespace ON namespace.oid = index_class.relnamespace
     WHERE namespace.nspname = 'public'
       AND index_class.relname = 'uq_users_single_platform_superuser'
       AND idx.indisunique
       AND position('platform_role' IN pg_get_expr(idx.indpred, idx.indrelid)) > 0
       AND position('superuser' IN pg_get_expr(idx.indpred, idx.indrelid)) > 0
  ) THEN
    RAISE EXCEPTION 'Single-superuser partial unique index is missing.';
  END IF;
END $$;

SELECT version_num AS verified_revision FROM public.alembic_version;
SELECT platform_role, count(*) AS account_count
  FROM public.users
 GROUP BY platform_role
 ORDER BY platform_role;

COMMIT;
