-- Read-only verification for PR A revision 0018.
BEGIN TRANSACTION READ ONLY;

DO $$
DECLARE
  schema_revision varchar(48);
  target record;
  actual_default text;
  nullable_value text;
  rls_enabled boolean;
  rls_forced boolean;
  expected_role name;
  bootstrap_definition text;
  setup_definition text;
BEGIN
  SELECT version_num INTO schema_revision FROM public.alembic_version;
  IF schema_revision IS DISTINCT FROM '0018_owner_defaults_removed' THEN
    RAISE EXCEPTION 'expected revision 0018_owner_defaults_removed; found %',
      coalesce(schema_revision, 'none');
  END IF;
  SELECT pg_get_functiondef(
    'public.chinescan_bootstrap_first_superuser(text,text,text,text,double precision)'::regprocedure
  ) INTO bootstrap_definition;
  SELECT pg_get_functiondef(
    'public.chinescan_complete_first_superuser_setup(text,text,text)'::regprocedure
  ) INTO setup_definition;
  IF position('owner_user_id' IN bootstrap_definition) = 0
     OR position('owner_user_id' IN setup_definition) = 0 THEN
    RAISE EXCEPTION 'first-superuser bootstrap writers do not set owner_user_id explicitly';
  END IF;
  expected_role := CASE
    WHEN EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'chinescan_backend')
      THEN 'chinescan_backend'::name
    ELSE 'public'::name
  END;

  FOR target IN
    SELECT table_name
      FROM information_schema.columns
     WHERE table_schema = 'public'
       AND column_name = 'owner_user_id'
       AND table_name <> 'organizations'
     ORDER BY table_name
  LOOP
    SELECT column_default, is_nullable
      INTO actual_default, nullable_value
      FROM information_schema.columns
     WHERE table_schema = 'public'
       AND table_name = target.table_name
       AND column_name = 'owner_user_id';
    IF actual_default IS NOT NULL OR nullable_value <> 'NO' THEN
      RAISE EXCEPTION '%.owner_user_id default=% nullable=%',
        target.table_name, actual_default, nullable_value;
    END IF;
    SELECT relation.relrowsecurity, relation.relforcerowsecurity
      INTO rls_enabled, rls_forced
      FROM pg_class relation
      JOIN pg_namespace namespace ON namespace.oid = relation.relnamespace
     WHERE namespace.nspname = 'public'
       AND relation.relname = target.table_name;
    IF NOT coalesce(rls_enabled, false) OR NOT coalesce(rls_forced, false) THEN
      RAISE EXCEPTION 'RLS is not enabled and forced on %', target.table_name;
    END IF;
    IF NOT EXISTS (
      SELECT 1 FROM pg_policies policy
       WHERE policy.schemaname = 'public'
         AND policy.tablename = target.table_name
         AND policy.policyname = format('%s_owner_backend', target.table_name)
         AND policy.roles @> ARRAY[expected_role]::name[]
         AND policy.qual LIKE '%chinescan.user_id%'
         AND policy.with_check LIKE '%chinescan.user_id%'
    ) THEN
      RAISE EXCEPTION 'per-user RLS policy is missing on %', target.table_name;
    END IF;
    RAISE NOTICE 'Verified %: owner_user_id is NOT NULL without a default', target.table_name;
  END LOOP;
END $$;

ROLLBACK;
