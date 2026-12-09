-- Read-only post-migration check for owner columns, assignments, and RLS.
BEGIN TRANSACTION READ ONLY;

DO $$
DECLARE
  owner_id varchar(36);
  revision varchar(32);
  target record;
  owner_column_count bigint;
  policy_count bigint;
  row_count bigint;
  bad_rows bigint;
  backend_role_exists boolean;
BEGIN
  SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'chinescan_backend')
    INTO backend_role_exists;
  SELECT version_num INTO revision FROM public.alembic_version;
  IF revision <> '0017_owner_user_id' THEN
    RAISE EXCEPTION 'expected schema revision 0017_owner_user_id; found %',
      coalesce(revision, 'none');
  END IF;

  SELECT owner_user_id INTO owner_id
    FROM public.organizations
   WHERE lower(name) = lower('ChiNeScan Administration');
  IF owner_id IS NULL THEN
    RAISE EXCEPTION 'administration organization owner could not be resolved';
  END IF;

  FOR target IN
    SELECT table_name
      FROM information_schema.columns
     WHERE table_schema = 'public'
       AND column_name = 'owner_user_id'
     ORDER BY table_name
  LOOP
    IF NOT EXISTS (
      SELECT 1 FROM information_schema.columns
       WHERE table_schema = 'public'
         AND table_name = target.table_name
         AND column_name = 'owner_user_id'
         AND is_nullable = 'NO'
    ) THEN
      RAISE EXCEPTION '%.%.owner_user_id is nullable', 'public', target.table_name;
    END IF;

    EXECUTE format(
      'SELECT count(*), count(*) FILTER (WHERE owner_user_id IS NULL OR owner_user_id <> %L) FROM public.%I',
      owner_id, target.table_name
    ) INTO row_count, bad_rows;
    IF bad_rows <> 0 THEN
      RAISE EXCEPTION '%.% has % rows with missing or unexpected owners',
        'public', target.table_name, bad_rows;
    END IF;

    IF NOT EXISTS (
      SELECT 1 FROM pg_class relation
       WHERE relation.oid = format('public.%I', target.table_name)::regclass
         AND relation.relrowsecurity
         AND relation.relforcerowsecurity
    ) THEN
      RAISE EXCEPTION 'RLS is not enabled and forced on %.%', 'public', target.table_name;
    END IF;
    IF NOT EXISTS (
      SELECT 1 FROM pg_policies policy
       WHERE policy.schemaname = 'public'
         AND policy.tablename = target.table_name
         AND policy.policyname = format('%s_owner_backend', target.table_name)
         AND (
           (backend_role_exists AND policy.roles @> ARRAY['chinescan_backend']::name[])
           OR (NOT backend_role_exists AND policy.roles @> ARRAY['public']::name[])
         )
    ) THEN
      RAISE EXCEPTION 'owner backend policy is missing on %.%', 'public', target.table_name;
    END IF;

    RAISE NOTICE 'Verified table %: rows=%, owner=%', target.table_name, row_count, owner_id;
  END LOOP;

  SELECT count(*) INTO owner_column_count
    FROM information_schema.columns
   WHERE table_schema = 'public' AND column_name = 'owner_user_id';
  SELECT count(*) INTO policy_count
    FROM pg_policies
   WHERE schemaname = 'public'
     AND policyname LIKE '%\_owner\_backend' ESCAPE '\'
     AND (
       (backend_role_exists AND roles @> ARRAY['chinescan_backend']::name[])
       OR (NOT backend_role_exists AND roles @> ARRAY['public']::name[])
     );
  IF owner_column_count <> policy_count THEN
    RAISE EXCEPTION 'owner columns=% but owner backend policies=%',
      owner_column_count, policy_count;
  END IF;
  RAISE NOTICE 'Verified revision %, owner columns %, owner backend policies %',
    revision, owner_column_count, policy_count;
END $$;

ROLLBACK;
