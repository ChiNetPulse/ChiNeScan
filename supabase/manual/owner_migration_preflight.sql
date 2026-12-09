-- Read-only ownership migration report. Run on a verified local clone first.
-- The transaction is explicitly read-only and is rolled back at the end.
BEGIN TRANSACTION READ ONLY;

DO $$
DECLARE
  org_count bigint;
  admin_count bigint;
  user_count bigint;
  other_user_count bigint;
  owner_id varchar(36);
  active_superuser_count bigint;
  target record;
  singleton_table text;
  row_count bigint;
  orphan_count bigint;
BEGIN
  SELECT count(*) INTO org_count FROM public.organizations;
  SELECT count(*) INTO admin_count
    FROM public.organizations WHERE lower(name) = lower('ChiNeScan Administration');
  SELECT count(*) INTO user_count FROM public.users;
  SELECT owner_user_id INTO owner_id
    FROM public.organizations WHERE lower(name) = lower('ChiNeScan Administration');
  SELECT count(*) INTO other_user_count
    FROM public.users WHERE id IS DISTINCT FROM owner_id;
  SELECT count(*) INTO active_superuser_count
    FROM public.users
   WHERE id = owner_id AND status = 'active' AND platform_role = 'superuser';

  RAISE NOTICE 'Preflight counts: organizations=%, administration_organizations=%, users=%, other_users=%, active_superuser_owners=%',
    org_count, admin_count, user_count, other_user_count, active_superuser_count;
  RAISE NOTICE 'Resolved owner user ID: %', coalesce(owner_id, 'unresolved');
  FOR target IN SELECT id, name, owner_user_id FROM public.organizations ORDER BY id
  LOOP
    RAISE NOTICE 'Organization detail: id=%, name=%, owner_user_id=%',
      target.id, target.name, target.owner_user_id;
  END LOOP;
  FOR target IN SELECT id, status, platform_role FROM public.users ORDER BY id
  LOOP
    RAISE NOTICE 'User detail: id=%, status=%, platform_role=%',
      target.id, target.status, target.platform_role;
  END LOOP;

  FOR target IN
    SELECT DISTINCT c.table_name
      FROM information_schema.columns c
     WHERE c.table_schema = 'public'
       AND c.column_name = 'organization_id'
       AND c.table_name <> 'organizations'
     ORDER BY c.table_name
  LOOP
    EXECUTE format('SELECT count(*) FROM public.%I', target.table_name) INTO row_count;
    EXECUTE format(
      'SELECT count(*) FROM public.%I row_data WHERE row_data.organization_id IS NULL OR NOT EXISTS (SELECT 1 FROM public.organizations org WHERE org.id = row_data.organization_id)',
      target.table_name
    ) INTO orphan_count;
    RAISE NOTICE 'Table %: rows=%, orphan_rows=%', target.table_name, row_count, orphan_count;
  END LOOP;

  EXECUTE 'SELECT count(*) FROM public.records' INTO row_count;
  EXECUTE $query$
    SELECT count(*) FROM public.records r
     WHERE NOT EXISTS (
       SELECT 1 FROM public.record_ownership ownership
       JOIN public.organizations org ON org.id = ownership.organization_id
       WHERE ownership.record_type = r.record_type
         AND ownership.record_id = r.record_id
     )
  $query$ INTO orphan_count;
  RAISE NOTICE 'Table records: rows=%, orphan_rows=%', row_count, orphan_count;

  FOREACH singleton_table IN ARRAY ARRAY['organization_bootstrap_reports', 'worker_leases']
  LOOP
    IF to_regclass(format('public.%I', singleton_table)) IS NOT NULL THEN
      EXECUTE format('SELECT count(*) FROM public.%I', singleton_table) INTO row_count;
      RAISE NOTICE 'Table %: rows=%, orphan_rows=0 (sole owner)', singleton_table, row_count;
    END IF;
  END LOOP;

  IF org_count <> 1 OR admin_count <> 1 OR user_count <> 1 OR active_superuser_count <> 1 THEN
    RAISE NOTICE 'BLOCKED: owner migration requires exactly one organization, exactly one named administration organization, exactly one user, and that user must be its active superuser owner.';
  END IF;
END
$$;

ROLLBACK;
