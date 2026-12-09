-- Single-user ownership stage. Run after the read-only owner migration report
-- has been reviewed on a verified local database copy.
BEGIN;

DO $$
DECLARE
  org_count bigint;
  admin_count bigint;
  user_count bigint;
  owner_count bigint;
  owner_id varchar(36);
  organization_details text;
  user_details text;
  target record;
  orphan_count bigint;
  mismatch_count bigint;
  schema_revision varchar(32);
  revision_rows bigint;
  policy_row record;
  fk_name text;
  singleton_table text;
  policy_grantee text;
BEGIN
  policy_grantee := CASE
    WHEN EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'chinescan_backend')
      THEN 'TO chinescan_backend'
    ELSE 'TO PUBLIC'
  END;

  SELECT version_num INTO schema_revision FROM public.alembic_version;
  IF schema_revision IS NULL OR schema_revision NOT IN (
    '0016_phase6_governance', '0017_owner_user_id'
  ) THEN
    RAISE EXCEPTION 'owner migration expected schema revision 0016_phase6_governance or 0017_owner_user_id; found %',
      coalesce(schema_revision, 'none');
  END IF;

  SELECT count(*) INTO org_count FROM public.organizations;
  SELECT count(*) INTO admin_count
    FROM public.organizations
   WHERE lower(name) = lower('ChiNeScan Administration');
  SELECT count(*) INTO user_count FROM public.users;
  SELECT owner_user_id INTO owner_id
    FROM public.organizations
   WHERE lower(name) = lower('ChiNeScan Administration');
  SELECT count(*) INTO owner_count
    FROM public.users
   WHERE id = owner_id AND status = 'active' AND platform_role = 'superuser';
  SELECT string_agg(format('%s:%s(owner=%s)', id, name, owner_user_id), ', ' ORDER BY id)
    INTO organization_details FROM public.organizations;
  SELECT string_agg(format('%s:%s/%s', id, status, platform_role), ', ' ORDER BY id)
    INTO user_details FROM public.users;

  IF org_count <> 1 OR admin_count <> 1 OR user_count <> 1 OR owner_count <> 1 THEN
    RAISE EXCEPTION
      'owner migration preflight blocked: organizations=%, administration_organizations=%, users=%, resolved_superuser_owners=%, organization_details=[%], user_details=[%]',
      org_count, admin_count, user_count, owner_count, organization_details, user_details;
  END IF;

  -- Check every organization-keyed table before making any schema change.
  FOR target IN
    SELECT DISTINCT c.table_name
      FROM information_schema.columns c
     WHERE c.table_schema = 'public'
       AND c.column_name = 'organization_id'
       AND c.table_name <> 'organizations'
     ORDER BY c.table_name
  LOOP
    EXECUTE format(
      'SELECT count(*) FROM public.%I row_data WHERE row_data.organization_id IS NULL OR NOT EXISTS (SELECT 1 FROM public.organizations org WHERE org.id = row_data.organization_id)',
      target.table_name
    ) INTO orphan_count;
    IF orphan_count <> 0 THEN
      RAISE EXCEPTION 'owner migration preflight blocked: %.organization_id has % orphan rows',
        target.table_name, orphan_count;
    END IF;
  END LOOP;

  SELECT count(*) INTO orphan_count
    FROM public.records r
   WHERE NOT EXISTS (
     SELECT 1
       FROM public.record_ownership ownership
       JOIN public.organizations org ON org.id = ownership.organization_id
      WHERE ownership.record_type = r.record_type
        AND ownership.record_id = r.record_id
   );
  IF orphan_count <> 0 THEN
    RAISE EXCEPTION 'owner migration preflight blocked: records has % rows without an organization owner', orphan_count;
  END IF;

  -- Assign the sole existing owner to all organization-keyed rows. Provenance
  -- fields such as created_by and requester_user_id are intentionally untouched.
  FOR target IN
    SELECT DISTINCT c.table_name
      FROM information_schema.columns c
     WHERE c.table_schema = 'public'
       AND c.column_name = 'organization_id'
       AND c.table_name <> 'organizations'
     ORDER BY c.table_name
  LOOP
    EXECUTE format(
      'ALTER TABLE public.%I ADD COLUMN IF NOT EXISTS owner_user_id varchar(36) DEFAULT %L NOT NULL',
      target.table_name, owner_id
    );
    EXECUTE format(
      'SELECT count(*) FROM public.%I WHERE owner_user_id IS NULL OR owner_user_id <> %L',
      target.table_name, owner_id
    ) INTO mismatch_count;
    IF mismatch_count <> 0 THEN
      RAISE EXCEPTION 'owner migration blocked: %.owner_user_id has % mismatched rows',
        target.table_name, mismatch_count;
    END IF;
    EXECUTE format(
      'ALTER TABLE public.%I ALTER COLUMN owner_user_id SET NOT NULL',
      target.table_name
    );
    EXECUTE format(
      'ALTER TABLE public.%I ALTER COLUMN owner_user_id SET DEFAULT %L',
      target.table_name, owner_id
    );
    fk_name := format('%s_owner_user_id_fkey', target.table_name);
    IF NOT EXISTS (
      SELECT 1 FROM pg_constraint
       WHERE conrelid = format('public.%I', target.table_name)::regclass
         AND conname = fk_name
    ) THEN
      EXECUTE format(
        'ALTER TABLE public.%I ADD CONSTRAINT %I FOREIGN KEY (owner_user_id) REFERENCES public.users(id) ON DELETE RESTRICT',
        target.table_name, fk_name
      );
    END IF;
  END LOOP;

  -- Generic records map through record_ownership. The transaction has already
  -- verified that each record has exactly one resolvable legacy organization.
  EXECUTE format(
    'ALTER TABLE public.records ADD COLUMN IF NOT EXISTS owner_user_id varchar(36) DEFAULT %L NOT NULL',
    owner_id
  );
  SELECT count(*) INTO mismatch_count
    FROM public.records WHERE owner_user_id IS NULL OR owner_user_id <> owner_id;
  IF mismatch_count <> 0 THEN
    RAISE EXCEPTION 'owner migration blocked: records.owner_user_id has % mismatched rows', mismatch_count;
  END IF;
  ALTER TABLE public.records ALTER COLUMN owner_user_id SET NOT NULL;
  EXECUTE format(
    'ALTER TABLE public.records ALTER COLUMN owner_user_id SET DEFAULT %L',
    owner_id
  );
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
     WHERE conrelid = 'public.records'::regclass
       AND conname = 'records_owner_user_id_fkey'
  ) THEN
    ALTER TABLE public.records
      ADD CONSTRAINT records_owner_user_id_fkey
      FOREIGN KEY (owner_user_id) REFERENCES public.users(id) ON DELETE RESTRICT;
  END IF;

  FOREACH singleton_table IN ARRAY ARRAY['organization_bootstrap_reports', 'worker_leases']
  LOOP
    IF to_regclass(format('public.%I', singleton_table)) IS NOT NULL THEN
      EXECUTE format(
        'ALTER TABLE public.%I ADD COLUMN IF NOT EXISTS owner_user_id varchar(36) DEFAULT %L NOT NULL',
        singleton_table, owner_id
      );
      EXECUTE format(
        'ALTER TABLE public.%I ALTER COLUMN owner_user_id SET NOT NULL',
        singleton_table
      );
      EXECUTE format(
        'ALTER TABLE public.%I ALTER COLUMN owner_user_id SET DEFAULT %L',
        singleton_table, owner_id
      );
      EXECUTE format(
        'SELECT count(*) FROM public.%I WHERE owner_user_id IS NULL OR owner_user_id <> %L',
        singleton_table, owner_id
      ) INTO mismatch_count;
      IF mismatch_count <> 0 THEN
        RAISE EXCEPTION 'owner migration blocked: %.owner_user_id has % mismatched rows',
          singleton_table, mismatch_count;
      END IF;
      fk_name := format('%s_owner_user_id_fkey', singleton_table);
      IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
         WHERE conrelid = format('public.%I', singleton_table)::regclass
           AND conname = fk_name
      ) THEN
        EXECUTE format(
          'ALTER TABLE public.%I ADD CONSTRAINT %I FOREIGN KEY (owner_user_id) REFERENCES public.users(id) ON DELETE RESTRICT',
          singleton_table, fk_name
        );
      END IF;
    END IF;
  END LOOP;

  -- Organizations already have owner_user_id. Replace membership RLS with
  -- owner checks on all row-bearing tables for the single-user stage.
  FOR target IN
    SELECT c.table_name
      FROM information_schema.columns c
     WHERE c.table_schema = 'public'
       AND c.column_name = 'owner_user_id'
     GROUP BY c.table_name
     ORDER BY c.table_name
  LOOP
    EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY', target.table_name);
    EXECUTE format('ALTER TABLE public.%I FORCE ROW LEVEL SECURITY', target.table_name);
    FOR policy_row IN
      SELECT policyname FROM pg_policies
       WHERE schemaname = 'public'
         AND tablename = target.table_name
         AND (
           policyname = format('%s_owner_backend', target.table_name)
           OR roles @> ARRAY['chinescan_backend']::name[]
         )
    LOOP
      EXECUTE format('DROP POLICY %I ON public.%I', policy_row.policyname, target.table_name);
    END LOOP;
    EXECUTE format(
      'CREATE POLICY %I ON public.%I FOR ALL %s USING (owner_user_id = NULLIF(current_setting(''chinescan.user_id'', true), '''')) WITH CHECK (owner_user_id = NULLIF(current_setting(''chinescan.user_id'', true), ''''))',
      format('%s_owner_backend', target.table_name), target.table_name, policy_grantee
    );
    EXECUTE format(
      'CREATE INDEX IF NOT EXISTS %I ON public.%I (owner_user_id)',
      left(format('ix_%s_owner_user_id', target.table_name), 63), target.table_name
    );
  END LOOP;

  UPDATE public.alembic_version
     SET version_num = '0017_owner_user_id'
   WHERE version_num = '0016_phase6_governance';
  GET DIAGNOSTICS revision_rows = ROW_COUNT;
  IF revision_rows = 0 AND schema_revision <> '0017_owner_user_id' THEN
    RAISE EXCEPTION 'could not record owner migration revision';
  END IF;
END $$;

COMMIT;
