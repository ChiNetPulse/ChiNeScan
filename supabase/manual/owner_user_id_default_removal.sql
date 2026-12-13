-- PR A: remove the single-owner fallback from owner_user_id columns.
-- All application writers must supply the authenticated owner explicitly.
BEGIN;

DO $$
DECLARE
  schema_revision varchar(48);
  revision_rows bigint;
  target record;
BEGIN
  SELECT version_num INTO schema_revision FROM public.alembic_version;
  IF schema_revision IS DISTINCT FROM '0017_owner_user_id' THEN
    RAISE EXCEPTION 'expected schema revision 0017_owner_user_id; found %',
      coalesce(schema_revision, 'none');
  END IF;

  FOR target IN
    SELECT table_name
      FROM information_schema.columns
     WHERE table_schema = 'public'
       AND column_name = 'owner_user_id'
       AND table_name <> 'organizations'
     ORDER BY table_name
  LOOP
    EXECUTE format(
      'ALTER TABLE public.%I ALTER COLUMN owner_user_id DROP DEFAULT',
      target.table_name
    );
  END LOOP;

  UPDATE public.alembic_version
     SET version_num = '0018_owner_defaults_removed'
   WHERE version_num = '0017_owner_user_id';
  GET DIAGNOSTICS revision_rows = ROW_COUNT;
  IF revision_rows <> 1 THEN
    RAISE EXCEPTION 'could not record revision 0018_owner_defaults_removed';
  END IF;
END $$;

COMMIT;
