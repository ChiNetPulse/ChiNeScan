BEGIN;
SELECT version_num FROM public.alembic_version;
SELECT column_name, data_type, is_nullable, column_default
  FROM information_schema.columns
 WHERE table_schema='public' AND table_name='users' AND column_name='plan';
SELECT plan, count(*) AS account_count FROM public.users GROUP BY plan ORDER BY plan;
SELECT created_under_plan, count(*) AS record_count
  FROM public.record_ownership GROUP BY created_under_plan ORDER BY created_under_plan;
SELECT relrowsecurity, relforcerowsecurity
  FROM pg_class WHERE oid='public.usage_events'::regclass;
SELECT policyname, cmd FROM pg_policies
 WHERE schemaname='public' AND tablename='usage_events';
SELECT policyname, cmd FROM pg_policies
 WHERE schemaname='public' AND tablename='user_rate_limit_events';
SELECT indexname FROM pg_indexes
 WHERE schemaname='public' AND tablename='usage_events'
 ORDER BY indexname;
SELECT relrowsecurity, relforcerowsecurity
  FROM pg_class WHERE oid='public.user_rate_limit_events'::regclass;
SELECT policyname, cmd FROM pg_policies
 WHERE schemaname='public' AND tablename='user_rate_limit_events';
SELECT indexname FROM pg_indexes
 WHERE schemaname='public' AND tablename='user_rate_limit_events'
 ORDER BY indexname;
COMMIT;
