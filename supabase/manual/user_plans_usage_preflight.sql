BEGIN;
DO $$
DECLARE owner_count integer;
DECLARE current_revision text;
BEGIN
  SELECT count(*) INTO owner_count FROM public.users WHERE platform_role = 'superuser' AND status = 'active';
  IF owner_count <> 1 THEN RAISE EXCEPTION 'BLOCKED: expected one active superuser'; END IF;
  SELECT version_num INTO current_revision FROM public.alembic_version;
  IF current_revision <> '0020_platform_invitations' THEN
    RAISE EXCEPTION 'BLOCKED: expected 0020_platform_invitations';
  END IF;
  IF EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema='public' AND table_name='users' AND column_name='plan')
     OR EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema='public' AND table_name='record_ownership' AND column_name='created_under_plan')
     OR to_regclass('public.usage_events') IS NOT NULL
     OR to_regclass('public.user_rate_limit_events') IS NOT NULL THEN
    RAISE EXCEPTION 'BLOCKED: plan or usage schema already exists';
  END IF;
END $$;
SELECT 'READY: 0021_user_plans_and_usage preflight passed' AS result;
COMMIT;
