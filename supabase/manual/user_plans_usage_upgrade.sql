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
END $$;
ALTER TABLE public.users ADD COLUMN plan varchar(20) NOT NULL DEFAULT 'free';
ALTER TABLE public.record_ownership ADD COLUMN created_under_plan varchar(20) NOT NULL DEFAULT 'legacy';
ALTER TABLE public.users ADD CONSTRAINT ck_users_plan CHECK (plan IN ('free', 'premium', 'unlimited'));
UPDATE public.users SET plan='unlimited' WHERE platform_role IN ('superuser','partner');
CREATE TABLE public.usage_events (
  id varchar(36) PRIMARY KEY,
  owner_user_id varchar(36) NOT NULL REFERENCES public.users(id) ON DELETE RESTRICT,
  module varchar(40) NOT NULL,
  action varchar(40) NOT NULL DEFAULT 'scan',
  month_utc varchar(7) NOT NULL,
  job_id varchar(255),
  units integer NOT NULL DEFAULT 1 CONSTRAINT ck_usage_events_units_positive CHECK (units > 0),
  outcome varchar(24) NOT NULL CONSTRAINT ck_usage_events_outcome CHECK (outcome IN ('reserved','completed','failed_work','failed_no_work')),
  created_at varchar(40) NOT NULL,
  finalized_at varchar(40),
  CONSTRAINT uq_usage_event_job UNIQUE(owner_user_id,module,job_id)
);
CREATE INDEX ix_usage_events_owner_user_id ON public.usage_events(owner_user_id);
CREATE INDEX ix_usage_events_month_module ON public.usage_events(owner_user_id,month_utc,module);
CREATE TABLE public.user_rate_limit_events (
  id varchar(36) PRIMARY KEY,
  owner_user_id varchar(36) NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
  bucket varchar(80) NOT NULL,
  created_at varchar(40) NOT NULL
);
CREATE INDEX ix_user_rate_limit_owner_bucket_time
  ON public.user_rate_limit_events(owner_user_id,bucket,created_at);
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.usage_events TO chinescan_backend;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.user_rate_limit_events TO chinescan_backend;
ALTER TABLE public.usage_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.usage_events FORCE ROW LEVEL SECURITY;
CREATE POLICY usage_events_backend ON public.usage_events
  FOR ALL TO chinescan_backend
  USING (
    owner_user_id = NULLIF(current_setting('chinescan.user_id', true), '')
    OR EXISTS (
      SELECT 1 FROM public.users actor
      WHERE actor.id = NULLIF(current_setting('chinescan.user_id', true), '')
        AND actor.status='active' AND actor.platform_role='superuser'
    )
  )
  WITH CHECK (
    owner_user_id = NULLIF(current_setting('chinescan.user_id', true), '')
    OR EXISTS (
      SELECT 1 FROM public.users actor
      WHERE actor.id = NULLIF(current_setting('chinescan.user_id', true), '')
        AND actor.status='active' AND actor.platform_role='superuser'
    )
  );
ALTER TABLE public.user_rate_limit_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.user_rate_limit_events FORCE ROW LEVEL SECURITY;
CREATE POLICY user_rate_limit_events_backend ON public.user_rate_limit_events
  FOR ALL TO chinescan_backend
  USING (
    owner_user_id = NULLIF(current_setting('chinescan.user_id', true), '')
    OR EXISTS (
      SELECT 1 FROM public.users actor
      WHERE actor.id = NULLIF(current_setting('chinescan.user_id', true), '')
        AND actor.status='active' AND actor.platform_role='superuser'
    )
  )
  WITH CHECK (
    owner_user_id = NULLIF(current_setting('chinescan.user_id', true), '')
    OR EXISTS (
      SELECT 1 FROM public.users actor
      WHERE actor.id = NULLIF(current_setting('chinescan.user_id', true), '')
        AND actor.status='active' AND actor.platform_role='superuser'
    )
  );
UPDATE public.alembic_version SET version_num='0021_user_plans_and_usage'
 WHERE version_num='0020_platform_invitations';
COMMIT;
