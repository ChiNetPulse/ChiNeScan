BEGIN;

DO $$
DECLARE current_revision text; owner_count bigint; active_owner_count bigint;
BEGIN
  SELECT version_num INTO current_revision FROM public.alembic_version;
  IF current_revision <> '0019_platform_partner_role' THEN
    RAISE EXCEPTION 'Expected revision 0019_platform_partner_role, found %', current_revision;
  END IF;
  SELECT count(*), count(*) FILTER (WHERE status = 'active')
    INTO owner_count, active_owner_count
    FROM public.users WHERE platform_role = 'superuser';
  IF owner_count <> 1 OR active_owner_count <> 1 THEN
    RAISE EXCEPTION 'Expected exactly one active platform owner';
  END IF;
END $$;

GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.auth_lockouts TO chinescan_backend;
ALTER TABLE public.auth_lockouts FORCE ROW LEVEL SECURITY;
CREATE POLICY auth_lockouts_application_backend ON public.auth_lockouts
  AS PERMISSIVE FOR ALL TO chinescan_backend USING (true) WITH CHECK (true);

CREATE POLICY platform_personal_workspace_owner_membership_backend
  ON public.organization_memberships AS PERMISSIVE FOR INSERT TO chinescan_backend
  WITH CHECK (
    user_id = NULLIF(current_setting('chinescan.user_id', true), '')
    AND role = 'owner' AND status = 'active'
    AND EXISTS (
      SELECT 1 FROM public.organizations workspace
       WHERE workspace.id = organization_id AND workspace.owner_user_id = user_id
    )
  );

CREATE TABLE public.platform_invitations (
  id varchar(36) PRIMARY KEY,
  email_normalized varchar(254) NOT NULL,
  platform_role varchar(20) NOT NULL
    CONSTRAINT ck_platform_invitation_role CHECK (platform_role IN ('user', 'partner')),
  token_hash varchar(64) NOT NULL UNIQUE,
  invited_by_user_id varchar(36) NOT NULL REFERENCES public.users(id) ON DELETE RESTRICT,
  owner_user_id varchar(36) NOT NULL REFERENCES public.users(id) ON DELETE RESTRICT,
  expires_at varchar(40) NOT NULL,
  used_at varchar(40), revoked_at varchar(40),
  accepted_by_user_id varchar(36) REFERENCES public.users(id) ON DELETE RESTRICT,
  created_at varchar(40) NOT NULL
);
CREATE INDEX ix_platform_invitations_email_normalized ON public.platform_invitations(email_normalized);
CREATE INDEX ix_platform_invitations_invited_by_user_id ON public.platform_invitations(invited_by_user_id);
CREATE INDEX ix_platform_invitations_owner_user_id ON public.platform_invitations(owner_user_id);
CREATE INDEX ix_platform_invitations_inviter_created ON public.platform_invitations(invited_by_user_id, created_at);
ALTER TABLE public.platform_invitations ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.platform_invitations FORCE ROW LEVEL SECURITY;
CREATE POLICY platform_invitations_owner_or_token_backend ON public.platform_invitations
  AS PERMISSIVE FOR ALL TO chinescan_backend
  USING (
    owner_user_id = NULLIF(current_setting('chinescan.user_id', true), '')
    OR token_hash = NULLIF(current_setting('chinescan.invitation_token_hash', true), '')
    OR EXISTS (
      SELECT 1 FROM public.users actor
       WHERE actor.id = NULLIF(current_setting('chinescan.user_id', true), '')
         AND actor.platform_role = 'superuser' AND actor.status = 'active'
    )
  )
  WITH CHECK (
    owner_user_id = NULLIF(current_setting('chinescan.user_id', true), '')
    OR token_hash = NULLIF(current_setting('chinescan.invitation_token_hash', true), '')
  );
GRANT SELECT, INSERT, UPDATE, DELETE ON public.platform_invitations TO chinescan_backend;
UPDATE public.alembic_version SET version_num = '0020_platform_invitations';

COMMIT;
