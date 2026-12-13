-- PR A: remove the single-owner fallback from owner_user_id columns.
-- All application writers must supply the authenticated owner explicitly.
BEGIN;

CREATE OR REPLACE FUNCTION public.chinescan_bootstrap_first_superuser(
  p_email text,
  p_user_id text,
  p_organization_id text,
  p_token_hash text,
  p_expires_at double precision
) RETURNS TABLE(user_id text, created boolean)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  stamp text := clock_timestamp()::text;
BEGIN
  IF lower(trim(p_email)) <> 'cipherchi@proton.me' THEN
    RAISE EXCEPTION 'first administrator email is fixed';
  END IF;
  IF p_token_hash IS NULL OR length(p_token_hash) <> 64
     OR p_expires_at <= extract(epoch FROM clock_timestamp()) THEN
    RAISE EXCEPTION 'first administrator bootstrap material is invalid';
  END IF;
  IF EXISTS (SELECT 1 FROM public.users WHERE platform_role = 'superuser') THEN
    RAISE EXCEPTION 'first administrator already exists';
  END IF;
  IF EXISTS (SELECT 1 FROM public.users WHERE email_normalized = 'cipherchi@proton.me') THEN
    RAISE EXCEPTION 'first administrator email is already registered';
  END IF;

  INSERT INTO public.users (
    id, email_normalized, display_name, status, platform_role,
    auth_epoch, created_at, updated_at
  ) VALUES (
    p_user_id, 'cipherchi@proton.me', 'cipherchi@proton.me', 'active', 'superuser',
    md5(random()::text || clock_timestamp()::text), stamp, stamp
  );
  INSERT INTO public.organizations (
    id, name, slug, status, owner_user_id, created_at, updated_at
  ) VALUES (
    p_organization_id, 'ChineScan Administration',
    'chinescan-administration', 'active', p_user_id, stamp, stamp
  );
  INSERT INTO public.organization_memberships (
    id, organization_id, user_id, role, status, created_at, updated_at, owner_user_id
  ) VALUES (
    md5(random()::text || clock_timestamp()::text), p_organization_id, p_user_id,
    'owner', 'active', stamp, stamp, p_user_id
  );
  INSERT INTO public.user_credentials (
    user_id, password_hash, totp_enabled, totp_last_counter,
    totp_verify_failed_at, bootstrap_token_hash, bootstrap_expires_at,
    created_at, updated_at
  ) VALUES (
    p_user_id, NULL, 0, -1, '[]'::json, p_token_hash, p_expires_at, stamp, stamp
  );
  INSERT INTO public.organization_audit_events (
    id, organization_id, actor_user_id, action, resource_type, resource_id, created_at,
    owner_user_id
  ) VALUES (
    md5(random()::text || clock_timestamp()::text), p_organization_id, p_user_id,
    'platform.superuser_bootstrap_started', 'user', p_user_id, stamp, p_user_id
  );
  RETURN QUERY SELECT p_user_id, true;
END
$$;

CREATE OR REPLACE FUNCTION public.chinescan_complete_first_superuser_setup(
  p_token_hash text,
  p_password_hash text,
  p_auth_epoch text
) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  selected_user_id text;
  selected_org_id text;
  stamp text := clock_timestamp()::text;
BEGIN
  IF p_token_hash IS NULL OR length(p_token_hash) <> 64
     OR p_password_hash IS NULL OR length(p_password_hash) = 0
     OR p_auth_epoch IS NULL OR length(p_auth_epoch) = 0 THEN
    RAISE EXCEPTION 'first administrator setup material is invalid';
  END IF;
  SELECT credential.user_id, membership.organization_id
    INTO selected_user_id, selected_org_id
    FROM public.user_credentials credential
    JOIN public.users account ON account.id = credential.user_id
    JOIN public.organization_memberships membership
      ON membership.user_id = account.id AND membership.role = 'owner'
   WHERE account.email_normalized = 'cipherchi@proton.me'
     AND account.platform_role = 'superuser'
     AND account.status = 'active'
     AND credential.password_hash IS NULL
     AND credential.bootstrap_token_hash = p_token_hash
     AND credential.bootstrap_used_at IS NULL
     AND credential.bootstrap_expires_at > extract(epoch FROM clock_timestamp())
   FOR UPDATE;
  IF selected_user_id IS NULL THEN
    RAISE EXCEPTION 'first administrator setup token is invalid or expired';
  END IF;
  UPDATE public.user_credentials
     SET password_hash = p_password_hash,
         password_updated_at = stamp,
         bootstrap_used_at = extract(epoch FROM clock_timestamp()),
         updated_at = stamp
   WHERE user_id = selected_user_id;
  UPDATE public.users
     SET auth_epoch = p_auth_epoch, updated_at = stamp
   WHERE id = selected_user_id;
  INSERT INTO public.organization_audit_events (
    id, organization_id, actor_user_id, action, resource_type, resource_id, created_at,
    owner_user_id
  ) VALUES (
    md5(random()::text || clock_timestamp()::text), selected_org_id, selected_user_id,
    'platform.superuser_password_initialized', 'user', selected_user_id, stamp,
    selected_user_id
  );
  RETURN selected_user_id;
END
$$;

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
