-- Additive-only migration for Wallet Tracer watchlist (in-app only).
-- Does not alter any existing tables.

BEGIN;

CREATE TABLE IF NOT EXISTS public.wallet_watch (
  id varchar(36) PRIMARY KEY,
  owner_user_id varchar(36) NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
  organization_id varchar(36) NOT NULL DEFAULT '',
  address varchar(128) NOT NULL,
  family varchar(16) NOT NULL CONSTRAINT ck_wallet_watch_family CHECK (family IN ('evm', 'tron', 'bitcoin', 'solana')),
  label varchar(80) NOT NULL DEFAULT '',
  last_seen_tx_hash varchar(128),
  last_seen_timestamp varchar(40),
  last_checked_at varchar(40),
  created_at varchar(40) NOT NULL,
  CONSTRAINT uq_wallet_watch_owner_address UNIQUE (owner_user_id, address)
);

CREATE INDEX IF NOT EXISTS ix_wallet_watch_owner_created
  ON public.wallet_watch (owner_user_id, created_at);

REVOKE ALL ON TABLE public.wallet_watch FROM anon, authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.wallet_watch TO chinescan_backend;

ALTER TABLE public.wallet_watch ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.wallet_watch FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "wallet_watch_service_role" ON public.wallet_watch;
CREATE POLICY "wallet_watch_service_role" ON public.wallet_watch
  AS PERMISSIVE FOR ALL TO service_role
  USING (true)
  WITH CHECK (true);

DROP POLICY IF EXISTS "wallet_watch_backend" ON public.wallet_watch;
CREATE POLICY "wallet_watch_backend" ON public.wallet_watch
  FOR ALL TO chinescan_backend
  USING (
    owner_user_id = NULLIF(current_setting('chinescan.user_id', true), '')
    OR EXISTS (
      SELECT 1 FROM public.users actor
      WHERE actor.id = NULLIF(current_setting('chinescan.user_id', true), '')
        AND actor.status = 'active'
        AND actor.platform_role = 'superuser'
    )
  )
  WITH CHECK (
    owner_user_id = NULLIF(current_setting('chinescan.user_id', true), '')
    OR EXISTS (
      SELECT 1 FROM public.users actor
      WHERE actor.id = NULLIF(current_setting('chinescan.user_id', true), '')
        AND actor.status = 'active'
        AND actor.platform_role = 'superuser'
    )
  );

COMMIT;
