# Deploy PR B and PR C together

Deploy PR B and PR C in one maintenance session. PR C adds invitation-only account creation and depends on PR B's partner role. Payments, plans, and quotas are not included.

The old backend must not run against the new schema. Keep the service stopped from backup through code replacement.

## Prepare and back up

1. Select the immutable release tag for the combined code and record its full commit SHA. Do not use `update.sh`; it deploys branches, while this guide deploys a detached tag checkout.
2. Stop the ChiNeScan service.
3. Create a custom-format backup with `pg_dump` (do not pass `--no-acl`):

   ```powershell
   & 'C:\Program Files\PostgreSQL\16\bin\pg_dump.exe' --format=custom --file='C:\backups\chinescan-before-pr-b-c.dump' 'postgresql://USER:PASS@HOST:5432/DATABASE'
   ```

4. Verify the archive can be read before proceeding:

   ```powershell
   & 'C:\Program Files\PostgreSQL\16\bin\pg_restore.exe' --list 'C:\backups\chinescan-before-pr-b-c.dump' | Out-File 'C:\backups\chinescan-before-pr-b-c.list'
   if ($LASTEXITCODE -ne 0) { throw 'Backup archive verification failed' }
   ```

## Preflight and migrate

5. Run `supabase/manual/platform_roles_preflight.sql` with `psql` and read its output. It can print `BLOCKED` while exiting with code 0; stop unless it says `READY`.
6. Apply PR B revision `0019_platform_partner_role` using `supabase/manual/platform_roles_upgrade.sql`.
7. Run `supabase/manual/platform_roles_verify.sql`; confirm the revision is `0019_platform_partner_role`.
8. Run `supabase/manual/platform_invitations_preflight.sql` with `psql` and read its output. Stop unless it says `READY`.
9. Apply PR C revision `0020_platform_invitations` using `supabase/manual/platform_invitations_upgrade.sql`.
10. Run both verify scripts: `supabase/manual/platform_roles_verify.sql` and `supabase/manual/platform_invitations_verify.sql`.
11. If verification does not show both `0019_platform_partner_role` and `0020_platform_invitations`, **do not start the service**. Follow rollback below.

Use full PostgreSQL tool paths. Example:

```powershell
& 'C:\Program Files\PostgreSQL\16\bin\psql.exe' 'postgresql://USER:PASS@HOST:5432/DATABASE' -v ON_ERROR_STOP=1 -f 'C:\app\supabase\manual\platform_invitations_preflight.sql'
```

## Deploy and smoke test

12. Check out the immutable tag in a detached checkout, install/sync the backend dependencies using the repository's documented process, and build the frontend assets.
13. Start the service and check `/api/health`.
14. Sign in as owner, create a partner invitation, and copy the one-time link. Open a private browser window, accept the invitation with the invited email and a strong password, then confirm the partner can run Code Assessment and does not see the Users screen.
15. Confirm the owner still sees Users administration and the partner can see only invitations they created.

## Rollback

If migration verification or smoke tests fail, keep the service stopped. Restore the pre-deployment backup into a **new database** and point the old release at that new database only after verifying the restore. Never restore a backup over the migrated database. Do not start the old backend against the new schema.
