# PR B deployment guide: platform roles and route policy

This release carries Alembic revision `0019_platform_partner_role` and its
matching manual Supabase SQL. It extends the platform role check to `user`,
`partner`, and `superuser`, and creates a partial unique index that permits one
superuser. It does not add invitations, plans, quotas, or payments. Vercel
production remains paused throughout this procedure.

Deploy PR B together with or after PR C: before invitations exist, the owner
cannot create a partner account, and PR B's role endpoint only changes an
existing account.

The PR B backend must not run against the old schema before the migration, and
the old backend must not run against the schema after the migration. Keep the
service stopped until the new code is checked out and dependencies are synced.

## Prepare the deployment tag

After PR B is reviewed and merged, replace the placeholder with its reviewed
merge SHA. Stop if the tag already exists or resolves to another commit.

```powershell
git fetch origin main
$mergeCommit = '<reviewed PR B merge SHA>'
git show --no-patch --oneline $mergeCommit
if (git tag --list pr-b-deploy) { throw 'Tag pr-b-deploy already exists; stop and inspect it.' }
git tag -a pr-b-deploy $mergeCommit -m 'Deploy PR B: platform roles and route policy'
git push origin refs/tags/pr-b-deploy
git rev-parse 'pr-b-deploy^{commit}'
```

Record the full tag commit SHA. Keep Vercel paused; do not change its settings or
trigger a production deployment.

## Deployment sequence

Follow this order exactly: stop service, back up the database, verify the
backup, run preflight, migrate, verify the migration, deploy code, start the
service, check health, and run the smoke test.

### 1. Stop the service

On the backend VM, record the running commit and stop the service:

```bash
sudo -u chinescan git -C /opt/chinescan rev-parse HEAD
sudo systemctl stop chinescan.service
sudo systemctl is-active chinescan.service
```

The final command should report `inactive`. Keep the service stopped through
backup, migration, verification, and code deployment.

### 2. Back up and verify the database

From PowerShell, configure `SUPABASE_DB_URL` through the approved secret
mechanism. It must use `postgresql://`. Never print the value. The commands use
full paths to PostgreSQL 17 tools; adjust the paths only if PostgreSQL is
installed elsewhere. The dump includes ACLs because `pg_dump` is not called
with `--no-acl`.

```powershell
$backupDir = 'C:\Backups\chinescan'
$pgDump = 'C:\Program Files\PostgreSQL\17\bin\pg_dump.exe'
$pgRestore = 'C:\Program Files\PostgreSQL\17\bin\pg_restore.exe'
$psql = 'C:\Program Files\PostgreSQL\17\bin\psql.exe'
if ($env:SUPABASE_DB_URL -notmatch '^postgresql://') { throw 'SUPABASE_DB_URL must use postgresql://.' }
New-Item -ItemType Directory -Force -Path $backupDir | Out-Null
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$dumpPath = Join-Path $backupDir "chinescan-pr-b-$stamp.dump"
& $pgDump --format=custom --no-owner --file $dumpPath --dbname $env:SUPABASE_DB_URL
if ($LASTEXITCODE -ne 0) { throw 'pg_dump failed; stop here.' }
if (!(Test-Path -LiteralPath $dumpPath) -or (Get-Item -LiteralPath $dumpPath).Length -le 0) { throw 'Backup is missing or empty.' }
$toc = & $pgRestore --list $dumpPath
if ($LASTEXITCODE -ne 0 -or !$toc) { throw 'pg_restore --list failed; stop here.' }
Get-Item -LiteralPath $dumpPath | Select-Object FullName, Length, LastWriteTime
```

Keep this backup outside the repository. Do not continue unless it exists, has
nonzero size, and `pg_restore --list` succeeds.

### 3. Run and read the preflight

Run the read-only SQL against the same database. Read its complete output:
`BLOCKED` can be printed even when `psql` exits with code 0. It must show
revision `0018_owner_defaults_removed`, exactly one active superuser, exactly
one superuser total, and no unexpected platform role. Stop if it says `BLOCKED`
or any condition is not met.

```powershell
$preflightOutput = & $psql --set ON_ERROR_STOP=1 --dbname $env:SUPABASE_DB_URL --file supabase/manual/platform_roles_preflight.sql 2>&1
$preflightOutput
if ($LASTEXITCODE -ne 0) { throw 'Role preflight command failed.' }
if (($preflightOutput -join "`n") -match 'BLOCKED') { throw 'Role preflight is blocked; do not migrate.' }
```

### 4. Apply revision 0019

The SQL script has its own transaction and checks the current revision, role
values, and superuser count. Do not run the organization/engagement/governance
drop migration.

```powershell
& $psql --set ON_ERROR_STOP=1 --dbname $env:SUPABASE_DB_URL --file supabase/manual/platform_roles_upgrade.sql
if ($LASTEXITCODE -ne 0) { throw 'Role migration failed; keep the service stopped.' }
```

### 5. Verify the migration

The verifier is read-only. Confirm it reports
`0019_platform_partner_role`, one superuser, the expanded role check, and the
partial unique index. If verification fails or the revision is not
`0019_platform_partner_role`, do not start the service; follow rollback.

```powershell
& $psql --set ON_ERROR_STOP=1 --dbname $env:SUPABASE_DB_URL --file supabase/manual/platform_roles_verify.sql
if ($LASTEXITCODE -ne 0) { throw 'Role migration verification failed; do not start the service.' }
```

### 6. Deploy the new backend code

`update.sh` deploys branches. This release uses a detached checkout of the
immutable tag instead, so do not also run `update.sh`. On the backend VM, fetch
and check out the tag while the service remains stopped, then sync dependencies
and confirm the checked-out commit:

```bash
sudo -u chinescan git -C /opt/chinescan fetch origin refs/tags/pr-b-deploy:refs/tags/pr-b-deploy
sudo -u chinescan git -C /opt/chinescan checkout --detach pr-b-deploy
sudo -u chinescan env -C /opt/chinescan \
  HOME=/var/lib/chinescan \
  XDG_CACHE_HOME=/var/lib/chinescan/.cache \
  UV_CACHE_DIR=/var/lib/chinescan/.cache/uv \
  UV_PYTHON_INSTALL_DIR=/var/lib/chinescan/python \
  UV_NO_CONFIG=1 \
  /usr/local/bin/uv sync --frozen --no-dev --extra postgres --python 3.12
sudo -u chinescan git -C /opt/chinescan rev-parse HEAD
```

The reported commit must equal the full SHA recorded for `pr-b-deploy`. Do not
start the old backend against the new schema.

### 7. Start and check health

```bash
sudo systemctl start chinescan.service
sudo systemctl is-active chinescan.service
curl --fail --silent --show-error --max-time 5 http://127.0.0.1:8765/api/health
```

If the service is not active or health does not succeed, stop and follow
rollback.

### 8. Smoke test

Sign in as the owner and confirm existing scans remain available, a new scan is
created, role administration is available only to the owner, partner and user
requests are separated by account, and `/api/fs`, diagnostics, integrations,
and settings remain owner-only. Confirm partner access to Nmap/Nuclei does not
enable either scanner: both remain disabled by default, and target
authorization, Nmap target hardening/cooldown, readiness, and isolation checks
remain required. Do not run an active scan without authorization for its target.

After PR C is deployed, sign in as the owner and confirm the Users page and
owner administration pages are visible. Invitations and public-user plans are
not in PR B. Do not invite partners or
public users through legacy organization invitation endpoints; partner
invitations are deferred to PR C and the legacy flow remains owner-only.

## Rollback

Do not restore over the migrated database. Stop the service, provision a **new
database**, and restore the pre-migration dump there. Keep the migrated database
unchanged for investigation. Ensure required database roles and grants exist in
the new database because the dump includes ACLs. Set
`ROLLBACK_DATABASE_URL` through the approved secret mechanism; it must use
`postgresql://` and must never be printed.

```powershell
$rollbackUrl = $env:ROLLBACK_DATABASE_URL
if ($rollbackUrl -notmatch '^postgresql://') { throw 'ROLLBACK_DATABASE_URL must use postgresql://.' }
& $pgRestore --exit-on-error --no-owner --dbname $rollbackUrl $dumpPath
if ($LASTEXITCODE -ne 0) { throw 'Restore failed; keep the service stopped.' }
```

Only after the restore is confirmed should the backend VM check out the recorded
pre-PR B commit, point the backend configuration at the new database through
the approved secret mechanism, sync that version's dependencies, and start the
service. Keep the migrated database and backup until rollback is reviewed.
