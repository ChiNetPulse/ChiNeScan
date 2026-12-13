# PR A deployment guide: per-user ownership

This release carries SQLite/Alembic revision `0018_owner_defaults_removed`
and the matching manual Supabase SQL. It removes the fixed owner fallback only
after all application inserts derive `owner_user_id` from the authenticated
requester. It also updates the first-superuser bootstrap functions to provide
explicit owner ids before defaults are removed. No organization, engagement,
or governance table is dropped.

Do not run this guide against a production database from this repository session.
The commands below are for the owner to use during an approved deployment.

Before deployment, fetch `origin/main`, confirm the reviewed PR A merge commit,
and create the immutable `pr-a-deploy` tag. Stop if that tag already exists:

```powershell
git fetch origin main
$mergeCommit = '<reviewed PR A merge SHA>'
git show --no-patch --oneline $mergeCommit
if (git tag --list pr-a-deploy) { throw 'Tag pr-a-deploy already exists; stop and inspect it.' }
git tag -a pr-a-deploy $mergeCommit -m 'Deploy PR A: per-user ownership'
git push origin refs/tags/pr-a-deploy
git rev-parse 'pr-a-deploy^{commit}'
```

Record and verify the full tag commit SHA before continuing.

## Prepare and back up

Follow this order: stop the service, back up the database, verify the backup,
run preflight, migrate, verify the migration, deploy the code, start the service,
check health, and run the smoke test. Keep the service stopped through migration
verification.

On the Oracle VM, record the running commit and stop the service:

```bash
sudo -u chinescan git -C /opt/chinescan rev-parse HEAD
sudo systemctl stop chinescan.service
sudo systemctl is-active chinescan.service
```

From PowerShell, configure `SUPABASE_DB_URL` through the approved secret
mechanism. Do not echo it. Keep the backup outside the repository and call the
PostgreSQL tools by full path:

```powershell
$backupDir = 'C:\Backups\chinescan'
$pgDump = 'C:\Program Files\PostgreSQL\17\bin\pg_dump.exe'
$pgRestore = 'C:\Program Files\PostgreSQL\17\bin\pg_restore.exe'
$psql = 'C:\Program Files\PostgreSQL\17\bin\psql.exe'
if ($env:SUPABASE_DB_URL -notmatch '^postgresql://') { throw 'SUPABASE_DB_URL must use postgresql://.' }
New-Item -ItemType Directory -Force -Path $backupDir | Out-Null
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$dumpPath = Join-Path $backupDir "chinescan-pr-a-$stamp.dump"
& $pgDump --format=custom --no-owner --file $dumpPath --dbname $env:SUPABASE_DB_URL
if ($LASTEXITCODE -ne 0) { throw 'pg_dump failed.' }
if (!(Test-Path -LiteralPath $dumpPath) -or (Get-Item -LiteralPath $dumpPath).Length -le 0) { throw 'Backup is missing or empty.' }
$toc = & $pgRestore --list $dumpPath
if ($LASTEXITCODE -ne 0 -or !$toc) { throw 'pg_restore --list failed.' }
```

## Preflight

Using the same URL and `psql` executable, run the existing read-only owner
preflight and inspect the current revision, owner columns, defaults, and row
counts. The preflight may print `BLOCKED` while returning exit code 0; capture
and read its complete output. Stop if it reports `BLOCKED`, if the revision is
not `0017_owner_user_id`, if any owner column is nullable, or if any table with
an owner column is missing. The migration does not reassign existing rows.

```powershell
$preflightOutput = & $psql --set ON_ERROR_STOP=1 --dbname $env:SUPABASE_DB_URL --file supabase/manual/owner_migration_preflight.sql 2>&1
$preflightOutput
if ($LASTEXITCODE -ne 0) { throw 'PR A owner preflight failed.' }
if (($preflightOutput -join "`n") -match 'BLOCKED') { throw 'PR A owner preflight is blocked.' }
& $psql --set ON_ERROR_STOP=1 --dbname $env:SUPABASE_DB_URL --command "SELECT version_num FROM public.alembic_version; SELECT table_name, is_nullable, column_default FROM information_schema.columns WHERE table_schema='public' AND column_name='owner_user_id' ORDER BY table_name;"
if ($LASTEXITCODE -ne 0) { throw 'PR A preflight failed.' }
```

## Migrate and verify

The manual SQL contains its own transaction. Do not wrap it in another
single-transaction option. It updates first-superuser bootstrap writers, removes
defaults only from non-organization `owner_user_id` columns, and advances the
recorded revision. The organization owner field is not changed.

```powershell
& $psql --set ON_ERROR_STOP=1 --dbname $env:SUPABASE_DB_URL --file supabase/manual/owner_user_id_default_removal.sql
if ($LASTEXITCODE -ne 0) { throw 'PR A schema migration failed.' }
& $psql --set ON_ERROR_STOP=1 --dbname $env:SUPABASE_DB_URL --file supabase/manual/owner_user_id_default_removal_verify.sql
if ($LASTEXITCODE -ne 0) { throw 'PR A read-only verification failed.' }
```

Review the verifier output. It must show revision
`0018_owner_defaults_removed`, NOT NULL owner fields with no defaults,
forced row-level security using `chinescan.user_id`, and explicit owner ids in
both first-superuser bootstrap functions. If the migration verification does not
show revision `0018_owner_defaults_removed`, do not start the service; follow the
rollback procedure.

## Deploy from the immutable tag

`update.sh` deploys branches; this procedure checks out the immutable tag directly,
so do not also run `update.sh`. On the Oracle VM, fetch and check out
`pr-a-deploy` directly. Keep the service stopped while syncing dependencies.
Verify the checked-out commit equals the tagged merge commit before starting the
service:

```bash
sudo -u chinescan git -C /opt/chinescan fetch origin refs/tags/pr-a-deploy:refs/tags/pr-a-deploy
sudo -u chinescan git -C /opt/chinescan checkout --detach pr-a-deploy
sudo -u chinescan env -C /opt/chinescan \
  HOME=/var/lib/chinescan \
  XDG_CACHE_HOME=/var/lib/chinescan/.cache \
  UV_CACHE_DIR=/var/lib/chinescan/.cache/uv \
  UV_PYTHON_INSTALL_DIR=/var/lib/chinescan/python \
  UV_NO_CONFIG=1 \
  /usr/local/bin/uv sync --frozen --no-dev --extra postgres --python 3.12
sudo -u chinescan git -C /opt/chinescan rev-parse HEAD
sudo systemctl start chinescan.service
sudo systemctl is-active chinescan.service
curl --fail --silent --show-error --max-time 5 http://127.0.0.1:8765/api/health
```

## Smoke test

Sign in as the existing owner. Confirm login, session persistence, dashboard,
existing records, cases, Code Assessment, Website Auditor, SSL Analyzer, log
analysis, static malware triage, and on-chain tracing. Do not execute malware
samples. Confirm Network Scanner remains disabled by default and that existing
target-authorization, Nmap hardening/cooldown, readiness, and isolation checks
remain in place. Do not run an active scan as a smoke test without specific
target authorization. Then create one new scan as the owner and verify that at
least one scan row is owned by the owner's user id. Run this read-only SQL in
`psql`, replacing the value with the owner's user id:

```sql
BEGIN READ ONLY;
SELECT count(*) AS owner_scan_count
  FROM public.records
 WHERE record_type = 'scan'
   AND owner_user_id = :'owner_user_id';
COMMIT;
```

Pass the id with `psql --set owner_user_id='<owner-user-id>'`; the query returns
only a count and reads no scan content.

## Rollback

The downgrade to revision 0017 restores the fixed default only when every row in
every affected table still belongs to the administration owner; it makes no row
changes and refuses otherwise. The operational rollback is to stop the service,
restore the verified dump into a **new** database, then deploy the pre-PR-A
commit recorded before deployment. Do not restore over the migrated database or
start pre-PR-A code against the PR A schema. Keep both database copies and the
backup until rollback is reviewed.
