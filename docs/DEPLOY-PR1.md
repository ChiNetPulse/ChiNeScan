# PR 1 deployment guide

This guide deploys the PR 1 merge commit `0ff4a45` from the immutable Git tag
`pr1-deploy`. It applies the owner migration to the configured Supabase database.
The later organization/engagement/governance table drop is a separate migration and
is not part of this deployment.

Keep the Vercel production pause enabled throughout this deployment. Do not resume
Vercel deployments as part of these steps.

## Prepare the deployment tag

Run from the repository after confirming `0ff4a45` is the reviewed PR 1 merge commit
on `main`. Do not move or replace an existing tag.

```powershell
git fetch origin main
git show --no-patch --oneline 0ff4a45
if (git tag --list pr1-deploy) { throw "Tag pr1-deploy already exists; stop and inspect it." }
git tag -a pr1-deploy 0ff4a45 -m "Deploy PR 1: single-user ownership"
git push origin refs/tags/pr1-deploy
```

Record the full commit ID with `git rev-parse pr1-deploy^{commit}`. It must resolve to
the PR 1 merge commit before continuing.

## Deployment sequence

### 1. Stop the Oracle service

On the Oracle VM, record the running commit and stop the service so it cannot write
to the database during backup and migration:

```bash
sudo -u chinescan git -C /opt/chinescan rev-parse HEAD
sudo systemctl stop chinescan.service
sudo systemctl is-active chinescan.service
```

The last command should report `inactive`.

### 2. Take and check a fresh database backup

From PowerShell on the operator workstation, set `SUPABASE_DB_URL` in the process
environment using the approved secret mechanism. It must be a `postgresql://`
URL (not a SQLAlchemy `postgresql+psycopg://` URL). Never paste or print its value.
Call the PostgreSQL 17 tools by full path; update these paths only if PostgreSQL is
installed elsewhere. Choose a new timestamped filename outside the repository:

```powershell
$backupDir = 'C:\Backups\chinescan'
$pgDump = 'C:\Program Files\PostgreSQL\17\bin\pg_dump.exe'
$pgRestore = 'C:\Program Files\PostgreSQL\17\bin\pg_restore.exe'
$psql = 'C:\Program Files\PostgreSQL\17\bin\psql.exe'
if ($env:SUPABASE_DB_URL -notmatch '^postgresql://') { throw 'SUPABASE_DB_URL must use the postgresql:// scheme.' }
New-Item -ItemType Directory -Force -Path $backupDir | Out-Null
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$dumpPath = Join-Path $backupDir "chinescan-pr1-$stamp.dump"

& $pgDump --format=custom --no-owner --file $dumpPath --dbname $env:SUPABASE_DB_URL
if ($LASTEXITCODE -ne 0) { throw 'pg_dump failed; do not continue.' }
if (!(Test-Path -LiteralPath $dumpPath)) { throw 'Backup file was not created.' }
$dump = Get-Item -LiteralPath $dumpPath
if ($dump.Length -le 0) { throw 'Backup file is empty; do not continue.' }
$toc = & $pgRestore --list $dumpPath
if ($LASTEXITCODE -ne 0 -or !$toc) { throw 'pg_restore could not read the dump; do not continue.' }
Get-Item -LiteralPath $dumpPath | Select-Object FullName, Length, LastWriteTime
```

Keep the dump outside the repository and retain it until rollback is no longer
needed. Do not proceed unless the file exists, has nonzero size, and the `pg_dump`
command succeeded.

### 3. Run the read-only owner preflight

From the repository root, run the preflight against the same database URL. Review
the organization, administration organization, account, orphan, and per-table row
counts. It must report exactly one organization, exactly one
`ChiNeScan Administration` organization, one active superuser owner, one user
account, and zero orphan rows. Stop if it reports a blocker or any unexpected
count. The SQL can print a `BLOCKED` notice and still exit with code 0, so read the
full output and stop whenever it says `BLOCKED`; do not rely on the process exit
code alone.

```powershell
& $psql --set ON_ERROR_STOP=1 --dbname $env:SUPABASE_DB_URL --file supabase/manual/owner_migration_preflight.sql
if ($LASTEXITCODE -ne 0) { throw 'Owner preflight command failed; do not apply the migration.' }
# Read the output above. Stop if it contains "BLOCKED" or any unexpected count.
```

### 4. Apply the owner migration

Only after reviewing the preflight and confirming the backup, apply the manual
migration. The SQL file contains its own transaction and fails on preflight,
assignment, constraint, or policy errors. Do not run the separate drop-tables
migration.

```powershell
& $psql --set ON_ERROR_STOP=1 --dbname $env:SUPABASE_DB_URL --file supabase/manual/owner_user_id_migration.sql
if ($LASTEXITCODE -ne 0) { throw 'Owner migration failed; stop and investigate before deploying code.' }
```

### 5. Verify the migration

Run the read-only verification SQL and confirm it reports revision
`0017_owner_user_id`, non-null owner columns, assigned owner rows, forced RLS, and
matching owner policies. Stop if verification fails.

```powershell
& $psql --set ON_ERROR_STOP=1 --dbname $env:SUPABASE_DB_URL --file supabase/manual/owner_migration_verify.sql
if ($LASTEXITCODE -ne 0) { throw 'Owner migration verification failed; do not deploy the tag.' }
```

### 6. Check out the tag and deploy on the Oracle VM

`deploy/update.sh` accepts a branch name only: it fetches `origin/$DEPLOY_REF` and
resolves `origin/$DEPLOY_REF`. It cannot deploy a tag. Do not set
`CHINESCAN_DEPLOY_REF=pr1-deploy`; that would look for a remote branch named
`pr1-deploy`.

Use these commands on the VM to deploy the tag directly. They perform the script's
checkout and dependency-sync steps for the tag without changing the script or
creating a branch. The service stays stopped during the sync.

```bash
sudo -u chinescan git -C /opt/chinescan fetch origin refs/tags/pr1-deploy:refs/tags/pr1-deploy
sudo -u chinescan git -C /opt/chinescan checkout --detach pr1-deploy
sudo -u chinescan env -C /opt/chinescan \
  HOME=/var/lib/chinescan \
  XDG_CACHE_HOME=/var/lib/chinescan/.cache \
  UV_CACHE_DIR=/var/lib/chinescan/.cache/uv \
  UV_PYTHON_INSTALL_DIR=/var/lib/chinescan/python \
  UV_NO_CONFIG=1 \
  /usr/local/bin/uv sync --frozen --no-dev --extra postgres --python 3.12
```

Confirm `git -C /opt/chinescan rev-parse HEAD` matches the full commit ID recorded
for the tag before starting the service.

### 7. Start the service and check health

```bash
sudo systemctl start chinescan.service
sudo systemctl is-active chinescan.service
curl --fail --silent --show-error --max-time 5 http://127.0.0.1:8765/api/health
```

The service should be `active`, and the health endpoint should return success. If
either check fails, follow the rollback section.

### 8. Smoke test

Using the production site with Vercel still paused, sign in and verify:

- Login, session persistence, and CSRF-protected changes.
- Overview loads for the authenticated owner.
- Existing scans and findings are visible.
- Create/read a case and verify its scan/finding links.
- Code Assessment, Website Auditor, and SSL Analyzer load and respond.
- Log analysis and static Malware Triage load; do not execute samples.
- Network Scanner remains disabled until its per-scan authorization confirmation
  is supplied, and its isolation/readiness checks remain enforced.
- On-chain tracing remains usable under its per-scan authorization confirmation.

Do not run an active network scan as a smoke test unless the target has explicit
authorization and the operator has approved that specific scan.

## Rollback

The owner migration is forward-only. Do not try to reverse it by dropping owner
columns or editing migration history. Restore the pre-migration dump into a **new**
database, then point the backend at that database and deploy the pre-PR1 backend
commit recorded before the update.

1. Stop the service:

   ```bash
   sudo systemctl stop chinescan.service
   ```

2. Provision a **new Supabase project** for rollback; a database within the current
   project is not the rollback target. Keep the original migrated project untouched.
   Before restoring, ensure the `chinescan_backend` role and the other roles named
   by the dump ACLs exist in the new project's database, with the required grants.
   The dump includes ACLs because it was created without `--no-acl`; `--no-owner`
   avoids depending on the original object-owner role. Set `ROLLBACK_DATABASE_URL`
   through the approved secret mechanism. It must use `postgresql://`; do not echo it.

   ```powershell
   $rollbackUrl = $env:ROLLBACK_DATABASE_URL
   if ($rollbackUrl -notmatch '^postgresql://') { throw 'ROLLBACK_DATABASE_URL must use the postgresql:// scheme.' }
   & $pgRestore --exit-on-error --no-owner --dbname $rollbackUrl $dumpPath
   if ($LASTEXITCODE -ne 0) { throw 'Restore failed; keep the service stopped.' }
   ```

3. On the Oracle VM, check out the pre-PR1 commit recorded before deployment:

   ```bash
   sudo -u chinescan git -C /opt/chinescan checkout --detach <PRE_PR1_COMMIT>
   ```

4. Update `/etc/chinescan/chinescan.env` so `CHINESCAN_DATABASE_URL` points to the
   new rollback database. Do not put the URL in shell history or print it. Then
   sync the old code's locked dependencies using the same `uv sync` environment
   shown above, start the service, and run the health check and smoke tests again.

5. Keep both database copies and the backup until the rollback is confirmed and
   reviewed. Never restore over the migrated database.

The Vercel production pause must remain enabled during rollback as well.
