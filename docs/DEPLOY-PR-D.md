# Deploy PR D: plans and usage limits

Run this as a separate maintenance session after PR B and PR C are deployed.
PR D is not part of the B+C release. Do not run `update.sh`; this guide deploys
an immutable tag. The old backend must not run against revision
`0021_user_plans_and_usage`.

All Windows commands run from `C:\GitHub\Chinescan`. The database URL is
already in `$env:SUPABASE_DB_URL`; never print it or put it in command text.
PostgreSQL 17 command line tools are in
`C:\Program Files\PostgreSQL\17\bin`; backups go in `C:\Backups\chinescan`.

## Deployment order

Stop service -> backup -> verify backup -> preflight -> migrate -> verify ->
deploy code -> start -> health -> smoke test.

## Stop the service

On the VM, run each command separately and record the existing commit:

```bash
sudo -u chinescan git -C /opt/chinescan rev-parse HEAD
sudo systemctl stop chinescan.service
sudo systemctl is-active chinescan.service
```

The service must report `inactive` before continuing.

## Back up and verify

```powershell
Set-Location C:\GitHub\Chinescan
$pgBin = 'C:\Program Files\PostgreSQL\17\bin'
$pgDump = Join-Path $pgBin 'pg_dump.exe'
$pgRestore = Join-Path $pgBin 'pg_restore.exe'
$psql = Join-Path $pgBin 'psql.exe'
if ($env:SUPABASE_DB_URL -notmatch '^postgresql://') { throw 'SUPABASE_DB_URL must use postgresql://.' }
$backupDir = 'C:\Backups\chinescan'
New-Item -ItemType Directory -Force -Path $backupDir | Out-Null
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$dumpPath = Join-Path $backupDir "chinescan-pr-d-$stamp.dump"
& $pgDump --format=custom --no-owner --file $dumpPath --dbname $env:SUPABASE_DB_URL
if ($LASTEXITCODE -ne 0) { throw 'pg_dump failed.' }
if (!(Test-Path -LiteralPath $dumpPath) -or (Get-Item -LiteralPath $dumpPath).Length -le 0) { throw 'Backup is missing or empty.' }
$toc = & $pgRestore --list $dumpPath
if ($LASTEXITCODE -ne 0 -or !$toc) { throw 'pg_restore --list failed.' }
```

Continue only when the archive exists, is non-empty, and `pg_restore --list`
shows its contents.

## Preflight and migrate

Run the preflight from `C:\GitHub\Chinescan` and read its complete output.
It can print `BLOCKED` while returning exit code 0; continue only if it says
`READY` and `$LASTEXITCODE` is zero.

```powershell
$preflight = & $psql --set ON_ERROR_STOP=1 --dbname $env:SUPABASE_DB_URL --file supabase/manual/user_plans_usage_preflight.sql 2>&1
$preflight
if ($LASTEXITCODE -ne 0 -or ($preflight -join "`n") -match 'BLOCKED') { throw 'PR D preflight is blocked.' }
& $psql --set ON_ERROR_STOP=1 --dbname $env:SUPABASE_DB_URL --file supabase/manual/user_plans_usage_upgrade.sql
if ($LASTEXITCODE -ne 0) { throw 'PR D migration failed.' }
& $psql --set ON_ERROR_STOP=1 --dbname $env:SUPABASE_DB_URL --file supabase/manual/user_plans_usage_verify.sql
if ($LASTEXITCODE -ne 0) { throw 'PR D verification failed.' }
```

Read the verification output. It must show exactly
`0021_user_plans_and_usage`, the plan column, `created_under_plan`, both usage
tables, RLS enabled and forced for each, and the per-user policies. If not, do
not start the service; use the rollback procedure below.

## Deploy the backend

Create an annotated tag once from the reviewed PR D merge commit. Stop if the
tag already exists and record the resolved SHA:

```powershell
Set-Location C:\GitHub\Chinescan
git fetch origin main
$mergeCommit = '<PR D merge SHA>'
git show --no-patch --oneline $mergeCommit
if (git tag --list pr-d-deploy) { throw 'Tag pr-d-deploy already exists; stop and inspect it.' }
git tag -a pr-d-deploy $mergeCommit -m 'Deploy PR D: plans and usage limits'
git push origin refs/tags/pr-d-deploy
git rev-parse 'pr-d-deploy^{commit}'
```

On the VM, while the service remains stopped, run these separately:

```bash
sudo -u chinescan git -C /opt/chinescan fetch origin refs/tags/pr-d-deploy:refs/tags/pr-d-deploy
sudo -u chinescan git -C /opt/chinescan checkout --detach pr-d-deploy
sudo -u chinescan env -C /opt/chinescan HOME=/var/lib/chinescan XDG_CACHE_HOME=/var/lib/chinescan/.cache UV_CACHE_DIR=/var/lib/chinescan/.cache/uv UV_PYTHON_INSTALL_DIR=/var/lib/chinescan/python UV_NO_CONFIG=1 /usr/local/bin/uv sync --frozen --no-dev --extra postgres --python 3.12
sudo -u chinescan git -C /opt/chinescan rev-parse HEAD
sudo systemctl start chinescan.service
sudo systemctl is-active chinescan.service
curl --fail --silent --show-error --max-time 5 http://127.0.0.1:8765/api/health
```

Confirm the checked-out SHA is the tag SHA before starting. PR D requires no
new environment variable. Limits are configurable as TOML keys or matching
`CHINESCAN_...` environment settings; defaults are 10 Code Assessment scans per
UTC month, 25 MiB per upload, 2,000 files, one concurrent Code Assessment job,
and 30 days retention. Premium module monthly scan defaults are 100 each.

## Smoke test

Log in as the owner. Confirm a public account starts on `free`, can use Code
Assessment within its limits, and sees the usage count. Switch that account to
`premium` in Users and confirm Website Auditor, SSL Analyzer, Log analysis,
Malware Triage, and On-chain tracing are unlocked. Confirm a free user receives
the plan error for those modules, cannot change their own plan, and cannot reach
Nmap or Nuclei. Confirm a partner remains unlimited and the owner sees counts
only, not other users' scan or file content. Per-user scan and upload rate
limiting is database-backed and defaults to 120 requests per minute using the
existing `job_start_rate_limit` and `rate_limit_window_seconds` settings.
Reserved usage without an active queued or running job is reconciled at startup
and every five minutes after two hours. Override the age with
`CHINESCAN_FREE_CODE_RESERVATION_STALE_AFTER_SECONDS` (default `7200`).

Free Code Assessment retention defaults to 30 days, is disabled by default,
and starts in dry-run mode. To enable the daily retention job, set
`CHINESCAN_FREE_CODE_RETENTION_ENABLED=true`. It deletes only data tagged as
created while an active public account was on the free plan. To perform deletion
rather than preview, also set `CHINESCAN_FREE_CODE_RETENTION_DRY_RUN=false`.
The job logs record IDs and counts only, and keeps usage and audit data.

## Rollback

If verification or smoke tests fail, keep the service stopped. Restore the
verified backup into a **new database** and point the previous release at that
new database only after confirming the restore. Never restore over the migrated
database. Never start the old backend against the new schema.
