# Deploy PR B and PR C together

Deploy PR B and PR C in one maintenance session because invitations depend on
the partner role. The owner must finish the backend sequence first; do not run
`update.sh` for this release because it deploys branches, while this guide checks
out an immutable tag. Payments, plans, and quotas are not included.

The old backend must not run against the new schema. All Windows commands below
run from the owner's repository at `C:\GitHub\Chinescan`. Paths such as
`supabase/manual/...` are relative to that directory. The database URL is already
in `$env:SUPABASE_DB_URL`; never print it or place it in command text.

## Deployment order

Stop service -> backup -> verify backup -> preflight both revisions -> migrate
0019 -> migrate 0020 -> verify both revisions -> deploy code -> start -> health
check -> smoke test.

## Stop service

Run the following commands individually on the VM. Record the currently running
commit before stopping:

```bash
sudo -u chinescan git -C /opt/chinescan rev-parse HEAD
sudo systemctl stop chinescan.service
sudo systemctl is-active chinescan.service
```

The last command should report `inactive`.

## Back up and verify the backup

From PowerShell, in `C:\GitHub\Chinescan`, use PostgreSQL 17 tools by their full
paths. The archive is written to `C:\Backups\chinescan` and uses the URL already
held in the environment. Do not display the URL.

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
$dumpPath = Join-Path $backupDir "chinescan-pr-bc-$stamp.dump"
& $pgDump --format=custom --no-owner --file $dumpPath --dbname $env:SUPABASE_DB_URL
if ($LASTEXITCODE -ne 0) { throw 'pg_dump failed.' }
if (!(Test-Path -LiteralPath $dumpPath) -or (Get-Item -LiteralPath $dumpPath).Length -le 0) { throw 'Backup is missing or empty.' }
$toc = & $pgRestore --list $dumpPath
if ($LASTEXITCODE -ne 0 -or !$toc) { throw 'pg_restore --list failed.' }
```

Do not continue unless the backup exists, is non-empty, and `pg_restore --list`
returns its archive contents.

## Preflight both revisions

Still from `C:\GitHub\Chinescan`, run each preflight and read the complete
output. A script can print `BLOCKED` while returning exit code 0, so inspect the
output as well as `$LASTEXITCODE`. Both must report `READY` before migration.

```powershell
$rolePreflight = & $psql --set ON_ERROR_STOP=1 --dbname $env:SUPABASE_DB_URL --file supabase/manual/platform_roles_preflight.sql 2>&1
$rolePreflight
if ($LASTEXITCODE -ne 0 -or ($rolePreflight -join "`n") -match 'BLOCKED') { throw 'PR B preflight is blocked.' }
$invitePreflight = & $psql --set ON_ERROR_STOP=1 --dbname $env:SUPABASE_DB_URL --file supabase/manual/platform_invitations_preflight.sql 2>&1
$invitePreflight
if ($LASTEXITCODE -ne 0 -or ($invitePreflight -join "`n") -match 'BLOCKED') { throw 'PR C preflight is blocked.' }
```

## Apply and verify migrations

Apply the scripts in revision order. Each manual script owns its transaction;
do not wrap it in another transaction. Verify after both migrations:

```powershell
& $psql --set ON_ERROR_STOP=1 --dbname $env:SUPABASE_DB_URL --file supabase/manual/platform_roles_upgrade.sql
if ($LASTEXITCODE -ne 0) { throw 'PR B migration failed.' }
& $psql --set ON_ERROR_STOP=1 --dbname $env:SUPABASE_DB_URL --file supabase/manual/platform_invitations_upgrade.sql
if ($LASTEXITCODE -ne 0) { throw 'PR C migration failed.' }
& $psql --set ON_ERROR_STOP=1 --dbname $env:SUPABASE_DB_URL --file supabase/manual/platform_roles_verify.sql
if ($LASTEXITCODE -ne 0) { throw 'PR B verification failed.' }
& $psql --set ON_ERROR_STOP=1 --dbname $env:SUPABASE_DB_URL --file supabase/manual/platform_invitations_verify.sql
if ($LASTEXITCODE -ne 0) { throw 'PR C verification failed.' }
```

Read the verification output. It must show both `0019_platform_partner_role`
and `0020_platform_invitations`. If either revision is missing, do not start the
service; follow rollback below.

## Deploy the backend code

Create the tag once from the reviewed PR C merge commit. Stop if the tag already
exists, and record the full commit SHA returned by the final command:

```powershell
Set-Location C:\GitHub\Chinescan
git fetch origin main
$mergeCommit = '<PR C merge SHA>'
git show --no-patch --oneline $mergeCommit
if (git tag --list pr-bc-deploy) { throw 'Tag pr-bc-deploy already exists; stop and inspect it.' }
git tag -a pr-bc-deploy $mergeCommit -m 'Deploy PR B and C: roles and invitations'
git push origin refs/tags/pr-bc-deploy
git rev-parse 'pr-bc-deploy^{commit}'
```

On the VM, run these as separate commands while the service remains stopped:

```bash
sudo -u chinescan git -C /opt/chinescan fetch origin refs/tags/pr-bc-deploy:refs/tags/pr-bc-deploy
sudo -u chinescan git -C /opt/chinescan checkout --detach pr-bc-deploy
sudo -u chinescan env -C /opt/chinescan HOME=/var/lib/chinescan XDG_CACHE_HOME=/var/lib/chinescan/.cache UV_CACHE_DIR=/var/lib/chinescan/.cache/uv UV_PYTHON_INSTALL_DIR=/var/lib/chinescan/python UV_NO_CONFIG=1 /usr/local/bin/uv sync --frozen --no-dev --extra postgres --python 3.12
sudo -u chinescan git -C /opt/chinescan rev-parse HEAD
```

Confirm the checked-out SHA equals the tag SHA. The owner must add this public
frontend origin to `/etc/chinescan/chinescan.env` on the VM using the approved
editor, without printing or sharing that file:

```text
CHINESCAN_PUBLIC_APP_URL=https://chinescan.net
```

The expected value is `https://chinescan.net`. The app builds invitation links
from this setting, not the API host or request headers. No other new environment
variable is required by PR B or C.

Then start and check the backend:

```bash
sudo systemctl start chinescan.service
sudo systemctl is-active chinescan.service
curl --fail --silent --show-error --max-time 5 http://127.0.0.1:8765/api/health
```

## Frontend release and smoke test

Vercel production is paused by an Ignored Build Step. After the backend is
healthy, the owner must set that project back to automatic deployments and
redeploy the latest `main`. Do not change Vercel settings as part of this code
work. Until Vercel is redeployed, the old website remains live and cannot show
the Users screen or accept invitations.

After the frontend deploy completes, test `https://chinescan.net/accept-invitation`.
Log in as the owner, confirm the Users/admin screen is present, create a partner
invitation, and copy its one-time link. In a private browser window, accept it
with the invited email and a strong password. Confirm the partner can log in,
run Code Assessment, invite a public user, and cannot see the Users screen.
Confirm the invitation list contains no token and the partner sees only their
own invitations.

## Rollback

If either migration verification or the smoke test fails, keep the service
stopped. Restore the verified backup into a **new database** and point the old
release at that new database only after verifying the restore. Never restore a
backup over the migrated database, and never start the old backend against the
new schema.
