# Single-owner migration runbook

The ownership revision is separate from the later organization, engagement,
governed-job, and Phase 6 table removal. Do not run the table-removal migration
until ownership counts and access tests have been verified and reviewed.

## SQLite

Use Windows PowerShell from this checkout. Substitute the active database path
and choose new, unused backup, and copy paths. Stop ChiNeScan and every other
database writer before the backup.

```powershell
$env:UV_PROJECT_ENVIRONMENT = '.venv312'
$OriginalDb = 'C:\path\to\configured\chinescan.sqlite3'
$BackupBundle = 'C:\path\to\backup\owner-preflight'
$CopyDb = 'C:\path\to\staging\owner-preflight.sqlite3'

uv sync --frozen --python 3.12
uv run --frozen --python 3.12 chinescan --database $OriginalDb db backup --output $BackupBundle
uv run --frozen --python 3.12 chinescan db verify-backup $BackupBundle --format json
uv run --frozen --python 3.12 chinescan --database $OriginalDb db restore $BackupBundle --output $CopyDb
uv run --frozen --python 3.12 chinescan db owner-migration-report --database-path $CopyDb --format human
```

Review the complete report before continuing. It names the resolved owner,
lists organization and account IDs, gives every affected table's row and orphan
counts, and exits with code 2 when the migration is blocked. If any account,
organization, or orphan count is unexpected, stop and preserve the copy.

Only after that report is reviewed, apply the ownership revision to the
disposable copy:

```powershell
uv run --frozen --python 3.12 chinescan db migrate-owner --database-path $CopyDb --apply-to-copy
uv run --frozen --python 3.12 chinescan db owner-migration-report --database-path $CopyDb --format json
```

Run the app and acceptance tests against the copy, with `--database $CopyDb` or
the equivalent explicit test setting. Do not point the migration command at
the configured database. It refuses to run without `--apply-to-copy`, checks
the read-only preflight again, and requires revision `0016_phase6_governance`.

## Postgres / Supabase

The owner migration file is deliberately kept under `supabase/manual`, outside
the folder watched by Supabase GitHub auto-deploy integrations. The repository
CI workflow applies only the baseline SQL explicitly; it does not push the
migrations directory. The Supabase project's external GitHub integration
setting still needs an owner check.

Owner columns are `NOT NULL` and have a database default equal to the sole
administration owner. That default keeps inserts from the currently deployed
backend assignable during the migration window. The currently deployed backend
does, however, reject schema revision `0017_owner_user_id` at startup because
it expects `0016_phase6_governance`. Schedule the 1a apply and owner-aware
backend deployment in one maintenance window: stop automatic restarts, apply
the migration, then deploy and start the owner-aware backend before allowing
any restart of the old backend. If deployment fails, restore the fresh backup
to a new database and switch back; do not restart the old backend against the
new revision.

The SQL migration does not require a Supabase `service_role` object. It targets
`chinescan_backend` in its owner policy when that role exists; when absent, it
creates the same owner predicate for `PUBLIC`, and the read-only verifier checks
the selected grantee. The Postgres integration test provisions the backend role
in its isolated test database so it can exercise the production-role policy.

Use Windows PowerShell and the PostgreSQL 17 client tools. Keep the database
URL only in the process environment; do not paste it into chat, shell history,
or a checked-in file. Run the preflight against the real database only when the
operator has explicitly approved that read-only query. Restore the new backup
into a separate local or staging database and rehearse there first.

```powershell
$ErrorActionPreference = 'Stop'
$PgBin = 'C:\Program Files\PostgreSQL\17\bin'
$BackupDir = 'C:\Backups\chinescan'
$Stamp = Get-Date -Format 'yyyy-MM-dd-HHmmss'
$BackupFile = Join-Path $BackupDir "chinescan-before-owner-$Stamp.dump"
New-Item -ItemType Directory -Force -Path $BackupDir | Out-Null

& "$PgBin\pg_dump.exe" --format=custom --no-owner --no-acl --file $BackupFile $env:SUPABASE_DB_URL
if ($LASTEXITCODE -ne 0) { throw 'pg_dump failed.' }
$DumpBytes = (Get-Item -LiteralPath $BackupFile).Length
if ($DumpBytes -lt 1024) { throw "Backup is too small: $DumpBytes bytes." }
Write-Output "Backup size: $DumpBytes bytes"
& "$PgBin\pg_restore.exe" --list $BackupFile | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'The custom-format backup did not pass pg_restore --list.' }

# Read-only real-database report. Review every count before the approved apply.
& "$PgBin\psql.exe" $env:SUPABASE_DB_URL -X -v ON_ERROR_STOP=1 -f supabase/manual/owner_migration_preflight.sql
if ($LASTEXITCODE -ne 0) { throw 'Owner preflight failed.' }
```

After the preflight has been reviewed and the migration is explicitly
approved, apply it once. The SQL file contains its own `BEGIN` / `COMMIT`, so
every schema and policy change is in one transaction. Do not use psql's
`--single-transaction` wrapper around this file.

```powershell
& "$PgBin\psql.exe" $env:SUPABASE_DB_URL -X -v ON_ERROR_STOP=1 -f supabase/manual/owner_user_id_migration.sql
if ($LASTEXITCODE -ne 0) { throw 'Owner migration failed; the SQL transaction was rolled back.' }

# Schema revision and NOT NULL/default verification.
& "$PgBin\psql.exe" $env:SUPABASE_DB_URL -X -v ON_ERROR_STOP=1 -c "SELECT version_num FROM public.alembic_version; SELECT table_name, is_nullable, column_default FROM information_schema.columns WHERE table_schema='public' AND column_name='owner_user_id' ORDER BY table_name;"
if ($LASTEXITCODE -ne 0) { throw 'Owner schema verification failed.' }

# Data, row security, and owner-policy verification; read-only.
& "$PgBin\psql.exe" $env:SUPABASE_DB_URL -X -v ON_ERROR_STOP=1 -f supabase/manual/owner_migration_verify.sql
if ($LASTEXITCODE -ne 0) { throw 'Owner data/RLS verification failed.' }
```

## Rollback

The migration adds owner columns with the administration owner's ID as the
default; it does not update creator/requester columns or rewrite append-only
rows. PostgreSQL DDL is transactional. If the migration itself fails, its
transaction rolls back. If post-apply verification or deployment fails, stop
the backend and restore the fresh dump into a new database, validate that
database, then switch the backend connection back. Do not use an in-place
downgrade as the operational rollback.

No migration is applied to the configured SQLite database or a live Supabase
project by this runbook.
