# Oracle rollout and rollback runbook: API latency branch

This runbook applies only after the draft PR is approved and the exact reviewed
commit is selected for deployment. It does not authorize a merge or deployment.
The production checkout is root-owned at `/opt/chinescan`; do not run Git as the
`chinescan` service account. The service itself continues to run as
`chinescan:chinescan` from `/opt/chinescan/.venv`.

## What this release changes

The production VM was reported at `313748f82aefb5510e1b46f3247d55c795bed0a7`.
The branch includes the three intervening Phase 1 commits as well as the API
latency work. There are no migration files or database schema changes between
that production commit and the branch head. No dependency files (`pyproject.toml`
or `uv.lock`) change in that range.

No new environment-variable file or configuration file is introduced. Existing
configuration remains in `/etc/chinescan/chinescan.env`; the tracked template is
`deploy/oracle/chinescan.env.template`. Relevant existing settings are:

- `CHINESCAN_DATABASE_URL`, `CHINESCAN_DATABASE_PATH`, and
  `CHINESCAN_REPORTS_DIR`.
- `CHINESCAN_OPERATOR_CREDENTIAL_FILE`, pointing to
  `/var/lib/chinescan/operator.json` in the production template.
- Optional GitHub-import settings `CHINESCAN_GITHUB_IMPORT_ENABLED`,
  `CHINESCAN_GITHUB_IMPORT_TIMEOUT_SECONDS`,
  `CHINESCAN_GITHUB_IMPORT_MAX_BYTES`,
  `CHINESCAN_GITHUB_IMPORT_MAX_FILES`, and
  `CHINESCAN_GITHUB_IMPORT_MAX_PROJECTS`. The TOML equivalents are
  `github_import_enabled`, `github_import_timeout_seconds`,
  `github_import_max_bytes`, `github_import_max_files`, and
  `github_import_max_projects` in the existing user config. Import remains
  disabled by default. No new GitHub token is required.
- Upload and GitHub working directories are derived from the parent of
  `CHINESCAN_DATABASE_PATH`, under `uploads/` and `gh/`; there are no separate
  upload-directory environment variables. Uploaded/imported source expiry is
  24 hours in the existing code, with cleanup every five minutes. Open upload
  staging sessions expire after one hour. These expirations are not new env
  settings.

The Phase 1 application can add project, upload-session, code-job, log-job,
GitHub-import-job, and report records to the existing database and create source
files under `/var/lib/chinescan/uploads/` and `/var/lib/chinescan/gh/`. Cleanup
removes only validated, direct-child managed upload/import source directories
after expiry and when no tracked job is active. It also removes expired upload
staging directories. It does not delete arbitrary project roots or report files.
Take a data backup first if expired managed sources must be retained. No migration
is required. A code-only rollback leaves any records and files created by Phase 1
in place; do not restore an old database copy unless intentionally discarding all
writes made after that backup.

## Preflight and backup

Run as root. Stop if the checkout is dirty, if the current revision is not the
expected production revision, or if any backup command fails. Do not print the
contents of the environment file.

```bash
sudo -i
set -euo pipefail
cd /opt/chinescan
git status --short
git rev-parse HEAD
test "$(git rev-parse HEAD)" = "313748f82aefb5510e1b46f3247d55c795bed0a7"
stamp=$(date -u +%Y%m%dT%H%M%SZ)
install -d -m 0700 -o root -g root "/var/backups/chinescan/$stamp"
git bundle create "/var/backups/chinescan/$stamp/source.bundle" --all
cp -a /var/lib/chinescan "/var/backups/chinescan/$stamp/var-lib-chinescan"
cp -a /etc/chinescan/chinescan.env "/var/backups/chinescan/$stamp/chinescan.env"
cp -a /etc/nginx "/var/backups/chinescan/$stamp/nginx"
```

The currently reported production group and write permissions should be checked
before the update. Preserve root ownership; the service account only needs read
and execute access to source files.

## Update the root-owned checkout

The target of `<reviewed-branch-sha>` must be the exact CI-green commit on
`origin/codex/fix-api-latency` that was approved. Use a detached checkout so the
VM does not need to track a feature branch.

```bash
git -C /opt/chinescan fetch origin codex/fix-api-latency
git -C /opt/chinescan cat-file -e <reviewed-branch-sha>^{commit}
git -C /opt/chinescan checkout --detach <reviewed-branch-sha>
git -C /opt/chinescan rev-parse HEAD
```

The current branch range does not change dependencies, so leave
`/opt/chinescan/.venv` untouched. If a later approved commit changes
`pyproject.toml` or `uv.lock`, refresh the existing environment as root (after
confirming `uv` is installed and available in root's `PATH`):

```bash
cd /opt/chinescan
umask 022
uv sync --locked --python 3.12 --extra postgres
```

This updates the project `.venv` from the lock file. Confirm the service account
can still execute `/opt/chinescan/.venv/bin/chinescan` before restarting.

No environment-file change is required for this branch. Keep the configured
operator credential path readable to the service account and do not print or
copy credential contents into logs. If GitHub import is enabled without a usable
local operator identity, this branch logs `github_import_worker_start_denied`,
keeps the API up, and returns a clear 503 for import operations; configure the
operator and restart to enable the worker.

## Restart and verify

Nginx configuration is unchanged. Do not reload Nginx for this code-only update.

```bash
systemctl restart chinescan.service
systemctl is-active --quiet chinescan.service
systemctl status chinescan.service --no-pager
journalctl -u chinescan.service --since '-10 minutes' --no-pager
curl --fail --silent --show-error http://127.0.0.1:8765/api/health
curl --fail --silent --show-error https://api.chinescan.net/api/health
```

In the journal, check for `request_complete` and `slow_request` fields including
`db_round_trips`, `db_query_ms`, `pool_checkouts`, `pool_checkout_ms`,
`session_validation_ms`, `organization_authorization_ms`, `lock_wait_ms`, and
`route_handler_ms`. Also inspect `github_import_worker_start_denied`,
`local_worker_start_denied`, `upload_cleanup_failed`, restart counts, and any
PostgreSQL connection or RLS errors. Do not include cookies, tokens, or full
request URLs when collecting logs. Nginx changes are not part of this branch;
if a separate Nginx edit is made, run `nginx -t` before a reload.

## Roll back to production commit 313748f

This rollback is code-only and does not remove records or managed source files
written by the Phase 1 version. The target commit was present locally when this
runbook was prepared. On the VM, use root-owned Git operations:

```bash
git -C /opt/chinescan status --short
git -C /opt/chinescan cat-file -e 313748f82aefb5510e1b46f3247d55c795bed0a7^{commit}
git -C /opt/chinescan checkout --detach 313748f82aefb5510e1b46f3247d55c795bed0a7
git -C /opt/chinescan rev-parse HEAD
systemctl restart chinescan.service
systemctl is-active --quiet chinescan.service
curl --fail --silent --show-error http://127.0.0.1:8765/api/health
curl --fail --silent --show-error https://api.chinescan.net/api/health
journalctl -u chinescan.service --since '-10 minutes' --no-pager
```

The rollback path is verified against the local Git object database only. It has
not been run against the Oracle VM or production data. Do not restore the backed
up database as part of a normal code rollback; that would discard subsequent
production writes.
