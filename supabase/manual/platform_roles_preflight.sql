BEGIN READ ONLY;

WITH accounts AS (
  SELECT count(*) FILTER (
           WHERE platform_role = 'superuser'
         ) AS superuser_count,
         count(*) FILTER (
           WHERE platform_role = 'superuser' AND status = 'active'
         ) AS active_superuser_count,
         count(*) FILTER (
           WHERE platform_role NOT IN ('user', 'superuser')
         ) AS unexpected_roles
    FROM public.users
), revision AS (
  SELECT version_num FROM public.alembic_version
)
SELECT current_setting('server_version') AS postgres_version,
       revision.version_num AS current_revision,
       accounts.superuser_count,
       accounts.active_superuser_count,
       accounts.unexpected_roles,
       CASE WHEN revision.version_num = '0018_owner_defaults_removed'
                   AND accounts.superuser_count = 1
                   AND accounts.active_superuser_count = 1
                   AND accounts.unexpected_roles = 0
            THEN 'READY'
            ELSE 'BLOCKED: inspect revision, active superuser count, and role values'
       END AS preflight_status
  FROM accounts CROSS JOIN revision;

SELECT conname, pg_get_constraintdef(oid) AS constraint_definition
  FROM pg_constraint
 WHERE conrelid = 'public.users'::regclass
   AND conname = 'ck_users_platform_role';

COMMIT;
