BEGIN READ ONLY;

WITH revision AS (
  SELECT version_num FROM public.alembic_version
), owner AS (
  SELECT count(*) AS total, count(*) FILTER (WHERE status = 'active') AS active
    FROM public.users WHERE platform_role = 'superuser'
)
SELECT revision.version_num,
       owner.total AS superuser_count,
       owner.active AS active_superuser_count,
       CASE WHEN revision.version_num = '0019_platform_partner_role'
                  AND owner.total = 1 AND owner.active = 1
            THEN 'READY'
            ELSE 'BLOCKED: expected revision 0019 and exactly one active superuser'
        END AS preflight_status
  FROM revision CROSS JOIN owner;

COMMIT;
