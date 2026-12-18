"""PostgreSQL repository adapter for explicitly configured deployments.

SQLite remains the default backend. This adapter deliberately reuses the
application repository contract so services keep the same authorization and
transaction code while the schema is migrated through Alembic.
"""

from __future__ import annotations

import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from alembic.runtime.migration import MigrationContext
from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.engine import Connection, Engine
from sqlalchemy.engine.interfaces import DBAPIConnection
from sqlalchemy.pool import QueuePool

from chinescan.core.errors import StorageError
from chinescan.core.request_metrics import record_db_round_trip, record_pool_checkout
from chinescan.core.storage.sqlite import SQLiteRepository, metadata

POSTGRES_BACKEND_ROLE = "chinescan_backend"


class TimedQueuePool(QueuePool):
    """QueuePool that attributes connection-acquisition wait to the active request."""

    def _do_get(self) -> Any:
        started = time.monotonic()
        try:
            return super()._do_get()
        finally:
            record_pool_checkout(time.monotonic() - started)


def postgresql_driver_url(database_url: str) -> str:
    """Use psycopg 3 explicitly for both common PostgreSQL URL spellings."""

    if database_url.startswith("postgresql://"):
        return "postgresql+psycopg://" + database_url.removeprefix("postgresql://")
    return database_url


class PostgresRepository(SQLiteRepository):
    """Repository backed by PostgreSQL using the existing service contract."""

    def __init__(self, database_url: str, *, storage_root: Path | str) -> None:
        if not database_url.startswith(("postgresql://", "postgresql+psycopg://")):
            raise StorageError("PostgreSQL deployments require a PostgreSQL database URL.")
        self.path = Path(storage_root).expanduser().resolve(strict=False) / "postgres-backend"
        self.path.mkdir(parents=True, exist_ok=True)
        driver_url = postgresql_driver_url(database_url)
        (
            self.database_role,
            self.database_role_bypasses_rls,
            self.database_role_owns_application_tables,
        ) = self._verify_schema(driver_url)
        self._owner_migration_applied = True
        self._record_plan_attribution_applied = True
        self.engine: Engine = create_engine(
            driver_url,
            pool_pre_ping=True,
            pool_size=5,
            max_overflow=2,
            poolclass=TimedQueuePool,
            connect_args={"application_name": "chinescan"},
        )
        original_do_ping = self.engine.dialect.do_ping

        def measured_do_ping(connection: DBAPIConnection) -> bool:
            started = time.monotonic()
            try:
                return original_do_ping(connection)
            finally:
                record_db_round_trip(time.monotonic() - started)

        vars(self.engine.dialect)["do_ping"] = measured_do_ping
        self._refresh_owner_tables()
        self._initialize_context()
        event.listen(self.engine, "begin", self._apply_transaction_context)

    def _apply_transaction_context(self, connection: Connection) -> None:
        """Bind the already-validated application session to PostgreSQL RLS."""

        values = {
            "chinescan.user_id": (
                self._organization_principal_id.get()
                or self._authenticated_principal_id.get()
                or ""
            ),
            "chinescan.organization_id": self._current_organization_id() or "",
            "chinescan.write_access": "true" if self._organization_write_access.get() else "false",
            "chinescan.invitation_token_hash": self._invitation_token_hash.get() or "",
        }
        connection.execute(
            text(
                "SELECT set_config(:user_setting, :user_value, true), "
                "set_config(:organization_setting, :organization_value, true), "
                "set_config(:write_setting, :write_value, true), "
                "set_config('chinescan.invitation_token_hash', :invitation_hash, true)"
            ),
            {
                "user_setting": "chinescan.user_id",
                "user_value": values["chinescan.user_id"],
                "organization_setting": "chinescan.organization_id",
                "organization_value": values["chinescan.organization_id"],
                "write_setting": "chinescan.write_access",
                "write_value": values["chinescan.write_access"],
                "invitation_hash": values["chinescan.invitation_token_hash"],
            },
        )

    @contextmanager
    def member_context(
        self, organization_id: str, user_id: str, *, write: bool = False
    ) -> Iterator[None]:
        """Bind identity before the RLS-protected membership lookup.

        SQLite validates membership before entering its context. PostgreSQL
        must bind the authenticated principal first because the membership
        table itself is protected by the organization-member policy.
        """

        if not organization_id or not user_id:
            raise StorageError("An authenticated organization membership is required.")
        organization_token = self._organization_context.set(organization_id)
        principal_token = self._organization_principal_id.set(user_id)
        write_token = self._organization_write_access.set(write)
        try:
            with self.engine.connect() as connection:
                membership = connection.execute(
                    text(
                        """
                        SELECT membership.role
                          FROM public.organization_memberships membership
                          JOIN public.organizations organization
                            ON organization.id = membership.organization_id
                         WHERE membership.organization_id = :organization_id
                           AND membership.user_id = :user_id
                           AND membership.status = 'active'
                           AND organization.status = 'active'
                        """
                    ),
                    {"organization_id": organization_id, "user_id": user_id},
                ).scalar_one_or_none()
            if membership is None:
                raise StorageError("The organization membership is unavailable.")
            if write and membership not in {"owner", "admin", "member"}:
                raise StorageError("The organization role does not allow this action.")
            yield
        finally:
            self._organization_write_access.reset(write_token)
            self._organization_principal_id.reset(principal_token)
            self._organization_context.reset(organization_token)

    @contextmanager
    def local_operator_context(self) -> Iterator[None]:
        """Use the cached superuser identity to establish a Supabase RLS member context.

        OrganizationService.load_platform_superuser() is called at app construction
        time (before any worker threads start) and stores both
        _local_operator_organization_id and _local_operator_user_id on this
        repository.  We use those cached values directly here — avoiding any new DB
        query that would require RLS session variables not yet set.
        """
        organization_id = self._local_operator_organization_id
        user_id = getattr(self, "_local_operator_user_id", None)
        if not organization_id or not user_id:
            raise StorageError("Local operator authorization is unavailable.")
        with self.member_context(organization_id, user_id, write=True):
            yield

    @staticmethod
    def _verify_schema(database_url: str) -> tuple[str, bool, bool]:
        """Require the reviewed Supabase baseline before opening the app backend."""

        engine = create_engine(database_url, pool_pre_ping=True)
        try:
            inspector = inspect(engine)
            tables = set(inspector.get_table_names())
            required = set(metadata.tables)
            missing = required - tables
            with engine.connect() as connection:
                revision = MigrationContext.configure(connection).get_current_revision()
                if revision != "0021_user_plans_and_usage":
                    required.discard("platform_invitations")
                    missing = required - tables
                role = connection.execute(
                    text(
                        """
                        SELECT current_user, COALESCE(rolsuper, false),
                               COALESCE(rolbypassrls, false)
                          FROM pg_roles
                         WHERE rolname = current_user
                        """
                    )
                ).one_or_none()
                policy_tables = {
                    str(row[0])
                    for row in connection.execute(
                        text(
                            """
                            SELECT DISTINCT tablename
                              FROM pg_policies
                             WHERE schemaname = 'public'
                               AND policyname LIKE '%\\_backend' ESCAPE '\\'
                               AND roles @> ARRAY[current_user::name]
                            """
                        )
                    ).fetchall()
                }
                missing_privileges = int(
                    connection.execute(
                        text(
                            """
                            SELECT count(*)
                              FROM information_schema.tables table_info
                             WHERE table_info.table_schema = 'public'
                               AND table_info.table_type = 'BASE TABLE'
                               AND table_info.table_name <> 'alembic_version'
                               AND NOT (
                                 has_table_privilege(
                                   current_user,
                                   'public.' || quote_ident(table_info.table_name),
                                   'SELECT'
                                 )
                                 AND has_table_privilege(
                                   current_user,
                                   'public.' || quote_ident(table_info.table_name),
                                   'INSERT'
                                 )
                                 AND has_table_privilege(
                                   current_user,
                                   'public.' || quote_ident(table_info.table_name),
                                   'UPDATE'
                                 )
                                 AND has_table_privilege(
                                   current_user,
                                   'public.' || quote_ident(table_info.table_name),
                                   'DELETE'
                                 )
                               )
                            """
                        )
                    ).scalar_one()
                )
                missing_owner_columns = int(
                    connection.execute(
                        text(
                            """
                            SELECT count(*)
                              FROM information_schema.tables table_info
                             WHERE table_info.table_schema = 'public'
                               AND table_info.table_type = 'BASE TABLE'
                               AND table_info.table_name <> 'alembic_version'
                               AND (
                                 EXISTS (
                                   SELECT 1 FROM information_schema.columns organization_column
                                    WHERE organization_column.table_schema = 'public'
                                      AND organization_column.table_name = table_info.table_name
                                      AND organization_column.column_name = 'organization_id'
                                 )
                                 OR table_info.table_name IN (
                                   'records', 'organization_bootstrap_reports', 'worker_leases'
                                 )
                               )
                               AND NOT EXISTS (
                                 SELECT 1 FROM information_schema.columns owner_column
                                  WHERE owner_column.table_schema = 'public'
                                    AND owner_column.table_name = table_info.table_name
                                    AND owner_column.column_name = 'owner_user_id'
                                    AND owner_column.is_nullable = 'NO'
                               )
                            """
                        )
                    ).scalar_one()
                )
                owns_tables: bool = bool(
                    connection.execute(
                        text(
                            """
                        SELECT EXISTS (
                            SELECT 1
                              FROM pg_class relation
                              JOIN pg_namespace namespace
                                ON namespace.oid = relation.relnamespace
                             WHERE namespace.nspname = 'public'
                               AND relation.relkind = 'r'
                               AND relation.relname <> 'alembic_version'
                               AND relation.relowner = (
                                   SELECT oid FROM pg_roles WHERE rolname = current_user
                               )
                        )
                        """
                        )
                    ).scalar_one()
                )
            if missing or revision not in {
                "0017_owner_user_id",
                "0018_owner_defaults_removed",
                "0019_platform_partner_role",
                "0020_platform_invitations",
                "0021_user_plans_and_usage",
            }:
                raise StorageError(
                    "PostgreSQL schema is not the reviewed owner-based ChineScan schema; "
                    "apply the owner migration to a verified copy and review it before startup."
                )
            if missing_owner_columns:
                raise StorageError(
                    "PostgreSQL schema is missing NOT NULL owner_user_id columns on "
                    f"{missing_owner_columns} retained workspace tables."
                )
            if role is None:
                raise StorageError("PostgreSQL connection role could not be verified.")
            role_name, is_superuser, bypasses_rls = role
            if str(role_name) != POSTGRES_BACKEND_ROLE:
                raise StorageError(
                    "PostgreSQL backend must connect as the dedicated "
                    f"{POSTGRES_BACKEND_ROLE} role."
                )
            if required - policy_tables:
                raise StorageError(
                    "PostgreSQL baseline is missing explicit policies for the "
                    f"{POSTGRES_BACKEND_ROLE} role."
                )
            if "wallet_watch" in tables and "wallet_watch" not in policy_tables:
                raise StorageError(
                    "PostgreSQL table wallet_watch is missing an explicit policy for the "
                    f"{POSTGRES_BACKEND_ROLE} role."
                )
            if missing_privileges != 0:
                raise StorageError(
                    f"PostgreSQL role {POSTGRES_BACKEND_ROLE} lacks required table privileges."
                )
            if is_superuser or bypasses_rls or owns_tables:
                raise StorageError(
                    f"PostgreSQL role {POSTGRES_BACKEND_ROLE} must not be a superuser, "
                    "BYPASSRLS role, or owner of application tables."
                )
            return str(role_name), bool(is_superuser or bypasses_rls), bool(owns_tables)
        except StorageError:
            raise
        except Exception as exc:
            raise StorageError(
                "PostgreSQL schema verification failed; database contents were not changed."
            ) from exc
        finally:
            engine.dispose()
