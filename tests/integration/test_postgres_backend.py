import importlib.util
import os
import runpy
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from uuid import uuid4

import pytest
from alembic.migration import MigrationContext
from alembic.operations import Operations
from sqlalchemy import create_engine, text
from sqlalchemy.exc import DBAPIError, IntegrityError

from chinescan.core.organizations import OrganizationService
from chinescan.core.storage.postgres import PostgresRepository, postgresql_driver_url


def test_postgres_backend_connects_to_reviewed_baseline(tmp_path):
    """Run only when an operator supplies a real PostgreSQL acceptance URL."""

    url = os.environ.get("CHINESCAN_TEST_POSTGRES_URL")
    if not url:
        if os.environ.get("CI"):
            pytest.fail("CI must provide CHINESCAN_TEST_POSTGRES_URL for PostgreSQL acceptance.")
        pytest.skip("Set CHINESCAN_TEST_POSTGRES_URL for PostgreSQL acceptance.")
    if importlib.util.find_spec("psycopg") is None:
        if os.environ.get("CI"):
            pytest.fail("CI must install psycopg for PostgreSQL acceptance.")
        pytest.skip("Install the optional postgres extra for PostgreSQL acceptance.")

    repository = PostgresRepository(url, storage_root=tmp_path)
    try:
        with repository.engine.connect() as connection:
            assert connection.execute(text("SELECT 1")).scalar_one() == 1
            revision = connection.execute(
                text("SELECT version_num FROM alembic_version")
            ).scalar_one()
            assert revision == "0018_owner_defaults_removed"
            defaults = connection.execute(
                text(
                    "SELECT table_name, column_default, is_nullable "
                    "FROM information_schema.columns "
                    "WHERE table_schema='public' AND column_name='owner_user_id' "
                    "AND table_name <> 'organizations' ORDER BY table_name"
                )
            ).all()
            assert defaults
            assert all(default is None and nullable == "NO" for _, default, nullable in defaults)
    finally:
        repository.close()


def test_postgres_platform_role_migration_and_single_superuser_index():
    """Exercise PR B's Alembic DDL on isolated PostgreSQL temporary tables."""
    url = os.environ.get("CHINESCAN_TEST_POSTGRES_URL")
    if not url:
        if os.environ.get("CI"):
            pytest.fail("CI must provide CHINESCAN_TEST_POSTGRES_URL for PostgreSQL acceptance.")
        pytest.skip("Set CHINESCAN_TEST_POSTGRES_URL for PostgreSQL acceptance.")
    if importlib.util.find_spec("psycopg") is None:
        if os.environ.get("CI"):
            pytest.fail("CI must install psycopg for PostgreSQL acceptance.")
        pytest.skip("Install the optional postgres extra for PostgreSQL acceptance.")

    engine = create_engine(postgresql_driver_url(url), pool_pre_ping=True)
    migration_path = (
        Path(__file__).resolve().parents[2]
        / "migrations"
        / "versions"
        / "0019_platform_partner_role.py"
    )
    upgrade = runpy.run_path(str(migration_path))["upgrade"]
    downgrade = runpy.run_path(str(migration_path))["downgrade"]
    try:
        with engine.begin() as connection:
            connection.exec_driver_sql(
                "CREATE TEMP TABLE users ("
                "id text PRIMARY KEY, platform_role varchar(20) NOT NULL, "
                "status varchar(20) NOT NULL, "
                "CONSTRAINT ck_users_platform_role "
                "CHECK (platform_role IN ('user', 'superuser'))) ON COMMIT DROP"
            )
            connection.execute(text("INSERT INTO users VALUES ('owner', 'superuser', 'active')"))
            with Operations.context(MigrationContext.configure(connection)):
                upgrade()

            connection.execute(text("INSERT INTO users VALUES ('partner', 'partner', 'active')"))
            with pytest.raises(IntegrityError):
                with connection.begin_nested():
                    connection.execute(
                        text("INSERT INTO users VALUES ('second-owner', 'superuser', 'active')")
                    )
            with Operations.context(MigrationContext.configure(connection)):
                with pytest.raises(RuntimeError, match="partner platform accounts"):
                    downgrade()

            connection.execute(text("DELETE FROM users WHERE id = 'partner'"))
            with Operations.context(MigrationContext.configure(connection)):
                downgrade()
            with pytest.raises(IntegrityError):
                with connection.begin_nested():
                    connection.execute(
                        text("INSERT INTO users VALUES ('late-partner', 'partner', 'active')")
                    )
    finally:
        engine.dispose()


def _acceptance_inputs() -> tuple[str, dict[str, str]] | None:
    url = os.environ.get("CHINESCAN_TEST_POSTGRES_URL")
    required = {
        "organization_id": os.environ.get("CHINESCAN_TEST_ORGANIZATION_ID", ""),
        "user_id": os.environ.get("CHINESCAN_TEST_USER_ID", ""),
        "engagement_id": os.environ.get("CHINESCAN_TEST_ENGAGEMENT_ID", ""),
        "asset_id": os.environ.get("CHINESCAN_TEST_ASSET_ID", ""),
    }
    if not url or not all(required.values()):
        return None
    if importlib.util.find_spec("psycopg") is None:
        return None
    return url, required


def _active_superuser_id(repository: PostgresRepository) -> str:
    with repository.engine.connect() as connection:
        return str(
            connection.execute(
                text(
                    "SELECT id FROM public.users "
                    "WHERE platform_role = 'superuser' AND status = 'active' "
                    "ORDER BY id LIMIT 1"
                )
            ).scalar_one()
        )


def test_postgres_scope_guards_cover_draft_and_published_operations(tmp_path):
    """Exercise all trigger operation paths in one rollback-only transaction."""

    inputs = _acceptance_inputs()
    cleanup_values: dict[str, str] | None = None
    admin_url = os.environ.get("CHINESCAN_TEST_POSTGRES_ADMIN_URL")
    if inputs is None and admin_url and os.environ.get("CHINESCAN_TEST_POSTGRES_URL"):
        if importlib.util.find_spec("psycopg") is None:
            if os.environ.get("CI"):
                pytest.fail("CI must install psycopg for PostgreSQL acceptance.")
            pytest.skip("Install the optional postgres extra for PostgreSQL acceptance.")
        from sqlalchemy import create_engine

        from chinescan.core.storage.postgres import postgresql_driver_url

        admin_engine = create_engine(postgresql_driver_url(admin_url), pool_pre_ping=True)
        suffix = uuid4().hex[:8]
        cleanup_values = {
            "user_id": str(uuid4()),
            "organization_id": str(uuid4()),
            "engagement_id": str(uuid4()),
            "asset_id": str(uuid4()),
        }
        now = "2030-01-01T00:00:00+00:00"
        with admin_engine.begin() as conn:
            conn.execute(
                text(
                    """
                    INSERT INTO public.users
                        (id, email_normalized, display_name, status, platform_role,
                         auth_epoch, created_at, updated_at)
                    VALUES (:user_id, :email, 'Scope Guard User', 'active', 'user',
                            'epoch-sg', :ts, :ts)
                    """
                ),
                {
                    "user_id": cleanup_values["user_id"],
                    "email": f"scope-guard-{suffix}@example.test",
                    "ts": now,
                },
            )
            conn.execute(
                text(
                    """
                    INSERT INTO public.organizations
                        (id, name, slug, status, owner_user_id, created_at, updated_at)
                    VALUES (:organization_id, 'Scope Guard Org', :slug, 'active',
                            :user_id, :ts, :ts)
                    """
                ),
                {**cleanup_values, "slug": f"scope-guard-{suffix}", "ts": now},
            )
            conn.execute(
                text(
                    """
                    INSERT INTO public.organization_memberships
                        (id, organization_id, user_id, role, status, created_at, updated_at,
                         owner_user_id)
                    VALUES (:id, :organization_id, :user_id, 'owner', 'active', :ts, :ts,
                            :user_id)
                    """
                ),
                {**cleanup_values, "id": str(uuid4()), "ts": now},
            )
            conn.execute(
                text(
                    """
                    INSERT INTO public.engagements
                        (id, organization_id, client_id, name, description, status,
                         created_at, updated_at, owner_user_id)
                    VALUES (:engagement_id, :organization_id, NULL, 'SG Engagement',
                            'test', 'active', :ts, :ts, :user_id)
                    """
                ),
                {**cleanup_values, "ts": now},
            )
            conn.execute(
                text(
                    """
                    INSERT INTO public.engagement_assets
                        (id, organization_id, engagement_id, client_id, asset_type,
                         target, description, status, created_by, created_at, updated_at,
                         owner_user_id)
                    VALUES (:asset_id, :organization_id, :engagement_id, NULL,
                            'domain', 'scope-guard.example', 'test', 'active',
                            :user_id, :ts, :ts, :user_id)
                    """
                ),
                {**cleanup_values, "ts": now},
            )
        admin_engine.dispose()
        inputs = (os.environ["CHINESCAN_TEST_POSTGRES_URL"], cleanup_values)
    if inputs is None:
        if os.environ.get("CI"):
            pytest.fail("CI must provide PostgreSQL scope guard acceptance inputs.")
        pytest.skip("Set PostgreSQL acceptance URL, psycopg, and scoped fixture IDs.")
    url, values = inputs
    repository = PostgresRepository(url, storage_root=tmp_path)
    try:
        with (
            repository.authorized_request_context(
                values["organization_id"], values["user_id"], write=True
            ),
            repository.engine.connect() as connection,
        ):
            transaction = connection.begin()
            try:
                for setting, value in (
                    ("chinescan.user_id", values["user_id"]),
                    ("chinescan.organization_id", values["organization_id"]),
                ):
                    connection.execute(
                        text("SELECT set_config(:setting, :value, true)"),
                        {"setting": setting, "value": value},
                    )
                revision = int(
                    connection.execute(
                        text(
                            """
                            SELECT COALESCE(MAX(revision), 0) + 1
                              FROM public.scope_revisions
                             WHERE organization_id = :organization_id
                               AND engagement_id = :engagement_id
                            """
                        ),
                        values,
                    ).scalar_one()
                )
                draft_id = "00000000-0000-4000-8000-000000000001"
                published_id = "00000000-0000-4000-8000-000000000002"
                rule_id = "00000000-0000-4000-8000-000000000003"
                connection.execute(
                    text(
                        """
                        INSERT INTO public.scope_revisions
                            (id, organization_id, engagement_id, revision, status,
                             created_by, created_at, change_summary, owner_user_id)
                        VALUES (:id, :organization_id, :engagement_id, :revision,
                                'draft', :user_id, '2030-01-01T00:00:00+00:00', 'test', :user_id)
                        """
                    ),
                    {**values, "id": draft_id, "revision": revision},
                )
                connection.execute(
                    text(
                        """
                        INSERT INTO public.scope_rules
                            (id, organization_id, scope_revision_id, asset_id,
                             asset_type_snapshot, target_snapshot, effect, match_mode,
                             techniques, created_at, owner_user_id)
                        VALUES (:id, :organization_id, :scope_revision_id, :asset_id,
                                'domain', 'draft.example', 'include', 'exact',
                                '["domain"]'::jsonb, '2030-01-01T00:00:00+00:00', :user_id)
                        """
                    ),
                    {**values, "id": rule_id, "scope_revision_id": draft_id},
                )
                connection.execute(
                    text(
                        "UPDATE public.scope_rules SET target_snapshot = "
                        "'changed.example' WHERE id = :id"
                    ),
                    {"id": rule_id},
                )
                connection.execute(
                    text("DELETE FROM public.scope_rules WHERE id = :id"), {"id": rule_id}
                )
                connection.execute(
                    text("DELETE FROM public.scope_revisions WHERE id = :id"), {"id": draft_id}
                )

                published_rule_id = "00000000-0000-4000-8000-000000000004"
                connection.execute(
                    text(
                        """
                        INSERT INTO public.scope_revisions
                            (id, organization_id, engagement_id, revision, status,
                             created_by, created_at, change_summary, owner_user_id)
                        VALUES (:id, :organization_id, :engagement_id, :revision,
                                'draft', :user_id, '2030-01-01T00:00:00+00:00', 'test', :user_id)
                        """
                    ),
                    {**values, "id": published_id, "revision": revision + 1},
                )
                connection.execute(
                    text(
                        """
                        INSERT INTO public.scope_rules
                            (id, organization_id, scope_revision_id, asset_id,
                             asset_type_snapshot, target_snapshot, effect, match_mode,
                             techniques, created_at, owner_user_id)
                        VALUES (:id, :organization_id, :scope_revision_id, :asset_id,
                                'domain', 'published.example', 'include', 'exact',
                                '["domain"]'::jsonb, '2030-01-01T00:00:00+00:00', :user_id)
                        """
                    ),
                    {**values, "id": published_rule_id, "scope_revision_id": published_id},
                )
                connection.execute(
                    text("UPDATE public.scope_revisions SET status = 'published' WHERE id = :id"),
                    {"id": published_id},
                )

                def assert_rejected(statement, parameters):
                    savepoint = connection.begin_nested()
                    try:
                        connection.execute(statement, parameters)
                    except DBAPIError:
                        savepoint.rollback()
                    else:
                        savepoint.rollback()
                        pytest.fail("expected PostgreSQL trigger rejection")

                assert_rejected(
                    text(
                        """
                        INSERT INTO public.scope_rules
                            (id, organization_id, scope_revision_id, asset_id,
                             asset_type_snapshot, target_snapshot, effect, match_mode,
                             techniques, created_at, owner_user_id)
                        VALUES (:id, :organization_id, :scope_revision_id, :asset_id,
                                'domain', 'blocked.example', 'include', 'exact',
                                '["domain"]'::jsonb, '2030-01-01T00:00:00+00:00', :user_id)
                        """
                    ),
                    {**values, "id": rule_id, "scope_revision_id": published_id},
                )
                assert_rejected(
                    text(
                        "UPDATE public.scope_rules SET target_snapshot = "
                        "'blocked.example' WHERE id = :id"
                    ),
                    {"id": published_rule_id},
                )
                assert_rejected(
                    text("DELETE FROM public.scope_rules WHERE id = :id"),
                    {"id": published_rule_id},
                )
                assert_rejected(
                    text("UPDATE public.scope_revisions SET status = 'draft' WHERE id = :id"),
                    {"id": published_id},
                )
                assert_rejected(
                    text("DELETE FROM public.scope_revisions WHERE id = :id"),
                    {"id": published_id},
                )
            finally:
                transaction.rollback()
    finally:
        repository.close()
        if cleanup_values is not None and admin_url:
            from sqlalchemy import create_engine

            from chinescan.core.storage.postgres import postgresql_driver_url

            admin_engine = create_engine(postgresql_driver_url(admin_url), pool_pre_ping=True)
            try:
                with admin_engine.begin() as conn:
                    conn.execute(
                        text("DELETE FROM public.organizations WHERE id = :organization_id"),
                        cleanup_values,
                    )
                    conn.execute(
                        text("DELETE FROM public.users WHERE id = :user_id"),
                        cleanup_values,
                    )
            finally:
                admin_engine.dispose()


def test_postgres_backend_identity_binding_blocks_cross_organization_reads(tmp_path):
    """Fail acceptance if the actual backend role bypasses the RLS policy."""

    url = os.environ.get("CHINESCAN_TEST_POSTGRES_URL")
    if not url:
        if os.environ.get("CI"):
            pytest.fail("CI must provide CHINESCAN_TEST_POSTGRES_URL for RLS acceptance.")
        pytest.skip("Set CHINESCAN_TEST_POSTGRES_URL for PostgreSQL acceptance.")
    if importlib.util.find_spec("psycopg") is None:
        pytest.skip("Install the optional postgres extra for PostgreSQL acceptance.")

    repository = PostgresRepository(url, storage_root=tmp_path)
    try:
        assert not repository.database_role_bypasses_rls, (
            "backend database role is a superuser or has BYPASSRLS; "
            "database tenant isolation is not effective"
        )
        assert not repository.database_role_owns_application_tables, (
            "backend database role owns application tables; database tenant "
            "isolation is not effective without FORCE ROW LEVEL SECURITY"
        )
        user_a = _active_superuser_id(repository)
        with repository.identity_context(user_a):
            with repository.engine.connect() as connection:
                organization_a = str(
                    connection.execute(
                        text(
                            "SELECT id FROM public.organizations "
                            "WHERE owner_user_id = :user_id AND status = 'active' "
                            "ORDER BY id LIMIT 1"
                        ),
                        {"user_id": user_a},
                    ).scalar_one()
                )
        organization_b = str(uuid4())
        with repository.member_context(organization_a, user_a):
            with repository.engine.connect() as connection:
                visible = connection.execute(
                    text("SELECT id FROM public.clients WHERE id = :organization_id"),
                    {"organization_id": organization_b},
                ).all()
                assert visible == []
    finally:
        repository.close()


def test_postgres_authenticated_identity_bootstraps_membership_queries(tmp_path):
    """Exercise first-request identity binding with the real non-bypass role."""

    url = os.environ.get("CHINESCAN_TEST_POSTGRES_URL")
    if not url:
        if os.environ.get("CI"):
            pytest.fail("CI must provide CHINESCAN_TEST_POSTGRES_URL for RLS acceptance.")
        pytest.skip("Set CHINESCAN_TEST_POSTGRES_URL for PostgreSQL acceptance.")
    if importlib.util.find_spec("psycopg") is None:
        if os.environ.get("CI"):
            pytest.fail("CI must install psycopg for PostgreSQL RLS acceptance.")
        pytest.skip("Install the optional postgres extra for PostgreSQL acceptance.")

    repository = PostgresRepository(url, storage_root=tmp_path)
    try:
        user_id = _active_superuser_id(repository)
        with repository.identity_context(user_id):
            with repository.engine.connect() as connection:
                organization_id = str(
                    connection.execute(
                        text(
                            "SELECT id FROM public.organizations "
                            "WHERE owner_user_id = :user_id AND status = 'active' "
                            "ORDER BY id LIMIT 1"
                        ),
                        {"user_id": user_id},
                    ).scalar_one()
                )
        organizations = OrganizationService(repository)

        with repository.identity_context(user_id):
            accessible = organizations.accessible_organizations(user_id)
            assert any(item["id"] == organization_id for item in accessible)
            assert organizations.has_role(user_id, organization_id, {"owner"})
            assert organizations.membership_role(user_id, organization_id) == "owner"
            assert organizations.organization(organization_id, user_id) is not None
            assert organizations.members(organization_id, user_id)
            assert organizations.clients(user_id, organization_id) == []
            assert organizations.engagements(user_id, organization_id) == []
            assert not organizations.has_role(user_id, str(uuid4()), {"owner"})

            with repository.member_context(organization_id, user_id, write=False):
                with repository.engine.connect() as connection:
                    assert (
                        connection.execute(
                            text("SELECT current_setting('chinescan.user_id', true)")
                        ).scalar_one()
                        == user_id
                    )

            def read_bound_identity() -> str:
                with repository.identity_context(user_id):
                    with repository.engine.connect() as connection:
                        return str(
                            connection.execute(
                                text("SELECT current_setting('chinescan.user_id', true)")
                            ).scalar_one()
                        )

            with ThreadPoolExecutor(max_workers=2) as executor:
                assert list(executor.map(lambda _: read_bound_identity(), range(2))) == [
                    user_id,
                    user_id,
                ]
        with repository.engine.connect() as connection:
            assert (
                connection.execute(
                    text("SELECT current_setting('chinescan.user_id', true)")
                ).scalar_one()
                == ""
            )
    finally:
        repository.close()
