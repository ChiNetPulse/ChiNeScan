"""Opt-in disposable PostgreSQL acceptance tests for first-admin bootstrap."""

import importlib.util
import os
from pathlib import Path
from uuid import uuid4

import pytest
from alembic import command
from sqlalchemy import create_engine, text

from chinescan.core.first_superuser import (
    FirstSuperuserBootstrapError,
    bootstrap_first_superuser,
    complete_first_superuser_setup,
)
from chinescan.core.identity import IdentityService
from chinescan.core.organizations import OrganizationService
from chinescan.core.storage.postgres import PostgresRepository
from chinescan.core.storage.sqlite import SQLiteRepository


def test_first_superuser_bootstrap_is_one_time_and_authorizes_admin(tmp_path):
    """Exercise the real backend role against a fresh disposable PostgreSQL schema."""

    url = os.environ.get("CHINESCAN_TEST_POSTGRES_BOOTSTRAP_URL")
    if os.environ.get("CHINESCAN_TEST_POSTGRES_BOOTSTRAP") != "1" or not url:
        if os.environ.get("CI"):
            pytest.fail(
                "CI must set CHINESCAN_TEST_POSTGRES_BOOTSTRAP=1 and "
                "CHINESCAN_TEST_POSTGRES_BOOTSTRAP_URL."
            )
        pytest.skip("Set CHINESCAN_TEST_POSTGRES_BOOTSTRAP=1 and a disposable PostgreSQL URL.")
    if importlib.util.find_spec("psycopg") is None:
        if os.environ.get("CI"):
            pytest.fail("CI must install psycopg for PostgreSQL bootstrap acceptance.")
        pytest.skip("Install the optional postgres extra for PostgreSQL acceptance.")

    admin_url = os.environ.get("CHINESCAN_TEST_POSTGRES_ADMIN_URL")
    if not admin_url:
        if os.environ.get("CI"):
            pytest.fail(
                "CI must provide CHINESCAN_TEST_POSTGRES_ADMIN_URL for migration rehearsal."
            )
        pytest.skip("Set CHINESCAN_TEST_POSTGRES_ADMIN_URL for PostgreSQL migration rehearsal.")

    # The CI database starts at the same legacy baseline as a production
    # upgrade. Create the initial administrator through the existing bootstrap
    # SQL, then apply the reviewed owner migration and PR A default-removal SQL
    # before constructing any application repository.
    admin_engine = create_engine(admin_url, pool_pre_ping=True)
    try:
        result = bootstrap_first_superuser(admin_engine)
        assert result.created is True
        assert result.setup_token
        assert result.email == "cipherchi@proton.me"

        migration = (
            Path(__file__).resolve().parents[2]
            / "supabase"
            / "manual"
            / "owner_user_id_migration.sql"
        ).read_text(encoding="utf-8")
        ownership_defaults = (
            Path(__file__).resolve().parents[2]
            / "supabase"
            / "manual"
            / "owner_user_id_default_removal.sql"
        ).read_text(encoding="utf-8")
        verify_defaults = (
            Path(__file__).resolve().parents[2]
            / "supabase"
            / "manual"
            / "owner_user_id_default_removal_verify.sql"
        ).read_text(encoding="utf-8")
        import psycopg

        with psycopg.connect(admin_url.replace("postgresql+psycopg://", "postgresql://")) as db:
            db.execute(migration)
            db.execute(ownership_defaults)
            db.execute(verify_defaults)
    finally:
        admin_engine.dispose()

    command.upgrade(SQLiteRepository._alembic_config(admin_url), "0021_user_plans_and_usage")

    repository = PostgresRepository(url, storage_root=tmp_path)
    try:
        with pytest.raises(FirstSuperuserBootstrapError):
            bootstrap_first_superuser(repository.engine)
        with pytest.raises(FirstSuperuserBootstrapError):
            bootstrap_first_superuser(repository.engine, email="attacker@example.test")

        user_id = complete_first_superuser_setup(
            repository.engine, result.setup_token, "Local-Test-Password-2026!x"
        )
        assert user_id == result.user_id
        with pytest.raises(FirstSuperuserBootstrapError):
            complete_first_superuser_setup(
                repository.engine, result.setup_token, "Another-Test-Password-2026!x"
            )

        organizations = OrganizationService(repository)
        identity = IdentityService(organizations)
        account = identity.authenticate("cipherchi@proton.me", "Local-Test-Password-2026!x")
        assert account is not None
        assert account["platform_role"] == "superuser"
        assert organizations.operator_user_id == result.user_id

        with repository.identity_context(result.user_id):
            with repository.engine.connect() as connection:
                organization_id = connection.execute(
                    text(
                        """
                        SELECT id FROM public.organizations
                         WHERE owner_user_id = :user_id
                        """
                    ),
                    {"user_id": result.user_id},
                ).scalar_one()
        with repository.member_context(str(organization_id), result.user_id, write=True):
            with repository.engine.connect() as connection:
                membership = connection.execute(
                    text(
                        """
                        SELECT role, status FROM public.organization_memberships
                         WHERE user_id = :user_id
                        """
                    ),
                    {"user_id": result.user_id},
                ).one()
                assert membership.role == "owner"
                assert membership.status == "active"
                actions = (
                    connection.execute(
                        text(
                            """
                        SELECT action FROM public.organization_audit_events
                         WHERE actor_user_id = :user_id ORDER BY created_at
                        """
                        ),
                        {"user_id": result.user_id},
                    )
                    .scalars()
                    .all()
                )
                assert actions == [
                    "platform.superuser_bootstrap_started",
                    "platform.superuser_password_initialized",
                ]

            # The Postgres adapter must add the authenticated owner explicitly now
            # that owner_user_id columns have no server default.
            scan_id = f"synthetic-owner-hook-{uuid4()}"
            repository.save("scan", scan_id, {"fixture": "synthetic"})
            with repository.engine.connect() as connection:
                stored_owner = connection.execute(
                    text(
                        "SELECT owner_user_id FROM public.records "
                        "WHERE record_type='scan' AND record_id=:record_id"
                    ),
                    {"record_id": scan_id},
                ).scalar_one()
            assert stored_owner == result.user_id
            repository.delete("scan", scan_id)
    finally:
        repository.close()
