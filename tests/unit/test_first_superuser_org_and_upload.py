"""Regression tests for first-superuser org resolution and device folder upload."""

from __future__ import annotations

import base64
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

from argon2 import PasswordHasher
from fastapi.testclient import TestClient
from sqlalchemy import insert

from chinescan.core.organizations import OrganizationService
from chinescan.core.storage.sqlite import (
    SQLiteRepository,
    organization_memberships,
    organizations,
    user_credentials,
    users,
)
from chinescan.web.app import create_app


def _seed_superuser_with_admin_org(
    db_path: Path,
    *,
    email: str = "cipherchi@proton.me",
    password: str = "Superuser-Test-Password-2026!x",
) -> tuple[str, str]:
    """Seed a superuser + chinescan-administration org into an existing schema DB."""
    repo = SQLiteRepository(db_path)
    now = "2026-11-28T00:00:00+00:00"
    user_id = str(uuid4())
    org_id = str(uuid4())
    try:
        with repo.engine.begin() as connection:
            connection.execute(
                insert(users).values(
                    id=user_id,
                    email_normalized=email,
                    display_name="Platform Superuser",
                    platform_role="superuser",
                    status="active",
                    auth_epoch="epoch-1",
                    created_at=now,
                    updated_at=now,
                )
            )
            connection.execute(
                insert(user_credentials).values(
                    user_id=user_id,
                    password_hash=PasswordHasher().hash(password),
                    created_at=now,
                    updated_at=now,
                )
            )
            connection.execute(
                insert(organizations).values(
                    id=org_id,
                    slug="chinescan-administration",
                    name="ChiNeScan Administration",
                    owner_user_id=user_id,
                    status="active",
                    created_at=now,
                    updated_at=now,
                )
            )
            connection.execute(
                insert(organization_memberships).values(
                    id=str(uuid4()),
                    organization_id=org_id,
                    user_id=user_id,
                    role="owner",
                    status="active",
                    created_at=now,
                    updated_at=now,
                )
            )
    finally:
        repo.close()
    return user_id, org_id


def test_superuser_admin_org_resolves_overview_projects_and_worker(
    tmp_path: Path,
) -> None:
    # Seed BEFORE create_app so OrganizationService.__init__ picks up the superuser.
    db_path = tmp_path / "org.sqlite3"
    # First create the schema by calling create_app, then seed, then re-open the app.
    app0 = create_app(db_path, tmp_path / "private0" / "op.json", serve_frontend=False)
    app0.state.repository.close()
    user_id, org_id = _seed_superuser_with_admin_org(db_path)
    application = create_app(db_path, tmp_path / "private" / "op.json", serve_frontend=False)
    repository: SQLiteRepository = application.state.repository

    # OrganizationService should have been loaded at app construction time.
    # Also verify it via a fresh service instance.
    org_service = OrganizationService(repository)
    assert org_service.personal_organization_id(user_id) == org_id
    assert org_service.load_platform_superuser() == user_id
    assert repository._local_operator_organization_id == org_id

    # Non-superuser (plain 'user') must not resolve chinescan-administration as personal.
    other_id = str(uuid4())
    with repository.engine.begin() as connection:
        connection.execute(
            insert(users).values(
                id=other_id,
                email_normalized="member@example.test",
                display_name="Member",
                platform_role="user",
                status="active",
                auth_epoch="epoch-2",
                created_at="2026-11-28T00:00:00+00:00",
                updated_at="2026-11-28T00:00:00+00:00",
            )
        )
        connection.execute(
            insert(organization_memberships).values(
                id=str(uuid4()),
                organization_id=org_id,
                user_id=other_id,
                role="owner",
                status="active",
                created_at="2026-11-28T00:00:00+00:00",
                updated_at="2026-11-28T00:00:00+00:00",
            )
        )
    assert org_service.personal_organization_id(other_id) is None

    with TestClient(
        application, base_url="http://127.0.0.1", client=("127.0.0.1", 50020)
    ) as client:
        resp = client.post(
            "/api/auth/login",
            json={
                "email": "cipherchi@proton.me",
                "password": "Superuser-Test-Password-2026!x",
            },
            headers={"Origin": "http://127.0.0.1"},
        )
        assert resp.status_code == 200, resp.text
        for endpoint in (
            "/api/overview",
            "/api/dashboard/scores",
            "/api/alerts",
            "/api/code/projects",
            "/api/code/jobs?limit=50&offset=0",
            "/api/log/sources",
            "/api/log/jobs?limit=50&offset=0",
            "/api/projects",
        ):
            res = client.get(endpoint)
            assert res.status_code == 200, f"{endpoint} failed: {res.status_code} {res.text}"


def test_upload_folder_filters_secrets_validates_paths_and_cleans_up(
    tmp_path: Path,
) -> None:
    # Create schema via first app instance, then seed, then open app that finds superuser.
    db_path = tmp_path / "upload.sqlite3"
    app0 = create_app(db_path, tmp_path / "private0" / "op.json", serve_frontend=False)
    app0.state.repository.close()
    _seed_superuser_with_admin_org(db_path)
    application = create_app(db_path, tmp_path / "private" / "op.json", serve_frontend=False)

    with TestClient(
        application, base_url="http://127.0.0.1", client=("127.0.0.1", 50021)
    ) as client:
        login = client.post(
            "/api/auth/login",
            json={
                "email": "cipherchi@proton.me",
                "password": "Superuser-Test-Password-2026!x",
            },
            headers={"Origin": "http://127.0.0.1"},
        )
        assert login.status_code == 200, login.text
        csrf = login.json()["csrf_token"]
        headers = {"Origin": "http://127.0.0.1", "X-CSRF-Token": csrf}

        # Reject path traversal (approved=True ensures path validation is reached).
        bad_path = client.post(
            "/api/projects/upload-folder",
            json={
                "name": "bad-proj",
                "approved": True,
                "files": [
                    {
                        "path": "../escape.py",
                        "content_base64": base64.b64encode(b"print(1)").decode(),
                    }
                ],
            },
            headers=headers,
        )
        assert bad_path.status_code == 422

        # Reject when only excluded secret files are provided.
        only_secrets = client.post(
            "/api/projects/upload-folder",
            json={
                "name": "secret-only",
                "approved": True,
                "files": [
                    {
                        "path": ".env",
                        "content_base64": base64.b64encode(b"SECRET=1").decode(),
                    },
                    {
                        "path": "certs/private.key",
                        "content_base64": base64.b64encode(b"key").decode(),
                    },
                ],
            },
            headers=headers,
        )
        assert only_secrets.status_code == 422

        # Valid upload mixed with .env / .git / PEM header file — secrets excluded.
        valid = client.post(
            "/api/projects/upload-folder",
            json={
                "name": "my-app",
                "approved": True,
                "files": [
                    {
                        "path": "src/app.py",
                        "content_base64": base64.b64encode(b"def ok(): return 1\n").decode(),
                    },
                    {
                        "path": ".env.local",
                        "content_base64": base64.b64encode(b"API_KEY=secret").decode(),
                    },
                    {
                        "path": ".git/config",
                        "content_base64": base64.b64encode(b"[core]\n").decode(),
                    },
                    {
                        "path": "leaked.txt",
                        "content_base64": base64.b64encode(
                            b"-----BEGIN PRIVATE KEY-----\nabc\n"
                        ).decode(),
                    },
                ],
            },
            headers=headers,
        )
        assert valid.status_code == 201, valid.text
        payload = valid.json()
        assert payload["kind"] == "upload"
        assert payload["origin_label"] == "This device"
        project_id = payload["project_id"]

        # Upload dir is parent(db_path) / "uploads" / project_id
        upload_dir = db_path.parent / "uploads" / project_id
        assert (upload_dir / "src" / "app.py").exists()
        assert not (upload_dir / ".env.local").exists()
        assert not (upload_dir / ".git").exists()
        assert not (upload_dir / "leaked.txt").exists()

        code_projects = client.get("/api/code/projects")
        assert code_projects.status_code == 200
        assert any(p["project_id"] == project_id for p in code_projects.json())

        # Expired sources stay in history, disappear from assessment selection, and
        # can be re-uploaded as a new version under the same project identity.
        with application.state.repository.local_operator_context():
            project_record = application.state.repository.get("project", project_id)
            assert project_record is not None
            project_record["source_expires_at"] = (
                datetime.now(UTC) - timedelta(seconds=1)
            ).isoformat()
            application.state.repository.save("project", project_id, project_record)
            assert application.state.upload_sessions.cleanup_expired_sources() == 1
            assert (
                application.state.repository.get("project", project_id)["source_status"]
                == "expired"
            )
        assert not upload_dir.exists()
        assert not any(
            item["project_id"] == project_id for item in client.get("/api/code/projects").json()
        )
        historical = client.get(f"/api/projects/{project_id}")
        assert historical.status_code == 200
        assert historical.json()["source_status"] == "expired"
        rejected = client.post(
            "/api/code/jobs",
            json={"project_id": project_id},
            headers=headers,
        )
        assert rejected.status_code == 422

        newer = client.post(
            "/api/projects/upload-folder",
            json={
                "name": "my-app",
                "approved": True,
                "files": [
                    {
                        "path": "src/app.py",
                        "content_base64": base64.b64encode(b"def newer(): return 2\n").decode(),
                    }
                ],
            },
            headers=headers,
        )
        assert newer.status_code == 201, newer.text
        newer_record = newer.json()
        assert newer_record["project_id"] != project_id
        assert newer_record["project_identity_id"] == project_id
        assert newer_record["source_version"] == 2
        assert any(
            item["project_id"] == newer_record["project_id"]
            and item["display_name"] == "my-app (v2)"
            for item in client.get("/api/code/projects").json()
        )

        newer_dir = db_path.parent / "uploads" / newer_record["project_id"]
        # DELETE returns 200 and cleans up only the current version's source folder.
        deleted = client.request(
            "DELETE",
            f"/api/projects/{newer_record['project_id']}",
            json={"confirmation": "my-app"},
            headers=headers,
        )
        assert deleted.status_code == 200
        assert deleted.json() == {"status": "removed"}
        assert not newer_dir.exists()


def test_rls_gated_superuser_lookup_caches_ids_and_cleans_worker_context(
    tmp_path: Path,
) -> None:
    """Simulate Supabase RLS where organization_memberships is invisible outside member_context."""
    from contextlib import contextmanager
    from unittest.mock import patch

    import pytest
    from sqlalchemy import update

    from chinescan.core.errors import StorageError
    from chinescan.core.storage.postgres import PostgresRepository

    db_path = tmp_path / "rls_sim.sqlite3"
    app0 = create_app(db_path, tmp_path / "private0" / "op.json", serve_frontend=False)
    app0.state.repository.close()
    user_id, org_id = _seed_superuser_with_admin_org(db_path)

    repo = SQLiteRepository(db_path)
    try:
        # Build a PostgresRepository-like facade backed by the SQLite engine so we exercise
        # PostgresRepository.local_operator_context() and member_context() contextvar cleanup.
        pg_repo = object.__new__(PostgresRepository)
        pg_repo.engine = repo.engine
        pg_repo.path = tmp_path / "pg"
        pg_repo._initialize_context()
        pg_repo._owner_migration_applied = repo._owner_migration_applied
        pg_repo._owner_tables = repo._owner_tables

        # Simulate Supabase RLS: querying organization_memberships without
        # _organization_principal_id set returns None, while inside member_context it succeeds.
        orig_member_context = repo.member_context

        @contextmanager
        def rls_member_context(cand_org: str, cand_user: str, *, write: bool = False):
            with pg_repo.organization_context(cand_org):
                p_tok = pg_repo._organization_principal_id.set(cand_user)
                w_tok = pg_repo._organization_write_access.set(write)
                try:
                    with orig_member_context(cand_org, cand_user, write=write):
                        yield
                finally:
                    pg_repo._organization_write_access.reset(w_tok)
                    pg_repo._organization_principal_id.reset(p_tok)

        pg_repo.member_context = rls_member_context  # type: ignore[method-assign]

        # Ensure _has_active_owner_membership fails if member_context is NOT active.
        def guarded_connect():
            conn = repo.engine.connect()
            orig_exec = conn.execute

            def _exec(stmt, *args, **kwargs):
                sql_str = str(stmt)
                if (
                    "organization_memberships" in sql_str
                    and not pg_repo._organization_principal_id.get()
                ):
                    raise AssertionError(
                        "Queried organization_memberships without RLS principal bound!"
                    )
                return orig_exec(stmt, *args, **kwargs)

            conn.execute = _exec  # type: ignore[method-assign]
            return conn

        with patch.object(pg_repo, "engine", wraps=repo.engine) as mock_engine:
            mock_engine.connect.side_effect = guarded_connect
            org_service = OrganizationService(pg_repo)

            assert org_service.operator_user_id == user_id
            assert pg_repo._local_operator_user_id == user_id
            assert pg_repo._local_operator_organization_id == org_id
            # Context vars must be clean after startup lookup.
            assert pg_repo._organization_principal_id.get() is None
            assert pg_repo._current_organization_id() is None
            assert pg_repo._organization_write_access.get() is False

            # Worker context establishes org + user + write access, then cleans up.
            with pg_repo.local_operator_context():
                assert pg_repo._organization_principal_id.get() == user_id
                assert pg_repo._current_organization_id() == org_id
                assert pg_repo._organization_write_access.get() is True

            assert pg_repo._organization_principal_id.get() is None
            assert pg_repo._current_organization_id() is None
            assert pg_repo._organization_write_access.get() is False

            # Ineligible superuser (suspended) -> lookup returns None and worker context is denied.
            with repo.engine.begin() as conn:
                conn.execute(update(users).where(users.c.id == user_id).values(status="suspended"))
            pg_repo._local_operator_user_id = None
            pg_repo._local_operator_organization_id = None
            assert org_service.load_platform_superuser() is None
            with pytest.raises(StorageError, match="Local operator authorization is unavailable."):
                with pg_repo.local_operator_context():
                    pass
    finally:
        repo.close()
